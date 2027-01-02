//! Files only their owner can read, and public ones
//! ([`replace_public`]), written whole or appended to.
//!
//! Each is written into a temporary file of its own beside the target,
//! created with its mode rather than chmodded after (between the two,
//! anyone could read a private one) and synced, then put in place and
//! the directory synced. A crash leaves a stray temporary file, never a
//! truncated file at the target, but for a public one that cannot be
//! replaced. The temporary name is random and spelled from
//! nothing else, so a target named as long as a directory entry can be
//! still has room beside it, and processes sharing a volume (each pid 1
//! in its container) never share one. A stray is left alone: it may be
//! another process's, still being written.
//!
//! An error from the temporary file or the directory names it; one from
//! the target does not, since every caller names the target already.
//! Off Unix, the file gets the platform's default mode and the
//! directory is not synced.
//!
//! A file of lines is appended to in place instead ([`append`]), where
//! a crash can leave a last line cut short.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Write `bytes` to `path` unless a file is there already: then nothing
/// is written and the answer is false. For a key, made once and never
/// overwritten.
///
/// Hard-linked into place, which fails rather than replace a file that
/// appeared meanwhile, so the caller reads the one that won. An error
/// [`placed`] answers true for came after the file was in place.
pub fn create(path: &Path, bytes: &[u8]) -> io::Result<bool> {
    let dir = dir_of(path);
    let tmp = write_temp(dir, bytes, 0o600, None, None)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    // Whichever process placed the file, its entry is synced before
    // either uses it.
    let placed = match linked {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
            ) =>
        {
            return Err(io::Error::new(
                e.kind(),
                format!("{e} (placing it needs a filesystem with hard links)"),
            ))
        }
        Err(e) => return Err(e),
        Ok(()) => true,
    };
    synced(placed, sync_dir(dir))
}

/// `placed`, unless syncing the directory failed: then an error, which
/// says the file is in place only if this call put it there. A file
/// that was there already may not be durable either, and a caller that
/// went on to read it would trust what it cannot yet.
fn synced(placed: bool, sync: io::Result<()>) -> io::Result<bool> {
    match sync {
        Ok(()) => Ok(placed),
        Err(e) if placed => Err(unsynced(e)),
        Err(e) => Err(e),
    }
}

/// Write `bytes` to `path` in place of whatever is there, atomically: a
/// reader sees the old file or the new one, and a failed write leaves
/// the old one as it was.
///
/// The new file is `0600`, or the old file's mode when that is already
/// the owner's alone (`0400`, say); a file readable beyond its owner is
/// made owner-only by its rewrite. An error [`placed`] answers true for
/// came after the new file was in place.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    put(path, bytes, 0o600, kept_mode(path), None)
}

/// [`replace`] for a file anyone may read: a new one gets the umask's
/// mode, and one already there keeps its own, its owner and its group,
/// and is refused if it may not be written to. Symlinks are followed, not
/// replaced. Written in place are what a rename would not reach, a pipe
/// or the file behind `/dev/stdout`, a file whose directory takes no
/// other in its stead, such as one mounted by itself, and one whose owner
/// and group this process may not give another.
pub fn replace_public(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if (path.symlink_metadata()).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return put(path, bytes, 0o666, None, None);
    }
    // Opened by the name given, and as if to make it, so that the system
    // decides what may be written to: in a directory others write to, not
    // their links, files or pipes.
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let old = f.metadata()?;
    if !old.is_file() {
        return f.write_all(bytes);
    }
    if let Some(target) = followed(path).filter(|t| is_still(t, &old)) {
        let mode = old.permissions();
        use io::ErrorKind::*;
        match put(&target, bytes, bits(&mode), Some(mode), Some(&old)) {
            Err(e)
                if !placed(&e)
                    && matches!(
                        e.kind(),
                        PermissionDenied | ReadOnlyFilesystem | ResourceBusy | CrossesDevices
                    ) => {}
            done => return done,
        }
    }
    f.set_len(0)?;
    f.write_all(bytes)?;
    f.sync_all().map_err(unsynced)
}

/// Where `path`'s symlinks lead. `None` for a name of an open
/// descriptor, whose file others go on writing to, and for what cannot
/// be told.
fn followed(path: &Path) -> Option<PathBuf> {
    let mut path = path.to_owned();
    for _ in 0..40 {
        let dir = dir_of(&path).canonicalize().ok()?;
        if dir.starts_with("/proc") || dir.starts_with("/dev/fd") {
            return None;
        }
        match fs::read_link(&path) {
            Ok(to) => path = dir.join(to),
            Err(_) => return Some(path),
        }
    }
    None
}

/// Whether `path` is the file `old` is of, and not one put there since.
#[cfg(unix)]
fn is_still(path: &Path, old: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    path.symlink_metadata()
        .is_ok_and(|m| (m.dev(), m.ino()) == (old.dev(), old.ino()))
}

#[cfg(not(unix))]
fn is_still(_path: &Path, _old: &fs::Metadata) -> bool {
    true
}

/// Give `f` the owner and group of `old`; refused, for whatever reason,
/// as [`io::ErrorKind::PermissionDenied`].
#[cfg(unix)]
fn keep_owner(f: &File, old: &fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt};
    let (now, old) = (f.metadata()?, (old.uid(), old.gid()));
    if (now.uid(), now.gid()) == old {
        return Ok(());
    }
    fchown(f, Some(old.0), Some(old.1))
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

#[cfg(not(unix))]
fn keep_owner(_f: &File, _old: &fs::Metadata) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn bits(mode: &fs::Permissions) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    mode.mode() & 0o777
}

#[cfg(not(unix))]
fn bits(_mode: &fs::Permissions) -> u32 {
    0
}

fn put(
    path: &Path,
    bytes: &[u8],
    new: u32,
    mode: Option<fs::Permissions>,
    owner: Option<&fs::Metadata>,
) -> io::Result<()> {
    let dir = dir_of(path);
    let tmp = write_temp(dir, bytes, new, mode, owner)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    sync_dir(dir).map_err(unsynced)
}

/// Append `text` to `path` and sync it, creating the file `0600` if it
/// is not there, and writing `header` first into an empty one. A line an append cut
/// short is ended before `text`, rather than taking its first line into
/// it.
pub fn append(path: &Path, header: &[u8], text: &[u8]) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut opts = OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    let len = f.metadata()?.len();
    if len == 0 {
        f.write_all(header)?;
    } else {
        let mut last = [0u8];
        f.seek(SeekFrom::Start(len - 1))?;
        f.read_exact(&mut last)?;
        if last != *b"\n" {
            f.write_all(b"\n")?;
        }
    }
    f.write_all(text)?;
    f.sync_all()?;
    // A file this append made is not durable until its directory entry is.
    if len == 0 {
        sync_dir(dir_of(path)).map_err(unsynced)?;
    }
    Ok(())
}

/// Whether `e`, from any of these writes, came after the file was
/// in place: readers see it, but a crash may yet take it back.
pub fn placed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<Unsynced>())
}

#[derive(Debug)]
struct Unsynced(io::Error);

impl std::fmt::Display for Unsynced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} (the file is in place, but may not outlast a crash)",
            self.0
        )
    }
}

impl std::error::Error for Unsynced {}

fn unsynced(e: io::Error) -> io::Error {
    io::Error::new(e.kind(), Unsynced(e))
}

fn dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

#[cfg(unix)]
fn kept_mode(path: &Path) -> Option<fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).ok()?.permissions().mode() & 0o7777;
    (mode & 0o077 == 0).then(|| fs::Permissions::from_mode(mode & 0o700))
}

#[cfg(not(unix))]
fn kept_mode(_path: &Path) -> Option<fs::Permissions> {
    None
}

/// `bytes` in a new temporary file in `dir`, synced, made `new` less the
/// umask, with `mode` set before anything is written.
fn write_temp(
    dir: &Path,
    bytes: &[u8],
    new: u32,
    mode: Option<fs::Permissions>,
    owner: Option<&fs::Metadata>,
) -> io::Result<PathBuf> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(new);
    }
    #[cfg(not(unix))]
    let _ = new;
    let (tmp, mut f) = loop {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| io::Error::other(format!("the OS CSPRNG: {e}")))?;
        let tmp = dir.join(format!(".hxd-{:016x}.tmp", u64::from_be_bytes(nonce)));
        match opts.open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(named(&tmp, e)),
        }
    };
    let written = (|| {
        if let Some(old) = owner {
            keep_owner(&f, old)?;
        }
        // Only where it differs: some filesystems let nobody set one.
        if let Some(mode) = mode {
            if bits(&f.metadata()?.permissions()) != bits(&mode) {
                f.set_permissions(mode)?;
            }
        }
        f.write_all(bytes)?;
        f.sync_all()
    })();
    match written {
        Ok(()) => Ok(tmp),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(named(&tmp, e))
        }
    }
}

/// A rename or a link is only durable once its directory is synced.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| named(dir, e))
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

fn named(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug)]
    enum Flavor {
        Create,
        Replace,
    }

    fn write(flavor: Flavor, path: &Path, bytes: &[u8]) -> io::Result<bool> {
        match flavor {
            Flavor::Create => create(path, bytes),
            Flavor::Replace => replace(path, bytes).map(|()| true),
        }
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(unix)]
    fn inode(path: &Path) -> u64 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).unwrap().ino()
    }

    #[cfg(unix)]
    fn chmod(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Owner-only and whole, under the longest name a directory entry
    /// can have, beside a stray another writer left, which is kept.
    #[test]
    fn a_new_file_is_written_whole_and_owner_only() {
        for flavor in [Flavor::Create, Flavor::Replace] {
            for name in ["secret.key".to_string(), "k".repeat(255)] {
                let dir = tempfile::tempdir().unwrap();
                let stray = dir.path().join(".hxd-0123456789abcdef.tmp");
                fs::write(&stray, "half").unwrap();
                #[cfg(unix)]
                chmod(&stray, 0o644);
                let path = dir.path().join(&name);
                assert!(write(flavor, &path, b"seed\n").unwrap(), "{flavor:?}");
                assert_eq!(fs::read(&path).unwrap(), b"seed\n", "{flavor:?}");
                #[cfg(unix)]
                assert_eq!(mode(&path), 0o600, "{flavor:?} {}", name.len());
                assert_eq!(fs::read_to_string(&stray).unwrap(), "half");
                let left = fs::read_dir(dir.path()).unwrap().count();
                assert_eq!(left, 2, "{flavor:?}: nothing beside it but the stray");
            }
        }
    }

    /// A file already there is kept by `create`, mode and all, and
    /// replaced by `replace`, which keeps its mode only while it is the
    /// owner's alone.
    #[cfg(unix)]
    #[test]
    fn a_file_already_there() {
        for (flavor, before, after, content) in [
            (Flavor::Create, 0o644, 0o644, "old"),
            (Flavor::Replace, 0o644, 0o600, "new"),
            (Flavor::Replace, 0o640, 0o600, "new"),
            (Flavor::Replace, 0o400, 0o400, "new"),
            (Flavor::Replace, 0o600, 0o600, "new"),
            (Flavor::Replace, 0o4600, 0o600, "new"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("accounts.toml");
            fs::write(&path, "old").unwrap();
            chmod(&path, before);
            let placed = write(flavor, &path, b"new").unwrap();
            assert_eq!(placed, matches!(flavor, Flavor::Replace), "{flavor:?}");
            assert_eq!(fs::read_to_string(&path).unwrap(), content, "{flavor:?}");
            assert_eq!(mode(&path), after, "{flavor:?} from {before:o}");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
    }

    /// A public file keeps the mode it has, and a new one gets what any
    /// file made here does. One its owner made read-only is refused, not
    /// replaced.
    #[cfg(unix)]
    #[test]
    fn a_public_file_keeps_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain");
        fs::write(&plain, "").unwrap();
        let path = dir.path().join("card.bin");
        replace_public(&path, b"new").unwrap();
        assert_eq!(mode(&path), mode(&plain));
        for before in [0o600, 0o640, 0o644, 0o664] {
            chmod(&path, before);
            let old = inode(&path);
            replace_public(&path, format!("{before:o}").as_bytes()).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), format!("{before:o}"));
            assert_eq!(mode(&path), before);
            assert_ne!(inode(&path), old, "written aside, not in place");
        }
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);

        chmod(&path, 0o444);
        // Root may write to it all the same.
        if OpenOptions::new().write(true).open(&path).is_err() {
            replace_public(&path, b"over").unwrap_err();
            assert_eq!(fs::read_to_string(&path).unwrap(), "664");
        }
    }

    /// A public file shared with a group stays that group's.
    #[cfg(unix)]
    #[test]
    fn a_public_file_keeps_its_group() {
        use std::os::unix::fs::{chown, MetadataExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.bin");
        fs::write(&path, b"old").unwrap();
        let old = fs::metadata(&path).unwrap();
        // Root may give a file to any group, anyone else to one of theirs.
        let groups = std::process::Command::new("id").arg("-G").output().unwrap();
        let groups = String::from_utf8(groups.stdout).unwrap();
        let mut gids = (groups.split_whitespace().map(|g| g.parse().unwrap()))
            .chain((old.uid() == 0).then_some(old.gid() + 1));
        let Some(gid) = gids.find(|g| *g != old.gid()) else {
            eprintln!("skipped: this user is in one group alone");
            return;
        };
        chown(&path, None, Some(gid)).unwrap();
        replace_public(&path, b"card").unwrap();
        let new = fs::metadata(&path).unwrap();
        assert_eq!((new.uid(), new.gid()), (old.uid(), gid));
        assert_ne!(new.ino(), old.ino(), "written in place");
        assert_eq!(fs::read(&path).unwrap(), b"card");
    }

    /// A symlink stays one, and the file it leads to, there yet or not,
    /// is the one written.
    #[cfg(unix)]
    #[test]
    fn a_public_file_is_written_through_its_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let (links, files) = (dir.path().join("links"), dir.path().join("files"));
        fs::create_dir(&links).unwrap();
        fs::create_dir(&files).unwrap();
        let (first, second) = (links.join("first"), links.join("second"));
        std::os::unix::fs::symlink("second", &first).unwrap();
        std::os::unix::fs::symlink("../files/card.bin", &second).unwrap();
        for text in ["made", "replaced"] {
            let old = files.join("card.bin").exists().then(|| inode(&first));
            replace_public(&first, text.as_bytes()).unwrap();
            assert_eq!(fs::read_to_string(files.join("card.bin")).unwrap(), text);
            assert_ne!(Some(inode(&first)), old, "written aside, not in place");
            for link in [&first, &second] {
                assert!(link.symlink_metadata().unwrap().is_symlink());
            }
            assert_eq!(fs::read_dir(&links).unwrap().count(), 2);
            assert_eq!(fs::read_dir(&files).unwrap().count(), 1);
        }
    }

    /// A file its directory lets nobody replace is written in place.
    #[cfg(unix)]
    #[test]
    fn a_public_file_in_a_directory_that_takes_no_other_is_written_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.bin");
        fs::write(&path, "the old card").unwrap();
        let old = inode(&path);
        chmod(dir.path(), 0o500);
        let root = File::create(dir.path().join("probe")).is_ok();
        let wrote = replace_public(&path, b"card");
        chmod(dir.path(), 0o700);
        wrote.unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "card");
        assert!(root || inode(&path) == old);
    }

    /// `/dev/stdout` sent to a file leads to that file, which whoever
    /// opened it goes on writing to.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_public_file_named_by_its_descriptor_is_written_in_place() {
        use std::os::fd::AsRawFd;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("out");
        let mut open = File::create(&path).unwrap();
        for fds in ["/proc/self/fd", "/dev/fd"] {
            let fd = format!("{fds}/{}", open.as_raw_fd());
            replace_public(Path::new(&fd), b"card").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"card", "{fds}");
        }
        open.write_all(b"more").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"more");
    }

    /// A failed directory sync is answered as one that came after the
    /// file was in place only when this call placed it: one that found
    /// a file there placed nothing.
    #[test]
    fn only_a_file_this_call_placed_is_placed() {
        for this_call in [true, false] {
            let err = synced(this_call, Err(io::ErrorKind::PermissionDenied.into())).unwrap_err();
            assert_eq!(placed(&err), this_call, "{err}");
        }
    }

    /// A write that cannot be made leaves what was there and nothing
    /// beside it, by failures an owner's privileges do not get past: a
    /// parent that is a file, and a target that is a directory.
    #[test]
    fn a_failed_write_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), "old").unwrap();
        let err = create(&dir.path().join("file/server.key"), b"new").unwrap_err();
        assert!(err.to_string().contains("/.hxd-"), "{err}");
        assert_eq!(fs::read_to_string(dir.path().join("file")).unwrap(), "old");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("accounts.toml");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("inside"), "old").unwrap();
        replace(&path, b"new").unwrap_err();
        assert_eq!(fs::read_to_string(path.join("inside")).unwrap(), "old");
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        assert_eq!(
            fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temporary file left"
        );
    }
}
