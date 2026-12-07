//! The key the HOPE secrets are sealed under, in `[hope] secret_key`, and
//! `hxd hope clear` (`docs/proposals/account-store.md` §6.2).
//!
//! The key file and the database's record of its id are kept in step: a
//! start adopts no key file the secrets were not sealed under, and a
//! clear writes the new key beside the old one, then deletes the secrets
//! and records the new key's id in one commit, then renames the new key
//! over the old. Wherever that stops, the next start finds every secret
//! openable by the key it adopts, or none left.

use std::path::{Path, PathBuf};

use hxd_core::account_store::password::{self, HopeKey, HopeSecrets};
use hxd_core::account_store::rows::HOPE_KEY_ID;
use hxd_core::account_store::{AccountStore, StoreTx};

use crate::store::{core_path, lock, Layout};
use crate::Config;

/// The key as a start finds it.
#[derive(Debug)]
pub enum Key {
    Ready(HopeSecrets),
    /// Secrets are sealed under a key no file here holds: HOPE is refused
    /// for every account until `hxd hope clear`.
    Lost,
}

/// Where a clear writes its new key before it is the key.
pub(crate) fn next_of(path: &Path) -> PathBuf {
    let mut next = path.as_os_str().to_owned();
    next.push(".next");
    PathBuf::from(next)
}

/// A key file as a start finds it.
enum Found {
    Key(HopeKey),
    Missing,
    /// There, but not a key, or not to be read: why, naming the file.
    Unreadable(String),
    /// Readable beyond its owner: why, naming the file and its mode.
    Loose(String),
}

fn read(path: &Path) -> Result<Found, String> {
    let meta = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Found::Missing),
        Err(e) => return Ok(Found::Unreadable(format!("{}: {e}", path.display()))),
        Ok(meta) => meta,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Ok(Found::Loose(format!(
                "{} is mode {mode:04o}: readable beyond its owner (chmod 600 it)",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let bytes = match std::fs::read(path) {
        Ok(bytes) => zeroize::Zeroizing::new(bytes),
        Err(e) => return Ok(Found::Unreadable(format!("{}: {e}", path.display()))),
    };
    let key = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| HopeKey::from_hex(text.trim()));
    Ok(match key {
        Some(key) => Found::Key(key),
        None => Found::Unreadable(format!("{}: not a HOPE secret key", path.display())),
    })
}

fn remove(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", path.display()))
        }
        _ => Ok(()),
    }
}

/// `key` written to `path`, owner-only, unless a file is there: then the
/// answer is false.
fn write(path: &Path, key: &HopeKey) -> Result<bool, String> {
    hl_private_file::create(path, key.to_hex().as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// `from` renamed over `to`, which takes the old key's last name away.
fn install(from: &Path, to: &Path) -> Result<(), String> {
    std::fs::rename(from, to).map_err(|e| format!("{}: {e}", to.display()))?;
    let dir = to.parent().filter(|d| !d.as_os_str().is_empty());
    std::fs::File::open(dir.unwrap_or(Path::new(".")))
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", to.display()))
}

fn sealed(store: &dyn AccountStore) -> Result<(Option<Vec<u8>>, usize), String> {
    let snap = store.load().map_err(|e| e.to_string())?;
    let count = snap.accounts.values().filter(|a| a.hope.is_some()).count();
    Ok((snap.meta.get(HOPE_KEY_ID).cloned(), count))
}

/// The key at `path` for the secrets `store` holds, made on first need.
pub fn open(path: &Path, store: &dyn AccountStore) -> Result<Key, String> {
    let (recorded, count) = sealed(store)?;
    let next = next_of(path);
    let lost = |why: &str| {
        tracing::error!("{why}; HOPE logins are refused until it is fixed or `hxd hope clear`");
        Ok(Key::Lost)
    };
    let key = match (read(path)?, recorded) {
        // A key others may have read is no secret's keeper.
        (Found::Loose(why), _) => return lost(&why),
        // Nothing was ever sealed, so the first seal records this key's
        // id; or the key the secrets were sealed under.
        (Found::Key(key), None) => {
            remove(&next)?;
            key
        }
        (Found::Key(key), Some(id)) if key.id() == id => {
            remove(&next)?;
            key
        }
        (Found::Missing, None) => {
            remove(&next)?;
            let key = HopeKey::generate().map_err(|e| e.to_string())?;
            if !write(path, &key)? {
                return Err(format!("{}: written meanwhile", path.display()));
            }
            tracing::info!("generated the HOPE secret key at {}", path.display());
            key
        }
        // Nothing sealed, so nothing needs the key the id names: the key
        // lost, unreadable or replaced after a clear, or a clear stopped
        // after its commit, whose staged key is replaced like any other.
        (found, _) if count == 0 => {
            if let Found::Unreadable(why) = found {
                tracing::warn!("{why}: replaced, as no HOPE secret was sealed under it");
            }
            rotate(path, store, None)?.0
        }
        (Found::Unreadable(why), _) => return lost(&why),
        _ => {
            return lost(&format!(
                "{}: not the key the {count} HOPE secrets were sealed under",
                path.display()
            ))
        }
    };
    HopeSecrets::new(key)
        .map(Key::Ready)
        .map_err(|e| e.to_string())
}

/// Where a test stops [`clear`] short, as a crash there would.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    /// The new key written beside the old.
    Staged,
    /// The secrets deleted and the new key's id recorded.
    Committed,
}

/// A new key in place of the one at `path`, every secret deleted: the
/// new key, and how many accounts had one.
fn rotate(
    path: &Path,
    store: &dyn AccountStore,
    halt: Option<Halt>,
) -> Result<(HopeKey, usize), String> {
    let stop = |at: Halt| match halt == Some(at) {
        true => Err(format!("halted after {at:?}")),
        false => Ok(()),
    };
    let next = next_of(path);
    remove(&next)?;
    let key = HopeKey::generate().map_err(|e| e.to_string())?;
    if !write(&next, &key)? {
        return Err(format!("{}: written meanwhile", next.display()));
    }
    stop(Halt::Staged)?;
    let tx = StoreTx {
        expect: vec![],
        parts: vec![password::clear_all(&key)],
    };
    let cleared = store
        .commit(&tx)
        .map_err(|e| e.to_string())?
        .rows
        .accounts
        .len();
    stop(Halt::Committed)?;
    install(&next, path)?;
    tracing::info!(
        "deleted {cleared} HOPE secrets and replaced the key at {}",
        path.display()
    );
    Ok((key, cleared))
}

/// `hxd hope ...`.
pub fn command(config: &Config, args: &[String]) -> Result<String, String> {
    let (mut yes, mut words) = (false, Vec::new());
    for arg in args {
        match arg.as_str() {
            "--yes" => yes = true,
            other if other.starts_with('-') => return Err(format!("unknown argument {other:?}")),
            other => words.push(other),
        }
    }
    match words[..] {
        ["clear"] => clear(config, |lost| {
            if yes {
                return true;
            }
            eprintln!("{lost}\nType yes to go on:");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "yes"
        }),
        _ => Err("usage: hxd hope clear [--yes]".into()),
    }
}

/// `hxd hope clear`, with the server stopped: every HOPE secret deleted
/// and the key replaced, then the database's log rewound so neither file
/// holds them. `confirm` is asked first, with what is lost.
pub fn clear(config: &Config, confirm: impl FnOnce(&str) -> bool) -> Result<String, String> {
    clear_until(config, confirm, None)
}

#[doc(hidden)]
pub fn clear_until(
    config: &Config,
    confirm: impl FnOnce(&str) -> bool,
    halt: Option<Halt>,
) -> Result<String, String> {
    let held = core_path(config);
    if !held.exists() {
        return Err(format!("{}: no core file yet", held.display()));
    }
    let _lock = lock(&held)?
        .ok_or_else(|| format!("a server is running on {}: stop it first", held.display()))?;
    let layout = Layout::resolve(config)?;
    let core = layout.open_core(false)?;
    let path = &config.hope.secret_key;
    let (_, count) = sealed(&*core)?;
    let lost = format!(
        "This deletes the HOPE secrets of {count} accounts and replaces the key {}: each logs in \
         over HOPE again once its password is next set, and a plain login still works.",
        path.display()
    );
    if !confirm(&lost) {
        return Err("nothing changed".into());
    }
    layout.key_clear_of(path)?;
    let (_, cleared) = rotate(path, &*core, halt)?;
    // Its checkpointer joined, so the rewind below is the file's only one.
    drop(core);
    let rewound = (0..10).any(|i| {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        hxd_store_sqlite::fold_log(&layout.core).is_ok()
    });
    let log = match rewound {
        true => "neither the database nor its log holds them".to_string(),
        false => format!(
            "a reader kept {}'s log from being rewound, and it may hold them until the server \
             next rewinds it",
            layout.core.display()
        ),
    };
    Ok(format!(
        "deleted {cleared} HOPE secrets and replaced the key {}: {log}",
        path.display()
    ))
}

#[cfg(test)]
mod tests;
