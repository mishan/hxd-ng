//! The accounts at a start (`docs/proposals/account-store.md` §11.1):
//! the first start of a core file imports the accounts directory and the
//! roles file in one commit and renames them aside, or, with no accounts
//! directory, makes the guest; every start serves the accounts from the
//! core file. The identity successors file is imported the same way, in a
//! commit of its own: an earlier build imported the accounts without it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use hxd_auth_file::codec::{self, AccountFile};
use hxd_auth_file::import::{self, Sources};
use hxd_core::account_store::password::{Hasher, HopeSecrets};
use hxd_core::account_store::{AccountStore, MetaKey, StoreTx, TxPart};
use hxd_core::accounts::{self, Accounts};
use hxd_store_sqlite::SqliteStore;
use sha2::{Digest, Sha256};

use crate::Config;

/// Where a test stops a start, as a crash there would.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Never,
    /// The import committed, its sources not yet renamed.
    BeforeRenames,
    /// Before any import: a command's start, which makes a new core and
    /// never imports one (D10), answering that the import is due.
    BeforeImport,
}

/// The accounts `core` holds, imported or made first if it holds none.
pub(crate) fn open(
    config: &Config,
    core: Arc<SqliteStore>,
    stop: Stop,
) -> Result<Accounts, String> {
    let path = crate::store::core_path(config);
    let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    // Before anything is imported or renamed, so a refusal leaves an
    // older build its accounts directory.
    named(config)?;
    let hasher = Arc::new(Hasher::new().map_err(|e| e.to_string())?);
    let (hope, lost) = match config.hope.enabled && config.server.classic {
        true => match crate::hope::open(&config.hope.secret_key, &*core)? {
            crate::hope::Key::Ready(secrets) => (Some(secrets), false),
            crate::hope::Key::Lost => (None, true),
        },
        false => (None, false),
    };
    let meta = core.load().map_err(|e| failed(&e))?.meta;
    let mut record = meta.get(MetaKey::Imported.as_str()).cloned();
    if record.is_none() && !meta.contains_key(MetaKey::Bootstrapped.as_str()) {
        // Imported without their secrets, the passwords would log in
        // over HOPE no more, and nothing seals one but a new password.
        if lost {
            return Err(format!(
                "{}: the HOPE secret key is not usable (the log says why), so the accounts \
                 were not imported and nothing was changed: make it a key readable by this \
                 user alone, or remove it to have one made, and start again",
                config.hope.secret_key.display()
            ));
        }
        let origin = meta.get(crate::store::ORIGIN).map(Vec::as_slice);
        let created = origin == Some(crate::store::CREATED.as_bytes());
        elsewhere(config)?;
        // Refused now, before the accounts are hashed and their sources
        // renamed.
        successors_found(config, &core, stop)?;
        let tx = first(config, &core, created, stop, &hasher, hope.as_ref())?;
        record = tx.parts.iter().find_map(|p| match p {
            TxPart::Meta(MetaKey::Imported, r) => Some(r.clone()),
            _ => None,
        });
        core.commit(&tx).map_err(|e| failed(&e))?;
        if stop == Stop::BeforeRenames {
            return Err("stopped before the renames".into());
        }
    }
    let sources = [&*config.paths.accounts, &*config.roles.file];
    finish(
        &sources,
        record.as_deref().unwrap_or_default(),
        ACCOUNTS_KEPT,
    );
    successors(config, &core, stop)?;
    let reserved = config.system.as_ref().map(|s| s.login.as_str());
    let running = accounts::verify_running();
    let waiting = config.server.logins_in_flight;
    // An account act holds the account and friendship locks across its
    // commit, so it waits seconds for the file's other writers, not the
    // shared connection's minutes (§9).
    let sync = core.synchronous().map_err(|e| failed(&e))?;
    let commits = SqliteStore::open_for_commits(&path, sync, &core).map_err(|e| failed(&e))?;
    Accounts::open(Arc::new(commits), hasher, running, waiting, hope, reserved)
        .map_err(|e| failed(&e))
}

/// Whether the next start has a successors file to import.
pub(crate) fn successors_due(config: &Config) -> Result<bool, String> {
    let core = crate::store::core_path(config);
    let meta = hxd_store_sqlite::peek(&core)
        .map_err(|e| format!("{}: {e}", core.display()))?
        .meta;
    Ok(!meta.contains_key(MetaKey::SuccessorsImported.as_str())
        && successors_file(config).is_some_and(|p| p.symlink_metadata().is_ok()))
}

/// `[identity] successors`, unless rotations are off.
pub(crate) fn successors_file(config: &Config) -> Option<&Path> {
    (config.identity.as_ref())
        .map(|i| i.successors.as_path())
        .filter(|p| !p.as_os_str().is_empty())
}

/// The successors file imported, once, into a core file whose accounts
/// are in, and renamed aside. With `[identity] successors = ""` rotations
/// are off, and nothing is imported. With no file there, nothing is noted
/// either: an earlier build made one only once it had something to keep, so
/// none may be a volume not mounted, whose file a later start imports.
fn successors(config: &Config, core: &SqliteStore, stop: Stop) -> Result<(), String> {
    let Some(path) = successors_file(config) else {
        return Ok(());
    };
    let failed =
        |e: &dyn std::fmt::Display| format!("{}: {e}", crate::store::core_path(config).display());
    let key = MetaKey::SuccessorsImported;
    let meta = core.load().map_err(|e| failed(&e))?.meta;
    let mut record = meta.get(key.as_str()).cloned();
    if record.is_none() {
        let Some((mut parts, report, found)) = successors_found(config, core, stop)? else {
            tracing::info!("no identity successors to import: no {}", path.display());
            return Ok(());
        };
        for f in &report {
            tracing::warn!("import: {f}");
        }
        tracing::info!("importing the identity successors from {}", path.display());
        parts.push(TxPart::Meta(key, found.clone()));
        let expect = Vec::new();
        core.commit(&StoreTx { expect, parts })
            .map_err(|e| successors_refused(&failed(&e)))?;
        if stop == Stop::BeforeRenames {
            return Err("stopped before the renames".into());
        }
        record = Some(found);
    }
    let kept = "ignored, as the identity successors are kept in the core file";
    finish(&[path], &record.unwrap_or_default(), kept);
    Ok(())
}

fn successors_refused(e: &dyn std::fmt::Display) -> String {
    format!("the identity successors were not imported, and their file is as it was:\n{e}")
}

/// The parts that import the successors file as `core` stands, what an
/// operator is told of it, and what is recorded of the file; `None` with
/// no file there.
type SuccessorsFound = Option<(Vec<TxPart>, Vec<import::Finding>, Vec<u8>)>;

fn successors_found(
    config: &Config,
    core: &SqliteStore,
    stop: Stop,
) -> Result<SuccessorsFound, String> {
    let Some(path) = successors_file(config) else {
        return Ok(None);
    };
    successors_elsewhere(config, path)?;
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
        Ok(_) if stop == Stop::BeforeImport => {
            return Err(import_due(&crate::store::core_path(config)))
        }
        Ok(_) => {}
    }
    let source = (digest(path)?, absolute(path)?);
    let snap =
        (core.load()).map_err(|e| format!("{}: {e}", crate::store::core_path(config).display()))?;
    let (parts, report) = import::successors_alone(path, core, &snap, SystemTime::now())
        .map_err(|e| successors_refused(&e))?;
    Ok(Some((parts, report, recorded(&[source])?)))
}

/// What the import records of `sources`, each still as its digest says.
fn recorded(sources: &[(String, PathBuf)]) -> Result<Vec<u8>, String> {
    let mut record = String::new();
    for (want, path) in sources {
        if digest(path)? != *want {
            return Err(format!(
                "{} changed while it was imported, and nothing was changed: start again",
                path.display()
            ));
        }
        record.push_str(&format!("{want}\t{}\n", hex(&path_bytes(path))));
    }
    Ok(record.into_bytes())
}

/// The commit of a core file's first start: the sources imported, or
/// the guest made where there is no accounts directory.
fn first(
    config: &Config,
    core: &SqliteStore,
    created: bool,
    stop: Stop,
    hasher: &Hasher,
    hope: Option<&HopeSecrets>,
) -> Result<StoreTx, String> {
    let dir = &config.paths.accounts;
    let roles = &config.roles.file;
    let core_path = crate::store::core_path(config);
    // Each source as found before it is read, and held to it after, so
    // what is recorded, and renamed aside, is what was imported.
    // A command's start reads no source, so it digests none either.
    let sources: Vec<(String, PathBuf)> = [dir, roles]
        .into_iter()
        .filter(|p| stop != Stop::BeforeImport && p.exists())
        .map(|p| Ok((digest(p)?, absolute(p)?)))
        .collect::<Result<_, String>>()?;
    // Each source's presence is the decision itself, so none that turns
    // up meanwhile is read by a command.
    let due = || Err(import_due(&core_path));
    let mut tx = if dir.exists() {
        if stop == Stop::BeforeImport {
            return due();
        }
        let src = Sources {
            accounts: dir,
            roles: Some(roles),
            successors: None,
            reserved: config.system.as_ref().map(|s| s.login.as_str()),
        };
        let found = import::import(&src, core).map_err(|refused| {
            format!("the accounts were not imported, and nothing was changed:\n{refused}")
        })?;
        for f in &found.report {
            tracing::warn!("import: {f}");
        }
        tracing::info!(
            "importing {} accounts from {}",
            found.accounts.len(),
            dir.display()
        );
        let at = SystemTime::now();
        found.tx(at, hasher, hope).map_err(|e| e.to_string())?
    } else if created {
        // A new install: the guest, as a first run has always made it.
        let guest: AccountFile = toml::from_str(hxd_auth_file::GUEST).map_err(|e| e.to_string())?;
        let mut parts = Vec::new();
        if roles.exists() {
            if stop == Stop::BeforeImport {
                return due();
            }
            let defined = codec::load_roles(roles)?;
            parts.extend(defined.iter().cloned().map(TxPart::PutRole));
        }
        if config.store.guest != Some(false) {
            parts.push(TxPart::CreateAccount(guest.row("guest"), SystemTime::now()));
        }
        parts.push(TxPart::Meta(MetaKey::Bootstrapped, b"1".to_vec()));
        StoreTx {
            expect: Vec::new(),
            parts,
        }
    } else {
        return Err(adopted(config));
    };
    if !sources.is_empty() {
        tx.parts
            .push(TxPart::Meta(MetaKey::Imported, recorded(&sources)?));
    }
    Ok(tx)
}

/// What a command's start on a new install is refused for, decided
/// before it makes anything: what a first start would refuse, so the
/// command says what starting the server would not mend, then a source
/// to import, then files a new install would not find.
pub(crate) fn may_bootstrap(config: &Config) -> Result<(), String> {
    named(config)?;
    elsewhere(config)?;
    if let Some(path) = successors_file(config) {
        successors_elsewhere(config, path)?;
    }
    if sources_present(config) {
        return Err(import_due(&crate::store::core_path(config)));
    }
    match crate::store::Layout::resolve(config)?.created() {
        true => Ok(()),
        false => Err(adopted(config)),
    }
}

/// The answer that the import is due.
pub(crate) fn import_due(core: &Path) -> String {
    format!(
        "{}: start the server once to import them into {}, then run the command again",
        crate::admin::IMPORT_DUE_TEXT,
        core.display()
    )
}

/// A first start on files a new install would not have, with no
/// accounts directory to import.
fn adopted(config: &Config) -> String {
    format!(
        "there is no accounts directory at {} to import, and {} was there before this \
         build: it is not made a new server's. Restore the directory, or point [paths] \
         accounts at it",
        config.paths.accounts.display(),
        crate::store::core_path(config).display()
    )
}

pub(crate) fn named(config: &Config) -> Result<(), String> {
    match config.store.path {
        Some(_) => Ok(()),
        None => Err(format!(
            "the accounts are kept in the core file, so it must be named, or a config that \
             moved it would start a server without them: add\n\n[store]\npath = {:?}\n\nto \
             the config and start again",
            crate::store::core_path(config),
        )),
    }
}

fn elsewhere(config: &Config) -> Result<(), String> {
    let dir = aside(&config.paths.accounts);
    match dir.exists() {
        false => Ok(()),
        true => Err(format!(
            "{} holds no accounts, but {} does: the accounts were imported into another \
             core file, which [store] path should name",
            crate::store::core_path(config).display(),
            dir.display()
        )),
    }
}

/// Refused with an imported successors file beside a core file that has
/// imported none: taken as none to import, or as all there is, every
/// commitment in it would be forgotten. A link counts, whatever it leads
/// to: a volume may not be mounted.
fn successors_elsewhere(config: &Config, path: &Path) -> Result<(), String> {
    let aside = aside(path);
    if aside.symlink_metadata().is_err() {
        return Ok(());
    }
    let (from, to) = (aside.display(), path.display());
    let here = match path.symlink_metadata() {
        Err(_) => format!("rename that file back to {to} to import it here"),
        Ok(_) => format!(
            "to import them here, put the lines of both files in {to}, those of {from} first, \
             and move {from} away: each holds what the other does not"
        ),
    };
    Err(format!(
        "{} has imported no identity successors, but {from} is there: they were imported into \
         another core file, or into this one since it was backed up. Point [store] path at the \
         file that holds them, or {here}",
        crate::store::core_path(config).display(),
    ))
}

/// Whether a source the import reads is there to read.
pub(crate) fn sources_present(config: &Config) -> bool {
    [config.paths.accounts.as_path(), config.roles.file.as_path()]
        .into_iter()
        .any(|p| !p.as_os_str().is_empty() && p.exists())
        || successors_file(config).is_some_and(|p| p.symlink_metadata().is_ok())
}

/// Where an imported source is put aside.
fn aside(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".imported");
    PathBuf::from(name)
}

/// The sources the import recorded renamed aside, where they are still
/// as it read them; any other of `sources` found is ignored, and `kept`
/// said of it.
fn finish(sources: &[&Path], record: &[u8], kept: &str) {
    let record = String::from_utf8_lossy(record);
    let recorded: Vec<(&str, PathBuf)> = (record.lines())
        .filter_map(|l| l.split_once('\t'))
        .filter_map(|(d, p)| Some((d, path_from(unhex(p)?))))
        .collect();
    for (want, path) in &recorded {
        if !path.exists() {
            continue;
        }
        match digest(path) {
            Ok(d) if d == *want => match std::fs::rename(path, aside(path)) {
                Ok(()) => tracing::info!("imported, and renamed to {}", aside(path).display()),
                Err(e) => tracing::error!(
                    "{}: imported, and not renamed: {e}; the store is what the server reads",
                    path.display()
                ),
            },
            _ => ignored(path, kept),
        }
    }
    for path in sources {
        let at = absolute(path).ok();
        if path.exists() && !recorded.iter().any(|(_, p)| Some(p) == at.as_ref()) {
            ignored(path, kept);
        }
    }
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Vec<u8> {
    std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec()
}

#[cfg(unix)]
fn path_from(bytes: Vec<u8>) -> PathBuf {
    <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(bytes).into()
}

#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

#[cfg(not(unix))]
fn path_from(bytes: Vec<u8>) -> PathBuf {
    String::from_utf8_lossy(&bytes).into_owned().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16);
    (text.len() % 2 == 0).then_some(())?;
    (text.as_bytes().chunks(2))
        .map(|p| Some((digit(p[0])? * 16 + digit(p[1])?) as u8))
        .collect()
}

const ACCOUNTS_KEPT: &str = "ignored, as the accounts are kept in the core file; `hxd account \
                             import` is how to load it";

fn ignored(path: &Path, kept: &str) {
    tracing::warn!("{}: {kept}", path.display());
}

/// A source's contents as a hash: a file's bytes, or a directory's
/// entries by name, with each file's bytes.
fn digest(path: &Path) -> Result<String, String> {
    let failed = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut hash = Sha256::new();
    if path.is_dir() {
        let mut entries = (std::fs::read_dir(path).map_err(failed)?)
            .map(|e| e.map(|e| e.path()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(failed)?;
        entries.sort();
        for e in entries {
            let name = e.file_name().unwrap_or_default().as_encoded_bytes();
            hash.update((name.len() as u64).to_be_bytes());
            hash.update(name);
            let bytes = match e.is_file() {
                true => std::fs::read(&e).map_err(failed)?,
                false => Vec::new(),
            };
            hash.update((bytes.len() as u64).to_be_bytes());
            hash.update(bytes);
        }
    } else {
        hash.update(std::fs::read(path).map_err(failed)?);
    }
    Ok(hex(&hash.finalize()))
}
