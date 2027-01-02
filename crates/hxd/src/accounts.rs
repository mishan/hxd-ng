//! `hxd account`: the operator's account administration, against the
//! core file (`crate::admin`): over a running server's admin socket, which
//! applies an edit to whoever is logged in as the account at once, or
//! directly with the server down. Until a start has imported an accounts
//! directory, the writes refuse and the readers read the files.
//! Commands that set single keys edit the account's own keys, never what
//! its roles give it, so a role's grant is not copied into the account.
//!
//! The operator is above the rule a session is held to: any account may
//! be given anything.

use std::sync::Arc;

use hl_identity::Fingerprint;
use hxd_auth_file::FileAuth;
use hxd_core::access::{self, AccessBits};
use hxd_core::account::FIELD_MAX_CHARS;
use hxd_core::account_store::password::Hasher;
use hxd_core::account_store::token::DeviceToken;
use hxd_core::account_store::MetaKey;
use hxd_core::accounts::Accounts;
use hxd_core::{Account, AccountDirectory, AdminError};
use hxd_store_sqlite::SqliteStore;

use crate::admin::Op;
use crate::Config;

/// Where a password comes from. Never the command line, where anyone on
/// the machine can read it out of `ps`.
pub enum Password {
    Stdin,
    File(std::path::PathBuf),
    None,
}

impl Password {
    fn read(&self) -> Result<Option<String>, String> {
        let text = match self {
            Password::Stdin => {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                    .map_err(|e| format!("--password-stdin: {e}"))?;
                s
            }
            Password::File(path) => {
                std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?
            }
            Password::None => return Ok(None),
        };
        let password = text.trim_end_matches(['\r', '\n']).to_owned();
        if password.is_empty() {
            return Err("the password is empty".into());
        }
        // A classic login cuts its password there, so a longer one could
        // never be typed on that wire.
        if password.chars().count() > FIELD_MAX_CHARS {
            return Err("a password is at most 31 characters".into());
        }
        Ok(Some(password))
    }
}

/// The accounts as the server reads them, its roles included.
pub(crate) fn backend(config: &Config) -> Result<FileAuth, String> {
    let auth = FileAuth::new(&config.paths.accounts).with_roles(&config.roles.file)?;
    Ok(match config.system.as_ref() {
        Some(system) => auth.reserving(&system.login),
        None => auth,
    })
}

/// Whether a start has made the core file the accounts' home, by an
/// import or a first guest. Until then they are the files, whichever
/// build serves them (`docs/proposals/account-store.md` §12).
pub(crate) fn in_store(config: &Config) -> Result<bool, String> {
    let core = crate::store::core_path(config);
    if !core.exists() {
        return Ok(false);
    }
    let meta = hxd_store_sqlite::peek(&core)
        .map_err(|e| format!("{}: {e}", core.display()))?
        .meta;
    Ok([MetaKey::Imported, MetaKey::Bootstrapped]
        .iter()
        .any(|k| meta.contains_key(k.as_str())))
}

/// The accounts an operator's command reads, where the server serves
/// them from: the files until [`in_store`], the core file after, opened
/// read-only, so a reader beside a running server never writes and never
/// answers from a file restored where the imported ones were.
pub(crate) fn readers(config: &Config) -> Result<crate::Backends, String> {
    if !in_store(config)? {
        return Ok(crate::backends(Arc::new(backend(config)?)));
    }
    Ok(crate::backends(stored(config)?))
}

/// The core file's accounts, opened read-only.
fn stored(config: &Config) -> Result<Arc<Accounts>, String> {
    let core = crate::store::core_path(config);
    let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", core.display());
    let store = SqliteStore::open_read_only(&core).map_err(|e| failed(&e))?;
    let hasher = Arc::new(Hasher::new().map_err(|e| failed(&e))?);
    let reserved = config.system.as_ref().map(|s| s.login.as_str());
    let accounts = Accounts::open(Arc::new(store), hasher, 1, 0, None, reserved);
    Ok(Arc::new(accounts.map_err(|e| failed(&e))?))
}

/// The directory alone, for a reader that needs no roles: on the files,
/// read without the roles file, so a malformed one does not stop it.
pub(crate) fn directory(config: &Config) -> Result<Arc<dyn AccountDirectory>, String> {
    match in_store(config)? {
        true => readers(config).map(|(_, _, directory)| directory),
        false => Ok(Arc::new(FileAuth::new(&config.paths.accounts))),
    }
}

/// `key=on` or `key=off`.
pub(crate) fn parse_change(change: &str) -> Result<(&str, bool), String> {
    change
        .split_once('=')
        .and_then(|(k, v)| match v {
            "on" | "true" | "yes" => Some((k, true)),
            "off" | "false" | "no" => Some((k, false)),
            _ => None,
        })
        .ok_or_else(|| format!("{change:?} is not key=on or key=off"))
}

pub(crate) fn refused(login: &str, e: AdminError) -> String {
    match e {
        AdminError::NoSuchAccount => format!("there is no account {login:?}"),
        AdminError::Exists => format!("{login:?} already exists"),
        AdminError::InvalidLogin => format!(
            "{login:?} is not a login: up to 31 letters, digits and _ - . @, \
             not starting with . or @, not the server's own"
        ),
        e => format!("{login}: {e}"),
    }
}

/// Access from `key,key` names, refusing a name with no bit.
pub(crate) fn parse_access(list: &str) -> Result<AccessBits, String> {
    list.split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .try_fold(AccessBits::empty(), |a, key| {
            access::named(key)
                .map(|b| a.with(b))
                .ok_or_else(|| format!("no access key {key:?}"))
        })
}

pub(crate) fn describe(a: &Account) -> String {
    let (names, raw) = access::names_of(a.access);
    let mut out = format!(
        "{}\n  name: {}\n  password: {}\n",
        a.login,
        a.name,
        if a.has_password { "set" } else { "none" }
    );
    if a.is_bot() {
        out += "  bot: yes\n";
    }
    if let Some(fp) = &a.identity.fingerprint {
        out += &format!("  identity: {}\n", hl_identity::Fingerprint(*fp));
    }
    if !a.roles.is_empty() {
        out += &format!("  roles: {}\n", a.roles.join(" "));
    }
    if let Some(pronouns) = &a.pronouns {
        out += &format!("  pronouns: {pronouns}\n");
    }
    out += &format!("  access: {}", names.join(" "));
    if !raw.is_empty() {
        out += &format!("\n  raw_bits: {raw:?}");
    }
    out
}

/// `hxd account list`.
pub fn list(config: &Config) -> Result<String, String> {
    let all = readers(config)?
        .1
        .list_accounts()
        .map_err(|e| refused("", e))?;
    Ok(all
        .iter()
        .map(|a| {
            format!(
                "{:<20} {:<24} {}{}{}",
                a.login,
                a.name,
                if a.has_password {
                    "password"
                } else {
                    "no password"
                },
                if a.identity.fingerprint.is_some() {
                    ", identity"
                } else {
                    ""
                },
                if a.is_bot() { ", bot" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// `hxd identity rotations`: each rotation on file that has not moved, and
/// why.
pub fn rotations(config: &Config) -> Result<String, String> {
    if crate::import::successors_file(config).is_none() {
        return Ok("rotations are off: [identity] successors names no file".into());
    }
    if !in_store(config)? || crate::import::successors_due(config)? {
        return Err(crate::import::import_due(&crate::store::core_path(config)));
    }
    let lines: Vec<String> = (stored(config)?.unfinished_rotations().into_iter())
        .map(|r| {
            let (from, to) = (Fingerprint(r.from), Fingerprint(r.to));
            let whose = r.login.map(|l| format!(" ({l})")).unwrap_or_default();
            let why = match r.taken_by {
                Some(other) => {
                    format!("waiting: {other} links {to}; it moves once {other} is unlinked")
                }
                None if r.behind => {
                    "waiting: it lands through another rotation that has not moved".into()
                }
                None => "pending: a running server moves it within a minute".into(),
            };
            format!("{from}{whose} -> {to}\n  {why}")
        })
        .collect();
    Ok(match lines.is_empty() {
        true => "no rotation on file is waiting to move".into(),
        false => lines.join("\n"),
    })
}

/// `hxd account show <login>`: the account as it resolves, and the keys
/// its own file sets over its roles.
pub fn show(config: &Config, login: &str) -> Result<String, String> {
    let (_, auth, _) = readers(config)?;
    let account = auth.read_account(login).map_err(|e| refused(login, e))?;
    let mut own = auth.own_keys(login).map_err(|e| refused(login, e))?;
    if own.is_empty() {
        own.push("none".into());
    }
    let mut out = format!("{}\n  own keys: {}", describe(&account), own.join(" "));
    if in_store(config)? {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        for t in stored(config)?.remembered(login, now) {
            out += &format!("\n  remembered on: {}", device(&t, now));
        }
    }
    Ok(out)
}

/// A device an account is remembered on. Its name is its own word for
/// itself, so it is quoted, escapes and all.
fn device(t: &DeviceToken, now: u64) -> String {
    let ago = |at: u64| match now.saturating_sub(at) / (24 * 60 * 60) {
        0 => "today".to_string(),
        1 => "1 day ago".to_string(),
        n => format!("{n} days ago"),
    };
    let name = (t.device.as_ref()).map_or("an unnamed device".into(), |d| format!("{d:?}"));
    let from = t.addr.map_or(String::new(), |a| format!(" from {a}"));
    format!(
        "{name}, last used {}{from}, signed in {}",
        ago(t.used_at),
        ago(t.created_at)
    )
}

/// `hxd account add <login>`: access from `--access`, else the roles
/// and `[access]` keys of the account `--like` names, else what
/// `everyone` gives. A bot is given the role `bots` where there is one.
pub fn add(
    config: &Config,
    login: &str,
    name: Option<String>,
    like: Option<&str>,
    access: Option<&str>,
    password: &Password,
    bot: bool,
) -> Result<String, String> {
    let op = Op::AccountAdd {
        login: login.into(),
        name,
        like: like.map(Into::into),
        access: access.map(Into::into),
        password: password.read()?,
        bot,
    };
    crate::admin::request(config, op)
}

/// The role `hxd account add --bot` gives, if the roles file has it.
pub(crate) const BOTS: &str = "bots";

/// `hxd account bot <login> on|off`. Off, the account is given the
/// password `password` reads, since without one it would open to "".
pub fn set_bot(
    config: &Config,
    login: &str,
    on: bool,
    password: &Password,
) -> Result<String, String> {
    let (login, password) = (login.into(), password.read()?);
    crate::admin::request(
        config,
        Op::AccountBot {
            login,
            on,
            password,
        },
    )
}

/// `hxd account passwd <login>`.
pub fn passwd(config: &Config, login: &str, password: &Password) -> Result<String, String> {
    let password = password
        .read()?
        .ok_or("say where the password comes from")?;
    let login = login.into();
    crate::admin::request(config, Op::AccountPasswd { login, password })
}

/// `hxd account access <login> key=on|off…`: each key set as the
/// account's own, where `off` withholds what a role grants.
pub fn set_access(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    let (login, changes) = (login.into(), changes.to_vec());
    crate::admin::request(config, Op::AccountAccess { login, changes })
}

/// `hxd account extra <login> KEY=on|off…`: the account's own `[extra]`
/// keys, each as named, whatever its roles grant.
pub fn set_extra(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    let (login, changes) = (login.into(), changes.to_vec());
    crate::admin::request(config, Op::AccountExtra { login, changes })
}

/// `hxd account set <login> KEY=VALUE…`: its name or pronouns.
pub fn set(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    let (login, changes) = (login.into(), changes.to_vec());
    crate::admin::request(config, Op::AccountSet { login, changes })
}

/// `hxd account roles <login> [+role|-role…]`: with no changes, the roles
/// the account lists.
pub fn set_roles(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    if changes.is_empty() {
        let (_, auth, _) = readers(config)?;
        let account = auth.read_account(login).map_err(|e| refused(login, e))?;
        return Ok(describe(&account));
    }
    let (login, changes) = (login.into(), changes.to_vec());
    crate::admin::request(config, Op::AccountRoles { login, changes })
}

/// `hxd account link <login> <fingerprint>`.
pub fn link(config: &Config, login: &str, fingerprint: &str) -> Result<String, String> {
    let (login, fingerprint) = (login.into(), fingerprint.into());
    crate::admin::request(config, Op::AccountLink { login, fingerprint })
}

/// `hxd account signout <login>`, or `--all` for no `login`.
pub fn sign_out(config: &Config, login: Option<&str>) -> Result<String, String> {
    let (login, all) = (login.map(Into::into), login.is_none());
    crate::admin::request(config, Op::AccountSignout { login, all })
}

/// `hxd account unlink <login>`.
pub fn unlink(config: &Config, login: &str) -> Result<String, String> {
    crate::admin::request(
        config,
        Op::AccountUnlink {
            login: login.into(),
        },
    )
}

/// The longest account file `hxd account import` takes, the same over
/// the admin socket and directly: one at it fits a socket request even
/// escaped to six bytes a byte, as a control character is in JSON.
pub const MAX_IMPORT_FILE: u64 = 8 * 1024;
const _: () = assert!(6 * MAX_IMPORT_FILE + 4096 <= crate::admin::MAX_REQUEST);

/// `hxd account import <login>.toml [--if-absent]`: one account file of
/// the old layout, named for its login, made an account of the store.
pub fn import(config: &Config, path: &std::path::Path, if_absent: bool) -> Result<String, String> {
    use std::io::Read;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let login = (path.extension().is_some_and(|e| e == "toml"))
        .then(|| path.file_stem()?.to_str())
        .flatten()
        .ok_or_else(|| format!("{name}: not a <login>.toml file"))?;
    let mut file = Vec::new();
    (std::fs::File::open(path))
        .and_then(|f| f.take(MAX_IMPORT_FILE + 1).read_to_end(&mut file))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if file.len() as u64 > MAX_IMPORT_FILE {
        return Err(format!(
            "{name}: longer than {MAX_IMPORT_FILE} bytes, which no account file is"
        ));
    }
    let file = String::from_utf8(file).map_err(|_| format!("{name}: not UTF-8 text"))?;
    let (login, if_absent) = (login.into(), if_absent);
    crate::admin::request(
        config,
        Op::AccountImport {
            login,
            file,
            if_absent,
        },
    )
}

/// `hxd account rm <login>`.
pub fn remove(config: &Config, login: &str) -> Result<String, String> {
    crate::admin::request(
        config,
        Op::AccountRm {
            login: login.into(),
        },
    )
}
