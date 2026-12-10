//! `hxd account`: the operator's account administration, against the
//! accounts directory directly, so it works with the server down, or,
//! once a start has imported them, against the core file (`crate::admin`). A
//! running server applies an edit to whoever is logged in as the account
//! on SIGHUP (`Core::reload_accounts`); a new login sees it at once.
//! Commands that set single keys edit the file's own keys, never what
//! its roles give it, so a role's grant is not copied into the file.
//!
//! The operator is above the rule a session is held to: any account may
//! be given anything.

use std::sync::Arc;

use hxd_auth_file::{edit_listed, FileAuth, EVERYONE};
use hxd_core::access::{self, AccessBits};
use hxd_core::account::FIELD_MAX_CHARS;
use hxd_core::account_store::password::Hasher;
use hxd_core::account_store::MetaKey;
use hxd_core::accounts::Accounts;
use hxd_core::{Account, AccountAdmin, AccountDirectory, AccountEdit, AdminError, RoleChange};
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
    let core = crate::store::core_path(config);
    let failed = |e: &dyn std::fmt::Display| format!("{}: {e}", core.display());
    let store = SqliteStore::open_read_only(&core).map_err(|e| failed(&e))?;
    let hasher = Arc::new(Hasher::new().map_err(|e| failed(&e))?);
    let reserved = config.system.as_ref().map(|s| s.login.as_str());
    let accounts = Accounts::open(Arc::new(store), hasher, 1, 0, None, reserved);
    Ok(crate::backends(Arc::new(accounts.map_err(|e| failed(&e))?)))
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

/// Set `key` in `table`, keeping the comment on a value already there.
fn set_key(table: &mut dyn toml_edit::TableLike, key: &str, on: bool) {
    match table.get_mut(key).and_then(|item| item.as_value_mut()) {
        Some(v) => {
            let decor = v.decor().clone();
            *v = on.into();
            *v.decor_mut() = decor;
        }
        None => {
            table.insert(key, toml_edit::value(on));
        }
    }
}

/// Take bit `b` out of the list of numbers at `key`, and the list with it
/// once empty.
fn drop_number(table: &mut dyn toml_edit::TableLike, key: &str, b: u8) {
    let Some(list) = table.get_mut(key).and_then(|item| item.as_array_mut()) else {
        return;
    };
    list.retain(|v| v.as_integer() != Some(b.into()));
    if list.is_empty() {
        table.remove(key);
    }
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

/// `hxd account show <login>`: the account as it resolves, and the keys
/// its own file sets over its roles.
pub fn show(config: &Config, login: &str) -> Result<String, String> {
    let (_, auth, _) = readers(config)?;
    let account = auth.read_account(login).map_err(|e| refused(login, e))?;
    let mut own = auth.own_keys(login).map_err(|e| refused(login, e))?;
    if own.is_empty() {
        own.push("none".into());
    }
    Ok(format!(
        "{}\n  own keys: {}",
        describe(&account),
        own.join(" ")
    ))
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
    if in_store(config)? {
        let op = Op::AccountAdd {
            login: login.into(),
            name,
            like: like.map(Into::into),
            access: access.map(Into::into),
            password: password.read()?,
            bot,
        };
        return crate::admin::request(config, op);
    }
    let auth = backend(config)?;
    let template = like
        .map(|like| auth.document(like).map_err(|e| refused(like, e)))
        .transpose()?;
    let roles: Vec<String> = if bot && auth.roles().get(BOTS).is_some() {
        vec![BOTS.into()]
    } else {
        Vec::new()
    };
    // With no list, a new account follows its roles rather than
    // withholding what they grant.
    let access = access
        .map(parse_access)
        .transpose()?
        .unwrap_or_else(|| auth.roles().granted(&roles));
    let edit = AccountEdit {
        login: login.to_owned(),
        name,
        password: password.read()?,
        access: Some(access),
        bot: bot.then_some(true),
        roles: roles.into_iter().map(RoleChange::Add).collect(),
        ..Default::default()
    };
    let mut account = auth
        .write_account(&edit, &|existing, _| match existing {
            Some(_) => Err(AdminError::Exists),
            None => Ok(()),
        })
        .map_err(|e| refused(login, e))?;
    if let Some(template) = template {
        account = auth
            .edit_account(login, |doc| {
                for key in ["roles", "access"] {
                    if let Some(item) = template.get(key) {
                        doc[key] = item.clone();
                    }
                }
                Ok(())
            })
            .map_err(|e| refused(login, e))?;
    }
    Ok(describe(&account))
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
    if in_store(config)? {
        let (login, password) = (login.into(), password.read()?);
        return crate::admin::request(
            config,
            Op::AccountBot {
                login,
                on,
                password,
            },
        );
    }
    let edit = AccountEdit {
        login: login.to_owned(),
        bot: Some(on),
        password: password.read()?,
        ..Default::default()
    };
    backend(config)?
        .write_account(&edit, &exists)
        .map_err(|e| refused(login, e))?;
    Ok(if on {
        format!("{login} is a bot; a running server ends its sessions when it reloads")
    } else {
        format!("{login} is no longer a bot")
    })
}

/// What an edit of an account that must already exist checks.
fn exists(existing: Option<&Account>, _: &Account) -> Result<(), AdminError> {
    existing.map(|_| ()).ok_or(AdminError::NoSuchAccount)
}

/// `hxd account passwd <login>`.
pub fn passwd(config: &Config, login: &str, password: &Password) -> Result<String, String> {
    let password = password
        .read()?
        .ok_or("say where the password comes from")?;
    if in_store(config)? {
        let login = login.into();
        return crate::admin::request(config, Op::AccountPasswd { login, password });
    }
    let edit = AccountEdit {
        login: login.to_owned(),
        password: Some(password),
        ..Default::default()
    };
    backend(config)?
        .write_account(&edit, &exists)
        .map_err(|e| refused(login, e))?;
    Ok(format!(
        "{login}'s password is changed; sessions already logged in keep going"
    ))
}

/// `hxd account access <login> key=on|off…`: each key set in the file,
/// where `off` withholds what a role grants. Turning off a bit nothing
/// gives the account writes nothing.
pub fn set_access(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    if in_store(config)? {
        let (login, changes) = (login.into(), changes.to_vec());
        return crate::admin::request(config, Op::AccountAccess { login, changes });
    }
    let auth = backend(config)?;
    let changes = changes
        .iter()
        .map(|c| {
            let (key, on) = parse_change(c)?;
            let b = access::named(key).ok_or_else(|| format!("no access key {key:?}"))?;
            Ok((key, b, on))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let account = auth.read_account(login).map_err(|e| refused(login, e))?;
    // What derives away, as a bot's messaging does, is still granted.
    let had = AccessBits::from_raw(account.access.raw() | account.config.access.raw());
    let account = auth
        .edit_account(login, |doc| {
            let table = doc["access"]
                .or_insert(toml_edit::Item::Table(toml_edit::Table::new()))
                .as_table_like_mut()
                .ok_or("access is not a table")?;
            if changes
                .iter()
                .any(|(_, b, _)| *b == access::bit::CHAT_HISTORY)
            {
                if let Some(old) = table.remove("chat_history") {
                    if !table.contains_key("read_chat_history") {
                        table.insert("read_chat_history", old);
                    }
                }
            }
            for (key, b, on) in &changes {
                // A number would outvote the name: `raw_bits` is applied
                // after the named keys, and `raw_deny` after that.
                for list in ["raw_bits", "raw_deny"] {
                    drop_number(table, list, *b);
                }
                if *on || table.contains_key(key) || had.has(*b) {
                    set_key(table, key, *on);
                }
            }
            Ok(())
        })
        .map_err(|e| refused(login, e))?;
    Ok(describe(&account))
}

/// `hxd account roles <login> [+role|-role…]`: with no changes, the roles
/// the account lists.
pub fn set_roles(config: &Config, login: &str, changes: &[String]) -> Result<String, String> {
    if changes.is_empty() {
        let (_, auth, _) = readers(config)?;
        let account = auth.read_account(login).map_err(|e| refused(login, e))?;
        return Ok(describe(&account));
    }
    if in_store(config)? {
        let (login, changes) = (login.into(), changes.to_vec());
        return crate::admin::request(config, Op::AccountRoles { login, changes });
    }
    let auth = backend(config)?;
    let roles = auth.roles();
    let mut edits = Vec::new();
    for change in changes {
        match (change.get(..1), change.get(1..)) {
            (Some("+"), Some(EVERYONE)) => {
                return Err(format!("every account holds {EVERYONE} already"))
            }
            (Some("+"), Some(name)) if roles.get(name).is_none() => {
                return Err(format!("there is no role {name:?}"))
            }
            (Some(sign @ ("+" | "-")), Some(name)) => edits.push((sign == "+", name)),
            _ => return Err(format!("{change:?} is not +role or -role")),
        }
    }
    let account = auth
        .edit_account(login, |doc| {
            edit_listed(doc, |listed| {
                for (add, name) in edits {
                    if !add {
                        listed.retain(|n| n != name);
                    } else if !listed.iter().any(|n| n == name) {
                        listed.push(name.to_owned());
                    }
                }
            });
            Ok(())
        })
        .map_err(|e| refused(login, e))?;
    Ok(describe(&account))
}

/// `hxd account link <login> <fingerprint>`: on the files an account is
/// linked by its identity's client, or by `[identity] fingerprint` in its
/// file.
pub fn link(config: &Config, login: &str, fingerprint: &str) -> Result<String, String> {
    if !in_store(config)? {
        return Err(FILES_LINK.into());
    }
    let (login, fingerprint) = (login.into(), fingerprint.into());
    crate::admin::request(config, Op::AccountLink { login, fingerprint })
}

/// `hxd account unlink <login>`.
pub fn unlink(config: &Config, login: &str) -> Result<String, String> {
    if !in_store(config)? {
        return Err(FILES_LINK.into());
    }
    crate::admin::request(
        config,
        Op::AccountUnlink {
            login: login.into(),
        },
    )
}

const FILES_LINK: &str = "while the accounts are files, an identity is linked by its own \
    client, or by `[identity] fingerprint` in the account's file";

/// The longest account file `hxd account import` takes, the same over
/// the admin socket and directly: one at it fits a socket request even
/// escaped to six bytes a byte, as a control character is in JSON.
pub const MAX_IMPORT_FILE: u64 = 8 * 1024;
const _: () = assert!(6 * MAX_IMPORT_FILE + 4096 <= crate::admin::MAX_REQUEST);

/// `hxd account import <login>.toml [--if-absent]`: one account file of
/// the old layout, named for its login, made an account of the store.
pub fn import(config: &Config, path: &std::path::Path, if_absent: bool) -> Result<String, String> {
    if !in_store(config)? {
        return Err(
            "while the accounts are files, an account file is put in the accounts \
                    directory"
                .into(),
        );
    }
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
    if in_store(config)? {
        return crate::admin::request(
            config,
            Op::AccountRm {
                login: login.into(),
            },
        );
    }
    let auth = backend(config)?;
    // Read first: once the file is gone, nothing says which identity's
    // mail, subscriptions and devices were the account's.
    let account = auth.read_account(login).map_err(|e| refused(login, e))?;
    auth.delete_account(login, &|_| Ok(()))
        .map_err(|e| refused(login, e))?;
    let purge = match account.identity.fingerprint {
        Some(fp) => format!(
            "hxd inbox purge {} --fingerprint {}",
            account.login,
            hl_identity::Fingerprint(fp)
        ),
        None => format!("hxd inbox purge {}", account.login),
    };
    Ok(format!(
        "deleted {}; `{purge}` takes its mail and subscriptions too",
        account.login
    ))
}
