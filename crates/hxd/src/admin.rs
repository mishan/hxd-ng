//! The operator's account and role writes once the accounts are in the
//! core file (`docs/proposals/account-store.md` §12): over the admin
//! socket to the server holding the file, so its sessions are told at
//! once, or directly when no server holds it. Both run [`run`], through
//! the same `Core` acts as a session's, as the operator.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hxd_core::access::bit;
use hxd_core::account::resolve::{Role, Roles};
use hxd_core::admin::WriteMode;
use hxd_core::{AccountEdit, AdminError, Core, LinkOutcome, RoleChange, RoleEdit, UnlinkOutcome};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::accounts::{describe, parse_access, parse_change, refused, BOTS};
use crate::Config;

/// The largest request read: a password and a few names, or an
/// account file ([`crate::accounts::MAX_IMPORT_FILE`]).
pub(crate) const MAX_REQUEST: u64 = 64 * 1024;
/// How long a client has to send its request.
const READ_DEADLINE: Duration = Duration::from_secs(5);
/// Requests served at once; the rest are refused as busy.
const AT_ONCE: usize = 8;
/// How long the command waits for a server that holds the core file to
/// answer, or to let it go.
const WAIT: Duration = Duration::from_secs(10);
/// What a request read as the socket closes is answered: nothing of it
/// was done, so the command waits on, as for a server starting.
const STOPPING: &str = "the server is stopping";
/// The longest answer read: a role's every holder at the longest login,
/// for far more accounts than a server holds, so a write made is never
/// reported as unknown for the length of its answer.
const MAX_ANSWER: usize = 256 << 20;
/// How long the command waits for the answer to a request it sent.
const ANSWER_WAIT: Duration = Duration::from_secs(60);

/// One of the operator's writes, as the command line gave it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum Op {
    #[serde(rename = "account.add")]
    AccountAdd {
        login: String,
        name: Option<String>,
        like: Option<String>,
        access: Option<String>,
        password: Option<String>,
        bot: bool,
    },
    #[serde(rename = "account.passwd")]
    AccountPasswd { login: String, password: String },
    #[serde(rename = "account.access")]
    AccountAccess { login: String, changes: Vec<String> },
    #[serde(rename = "account.bot")]
    AccountBot {
        login: String,
        on: bool,
        password: Option<String>,
    },
    #[serde(rename = "account.roles")]
    AccountRoles { login: String, changes: Vec<String> },
    #[serde(rename = "account.rm")]
    AccountRm { login: String },
    #[serde(rename = "account.link")]
    AccountLink { login: String, fingerprint: String },
    #[serde(rename = "account.unlink")]
    AccountUnlink { login: String },
    /// One account, or `all`: a request naming neither is refused.
    #[serde(rename = "account.signout")]
    AccountSignout {
        login: Option<String>,
        #[serde(default)]
        all: bool,
    },
    /// One account file of the old layout, `<login>.toml`, as its text.
    #[serde(rename = "account.import")]
    AccountImport {
        login: String,
        file: String,
        if_absent: bool,
    },
    #[serde(rename = "role.add")]
    RoleAdd {
        name: String,
        title: Option<String>,
        color: Option<String>,
        position: Option<i64>,
        access: Option<String>,
    },
    #[serde(rename = "role.access")]
    RoleAccess { name: String, changes: Vec<String> },
    #[serde(rename = "role.extra")]
    RoleExtra { name: String, changes: Vec<String> },
    #[serde(rename = "role.rm")]
    RoleRm { name: String },
    #[serde(rename = "account.extra")]
    AccountExtra { login: String, changes: Vec<String> },
    /// `key=value` changes: `name`, `pronouns`.
    #[serde(rename = "account.set")]
    AccountSet { login: String, changes: Vec<String> },
    /// `key=value` changes: `title`, `color`, `position`.
    #[serde(rename = "role.set")]
    RoleSet { name: String, changes: Vec<String> },
}

#[derive(Serialize, Deserialize)]
struct Request {
    v: u32,
    #[serde(flatten)]
    op: Op,
}

/// `op` made as the operator, above every rule a session is held to,
/// answered with what the command prints.
pub fn run(core: &Core, config: &Config, op: &Op) -> Result<String, String> {
    #[cfg(test)]
    if *tests::PANIC_IN_ACT.lock().unwrap() == core as *const Core as usize {
        panic!("an act that panics");
    }
    let admin = core.account_admin().map_err(|e| e.to_string())?;
    let role = |name: &str| {
        (admin.roles().into_iter())
            .find(|r| r.name == name)
            .ok_or_else(|| format!("there is no role {name:?}"))
    };
    let modify = |edit: AccountEdit| {
        let login = edit.login.clone();
        (core.operator_account_write(&edit, WriteMode::Modify)).map_err(|e| refused(&login, e))
    };
    match op {
        Op::AccountAdd {
            login,
            name,
            like,
            access,
            password,
            bot,
        } => {
            let like = (like.as_deref())
                .map(|l| admin.read_account(l).map_err(|e| refused(l, e)))
                .transpose()?;
            let bots = *bot && role(BOTS).is_ok();
            let roles = match &like {
                Some(like) => vec![RoleChange::Set(like.roles.clone())],
                None if bots => vec![RoleChange::Add(BOTS.into())],
                None => Vec::new(),
            };
            let edit = AccountEdit {
                login: login.clone(),
                name: name.clone(),
                password: password.clone(),
                access: match &like {
                    Some(like) => Some(like.access),
                    None => access.as_deref().map(parse_access).transpose()?,
                },
                bot: bot.then_some(true),
                roles,
                ..Default::default()
            };
            core.operator_account_write(&edit, WriteMode::Create)
                .map(|a| describe(&a))
                .map_err(|e| refused(login, e))
        }
        Op::AccountPasswd { login, password } => {
            modify(AccountEdit {
                login: login.clone(),
                password: Some(password.clone()),
                ..Default::default()
            })?;
            Ok(format!(
                "{login}'s password is changed; sessions the old one let in keep going, and \
                 devices it was remembered on are signed out"
            ))
        }
        Op::AccountBot {
            login,
            on,
            password,
        } => {
            modify(AccountEdit {
                login: login.clone(),
                bot: Some(*on),
                password: password.clone(),
                ..Default::default()
            })?;
            Ok(match on {
                true => format!("{login} is a bot"),
                false => format!("{login} is no longer a bot"),
            })
        }
        Op::AccountAccess { login, changes } => {
            let changes = (changes.iter())
                .map(|change| {
                    let (key, on) = parse_change(change)?;
                    let b = hxd_core::access::named(key)
                        .ok_or_else(|| format!("no access key {key:?}"))?;
                    Ok((b, on))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let messaging = changes.iter().any(|(b, _)| *b == bit::MESSAGING);
            let edit = |a: &hxd_core::Account| {
                // A bot's messaging is derived away whatever is asked, so
                // a change to it would be reported and not kept.
                if messaging && a.is_bot() {
                    return Err(AdminError::Backend(format!(
                        "a bot takes no part in messaging; `hxd account bot {login} off` first"
                    )));
                }
                // The account's own keys as stored, but those named here,
                // each the account's own as named: an off is withheld
                // whatever else of the edit, a role or a derivation would
                // give it. Nothing else is recomputed against its roles.
                let own = (a.config.grant, a.config.deny);
                let (grant, deny) = (changes.iter()).fold(own, |(g, d), (b, on)| match on {
                    true => (g.with(*b), d.without(*b)),
                    false => (g.without(*b), d.with(*b)),
                });
                Ok(AccountEdit {
                    login: login.clone(),
                    overrides: Some((grant, deny)),
                    ..Default::default()
                })
            };
            #[cfg(test)]
            tests::before_the_write();
            (core.operator_account_update(login, edit))
                .map(|a| describe(&a))
                .map_err(|e| refused(login, e))
        }
        Op::AccountRoles { login, changes } => {
            let mut edits = Vec::new();
            for change in changes {
                match (change.get(..1), change.get(1..)) {
                    (Some("+"), Some(hxd_auth_file::EVERYONE)) => {
                        return Err(format!(
                            "every account holds {} already",
                            hxd_auth_file::EVERYONE
                        ))
                    }
                    (Some("+"), Some(name)) => edits.push((true, role(name)?.name)),
                    (Some("-"), Some(name)) => edits.push((false, name.to_string())),
                    _ => return Err(format!("{change:?} is not +role or -role")),
                }
            }
            // Taking away a role the account does not list changes
            // nothing, as on the files.
            let edit = |a: &hxd_core::Account| {
                let mut listed = a.roles.clone();
                for (add, name) in &edits {
                    match add {
                        true if !listed.contains(name) => listed.push(name.clone()),
                        true => {}
                        false => listed.retain(|n| n != name),
                    }
                }
                Ok(AccountEdit {
                    login: login.clone(),
                    roles: vec![RoleChange::Set(listed)],
                    ..Default::default()
                })
            };
            #[cfg(test)]
            tests::before_the_write();
            (core.operator_account_update(login, edit))
                .map(|a| describe(&a))
                .map_err(|e| refused(login, e))
        }
        Op::AccountRm { login } => {
            (core.operator_account_delete(login)).map_err(|e| refused(login, e))?;
            Ok(format!(
                "deleted {login}; its mail, subscriptions and devices go with it"
            ))
        }
        // As a client's link and unlink are made, under the same holds,
        // the account's mail following the key.
        Op::AccountLink { login, fingerprint } => {
            // Shared by whoever logs in as it, as a client's link refuses.
            if login.is_empty() || login.eq_ignore_ascii_case("guest") {
                return Err("the guest account is shared, so it links no identity".into());
            }
            let fp = crate::parse_fingerprint(fingerprint)?;
            let shown = hl_identity::Fingerprint(fp);
            match (core.account_link(login, &fp, true)).map_err(|e| linking(login, e))? {
                LinkOutcome::Linked(a) => Ok(format!(
                    "{} is linked to {shown}; its open sessions were ended",
                    a.login
                )),
                LinkOutcome::Already(a) => Ok(format!("{} was linked to {shown} already", a.login)),
                LinkOutcome::Taken(other) => {
                    Err(format!("{shown} is linked to {} already", other.login))
                }
                LinkOutcome::Refused(_) => Err(format!(
                    "{login} may not be linked: it has no password or links another identity; \
                     `hxd account show {login}` says which"
                )),
            }
        }
        Op::AccountImport {
            login,
            file,
            if_absent,
        } => {
            let reserved = config.system.as_ref().map(|s| s.login.as_str());
            import(core, reserved, login, file, *if_absent)
        }
        Op::AccountUnlink { login } => {
            let linked = admin.read_account(login).map_err(|e| refused(login, e))?;
            let fp = (linked.identity.fingerprint).ok_or(format!("{login} links no identity"))?;
            #[cfg(test)]
            tests::before_the_write();
            match (core.account_unlink(&fp, Some(login))).map_err(|e| linking(login, e))? {
                UnlinkOutcome::Unlinked(a) => Ok(format!(
                    "{} no longer links {}; its open sessions were ended",
                    a.login,
                    hl_identity::Fingerprint(fp)
                )),
                UnlinkOutcome::NotLinked => Err(format!("{login} links no identity")),
                UnlinkOutcome::WouldOrphan(_) => Err(format!(
                    "{login} has no password, so nothing would log in to it unlinked: set one \
                     with `hxd account passwd {login}` first"
                )),
            }
        }
        Op::AccountSignout { login, all } => {
            let who = match (login, all) {
                (Some(login), false) => login.as_str(),
                (None, true) => "every account",
                _ => return Err("say which account, or all of them".into()),
            };
            let ended = (core.sign_out_accounts(login.as_deref())).map_err(|e| refused(who, e))?;
            let sessions = match ended {
                1 => "1 session".into(),
                n => format!("{n} sessions"),
            };
            Ok(format!(
                "{who} is signed out: {sessions} ended, and no device is remembered"
            ))
        }
        Op::RoleAdd {
            name,
            title,
            color,
            position,
            access,
        } => {
            let (color, keys) =
                crate::roles::checked_new(name, color.as_deref(), access.as_deref())?;
            let edit = RoleEdit {
                name: name.clone(),
                title: title.clone(),
                color: color.map(Some),
                position: *position,
                access: Some(keys),
                ..Default::default()
            };
            let made = (core.operator_role_write(&edit, true)).map_err(|e| match e {
                AdminError::Exists => format!("there is a role {name:?} already"),
                e => e.to_string(),
            })?;
            Ok(crate::roles::describe_view(admin, &made))
        }
        Op::RoleAccess { name, changes } => {
            let changes = (changes.iter())
                .map(|change| {
                    let (key, on) = parse_change(change)?;
                    let b = hxd_auth_file::named_bit(key)
                        .ok_or_else(|| format!("no access key {key:?}"))?;
                    Ok((b, on))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let edit = |r: &hxd_core::RoleView| {
                let access = (changes.iter()).fold(r.access, |access, (b, on)| match on {
                    true => access.with(*b),
                    false => access.without(*b),
                });
                RoleEdit {
                    name: name.clone(),
                    access: Some(access),
                    ..Default::default()
                }
            };
            #[cfg(test)]
            tests::before_the_write();
            let made = core
                .operator_role_update(name, edit)
                .map_err(role_refused(name))?;
            Ok(crate::roles::describe_view(admin, &made))
        }
        Op::RoleExtra { name, changes } => {
            let changes = (changes.iter())
                .map(|change| {
                    let (key, on) = parse_change(change)?;
                    crate::roles::extra_key(key).map(|()| (key.to_string(), on))
                })
                .collect::<Result<Vec<_>, String>>()?;
            let edit = |r: &hxd_core::RoleView| {
                let mut extra: Vec<String> = r.extra.iter().map(|k| k.to_string()).collect();
                for (key, on) in &changes {
                    extra.retain(|k| k != key);
                    if *on {
                        extra.push(key.clone());
                    }
                }
                RoleEdit {
                    name: name.clone(),
                    extra: Some(extra),
                    ..Default::default()
                }
            };
            let made = core
                .operator_role_update(name, edit)
                .map_err(role_refused(name))?;
            Ok(crate::roles::describe_view(admin, &made))
        }
        Op::AccountExtra { login, changes } => {
            let extra = (changes.iter())
                .map(|change| {
                    let (key, on) = parse_change(change)?;
                    match hxd_core::account::resolve::ACCOUNT_EXTRA_KEYS.contains(&key) {
                        true => Ok((key.to_string(), on)),
                        false => Err(format!("no account [extra] key {key:?}")),
                    }
                })
                .collect::<Result<Vec<_>, String>>()?;
            let account = modify(AccountEdit {
                login: login.clone(),
                extra,
                ..Default::default()
            })?;
            Ok(describe(&account))
        }
        Op::AccountSet { login, changes } => {
            let (mut name, mut pronouns) = (None, None);
            for (key, value) in settings(changes)? {
                match key {
                    "name" => name = Some(value.to_string()),
                    "pronouns" if value.is_empty() || hxd_core::pronouns::valid(value) => {
                        pronouns = Some((!value.is_empty()).then_some(value))
                    }
                    "pronouns" => {
                        return Err(format!(
                            "{value:?} is not pronouns: 1 to {} characters",
                            hxd_core::pronouns::MAX_CHARS
                        ))
                    }
                    _ => return Err(format!("no account setting {key:?}: name or pronouns")),
                }
            }
            // Two writes: one at a time, so a refused one changes nothing.
            if name.is_some() && pronouns.is_some() {
                return Err("set the name and the pronouns one at a time".into());
            }
            if name.is_some() {
                modify(AccountEdit {
                    login: login.clone(),
                    name,
                    ..Default::default()
                })?;
            }
            if let Some(pronouns) = pronouns {
                (core.operator_pronouns(login, pronouns)).map_err(|e| refused(login, e))?;
            }
            let account = admin.read_account(login).map_err(|e| refused(login, e))?;
            Ok(describe(&account))
        }
        Op::RoleSet { name, changes } => {
            let mut edit = RoleEdit {
                name: name.clone(),
                ..Default::default()
            };
            for (key, value) in settings(changes)? {
                match key {
                    "title" => edit.title = Some(value.to_string()),
                    "color" if value.is_empty() => edit.color = Some(None),
                    "color" => edit.color = Some(Some(crate::roles::parse_color(value)?)),
                    "position" => {
                        let n = value
                            .parse()
                            .map_err(|_| format!("{value:?} is not a number"))?;
                        edit.position = Some(n)
                    }
                    _ => return Err(format!("no role setting {key:?}: title, color or position")),
                }
            }
            let made = core
                .operator_role_update(name, |_| edit.clone())
                .map_err(role_refused(name))?;
            Ok(crate::roles::describe_view(admin, &made))
        }
        Op::RoleRm { name } => {
            crate::roles::removable(config, name)?;
            role(name)?;
            core.operator_role_delete(name).map_err(|e| e.to_string())?;
            Ok(format!("deleted role {name}; no account lists it any more"))
        }
    }
}

/// `key=value` changes, each refused whole unless every one parses.
fn settings(changes: &[String]) -> Result<Vec<(&str, &str)>, String> {
    (changes.iter())
        .map(|c| (c.split_once('=')).ok_or_else(|| format!("{c:?} is not key=value")))
        .collect()
}

fn linking(login: &str, e: hxd_core::AuthError) -> String {
    match e {
        hxd_core::AuthError::NoSuchAccount => format!("there is no account {login:?}"),
        e => format!("{login}: {e}"),
    }
}

fn role_refused(name: &str) -> impl Fn(AdminError) -> String + '_ {
    move |e| match e {
        AdminError::NoSuchRole => format!("there is no role {name:?}"),
        e => e.to_string(),
    }
}

/// Where the admin socket is, `None` where `[store] admin_socket = ""`
/// turns it off.
fn socket_path(config: &Config) -> Option<PathBuf> {
    match &config.store.admin_socket {
        Some(p) if p.as_os_str().is_empty() => None,
        Some(p) => Some(p.clone()),
        None => {
            let mut dir = crate::store::core_path(config).into_os_string();
            dir.push(".admin");
            Some(PathBuf::from(dir).join("sock"))
        }
    }
}

/// The directory the socket is in: `.` for a bare file name.
fn socket_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// May a connection from `peer` use the socket: this server's user, or
/// root.
fn allowed(peer: u32, own: u32) -> bool {
    peer == own || peer == 0
}

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The acts the socket has begun and not finished, and whether it has
/// closed to new ones.
#[derive(Default)]
struct Acts {
    state: std::sync::Mutex<(bool, usize)>,
    done: std::sync::Condvar,
}

/// One act begun, ended when dropped: by its closure returning, by a
/// panic in it, or by the closure being dropped unrun at shutdown.
struct Act(Arc<Acts>);

impl Drop for Act {
    fn drop(&mut self) {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner()).1 -= 1;
        self.0.done.notify_all();
    }
}

impl Acts {
    /// An act begun, `None` once closed.
    fn begin(self: &Arc<Self>) -> Option<Act> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (!s.0).then(|| {
            s.1 += 1;
            Act(self.clone())
        })
    }

    /// Begin no more, and wait for those begun: they run on the blocking
    /// pool, so this waits on no task of the runtime.
    fn close(&self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.0 = true;
        while s.1 > 0 {
            s = self.done.wait(s).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// The core file's lock, held by a running server, and the admin socket
/// beside it where one could be made. Dropped, the socket stops taking
/// requests and every act it began finishes before its file goes and,
/// last, the lock: a command finding no socket cannot write directly
/// while one of its acts is still under way.
pub struct AdminSocket {
    listening: Option<(PathBuf, tokio::task::JoinHandle<()>)>,
    acts: Arc<Acts>,
    _lock: std::fs::File,
}

impl AdminSocket {
    pub fn is_listening(&self) -> bool {
        self.listening.is_some()
    }

    /// The acts begun and not yet finished, for a test to wait on.
    #[doc(hidden)]
    pub fn acts_under_way(&self) -> usize {
        self.acts.state.lock().unwrap_or_else(|e| e.into_inner()).1
    }
}

impl Drop for AdminSocket {
    fn drop(&mut self) {
        if let Some((path, task)) = &self.listening {
            task.abort();
            self.acts.close();
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Listen for the operator's writes, holding `lock` for as long as the
/// socket lives. Not listening where the socket is off, or cannot be
/// made, which is logged: an upgrade is not failed for a default path
/// the platform cannot hold, and the command says why it finds no
/// socket.
pub fn listen(config: Arc<Config>, core: Arc<Core>, lock: std::fs::File) -> AdminSocket {
    let acts = Arc::new(Acts::default());
    // A greeting naming no core file would have every command refuse it
    // for the server's life, so there is no socket instead.
    let id = core_id(&config).ok_or("the core file's core_id is not readable");
    let made = |path: &Path| {
        let id = id.clone()?.to_string();
        Ok::<_, String>((bind(path)?, id))
    };
    let listening = socket_path(&config).and_then(|path| match made(&path) {
        Ok((listener, id)) => {
            let greeting = Arc::new(greeting(Some(id)));
            let task = tokio::spawn(accept(listener, config, core, acts.clone(), greeting));
            Some((path, task))
        }
        Err(e) => {
            tracing::error!("admin socket {}: {e}; running without it", path.display());
            None
        }
    });
    AdminSocket {
        listening,
        acts,
        _lock: lock,
    }
}

/// Bind inside a directory only this user may enter, made so rather than
/// by a umask, which a threaded process cannot change safely; one found
/// that others may enter is refused, not changed. A socket left there by
/// a server that has gone is removed first; one that answers is not.
fn bind(path: &Path) -> Result<UnixListener, String> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
    let dir = socket_dir(path);
    match std::fs::metadata(dir) {
        Ok(m) if !m.is_dir() || m.uid() != own_uid() => {
            return Err(format!(
                "{} is not a directory of this user's",
                dir.display()
            ))
        }
        Ok(m) if m.mode() & 0o077 != 0 => {
            return Err(format!(
                "{} may be entered by other users (mode {:o}): make it 0700, or remove it to \
                 have it made",
                dir.display(),
                m.mode() & 0o777
            ))
        }
        Ok(_) => {}
        Err(_) => std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?,
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) if std::os::unix::net::UnixStream::connect(path).is_ok() => {
            return Err("another server answers there".into())
        }
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| e.to_string())?
        }
        Ok(_) => return Err("something other than a socket is there".into()),
        Err(_) => {}
    }
    UnixListener::bind(path).map_err(|e| e.to_string())
}

/// The core file's `core_id`, by which a command tells the server of its
/// core file from another's at the same socket path.
fn core_id(config: &Config) -> Option<String> {
    let peek = hxd_store_sqlite::peek(&crate::store::core_path(config)).ok()?;
    peek.meta.get(crate::store::CORE_ID).cloned()
}

/// What the server says first on every connection, before it reads.
fn greeting(core_id: Option<String>) -> Vec<u8> {
    let mut line = serde_json::to_vec(&serde_json::json!({ "core_id": core_id }))
        .expect("a string serializes");
    line.push(b'\n');
    line
}

async fn accept(
    listener: UnixListener,
    config: Arc<Config>,
    core: Arc<Core>,
    acts: Arc<Acts>,
    greeting: Arc<Vec<u8>>,
) {
    let room = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Anyone else is closed unanswered.
        if !stream
            .peer_cred()
            .is_ok_and(|c| allowed(c.uid(), own_uid()))
        {
            continue;
        }
        let (config, core, acts) = (config.clone(), core.clone(), acts.clone());
        let place = room.clone().try_acquire_owned();
        let greeting = greeting.clone();
        tokio::spawn(async move {
            // A client gone already may have left its request whole,
            // which is made all the same.
            let mut stream = stream;
            let _ = stream.write_all(&greeting).await;
            let answer = match place {
                Ok(_place) => serve(stream, config, core, acts).await,
                Err(_) => refuse_busy(stream).await,
            };
            if let Err(e) = answer {
                tracing::debug!("admin socket: {e}");
            }
        });
    }
}

/// Read one request whole before acting on it, so a slow client holds no
/// lock, and carry it through whether or not the client stays.
async fn serve(
    stream: UnixStream,
    config: Arc<Config>,
    core: Arc<Core>,
    acts: Arc<Acts>,
) -> std::io::Result<()> {
    let (mut read, write) = stream.into_split();
    let (got, line) = read_request(&mut read).await;
    let answered = match got {
        Ok(Ok(n)) if line.ends_with(b"\n") && n as u64 <= MAX_REQUEST => {
            match serde_json::from_slice::<Request>(&line) {
                Ok(Request { v: 1, op }) => match acts.begin() {
                    Some(act) => tokio::task::spawn_blocking(move || {
                        let _act = act;
                        run(&core, &config, &op)
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("the act failed: {e}"))),
                    None => Err(STOPPING.into()),
                },
                Ok(_) => Err("a request of another version".into()),
                Err(_) => Err("not a request".into()),
            }
        }
        Ok(Ok(_)) => Err("a request is one line, and short".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("no request in time".into()),
    };
    answer(write, answered).await
}

/// The request on `read`: one line, at most [`MAX_REQUEST`] bytes, in
/// [`READ_DEADLINE`].
async fn read_request(
    read: &mut tokio::net::unix::OwnedReadHalf,
) -> (
    Result<std::io::Result<usize>, tokio::time::error::Elapsed>,
    Vec<u8>,
) {
    let mut line = Vec::new();
    let mut read = tokio::io::BufReader::new(read.take(MAX_REQUEST + 1));
    let got = tokio::time::timeout(READ_DEADLINE, read.read_until(b'\n', &mut line)).await;
    (got, line)
}

/// Refuse a request past [`AT_ONCE`], read first, so the client is not
/// cut off before it reads why.
async fn refuse_busy(stream: UnixStream) -> std::io::Result<()> {
    let (mut read, write) = stream.into_split();
    let _ = read_request(&mut read).await;
    answer(write, Err("busy: too many admin requests at once".into())).await
}

async fn answer(
    mut stream: impl tokio::io::AsyncWrite + Unpin,
    answered: Result<String, String>,
) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(&match answered {
        Ok(text) => serde_json::json!({"ok": true, "result": text}),
        Err(message) if message == STOPPING => {
            serde_json::json!({"ok": false, "error": {"kind": "stopping", "message": message}})
        }
        Err(message) => serde_json::json!({"ok": false, "error": {"message": message}}),
    })?;
    line.push(b'\n');
    stream.write_all(&line).await
}

/// What asking the socket came to.
enum Asked {
    Answered(Result<String, String>),
    /// Nothing listening.
    Nobody,
    /// Something listens that may not be the server: nothing was sent.
    Untrusted(String),
    /// The request may have been made, its answer lost.
    Lost(String),
}

/// Whether what listens at `path` is a server the request, passwords and
/// all, may go to: in a directory only `trusted` users own and no one
/// else may enter, and run by one of them.
/// Whether the socket's directory is one only `trusted` users own and no
/// one else may enter; checked before connecting, so only a trusted
/// server can keep the command waiting at connect.
fn vouch_dir(path: &Path, trusted: &[u32]) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let dir = socket_dir(path);
    let Ok(m) = std::fs::metadata(dir) else {
        return Ok(());
    };
    match trusted.contains(&m.uid()) && m.mode() & 0o077 == 0 {
        true => Ok(()),
        false => Err(format!(
            "{} is not a directory only the server's user may enter (owner {}, mode {:o})",
            dir.display(),
            m.uid(),
            m.mode() & 0o777
        )),
    }
}

/// The user serving the other end of `stream`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &std::os::unix::net::UnixStream) -> Result<u32, String> {
    let peer = rustix::net::sockopt::socket_peercred(stream).map_err(|e| e.to_string())?;
    Ok(peer.uid.as_raw())
}

/// Where the server's user cannot be read, nothing is sent to it.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid(_: &std::os::unix::net::UnixStream) -> Result<u32, String> {
    Err(
        "this platform's peer credentials are not read; stop the server to make the change \
         directly"
            .into(),
    )
}

/// Why no line was read: the connection closed or was reset before any
/// byte came, or anything else.
enum Cut {
    Closed,
    Other,
}

/// One line from `stream` by `deadline`, at most `max` bytes.
fn read_line_by(
    stream: &mut std::os::unix::net::UnixStream,
    deadline: Instant,
    max: usize,
) -> Result<Vec<u8>, Cut> {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset};
    let mut line = Vec::new();
    let mut chunk = [0u8; 8192];
    // The server sends nothing past a line until it is answered, so a
    // chunk takes nothing that belongs to the next.
    while !line.contains(&b'\n') && line.len() < max {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Cut::Other)?;
        (stream.set_read_timeout(Some(left.max(Duration::from_millis(1)))))
            .map_err(|_| Cut::Other)?;
        match stream.read(&mut chunk) {
            Ok(n) if n > 0 => line.extend_from_slice(&chunk[..n]),
            Ok(_) if line.is_empty() => return Err(Cut::Closed),
            Err(e)
                if line.is_empty() && matches!(e.kind(), ConnectionReset | ConnectionAborted) =>
            {
                return Err(Cut::Closed)
            }
            _ => return Err(Cut::Other),
        }
    }
    match line.iter().position(|&b| b == b'\n') {
        Some(end) => Ok(line[..=end].to_vec()),
        None => Err(Cut::Other),
    }
}

fn ask(path: &Path, op: &Op, trusted: &[u32], core_id: Option<&str>) -> Asked {
    if let Err(why) = vouch_dir(path, trusted) {
        return Asked::Untrusted(why);
    }
    let mut stream = match std::os::unix::net::UnixStream::connect(path) {
        Ok(stream) => stream,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Asked::Untrusted(format!(
                "{}: permission denied; run as the server's user or root",
                path.display()
            ))
        }
        Err(_) => return Asked::Nobody,
    };
    match peer_uid(&stream) {
        Ok(uid) if trusted.contains(&uid) => {}
        Ok(_) => return Asked::Untrusted(format!("{} is served by another user", path.display())),
        Err(why) => return Asked::Untrusted(why),
    }
    // One deadline for the whole exchange once connected.
    let deadline = Instant::now() + ANSWER_WAIT;
    // A connection still queued as its server stopped is closed before
    // it is greeted: nothing was sent, so it is waited out as no server.
    let greeted = match read_line_by(&mut stream, deadline, 1024) {
        Ok(line) => serde_json::from_slice::<serde_json::Value>(&line).ok(),
        Err(Cut::Closed) => return Asked::Nobody,
        Err(Cut::Other) => None,
    };
    let Some(greeted) = greeted else {
        return Asked::Untrusted(format!("{} did not greet as a server", path.display()));
    };
    if core_id.is_none() || greeted["core_id"].as_str() != core_id {
        return Asked::Untrusted(format!(
            "{} is the socket of a server of another core file",
            path.display()
        ));
    }
    let mut request = match serde_json::to_vec(&Request {
        v: 1,
        op: op.clone(),
    }) {
        Ok(r) => r,
        Err(e) => return Asked::Answered(Err(e.to_string())),
    };
    request.push(b'\n');
    // The deadline holds across every write: a socket's timeout is each
    // write's.
    let mut rest = &request[..];
    while !rest.is_empty() {
        let sent = rest.len() < request.len();
        let set = (deadline.checked_duration_since(Instant::now()))
            .ok_or_else(|| "no time left to send".to_string())
            .and_then(|left| {
                let left = Some(left.max(Duration::from_millis(1)));
                stream.set_write_timeout(left).map_err(|e| e.to_string())
            });
        match (set, sent) {
            (Err(e), false) => return Asked::Untrusted(e),
            (Err(e), true) => return Asked::Lost(e),
            _ => {}
        }
        match stream.write(rest) {
            Ok(0) => return Asked::Lost("the server stopped reading".into()),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Asked::Lost(e.to_string()),
        }
    }
    let answer = (read_line_by(&mut stream, deadline, MAX_ANSWER).ok())
        .and_then(|l| serde_json::from_slice::<serde_json::Value>(&l).ok());
    let Some(answer) = answer else {
        return Asked::Lost("sent, but no answer came".into());
    };
    if answer["error"]["kind"] == "stopping" {
        return Asked::Nobody;
    }
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    Asked::Answered(match answer["ok"].as_bool() {
        Some(true) => Ok(text(&answer["result"])),
        _ => Err(text(&answer["error"]["message"])),
    })
}

/// Make `op` where the accounts are: through the server holding the core
/// file, or directly with its lock once no server holds it. Never
/// directly while one does.
pub fn request(config: &Config, op: Op) -> Result<String, String> {
    use std::os::unix::fs::MetadataExt;
    let core = crate::store::core_path(config);
    let socket = socket_path(config);
    let deadline = Instant::now() + WAIT;
    loop {
        // No core is made but by [`init`]: a command run where the config's
        // relative paths name no server's would otherwise make one there,
        // and the server would never see the change. One that finds the
        // core being made waits for it as for a server starting.
        if !core.exists() {
            #[cfg(test)]
            tests::before_the_bootstrap();
            if let Some(refused) = bootstrap_refused(config, &core) {
                return Err(refused);
            }
            if crate::store::lock(&core)?.is_some() && !core.exists() {
                return Err(no_core(&core));
            }
        } else {
            // This user, root, and the user the core file belongs to,
            // which a server run as its own user makes its directory and
            // socket as.
            let owner = std::fs::metadata(&core).map_err(|e| format!("{}: {e}", core.display()))?;
            let trusted = [own_uid(), 0, owner.uid()];
            let core_id = core_id(config);
            match (socket.as_deref()).map(|p| ask(p, &op, &trusted, core_id.as_deref())) {
                Some(Asked::Answered(answer)) => return answer,
                Some(Asked::Untrusted(why)) => return Err(format!("{why}: nothing was sent")),
                Some(Asked::Lost(why)) => {
                    return Err(format!(
                        "{why}: the change may or may not have been made; check with `hxd \
                         account show` or `hxd role show` before trying again"
                    ))
                }
                Some(Asked::Nobody) | None => {}
            }
            if let Some(lock) = crate::store::lock(&core)? {
                return direct(config, &op, lock);
            }
        }
        if Instant::now() >= deadline {
            return Err(match &socket {
                Some(p) if p.exists() => format!(
                    "a server holds {} but does not answer at {}: it is starting or stopping; \
                     try again",
                    core.display(),
                    p.display()
                ),
                Some(p) => format!(
                    "a server holds {} and has no admin socket at {}: it is starting, or could \
                     not make one, which its log says",
                    core.display(),
                    p.display()
                ),
                None => format!(
                    "a server holds {} and [store] admin_socket is off: stop it to make this \
                     change",
                    core.display()
                ),
            });
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `account.import`: one account file's text made the account `login`.
pub(crate) fn import(
    core: &Core,
    reserved: Option<&str>,
    login: &str,
    file: &str,
    if_absent: bool,
) -> Result<String, String> {
    let admin = core.account_admin().map_err(|e| e.to_string())?;
    let roles: Roles = admin.roles().iter().map(|r| Role::empty(&r.name)).collect();
    let (found, report) = hxd_auth_file::import::one(login, file, &roles, reserved)
        .map_err(|refused| format!("{login} was not imported:\n{refused}"))?;
    let left = || format!("{login} has an account already; left as it is");
    // Before the hash, which an account left as it is never needs;
    // the commit asks again.
    if if_absent && admin.read_account(login).is_ok() {
        return Ok(left());
    }
    let prepared = admin
        .prepare_import(found.row.clone(), found.password(), found.fingerprint)
        .map_err(|e| refused(login, e))?;
    #[cfg(test)]
    tests::before_the_write();
    let made =
        (core.operator_account_import(prepared, if_absent)).map_err(|e| refused(login, e))?;
    // A role deleted since the file was checked is dropped at the
    // commit.
    let listed = &found.row.roles;
    let gone = (made.iter()).flat_map(|a| listed.iter().filter(move |r| !a.roles.contains(*r)));
    let report = (report.iter().map(|f| format!("\n  {f}")))
        .chain(gone.map(|r| format!("\n  {login}.toml: no role {r:?} dropped")))
        .collect::<String>();
    Ok(match made {
        Some(a) => format!("imported {}{report}", describe(&a)),
        None => left(),
    })
}

/// Why a command may not make a new core, unless another has made one
/// since the command looked, which the command then uses: a layout read
/// after the core appeared names its own origin, not a new install's.
fn bootstrap_refused(config: &Config, core: &Path) -> Option<String> {
    crate::import::may_bootstrap(config)
        .err()
        .filter(|_| !core.exists())
}

/// Make a new install's core, as its first start would but importing
/// nothing, where there is none: what `--init` asks before a command.
/// One being made under another's lock is left to it.
pub fn init(config: &Config) -> Result<(), String> {
    let core = crate::store::core_path(config);
    if core.exists() {
        return Ok(());
    }
    if let Some(refused) = bootstrap_refused(config, &core) {
        return Err(refused);
    }
    if let Some(lock) = crate::store::lock(&core)?.filter(|_| !core.exists()) {
        drop(crate::start_accounts(
            config,
            crate::import::Stop::BeforeImport,
        )?);
        drop(lock);
    }
    Ok(())
}

fn no_core(core: &Path) -> String {
    let shown = std::path::absolute(core).unwrap_or_else(|_| core.to_owned());
    format!(
        "there is no core file at {}: start the server once to make it, or pass --init to \
         make a new one there",
        shown.display()
    )
}

/// The exit status of a command that finds the import due, so a script
/// can tell "start the server first" from a failure: `EX_TEMPFAIL`.
pub const IMPORT_DUE: i32 = 75;

/// How the answer that the import is due begins.
pub const IMPORT_DUE_TEXT: &str = "the files of an earlier build are not imported yet";

/// `op` made on the core file with no server, holding `_lock`: checked
/// read-only first, so a file an older server may still run on is
/// refused before anything migrates it.
fn direct(config: &Config, op: &Op, _lock: std::fs::File) -> Result<String, String> {
    let path = crate::store::core_path(config);
    let peek = hxd_store_sqlite::peek(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    // A command never imports: an older server may still serve the
    // files (D10).
    if !crate::accounts::in_store(config)? {
        return Err(crate::import::import_due(&path));
    }
    if peek.version < hxd_store_sqlite::SCHEMA_VERSION {
        return Err(format!(
            "{} is at schema {}, older than this hxd's: start this hxd's server on it once, \
             then run the command again",
            path.display(),
            peek.version
        ));
    }
    crate::store::check_command(config)?;
    let store = crate::store::Layout::resolve(config)?.open_core(false)?;
    let accounts = Arc::new(crate::import::open(
        config,
        store.clone(),
        crate::import::Stop::BeforeImport,
    )?);
    let core = Core::new().with_admin(accounts.clone());
    let core = match &config.inbox {
        Some(inbox) => core
            .with_inbox(store.clone(), accounts, inbox.policy())
            .with_relationships(store),
        None => core,
    };
    run(&core, config, op)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use hxd_core::access::bit;
    use hxd_core::{AccountEdit, Core, RoleChange, RoleEdit};

    use super::{run, Op};

    /// A command that finds a core made after it looked for one uses it:
    /// the layout it reads then is no longer a new install's, which would
    /// otherwise refuse it.
    #[test]
    fn a_core_made_meanwhile_is_used_not_refused() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let text = format!(
            "[paths]\naccounts = {:?}\n[roles]\nfile = {:?}\n[hope]\nsecret_key = {:?}\n\
             [store]\npath = {:?}\n",
            d.join("accounts"),
            d.join("roles.toml"),
            d.join("hope.key"),
            d.join("core.db"),
        );
        let config: crate::Config = toml::from_str(&text).unwrap();
        let another: crate::Config = toml::from_str(&text).unwrap();
        *BEFORE_THE_BOOTSTRAP.lock().unwrap() = Some(Box::new(move || {
            drop(crate::start_accounts(&another, crate::import::Stop::Never).unwrap())
        }));
        let op = Op::AccountAdd {
            login: "op".into(),
            name: None,
            like: None,
            access: None,
            password: None,
            bot: false,
        };
        super::request(&config, op).unwrap();
    }

    static BEFORE_THE_BOOTSTRAP: Mutex<Option<Hook>> = Mutex::new(None);

    /// What a test runs once a command has found no core, before it asks
    /// whether it may make one.
    pub(super) fn before_the_bootstrap() {
        let hook = BEFORE_THE_BOOTSTRAP.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// The core, by its address, whose acts panic: one test's alone.
    pub(super) static PANIC_IN_ACT: Mutex<usize> = Mutex::new(0);

    type Hook = Box<dyn FnOnce() + Send>;
    thread_local! {
        // The thread's own, so tests running `run` at once take only
        // their own hooks.
        static BEFORE_THE_WRITE: std::cell::RefCell<Option<Hook>> =
            const { std::cell::RefCell::new(None) };
    }

    /// What a test runs after a change is parsed and before it is made.
    pub(super) fn before_the_write() {
        if let Some(hook) = BEFORE_THE_WRITE.take() {
            hook();
        }
    }

    /// Another writer's change, made after `run` has parsed its own and
    /// before it makes it.
    fn meanwhile(write: impl FnOnce() + Send + 'static) {
        BEFORE_THE_WRITE.set(Some(Box::new(write)));
    }

    /// A role the file lists that is deleted while the password hashes
    /// is dropped and reported, as one the store never had is, rather
    /// than refusing the whole import.
    #[test]
    fn an_import_drops_a_role_deleted_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = dir.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        let roles = dir.path().join("roles.toml");
        std::fs::write(&roles, "[role.crew]\n[role.staff]\n").unwrap();
        let store = crate::accounts_on_store(dir.path(), &accounts, Some(&roles)).unwrap();
        let core = Arc::new(Core::new().with_admin(store));
        let other = core.clone();
        meanwhile(move || other.operator_role_delete("staff").unwrap());
        let op = Op::AccountImport {
            login: "ivy".into(),
            file: "password = \"pw\"\nroles = [\"crew\", \"staff\"]\n".into(),
            if_absent: false,
        };
        let said = run(&core, &crate::Config::default(), &op).unwrap();
        assert!(
            said.contains("ivy.toml: no role \"staff\" dropped"),
            "{said}"
        );
        let ivy = core.account_admin().unwrap().read_account("ivy").unwrap();
        assert_eq!(ivy.roles, ["crew"]);
    }

    /// An unlink clears the link of the account it names alone: a key
    /// another account has linked meanwhile stays that one's.
    #[test]
    fn an_unlink_leaves_a_key_moved_meanwhile_to_another_account() {
        const K: [u8; 32] = [7; 32];
        let dir = tempfile::tempdir().unwrap();
        let accounts = dir.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        for login in ["alice", "bob"] {
            std::fs::write(
                accounts.join(format!("{login}.toml")),
                "password = \"pw\"\n",
            )
            .unwrap();
        }
        let store = crate::accounts_on_store(dir.path(), &accounts, None).unwrap();
        let core = Arc::new(Core::new().with_admin(store));
        core.account_link("alice", &K, true).unwrap();
        let other = core.clone();
        meanwhile(move || {
            other.account_unlink(&K, None).unwrap();
            other.account_link("bob", &K, true).unwrap();
        });
        let op = Op::AccountUnlink {
            login: "alice".into(),
        };
        let said = run(&core, &crate::Config::default(), &op);
        assert_eq!(said, Err("alice links no identity".into()));
        let bob = core.account_admin().unwrap().read_account("bob").unwrap();
        assert_eq!(bob.identity.fingerprint, Some(K));
    }

    /// An access change to an account or a role is made to it as it
    /// stands when the write is made, so a write that landed after the
    /// command parsed its change is kept, not undone.
    #[test]
    fn a_key_change_keeps_a_write_made_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = dir.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        std::fs::write(
            accounts.join("alice.toml"),
            "password = \"pw\"\n[access]\nsend_chat = true\nread_chat = true\n",
        )
        .unwrap();
        let roles = dir.path().join("roles.toml");
        std::fs::write(
            &roles,
            "[role.crew]\naccess = { read_chat = true }\n[role.staff]\n",
        )
        .unwrap();
        let store = crate::accounts_on_store(dir.path(), &accounts, Some(&roles)).unwrap();
        let core = Arc::new(Core::new().with_admin(store));
        let config = crate::Config::default();

        let other = core.clone();
        meanwhile(move || {
            let off = |a: &hxd_core::Account| {
                Ok(AccountEdit {
                    login: a.login.clone(),
                    access: Some(a.access.without(bit::READ_CHAT)),
                    ..Default::default()
                })
            };
            other.operator_account_update("alice", off).unwrap();
        });
        let op = Op::AccountAccess {
            login: "alice".into(),
            changes: vec!["send_chat=off".into()],
        };
        run(&core, &config, &op).unwrap();
        let alice = core.account_admin().unwrap().read_account("alice").unwrap();
        assert!(!alice.access.has(bit::SEND_CHAT), "the command's change");
        assert!(!alice.access.has(bit::READ_CHAT), "the other writer's");

        let other = core.clone();
        meanwhile(move || {
            let staff = |a: &hxd_core::Account| {
                Ok(AccountEdit {
                    login: a.login.clone(),
                    roles: vec![RoleChange::Add("staff".into())],
                    ..Default::default()
                })
            };
            other.operator_account_update("alice", staff).unwrap();
        });
        let op = Op::AccountRoles {
            login: "alice".into(),
            changes: vec!["+crew".into()],
        };
        run(&core, &config, &op).unwrap();
        let alice = core.account_admin().unwrap().read_account("alice").unwrap();
        assert_eq!(alice.roles, ["staff", "crew"]);
        // A role listed already keeps its place.
        let op = Op::AccountRoles {
            login: "alice".into(),
            changes: vec!["+staff".into()],
        };
        run(&core, &config, &op).unwrap();
        let alice = core.account_admin().unwrap().read_account("alice").unwrap();
        assert_eq!(alice.roles, ["staff", "crew"]);

        let other = core.clone();
        meanwhile(move || {
            let off = |r: &hxd_core::RoleView| RoleEdit {
                name: r.name.clone(),
                access: Some(r.access.without(bit::READ_CHAT)),
                ..Default::default()
            };
            other.operator_role_update("crew", off).unwrap();
        });
        let op = Op::RoleAccess {
            name: "crew".into(),
            changes: vec!["send_chat=on".into()],
        };
        run(&core, &config, &op).unwrap();
        let roles = core.account_admin().unwrap().roles();
        let crew = roles.iter().find(|r| r.name == "crew").unwrap();
        assert!(crew.access.has(bit::SEND_CHAT), "the command's change");
        assert!(!crew.access.has(bit::READ_CHAT), "the other writer's");
    }

    /// An act that panics still ends, so the socket's stop finishes and
    /// lets go of the lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_after_an_act_that_panicked_lets_go_of_the_lock() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let core = dir.path().join("core.db");
        let mut config = crate::Config::default();
        config.store.admin_socket = Some(dir.path().join("admin").join("sock"));
        config.store.path = Some(core.clone());
        let layout = crate::store::Layout::resolve(&config).unwrap();
        drop(layout.open_core(true).unwrap());
        let lock = crate::store::lock(&core).unwrap().unwrap();
        let panicking = Arc::new(Core::new());
        *PANIC_IN_ACT.lock().unwrap() = Arc::as_ptr(&panicking) as usize;
        let socket = super::listen(Arc::new(config), panicking, lock);
        assert!(socket.is_listening());
        let path = dir.path().join("admin").join("sock");
        let answer = tokio::task::spawn_blocking(move || {
            let mut s = std::os::unix::net::UnixStream::connect(path).unwrap();
            s.write_all(b"{\"v\": 1, \"op\": \"account.rm\", \"login\": \"x\"}\n")
                .unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).unwrap();
            answer
        })
        .await
        .unwrap();
        *PANIC_IN_ACT.lock().unwrap() = 0;
        assert!(answer.contains("the act failed"), "{answer}");
        // A thread of its own, which a stop that never ends leaves behind
        // rather than holding the runtime's shutdown.
        let (stopped, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(socket);
            let _ = stopped.send(());
        });
        waited
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the stop waits for an act that will never end");
        assert!(crate::store::lock(&core).unwrap().is_some());
    }

    /// An access edit on the store changes the account's own keys it
    /// names and no other, whatever the account's roles grant; and leaves
    /// each key it names as asked. Over drawn accounts, roles and edits.
    #[test]
    fn an_access_edit_changes_only_the_keys_it_names() {
        const KEYS: [&str; 6] = [
            "send_chat",
            "read_chat",
            "read_chat_history",
            "read_news",
            "post_news",
            "disconnect_users",
        ];
        const CASES: usize = 80;
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut draw = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let dir = tempfile::tempdir().unwrap();
        let accounts = dir.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        let mut roles = String::new();
        for i in 0..CASES {
            let mut file = format!("roles = [\"r{i}\"]\n[access]\n");
            let mut grants = Vec::new();
            // A quarter of the accounts name nothing and are given nothing.
            let blank = draw(4) == 0;
            for key in KEYS.into_iter().filter(|_| !blank) {
                match draw(3) {
                    0 => file += &format!("{key} = true\n"),
                    1 => file += &format!("{key} = false\n"),
                    _ => {}
                }
                if draw(2) == 0 {
                    grants.push(format!("{key} = true"));
                }
            }
            std::fs::write(accounts.join(format!("a{i}.toml")), file).unwrap();
            roles += &format!("[role.r{i}]\naccess = {{ {} }}\n", grants.join(", "));
        }
        let roles_file = dir.path().join("roles.toml");
        std::fs::write(&roles_file, roles).unwrap();
        let store = crate::accounts_on_store(dir.path(), &accounts, Some(&roles_file)).unwrap();
        let core = Core::new().with_admin(store);
        let config = crate::Config::default();
        let admin = core.account_admin().unwrap();
        for i in 0..CASES {
            let login = format!("a{i}");
            let mut named = Vec::new();
            for key in KEYS {
                if draw(3) == 0 {
                    named.push((key, draw(2) == 0));
                }
            }
            // Read-chat and the history derived from it, named together
            // in either order.
            if draw(2) == 0 {
                let pair = [
                    ("read_chat", draw(2) == 0),
                    ("read_chat_history", draw(2) == 0),
                ];
                named.retain(|(k, _)| !pair.iter().any(|(p, _)| p == k));
                match draw(2) {
                    0 => named.extend(pair),
                    _ => named.extend(pair.into_iter().rev()),
                }
            }
            let changes = named
                .iter()
                .map(|(k, on)| format!("{k}={}", if *on { "on" } else { "off" }))
                .collect();
            let before = admin.read_account(&login).unwrap().config;
            let op = Op::AccountAccess {
                login: login.clone(),
                changes,
            };
            run(&core, &config, &op).unwrap();
            let after = admin.read_account(&login).unwrap();
            for key in KEYS {
                let b = hxd_core::access::named(key).unwrap();
                match named.iter().rev().find(|(k, _)| *k == key) {
                    None => assert_eq!(
                        (after.config.grant.has(b), after.config.deny.has(b)),
                        (before.grant.has(b), before.deny.has(b)),
                        "{login}: {key}, not named, changed"
                    ),
                    Some((_, on)) => assert_eq!(after.access.has(b), *on, "{login}: {key}"),
                }
            }
        }
    }

    /// A named off holds against what the whole edit derives: history
    /// off beside read-chat on, in either order, on an account naming
    /// nothing and given nothing, is off afterwards.
    #[test]
    fn a_named_off_holds_against_what_the_edit_derives() {
        let dir = tempfile::tempdir().unwrap();
        let accounts = dir.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        for login in ["first", "second"] {
            std::fs::write(accounts.join(format!("{login}.toml")), "name = \"x\"\n").unwrap();
        }
        let roles = dir.path().join("roles.toml");
        std::fs::write(&roles, "").unwrap();
        let store = crate::accounts_on_store(dir.path(), &accounts, Some(&roles)).unwrap();
        let core = Core::new().with_admin(store);
        let config = crate::Config::default();
        let (on, off) = ("read_chat=on", "read_chat_history=off");
        for (login, changes) in [("first", [on, off]), ("second", [off, on])] {
            let op = Op::AccountAccess {
                login: login.into(),
                changes: changes.map(String::from).to_vec(),
            };
            run(&core, &config, &op).unwrap();
            let a = core.account_admin().unwrap().read_account(login).unwrap();
            assert!(a.access.has(bit::READ_CHAT), "{login}");
            assert!(!a.access.has(bit::CHAT_HISTORY), "{login}: {changes:?}");
        }
    }

    #[test]
    fn a_bare_socket_name_is_in_the_working_directory() {
        use std::path::Path;
        assert_eq!(super::socket_dir(Path::new("sock")), Path::new("."));
        assert_eq!(super::socket_dir(Path::new("a/sock")), Path::new("a"));
    }

    #[test]
    fn only_this_user_and_root_may_connect() {
        assert!(super::allowed(1000, 1000));
        assert!(super::allowed(0, 1000));
        assert!(!super::allowed(1001, 1000));
    }
}
