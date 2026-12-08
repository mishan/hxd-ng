//! The operator's account and role writes once the accounts are in the
//! core file (`docs/proposals/account-store.md` §12): over the admin
//! socket to the server holding the file, so its sessions are told at
//! once, or directly when no server holds it. Both run [`run`], through
//! the same `Core` acts as a session's, as the operator.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hxd_core::admin::WriteMode;
use hxd_core::{AccountEdit, Core, RoleChange, RoleEdit};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::accounts::{describe, parse_access, parse_change, refused, BOTS};
use crate::Config;

/// The largest request read: a password and a few names.
const MAX_REQUEST: u64 = 64 * 1024;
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
    if tests::PANIC_IN_ACT.load(std::sync::atomic::Ordering::SeqCst) {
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
                "{login}'s password is changed; sessions already logged in keep going"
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
            let mut access = (admin.read_account(login))
                .map_err(|e| refused(login, e))?
                .access;
            for change in changes {
                let (key, on) = parse_change(change)?;
                let b =
                    hxd_core::access::named(key).ok_or_else(|| format!("no access key {key:?}"))?;
                access = if on {
                    access.with(b)
                } else {
                    access.without(b)
                };
            }
            let edit = AccountEdit {
                login: login.clone(),
                access: Some(access),
                ..Default::default()
            };
            modify(edit).map(|a| describe(&a))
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
                    (Some("+"), Some(name)) => edits.push(RoleChange::Add(role(name)?.name)),
                    (Some("-"), Some(name)) => edits.push(RoleChange::Remove(name.into())),
                    _ => return Err(format!("{change:?} is not +role or -role")),
                }
            }
            let edit = AccountEdit {
                login: login.clone(),
                roles: edits,
                ..Default::default()
            };
            modify(edit).map(|a| describe(&a))
        }
        Op::AccountRm { login } => {
            (core.operator_account_delete(login)).map_err(|e| refused(login, e))?;
            Ok(format!(
                "deleted {login}; its mail, subscriptions and devices go with it"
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
            (core.operator_role_write(&edit, true)).map_err(|e| match e {
                hxd_core::AdminError::Exists => format!("there is a role {name:?} already"),
                e => e.to_string(),
            })?;
            crate::roles::describe_in(admin, name)
        }
        Op::RoleAccess { name, changes } => {
            let mut access = role(name)?.access;
            for change in changes {
                let (key, on) = parse_change(change)?;
                let b = hxd_auth_file::named_bit(key)
                    .ok_or_else(|| format!("no access key {key:?}"))?;
                access = if on {
                    access.with(b)
                } else {
                    access.without(b)
                };
            }
            let edit = RoleEdit {
                name: name.clone(),
                access: Some(access),
                ..Default::default()
            };
            core.operator_role_write(&edit, false)
                .map_err(|e| e.to_string())?;
            crate::roles::describe_in(admin, name)
        }
        Op::RoleExtra { name, changes } => {
            let mut extra: Vec<String> = role(name)?.extra.iter().map(|k| k.to_string()).collect();
            for change in changes {
                let (key, on) = parse_change(change)?;
                crate::roles::extra_key(key)?;
                extra.retain(|k| k != key);
                if on {
                    extra.push(key.into());
                }
            }
            let edit = RoleEdit {
                name: name.clone(),
                extra: Some(extra),
                ..Default::default()
            };
            core.operator_role_write(&edit, false)
                .map_err(|e| e.to_string())?;
            crate::roles::describe_in(admin, name)
        }
        Op::RoleRm { name } => {
            crate::roles::removable(config, name)?;
            role(name)?;
            let held = (admin.list_accounts().map_err(|e| e.to_string())?)
                .iter()
                .filter(|a| a.roles.contains(name))
                .count();
            core.operator_role_delete(name).map_err(|e| e.to_string())?;
            Ok(format!(
                "deleted role {name}; {held} accounts listed it and no longer do"
            ))
        }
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
    let listening = socket_path(&config).and_then(|path| match bind(&path) {
        Ok(listener) => {
            let task = tokio::spawn(accept(listener, config, core, acts.clone()));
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
    let dir = path.parent().ok_or("no directory")?;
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

async fn accept(listener: UnixListener, config: Arc<Config>, core: Arc<Core>, acts: Arc<Acts>) {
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
        tokio::spawn(async move {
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
        Ok(Ok(_)) if line.ends_with(b"\n") => match serde_json::from_slice::<Request>(&line) {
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
        },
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
fn vouch(
    path: &Path,
    stream: &std::os::unix::net::UnixStream,
    trusted: &[u32],
) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let dir = path.parent().ok_or("no directory")?;
    let m = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !trusted.contains(&m.uid()) || m.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a directory only the server's user may enter (owner {}, mode {:o})",
            dir.display(),
            m.uid(),
            m.mode() & 0o777
        ));
    }
    let peer = rustix::net::sockopt::socket_peercred(stream).map_err(|e| e.to_string())?;
    match trusted.contains(&peer.uid.as_raw()) {
        true => Ok(()),
        false => Err(format!("{} is served by another user", path.display())),
    }
}

fn ask(path: &Path, op: &Op, trusted: &[u32]) -> Asked {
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
    if let Err(why) = vouch(path, &stream, trusted) {
        return Asked::Untrusted(why);
    }
    let mut request = match serde_json::to_vec(&Request {
        v: 1,
        op: op.clone(),
    }) {
        Ok(r) => r,
        Err(e) => return Asked::Answered(Err(e.to_string())),
    };
    request.push(b'\n');
    if let Err(e) = stream.write_all(&request) {
        return Asked::Lost(e.to_string());
    }
    let mut line = String::new();
    let _ = stream.set_read_timeout(Some(ANSWER_WAIT));
    let _ = std::io::BufReader::new(stream).read_line(&mut line);
    let Ok(answer) = serde_json::from_str::<serde_json::Value>(&line) else {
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
    // This user, root, and the user the core file belongs to, which a
    // server run as its own user makes its directory and socket as.
    let owner = std::fs::metadata(&core).map_err(|e| format!("{}: {e}", core.display()))?;
    let trusted = [own_uid(), 0, owner.uid()];
    let deadline = Instant::now() + WAIT;
    loop {
        match socket.as_deref().map(|p| ask(p, &op, &trusted)) {
            Some(Asked::Answered(answer)) => return answer,
            Some(Asked::Untrusted(why)) => return Err(format!("{why}: nothing was sent")),
            Some(Asked::Lost(why)) => {
                return Err(format!(
                    "{why}: the change may or may not have been made; check with `hxd account \
                     show` or `hxd role show` before trying again"
                ))
            }
            Some(Asked::Nobody) | None => {}
        }
        if let Some(lock) = crate::store::lock(&core)? {
            return direct(config, &op, lock);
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

/// `op` made on the core file with no server, holding `_lock`: checked
/// read-only first, so a file an older server may still run on is
/// refused before anything migrates it.
fn direct(config: &Config, op: &Op, _lock: std::fs::File) -> Result<String, String> {
    let path = crate::store::core_path(config);
    let peek = hxd_store_sqlite::peek(&path).map_err(|e| format!("{}: {e}", path.display()))?;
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
        crate::import::Stop::Never,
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
    pub(super) static PANIC_IN_ACT: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// An act that panics still ends, so the socket's stop finishes and
    /// lets go of the lock.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stop_after_an_act_that_panicked_lets_go_of_the_lock() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let core = dir.path().join("core.db");
        let mut config = crate::Config::default();
        config.store.admin_socket = Some(dir.path().join("admin").join("sock"));
        let lock = crate::store::lock(&core).unwrap().unwrap();
        let socket = super::listen(
            std::sync::Arc::new(config),
            std::sync::Arc::new(hxd_core::Core::new()),
            lock,
        );
        assert!(socket.is_listening());
        PANIC_IN_ACT.store(true, std::sync::atomic::Ordering::SeqCst);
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
        PANIC_IN_ACT.store(false, std::sync::atomic::Ordering::SeqCst);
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

    #[test]
    fn only_this_user_and_root_may_connect() {
        assert!(super::allowed(1000, 1000));
        assert!(super::allowed(0, 1000));
        assert!(!super::allowed(1001, 1000));
    }
}
