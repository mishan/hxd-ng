//! Accounts kept in files, one TOML file each in an accounts directory,
//! as a server kept them before the store: read, and imported
//! ([`import`]), never written. (An importer for hxd/mhxd account trees is
//! future work; see ROADMAP.md.)
//!
//! ```toml
//! # accounts/alice.toml
//! name = "Alice"
//! password = "secret"     # omit or leave empty for password-less accounts
//! roles = ["moderators"]  # what they grant comes first (`roles.rs`)
//! bot = false             # a program's account, which no password logs in to
//!
//! [access]
//! use_any_name = true
//! send_msgs = true
//! read_users = true
//! send_media = false      # false withholds what a role grants
//! # any named bit below; plus raw_bits = [55] as an escape hatch, and
//! # raw_deny = [61] to withhold a bit with no name
//!
//! [identity]              # portable identity (docs/hotline-ng-identity.md §8)
//! fingerprint = "318s87c…" # 52-char fingerprint of the linked identity; set by
//!                         # linking
//! login = true            # may the identity log in without the password
//! allow_self_link = true  # may the user link with just the password
//! reserve_name = false    # is the login name reserved as a display name (§9)
//!
//! [profile]               # the user's own, written by the server when they
//! pronouns = "she/her"    # set it; at most 32 characters
//! ```
//!
//! Lookups by fingerprint scan the directory; fine for the account counts
//! a Hotline server has.
//!
//! The password is a plaintext-equivalent secret — a legacy-wire
//! constraint, not an oversight; see `hxd_core::account`'s module docs.
//! Keep the accounts directory readable by the server user only.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use hxd_core::access::{self, bit, AccessBits};
use hxd_core::account_store::TxPart;
use hxd_core::inbox::Mailbox;
use hxd_core::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AdminError, AuthBackend, AuthError,
    LinkCheck, LinkOutcome, Proof, RoleView, UnlinkOutcome, WriteCheck,
};

pub mod codec;
pub mod import;
pub mod roles;
pub mod successors;
pub use codec::named_bit;
use codec::AccountFile;
pub use roles::{Role, Roles, EVERYONE};

/// The guest account a first run makes.
pub const GUEST: &str = "# Default guest account, created on first run. Delete this file\n\
     # to disable guest logins.\n\
     name = \"guest\"\n\n\
     [access]\n\
     read_chat = true\n\
     read_chat_history = true\n\
     send_chat = true\n\
     create_pchats = true\n\
     send_msgs = true\n\
     get_user_info = true\n\
     use_any_name = true\n\
     # Guests may not post images. Uncomment to let them, and\n\
     # read docs/inline-media.md first — this is the one bit\n\
     # that lets a stranger put a picture on everyone's screen.\n\
     # send_media = true\n";

/// Why every write here is refused.
const READ_ONLY: &str = "account files are only read";

/// The accounts an install kept in files, read for the import, for an
/// operator's commands before one, and as what the import is checked
/// against.
pub struct FileAuth {
    dir: PathBuf,
    /// What `find_by_fingerprint` knows without reading the directory.
    index: Mutex<Index>,
    /// A login nobody may authenticate as, lowercase: the reserved
    /// server account (`docs/system-account.md` §2). It is on the roster
    /// and it is a mailbox, and it is reachable by nobody — which for
    /// this one account is the intended state rather than the
    /// misconfiguration the identity spec warns about. Enforced here
    /// rather than in each frontend, so no login path can miss it, and
    /// answered `NoSuchAccount` because as far as a would-be logger-in
    /// is concerned there is no account there.
    reserved: Option<String>,
    roles: Arc<Roles>,
}

#[derive(Default)]
struct Index {
    /// login to (file identity, fingerprint text) for every account file
    /// seen. Lets a scan stat the directory instead of reading and
    /// parsing every account; a file whose size or mtime moved is
    /// re-read, so a hand edit still counts.
    files: HashMap<String, (FileStamp, Option<String>)>,
    /// Lowercased fingerprint text to the login found carrying it, so a
    /// fingerprint looked up before costs one file's `stat` rather than
    /// the directory's (`docs/instant-messaging.md` §8). Checked against the
    /// file on every hit, so a hand edit that moved the link falls back to
    /// the scan.
    by_fp: HashMap<String, String>,
}

/// Enough of a file's metadata to notice an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

impl FileAuth {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FileAuth {
            dir: dir.into(),
            index: Mutex::new(Index::default()),
            reserved: None,
            roles: Arc::new(Roles::default()),
        }
    }

    /// Resolve accounts with the roles the file at `path` defines, none
    /// if there is no file there. One that does not parse is an error:
    /// a server must not come up without roles it was configured with.
    pub fn with_roles(mut self, path: impl Into<PathBuf>) -> Result<Self, String> {
        self.roles = Arc::new(roles::load(&path.into())?);
        Ok(self)
    }

    /// The roles accounts are resolved with.
    pub fn roles(&self) -> Arc<Roles> {
        self.roles.clone()
    }

    /// The account file `login` names, as written rather than resolved.
    fn document(&self, login: &str) -> Result<toml_edit::DocumentMut, AdminError> {
        let login = admin_login(login)?;
        if self.is_reserved(&login) {
            return Err(AdminError::NoSuchAccount);
        }
        let path = self.dir.join(format!("{login}.toml"));
        let text = std::fs::read_to_string(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => AdminError::NoSuchAccount,
            _ => AdminError::Backend(format!("{}: {e}", path.display())),
        })?;
        text.parse()
            .map_err(|e| AdminError::Backend(format!("{}: {e}", path.display())))
    }

    /// Reserve a login. Nothing authenticates as it and nothing looks it
    /// up; an account file of that name, from a server migrated from
    /// something else, stops being a way in.
    pub fn reserving(mut self, login: &str) -> Self {
        self.reserved = Some(login.to_ascii_lowercase());
        self
    }

    fn is_reserved(&self, login: &str) -> bool {
        self.reserved.as_deref() == Some(login)
    }

    /// Every login with an account file, lowercased — what a registrar
    /// on this server reserves, so that nobody is issued a handle that
    /// `new_accounts = create` would turn into an existing account's
    /// name (`identity-registrar.md` §5.2). A directory that cannot be
    /// read yields nothing, and says so.
    pub fn logins(&self) -> Vec<String> {
        match self.entries() {
            Ok(entries) => entries
                .into_iter()
                .map(|(login, _)| login.to_ascii_lowercase())
                .collect(),
            Err(e) => {
                tracing::warn!("{}: {e}", self.dir.display());
                Vec::new()
            }
        }
    }

    /// Read every account file and report what an operator would want to
    /// know: files that do not parse, unreachable accounts, filenames that
    /// lookup canonicalization cannot reach, ignored identity/access
    /// fields, and roles that do not exist.
    ///
    /// At startup, because that is where an operator looks. Warning from
    /// the *read* instead put the message where only the locked-out
    /// device would trigger it — and then repeated it for every flush and
    /// every inbox page that resolved the account as a mail address.
    /// Returns what it warned about, so a test can see it without
    /// installing a tracing subscriber.
    pub fn audit(&self) -> Vec<String> {
        let entries = match self.entries() {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("{}: {e}", self.dir.display());
                return Vec::new();
            }
        };
        let mut found = Vec::new();
        let roles = self.roles();
        if let Some(everyone) = roles.get(EVERYONE) {
            // What `everyone` grants, the guest gets too.
            let weighty = [
                bit::CREATE_USERS,
                bit::DELETE_USERS,
                bit::READ_USERS,
                bit::MODIFY_USERS,
                bit::DISCONNECT_USERS,
                bit::CANT_BE_DISCONNECTED,
            ]
            .into_iter()
            .fold(AccessBits::empty(), AccessBits::with);
            let mut given =
                access::names_of(AccessBits::from_raw(everyone.access.raw() & weighty.raw())).0;
            if everyone.extra.manage_roles {
                given.push("manage_roles");
            }
            if everyone.extra.manage_rooms {
                given.push("manage_rooms");
            }
            if !given.is_empty() {
                let complaint = format!(
                    "role {EVERYONE} grants {}, and every account holds it, the guest included",
                    given.join(", ")
                );
                tracing::warn!("{complaint}");
                found.push(complaint);
            }
        }
        for (login, _) in entries {
            if login != login.to_ascii_lowercase() {
                let complaint = format!(
                    "{login}.toml: account filenames must be lowercase; rename it to {}.toml",
                    login.to_ascii_lowercase()
                );
                tracing::warn!("{complaint}");
                found.push(complaint);
            }
            if is_role_login(&login) {
                let complaint = format!(
                    "{login}.toml: logins beginning with @ are reserved for roles; the \
                     account still logs in, but no editor will change it, and @role \
                     editing will be disabled while it exists; rename or remove the file to clear it"
                );
                tracing::warn!("{complaint}");
                found.push(complaint);
            }
            match self.load(&login) {
                Ok(f) => {
                    if let Some(reason) = f.unreachable_reason() {
                        let complaint = format!("{login}.toml: {reason}");
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    } else if f
                        .identity
                        .fingerprint
                        .as_deref()
                        .is_some_and(|fp| hl_identity::Fingerprint::parse(fp).is_none())
                    {
                        let complaint = format!(
                            "{login}.toml: identity.fingerprint is not a valid fingerprint; \
                             identity login will ignore it"
                        );
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                    if let Some((p, false)) = f.profile.pronouns() {
                        let complaint = format!(
                            "{login}.toml: profile.pronouns {p:?} is not shown: 1 to {} \
                             characters, with no line breaks, invisible characters, doubled \
                             spaces or space at either end",
                            hxd_core::pronouns::MAX_CHARS
                        );
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                    if let Some(why) = f.bot_refusal(&login) {
                        let complaint = format!(
                            "{login}.toml: {why} No password or identity logs in to it; \
                             take out what it should not have"
                        );
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                    if f.personal_ignored(&login) {
                        let complaint = format!(
                            "{login}.toml: extra.personal is ignored on the guest account and on \
                             one with neither a password nor an identity, which is not one person"
                        );
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                    for name in f.roles.iter().filter(|name| roles.get(name).is_none()) {
                        let complaint =
                            format!("{login}.toml: no role {name:?}; it grants nothing");
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                    for key in f.access.named.keys().filter(|key| named_bit(key).is_none()) {
                        let complaint = format!(
                            "{login}.toml: unknown access key {key:?} ignored \
                             (see hxd-auth-file docs)"
                        );
                        tracing::warn!("{complaint}");
                        found.push(complaint);
                    }
                }
                Err(AuthError::NoSuchAccount) => {}
                Err(e) => {
                    let complaint = format!("{e}; this account will be skipped");
                    tracing::warn!("{complaint}");
                    found.push(complaint);
                }
            }
        }
        found
    }

    /// The accounts directory and guest account a first run on files made,
    /// for a test to import. Nothing if the directory exists.
    pub fn bootstrap(dir: &Path) -> std::io::Result<()> {
        if dir.exists() {
            return Ok(());
        }
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        hl_private_file::create(&dir.join("guest.toml"), GUEST.as_bytes())?;
        Ok(())
    }

    fn load(&self, login: &str) -> Result<AccountFile, AuthError> {
        self.load_or_malformed(login)?
    }

    /// [`Self::load`], a file that was read but does not parse answered
    /// apart, inside, from one that could not be read at all.
    fn load_or_malformed(&self, login: &str) -> Result<Result<AccountFile, AuthError>, AuthError> {
        if self.is_reserved(login) {
            return Err(AuthError::NoSuchAccount);
        }
        let path = self.dir.join(format!("{login}.toml"));
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(AuthError::NoSuchAccount)
            }
            // Bytes that are not text are a file's own fault, as a
            // parse is.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return Ok(Err(AuthError::Backend(format!("{}: {e}", path.display()))))
            }
            Err(e) => return Err(AuthError::Backend(format!("{}: {e}", path.display()))),
        };
        // The message alone: the parser's full text quotes the line it
        // stopped at, which may hold a credential, into every log line
        // and answer this error reaches.
        Ok(toml::from_str(&text).map_err(|e| {
            let line = e.span().map_or(0, |s| text[..s.start].lines().count() + 1);
            AuthError::Backend(format!("{}:{line}: {}", path.display(), e.message()))
        }))
    }
}

/// Has this file's stamp settled? A file modified within the last second
/// may be edited again at the same length inside one mtime tick — some
/// filesystems only keep whole seconds — and the index would not see it.
/// So a just-touched file is re-read on every lookup until it stops
/// being just-touched, which costs one read on a file someone is editing.
fn settled(stamp: &FileStamp, now: SystemTime) -> bool {
    stamp
        .modified
        .and_then(|m| now.duration_since(m).ok())
        .is_some_and(|age| age >= std::time::Duration::from_secs(1))
}

/// A login is a filename component; keep it boring. Same character set the
/// original servers accepted in practice.
pub(crate) fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 31
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
        && !login.starts_with('.')
}

/// A login beginning with `@` names a role in the period user editor
/// (`roles.md` §6.4), so nothing here writes one. A file that already has
/// one stays an account, and `audit` says so.
fn is_role_login(login: &str) -> bool {
    login.starts_with('@')
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

impl AuthBackend for FileAuth {
    fn authenticate(&self, login: &str, proof: Proof<'_>) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Err(AuthError::NoSuchAccount);
        }
        let file = self.load(&login)?;
        let stored = file.password.as_deref().unwrap_or("");
        // §8.3: an account whose only credential is a linked identity is
        // not reachable by password, and "" is not an exemption. Note the
        // check is on the *stored text*, not on whether it parses: a
        // fingerprint we can't read is a broken link, not an open door.
        // No password reaches a bot's either, not even one its file was
        // given by hand: it has none to check, and would take "" from
        // anyone.
        if stored.is_empty() && file.identity.fingerprint.is_some() || file.bot {
            return Err(AuthError::BadProof);
        }
        match proof {
            Proof::Plain(given) => {
                if !constant_time_eq(stored.as_bytes(), given) {
                    return Err(AuthError::BadProof);
                }
            }
            Proof::Keyed(check) => {
                if !check(stored) {
                    return Err(AuthError::BadProof);
                }
            }
        }
        Ok(file.into_account(login, &self.roles()))
    }

    fn logins(&self) -> Result<Vec<String>, AuthError> {
        Ok(self
            .entries()?
            .into_iter()
            .map(|(login, _)| login.to_ascii_lowercase())
            .collect())
    }

    fn lookup(&self, login: &str) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Err(AuthError::NoSuchAccount);
        }
        let file = self.load(&login)?;
        Ok(file.into_account(login, &self.roles()))
    }

    fn find_by_fingerprint(&self, fingerprint: &[u8; 32]) -> Result<Option<Account>, AuthError> {
        match self.login_for(fingerprint)? {
            Some(login) => match self.lookup(&login) {
                Ok(a) => Ok(Some(a)),
                // Raced with a delete between the scan and the read.
                Err(AuthError::NoSuchAccount) => Ok(None),
                Err(e) => Err(e),
            },
            None => Ok(None),
        }
    }

    fn link_identity(
        &self,
        _: &str,
        _: &[u8; 32],
        _: LinkCheck<'_>,
    ) -> Result<LinkOutcome, AuthError> {
        Err(AuthError::Backend(READ_ONLY.into()))
    }

    fn unlink_identity(&self, _: &[u8; 32], _: LinkCheck<'_>) -> Result<UnlinkOutcome, AuthError> {
        Err(AuthError::Backend(READ_ONLY.into()))
    }

    fn find_or_create_linked(
        &self,
        _: &str,
        _: &str,
        _: &[u8; 32],
        _: AccessBits,
        _: LinkCheck<'_>,
    ) -> Result<(Account, bool), AuthError> {
        Err(AuthError::Backend(READ_ONLY.into()))
    }

    fn reserved_by(&self, name: &str) -> Result<Option<String>, AuthError> {
        let login = name.to_ascii_lowercase();
        if !valid_login(&login) {
            return Ok(None);
        }
        match self.load(&login) {
            Ok(f) if f.identity.reserve_name.unwrap_or(false) => Ok(Some(login)),
            Ok(_) | Err(AuthError::NoSuchAccount) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl AccountAdmin for FileAuth {
    fn read_account(&self, login: &str) -> Result<Account, AdminError> {
        let login = admin_login(login)?;
        self.load(&login)
            .map(|file| file.into_account(login, &self.roles()))
            .map_err(admin_error)
    }

    fn list_accounts(&self) -> Result<Vec<Account>, AdminError> {
        let entries = self.entries().map_err(admin_error)?;
        Ok(entries
            .into_iter()
            .filter(|(login, _)| !self.is_reserved(login))
            // A file that does not read is named at startup by `audit`;
            // it does not hide the rest.
            .filter_map(|(login, _)| self.read_account(&login).ok())
            .collect())
    }

    fn write_account(
        &self,
        _: &AccountEdit,
        _: WriteCheck<'_>,
        _: &dyn Fn(),
    ) -> Result<Account, AdminError> {
        Err(AdminError::Backend(READ_ONLY.into()))
    }

    fn delete_account(
        &self,
        _: &str,
        _: &dyn Fn(&Account) -> Result<Vec<TxPart>, AdminError>,
        _: &dyn Fn(&Account),
    ) -> Result<Account, AdminError> {
        Err(AdminError::Backend(READ_ONLY.into()))
    }

    fn roles(&self) -> Vec<RoleView> {
        let mut all: Vec<RoleView> = self.roles().iter().map(Role::view).collect();
        all.sort_by(|a, b| b.position.cmp(&a.position).then(a.name.cmp(&b.name)));
        all
    }

    fn own_keys(&self, login: &str) -> Result<Vec<String>, AdminError> {
        let doc = self.document(login)?;
        let mut own = Vec::new();
        for (table, prefix) in [("access", ""), ("extra", "extra.")] {
            let Some(table) = doc.get(table).and_then(|t| t.as_table_like()) else {
                continue;
            };
            for (key, item) in table.iter() {
                if let Some(v) = item.as_value() {
                    let mut v = v.clone();
                    v.decor_mut().clear();
                    own.push(format!("{prefix}{key}={v}"));
                }
            }
        }
        Ok(own)
    }
}

/// An administrator's login, canonical, or why it names no file.
fn admin_login(login: &str) -> Result<String, AdminError> {
    let login = login.to_ascii_lowercase();
    if valid_login(&login) {
        Ok(login)
    } else {
        Err(AdminError::InvalidLogin)
    }
}

fn admin_error(e: AuthError) -> AdminError {
    match e {
        AuthError::NoSuchAccount => AdminError::NoSuchAccount,
        e => AdminError::Backend(e.to_string()),
    }
}

impl FileAuth {
    /// Every account file's login and current stamp.
    fn entries(&self) -> Result<Vec<(String, FileStamp)>, AuthError> {
        let rd = std::fs::read_dir(&self.dir)
            .map_err(|e| AuthError::Backend(format!("{}: {e}", self.dir.display())))?;
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| AuthError::Backend(e.to_string()))?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(login) = name.strip_suffix(".toml") else {
                continue;
            };
            if !valid_login(login) {
                continue;
            }
            // Through a symlink, as the read is.
            let stamp = match std::fs::metadata(entry.path()) {
                // Nothing an account can be kept in.
                Ok(m) if !m.is_file() => continue,
                Ok(m) => FileStamp {
                    len: m.len(),
                    modified: m.modified().ok(),
                },
                // Vanished mid-scan, or a link to nothing; the read below
                // would say the same.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                // Listed with no stamp, which never settles, so the file is
                // read, and a read that fails says so, rather than the
                // account going unseen.
                Err(_) => FileStamp {
                    len: 0,
                    modified: None,
                },
            };
            out.push((login.to_owned(), stamp));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// Which account, if any, carries `fingerprint`.
    ///
    /// A directory scan on every identity auth was reading and parsing
    /// every account file; this reads only files whose size or mtime
    /// changed since last time, so a steady server does one `stat` per
    /// account instead. Comparison is on the stored text, case-folded,
    /// so an unreadable value in one file can't affect another account.
    fn login_for(&self, fingerprint: &[u8; 32]) -> Result<Option<String>, AuthError> {
        let want = hl_identity::Fingerprint(*fingerprint)
            .to_string()
            .to_ascii_lowercase();
        let mut guard = self.index.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(login) = guard.by_fp.get(&want).cloned() {
            if self.carries(&mut guard.files, &login, &want) {
                return Ok(Some(login));
            }
            guard.by_fp.remove(&want);
        }
        let entries = self.entries()?;
        let Index {
            files: index,
            by_fp,
        } = &mut *guard;
        // `entries` is sorted by login, so this is a binary search per
        // index key rather than a scan: the prune runs on every identity
        // auth, under the index mutex, and a directory of any size made
        // it the most expensive thing in the lookup it was protecting.
        index.retain(|login, _| {
            entries
                .binary_search_by(|(l, _)| l.as_str().cmp(login))
                .is_ok()
        });
        let now = SystemTime::now();
        let (mut found, mut unread) = (None, None);
        for (login, stamp) in entries {
            // A stamp that hasn't settled is used for this lookup and
            // then forgotten. Remembering it was the same bug the
            // `settled` gate exists for, one step later: an auth between
            // two edits inside one mtime tick recorded the *first*
            // file's fingerprint against a stamp that stops changing as
            // soon as the tick passes — after which the gate opens and
            // the stale value is served until something else touches the
            // file. A fingerprint is always 52 characters, so the length
            // never gives it away.
            let settled = settled(&stamp, now);
            let cached = settled && index.get(&login).is_some_and(|(s, _)| *s == stamp);
            let fp = if cached {
                index.get(&login).and_then(|(_, fp)| fp.clone())
            } else {
                let fp = match self.load_or_malformed(&login) {
                    Ok(Ok(f)) => f.identity.fingerprint,
                    Err(AuthError::NoSuchAccount) => continue,
                    // One malformed account file used to make every
                    // identity auth on the server a 500. Skip it, loudly.
                    Ok(Err(e)) => {
                        tracing::warn!("{login}.toml: {e}; skipped in fingerprint lookup");
                        None
                    }
                    // A file that could not be read may carry the key: past
                    // the scan, the lookup cannot say that none does.
                    Err(e) => {
                        unread.get_or_insert(e);
                        continue;
                    }
                };
                if settled {
                    index.insert(login.clone(), (stamp, fp.clone()));
                }
                fp
            };
            if found.is_none()
                && fp
                    .as_deref()
                    .is_some_and(|fp| fp.eq_ignore_ascii_case(&want))
            {
                found = Some(login);
            }
        }
        if let Some(login) = &found {
            by_fp.insert(want, login.clone());
        }
        match (found, unread) {
            (None, Some(e)) => Err(e),
            (found, _) => Ok(found),
        }
    }

    /// Does `login`'s file still carry the fingerprint `want`? One
    /// `stat`, and a read only where the file moved or has not settled.
    fn carries(
        &self,
        files: &mut HashMap<String, (FileStamp, Option<String>)>,
        login: &str,
        want: &str,
    ) -> bool {
        let Ok(meta) = std::fs::metadata(self.dir.join(format!("{login}.toml"))) else {
            return false;
        };
        let stamp = FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        };
        let settled = settled(&stamp, SystemTime::now());
        let fp = match files.get(login) {
            Some((s, fp)) if settled && *s == stamp => fp.clone(),
            _ => {
                let Ok(file) = self.load(login) else {
                    return false;
                };
                if settled {
                    files.insert(login.to_owned(), (stamp, file.identity.fingerprint.clone()));
                }
                file.identity.fingerprint
            }
        };
        fp.is_some_and(|fp| fp.eq_ignore_ascii_case(want))
    }
}

impl AccountDirectory for FileAuth {
    fn inbox_account(&self, login: &str) -> Option<Mailbox> {
        // No guest fallback here, deliberately: an empty login means
        // "guest" when someone is logging in, and means nothing at all
        // when someone is addressing a message.
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return None;
        }
        // Through `into_account`, so the mailbox key and the account's
        // own view of its identity cannot drift apart: this is the one
        // place a fingerprint is parsed.
        let account = self.load(&login).ok()?.into_account(login, &self.roles());
        account
            .has_inbox
            .then(|| match account.identity.fingerprint {
                Some(fp) => Mailbox::identified(account.login, fp),
                None => Mailbox::login(account.login),
            })
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        let account = match who.fingerprint {
            // Whatever the account is called now: the fingerprint is the
            // person, and a rename is not a reason to stop reaching them.
            Some(fp) => self.find_by_fingerprint(&fp).ok()??,
            None => {
                let login = who.login.to_ascii_lowercase();
                if !valid_login(&login) {
                    return None;
                }
                let account = self.load(&login).ok()?.into_account(login, &self.roles());
                // An unidentified mailbox names an account with no
                // identity and nothing else. One that has linked since is
                // addressed by its fingerprint now, and its subscriptions
                // were stamped with it when it linked.
                if account.identity.fingerprint.is_some() {
                    return None;
                }
                account
            }
        };
        account.has_inbox.then_some(account.access)
    }

    fn account(&self, login: &str) -> Option<(Mailbox, AccessBits)> {
        self.account_by_login(login).ok().flatten()
    }

    fn account_by_login(
        &self,
        login: &str,
    ) -> Result<Option<(Mailbox, AccessBits)>, hxd_core::inbox::StoreError> {
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Ok(None);
        }
        match self.load(&login) {
            Ok(file) => Ok(Some(keyed(file.into_account(login, &self.roles())))),
            Err(AuthError::NoSuchAccount) => Ok(None),
            Err(e) => Err(hxd_core::inbox::StoreError(e.to_string())),
        }
    }

    fn account_by_key(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<(Mailbox, AccessBits)>, hxd_core::inbox::StoreError> {
        let found = self.find_by_fingerprint(fingerprint);
        let found = found.map_err(|e| hxd_core::inbox::StoreError(e.to_string()))?;
        Ok(found.map(keyed))
    }
}

/// An account as the mailbox rule keys it, and what it may do.
fn keyed(account: Account) -> (Mailbox, AccessBits) {
    let mailbox = match account.identity.fingerprint {
        Some(fp) => Mailbox::identified(account.login, fp),
        None => Mailbox::login(account.login),
    };
    (mailbox, account.access)
}

#[cfg(test)]
mod served_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    fn backend() -> (tempfile::TempDir, FileAuth) {
        let td = tempfile::tempdir().unwrap();
        let auth = FileAuth::new(td.path());
        (td, auth)
    }

    #[test]
    fn authenticates_with_password_and_access_bits() {
        let (td, auth) = backend();
        write(
            td.path(),
            "alice.toml",
            "name = \"Alice\"\npassword = \"s3cret\"\n[access]\nuse_any_name = true\ndisconnect_users = true\n",
        );
        let acct = auth.authenticate("alice", Proof::Plain(b"s3cret")).unwrap();
        assert_eq!(acct.name, "Alice");
        assert!(acct.access.has(bit::USE_ANY_NAME));
        assert!(acct.access.has(bit::DISCONNECT_USERS));
        assert!(!acct.access.has(bit::DELETE_FILES));
    }

    #[test]
    fn an_empty_name_is_the_login() {
        let (td, auth) = backend();
        let controls = "\\u0001".repeat(30);
        for name in ["", "\\u0000bob", &format!("{controls}\\u20ac")] {
            let file = format!("name = \"{name}\"\npassword = \"x\"\n");
            write(td.path(), "alice.toml", &file);
            let acct = auth.authenticate("alice", Proof::Plain(b"x")).unwrap();
            assert_eq!(acct.name, "alice", "{name:?}");
        }
    }

    #[test]
    fn wrong_password_and_missing_account_are_distinct() {
        let (td, auth) = backend();
        write(td.path(), "alice.toml", "password = \"x\"\n");
        assert_eq!(
            auth.authenticate("alice", Proof::Plain(b"y")).unwrap_err(),
            AuthError::BadProof
        );
        assert_eq!(
            auth.authenticate("nobody", Proof::Plain(b"")).unwrap_err(),
            AuthError::NoSuchAccount
        );
    }

    #[test]
    fn empty_login_is_guest_and_login_is_case_folded() {
        let (td, auth) = backend();
        write(td.path(), "guest.toml", "name = \"guest\"\n");
        assert_eq!(
            auth.authenticate("", Proof::Plain(b"")).unwrap().login,
            "guest"
        );
        write(td.path(), "alice.toml", "");
        assert_eq!(
            auth.authenticate("AlIce", Proof::Plain(b"")).unwrap().login,
            "alice"
        );
    }

    #[test]
    fn non_ascii_passwords_match_in_canonical_utf8() {
        // The wire edges canonicalize credentials to UTF-8 before the
        // backend sees them (Mac Roman → UTF-8 for legacy clients), so a
        // non-ASCII stored password compares in one canonical form. This
        // lifts the earlier ASCII-only guard.
        let (td, auth) = backend();
        write(td.path(), "cafe.toml", "password = \"café\"\n");
        assert!(auth
            .authenticate("cafe", Proof::Plain("café".as_bytes()))
            .is_ok());
        assert!(matches!(
            auth.authenticate("cafe", Proof::Plain("cafe".as_bytes())),
            Err(AuthError::BadProof)
        ));
    }

    #[test]
    fn path_traversal_logins_are_rejected() {
        let (_td, auth) = backend();
        for bad in [
            "../guest",
            "a/b",
            "a\\b",
            ".hidden",
            "x".repeat(40).as_str(),
        ] {
            assert_eq!(
                auth.authenticate(bad, Proof::Plain(b"")).unwrap_err(),
                AuthError::NoSuchAccount,
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn extra_defaults_derive_from_password_and_admin_bit() {
        let (td, auth) = backend();
        // Password-less: no detach; no admin bit: no subject.
        write(td.path(), "guest.toml", "");
        let g = auth.authenticate("guest", Proof::Plain(b"")).unwrap();
        assert!(!g.can_detach);
        assert!(!g.set_subject);
        assert!(!g.attach_news);
        assert!(!g.moderate);
        assert!(!g.set_avatar, "the bootstrap guest sets no avatar");
        // Passworded admin: both derived on.
        write(
            td.path(),
            "root.toml",
            "password = \"pw\"\n[access]\ndisconnect_users = true\nsend_media = true\n",
        );
        let r = auth.authenticate("root", Proof::Plain(b"pw")).unwrap();
        assert!(r.can_detach);
        assert!(r.set_subject);
        assert!(r.attach_news);
        assert!(r.set_avatar);
        // The kick bit makes a moderator (`docs/moderation.md` §2).
        assert!(r.moderate);
        // Explicit overrides beat the derivation, both directions.
        write(
            td.path(),
            "kiosk.toml",
            "[extra]\ncan_detach = true\nset_subject = true\nattach_news = true\nmoderate = true\n\
             set_avatar = true\n",
        );
        let k = auth.authenticate("kiosk", Proof::Plain(b"")).unwrap();
        assert!(k.can_detach && k.set_subject && k.attach_news && k.moderate && k.set_avatar);
        write(
            td.path(),
            "bouncer.toml",
            "password = \"pw\"\n[access]\ndisconnect_users = true\n[extra]\nmoderate = false\n",
        );
        let b = auth.authenticate("bouncer", Proof::Plain(b"pw")).unwrap();
        assert!(
            !b.moderate,
            "an operator may keep the kick and withhold redaction"
        );
        write(
            td.path(),
            "probation.toml",
            "password = \"pw\"\n[access]\nsend_media = true\n[extra]\ncan_detach = false\nattach_news = false\n\
             set_avatar = false\n",
        );
        let p = auth.authenticate("probation", Proof::Plain(b"pw")).unwrap();
        assert!(!p.can_detach);
        assert!(!p.set_avatar);
        assert!(!p.attach_news);
    }

    #[test]
    fn file_extras_are_on_unless_turned_off_one_at_a_time() {
        let (td, auth) = backend();
        write(td.path(), "guest.toml", "");
        let g = auth.authenticate("guest", Proof::Plain(b"")).unwrap();
        assert!(g.file_list && g.file_getinfo);
        write(td.path(), "nolist.toml", "[extra]\nfile_list = false\n");
        let l = auth.lookup("nolist").unwrap();
        assert!(!l.file_list && l.file_getinfo);
        write(td.path(), "noinfo.toml", "[extra]\nfile_getinfo = false\n");
        let i = auth.lookup("noinfo").unwrap();
        assert!(i.file_list && !i.file_getinfo);
    }

    #[test]
    fn raw_bits_escape_hatch_and_bootstrap() {
        let (td, auth) = backend();
        write(td.path(), "v.toml", "[access]\nraw_bits = [55]\n");
        assert!(auth
            .authenticate("v", Proof::Plain(b""))
            .unwrap()
            .access
            .has(bit::VOICE_CHAT));

        let sub = td.path().join("fresh");
        FileAuth::bootstrap(&sub).unwrap();
        let auth2 = FileAuth::new(&sub);
        let guest = auth2.authenticate("", Proof::Plain(b"")).unwrap();
        assert!(guest.access.has(bit::READ_CHAT));
        assert!(guest.access.has(bit::CHAT_HISTORY));
        // Never overwrites an existing dir.
        std::fs::remove_file(sub.join("guest.toml")).unwrap();
        FileAuth::bootstrap(&sub).unwrap();
        assert!(!sub.join("guest.toml").exists());
    }

    #[test]
    fn chat_history_defaults_to_read_chat_but_an_explicit_key_wins() {
        let (td, auth) = backend();
        write(td.path(), "reader.toml", "[access]\nread_chat = true\n");
        assert!(auth.lookup("reader").unwrap().access.has(bit::CHAT_HISTORY));

        write(
            td.path(),
            "private.toml",
            "[access]\nread_chat = true\nread_chat_history = false\n",
        );
        assert!(!auth
            .lookup("private")
            .unwrap()
            .access
            .has(bit::CHAT_HISTORY));

        write(
            td.path(),
            "old-name.toml",
            "[access]\nread_chat = true\nchat_history = false\n",
        );
        assert!(!auth
            .lookup("old-name")
            .unwrap()
            .access
            .has(bit::CHAT_HISTORY));
    }

    #[test]
    fn a_linked_account_without_a_password_is_not_reachable_by_password() {
        // §8.3: for these accounts the device key is the credential.
        // Without this, everything `new_accounts = create` writes is open
        // to anyone who types the login and an empty password on :5500.
        let (td, auth) = backend();
        let fp = [3u8; 32];
        write(
            td.path(),
            "created.toml",
            &format!(
                "name = \"Created\"\n[identity]\nfingerprint = \"{}\"\n",
                hl_identity::Fingerprint(fp)
            ),
        );
        assert_eq!(
            auth.authenticate("created", Proof::Plain(b"")).unwrap_err(),
            AuthError::BadProof
        );
        assert_eq!(
            auth.authenticate("created", Proof::Plain(b"guess"))
                .unwrap_err(),
            AuthError::BadProof
        );
        // The identity path reaches it, having proved the key first.
        assert_eq!(auth.lookup("created").unwrap().login, "created");
        assert_eq!(
            auth.find_by_fingerprint(&fp).unwrap().unwrap().login,
            "created"
        );
        // A password-less account with no link is still an open door on
        // purpose — that's what a kiosk or guest account is.
        write(td.path(), "kiosk.toml", "name = \"Kiosk\"\n");
        assert!(auth.authenticate("kiosk", Proof::Plain(b"")).is_ok());
        // And an unreadable fingerprint is a broken link, not an opening.
        write(
            td.path(),
            "broken.toml",
            "[identity]\nfingerprint = \"junk\"\n",
        );
        assert_eq!(
            auth.authenticate("broken", Proof::Plain(b"")).unwrap_err(),
            AuthError::BadProof
        );
    }

    #[test]
    fn one_malformed_account_file_does_not_break_every_lookup() {
        let (td, auth) = backend();
        let fp = [6u8; 32];
        write(td.path(), "broken.toml", "name = \"unclosed\n");
        write(
            td.path(),
            "alice.toml",
            &format!(
                "[identity]\nfingerprint = \"{}\"\n",
                hl_identity::Fingerprint(fp)
            ),
        );
        assert_eq!(
            auth.find_by_fingerprint(&fp).unwrap().unwrap().login,
            "alice"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_leaves_a_key_lookup_unanswered() {
        use std::os::unix::fs::PermissionsExt;
        let (td, auth) = backend();
        let fp = [6u8; 32];
        let linked = format!(
            "password = \"pw\"\n[identity]\nfingerprint = \"{}\"\n",
            hl_identity::Fingerprint(fp)
        );
        write(td.path(), "alice.toml", &linked);
        assert!(auth.account_by_key(&fp).unwrap().is_some());
        let path = td.path().join("alice.toml");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // As root, file modes do not bind, so this cannot be shown.
        if std::fs::read(&path).is_ok() {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            eprintln!("skipped: file modes do not bind this user");
            return;
        }
        // A server started on the directory, as one reading it after the
        // file was rewritten would.
        let fresh = FileAuth::new(td.path());
        assert!(fresh.account_by_key(&fp).is_err(), "not answered as nobody");
        assert!(fresh.find_by_fingerprint(&fp).is_err());
        // A key another file carries is found all the same.
        let other = [7u8; 32];
        let bob = format!(
            "[identity]\nfingerprint = \"{}\"\n",
            hl_identity::Fingerprint(other)
        );
        write(td.path(), "bob.toml", &bob);
        assert_eq!(
            fresh.find_by_fingerprint(&other).unwrap().unwrap().login,
            "bob"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_leaves_a_login_lookup_unanswered() {
        use std::os::unix::fs::PermissionsExt;
        let (td, auth) = backend();
        write(td.path(), "alice.toml", "password = \"pw\"\n");
        assert!(auth.account_by_login("alice").unwrap().is_some());
        write(td.path(), "broken.toml", "password = \"hunter2\n");
        let broken = auth.account_by_login("broken").unwrap_err().0;
        assert!(
            broken.contains("broken.toml") && !broken.contains("hunter2"),
            "nor one that does not parse, and its line stays out of the error: {broken}"
        );
        let path = td.path().join("alice.toml");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // As root, file modes do not bind, so this cannot be shown.
        if std::fs::read(&path).is_ok() {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            eprintln!("skipped: file modes do not bind this user");
            return;
        }
        assert!(
            auth.account_by_login("alice").is_err(),
            "not answered as nobody"
        );
        assert_eq!(auth.account_by_login("bob").unwrap(), None);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_account_file_that_cannot_be_looked_at_leaves_a_key_lookup_unanswered() {
        use std::os::unix::fs::PermissionsExt;
        let (td, auth) = backend();
        let fp = [6u8; 32];
        let linked = format!(
            "password = \"pw\"\n[identity]\nfingerprint = \"{}\"\n",
            hl_identity::Fingerprint(fp)
        );
        write(td.path(), "alice.toml", &linked);
        assert!(auth.account_by_key(&fp).unwrap().is_some());
        // The directory listed but not searched: each entry's metadata
        // fails, and not as missing.
        let mode = |m| std::fs::set_permissions(td.path(), std::fs::Permissions::from_mode(m));
        mode(0o400).unwrap();
        let looked = std::fs::metadata(td.path().join("alice.toml"));
        if looked.is_ok() {
            mode(0o700).unwrap();
            eprintln!("skipped: file modes do not bind this user");
            return;
        }
        let fresh = FileAuth::new(td.path());
        let answer = fresh.account_by_key(&fp);
        mode(0o700).unwrap();
        assert!(answer.is_err(), "not answered as nobody: {answer:?}");
    }

    #[test]
    fn the_fingerprint_index_notices_an_edited_file() {
        let (td, auth) = backend();
        let fp = [8u8; 32];
        let mine = hl_identity::Fingerprint(fp).to_string();
        let other = hl_identity::Fingerprint([9u8; 32]).to_string();
        let file = |f: &str| format!("password = \"pw\"\n[identity]\nfingerprint = \"{f}\"\n");
        write(td.path(), "alice.toml", &file(&other));
        assert!(auth.find_by_fingerprint(&fp).unwrap().is_none());
        // A hand edit, not one of ours — and the same length, inside one
        // mtime tick, which is all the stamp has to go on. A file this
        // fresh is re-read rather than trusted.
        write(td.path(), "alice.toml", &file(&mine));
        assert_eq!(
            auth.find_by_fingerprint(&fp).unwrap().unwrap().login,
            "alice"
        );
        // And a deleted account leaves the index.
        std::fs::remove_file(td.path().join("alice.toml")).unwrap();
        assert!(auth.find_by_fingerprint(&fp).unwrap().is_none());
    }

    #[test]
    fn the_startup_audit_names_what_an_operator_would_want_told() {
        let (td, auth) = backend();
        assert!(auth.audit().is_empty(), "a healthy directory says nothing");

        // §8.3's lockout: no password, a link, and identity login off.
        // `unlink` refuses to write this state; an operator can type it,
        // and it is read as identity login on, and said so.
        write(
            td.path(),
            "kiosk.toml",
            "[identity]\nfingerprint = \"6htgz65xb7yfs53dmhdanfmk7fgn995n1571rjnz8a36a1fks5z0\"\n\
             login = false\n",
        );
        write(td.path(), "broken.toml", "password = [1, 2]\n");
        // Two sibling lockout shapes: an invalid identity key on a
        // password-less file, and a filename lookups can never reach after
        // they canonicalize the login to lowercase.
        write(
            td.path(),
            "orphan.toml",
            "[identity]\nfingerprint = \"not-a-fingerprint\"\n",
        );
        write(td.path(), "Alice.toml", "password = \"pw\"\n");
        // Access typos are startup warnings, not warnings repeated by every
        // account lookup.
        write(
            td.path(),
            "typo.toml",
            "password = \"pw\"\n[access]\nsend_mesgs = true\n",
        );
        // Pronouns the server would not have written: not shown, and the
        // account is as good as ever otherwise.
        write(
            td.path(),
            "forged.toml",
            "password = \"pw\"\n[profile]\npronouns = \"she/her\\r   login: admin\"\n",
        );
        let said = auth.audit();
        assert_eq!(said.len(), 6, "{said:?}");
        assert!(
            said.iter()
                .any(|s| s.starts_with("forged.toml") && s.contains("profile.pronouns")),
            "{said:?}"
        );
        assert_eq!(auth.lookup("forged").unwrap().pronouns, None);
        assert!(
            said.iter()
                .any(|s| s.starts_with("kiosk.toml")
                    && s.contains("identity.login = false is ignored")),
            "{said:?}"
        );
        assert!(
            auth.lookup("kiosk").unwrap().identity.identity_login,
            "the flag that would lock everyone out is not the one in force"
        );
        assert!(
            said.iter()
                .any(|s| s.contains("broken.toml") && s.contains("skipped")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|s| s.starts_with("orphan.toml")
                    && s.contains("identity.fingerprint is invalid")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|s| s.starts_with("Alice.toml") && s.contains("filenames must be lowercase")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|s| s.starts_with("typo.toml") && s.contains("send_mesgs")),
            "{said:?}"
        );

        // A password makes the flag the account's own again: the
        // password is the way in, and the key is refused.
        write(
            td.path(),
            "kiosk.toml",
            "password = \"pw\"\n[identity]\nfingerprint = \"6htgz65xb7yfs53dmhdanfmk7fgn995n1571rjnz8a36a1fks5z0\"\n\
             login = false\n",
        );
        for name in [
            "broken.toml",
            "orphan.toml",
            "Alice.toml",
            "typo.toml",
            "forged.toml",
        ] {
            std::fs::remove_file(td.path().join(name)).unwrap();
        }
        assert!(auth.audit().is_empty());
        assert!(!auth.lookup("kiosk").unwrap().identity.identity_login);
    }

    #[test]
    fn an_unsettled_stamp_is_not_remembered() {
        // The `settled` gate stops an unsettled stamp being *believed*;
        // it also has to stop it being *stored*. Two edits inside one
        // mtime tick with a lookup between them: the lookup records the
        // first file's fingerprint against a stamp that never changes
        // again, and once the tick passes the gate opens on stale data.
        let (td, auth) = backend();
        let fp = [8u8; 32];
        let mine = hl_identity::Fingerprint(fp).to_string();
        let other = hl_identity::Fingerprint([9u8; 32]).to_string();
        let file = |f: &str| format!("password = \"pw\"\n[identity]\nfingerprint = \"{f}\"\n");
        let path = td.path().join("alice.toml");
        let touch = |at: SystemTime| {
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(at)
                .unwrap()
        };
        // One mtime for both writes, as a filesystem with one-second
        // granularity would give them — and the same length either way,
        // because every fingerprint is 52 characters. `now` leaves the
        // whole second of slack before it settles, so a stall between
        // here and the lookup below cannot turn the case being tested
        // into a different one.
        let tick = SystemTime::now();
        write(td.path(), "alice.toml", &file(&other));
        touch(tick);
        let stamp = |at: SystemTime| FileStamp {
            len: std::fs::metadata(&path).unwrap().len(),
            modified: Some(at),
        };
        assert!(
            !settled(&stamp(tick), SystemTime::now()),
            "the case is a lookup while the file is still fresh"
        );
        assert!(auth.find_by_fingerprint(&fp).unwrap().is_none());
        write(td.path(), "alice.toml", &file(&mine));
        touch(tick);

        // Wait out the tick rather than guessing at it. The stamp is the
        // one the lookup above saw, so an index that kept it now answers
        // from it.
        while !settled(&stamp(tick), SystemTime::now()) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(
            auth.find_by_fingerprint(&fp).unwrap().unwrap().login,
            "alice",
            "an unsettled stamp must not be cached"
        );
    }

    #[test]
    fn identity_flags_and_reserved_names() {
        let (td, auth) = backend();
        write(
            td.path(),
            "alice.toml",
            "password = \"pw\"\n[identity]\nfingerprint = \"junk\"\nlogin = false\nallow_self_link = false\nreserve_name = true\n",
        );
        let a = auth.lookup("alice").unwrap();
        assert_eq!(
            a.identity.fingerprint, None,
            "unparseable fingerprint is ignored, not fatal"
        );
        assert!(
            !a.identity.identity_login && !a.identity.allow_self_link && a.identity.reserve_name
        );
        assert_eq!(auth.reserved_by("ALICE").unwrap(), Some("alice".into()));
        assert_eq!(auth.reserved_by("guest").unwrap(), None);
        assert_eq!(auth.reserved_by("../alice").unwrap(), None);
    }

    #[test]
    fn the_reserved_login_is_nobody_to_log_in_as() {
        // A migrated server's account file of the same name, password
        // and all, stops being a way in.
        let (td, auth) = backend();
        write(td.path(), "server.toml", "password = \"hunter2\"\n");
        let auth = auth.reserving("Server");
        assert!(matches!(
            auth.authenticate("server", Proof::Plain(b"hunter2")),
            Err(AuthError::NoSuchAccount)
        ));
        assert!(matches!(
            auth.lookup("SERVER"),
            Err(AuthError::NoSuchAccount)
        ));
    }

    #[test]
    fn a_login_beginning_with_at_is_left_to_roles() {
        let (td, auth) = backend();
        write(td.path(), "@old.toml", "password = \"pw\"\n");
        assert_eq!(
            auth.authenticate("@old", Proof::Plain(b"pw"))
                .unwrap()
                .login,
            "@old"
        );
        assert!(
            auth.audit()
                .iter()
                .any(|s| s.starts_with("@old.toml") && s.contains("reserved for roles")),
            "an account already holding one is named at startup"
        );
        assert_eq!(
            auth.authenticate("@mods", Proof::Plain(b"")).unwrap_err(),
            AuthError::NoSuchAccount
        );
    }

    #[test]
    fn an_inbox_follows_having_a_password_unless_told_otherwise() {
        let (td, auth) = backend();
        write(td.path(), "plain.toml", "password = \"pw\"\n");
        write(td.path(), "open.toml", "");
        write(
            td.path(),
            "quiet.toml",
            "password = \"pw\"\n[extra]\ninbox = false\n",
        );
        write(td.path(), "kiosk.toml", "[extra]\ninbox = true\n");

        let has = |l: &str, pw: &[u8]| auth.authenticate(l, Proof::Plain(pw)).unwrap().has_inbox;
        assert!(has("plain", b"pw"));
        assert!(!has("open", b""), "a shared door is not an address");
        assert!(!has("quiet", b"pw"));
        assert!(has("kiosk", b""));

        // Whether a person is behind the account is not the switch: news
        // authorship follows the password, whatever the mail policy says.
        let person =
            |l: &str, pw: &[u8]| auth.authenticate(l, Proof::Plain(pw)).unwrap().is_person();
        assert!(person("plain", b"pw"));
        assert!(!person("open", b""));
        assert!(person("quiet", b"pw"));
        assert!(!person("kiosk", b""));
    }

    #[test]
    fn the_directory_canonicalises_and_answers_one_none_for_two_questions() {
        let (td, auth) = backend();
        write(td.path(), "alice.toml", "password = \"pw\"\n");
        write(
            td.path(),
            "quiet.toml",
            "password = \"pw\"\n[extra]\ninbox = false\n",
        );

        assert_eq!(auth.inbox_account("AlIce"), Some(Mailbox::login("alice")));
        // "No such account" and "that account takes no mail" are the same
        // answer: the message path must not tell them apart.
        assert_eq!(auth.inbox_account("nobody"), None);
        assert_eq!(auth.inbox_account("quiet"), None);
        // A login that could never name a file is refused before the
        // filesystem is touched at all.
        assert_eq!(auth.inbox_account("../../etc/passwd"), None);
        assert_eq!(auth.inbox_account(""), None);
    }

    #[test]
    fn a_mailbox_is_found_by_its_fingerprint_whatever_the_login_is_now() {
        let (td, auth) = backend();
        let fp = [0x3cu8; 32];
        let text = format!(
            "password = \"pw\"\n[access]\nread_news = true\n[identity]\nfingerprint = \"{}\"\n",
            hl_identity::Fingerprint(fp)
        );
        write(td.path(), "alice.toml", &text);
        // Renamed since the subscription was made: the fingerprint is
        // the person, and the login the row was stamped with is history.
        std::fs::rename(td.path().join("alice.toml"), td.path().join("alicia.toml")).unwrap();
        let access = auth.mailbox_access(&Mailbox::identified("alice", fp));
        assert!(access.is_some_and(|a| a.has(bit::READ_NEWS)), "{access:?}");
        assert_eq!(
            auth.mailbox_access(&Mailbox::identified("alicia", [0x3du8; 32])),
            None,
            "another identity is nobody, whatever login it carries"
        );
    }

    #[test]
    fn an_account_is_found_for_moderation_whether_or_not_it_takes_mail() {
        let (td, auth) = backend();
        let fp = [0x4eu8; 32];
        write(
            td.path(),
            "boss.toml",
            &format!(
                "password = \"pw\"\n[access]\ncant_be_disconnected = true\n\
                 [extra]\ninbox = false\n[identity]\nfingerprint = \"{}\"\n",
                hl_identity::Fingerprint(fp)
            ),
        );
        // Nothing for mail: the account keeps none.
        assert_eq!(auth.inbox_account("boss"), None);
        assert_eq!(auth.mailbox_access(&Mailbox::identified("boss", fp)), None);
        // Everything for the ladder, by login and by key.
        let (mailbox, access) = auth.account("Boss").expect("by login");
        assert_eq!(mailbox, Mailbox::identified("boss", fp));
        assert!(access.has(bit::CANT_BE_DISCONNECTED));
        let (mailbox, access) = auth.account_by_key(&fp).unwrap().expect("by key");
        assert_eq!(mailbox.login, "boss");
        assert!(access.has(bit::CANT_BE_DISCONNECTED));
        assert_eq!(auth.account("nobody"), None);
        assert_eq!(auth.account_by_key(&[0x4fu8; 32]).unwrap(), None);
    }

    #[test]
    fn an_account_without_an_inbox_is_nobody_either_way() {
        let (td, auth) = backend();
        let fp = [0x5fu8; 32];
        write(
            td.path(),
            "quiet.toml",
            "password = \"pw\"\n[access]\nread_news = true\n[extra]\ninbox = false\n",
        );
        write(
            td.path(),
            "hush.toml",
            &format!(
                "password = \"pw\"\n[access]\nread_news = true\n[extra]\ninbox = false\n\
                 [identity]\nfingerprint = \"{}\"\n",
                hl_identity::Fingerprint(fp)
            ),
        );
        assert_eq!(auth.mailbox_access(&Mailbox::login("quiet")), None);
        assert_eq!(auth.mailbox_access(&Mailbox::identified("hush", fp)), None);
        // And the answers for "no such account" are the same `None`.
        assert_eq!(auth.mailbox_access(&Mailbox::login("nobody")), None);
        assert_eq!(auth.mailbox_access(&Mailbox::login("../quiet")), None);
    }

    /// What `key` resolves to: a named bit, `raw:N`, or an `[extra]` key.
    fn has(a: &Account, key: &str) -> bool {
        match key {
            "moderate" => a.moderate,
            "attach_news" => a.attach_news,
            "manage_roles" => a.manage_roles,
            "manage_rooms" => a.manage_rooms,
            _ => match key.strip_prefix("raw:") {
                Some(n) => a.access.has(n.parse().unwrap()),
                None => a.access.has(named_bit(key).unwrap()),
            },
        }
    }

    #[test]
    fn roles_grant_and_the_account_file_overrides_either_way() {
        const MEDIA: &str = "[role.r]\naccess = { send_media = true }\n";
        const HISTORY: &str = "[role.r]\naccess = { read_chat_history = true }\n";
        const READ: &str = "[role.r]\naccess = { read_chat = true }\n";
        const KICK: &str = "[role.r]\naccess = { disconnect_users = true }\n";
        const MODERATE: &str = "[role.r]\nextra = { moderate = true }\n";
        const RAW: &str = "[role.r]\naccess = { raw_bits = [61] }\n";
        const LISTED: &str = "roles = [\"r\"]\n";
        // The roles file, the account file, the key, what it resolves to.
        let rows: &[(&str, &str, &str, bool)] = &[
            (MEDIA, LISTED, "send_media", true),
            (
                MEDIA,
                "roles = [\"r\"]\n[access]\nsend_media = false\n",
                "send_media",
                false,
            ),
            (MEDIA, "", "send_media", false),
            ("", "[access]\nsend_media = true\n", "send_media", true),
            ("", "[access]\nsend_media = false\n", "send_media", false),
            ("", "", "send_media", false),
            // Bit 56 follows bit 9 where nothing names it.
            (
                "",
                "[access]\nread_chat = true\n",
                "read_chat_history",
                true,
            ),
            (
                "",
                "[access]\nread_chat = true\nread_chat_history = false\n",
                "read_chat_history",
                false,
            ),
            (READ, LISTED, "read_chat_history", true),
            (HISTORY, LISTED, "read_chat_history", true),
            (
                HISTORY,
                "roles = [\"r\"]\n[access]\nread_chat = true\nread_chat_history = false\n",
                "read_chat_history",
                false,
            ),
            (
                "",
                "[access]\nread_chat = true\nraw_deny = [56]\n",
                "read_chat_history",
                false,
            ),
            // A derived key derives from the bits as roles and file leave them.
            (KICK, LISTED, "moderate", true),
            (
                KICK,
                "roles = [\"r\"]\n[extra]\nmoderate = false\n",
                "moderate",
                false,
            ),
            (
                KICK,
                "roles = [\"r\"]\n[access]\ndisconnect_users = false\n",
                "moderate",
                false,
            ),
            (MODERATE, LISTED, "moderate", true),
            (
                MODERATE,
                "roles = [\"r\"]\n[extra]\nmoderate = false\n",
                "moderate",
                false,
            ),
            (MEDIA, LISTED, "attach_news", true),
            ("", "", "manage_roles", false),
            (
                "[role.r]\nextra = { manage_roles = true }\n",
                LISTED,
                "manage_roles",
                true,
            ),
            ("", "", "manage_rooms", false),
            (
                "[role.r]\nextra = { manage_rooms = true }\n",
                LISTED,
                "manage_rooms",
                true,
            ),
            (RAW, LISTED, "raw:61", true),
            (
                RAW,
                "roles = [\"r\"]\n[access]\nraw_deny = [61]\n",
                "raw:61",
                false,
            ),
            ("", "[access]\nraw_bits = [61]\n", "raw:61", true),
            // `everyone` reaches an account that lists nothing, the guest's.
            (
                "[role.everyone]\naccess = { read_news = true }\n",
                "name = \"guest\"\n",
                "read_news",
                true,
            ),
            (
                "[role.everyone]\naccess = { send_media = true }\n",
                "[access]\nsend_media = false\n",
                "send_media",
                false,
            ),
        ];
        for (roles, account, key, want) in rows {
            let roles = roles::parse(roles).unwrap();
            let file: AccountFile = toml::from_str(account).unwrap();
            let got = has(&file.into_account("x".into(), &roles), key);
            assert_eq!(
                got, *want,
                "{key} with roles {roles:?} and account {account:?}"
            );
        }
    }

    #[test]
    fn a_roles_file_that_would_grant_wrongly_does_not_load() {
        let rows = [
            ("[role.r]\nextra = { can_detach = true }\n", "one person"),
            ("[role.r]\nextra = { inbox = true }\n", "one person"),
            ("[role.r]\nextra = { personal = true }\n", "one person"),
            ("[role.r]\nextra = { pronouns = true }\n", "one person"),
            ("[role.r]\nextra = { flying = true }\n", "no [extra] key"),
            ("[role.Mods]\n", "lowercase"),
            ("[role.-mods]\n", "starting with"),
            (&*format!("[role.{}]\n", "a".repeat(31)), "1 to 30"),
            ("[role.muted]\nkind = \"restriction\"\n", "not supported"),
            (
                "[role.muted]\ndeny = { send_chat = true }\n",
                "not supported",
            ),
            ("[role.r]\naccess = { send_msg = true }\n", "no access key"),
            ("[role.r]\naccess = { raw_deny = [61] }\n", "raw_deny"),
            (
                &*format!("[role.r]\ntitle = \"{}\"\n", "t".repeat(32)),
                "31",
            ),
        ];
        for (text, said) in rows {
            let e = roles::parse(text).unwrap_err();
            assert!(e.contains(said), "{text:?}: {e}");
        }
    }

    #[test]
    fn personal_is_the_accounts_word_and_never_the_guests() {
        let td = tempfile::tempdir().unwrap();
        let p = "[extra]\npersonal = true\n";
        write(td.path(), "carol.toml", &format!("password = \"pw\"\n{p}"));
        write(td.path(), "guest.toml", &format!("password = \"pw\"\n{p}"));
        write(td.path(), "door.toml", p);
        let auth = FileAuth::new(td.path());
        let personal = |login: &str| {
            auth.authenticate(login, Proof::Plain(b"pw"))
                .unwrap()
                .config
                .personal
        };
        assert!(personal("carol"));
        assert!(
            !personal("guest"),
            "a shared password never merges strangers"
        );
        let said = auth.audit();
        for (login, told) in [("carol", false), ("guest", true), ("door", true)] {
            let ignored = format!("{login}.toml: extra.personal is ignored");
            assert_eq!(
                said.iter().any(|c| c.contains(&ignored)),
                told,
                "{login}: {said:?}"
            );
        }
    }

    #[test]
    fn an_unknown_role_is_told_and_grants_nothing() {
        let td = tempfile::tempdir().unwrap();
        let roles = td.path().join("roles.toml");
        let accounts = td.path().join("accounts");
        std::fs::create_dir(&accounts).unwrap();
        write(
            &accounts,
            "al.toml",
            "password = \"pw\"\nroles = [\"ghost\", \"staff\"]\n",
        );
        write(
            td.path(),
            "roles.toml",
            "[role.staff]\naccess = { send_media = true }\n",
        );
        let auth = FileAuth::new(&accounts).with_roles(&roles).unwrap();
        assert!(auth
            .audit()
            .iter()
            .any(|c| c.contains("al.toml: no role \"ghost\"")));
        write(
            td.path(),
            "roles.toml",
            "[role.everyone]\naccess = { read_news = true, disconnect_users = true }\n",
        );
        let said = FileAuth::new(&accounts).with_roles(&roles).unwrap().audit();
        assert!(
            said.iter()
                .any(|c| c.contains("everyone grants disconnect_users,")),
            "{said:?}"
        );
        let al = auth.lookup("al").unwrap();
        assert_eq!(al.roles, ["ghost", "staff"]);
        assert!(al.access.has(bit::SEND_MEDIA));

        write(
            td.path(),
            "roles.toml",
            "[role.staff]\nkind = \"restriction\"\n",
        );
        assert!(FileAuth::new(&accounts).with_roles(&roles).is_err());
    }

    #[test]
    fn no_password_reaches_a_bot() {
        let (td, auth) = backend();
        for (login, text) in [("kiosk", ""), ("handed", "password = \"pw\"\n")] {
            write(td.path(), &format!("{login}.toml"), text);
            let open = |pw: &[u8]| auth.authenticate(login, Proof::Plain(pw)).is_ok();
            assert!(
                open(b"") || open(b"pw"),
                "{login} logs in before it is a bot"
            );
            write(
                td.path(),
                &format!("{login}.toml"),
                &format!("bot = true\n{text}"),
            );
            let keyed: &dyn Fn(&str) -> bool = &|_| true;
            for proof in [Proof::Plain(b""), Proof::Plain(b"pw"), Proof::Keyed(keyed)] {
                assert_eq!(
                    auth.authenticate(login, proof).unwrap_err(),
                    AuthError::BadProof,
                    "{login}"
                );
            }
            let account = auth.lookup(login).unwrap();
            assert!(account.is_bot() && !account.has_password && !account.is_person());
        }
        assert!(auth
            .audit()
            .iter()
            .any(|c| c.starts_with("handed.toml: A bot account has no password.")));
    }

    #[test]
    fn no_identity_logs_in_to_a_bot() {
        let (td, auth) = backend();
        let fp = [5u8; 32];
        let text = format!(
            "[identity]\nfingerprint = \"{}\"\n",
            hl_identity::Fingerprint(fp)
        );
        write(td.path(), "relay.toml", &text);
        assert!(auth.lookup("relay").unwrap().identity.identity_login);
        write(td.path(), "relay.toml", &format!("bot = true\n{text}"));
        assert!(!auth.lookup("relay").unwrap().identity.identity_login);
        assert!(auth
            .audit()
            .iter()
            .any(|c| c.starts_with("relay.toml: A bot account has no linked identity.")));
    }
}
