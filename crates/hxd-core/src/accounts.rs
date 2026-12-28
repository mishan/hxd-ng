//! The accounts as the core file holds them, served from memory
//! (`docs/proposals/account-store.md` §5.2, §8): a view built from the
//! store at start and replaced only from what a commit read back, so no
//! login, lookup or mailbox question reads the disk. Passwords are
//! verified through the [`Verifier`]'s bound, HOPE proofs through the
//! [`HopeSecrets`].
//!
//! A write is decided from the view and committed with the facts it
//! was decided on as expectations, in the outbox's commit sequence, and
//! installed (§5.3): the view swapped for one with what the commit read
//! back. Telling the sessions stays the caller's, as it is for every
//! backend. A delete is one commit with its jobs, and its login and key
//! are held from a new account or link until those jobs are done (§4.4).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use crate::access::AccessBits;
use crate::account::resolve::{self, resolve, AccountRow, Role, Roles};
use crate::account_store::password::{
    self, Hasher, HopeSecrets, PasswordHash, Verifier, VerifyError,
};
use crate::account_store::{
    link, AccountStore, AnchorRow, Committed, Expect, RotationChange, RotationRow, Rows, Snapshot,
    StoreTx, StoredAccount, TxPart,
};
use crate::admin::EVERYONE;
use crate::inbox::{Mailbox, StoreError};
use crate::instrument::{TimedGuard, TimedMutex};
use crate::outbox::{owed, Act, Job, JobKind, JobQueue, MailboxKey, Outbox, StoreName};
use crate::relationships::{Part, Report};
use crate::roster::AttachRefused;
use crate::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AccountStamp, AdminError, AuthBackend,
    AuthError, LinkCheck, LinkOutcome, PreparedImport, Proof, RoleCheck, RoleEdit, RoleView,
    StampedAccount, UnlinkOutcome, WriteCheck,
};

pub mod rotations;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod sequence;
#[cfg(test)]
mod tests;

/// What a login or a write answers while the view is behind the store.
const STALE: &str = "busy: the accounts are behind their store until a restart";

/// How many password verifies run at once: each holds argon2's memory
/// for its run, and a handful already reach the CPU's throughput (§6.1),
/// so more only costs memory and latency.
pub fn verify_running() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get() / 2)
        .clamp(1, 6)
}

/// An account as the view holds it: its rows, and what they resolve to.
#[derive(PartialEq)]
struct Entry {
    stored: StoredAccount,
    account: Account,
}

impl Entry {
    fn stamped(&self) -> StampedAccount {
        StampedAccount {
            account: self.account.clone(),
            stamp: Some(AccountStamp {
                cred_gen: self.stored.cred_gen,
            }),
        }
    }
}

#[derive(Default, PartialEq)]
struct View {
    accounts: HashMap<String, Arc<Entry>>,
    by_fp: HashMap<[u8; 32], String>,
    /// The roles as the store holds them, and as they resolve, with
    /// `everyone` whether it holds it or not.
    stored_roles: BTreeMap<String, Role>,
    roles: Arc<Roles>,
    /// Each shared with the view before it by a commit that writes none.
    anchors: Arc<BTreeMap<[u8; 32], AnchorRow>>,
    rotations: Arc<BTreeMap<[u8; 32], RotationRow>>,
}

/// `held` with each row `rows` answers as it now reads.
fn with_rows<T: Clone>(
    held: &Arc<BTreeMap<[u8; 32], T>>,
    rows: &BTreeMap<[u8; 32], Option<T>>,
) -> Arc<BTreeMap<[u8; 32], T>> {
    if rows.is_empty() {
        return held.clone();
    }
    let mut next = (**held).clone();
    for (key, row) in rows {
        match row {
            Some(row) => next.insert(*key, row.clone()),
            None => next.remove(key),
        };
    }
    Arc::new(next)
}

impl View {
    fn build(snap: Snapshot) -> View {
        let mut view = View {
            roles: Arc::new(snap.roles.values().cloned().collect()),
            stored_roles: snap.roles,
            anchors: Arc::new(snap.anchors),
            rotations: Arc::new(snap.rotations),
            ..View::default()
        };
        for stored in snap.accounts.into_values() {
            view.put(stored);
        }
        view
    }

    fn put(&mut self, stored: StoredAccount) {
        let row = &stored.row;
        let account = resolve(
            row,
            stored.password.is_some(),
            stored.fingerprint,
            &self.roles,
        );
        if let Some(fp) = stored.fingerprint {
            self.by_fp.insert(fp, row.login.clone());
        }
        let entry = Arc::new(Entry { stored, account });
        self.accounts.insert(entry.stored.row.login.clone(), entry);
    }

    fn remove(&mut self, login: &str) {
        if let Some(fp) = self
            .accounts
            .remove(login)
            .and_then(|e| e.stored.fingerprint)
        {
            self.by_fp.remove(&fp);
        }
    }

    /// The next view: this one with each row `rows` answers as it now
    /// reads, and every account resolved again where a role changed.
    fn with(&self, rows: &Rows) -> View {
        let mut stored_roles = self.stored_roles.clone();
        for (name, role) in &rows.roles {
            match role {
                Some(role) => stored_roles.insert(name.clone(), role.clone()),
                None => stored_roles.remove(name),
            };
        }
        let roles = match rows.roles.is_empty() {
            true => self.roles.clone(),
            false => Arc::new(stored_roles.values().cloned().collect()),
        };
        let mut next = View {
            accounts: self.accounts.clone(),
            by_fp: self.by_fp.clone(),
            stored_roles,
            roles,
            anchors: with_rows(&self.anchors, &rows.anchors),
            rotations: with_rows(&self.rotations, &rows.rotations),
        };
        if !rows.roles.is_empty() {
            for entry in self.accounts.values() {
                next.put(entry.stored.clone());
            }
        }
        // Every touched login out before any is put back: a key moved
        // between two of them is the second's, whichever sorts first.
        for login in rows.accounts.keys() {
            next.remove(login);
        }
        for stored in rows.accounts.values().flatten() {
            next.put(stored.clone());
        }
        next
    }

    /// The accounts listing role `name`, every account for `everyone`,
    /// by login, the reserved one aside.
    fn holders(&self, name: &str, reserved: Option<&str>) -> Vec<&StoredAccount> {
        let mut held: Vec<&StoredAccount> = (self.accounts.values())
            .map(|e| &e.stored)
            .filter(|s| reserved != Some(s.row.login.as_str()))
            .filter(|s| name == EVERYONE || s.row.roles.iter().any(|r| r == name))
            .collect();
        held.sort_by(|a, b| a.row.login.cmp(&b.row.login));
        held
    }
}

/// A store's queue until the server's job writers are given
/// ([`Accounts::install_through`]), and for accounts served with none: a
/// job stays pending in the core, for the next start's replay.
struct NoJobs(StoreName);

impl JobQueue for NoJobs {
    fn store(&self) -> StoreName {
        self.0
    }
    fn push_job(&self, _: Job) {}
    fn holds(&self, _: i64) -> bool {
        false
    }
}

/// The parts that go with a change of `login`'s link in its commit, asked
/// for once the change is decided: an error refuses it.
pub(crate) type With<'a> = &'a dyn Fn(&str) -> Result<Vec<TxPart>, AuthError>;

/// Run in a commit's install, once the view is swapped and before its jobs
/// are queued.
pub(crate) type Installed<'a> = &'a dyn Fn(&Committed);

/// The accounts service: the three account traits, answered from the
/// view.
pub struct Accounts {
    store: Arc<dyn AccountStore>,
    /// The commit sequence, the job writers' once the server runs them.
    outbox: RwLock<Arc<Outbox>>,
    view: RwLock<Arc<View>>,
    hasher: Arc<Hasher>,
    verifier: Verifier,
    hope: Option<HopeSecrets>,
    /// The server's own login, which nobody logs in as or looks up.
    reserved: Option<String>,
    /// Held from a write's read of the view through its install, so a
    /// rehash at a login does not move a generation a write decided on.
    writes: TimedMutex<()>,
    /// Held over the commit that writes a commitment or notes a rotation
    /// moved, so none is written twice. A rotation's own is written under
    /// `Core::friend_writes`.
    anchor_writes: TimedMutex<()>,
    unwritten: Mutex<rotations::Unwritten>,
    /// The logins whose secret did not open, said once a run each.
    unopened: Mutex<HashSet<String>>,
    /// Every login and key a purge job not yet done names, and perhaps
    /// some whose jobs are done since: read again from the store before
    /// one is refused.
    held: Mutex<BTreeSet<MailboxKey>>,
    /// Where a test holds a delete, a read of an account or the roles, or
    /// a lookup by login, for what lands beside it.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) park: crate::relationships::failing::Park,
}

/// The logins and keys a deleted account's mailbox is purged under: its
/// key's and its bare login's, which a claim not yet made leaves keyed
/// by the login alone.
pub fn purged_with(of: &Mailbox) -> Vec<Mailbox> {
    let bare = of.fingerprint.map(|_| Mailbox::login(of.login.clone()));
    std::iter::once(of.clone()).chain(bare).collect()
}

/// What the purge jobs `store` holds undone name.
fn purges_owed(store: &dyn AccountStore) -> Result<BTreeSet<MailboxKey>, StoreError> {
    let mut names = BTreeSet::new();
    for s in StoreName::ALL {
        let owed = (store.jobs(s, 0)?.into_iter())
            .filter(|r| !r.done && r.job.spec.kind() == JobKind::Purge);
        names.extend(owed.flat_map(|r| r.job.spec.names()));
    }
    Ok(names)
}

impl Accounts {
    /// A link of `login` to `fingerprint`, a client's held to whether the
    /// account allows linking itself, the operator's not, in one commit
    /// with what `with` answers.
    pub(crate) fn link_with(
        &self,
        login: &str,
        fingerprint: &[u8; 32],
        operator: bool,
        with: With<'_>,
        installed: Installed<'_>,
    ) -> Result<LinkOutcome, AuthError> {
        let writing = self.writing().map_err(auth_failed)?;
        let entry = self.entry(if login.is_empty() { "guest" } else { login });
        let entry = entry.ok_or(AuthError::NoSuchAccount)?;
        let account = entry.account.clone();
        if account.identity.fingerprint == Some(*fingerprint) {
            return Ok(LinkOutcome::Already(account));
        }
        // A password-less account has nothing to prove: the empty
        // password, which reaches it, would hand it to whoever asked.
        if !account.has_password
            || account.identity.fingerprint.is_some()
            || !(operator || account.identity.allow_self_link)
        {
            return Ok(LinkOutcome::Refused(account));
        }
        if let Some(other) = self.find_by_fingerprint(fingerprint)? {
            return Ok(LinkOutcome::Taken(other));
        }
        self.linkable(fingerprint).map_err(auth_failed)?;
        (self.not_held(MailboxKey::Key(*fingerprint))).map_err(auth_failed)?;
        let login = &entry.stored.row.login;
        let mut parts = with(login)?;
        parts.push(link::link(login, *fingerprint));
        let expect = vec![
            Expect::Generation(login.clone(), entry.stored.generation),
            Expect::Unlinked(*fingerprint),
            Expect::NoRotationFrom(*fingerprint),
        ];
        (self.write_then(&writing, expect, parts, installed))
            .and_then(|()| self.resolved(login))
            .map(LinkOutcome::Linked)
            .map_err(auth_failed)
    }

    /// The link to `fingerprint` cleared, from the account `only_if` names
    /// alone where it names one, in one commit with what `with` answers.
    pub(crate) fn unlink_with(
        &self,
        fingerprint: &[u8; 32],
        only_if: Option<&str>,
        with: With<'_>,
        installed: Installed<'_>,
    ) -> Result<UnlinkOutcome, AuthError> {
        let writing = self.writing().map_err(auth_failed)?;
        let view = self.view();
        let named = |l: &&String| only_if.is_none_or(|only| only.eq_ignore_ascii_case(l));
        let login = view.by_fp.get(fingerprint).filter(named);
        let Some(entry) = login.and_then(|l| self.entry(l)) else {
            return Ok(UnlinkOutcome::NotLinked);
        };
        if !entry.account.has_password {
            return Ok(UnlinkOutcome::WouldOrphan(entry.account.clone()));
        }
        let login = &entry.stored.row.login;
        let mut parts = with(login)?;
        parts.push(link::unlink(login));
        let expect = vec![Expect::Generation(login.clone(), entry.stored.generation)];
        (self.write_then(&writing, expect, parts, installed)).map_err(auth_failed)?;
        Ok(UnlinkOutcome::Unlinked(entry.account.clone()))
    }

    /// [`AuthBackend::find_or_create_linked`], a create in one commit with
    /// what `with` answers.
    pub(crate) fn create_linked_with(
        &self,
        proposed: &str,
        name: &str,
        fingerprint: &[u8; 32],
        access: AccessBits,
        with: With<'_>,
        installed: Installed<'_>,
    ) -> Result<(Account, bool), AuthError> {
        let writing = self.writing().map_err(auth_failed)?;
        if let Some(existing) = self.find_by_fingerprint(fingerprint)? {
            return Ok((existing, false));
        }
        self.linkable(fingerprint).map_err(auth_failed)?;
        (self.not_held(MailboxKey::Key(*fingerprint))).map_err(auth_failed)?;
        let base: String = (proposed.to_ascii_lowercase().chars())
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .take(24)
            .collect();
        let base = match base.trim_start_matches(['.', '-']) {
            "" => format!("id-{}", hl_identity::Fingerprint(*fingerprint).short()),
            base => base.to_owned(),
        };
        // `guest` is the login an empty one resolves to, and the server's
        // own is never logged in to: an identity given either would hold
        // a login that refuses it.
        let view = self.view();
        let mut free = None;
        for l in std::iter::once(base.clone()).chain((2..=1000).map(|n| format!("{base}-{n}"))) {
            if valid_login(&l)
                && !resolve::is_reserved_login(&l)
                && self.reserved.as_ref() != Some(&l)
                && !view.accounts.contains_key(&l)
                && !(self.holds(MailboxKey::Login(l.clone()))).map_err(auth_failed)?
            {
                free = Some(l);
                break;
            }
        }
        let login = free.ok_or_else(|| AuthError::Backend(format!("no free login for {base}")))?;
        let row = AccountRow {
            login: login.clone(),
            name: Some(name.to_owned()),
            access: resolve::own_access(&BTreeMap::new(), access, view.roles.granted(&[]), None),
            ..AccountRow::default()
        };
        let expect = vec![
            Expect::Absent(login.clone()),
            Expect::Unlinked(*fingerprint),
            Expect::NoRotationFrom(*fingerprint),
        ];
        let mut parts = with(&login)?;
        parts.push(TxPart::CreateAccount(row, SystemTime::now()));
        parts.push(link::link(&login, *fingerprint));
        (self.write_then(&writing, expect, parts, installed))
            .and_then(|()| self.resolved(&login))
            .map(|a| (a, true))
            .map_err(auth_failed)
    }

    /// A prepared account made, its password and its link in one commit with
    /// what `with` answers; `None` where the login has an account already
    /// and `if_absent` leaves it as it is.
    pub(crate) fn import_with(
        &self,
        prepared: PreparedImport,
        if_absent: bool,
        with: With<'_>,
        installed: Installed<'_>,
    ) -> Result<Option<Account>, AdminError> {
        let PreparedImport {
            mut row,
            password,
            fingerprint,
        } = prepared;
        let login = row.login.clone();
        if !valid_login(&login) || self.reserved.as_ref() == Some(&login) {
            return Err(AdminError::InvalidLogin);
        }
        if let Some(why) = resolve::bot_refusal(&row, password.is_some(), fingerprint.is_some()) {
            return Err(AdminError::BadBot(why));
        }
        let writing = self.writing().map_err(admin_failed)?;
        let view = self.view();
        if view.accounts.contains_key(&login) {
            return match if_absent {
                true => Ok(None),
                false => Err(AdminError::Exists),
            };
        }
        // A role deleted while the password hashed is dropped, as one
        // missing when the file was read is; the caller reports either.
        row.roles.retain(|r| view.stored_roles.contains_key(r));
        let keys = fingerprint.map(MailboxKey::Key);
        for name in std::iter::once(MailboxKey::Login(login.clone())).chain(keys) {
            self.not_held(name).map_err(admin_failed)?;
        }
        let mut expect = vec![Expect::Absent(login.clone())];
        let mut parts = vec![TxPart::CreateAccount(row, SystemTime::now())];
        parts.extend(password);
        if let Some(fp) = fingerprint {
            if let Some(other) = view.by_fp.get(&fp) {
                return Err(AdminError::Backend(format!(
                    "the identity is linked to {other} already"
                )));
            }
            self.linkable(&fp).map_err(admin_failed)?;
            expect.extend([Expect::Unlinked(fp), Expect::NoRotationFrom(fp)]);
            parts.push(link::link(&login, fp));
            parts.extend(with(&login).map_err(|e| AdminError::Backend(e.to_string()))?);
        }
        (self.write_then(&writing, expect, parts, installed))
            .and_then(|()| self.resolved(&login))
            .map(Some)
            .map_err(admin_failed)
    }

    /// The accounts `store` holds. At most `running` verifies run at once
    /// and `waiting` more wait; `hope` is given while HOPE is on and its
    /// key opens.
    pub fn open(
        store: Arc<dyn AccountStore>,
        hasher: Arc<Hasher>,
        running: usize,
        waiting: usize,
        hope: Option<HopeSecrets>,
        reserved: Option<&str>,
    ) -> Result<Accounts, StoreError> {
        let view = View::build(store.load()?);
        if hope.is_some() {
            let unsealed = (view.accounts.values())
                .filter(|e| e.stored.password.is_some() && e.stored.hope.is_none())
                .count();
            if unsealed > 0 {
                tracing::info!(
                    "{unsealed} accounts have a password and no HOPE secret: their HOPE \
                     logins are refused until each password is next set"
                );
            }
        }
        let queues = StoreName::ALL.map(|s| Arc::new(NoJobs(s)) as Arc<dyn JobQueue>);
        Ok(Accounts {
            held: Mutex::new(purges_owed(&*store)?),
            store,
            outbox: RwLock::new(Arc::new(Outbox::new(queues.into()))),
            view: RwLock::new(Arc::new(view)),
            verifier: Verifier::new(hasher.clone(), running, waiting),
            hasher,
            hope,
            reserved: reserved.map(str::to_ascii_lowercase),
            writes: TimedMutex::named("AccountsWrites", ()),
            anchor_writes: TimedMutex::named("AnchorWrites", ()),
            unwritten: Mutex::default(),
            unopened: Mutex::new(HashSet::new()),
            #[cfg(any(test, feature = "test-support"))]
            park: Default::default(),
        })
    }

    pub(crate) fn at(&self, _point: &'static str) {
        #[cfg(any(test, feature = "test-support"))]
        self.park.at(_point);
    }

    /// Commit through `outbox`, whose queues are the job writers', from
    /// now on: given before any commit takes a place, since two sequences
    /// would not order their installs against each other, and never over
    /// a stale one, whose staleness the swap would hide.
    pub fn install_through(&self, outbox: Arc<Outbox>) -> Result<(), StoreError> {
        let mut held = self.outbox.write().unwrap_or_else(|e| e.into_inner());
        if held.places_taken() > 0 || held.is_stale() {
            return Err(StoreError("the accounts have committed already".into()));
        }
        *held = outbox;
        Ok(())
    }

    fn outbox(&self) -> Arc<Outbox> {
        self.outbox
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn view(&self) -> Arc<View> {
        self.view.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The account `login` names, case aside; never the reserved one.
    fn entry(&self, login: &str) -> Option<Arc<Entry>> {
        let login = login.to_ascii_lowercase();
        if self.reserved.as_deref() == Some(login.as_str()) {
            return None;
        }
        self.view().accounts.get(&login).cloned()
    }

    /// The key `login`'s account links, if any; `None` where there is no
    /// such account. From the view, so it never fails.
    pub(crate) fn key_of(&self, login: &str) -> Option<Option<[u8; 32]>> {
        self.entry(login).map(|e| e.stored.fingerprint)
    }

    /// The generation of `login`'s account, which every write of it moves
    /// on: a key given up and taken back in between reads the same.
    pub(crate) fn generation_of(&self, login: &str) -> Option<u64> {
        self.entry(login).map(|e| e.stored.generation)
    }

    /// Whether a login that read `read` may attach a session acting under
    /// `key`: `Ok` with the account as it reads now where that has changed,
    /// or why not. The key is the one the account links, or none where it
    /// links none: a change of the link ends the sessions of any other.
    ///
    /// Asked under the roster lock, so it reads memory alone and takes no
    /// lock another is taken under: a write swaps the view before it tells
    /// the roster, so a session attached before the swap is told, and one
    /// attached after is judged by what the write left.
    pub(crate) fn admits(
        &self,
        read: &StampedAccount,
        key: Option<[u8; 32]>,
    ) -> Result<Option<Account>, AttachRefused> {
        let login = &read.account.login;
        let Some(stamp) = read.stamp else {
            tracing::error!(login, "a login attached with no stamp of its account");
            return Err(AttachRefused::Server("no stamp"));
        };
        if self.outbox().is_stale() {
            return Err(AttachRefused::Server("the accounts are behind their store"));
        }
        let entry = self
            .entry(login)
            .ok_or(AttachRefused::Account("the account is gone"))?;
        if entry.stored.cred_gen != stamp.cred_gen {
            return Err(AttachRefused::Account("its credentials changed"));
        }
        // The guest's key is its transport's, which no account links.
        if login != "guest" && entry.stored.fingerprint != key {
            return Err(AttachRefused::Relinked);
        }
        Ok((entry.account != read.account).then(|| entry.account.clone()))
    }

    /// The hold a write takes, refused while an install left the view
    /// behind the store: a write decided from it could undo what the
    /// store took.
    #[track_caller]
    fn writing(&self) -> Result<TimedGuard<'_, ()>, StoreError> {
        let held = self.writes.lock().unwrap_or_else(|e| e.into_inner());
        match self.outbox().is_stale() {
            true => Err(StoreError(STALE.into())),
            false => Ok(held),
        }
    }

    /// Commit `tx` in the commit sequence and install it: the view
    /// swapped, in the sequence's order, for one with what the commit
    /// read back. The caller holds the locks §9 gives its act, and tells
    /// the sessions. A failed commit changes nothing.
    pub fn commit(&self, tx: &StoreTx) -> Result<Committed, StoreError> {
        self.commit_then(tx, |_| {})
    }

    /// [`Self::commit`], `then` run in the install once the view is
    /// swapped, before the commit's jobs are queued.
    fn commit_then(
        &self,
        tx: &StoreTx,
        then: impl FnOnce(&Committed),
    ) -> Result<Committed, StoreError> {
        if self.outbox().is_stale() {
            return Err(StoreError(STALE.into()));
        }
        let pending = self.outbox().commit(&*self.store, tx)?;
        let committed = pending.committed.clone();
        pending.install(|c| {
            let next = Arc::new(self.view().with(&c.rows));
            *self.view.write().unwrap_or_else(|e| e.into_inner()) = next;
            then(c);
        });
        Ok(committed)
    }

    /// Whether a purge job not yet done names `name`, under a write's
    /// hold: a delete adds to what is held under it, and only a job's
    /// `JobDone` takes away.
    fn holds(&self, name: MailboxKey) -> Result<bool, StoreError> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if !held.contains(&name) {
            return Ok(false);
        }
        *held = purges_owed(&*self.store)?;
        Ok(held.contains(&name))
    }

    /// Refused as busy while a purge job naming `name` is undone: until
    /// the separate stores' writes queue behind their jobs (slice 6), an
    /// account made or linked under it would be given what the purge has
    /// not yet taken, or lose what it writes before the purge runs.
    fn not_held(&self, name: MailboxKey) -> Result<(), StoreError> {
        match self.holds(name.clone())? {
            true => Err(StoreError(format!(
                "busy: {name:?} waits for a deleted account's purge"
            ))),
            false => Ok(()),
        }
    }

    /// Refused where no account may come to link `key`: one that has rotated
    /// away, and one an unfinished rotation lands on, which would then wait
    /// for as long as the account linked it, its own account's rows with it.
    fn linkable(&self, key: &[u8; 32]) -> Result<(), StoreError> {
        if self.rotated_to(key).is_some() {
            return Err(StoreError("the identity has rotated to another key".into()));
        }
        match self.unfinished(Some(key)).is_empty() {
            true => Ok(()),
            false => Err(StoreError(
                "busy: a rotation to the identity has not finished".into(),
            )),
        }
    }

    /// Whether the view is what a fresh load of the store builds.
    #[cfg(any(test, feature = "test-support"))]
    pub fn view_is_loaded(&self) -> bool {
        *self.view() == View::build(self.store.load().unwrap())
    }

    /// Commit `parts` over `expect` under the hold of `_writing`, as a
    /// write decided from the view it read.
    fn write(
        &self,
        writing: &TimedGuard<'_, ()>,
        expect: Vec<Expect>,
        parts: Vec<TxPart>,
    ) -> Result<(), StoreError> {
        self.write_then(writing, expect, parts, &|_| {})
    }

    /// [`Self::write`], `installed` run in its install.
    fn write_then(
        &self,
        _writing: &TimedGuard<'_, ()>,
        expect: Vec<Expect>,
        parts: Vec<TxPart>,
        installed: Installed<'_>,
    ) -> Result<(), StoreError> {
        (self.commit_then(&StoreTx { expect, parts }, installed)).map(drop)
    }

    /// The account `login` resolves to in the view.
    fn resolved(&self, login: &str) -> Result<Account, StoreError> {
        (self.view().accounts.get(login))
            .map(|e| e.account.clone())
            .ok_or_else(|| StoreError(format!("{login}: not in the view after its write")))
    }

    /// `login`'s hash `from` made again at this build's parameters, from
    /// the password that has just verified against it. The store takes
    /// it only while the account still holds `from`, so a password set
    /// since is kept, with its secret. A login goes on whatever becomes
    /// of it.
    fn rehash(&self, login: &str, given: &[u8], from: &PasswordHash) {
        let parts = match self.verifier.rehash_blocking(login, given, from) {
            Ok(Some(part)) => vec![part],
            Ok(None) => return,
            Err(e) => return tracing::warn!(login, "rehash: {e}"),
        };
        if let Err(e) = (self.writing()).and_then(|w| self.write(&w, Vec::new(), parts)) {
            tracing::info!(login, "rehash not made: {e}");
        }
    }

    fn plain(&self, login: &str, given: &[u8]) -> Result<Arc<Entry>, AuthError> {
        let entry = self.entry(login);
        let hash = entry.as_ref().and_then(|e| e.stored.password.clone());
        let verified = match self.verifier.verify_blocking(hash.as_ref(), given) {
            Ok(verified) => verified,
            Err(VerifyError::Unreadable) => {
                tracing::warn!(login, "a stored password hash this build does not verify");
                false
            }
            Err(VerifyError::Busy) => return Err(AuthError::Busy),
            Err(e) => return Err(AuthError::Backend(e.to_string())),
        };
        let entry = entry.ok_or(AuthError::NoSuchAccount)?;
        let s = &entry.stored;
        // An account whose only credential is a linked identity, or a
        // bot, which has none, is not reached by a password, "" included.
        let ok = match &hash {
            _ if s.row.bot => false,
            Some(_) => verified,
            None => given.is_empty() && s.fingerprint.is_none(),
        };
        if !ok {
            return Err(AuthError::BadProof);
        }
        if let Some(h) = hash.filter(|h| !self.hasher.is_current(h)) {
            self.rehash(&entry.account.login, given, &h);
        }
        Ok(entry)
    }

    fn keyed(&self, login: &str, check: &dyn Fn(&str) -> bool) -> Result<Arc<Entry>, AuthError> {
        let entry = self.entry(login);
        let Some(entry) = entry else {
            if let Some(h) = &self.hope {
                let _ = h.check(login, None, check);
            }
            return Err(AuthError::NoSuchAccount);
        };
        let s = &entry.stored;
        let ok = match (&self.hope, &s.password) {
            // No secret reaches a bot, whatever its row holds: it costs
            // what a wrong password does.
            (Some(h), _) if s.row.bot => {
                let _ = h.check(&s.row.login, None, check);
                false
            }
            _ if s.row.bot => false,
            (_, None) => s.fingerprint.is_none() && check(""),
            (None, Some(_)) => false,
            (Some(h), Some(_)) => match h.check(&s.row.login, s.hope.as_ref(), check) {
                Ok(ok) => ok,
                Err(password::Unopened) => {
                    let mut said = self.unopened.lock().unwrap_or_else(|e| e.into_inner());
                    if said.insert(s.row.login.clone()) {
                        tracing::warn!(login = %s.row.login, "its HOPE secret does not open");
                    }
                    false
                }
            },
        };
        ok.then_some(entry).ok_or(AuthError::BadProof)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Accounts {
    /// The accounts `store` holds, with the least argon2 allows and no
    /// HOPE.
    pub fn for_test(store: Arc<dyn AccountStore>) -> Arc<Accounts> {
        let hasher = Arc::new(Hasher::cheap());
        Arc::new(Accounts::open(store, hasher, 1, 1, None, None).unwrap())
    }

    /// `parts` committed and installed, decided on nothing and told to
    /// nobody: a change no act of the core made.
    pub fn put(&self, parts: Vec<TxPart>) {
        let expect = Vec::new();
        self.commit(&StoreTx { expect, parts }).unwrap();
    }

    /// `login`'s account as a login reads it, whatever its credential.
    pub fn stamped(&self, login: &str) -> StampedAccount {
        self.entry(login).expect("an account").stamped()
    }

    /// Every password check refused busy until the answer is dropped,
    /// as when the verifier's places are all taken.
    pub fn hold_verifies(&self) -> tokio::sync::SemaphorePermit<'_> {
        self.verifier.hold_all()
    }

    /// How many jobs the store holds undone for the stores `of`.
    pub fn undone_jobs(&self, of: &[StoreName]) -> usize {
        let jobs = of.iter().map(|s| self.store.jobs(*s, 0).unwrap());
        jobs.flatten().filter(|r| !r.done).count()
    }
}

/// The parts that make `login`'s account granting `access`, with a
/// password nothing verifies, linking `fp` where given.
#[cfg(any(test, feature = "test-support"))]
pub fn account_parts(login: &str, access: AccessBits, fp: Option<[u8; 32]>) -> Vec<TxPart> {
    let row = row_granting(login, access);
    let mut parts = vec![
        TxPart::CreateAccount(row, SystemTime::UNIX_EPOCH),
        password::set_for_test(login, "$argon2id$unverified", None),
    ];
    parts.extend(fp.map(|fp| link::link(login, fp)));
    parts
}

/// A row of `login` granting exactly `access`.
#[cfg(any(test, feature = "test-support"))]
pub fn row_granting(login: &str, access: AccessBits) -> AccountRow {
    AccountRow {
        login: login.into(),
        access: (0..64)
            .filter(|b| access.has(*b))
            .map(|b| (b, true))
            .collect(),
        ..AccountRow::default()
    }
}

impl std::fmt::Debug for Accounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (f.debug_struct("Accounts"))
            .field("accounts", &self.view().accounts.len())
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

/// A login as an account file could be named: what an administrator may
/// ask for by name.
fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 31
        && (login.bytes())
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
        && !login.starts_with('.')
}

/// `check` as what goes with a link: a refusal, or nothing.
fn alone(check: LinkCheck<'_>) -> impl Fn(&str) -> Result<Vec<TxPart>, AuthError> + '_ {
    move |_| check().map(|()| Vec::new())
}

pub(crate) fn auth_failed(e: StoreError) -> AuthError {
    AuthError::Backend(e.to_string())
}

fn admin_failed(e: StoreError) -> AdminError {
    AdminError::Backend(e.to_string())
}

/// An account as the mailbox rule keys it, and what it may do.
fn keyed(account: &Account) -> (Mailbox, AccessBits) {
    let mailbox = match account.identity.fingerprint {
        Some(fp) => Mailbox::identified(account.login.clone(), fp),
        None => Mailbox::login(account.login.clone()),
    };
    (mailbox, account.access)
}

impl AuthBackend for Accounts {
    fn authenticate(&self, login: &str, proof: Proof<'_>) -> Result<Account, AuthError> {
        Ok(self.authenticate_stamped(login, proof)?.account)
    }

    fn authenticate_stamped(
        &self,
        login: &str,
        proof: Proof<'_>,
    ) -> Result<StampedAccount, AuthError> {
        // A view behind its store may hold a password changed since.
        if self.outbox().is_stale() {
            return Err(AuthError::Backend(STALE.into()));
        }
        let login = if login.is_empty() { "guest" } else { login };
        let entry = match proof {
            Proof::Plain(given) => self.plain(login, given),
            Proof::Keyed(check) => self.keyed(login, check),
        };
        Ok(entry?.stamped())
    }

    /// The logins a HOPE proof can be for: those with a secret, and those
    /// with no password, which the empty one opens.
    fn logins(&self) -> Result<Vec<String>, AuthError> {
        let view = self.view();
        let mut logins: Vec<String> = (view.accounts.values())
            .filter(|e| e.stored.password.is_none() || e.stored.hope.is_some())
            .map(|e| e.stored.row.login.clone())
            .filter(|l| self.reserved.as_ref() != Some(l))
            .collect();
        logins.sort();
        Ok(logins)
    }

    fn lookup(&self, login: &str) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        let entry = self.entry(login).ok_or(AuthError::NoSuchAccount)?;
        Ok(entry.account.clone())
    }

    fn find_by_fingerprint(&self, fingerprint: &[u8; 32]) -> Result<Option<Account>, AuthError> {
        let found = self.find_by_fingerprint_stamped(fingerprint)?;
        Ok(found.map(|read| read.account))
    }

    fn find_by_fingerprint_stamped(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<StampedAccount>, AuthError> {
        if self.outbox().is_stale() {
            return Err(AuthError::Backend(STALE.into()));
        }
        // The login and its account from one view, so a key moved between
        // the two reads cannot name another's account. A bot is no key's:
        // the store refuses it one, and mail routed by key never reaches it.
        let view = self.view();
        let login =
            (view.by_fp.get(fingerprint)).filter(|l| self.reserved.as_deref() != Some(l.as_str()));
        Ok(login
            .and_then(|l| view.accounts.get(l))
            .filter(|e| !e.stored.row.bot)
            .map(|e| e.stamped()))
    }

    fn link_identity(
        &self,
        login: &str,
        fingerprint: &[u8; 32],
        check: LinkCheck<'_>,
    ) -> Result<LinkOutcome, AuthError> {
        self.link_with(login, fingerprint, false, &alone(check), &|_| {})
    }

    fn unlink_identity(
        &self,
        fingerprint: &[u8; 32],
        check: LinkCheck<'_>,
    ) -> Result<UnlinkOutcome, AuthError> {
        self.unlink_with(fingerprint, None, &alone(check), &|_| {})
    }

    fn rotate_link(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<Option<Account>, AuthError> {
        let writing = self.writing().map_err(auth_failed)?;
        // A purge owed either key would look for rows the rotation moved
        // out, or take rows it moved in.
        for key in [from, to] {
            self.not_held(MailboxKey::Key(*key)).map_err(auth_failed)?;
        }
        let view = self.view();
        let Some(entry) = view.by_fp.get(from).and_then(|l| view.accounts.get(l)) else {
            return Ok(None);
        };
        let login = &entry.stored.row.login;
        if let Some(other) = view.by_fp.get(to) {
            tracing::warn!(
                "{login}: its identity rotated to a key that account {other} already links; left as it was"
            );
            return Ok(None);
        }
        let expect = vec![
            Expect::Generation(login.clone(), entry.stored.generation),
            Expect::Unlinked(*to),
        ];
        (self.write(&writing, expect, vec![link::link(login, *to)]))
            .and_then(|()| self.resolved(login))
            .map(Some)
            .map_err(auth_failed)
    }

    fn find_or_create_linked(
        &self,
        proposed: &str,
        name: &str,
        fingerprint: &[u8; 32],
        access: AccessBits,
        check: LinkCheck<'_>,
    ) -> Result<(Account, bool), AuthError> {
        self.create_linked_with(proposed, name, fingerprint, access, &alone(check), &|_| {})
    }

    fn reserved_by(&self, name: &str) -> Result<Option<String>, AuthError> {
        let entry = self.entry(name).filter(|e| e.account.identity.reserve_name);
        Ok(entry.map(|e| e.account.login.clone()))
    }
}

impl AccountAdmin for Accounts {
    fn prepare_import(
        &self,
        row: AccountRow,
        password: Option<&str>,
        fingerprint: Option<[u8; 32]>,
    ) -> Result<PreparedImport, AdminError> {
        let password = (password.filter(|p| !p.is_empty()))
            .map(|p| password::set(&row.login, p, &self.hasher, self.hope.as_ref()))
            .transpose()
            .map_err(|e| AdminError::Backend(e.to_string()))?;
        Ok(PreparedImport {
            row,
            password,
            fingerprint,
        })
    }

    fn read_account(&self, login: &str) -> Result<Account, AdminError> {
        self.at("read");
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Err(AdminError::InvalidLogin);
        }
        let entry = self.entry(&login).ok_or(AdminError::NoSuchAccount)?;
        Ok(entry.account.clone())
    }

    fn list_accounts(&self) -> Result<Vec<Account>, AdminError> {
        let view = self.view();
        let mut all: Vec<Account> = (view.accounts.values())
            .filter(|e| self.reserved.as_ref() != Some(&e.stored.row.login))
            .map(|e| e.account.clone())
            .collect();
        all.sort_by(|a, b| a.login.cmp(&b.login));
        Ok(all)
    }

    fn write_account(
        &self,
        edit: &AccountEdit,
        check: WriteCheck<'_>,
    ) -> Result<Account, AdminError> {
        let login = edit.login.to_ascii_lowercase();
        if !valid_login(&login) || self.reserved.as_ref() == Some(&login) || login.starts_with('@')
        {
            return Err(AdminError::InvalidLogin);
        }
        // Hashed before the hold: an argon2 run is the slow part.
        let password = match edit.password.as_deref() {
            Some("") => Some(password::clear(&login)),
            Some(p) => Some(
                password::set(&login, p, &self.hasher, self.hope.as_ref())
                    .map_err(|e| AdminError::Backend(e.to_string()))?,
            ),
            None => None,
        };
        let writing = self.writing().map_err(admin_failed)?;
        let view = self.view();
        let stored = view.accounts.get(&login).map(|e| &e.stored);
        let existing = view.accounts.get(&login).map(|e| &e.account);
        if stored.is_none() {
            (self.not_held(MailboxKey::Login(login.clone()))).map_err(admin_failed)?;
        }
        let mut row = stored.map_or_else(
            || AccountRow {
                login: login.clone(),
                ..AccountRow::default()
            },
            |s| s.row.clone(),
        );
        if let Some(name) = &edit.name {
            row.name = Some(name.clone());
        }
        if let Some(bot) = edit.bot {
            row.bot = bot;
        }
        row.extra.extend(edit.extra.iter().cloned());
        row.roles = resolve::edit_roles(row.roles, &edit.roles, &view.roles)?;
        let access = (edit.access)
            .map(|sent| resolve::merge_shown(sent, edit.shown, existing))
            .map(|a| resolve::keep_bot_messaging(a, existing));
        if let Some((grant, deny)) = edit.overrides {
            row.access = resolve::overrides(grant, deny);
        } else if let Some(access) = access {
            let baseline = view.roles.granted(&row.roles);
            row.access = resolve::own_access(&row.access, access, baseline, edit.editor_tier);
        }
        let has_password = match &password {
            Some(TxPart::Password(p)) => p.hash().is_some(),
            _ => stored.is_some_and(|s| s.password.is_some()),
        };
        let fingerprint = stored.and_then(|s| s.fingerprint);
        let after = resolve(&row, has_password, fingerprint, &view.roles);
        check(existing, &after)?;
        if let Some(why) = resolve::bot_refusal(&row, has_password, fingerprint.is_some()) {
            return Err(AdminError::BadBot(why));
        }
        let (expect, part) = match stored {
            Some(s) => (
                Expect::Generation(login.clone(), s.generation),
                TxPart::UpdateAccount(row),
            ),
            None => (
                Expect::Absent(login.clone()),
                TxPart::CreateAccount(row, SystemTime::now()),
            ),
        };
        // A new account has no password to clear.
        let password = password.filter(|_| has_password || stored.is_some());
        let parts = std::iter::once(part).chain(password).collect();
        (self.write(&writing, vec![expect], parts))
            .and_then(|()| self.resolved(&login))
            .map_err(admin_failed)
    }

    fn write_pronouns(&self, login: &str, pronouns: Option<&str>) -> Result<Account, AdminError> {
        self.read_account(login)?;
        let writing = self.writing().map_err(admin_failed)?;
        let entry = self.entry(login).ok_or(AdminError::NoSuchAccount)?;
        let row = AccountRow {
            pronouns: pronouns.map(str::to_owned),
            ..entry.stored.row.clone()
        };
        let login = &row.login.clone();
        let expect = vec![Expect::Generation(login.clone(), entry.stored.generation)];
        (self.write(&writing, expect, vec![TxPart::UpdateAccount(row)]))
            .and_then(|()| self.resolved(login))
            .map_err(admin_failed)
    }

    fn write_role(
        &self,
        edit: &RoleEdit,
        create: bool,
        check: RoleCheck<'_>,
    ) -> Result<RoleView, AdminError> {
        if let Some(refused) = resolve::role_edit_refusal(edit) {
            return Err(refused);
        }
        let writing = self.writing().map_err(admin_failed)?;
        let view = self.view();
        let before = view.roles.get(&edit.name);
        match (before, create) {
            (Some(_), true) => return Err(AdminError::Exists),
            (None, false) => return Err(AdminError::NoSuchRole),
            _ => {}
        }
        let role = resolve::edit_role(
            before.cloned().unwrap_or_else(|| Role::empty(&edit.name)),
            edit,
        );
        // Its holders as they read now, and as the write would leave them:
        // a bit it grants may bring others that derive from it.
        let roles: Roles = (view.roles.iter().filter(|r| r.name != role.name))
            .chain([&role])
            .cloned()
            .collect();
        let holders = view.holders(&edit.name, self.reserved.as_deref());
        let now: Vec<Account> = (holders.iter())
            .map(|s| view.accounts[&s.row.login].account.clone())
            .collect();
        let then: Vec<Account> = (holders.iter())
            .map(|s| resolve(&s.row, s.password.is_some(), s.fingerprint, &roles))
            .collect();
        check(
            before.map(Role::view).as_ref(),
            Some(&role.view()),
            &now,
            &then,
        )?;
        let stored = view.stored_roles.get(&edit.name).cloned();
        let expect = vec![Expect::RoleIs(edit.name.clone(), stored)];
        (self.write(&writing, expect, vec![TxPart::PutRole(role.clone())]))
            .map_err(admin_failed)?;
        Ok(role.view())
    }

    fn delete_role(&self, name: &str, check: RoleCheck<'_>) -> Result<(), AdminError> {
        if name == EVERYONE {
            return Err(AdminError::BadRole(
                "everyone is every account, and cannot be deleted.",
            ));
        }
        let writing = self.writing().map_err(admin_failed)?;
        let view = self.view();
        let role = view.roles.get(name).ok_or(AdminError::NoSuchRole)?;
        let holders: Vec<Account> = (view.holders(name, self.reserved.as_deref()).iter())
            .map(|s| view.accounts[&s.row.login].account.clone())
            .collect();
        // Taking a role away brings nothing with it, so there is nobody to
        // check as the delete leaves them.
        check(Some(&role.view()), None, &holders, &[])?;
        let expect = vec![Expect::RoleIs(
            name.to_owned(),
            view.stored_roles.get(name).cloned(),
        )];
        (self.write(&writing, expect, vec![TxPart::DeleteRole(name.to_owned())]))
            .map_err(admin_failed)
    }

    /// [`Self::delete_committing`] with the relationships of
    /// [`purged_with`]'s mailboxes: a rotation's moved key, and who is
    /// told, are the core's.
    fn delete_account(
        &self,
        login: &str,
        check: &dyn Fn(&Account) -> Result<(), AdminError>,
    ) -> Result<(), AdminError> {
        let with = |account: &Account| {
            check(account)?;
            let purged = purged_with(&keyed(account).0).into_iter().map(Part::Purge);
            Ok(vec![TxPart::Relationships(
                purged.collect(),
                Report::none(),
            )])
        };
        self.delete_committing(login, &with, &|_| {})
            .expect("served")
            .map(drop)
    }

    /// The account, its mail and message reactions under each of
    /// [`purged_with`]'s mailboxes, and every separate store's purge, in
    /// one commit, decided on the account at its generation.
    fn delete_committing(
        &self,
        login: &str,
        with: &dyn Fn(&Account) -> Result<Vec<TxPart>, AdminError>,
        installed: &dyn Fn(&Account),
    ) -> Option<Result<Account, AdminError>> {
        Some((|| {
            self.at("delete");
            let account = self.read_account(login)?;
            let _writing = self.writing().map_err(admin_failed)?;
            let entry = self
                .entry(&account.login)
                .ok_or(AdminError::NoSuchAccount)?;
            let (account, login) = (&entry.account, &entry.stored.row.login);
            let of = keyed(account).0;
            let mut jobs = owed(Act::Delete(&of));
            let mut parts = vec![TxPart::DeleteAccount(login.clone())];
            parts.extend(purged_with(&of).into_iter().map(TxPart::Purge));
            // Left to be finished later, a rotation half done would move its
            // predecessor's rows under a key nobody links.
            for of in self.half_rotated(&of) {
                jobs.extend(owed(Act::Delete(&of)));
                let from = of.fingerprint.expect("a rotated key");
                parts.push(TxPart::Rotation(RotationChange::Moved(from)));
                parts.push(TxPart::Purge(of));
            }
            parts.extend(with(account)?);
            // Held before the commit: one that fails leaves only what the
            // next refusal reads again.
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            held.extend(jobs.iter().flat_map(|j| j.names()));
            drop(held);
            parts.extend(jobs.into_iter().map(TxPart::Job));
            let expect = vec![Expect::Generation(login.clone(), entry.stored.generation)];
            let tx = StoreTx { expect, parts };
            (self.commit_then(&tx, |_| installed(account))).map_err(admin_failed)?;
            Ok(account.clone())
        })())
    }

    /// What the account's row names, in bit order, then its `[extra]`.
    fn own_keys(&self, login: &str) -> Result<Vec<String>, AdminError> {
        self.read_account(login)?;
        let entry = self.entry(login).ok_or(AdminError::NoSuchAccount)?;
        let row = &entry.stored.row;
        let (mut own, mut raw, mut deny) = (Vec::new(), Vec::new(), Vec::new());
        for (b, on) in &row.access {
            match crate::access::NAMES.iter().find(|(_, n)| n == b) {
                Some((name, _)) => own.push(format!("{name}={on}")),
                None if *on => raw.push(b.to_string()),
                None => deny.push(b.to_string()),
            }
        }
        for (key, bits) in [("raw_bits", raw), ("raw_deny", deny)] {
            if !bits.is_empty() {
                own.push(format!("{key}=[{}]", bits.join(", ")));
            }
        }
        own.extend(row.extra.iter().map(|(k, v)| format!("extra.{k}={v}")));
        Ok(own)
    }

    fn roles(&self) -> Vec<RoleView> {
        self.at("roles");
        let mut all: Vec<RoleView> = self.view().roles.iter().map(|r| r.view()).collect();
        all.sort_by(|a, b| b.position.cmp(&a.position).then(a.name.cmp(&b.name)));
        all
    }
}

impl AccountDirectory for Accounts {
    fn inbox_account(&self, login: &str) -> Option<Mailbox> {
        self.at("naming");
        // An empty login addresses nobody, never the guest.
        let entry = self.entry(login).filter(|e| e.account.has_inbox);
        let found = entry.map(|e| keyed(&e.account).0);
        self.at("by login");
        found
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        let account = match who.fingerprint {
            // Whatever the account is called now.
            Some(fp) => self.find_by_fingerprint(&fp).ok()??,
            // An unidentified mailbox names an account with no identity:
            // one linked since is addressed by its key.
            None => (self.entry(&who.login))
                .filter(|e| e.stored.fingerprint.is_none())?
                .account
                .clone(),
        };
        account.has_inbox.then_some(account.access)
    }

    fn account(&self, login: &str) -> Option<(Mailbox, AccessBits)> {
        let found = self.entry(login).map(|e| keyed(&e.account));
        self.at("by login");
        found
    }

    fn account_by_login(&self, login: &str) -> Result<Option<(Mailbox, AccessBits)>, StoreError> {
        Ok(self.account(login))
    }

    fn account_by_key(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<(Mailbox, AccessBits)>, StoreError> {
        let found = self.find_by_fingerprint(fingerprint).ok().flatten();
        Ok(found.as_ref().map(keyed))
    }
}
