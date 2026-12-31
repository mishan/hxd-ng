//! The outbox (`docs/proposals/account-store.md` §4.4): what an account
//! act owes a separate store, written as a job in the act's own core
//! commit, queued on the store's writer at the act's install in commit
//! order ([`Outbox`]), and applied by the store in a transaction that
//! also moves its marker, so a job is applied once whatever crashes or
//! is restored ([`JobStore`], [`replay`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use crate::account_store::{AccountStore, StoreTx, TxPart};
use crate::avatar::{AvatarOwner, AvatarStore};
use crate::history::{ChatLog, LineId};
use crate::inbox::{Mailbox, StoreError};
use crate::news::NewsStore;
use crate::push::{Device, PushStore};

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
pub mod harness;
mod install;
mod serve;
mod writer;

pub use install::{Live, Outbox, Pending};
pub use serve::JobStores;
pub(crate) use serve::{StoreQueue, Writers};
#[cfg(any(test, feature = "test-support"))]
pub use writer::Ablated;
pub use writer::{Answer, JobQueue, LiveOp, ReadTicket, Refused, Running, Stepped, Writer};

/// A store an account act can owe something.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StoreName {
    History,
    News,
    Avatars,
    Push,
}

impl StoreName {
    pub const ALL: [StoreName; 4] = [
        StoreName::History,
        StoreName::News,
        StoreName::Avatars,
        StoreName::Push,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            StoreName::History => "history",
            StoreName::News => "news",
            StoreName::Avatars => "avatars",
            StoreName::Push => "push",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|n| n.as_str() == s)
    }

    /// The `store_meta` key of this store's marker, in the file that
    /// serves it: one per store, since several can share a file.
    pub fn marker(self) -> String {
        format!("applied_through:{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    /// What the store holds of a mailbox goes.
    Purge,
    /// A login's rows become its key's.
    Claim,
    /// A key's rows become its successor's.
    Rotate,
}

impl JobKind {
    pub fn code(self) -> i64 {
        match self {
            JobKind::Purge => 0,
            JobKind::Claim => 1,
            JobKind::Rotate => 2,
        }
    }

    pub fn from_code(code: i64) -> Option<Self> {
        [JobKind::Purge, JobKind::Claim, JobKind::Rotate]
            .into_iter()
            .find(|k| k.code() == code)
    }
}

/// One job, naming what its commit fixed: the mailbox's login (none for
/// a key no account links), its key, and a claim's or rotation's
/// destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSpec {
    store: StoreName,
    kind: JobKind,
    login: Option<String>,
    fp: Option<[u8; 32]>,
    to_fp: Option<[u8; 32]>,
}

impl JobSpec {
    pub fn purge(store: StoreName, of: &Mailbox) -> Self {
        JobSpec {
            store,
            kind: JobKind::Purge,
            login: Some(of.login.clone()),
            fp: of.fingerprint,
            to_fp: None,
        }
    }

    pub fn claim(store: StoreName, login: &str, fp: [u8; 32]) -> Self {
        JobSpec {
            store,
            kind: JobKind::Claim,
            login: Some(login.to_string()),
            fp: Some(fp),
            to_fp: None,
        }
    }

    pub fn rotate(store: StoreName, login: Option<&str>, from: [u8; 32], to: [u8; 32]) -> Self {
        JobSpec {
            store,
            kind: JobKind::Rotate,
            login: login.map(str::to_string),
            fp: Some(from),
            to_fp: Some(to),
        }
    }

    /// A job as a store row reads, refused where its kind lacks what it
    /// names.
    pub fn read(
        store: StoreName,
        kind: JobKind,
        login: Option<String>,
        fp: Option<[u8; 32]>,
        to_fp: Option<[u8; 32]>,
    ) -> Result<Self, StoreError> {
        let whole = match kind {
            JobKind::Purge => login.is_some() && to_fp.is_none(),
            JobKind::Claim => login.is_some() && fp.is_some() && to_fp.is_none(),
            JobKind::Rotate => fp.is_some() && to_fp.is_some(),
        };
        if !whole {
            return Err(StoreError(format!("a {kind:?} job missing what it names")));
        }
        Ok(JobSpec {
            store,
            kind,
            login,
            fp,
            to_fp,
        })
    }

    pub fn store(&self) -> StoreName {
        self.store
    }
    pub fn kind(&self) -> JobKind {
        self.kind
    }
    pub fn login(&self) -> Option<&str> {
        self.login.as_deref()
    }
    pub fn fp(&self) -> Option<[u8; 32]> {
        self.fp
    }
    pub fn to_fp(&self) -> Option<[u8; 32]> {
        self.to_fp
    }

    /// A purge's mailbox; a claim's source.
    pub fn mailbox(&self) -> Mailbox {
        Mailbox {
            login: self.login.clone().unwrap_or_default(),
            fingerprint: self.fp,
        }
    }

    /// Every mailbox the job touches: what a live write or a read under
    /// one of them waits behind.
    pub fn names(&self) -> Vec<MailboxKey> {
        let login = self.login.clone().map(MailboxKey::Login);
        let keys = [self.fp, self.to_fp]
            .into_iter()
            .flatten()
            .map(MailboxKey::Key);
        login.into_iter().chain(keys).collect()
    }
}

/// A mailbox as the separate stores key its rows: by its key where it
/// has one, else by its login.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum MailboxKey {
    Login(String),
    Key([u8; 32]),
}

impl From<&Mailbox> for MailboxKey {
    fn from(m: &Mailbox) -> Self {
        match m.fingerprint {
            Some(fp) => MailboxKey::Key(fp),
            None => MailboxKey::Login(m.login.clone()),
        }
    }
}

/// An account act that owes the separate stores something.
#[derive(Debug, Clone, Copy)]
pub enum Act<'a> {
    Delete(&'a Mailbox),
    /// A link, an operator's link, or the import's of a linked account.
    Claim {
        login: &'a str,
        fp: [u8; 32],
    },
    /// A rotation moved: `login` is the account linking `from`, if one
    /// does.
    Rotate {
        login: Option<&'a str>,
        from: [u8; 32],
        to: [u8; 32],
    },
}

/// The jobs `act` owes, one per store it touches (§4.4's table): a claim
/// owes avatars nothing, an account's avatar being keyed by its login.
pub fn owed(act: Act<'_>) -> Vec<JobSpec> {
    StoreName::ALL
        .into_iter()
        .filter_map(|store| match act {
            Act::Delete(of) => Some(JobSpec::purge(store, of)),
            Act::Claim { .. } if store == StoreName::Avatars => None,
            Act::Claim { login, fp } => Some(JobSpec::claim(store, login, fp)),
            Act::Rotate { login, from, to } => Some(JobSpec::rotate(store, login, from, to)),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub id: i64,
    pub spec: JobSpec,
}

/// A job as the core lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRow {
    pub job: Job,
    pub done: bool,
}

/// What one op of a job did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// At or below the marker: applied before, and left alone.
    Skipped,
    /// Part of it, in a transaction of its own; the marker stays below.
    More(Told),
    /// The rest of it, the marker moved to it in the same transaction.
    Done(Told),
}

/// What an op changed that someone outside its store is told of, once
/// it commits (§7.2's follow-ups): the lines whose reactions a history
/// job took or merged, owed their rooms' summaries, and the devices a
/// push job took or moved, told to the gateway.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Told {
    pub lines: Vec<LineId>,
    pub devices: Vec<Device>,
}

impl Told {
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.devices.is_empty()
    }

    pub fn extend(&mut self, more: Told) {
        self.lines.extend(more.lines);
        self.devices.extend(more.devices);
    }
}

/// A separate store as a job's writer sees it.
pub trait JobStore: Send + Sync + 'static {
    /// The highest of `store`'s jobs this store has applied, 0 for none.
    fn applied_through(&self, store: StoreName) -> Result<i64, StoreError>;
    /// One op of `job`, in one transaction: at most `budget` rows where
    /// the job can be cut, and the op that finishes it sets the marker
    /// to its id. A job at or below the marker is left alone: applying a
    /// purge again would take a later account's rows.
    fn apply_job(&self, job: &Job, budget: usize) -> Result<Applied, StoreError>;
}

/// The jobs owed to `name` that `store` has not applied, done or pending
/// alike, applied in id order; then every pending one marked done, those
/// a crash left applied and unrecorded among them. A store not
/// configured has nothing applied, so its jobs hold nobody's place; one
/// restored from an older copy, or brought back after being absent, is
/// brought forward the same way before it serves. Answers how many were
/// applied.
pub fn replay<S: JobStore + ?Sized>(
    core: &dyn AccountStore,
    store: Option<&S>,
    name: StoreName,
    budget: usize,
) -> Result<usize, StoreError> {
    let marker = match store {
        Some(s) => s.applied_through(name)?,
        None => i64::MAX,
    };
    let rows = core.jobs(name, 0)?;
    let mut applied = 0;
    if let Some(s) = store {
        for row in rows.iter().filter(|r| r.job.id > marker) {
            while matches!(s.apply_job(&row.job, budget)?, Applied::More(_)) {}
            applied += 1;
        }
    }
    let pending: Vec<i64> = (rows.iter())
        .filter(|r| !r.done)
        .map(|r| r.job.id)
        .collect();
    if !pending.is_empty() {
        core.commit(&StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Settle(pending)],
        })?;
    }
    Ok(applied)
}

/// What a job does to a store, by the store's own methods: the memory
/// stores' half of [`JobStore`], through [`Marked`].
pub trait Owes: Send + Sync + 'static {
    const STORE: StoreName;
    fn owe(&self, job: &JobSpec) -> Result<Told, StoreError>;
}

fn reactor(fp: [u8; 32]) -> Mailbox {
    Mailbox::identified("", fp)
}

fn both(job: &JobSpec) -> ([u8; 32], [u8; 32]) {
    (job.fp.unwrap_or_default(), job.to_fp.unwrap_or_default())
}

impl Owes for dyn ChatLog {
    const STORE: StoreName = StoreName::History;
    fn owe(&self, job: &JobSpec) -> Result<Told, StoreError> {
        let login = Mailbox::login(job.login().unwrap_or_default());
        let mut lines = match job.kind {
            JobKind::Purge => {
                let mut lines = self.forget_reactions(&job.mailbox(), UNIX_EPOCH)?;
                lines.extend(self.forget_reactions(&login, UNIX_EPOCH)?);
                lines
            }
            JobKind::Claim => self.rekey_reactions(&login, &job.mailbox())?,
            JobKind::Rotate => {
                let (from, to) = both(job);
                self.rekey_reactions(&reactor(from), &reactor(to))?
            }
        };
        lines.sort_unstable();
        lines.dedup();
        Ok(Told {
            lines,
            ..Told::default()
        })
    }
}

impl Owes for dyn NewsStore {
    const STORE: StoreName = StoreName::News;
    fn owe(&self, job: &JobSpec) -> Result<Told, StoreError> {
        let (from, to) = both(job);
        match job.kind {
            // What a session under no key followed is the account's too.
            JobKind::Purge => {
                let bare = Mailbox::login(job.login().unwrap_or_default());
                self.subs_purge(&[job.mailbox(), bare]).map(drop)
            }
            JobKind::Claim => self
                .subs_claim(job.login().unwrap_or_default(), &from)
                .map(drop),
            JobKind::Rotate => {
                self.subs_rotate(&from, &to)?;
                self.authors_rotate(&from, &to).map(drop)
            }
        }
        .map(|()| Told::default())
    }
}

impl Owes for dyn AvatarStore {
    const STORE: StoreName = StoreName::Avatars;
    fn owe(&self, job: &JobSpec) -> Result<Told, StoreError> {
        let (from, to) = both(job);
        match job.kind {
            JobKind::Purge => {
                let login = job.login().unwrap_or_default().to_string();
                self.save(&AvatarOwner::Account(login), None)
            }
            JobKind::Claim => Ok(()),
            JobKind::Rotate => self.rotate_identity(&from, &to),
        }
        .map(|()| Told::default())
    }
}

impl Owes for dyn PushStore {
    const STORE: StoreName = StoreName::Push;
    fn owe(&self, job: &JobSpec) -> Result<Told, StoreError> {
        let (from, to) = both(job);
        let devices = match job.kind {
            // What a session under no key registered is the account's too.
            JobKind::Purge => {
                let bare = Mailbox::login(job.login().unwrap_or_default());
                self.devices_purge(&[job.mailbox(), bare])?
            }
            JobKind::Claim => self.devices_claim(job.login().unwrap_or_default(), &from)?,
            JobKind::Rotate => self.devices_rotate(&from, &to)?,
        };
        Ok(Told {
            devices,
            ..Told::default()
        })
    }
}

/// A memory store with its marker beside it, taken around each job, so
/// the marker moves with the job's effect as a SQLite store's does in
/// its transaction. A memory store's op is never cut.
pub struct Marked<S: ?Sized> {
    pub store: Arc<S>,
    applied: Mutex<BTreeMap<StoreName, i64>>,
}

impl<S: ?Sized> Marked<S> {
    pub fn new(store: Arc<S>) -> Self {
        Marked {
            store,
            applied: Mutex::default(),
        }
    }
}

impl<S: Owes + ?Sized> JobStore for Marked<S> {
    fn applied_through(&self, store: StoreName) -> Result<i64, StoreError> {
        Ok(self
            .applied
            .lock()
            .unwrap()
            .get(&store)
            .copied()
            .unwrap_or(0))
    }

    fn apply_job(&self, job: &Job, _budget: usize) -> Result<Applied, StoreError> {
        if job.spec.store != S::STORE {
            return Err(StoreError(format!(
                "a {} job given to the {} store",
                job.spec.store.as_str(),
                S::STORE.as_str()
            )));
        }
        let mut applied = self.applied.lock().unwrap();
        let marker = applied.entry(S::STORE).or_default();
        if job.id <= *marker {
            return Ok(Applied::Skipped);
        }
        let told = self.store.owe(&job.spec)?;
        *marker = job.id;
        Ok(Applied::Done(told))
    }
}

#[cfg(test)]
mod tests;
