//! One transaction across the core file (`docs/proposals/account-store.md`
//! §5.1): the parts an act writes together, applied all or none by
//! whichever store holds the core's data, so a change that touches the
//! inbox, the relationships and the bans at once never lands half made.
//!
//! The account parts write the account rows (§4.2); the foreign parts are
//! each the composite an act runs today as separate calls.

use std::time::SystemTime;

use crate::account::resolve::{AccountRow, Role};
use crate::ban::Ban;
use crate::inbox::{Mailbox, MessageRef, StoreError};
use crate::outbox::{Job, JobRow, JobSpec, StoreName};
use crate::relationships::{self, Cause, Did, Left, Rekeyed, Report, Work};

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
pub mod failing;
pub mod link;
pub mod memory;
pub mod password;
pub mod rows;
pub mod token;

pub use memory::MemoryDb;
pub use rows::{
    AnchorRow, Expect, ReadRows, RotationChange, RotationRow, RotationState, Rows, Snapshot,
    StoredAccount, Touched,
};

/// The store of the core file, as one transaction.
pub trait AccountStore: Send + Sync + 'static {
    /// Everything the view is built from: every account with its rows,
    /// the roles, the anchors, the rotations and `store_meta`.
    fn load(&self) -> Result<Snapshot, StoreError>;
    /// Check every expectation, then apply every part, in the order
    /// [`StoreTx::ordered`] gives whatever order they are listed in, in
    /// one transaction (one lock hold in memory), each reading inside it
    /// what it reads; answer each in the order listed, and each account
    /// row touched as it then reads. Any failure, an unmet expectation
    /// included, changes nothing.
    fn commit(&self, tx: &StoreTx) -> Result<Committed, StoreError> {
        self.commit_then(tx, &mut || {})
    }
    /// [`Self::commit`], calling `then` once the commit has succeeded and
    /// before another can begin: what takes the commit sequence's next
    /// value (`Outbox::commit`), so that sequence is the commit order.
    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError>;
    /// The jobs owed to `store` above id `above`, done or pending, in id
    /// order; a skipped one is never listed.
    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError>;
}

#[derive(Debug, Clone, Default)]
pub struct StoreTx {
    pub expect: Vec<Expect>,
    pub parts: Vec<TxPart>,
}

#[derive(Debug, Clone)]
pub enum TxPart {
    /// A new account, made at the time given. Its roles must exist.
    CreateAccount(AccountRow, SystemTime),
    /// Replaces an existing account's row, its own bits, extras and
    /// roles; never its password or its link.
    UpdateAccount(AccountRow),
    /// The account and every row of it.
    DeleteAccount(String),
    Password(password::PasswordChange),
    /// A password's hash made again, its credential unchanged.
    Rehash(password::Rehash),
    Link(link::LinkChange),
    Token(token::TokenChange),
    /// Made or replaced.
    PutRole(Role),
    /// Taken out of every account that lists it.
    DeleteRole(String),
    ClearHopeSecrets(password::AllSecrets),
    /// A successor commitment; a second for one identity is refused.
    Anchor {
        identity: [u8; 32],
        successor: [u8; 32],
        via_next: bool,
    },
    Rotation(RotationChange),
    /// The inbox's purge: mail to and from the mailbox, and its message
    /// reactions.
    Purge(Mailbox),
    /// The login's rows stamped with the fingerprint: the relationships'
    /// claim and the merge's restamp of the inbox, the inbox's claim, and
    /// its message reactions moved. What the fold leaves to settle is
    /// owed by a [`TxPart::Relationships`] beside it, which runs after.
    Claim {
        login: String,
        fp: [u8; 32],
    },
    /// [`crate::inbox::MessageStore::unlinked`].
    InboxUnlinked {
        login: String,
        fp: [u8; 32],
    },
    /// [`relationships::RelationshipStore::write`].
    Relationships(Vec<relationships::Part>, Report),
    /// A rotation's move of the core's rows from `from` to `to`, `to`
    /// already resolved to where its rows went: the inbox's rotate and
    /// message reactions, the relationships' `rotate_reporting` of
    /// `report` owing `owe`, the merge's restamp, and every ban on `from`
    /// standing at `now` placed on `to`.
    RotateRows {
        from: [u8; 32],
        to: [u8; 32],
        now: SystemTime,
        report: Report,
        owe: Vec<(Work, Cause)>,
    },
    Meta(MetaKey, Vec<u8>),
    /// An `owed_job` row: what the act owes a separate store (§4.4).
    Job(JobSpec),
    /// A job the store has applied, by its marker, recorded done. An id
    /// already done is left as it was; one never written is refused.
    JobDone(i64),
    /// [`TxPart::JobDone`] for each, as a writer batches them.
    Settle(Vec<i64>),
    /// Fails the commit once this many parts have been applied, for a
    /// test of all or nothing.
    #[cfg(any(test, feature = "test-support"))]
    Fail {
        after: usize,
    },
}

impl TxPart {
    /// Whether this part writes the account rows rather than another
    /// store's.
    pub fn is_account(&self) -> bool {
        self.rank() < 8
    }

    /// Where a part falls in the store's order. A purge goes before a
    /// move, so what it deletes is the old holder's and never what a
    /// move brought; the relationship writes after both, so what they
    /// owe or read lands where the rows now are.
    ///
    /// The account parts go first, in the order the schema checks each
    /// statement in: deletes before creates, roles before the accounts
    /// that list them, a link or a password taken away before what it
    /// would stand in the way of, an account made before it is given one.
    fn rank(&self) -> u8 {
        match self {
            TxPart::DeleteAccount(_) => 0,
            TxPart::DeleteRole(_) => 1,
            TxPart::PutRole(_) => 2,
            TxPart::Link(l) if l.fingerprint().is_none() => 3,
            TxPart::Password(p) if p.hash().is_none() => 3,
            TxPart::ClearHopeSecrets(_) => 4,
            TxPart::CreateAccount(..) | TxPart::UpdateAccount(_) => 5,
            TxPart::Link(_) | TxPart::Password(_) | TxPart::Rehash(_) => 6,
            TxPart::Token(_) | TxPart::Anchor { .. } | TxPart::Rotation(_) => 7,
            TxPart::Purge(_) => 8,
            TxPart::Claim { .. } | TxPart::InboxUnlinked { .. } => 9,
            TxPart::RotateRows { .. } => 10,
            TxPart::Relationships(..) => 11,
            TxPart::Meta(..) => 12,
            TxPart::Job(_) | TxPart::JobDone(_) | TxPart::Settle(_) => 13,
            #[cfg(any(test, feature = "test-support"))]
            TxPart::Fail { .. } => u8::MAX,
        }
    }
}

/// A `store_meta` key the core writes through a commit; the placements
/// and the origin are written once at start and never here, and
/// [`rows::HOPE_KEY_ID`] only with the secrets it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaKey {
    Bootstrapped,
    Imported,
    /// The successors file imported: written once, apart from
    /// [`MetaKey::Imported`], which older builds wrote without it.
    SuccessorsImported,
    /// Every account that linked a key before its link owed the separate
    /// stores its claim has been owed it since.
    ClaimsOwed,
    /// The last login of those owed so far.
    ClaimsOwedThrough,
}

impl MetaKey {
    pub fn as_str(self) -> &'static str {
        match self {
            MetaKey::Bootstrapped => "bootstrapped",
            MetaKey::Imported => "imported",
            MetaKey::SuccessorsImported => "successors_imported",
            MetaKey::ClaimsOwed => "claims_owed",
            MetaKey::ClaimsOwedThrough => "claims_owed_through",
        }
    }
}

/// What a commit's parts answered, in the order they were listed, and
/// each account row they touched as it now reads.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Committed {
    pub answers: Vec<Answer>,
    pub rows: Rows,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A purge's: how much mail went.
    Purged(usize),
    Claimed(Moved),
    Wrote(Vec<Did>, Vec<Left>),
    /// A rotation's: what moved, what it left of its report's pairs and
    /// then of each edge it ended, and the bans placed on the successor.
    Rotated {
        moved: Moved,
        left: Vec<Left>,
        bans: Vec<Ban>,
    },
    /// A job's: its id.
    Job(i64),
    Nothing,
}

/// What a claim or a rotation moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moved {
    /// The mail rows re-stamped.
    pub mail: usize,
    /// The messages that lost a reaction to the merge, for telling.
    pub lost: Vec<MessageRef>,
    pub rekeyed: Rekeyed,
    /// The messages re-stamped onto what `rekeyed.merged` kept.
    pub restamped: usize,
}

impl Committed {
    /// The jobs `tx` wrote, with their ids, in id order.
    pub fn jobs(&self, tx: &StoreTx) -> Vec<Job> {
        let mut jobs: Vec<Job> = (tx.parts.iter().zip(&self.answers))
            .filter_map(|(p, a)| match (p, a) {
                (TxPart::Job(spec), Answer::Job(id)) => Some(Job {
                    id: *id,
                    spec: spec.clone(),
                }),
                _ => None,
            })
            .collect();
        jobs.sort_by_key(|j| j.id);
        jobs
    }
}

impl StoreTx {
    /// The parts in the store's order, each with its place in the list:
    /// parts of one kind in the order listed.
    pub fn ordered(&self) -> Vec<(usize, &TxPart)> {
        let mut parts: Vec<_> = self.parts.iter().enumerate().collect();
        parts.sort_by_key(|(_, p)| p.rank());
        parts
    }

    /// Refused unless every expectation is met by `rows`, read inside the
    /// transaction the parts will run in.
    pub fn check(&self, rows: &dyn ReadRows) -> Result<(), StoreError> {
        for e in &self.expect {
            if !e.met(rows)? {
                return Err(StoreError(format!("expectation unmet: {e:?}")));
            }
        }
        Ok(())
    }

    /// Whether a part writes an account row, so the commit takes a
    /// generation from the counter.
    pub fn writes_accounts(&self) -> bool {
        self.parts.iter().any(TxPart::is_account)
    }

    /// Apply each part with `apply` in the store's order, answered in
    /// the order listed: the one walk both stores make, so they agree on
    /// the order and on where a test's failure falls. `apply` adds to the
    /// touched rows what a part touches beyond what it names (a deleted
    /// role's holders); the caller reads them back into the answer.
    pub fn apply(
        &self,
        mut apply: impl FnMut(&TxPart, &mut Touched) -> Result<Answer, StoreError>,
    ) -> Result<(Committed, Touched), StoreError> {
        // A rotation moves one key to another once: a second in the same
        // commit, or a key moved to itself, would leave the stores each
        // resolving the moved key their own way.
        let rotations: Vec<_> = (self.parts.iter())
            .filter_map(|p| match p {
                TxPart::RotateRows { from, to, .. } => Some(from == to),
                _ => None,
            })
            .collect();
        if rotations.len() > 1 || rotations.contains(&true) {
            return Err(StoreError(
                "a commit rotates at most one key, to another".into(),
            ));
        }
        let mut answers = vec![Answer::Nothing; self.parts.len()];
        let mut touched = Touched::default();
        #[cfg(any(test, feature = "test-support"))]
        let fail = self.parts.iter().find_map(|p| match p {
            TxPart::Fail { after } => Some(*after),
            _ => None,
        });
        #[cfg(any(test, feature = "test-support"))]
        let mut applied = 0;
        for (i, part) in self.ordered() {
            #[cfg(any(test, feature = "test-support"))]
            {
                if fail == Some(applied) {
                    return Err(StoreError(format!("failed after {applied} parts")));
                }
                if matches!(part, TxPart::Fail { .. }) {
                    continue;
                }
                applied += 1;
            }
            touched.name(part);
            answers[i] = apply(part, &mut touched)?;
        }
        Ok((
            Committed {
                answers,
                rows: Rows::default(),
            },
            touched,
        ))
    }
}
