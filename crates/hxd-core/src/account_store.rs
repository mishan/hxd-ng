//! One transaction across the core file (`docs/proposals/account-store.md`
//! §5.1): the parts an act writes together, applied all or none by
//! whichever store holds the core's data, so a change that touches the
//! inbox, the relationships and the bans at once never lands half made.
//!
//! The parts here are the core's foreign ones, each the composite an act
//! runs today as separate calls; the account rows join them later.

use std::time::SystemTime;

use crate::ban::Ban;
use crate::inbox::{Mailbox, MessageRef, StoreError};
use crate::outbox::{Job, JobRow, JobSpec, StoreName};
use crate::relationships::{self, Cause, Did, Left, Rekeyed, Report, Work};

#[cfg(any(test, feature = "test-support"))]
pub mod conformance;
pub mod memory;

pub use memory::MemoryDb;

/// The store of the core file, as one transaction.
pub trait AccountStore: Send + Sync + 'static {
    /// Apply every part, in the order [`StoreTx::ordered`] gives whatever
    /// order they are listed in, in one transaction (one lock hold in
    /// memory), each reading inside it what it reads; answer each in the
    /// order listed. Any failure changes nothing.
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
    pub parts: Vec<TxPart>,
}

#[derive(Debug, Clone)]
pub enum TxPart {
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
    /// Where a part falls in the store's order. A purge goes before a
    /// move, so what it deletes is the old holder's and never what a
    /// move brought; the relationship writes after both, so what they
    /// owe or read lands where the rows now are.
    fn rank(&self) -> u8 {
        match self {
            TxPart::Purge(_) => 0,
            TxPart::Claim { .. } => 1,
            TxPart::RotateRows { .. } => 2,
            TxPart::Relationships(..) => 3,
            TxPart::Meta(..) => 4,
            TxPart::Job(_) | TxPart::JobDone(_) | TxPart::Settle(_) => 5,
            #[cfg(any(test, feature = "test-support"))]
            TxPart::Fail { .. } => u8::MAX,
        }
    }
}

/// A `store_meta` key the core writes through a commit; the placements
/// and the origin are written once at start and never here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaKey {
    Bootstrapped,
    Imported,
    HopeKeyId,
}

impl MetaKey {
    pub fn as_str(self) -> &'static str {
        match self {
            MetaKey::Bootstrapped => "bootstrapped",
            MetaKey::Imported => "imported",
            MetaKey::HopeKeyId => "hope_key_id",
        }
    }
}

/// What a commit's parts answered, in the order they were listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub answers: Vec<Answer>,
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

    /// Apply each part with `apply` in the store's order, answered in
    /// the order listed: the one walk both stores make, so they agree on
    /// the order and on where a test's failure falls.
    pub fn apply(
        &self,
        mut apply: impl FnMut(&TxPart) -> Result<Answer, StoreError>,
    ) -> Result<Committed, StoreError> {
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
            answers[i] = apply(part)?;
        }
        Ok(Committed { answers })
    }
}
