//! Retention of what an identity no account links keeps
//! (`[messaging] unlinked_retention_days`): an unlink records when the key
//! was orphaned ([`Part::Orphan`]), a link of it again forgets that, and a
//! key orphaned past the window is owed its retire ([`Work::Retire`]),
//! which the owed-work sweep runs under the hold as it runs every drop.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::SystemTime;

use tracing::warn;

use super::{FriendWrites, Key};
use crate::inbox::{Mailbox, StoreError};
use crate::relationships::{Cause, Ending, Left, Part, RelationshipStore, Report, Work};
use crate::Core;

/// So many orphaned keys [`Core::owe_retirements`] owes a retire a tick:
/// a backlog, as when retention is first turned on, drains at that rate.
const RETIRES_PER_TICK: usize = 16;

impl Core {
    /// Each key orphaned for longer than `[messaging]
    /// unlinked_retention_days`, so many a tick, owed its retire; one an
    /// account links again, by a link that did not forget it here,
    /// orphaned no more. A directory that cannot say is no evidence
    /// either way, and leaves the key as it is.
    pub(crate) fn owe_retirements(&self) {
        let (Some(store), Some(dir), Some(window)) = (
            self.relationships.as_ref(),
            self.directory.as_ref(),
            self.messaging_policy.unlinked_retention,
        ) else {
            return;
        };
        let _writing = self.friend_writes();
        let by = (self.clock.wall().checked_sub(window)).unwrap_or(SystemTime::UNIX_EPOCH);
        let read = store.orphans(by).and_then(|o| Ok((o, store.owed()?)));
        let (orphans, owed) = match read {
            Ok(read) => read,
            Err(e) => return warn!("relationships: reading the orphaned identities: {e}"),
        };
        let owing: HashSet<[u8; 32]> = (owed.iter())
            .filter_map(|o| match o.work {
                Work::Retire { key, .. } => Some(key),
                _ => None,
            })
            .collect();
        let mut parts = Vec::new();
        for (key, since) in (orphans.into_iter())
            .filter(|(k, _)| !owing.contains(k))
            .take(RETIRES_PER_TICK)
        {
            match dir.account_by_key(&key) {
                Ok(None) => parts.push(Part::Owe(Work::Retire { key, by: since }, Cause::Unlinked)),
                Ok(Some(_)) => parts.push(Part::Unorphan(key)),
                Err(e) => warn!("relationships: looking up an orphaned identity's account: {e}"),
            }
        }
        if !parts.is_empty() {
            if let Err(e) = store.write(&parts, &Report::none()) {
                warn!("relationships: owing the orphaned identities' retirement: {e}");
            }
        }
    }

    /// Whether a retire of `key` owed for an orphan at `by` still stands:
    /// no account links it, read now, and it has been orphaned since `by`
    /// or before. A key linked again, or orphaned anew since, owes none.
    pub(super) fn retire_owed(&self, key: &[u8; 32], by: SystemTime) -> Result<bool, StoreError> {
        let (Some(store), Some(dir)) = (self.relationships.as_ref(), self.directory.as_ref())
        else {
            return Ok(false);
        };
        Ok(dir.account_by_key(key)?.is_none() && store.orphaned(key)?.is_some_and(|t| t <= by))
    }

    /// What the orphaned `key` keeps, retired: each friendship it has
    /// ended, the friendship alone, so that what the other party presented
    /// and decided stays theirs, and that party told as a removal tells
    /// it, then what is its own alone, its blocks and withdrawals aside
    /// ([`Part::Retire`]), each party with a request of its waiting told
    /// that it is gone. Under the hold, its cause read under it; a retire
    /// cut short is still owed, and finds what is left. Not done while a
    /// rotation away from the key has moved its link and not its rows, a
    /// held one among them, which may yet move them: false, tried again
    /// later.
    pub(super) fn retire(
        &self,
        _writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        key: &[u8; 32],
    ) -> Result<bool, StoreError> {
        let refused = self.revoked.read().unwrap().rotated.contains(key);
        let away = refused || store.rotation_from(key)?.is_some();
        if away && store.moved(key)? == *key {
            return Ok(false);
        }
        let wall = self.clock.wall();
        let me = Mailbox::identified("", *key);
        let rows = store.relationships(&me, wall)?;
        let mut pairs: Vec<(Mailbox, Mailbox)> = Vec::new();
        let mut seen = HashSet::new();
        let mine = (rows.iter()).map(|r| (r.owner.clone(), r.other.clone(), r.friendship));
        let theirs =
            (store.naming(&me, wall)?.into_iter()).map(|r| (r.other, r.owner, r.friendship));
        for (me, other, friendship) in mine.chain(theirs) {
            if friendship.is_some() && seen.insert(Key::of(&other)) {
                pairs.push((me, other));
            }
        }
        for (me, other) in &pairs {
            let end = Ending {
                friendship: true,
                cap: self.messaging_policy.max_roster,
                ..Ending::default()
            };
            let (ended, left) = self.end_friendship(store, me, other, &end)?;
            if let Some(e) = ended.ended {
                let left = Left {
                    pair: e.parties,
                    ..left
                };
                self.edge_ended_left(&left, None);
            }
        }
        // Each request it took told to the key's own sessions, a session
        // that proved it still being on, and to its target where it was
        // shown one.
        let asked: Vec<(&Mailbox, &Mailbox, bool)> = (rows.iter())
            .filter_map(|r| Some((&r.owner, &r.other, r.pending_out.as_ref()?.delivered)))
            .collect();
        let pairs: Vec<(&Mailbox, &Mailbox)> = asked.iter().map(|(a, b, _)| (*a, *b)).collect();
        let (_, left) = self.write_left(store, &[Part::Retire(*key)], &pairs, wall)?;
        for (left, (_, _, shown)) in left.iter().zip(&asked) {
            self.tell_left(left, [true, *shown]);
        }
        Ok(true)
    }
}
