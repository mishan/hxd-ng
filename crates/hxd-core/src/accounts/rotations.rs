//! The successor commitments and the rotations as the core file holds
//! them (`docs/proposals/account-store.md` §7.2), read from the view and
//! written each in one commit.
//!
//! Refusing a predecessor and holding a commitment are the safe
//! direction, so an act is decided in memory and answered from then on,
//! waiting on no commit, and written after: a rotation by
//! [`Core::rotation_written`], before anything moves on it. One the store
//! refuses is kept for the run and tried again by
//! [`Core::write_unwritten`]. A write changes where an act is found and
//! never what is answered, so the acts are decided under the unwritten's
//! lock alone.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, MutexGuard};
use std::time::SystemTime;

use super::{Accounts, View};
use crate::account_store::{Expect, RotationChange, RotationState, StoreTx, TxPart};
use crate::Core;

type Key = [u8; 32];

/// Ceiling on anchored identities. Standing (an account here, or an
/// accepted attestation) is the real bound; this is the backstop that
/// doesn't depend on the operator's policy being restrictive.
pub const MAX_ANCHORS: usize = 16384;

/// A rotation accepted or held and not yet written.
#[derive(Clone)]
struct Taken {
    to: Key,
    held: bool,
    /// The commitment it brings `to`, where `to` has none.
    next: Option<Key>,
    record: Option<Vec<u8>>,
    at: SystemTime,
    /// Its place among those decided this run.
    nth: u64,
}

#[derive(Default)]
pub(super) struct Unwritten {
    decided: u64,
    rotations: BTreeMap<Key, Taken>,
    anchors: BTreeMap<Key, Key>,
    /// Records shown after their rotation was accepted, which the store
    /// refused.
    records: BTreeMap<Key, Vec<u8>>,
}

/// What stands: the view, and what is not yet written.
struct Book<'a> {
    unwritten: MutexGuard<'a, Unwritten>,
    view: Arc<View>,
}

impl Book<'_> {
    fn anchor(&self, id: &Key) -> Option<Key> {
        let un = &self.unwritten;
        (self.view.anchors.get(id).map(|a| a.successor))
            .or_else(|| un.anchors.get(id).copied())
            .or_else(|| (un.rotations.values()).find_map(|t| t.next.filter(|_| t.to == *id)))
    }

    fn rotation(&self, from: &Key) -> Option<(Key, RotationState)> {
        let written = self.view.rotations.get(from);
        (written.map(|r| (r.successor, r.state.clone()))).or_else(|| {
            let t = self.unwritten.rotations.get(from)?;
            Some((t.to, t.state()))
        })
    }

    /// The predecessor of each rotation, each once.
    fn rotated(&self) -> HashSet<Key> {
        let unwritten = self.unwritten.rotations.keys();
        (self.view.rotations.keys().chain(unwritten).copied()).collect()
    }

    fn is_successor(&self, id: &Key) -> bool {
        (self.view.rotations.values()).any(|r| r.successor == *id)
            || (self.unwritten.rotations.values()).any(|t| t.to == *id)
    }

    /// The keys a rotation to `to` passes on its way to where it lands:
    /// `to` first, where it lands last. No rotation is taken into a key
    /// that has rotated away, so the walk ends; the bound is for a file an
    /// older build left.
    fn walk(&self, to: &Key) -> Vec<Key> {
        let bound = self.view.rotations.len() + self.unwritten.rotations.len();
        let mut keys = vec![*to];
        while keys.len() <= bound {
            match self.rotation(&keys[keys.len() - 1]) {
                Some((next, s)) if s != RotationState::Held => keys.push(next),
                _ => break,
            }
        }
        keys
    }
}

impl Unwritten {
    fn take(&mut self, from: &Key, taken: Taken) {
        self.decided += 1;
        let nth = self.decided;
        self.rotations.insert(*from, Taken { nth, ..taken });
    }

    /// Whether `from`'s rotation, `taken`, was decided on something not on
    /// file: its successor's own commitment, or a rotation it follows. One
    /// the store never takes, as where it keeps a record saying otherwise,
    /// keeps those that follow it off file too.
    fn before(&self, from: &Key, taken: &Taken) -> bool {
        self.anchors.contains_key(&taken.to)
            || self.rotations.values().any(|t| taken.follows(from, t))
    }

    /// `from`'s rotation and the unwritten ones it follows, themselves or
    /// through others, in the order decided.
    fn due(&self, from: &Key) -> Vec<(Key, Taken)> {
        let mut earlier: Vec<_> = self.rotations.iter().collect();
        earlier.sort_by_key(|(_, t)| std::cmp::Reverse(t.nth));
        let mut due: Vec<(Key, Taken)> = Vec::new();
        for (k, t) in earlier {
            if k == from || due.iter().any(|(of, d)| d.follows(of, t)) {
                due.push((*k, t.clone()));
            }
        }
        due.reverse();
        due
    }
}

impl Taken {
    /// Whether this rotation, of `from`, was decided after `t`, into either
    /// of its keys. On file without `t`, it would have a restart that
    /// forgot `t` refuse to take it again, and let its key in.
    fn follows(&self, from: &Key, t: &Taken) -> bool {
        t.nth < self.nth && (t.to == *from || t.to == self.to)
    }

    fn state(&self) -> RotationState {
        match self.held {
            true => RotationState::Held,
            false => RotationState::Pending,
        }
    }

    fn tx(&self, from: &Key) -> StoreTx {
        let (from, to, at) = (*from, self.to, self.at);
        let mut tx = StoreTx {
            expect: vec![Expect::NoRotationFrom(from)],
            parts: vec![TxPart::Rotation(match self.held {
                true => RotationChange::Hold { from, to, at },
                false => RotationChange::Accept {
                    from,
                    to,
                    at,
                    record: self.record.clone(),
                },
            })],
        };
        if let Some(successor) = self.next {
            tx.expect.push(Expect::AnchorIs(to, None));
            tx.parts.push(TxPart::Anchor {
                identity: to,
                successor,
                via_next: true,
            });
        }
        tx
    }
}

impl Accounts {
    /// What is unwritten is read before the view: a commit's install
    /// swaps the view before the act leaves the unwritten, so one read
    /// the other way about could miss it in both.
    fn book(&self) -> Book<'_> {
        let unwritten = self.unwritten.lock().unwrap_or_else(|e| e.into_inner());
        self.at("between a book's reads");
        let view = self.view();
        Book { unwritten, view }
    }

    /// The successor `id` is committed to.
    pub fn anchor(&self, id: &Key) -> Option<Key> {
        self.book().anchor(id)
    }

    /// Every key a rotation was accepted or held from.
    pub fn rotated_from(&self) -> Vec<Key> {
        self.book().rotated().into_iter().collect()
    }

    /// Whether `id` is the successor of a rotation accepted or held.
    pub fn is_successor(&self, id: &Key) -> bool {
        self.book().is_successor(id)
    }

    /// The key `from` rotated to, its rotation held or not.
    pub fn rotated_to(&self, from: &Key) -> Option<Key> {
        self.book().rotation(from).map(|(to, _)| to)
    }

    pub fn rotation_held(&self, from: &Key) -> bool {
        (self.book().rotation(from)).is_some_and(|(_, s)| s == RotationState::Held)
    }

    /// The unfinished rotations landing on `to`, or anywhere, the nearest
    /// the key it lands on first, so one pass finishes a chain.
    pub fn unfinished(&self, to: Option<&Key>) -> Vec<(Key, Key)> {
        let book = self.book();
        let mut found: Vec<_> = (book.rotated().into_iter())
            .filter_map(|from| {
                let (t, state) = book.rotation(&from)?;
                state.unfinished().then(|| (book.walk(&t), (from, t)))
            })
            .filter(|(keys, _)| to.is_none_or(|to| keys.last() == Some(to)))
            .collect();
        found.sort_by_key(|(keys, pair)| (keys.len(), *pair));
        found.into_iter().map(|(_, pair)| pair).collect()
    }

    /// Where a rotation to `to` lands: past every rotation of `to` on that
    /// moves, whether or not its moves have landed yet.
    pub fn lands(&self, to: &Key) -> Key {
        *(self.book().walk(to).last()).expect("the walk starts at `to`")
    }

    /// Whether a rotation to `to` lands through an unfinished one.
    pub fn waits(&self, to: &Key) -> bool {
        let book = self.book();
        let keys = book.walk(to);
        (keys[..keys.len() - 1].iter())
            .any(|k| book.rotation(k).is_some_and(|(_, s)| s.unfinished()))
    }

    /// The record the store has refused of `from`'s rotation.
    pub fn unkept_record(&self, from: &Key) -> Option<Vec<u8>> {
        self.book().unwritten.records.get(from).cloned()
    }

    /// The moved rotations landing on `to`, or anywhere, whose record the
    /// store has refused.
    pub fn unkept_records(&self, to: Option<&Key>) -> Vec<Key> {
        let book = self.book();
        (book.unwritten.records.keys())
            .filter(|from| match book.rotation(from) {
                Some((t, RotationState::Moved)) => {
                    to.is_none_or(|to| book.walk(&t).last() == Some(to))
                }
                _ => false,
            })
            .copied()
            .collect()
    }

    /// Hold `record`, which the store refused, for `from`'s rotation to
    /// `to`, for the run: until [`Self::record_kept`].
    pub fn note_record(&self, from: &Key, to: &Key, record: &[u8]) {
        let mut book = self.book();
        let of = book.rotation(from);
        if of.is_some_and(|(t, s)| t == *to && s != RotationState::Held) {
            let records = &mut book.unwritten.records;
            records.entry(*from).or_insert_with(|| record.to_vec());
        }
    }

    pub fn record_kept(&self, from: &Key) {
        self.book().unwritten.records.remove(from);
    }

    /// Accept `from`'s rotation to `to`, with `next` as `to`'s commitment
    /// and its `record`, for [`Core::rotation_written`] to write: false
    /// where it is refused.
    pub fn accept_rotation(
        &self,
        from: &Key,
        to: &Key,
        next: Option<Key>,
        record: Option<&[u8]>,
    ) -> bool {
        let mut book = self.book();
        if book.rotation(from).is_some() {
            return false;
        }
        // One predecessor to a key: whoever holds the successor key could
        // make a second, to choose its `next`.
        let refused = if book.is_successor(to) {
            "into a key that is already a successor"
        } else if book.anchor(from).is_some_and(|a| a != *to) {
            "from a key anchored to another"
        } else if book.rotation(to).is_some() {
            "into a key rotated away"
        // An anchor of `to`'s own came from a card, which whoever holds
        // that key alone could have shown.
        } else if book.anchor(to).is_some_and(|a| Some(a) != next) {
            "to a key already anchored to another successor"
        } else {
            let taken = Taken {
                to: *to,
                held: false,
                next: next.filter(|_| book.anchor(to).is_none()),
                record: record.map(<[u8]>::to_vec),
                at: SystemTime::now(),
                nth: 0,
            };
            book.unwritten.take(from, taken);
            return true;
        };
        tracing::warn!(predecessor = %short(from), successor = %short(to), "rotation {refused}; ignored");
        false
    }

    /// Hold `from`'s rotation to `to`, one refused for its successor, for
    /// [`Core::rotation_written`] to write: `from` is refused and nothing
    /// moves. False where `from` has one on file already, is anchored
    /// to another key (that rotation is the thief's the anchor beats, and
    /// the owner's is still to be taken), or is what `to` rotated to,
    /// which would leave each refused as rotated to the other.
    pub fn hold_rotation(&self, from: &Key, to: &Key) -> bool {
        let mut book = self.book();
        if book.rotation(from).is_some()
            || book.anchor(from).is_some_and(|a| a != *to)
            || book.rotation(to).is_some_and(|(t, _)| t == *from)
        {
            return false;
        }
        let taken = Taken {
            to: *to,
            held: true,
            next: None,
            record: None,
            at: SystemTime::now(),
            nth: 0,
        };
        book.unwritten.take(from, taken);
        true
    }

    /// Write `id`'s commitment, if it is unwritten.
    fn write_anchor(&self, id: &Key) {
        let _writing = self.anchor_writes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(successor) = self.book().unwritten.anchors.get(id).copied() else {
            return;
        };
        let tx = StoreTx {
            expect: vec![Expect::AnchorIs(*id, None)],
            parts: vec![TxPart::Anchor {
                identity: *id,
                successor,
                via_next: false,
            }],
        };
        match self.commit(&tx) {
            Ok(_) => drop(self.book().unwritten.anchors.remove(id)),
            Err(e) => {
                tracing::error!(identity = %short(id), "successor anchor not written, kept for this run and tried again: {e}");
            }
        }
    }

    /// Commit `id` to `successor`. The first commitment stands, and a
    /// rotation's successor has its rotation's `next` or none, never a
    /// card's. Nor does a key rotated away take one, from a login already
    /// under way: it could name another than the rotation's successor.
    pub fn commit_anchor(&self, id: &Key, successor: Key) {
        {
            let mut book = self.book();
            if book.is_successor(id) || book.rotation(id).is_some() || book.anchor(id).is_some() {
                return;
            }
            let anchors = book.view.anchors.len() + book.unwritten.anchors.len();
            if anchors >= MAX_ANCHORS {
                tracing::warn!(
                    anchors,
                    "successor anchor table is full; {} not anchored",
                    short(id)
                );
                return;
            }
            book.unwritten.anchors.insert(*id, successor);
        }
        self.write_anchor(id);
    }

    /// Note that `from`'s rotation has moved all it moves. False, noting
    /// nothing, while the store has refused its record, which
    /// [`Self::note_record`] may have brought since its finish began. One
    /// whose commit fails stays unfinished, and its moves are made again.
    pub fn rotation_moved(&self, from: &Key) -> bool {
        let _writing = self.anchor_writes.lock().unwrap_or_else(|e| e.into_inner());
        {
            let book = self.book();
            if book.unwritten.records.contains_key(from) {
                return false;
            }
            if !(book.rotation(from)).is_some_and(|(_, s)| s.unfinished()) {
                return true;
            }
        }
        let tx = StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Rotation(RotationChange::Moved(*from))],
        };
        if let Err(e) = self.commit(&tx) {
            tracing::error!(predecessor = %short(from), "a rotation's moves not noted: {e}");
        }
        true
    }
}

impl Core {
    /// Whether `from`'s rotation is on file, written now if it was not,
    /// after those it follows: nothing moves on one a restart would
    /// forget. Its record is a new link in a chain, which changes the rows
    /// an act judges as the identity's, so it lands between acts.
    pub fn rotation_written(&self, accounts: &Accounts, from: &Key) -> bool {
        let waits = || accounts.book().unwritten.rotations.contains_key(from);
        if !waits() {
            return true;
        }
        let _friends = self.friend_writes();
        let due = accounts.book().unwritten.due(from);
        for (from, taken) in &due {
            accounts.write_anchor(&taken.to);
            if accounts.book().unwritten.before(from, taken) {
                continue;
            }
            if let Err(e) = accounts.commit(&taken.tx(from)) {
                tracing::error!(predecessor = %short(from), "rotation not written, refused for this run and tried again: {e}");
                continue;
            }
            accounts.book().unwritten.rotations.remove(from);
            if let (Some(_), Some(store)) = (&taken.record, &self.relationships) {
                self.unjudge(store, [*from, taken.to]);
            }
        }
        !waits()
    }

    /// Write every commitment and rotation the store has refused.
    pub fn write_unwritten(&self, accounts: &Accounts) {
        let (rotations, anchors): (Vec<Key>, Vec<Key>) = {
            let un = accounts.book().unwritten;
            (
                un.rotations.keys().copied().collect(),
                un.anchors.keys().copied().collect(),
            )
        };
        for id in &anchors {
            accounts.write_anchor(id);
        }
        for from in &rotations {
            self.rotation_written(accounts, from);
        }
    }
}

fn short(key: &Key) -> String {
    hl_identity::Fingerprint(*key).short()
}

#[cfg(test)]
mod tests;
