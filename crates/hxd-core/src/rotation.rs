//! An identity rotated to a successor key (`identity-registrar.md` §7.4,
//! `docs/identity-records.md` §4): what this server keeps under the
//! predecessor's fingerprint becomes the successor's.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::SystemTime;

use crate::account_store::{Answer, TxPart};
use crate::accounts::rotations::Rotating;
use crate::accounts::Accounts;
use crate::avatar::AvatarOwner;
use crate::ban::{Ban, BanTarget};
use crate::inbox::{Mailbox, StoreError};
use crate::messaging::{FriendWrites, Key};
use crate::moderation::ModerationStore;
use crate::push::PushStore;
use crate::relationships::{destination, Cause, Left, Rekeyed, RelationshipStore, Report, Work};
use crate::Core;

impl Core {
    /// Move `from`'s mail, blocks, news subscriptions and authorship,
    /// avatar and standing bans to `to`, or to where `to`'s went
    /// ([`destination`]), and drop its push devices, which
    /// the successor has not vouched for. Every step is idempotent, so a
    /// caller that gets an error calls again until it succeeds; a ban
    /// moved this way ends the successor's sessions as any new ban does.
    /// For a caller with no account link to move: see
    /// [`Self::rotate_identity_linking`].
    pub fn rotate_identity(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<(), StoreError> {
        self.rotate_identity_linking(from, to, false, |to| *to, |_| Ok(()))
    }

    /// [`Self::rotate_identity`], moving the account link first, with
    /// `link`, to the key everything else then moves to: the destination
    /// is read once, and rotations are made one at a time, so a rotation
    /// of `to` on cannot land between the link and the rest. Where `link`
    /// fails, nothing has moved. Every session still keyed by `from` is
    /// ended once the link has moved and before anything else does, so
    /// nothing is written there while the rest moves. `at_start` for a
    /// caller on the reactor as the server starts, leaving the
    /// predecessor's friendships to the pass a start makes over them
    /// ([`Self::reconcile_kept`]). `lands` says, under the hold, where a
    /// rotation into `to` lands by the caller's record of rotations, for
    /// the store's moves to resolve further.
    pub fn rotate_identity_linking(
        &self,
        from: &[u8; 32],
        to: &[u8; 32],
        at_start: bool,
        lands: impl FnOnce(&[u8; 32]) -> [u8; 32],
        link: impl FnOnce(&[u8; 32]) -> Result<(), StoreError>,
    ) -> Result<(), StoreError> {
        // A rotation to itself moves nothing.
        if from == to {
            return Ok(());
        }
        // An account write from start to end, as the link it moves is.
        let _account = self.begin_account_write();
        let _rotating = self.rotations.lock().unwrap_or_else(|e| e.into_inner());
        // One hold from the link's move to the roster's following the
        // friendships and what their merge left settled: an act of a
        // session ended below that is under way finishes first and its
        // rows move, and one after it is refused; no keep lands between
        // the judging and the merge, which keeps the later cutoff of two
        // for one key whichever stands; and no act finds the store moved
        // and the roster not.
        let writing = self.friend_writes();
        // Work owed in memory alone is written first, or none of it could
        // follow the rows; until it can be, the rotation waits.
        self.flush_unwritten()?;
        let to = &lands(to);
        let dest = match self.relationships.as_ref() {
            Some(store) => destination(from, to, store.moved(to)?).unwrap_or(*to),
            None => *to,
        };
        let to = &dest;
        // What an unlink of a key linked again still owes is moot, settled
        // before the link moves on: once it has, the key reads as unlinked
        // until the rows follow, and a drop between would take its offers.
        self.settle_relinked(from)?;
        link(to)?;
        for (uid, nick) in self.end_identity(*from) {
            tracing::info!(uid, nick = %nick, "session ended: its key rotated away");
        }
        let (old, new) = (
            crate::inbox::Mailbox::identified(String::new(), *from),
            crate::inbox::Mailbox::identified(String::new(), *to),
        );
        // By the login the account link now gives it, so a friend with no
        // row of its own naming the successor is told too.
        // One the directory cannot answer for is not guessed past: the
        // rotation goes on, the link being moved already, owing the drops
        // of a key no account links, which are judged again, and leaving
        // its merge's settling owed for a sweep that can read it.
        let (account, unread) = match self.directory.as_ref().map(|d| d.account_by_key(to)) {
            Some(Err(e)) => {
                tracing::warn!("relationships: looking up a rotation's successor: {e}");
                (None, true)
            }
            found => (found.and_then(Result::ok).flatten(), false),
        };
        let linked = account.is_some();
        let successor = account.map_or_else(|| new.clone(), |(m, _)| m);
        if let Some(store) = self.inbox.as_ref() {
            // As a send writes under it, and as a claim holds the other.
            let _flushing = self.flushing.lock().unwrap_or_else(|e| e.into_inner());
            let _reacting = self.pm_reacting.lock().unwrap_or_else(|e| e.into_inner());
            store.rotate(from, to)?;
            let lost = store.rekey_message_reactions(&old, &new)?;
            self.pm_announce(&lost);
        }
        if let Some(store) = self.relationships.as_ref() {
            self.drop_dead_withdrawals(&[*from, *to])?;
            let wall = self.clock.wall();
            let report = self.rotation_report(store, from, &successor, wall)?;
            // What the merge leaves to settle is owed in its step, and so is
            // the drop of what an identity no account links holds.
            let mut owe = vec![(Work::Settle(*to), Cause::Always)];
            if !linked {
                owe.push((Work::DropOffersNaming(*to), Cause::Unlinked));
                owe.push((Work::DropPresentationsOf(*to), Cause::Unlinked));
            }
            let (rekeyed, left) = store.rotate_reporting(from, to, &report, &owe)?;
            let (audience, ended_left) = left.split_at(report.pairs.len());
            #[cfg(test)]
            self.rotated.at("rotated");
            if let Err(e) = self.restamp(&rekeyed.merged) {
                tracing::warn!("inbox: re-stamping a rotation's merged friendships: {e}");
            }
            let at = (&old, &successor, !unread);
            self.friends_rotated(&writing, store, at, &rekeyed, audience, ended_left);
        }
        drop(writing);
        if !at_start {
            self.reconcile_predecessor(*from);
        }
        self.news_rotate(from, to)?;
        crate::instrument::excused(&crate::instrument::ROTATION_REKEY, || {
            self.rekey_all_reactions(&old, &new)
        })?;
        if let Some(store) = self.devices.as_ref() {
            let taken = store.devices_rotate(from, to)?;
            self.devices_changed(false, &taken);
        }
        if let Some(avatars) = self.avatars.as_ref() {
            let (old, new) = (AvatarOwner::Identity(*from), AvatarOwner::Identity(*to));
            if let Some(avatar) = avatars.store.load(&old)? {
                if avatars.store.load(&new)?.is_none() {
                    avatars.store.save(&new, Some(&avatar))?;
                }
                avatars.store.save(&old, None)?;
            }
        }
        if let Some(store) = self.moderation.as_ref() {
            let placed = {
                let _writing = self.ban_writes.lock().unwrap();
                self.ban_successor(&**store, from, to)?
            };
            for row in &placed {
                self.end_refused(&row.target, None);
            }
        }
        #[cfg(test)]
        self.rotated.at("moved");
        // Again, for a guest's session attached since under `from`, which no
        // account links.
        for (uid, nick) in self.end_identity(*from) {
            tracing::info!(uid, nick = %nick, "session ended: its key rotated away");
        }
        Ok(())
    }

    /// Move what the rotation of `from` in the core file moves, in one
    /// commit: the account link, everything the core keeps under the key,
    /// the rotation noted moved, and a job for each store apart from it.
    /// Whether it has moved, now or before: not one that waits, for the
    /// account linking the key it lands on or for a rotation it lands
    /// through. A crash or an error leaves it
    /// whole on one side or the other, so a caller asks again.
    /// `at_start` as [`Self::rotate_identity_linking`] has it.
    pub fn rotate_committed(
        &self,
        accounts: &Accounts,
        from: &[u8; 32],
        at_start: bool,
    ) -> Result<bool, StoreError> {
        let account = self.begin_account_write();
        let rotating = self.rotations.lock().unwrap_or_else(|e| e.into_inner());
        let writing = self.friend_writes();
        let to = match accounts.rotating(from)? {
            Rotating::Done => return Ok(true),
            Rotating::Waits => return Ok(false),
            Rotating::To(to) => to,
        };
        self.flush_unwritten()?;
        let to = match self.relationships.as_ref() {
            Some(store) => {
                let dest = destination(from, &to, store.moved(&to)?).unwrap_or(to);
                self.drop_dead_withdrawals(&[*from, dest])?;
                dest
            }
            None => to,
        };
        // A job's own store follows the bans in memory, a send and a
        // reaction the mail: each lands wholly before the move or after.
        let banning = self.ban_writes.lock().unwrap_or_else(|e| e.into_inner());
        let sends = self.flushing.lock().unwrap_or_else(|e| e.into_inner());
        let reacting = self.pm_reacting.lock().unwrap_or_else(|e| e.into_inner());
        let wall = self.clock.wall();
        // `login` links the successor once this has committed.
        let with = |login: Option<&str>| {
            let successor = Mailbox::identified(login.unwrap_or_default(), to);
            // Owed even where friendships are off: the file may hold some,
            // and they move.
            let mut owe = vec![(Work::Settle(to), Cause::Always)];
            let (mut report, mut settled) = (Report::none(), Vec::new());
            if let Some(store) = self.relationships.as_ref() {
                report = self.rotation_report(store, from, &successor, wall)?;
                match login {
                    Some(_) => settled = self.rotated_link_parts(store, from, &to)?,
                    None => {
                        owe.push((Work::DropOffersNaming(to), Cause::Unlinked));
                        owe.push((Work::DropPresentationsOf(to), Cause::Unlinked));
                    }
                }
            }
            let mut parts = vec![TxPart::RotateRows {
                from: *from,
                to,
                now: SystemTime::now(),
                report,
                owe,
            }];
            if !settled.is_empty() {
                parts.push(TxPart::Relationships(settled, Report::none()));
            }
            Ok(parts)
        };
        // A ban follows the identity at once, whoever's account its key is:
        // one whose rotation waits is no less banned.
        let waits = || {
            if let Some(store) = self.moderation.as_ref() {
                for ban in self.ban_successor(&**store, from, &to)? {
                    self.end_refused(&ban.target, None);
                }
            }
            Ok(())
        };
        let made = RefCell::new(None);
        let login = accounts.rotate_with(from, &to, &with, &waits, &|c| {
            self.follow_links();
            let changed: Vec<&str> = c.rows.accounts.keys().map(String::as_str).collect();
            self.end_relinked(&changed, None);
            for (uid, nick) in self.end_identity(*from) {
                tracing::info!(uid, nick = %nick, "session ended: its key rotated away");
            }
            let rotated = c.answers.iter().find_map(|a| match a {
                Answer::Rotated { moved, left, bans } => {
                    Some((moved.clone(), left.clone(), bans.clone()))
                }
                _ => None,
            });
            for ban in rotated.iter().flat_map(|(_, _, bans)| bans) {
                self.bans.write().unwrap().insert(ban);
                self.end_refused(&ban.target, None);
            }
            *made.borrow_mut() = rotated;
        })?;
        let (Some(login), Some((moved, left, _))) = (login, made.into_inner()) else {
            return Ok(false);
        };
        self.pm_announce(&moved.lost);
        drop((reacting, sends, banning));
        let old = Mailbox::identified(String::new(), *from);
        let new = Mailbox::identified(login.unwrap_or_default(), to);
        if let Some(store) = self.relationships.as_ref() {
            let pairs = left.len() - moved.rekeyed.ended.len();
            let (audience, ended) = left.split_at(pairs);
            let at = (&old, &new, true);
            self.friends_rotated(&writing, store, at, &moved.rekeyed, audience, ended);
        }
        drop((writing, rotating, account));
        if !at_start {
            self.reconcile_predecessor(*from);
        }
        self.forget_news_budget(&old);
        // The log's follow by its job, posted at the install; what the desk
        // holds in memory follows here, where nothing it could be waited on
        // under is held.
        self.rekey_live_reactions(&old, &new);
        Ok(true)
    }

    /// Every standing ban of `from` placed on `to` too, under `ban_writes`,
    /// which the caller holds.
    fn ban_successor(
        &self,
        store: &dyn ModerationStore,
        from: &[u8; 32],
        to: &[u8; 32],
    ) -> Result<Vec<Ban>, StoreError> {
        let standing = store.bans(Some(SystemTime::now()), None, usize::MAX)?;
        let mut placed = Vec::new();
        for ban in (standing.into_iter()).filter(|b| b.target == BanTarget::Identity(*from)) {
            let row = store.ban(&Ban {
                target: BanTarget::Identity(*to),
                ..ban
            })?;
            self.bans.write().unwrap().insert(&row);
            placed.push(row);
        }
        Ok(placed)
    }

    /// Every party either key had anything with, upgrades waiting for either
    /// included, each with `successor`: one the merge leaves nothing with it
    /// is told so, no row being left to tell it by.
    fn rotation_report(
        &self,
        store: &Arc<dyn RelationshipStore>,
        from: &[u8; 32],
        successor: &Mailbox,
        now: SystemTime,
    ) -> Result<Report, StoreError> {
        let mut audience = self.counterparts_of(store, from, now)?;
        if let Some(to) = &successor.fingerprint {
            audience.extend(self.counterparts_of(store, to, now)?);
        }
        let mut seen = std::collections::HashSet::new();
        audience.retain(|(_, other)| seen.insert(Key::of(other)));
        let pairs = audience.into_iter();
        let pairs = pairs.map(|(_, other)| (successor.clone(), other)).collect();
        Ok(Report { pairs, now })
    }

    /// What a rotation's move of the friendships leaves to do, under the hold
    /// it was made in: the roster's follow, what the merge ended is told and
    /// settled. `at` is the predecessor, the successor by the login its link
    /// now gives it, so a friend with no row of its own naming the successor
    /// is told too, and whether that login could be read.
    fn friends_rotated(
        &self,
        writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        (old, successor, read): (&Mailbox, &Mailbox, bool),
        rekeyed: &Rekeyed,
        audience: &[Left],
        ended_left: &[Left],
    ) {
        let merged = rekeyed.dropped.iter().flat_map(|p| [p.presenter, p.other]);
        let keys = [old.fingerprint, successor.fingerprint];
        self.unjudge(store, keys.into_iter().flatten().chain(merged));
        self.rekey_friends(writing, old, successor);
        self.merge_dropped(writing, store, rekeyed, ended_left);
        if read && self.after_merge(writing, successor) {
            let settling: Vec<_> = rekeyed.owed.first().copied().into_iter().collect();
            if let Err(e) = store.settle(&settling) {
                tracing::warn!("relationships: settling a rotation's merge: {e}");
            }
        }
        let ended: Vec<_> = rekeyed
            .ended
            .iter()
            .flat_map(|e| e.parties.iter().map(|m| m.fingerprint))
            .collect();
        // One the merge left nothing with the successor, told so from
        // what it left: one the edge's ending told, or of a successor no
        // account here names, is told nothing more.
        for left in audience {
            let told = ended.contains(&left.pair[1].fingerprint) || successor.login.is_empty();
            if !told && left.rows == [None, None] {
                self.tell_left(left, [false, true]);
            }
        }
    }
}
