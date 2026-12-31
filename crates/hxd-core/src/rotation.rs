//! An identity rotated to a successor key (`identity-registrar.md` §7.4,
//! `docs/identity-records.md` §4): what this server keeps under the
//! predecessor's fingerprint becomes the successor's.

use std::cell::RefCell;
use std::sync::Arc;
use std::time::SystemTime;

use crate::account_store::{Answer, TxPart};
use crate::accounts::rotations::Rotating;
use crate::accounts::Accounts;
use crate::ban::{Ban, BanTarget};
use crate::inbox::{Mailbox, StoreError};
use crate::messaging::{FriendWrites, Key};
use crate::moderation::ModerationStore;
use crate::relationships::{destination, Cause, Left, Rekeyed, RelationshipStore, Report, Work};
use crate::Core;

impl Core {
    /// Move what the rotation of `from` in the core file moves, in one
    /// commit: the account link, everything the core keeps under the key,
    /// the rotation noted moved, and a job for each store apart from it.
    /// Whether it has moved, now or before: not one that waits, for the
    /// account linking the key it lands on or for a rotation it lands
    /// through. A crash or an error leaves it
    /// whole on one side or the other, so a caller asks again.
    /// `at_start` for a caller on the reactor as the server starts, leaving
    /// the predecessor's friendships to the pass a start makes over them
    /// ([`Self::reconcile_kept`]).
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
        #[cfg(test)]
        self.rotated.at("installed");
        self.pm_announce(&moved.lost);
        drop((reacting, sends, banning));
        #[cfg(test)]
        self.rotated.at("committed");
        let old = Mailbox::identified(String::new(), *from);
        let new = Mailbox::identified(login.unwrap_or_default(), to);
        if let Some(store) = self.relationships.as_ref() {
            let pairs = left.len() - moved.rekeyed.ended.len();
            let (audience, ended) = left.split_at(pairs);
            self.friends_rotated(
                &writing,
                store,
                [&old, &new],
                &moved.rekeyed,
                audience,
                ended,
            );
        }
        drop((writing, rotating, account));
        if !at_start {
            self.reconcile_predecessor(*from);
        }
        self.forget_news_budget(&old);
        #[cfg(test)]
        self.rotated.at("done");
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
    /// settled. The successor is given by the login its link now gives it, so
    /// a friend with no row of its own naming the successor is told too.
    fn friends_rotated(
        &self,
        writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        [old, successor]: [&Mailbox; 2],
        rekeyed: &Rekeyed,
        audience: &[Left],
        ended_left: &[Left],
    ) {
        let merged = rekeyed.dropped.iter().flat_map(|p| [p.presenter, p.other]);
        let keys = [old.fingerprint, successor.fingerprint];
        self.unjudge(store, keys.into_iter().flatten().chain(merged));
        self.rekey_friends(writing, old, successor);
        self.merge_dropped(writing, store, rekeyed, ended_left);
        if self.after_merge(writing, successor) {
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

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::account_store::MemoryDb;
    use crate::inbox::StoreError;
    use crate::outbox::{Applied, Job, JobStore, JobStores, StoreName};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A store whose jobs fail while it is told they do.
    pub(crate) struct Down(pub(crate) Arc<dyn JobStore>, pub(crate) AtomicBool);

    impl JobStore for Down {
        fn applied_through(&self, store: StoreName) -> Result<i64, StoreError> {
            self.0.applied_through(store)
        }

        fn apply_job(&self, job: &Job, budget: usize) -> Result<Applied, StoreError> {
            match self.1.load(Ordering::SeqCst) {
                true => Err(StoreError("down".into())),
                false => self.0.apply_job(job, budget),
            }
        }
    }

    /// `core` serving the accounts of `db`, the jobs of its commits applied
    /// to `stores`.
    pub(crate) fn serving(core: Core, db: &Arc<MemoryDb>, stores: JobStores) -> Core {
        // Nothing older than the accounts' links here.
        let owed = TxPart::Meta(crate::account_store::MetaKey::ClaimsOwed, b"1".to_vec());
        let accounts = Accounts::for_test(db.clone());
        accounts.put(vec![owed]);
        let accounts = Accounts::for_test(db.clone());
        let core = (core.with_admin(accounts.clone())).with_job_writers(db.clone(), stores);
        let outbox = core.job_outbox().expect("the writers' outbox");
        accounts.install_through(outbox).unwrap();
        core
    }

    /// `from`'s rotation to `to` accepted by the accounts `core` serves,
    /// unless it was, and moved, with every job it owes.
    pub(crate) fn rotate(core: &Core, from: &[u8; 32], to: &[u8; 32]) {
        let accounts = core.accounts().expect("a core serving its accounts");
        accounts.accept_rotation(from, to, None, None);
        assert!(core.rotation_written(&accounts, from), "written");
        assert_eq!(core.rotate_committed(&accounts, from, false), Ok(true));
        settle(core);
    }

    /// Every job owed is applied. The writers are given no tick, which would
    /// queue a job its commit had not; the history store's, applied at the
    /// desk, are noted done by one.
    pub(crate) fn settle(core: &Core) {
        let accounts = core.accounts().expect("a core serving its accounts");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            while accounts.undone_jobs(&[StoreName::News, StoreName::Avatars, StoreName::Push]) > 0
            {
                assert!(std::time::Instant::now() < until, "never applied");
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            core.owed_tick();
            // A tick may owe the next batch of claims.
            if accounts.undone_jobs(&StoreName::ALL) == 0 {
                return;
            }
            assert!(std::time::Instant::now() < until, "never applied");
        }
    }
}
