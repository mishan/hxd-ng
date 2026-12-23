//! The core file in memory: the account rows, and the inbox, the
//! relationships and the moderation store of one test's core, behind one
//! lock every one of their operations takes first, so a commit across
//! them is one hold.

use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard};

use super::rows::{hope_key_refusal, rotation_refusal, GENERATION, HOPE_KEY_ID};
use super::{AccountStore, Answer, Committed, Moved, RotationChange, Snapshot, StoreTx, TxPart};
use crate::ban::{Ban, BanTarget};
use crate::inbox::{Mailbox, MemoryStore, StoreError};
use crate::moderation::MemoryModeration;
use crate::outbox::{Job, JobRow, JobSpec, StoreName};
use crate::relationships::MemoryRelationships;

mod accounts;

/// The lock, and what nothing but a commit writes.
#[derive(Default)]
pub(crate) struct Db(Mutex<Own>);

/// The account rows, `store_meta` and `owed_job`.
#[derive(Default, Clone)]
pub(crate) struct Own {
    accounts: accounts::AccountRows,
    meta: BTreeMap<&'static str, Vec<u8>>,
    jobs: Vec<(Job, bool)>,
    /// The last job id issued, never issued again.
    last_job: i64,
}

impl Own {
    fn meta(&self) -> BTreeMap<String, Vec<u8>> {
        (self.meta.iter())
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    /// The generation a commit's account writes take, from the counter
    /// `store_meta` keeps as SQLite's does.
    fn next_generation(&mut self) -> u64 {
        let last = (self.meta.get(GENERATION))
            .and_then(|v| std::str::from_utf8(v).ok()?.parse().ok())
            .unwrap_or(0u64);
        self.meta
            .insert(GENERATION, (last + 1).to_string().into_bytes());
        last + 1
    }

    /// [`HOPE_KEY_ID`] as a part sealing or clearing secrets leaves it.
    fn hope_key(&mut self, part: &TxPart) -> Result<(), StoreError> {
        match part {
            TxPart::Password(p) => {
                if let Some(s) = p.hope() {
                    let recorded = self.meta.get(HOPE_KEY_ID).map(Vec::as_slice);
                    if let Some(why) = hope_key_refusal(recorded, s) {
                        return Err(StoreError(why));
                    }
                    (self.meta.entry(HOPE_KEY_ID)).or_insert_with(|| s.key_id().to_vec());
                }
            }
            TxPart::ClearHopeSecrets(all) => {
                (self.meta).insert(HOPE_KEY_ID, all.next_key_id().to_vec());
            }
            _ => {}
        }
        Ok(())
    }

    fn done(&mut self, id: i64) -> Result<(), StoreError> {
        match self.jobs.iter_mut().find(|(j, _)| j.id == id) {
            Some((_, done)) => {
                *done = true;
                Ok(())
            }
            None => Err(StoreError(format!("no job {id}"))),
        }
    }
}

/// A memory store's state, held under its file's lock: dropped before it.
pub(crate) struct Locked<'a, T> {
    inner: MutexGuard<'a, T>,
    _db: MutexGuard<'a, Own>,
}

impl<'a, T> Locked<'a, T> {
    pub(crate) fn new(db: &'a Db, inner: &'a Mutex<T>) -> Self {
        let db = db.0.lock().unwrap();
        Locked {
            inner: inner.lock().unwrap(),
            _db: db,
        }
    }
}

impl<T> Deref for Locked<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> DerefMut for Locked<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

/// The memory stores of one core file, the inbox gated on the
/// relationships as SQLite's is on the tables beside it.
pub struct MemoryDb {
    db: Arc<Db>,
    pub inbox: Arc<MemoryStore>,
    pub relationships: Arc<MemoryRelationships>,
    pub moderation: Arc<MemoryModeration>,
}

impl Default for MemoryDb {
    fn default() -> Self {
        let db = Arc::new(Db::default());
        let relationships = Arc::new(MemoryRelationships::on(db.clone()));
        MemoryDb {
            inbox: Arc::new(MemoryStore::gated_on(db.clone(), relationships.clone())),
            moderation: Arc::new(MemoryModeration::on(db.clone())),
            relationships,
            db,
        }
    }
}

impl MemoryDb {
    pub fn new() -> Self {
        Self::default()
    }

    /// `store_meta` as it reads.
    pub fn meta(&self) -> BTreeMap<String, Vec<u8>> {
        self.db.0.lock().unwrap().meta()
    }
}

/// `slot`'s copy of `of`, made the first time a part touches it.
fn copy<'a, T: Clone>(slot: &'a mut Option<T>, of: &T) -> &'a mut T {
    slot.get_or_insert_with(|| of.clone())
}

impl AccountStore for MemoryDb {
    /// Applied to copies of the stores the parts touch, swapped in only
    /// once every part has applied: one hold alone would keep a part's
    /// writes when a later one fails.
    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        let mut own = self.db.0.lock().unwrap();
        // In the order an inbox operation takes them, through its gate.
        let mut inbox = self.inbox.inner.lock().unwrap();
        let mut relationships = self.relationships.inner.lock().unwrap();
        let mut moderation = self.moderation.inner.lock().unwrap();
        let (mut i, mut r, mut m, mut d) = (None, None, None, None);
        tx.check(&own.accounts)?;
        let g = match tx.writes_accounts() {
            true => copy(&mut d, &*own).next_generation(),
            false => 0,
        };
        let (mut committed, touched) = tx.apply(|part, touched| {
            if let TxPart::Rotation(change) = part {
                let records = r.as_ref().unwrap_or(&*relationships);
                let kept = records.kept_successor(&change.from());
                let rows = &d.as_ref().unwrap_or(&*own).accounts;
                if let Some(why) = rotation_refusal(change, rows, kept)? {
                    return Err(StoreError(why));
                }
            }
            if let TxPart::Rotation(
                RotationChange::Accept {
                    from,
                    to,
                    record: Some(record),
                    ..
                }
                | RotationChange::Record { from, to, record },
            ) = part
            {
                copy(&mut r, &*relationships).keep_rotation(from, to, record);
            }
            if part.is_account() {
                let own = copy(&mut d, &*own);
                own.hope_key(part)?;
                return own
                    .accounts
                    .apply(part, g, touched)
                    .expect("an account part");
            }
            Ok(match part {
                TxPart::Purge(of) => Answer::Purged(copy(&mut i, &*inbox).purge(of)),
                TxPart::Claim { login, fp } => {
                    let rekeyed = copy(&mut r, &*relationships).claim(login, fp, &[]);
                    let inbox = copy(&mut i, &*inbox);
                    let restamped = inbox.restamp(&rekeyed.merged);
                    let mail = inbox.claim(login, fp);
                    let lost = inbox.rekey_message_reactions(
                        &Mailbox::login(login.clone()),
                        &Mailbox::identified(login.clone(), *fp),
                    );
                    Answer::Claimed(Moved {
                        mail,
                        lost,
                        rekeyed,
                        restamped,
                    })
                }
                TxPart::InboxUnlinked { login, fp } => {
                    copy(&mut i, &*inbox).unlinked(login, fp);
                    Answer::Nothing
                }
                TxPart::Relationships(parts, report) => {
                    let rel = copy(&mut r, &*relationships);
                    let (did, left) = rel.write(parts, report)?;
                    Answer::Wrote(did, left)
                }
                TxPart::RotateRows {
                    from,
                    to,
                    now,
                    report,
                    owe,
                } => {
                    let inbox = copy(&mut i, &*inbox);
                    let mail = inbox.rotate(from, to);
                    let lost = inbox.rekey_message_reactions(
                        &Mailbox::identified("", *from),
                        &Mailbox::identified("", *to),
                    );
                    let rel = copy(&mut r, &*relationships);
                    let (rekeyed, left) = rel.rotate_reporting(from, to, report, owe)?;
                    let restamped = inbox.restamp(&rekeyed.merged);
                    let bans = copy(&mut m, &*moderation);
                    let standing = bans.bans(Some(*now), None, usize::MAX);
                    let placed = (standing.into_iter())
                        .filter(|b| b.target == BanTarget::Identity(*from))
                        .map(|b| {
                            bans.ban(&Ban {
                                target: BanTarget::Identity(*to),
                                ..b
                            })
                        })
                        .collect::<Result<_, _>>()?;
                    Answer::Rotated {
                        moved: Moved {
                            mail,
                            lost,
                            rekeyed,
                            restamped,
                        },
                        left,
                        bans: placed,
                    }
                }
                TxPart::Meta(key, value) => {
                    copy(&mut d, &*own).meta.insert(key.as_str(), value.clone());
                    Answer::Nothing
                }
                TxPart::Job(spec) => {
                    let own = copy(&mut d, &*own);
                    own.last_job += 1;
                    let id = own.last_job;
                    let spec: JobSpec = spec.clone();
                    own.jobs.push((Job { id, spec }, false));
                    Answer::Job(id)
                }
                TxPart::JobDone(id) => {
                    copy(&mut d, &*own).done(*id)?;
                    Answer::Nothing
                }
                TxPart::Settle(ids) => {
                    let own = copy(&mut d, &*own);
                    for id in ids {
                        own.done(*id)?;
                    }
                    Answer::Nothing
                }
                #[cfg(any(test, feature = "test-support"))]
                TxPart::Fail { .. } => unreachable!("the walk fails it"),
                _ => unreachable!("an account part"),
            })
        })?;
        committed.rows = touched.read(&d.as_ref().unwrap_or(&*own).accounts)?;
        if let Some(copy) = i {
            *inbox = copy;
        }
        if let Some(copy) = r {
            *relationships = copy;
        }
        if let Some(copy) = m {
            *moderation = copy;
        }
        if let Some(copy) = d {
            *own = copy;
        }
        then();
        Ok(committed)
    }

    fn load(&self) -> Result<Snapshot, StoreError> {
        let own = self.db.0.lock().unwrap();
        Ok(own.accounts.snapshot(own.meta()))
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        let own = self.db.0.lock().unwrap();
        Ok((own.jobs.iter())
            .filter(|(j, _)| j.spec.store() == store && j.id > above)
            .map(|(job, done)| JobRow {
                job: job.clone(),
                done: *done,
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_store::conformance::{self, CoreFile};

    #[test]
    fn passes_the_conformance_suite() {
        conformance::run(&|| {
            let db = Arc::new(MemoryDb::new());
            let meta = db.clone();
            CoreFile {
                inbox: db.inbox.clone(),
                relationships: db.relationships.clone(),
                moderation: db.moderation.clone(),
                meta: Box::new(move || {
                    let meta = meta.meta().into_iter();
                    meta.map(|(k, v)| (k, String::from_utf8_lossy(&v).into_owned()))
                        .collect()
                }),
                store: db,
            }
        });
    }
}
