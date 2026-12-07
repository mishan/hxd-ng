//! The core file's one transaction (`docs/proposals/account-store.md`
//! §5.1): each part the same `_in` operation its store's own method runs,
//! all of them in one `BEGIN IMMEDIATE`.

use std::path::Path;
use std::time::Duration;

use hxd_core::account_store::{
    AccountStore, Answer, Committed, Moved, Snapshot, StoreTx, Touched, TxPart,
};
use hxd_core::ban::{Ban, BanTarget};
use hxd_core::inbox::{Mailbox, StoreError};
use hxd_core::outbox::{JobRow, StoreName};
use rusqlite::{params, ErrorCode, Transaction, TransactionBehavior};

use crate::accounts::{self, Read};
use crate::{moderation, relationships, SqliteStore, Synchronous};

/// How long a commit waits for another writer on the file before it is
/// refused as busy (§9): the act holds the account and friendship locks
/// meanwhile, so a writer that holds the file, an `hxd ban` or a long
/// purge, costs one act a refusal rather than every act behind it a wait.
const COMMIT_WAIT: Duration = Duration::from_secs(3);

impl SqliteStore {
    /// A connection of the core file's own for commits, beside `beside`
    /// as [`Self::open_beside`]'s is, so a commit never queues behind the
    /// mutex `beside`'s stores share with an hour's prune or a search, and
    /// waits [`COMMIT_WAIT`] for the file's other writers.
    pub fn open_for_commits(
        path: impl AsRef<Path>,
        sync: Synchronous,
        beside: &SqliteStore,
    ) -> Result<Self, StoreError> {
        let store = Self::open_beside(path, sync, beside)?;
        store
            .conn
            .lock()
            .unwrap()
            .busy_timeout(COMMIT_WAIT)
            .map_err(StoreError::new)?;
        Ok(store)
    }
}

fn commit_in(
    conn: &mut rusqlite::Connection,
    tx: &StoreTx,
    then: &mut dyn FnMut(),
) -> Result<Committed, StoreError> {
    let t = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(refused)?;
    tx.check(&Read(&t))?;
    let g = match tx.writes_accounts() {
        true => accounts::next_generation(&t)?,
        false => 0,
    };
    let (mut committed, touched) = tx.apply(|part, touched| part_in(&t, part, g, touched))?;
    committed.rows = touched.read(&Read(&t))?;
    t.commit().map_err(refused)?;
    then();
    Ok(committed)
}

fn refused(e: rusqlite::Error) -> StoreError {
    match e.sqlite_error_code() {
        Some(ErrorCode::DatabaseBusy) => {
            StoreError(format!("busy: another writer held the core file: {e}"))
        }
        _ => StoreError::new(e),
    }
}

impl AccountStore for SqliteStore {
    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        // FAST zeroes what a delete leaves only in a page written anyway,
        // and a removed HOPE secret can sit in a page the delete frees
        // (§6.2), so a commit that may remove one zeroes freed pages too.
        let secret = (tx.parts.iter()).any(|p| {
            matches!(
                p,
                TxPart::Password(_) | TxPart::ClearHopeSecrets(_) | TxPart::DeleteAccount(_)
            )
        });
        if secret {
            (conn.pragma_update(None, "secure_delete", "ON")).map_err(StoreError::new)?;
        }
        let committed = commit_in(&mut conn, tx, then);
        if secret {
            if let Err(e) = conn.pragma_update(None, "secure_delete", "FAST") {
                tracing::warn!("sqlite: secure_delete left on after a commit: {e}");
            }
        }
        committed
    }

    /// In one read transaction: a commit on the file's other connections
    /// lands wholly before it or wholly after.
    fn load(&self) -> Result<Snapshot, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let read = (conn.transaction_with_behavior(TransactionBehavior::Deferred))
            .map_err(StoreError::new)?;
        accounts::load(&read)
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        crate::jobs::jobs_in(&self.conn.lock().unwrap(), store, above)
    }
}

fn part_in(
    tx: &Transaction,
    part: &TxPart,
    g: u64,
    touched: &mut Touched,
) -> Result<Answer, StoreError> {
    if let Some(done) = accounts::part_in(tx, part, g, touched) {
        return done.map(|()| Answer::Nothing);
    }
    #[allow(unreachable_patterns)]
    Ok(match part {
        TxPart::Purge(of) => Answer::Purged(crate::purge_in(tx, of)?),
        TxPart::Claim { login, fp } => {
            let rekeyed = relationships::claim_in(tx, login, fp, &[])?;
            let restamped = crate::restamp_in(tx, &rekeyed.merged)?;
            let mail = crate::claim_in(tx, login, fp)?;
            let lost = crate::rekey_message_reactions_in(
                tx,
                &Mailbox::login(login.clone()),
                &Mailbox::identified(login.clone(), *fp),
            )?;
            Answer::Claimed(Moved {
                mail,
                lost,
                rekeyed,
                restamped,
            })
        }
        TxPart::Relationships(parts, report) => {
            let (did, left) = relationships::write_in(tx, parts, report)?;
            Answer::Wrote(did, left)
        }
        TxPart::RotateRows {
            from,
            to,
            now,
            report,
            owe,
        } => {
            let mail = crate::rotate_in(tx, from, to)?;
            let lost = crate::rekey_message_reactions_in(
                tx,
                &Mailbox::identified("", *from),
                &Mailbox::identified("", *to),
            )?;
            let (rekeyed, left) = relationships::rotate_reporting_in(tx, from, to, report, owe)?;
            let restamped = crate::restamp_in(tx, &rekeyed.merged)?;
            let standing = moderation::bans_in(tx, Some(*now), None, usize::MAX)?;
            let bans = (standing.into_iter())
                .filter(|b| b.target == BanTarget::Identity(*from))
                .map(|b| {
                    moderation::ban_in(
                        tx,
                        &Ban {
                            target: BanTarget::Identity(*to),
                            ..b
                        },
                    )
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
                bans,
            }
        }
        TxPart::Meta(key, value) => {
            tx.execute(
                "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![key.as_str(), value],
            )
            .map_err(StoreError::new)?;
            Answer::Nothing
        }
        TxPart::Job(spec) => Answer::Job(crate::jobs::job_in(tx, spec)?),
        TxPart::JobDone(id) => {
            crate::jobs::job_done_in(tx, *id)?;
            Answer::Nothing
        }
        TxPart::Settle(ids) => {
            for id in ids {
                crate::jobs::job_done_in(tx, *id)?;
            }
            Answer::Nothing
        }
        _ => unreachable!("an account part, or the walk's failing one"),
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{mpsc, Arc};

    use hxd_core::account_store::conformance::{self, CoreFile};
    use hxd_core::account_store::MetaKey;

    use super::*;

    #[test]
    fn passes_the_conformance_suite() {
        conformance::run(&|| {
            let store = Arc::new(SqliteStore::in_memory().unwrap());
            let meta = store.clone();
            CoreFile {
                store: store.clone(),
                inbox: store.clone(),
                relationships: store.clone(),
                moderation: store,
                meta: Box::new(move || meta.store_meta_init(&[]).unwrap()),
            }
        });
    }

    /// §6.2: once the log is folded in, neither the file nor its log
    /// holds a secret a clear or a password change took away, a secret
    /// in a page the delete frees included.
    #[test]
    fn a_removed_secret_leaves_no_bytes_in_the_file() {
        use hxd_core::account::resolve::AccountRow;
        use hxd_core::account_store::password::{self, HopeKey, SealedSecret};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.db");
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let key = HopeKey::from_bytes([7; 32]);
        let sealed = |i: usize| {
            let marker = format!("SEALED{i:04}").repeat(8).into_bytes();
            SealedSecret::from_stored(key.id().to_vec(), vec![0; 12], marker)
        };
        let mut parts = Vec::new();
        for i in 0..300 {
            let login = format!("u{i}");
            let row = AccountRow {
                login: login.clone(),
                ..AccountRow::default()
            };
            parts.push(TxPart::CreateAccount(row, std::time::UNIX_EPOCH));
            parts.push(password::set_for_test(&login, "$x", Some(sealed(i))));
        }
        let commit = |parts| {
            store
                .commit(&StoreTx {
                    expect: vec![],
                    parts,
                })
                .unwrap()
        };
        commit(parts);
        let next = HopeKey::from_bytes([8; 32]);
        commit(vec![password::set_for_test("u0", "$y", None)]);
        commit(vec![password::clear_all(&next)]);
        drop(store);
        crate::fold_log(&path).unwrap();
        for file in [path.clone(), dir.path().join("core.db-wal")] {
            let bytes = std::fs::read(&file).unwrap_or_default();
            let left = bytes.windows(6).filter(|w| w == b"SEALED").count();
            assert_eq!(left, 0, "{} keeps {left} pieces", file.display());
        }
    }

    /// A writer that holds the file past the deadline costs the commit a
    /// refusal, not a wait as long as the writer's.
    #[test]
    fn a_commit_behind_another_writer_is_refused_as_busy_at_its_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.db");
        let main = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let commits =
            Arc::new(SqliteStore::open_for_commits(&path, Synchronous::Normal, &main).unwrap());
        let meta = StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Meta(MetaKey::Imported, b"yes".to_vec())],
        };
        commits.commit(&meta).unwrap();
        let writer = rusqlite::Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let (done, answer) = mpsc::channel();
        let (store, tx) = (commits.clone(), meta.clone());
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let _ = done.send((store.commit(&tx), started.elapsed()));
        });
        let (out, waited) = answer
            .recv_timeout(COMMIT_WAIT * 3)
            .expect("the commit waited past its deadline");
        let e = out.expect_err("a commit while another writer holds the file");
        assert!(e.0.starts_with("busy"), "{e}");
        assert!(waited >= COMMIT_WAIT / 2, "refused after {waited:?}");
        writer.execute_batch("COMMIT").unwrap();
        commits.commit(&meta).unwrap();
    }
}
