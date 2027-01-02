//! The core file's one transaction (`docs/proposals/account-store.md`
//! §5.1): each part the same `_in` operation its store's own method runs,
//! all of them in one `BEGIN IMMEDIATE`.

use std::path::Path;
use std::time::Duration;

use hxd_core::account_store::token::Change;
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

fn set_synchronous(conn: &rusqlite::Connection, to: Synchronous) -> rusqlite::Result<()> {
    conn.pragma_update(None, "synchronous", to.pragma())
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
        // A revoked device logs in again if a power cut takes the commit
        // back, so one that may take a token is synced whatever `sync` is.
        let takes_tokens = (tx.parts.iter()).any(|p| match p {
            TxPart::Token(t) => matches!(t.change(), Change::Revoke(_) | Change::RevokeAll),
            TxPart::Password(_) | TxPart::Link(_) => true,
            TxPart::UpdateAccount(_) | TxPart::DeleteAccount(_) => true,
            _ => false,
        });
        let sync = takes_tokens && crate::synchronous_of(&conn)? == Synchronous::Normal;
        if secret {
            (conn.pragma_update(None, "secure_delete", "ON")).map_err(StoreError::new)?;
        }
        if sync {
            set_synchronous(&conn, Synchronous::Full).map_err(StoreError::new)?;
        }
        let committed = commit_in(&mut conn, tx, then);
        if sync {
            if let Err(e) = set_synchronous(&conn, Synchronous::Normal) {
                tracing::warn!("sqlite: synchronous left FULL after a commit: {e}");
            }
        }
        if secret {
            if let Err(e) = conn.pragma_update(None, "secure_delete", "FAST") {
                tracing::warn!("sqlite: secure_delete left on after a commit: {e}");
            }
            // The log keeps the page as it was until it is rewound.
            if committed.is_ok() {
                self.owe_rewind();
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
        TxPart::InboxUnlinked { login, fp } => {
            crate::unlinked_in(tx, login, fp)?;
            Answer::Nothing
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

    /// §6.2 on a running server: a commit that removes a secret has the
    /// file's one checkpointer rewind the log however small it is, so
    /// neither file holds it while the store is still open; a reader
    /// holding the log keeps the rewind owed, never reported done, until
    /// it lets go; and a commit that removes none, or fails, owes none.
    ///
    /// Each removal is run twice. Once with a reader holding the log from
    /// before the secret is set until after it is removed, so the frame
    /// that set it is still in the log when the removal lands, as it is
    /// wherever no rewind came between the two: a passive pass leaves it
    /// there, and only the rewind takes it out. And once with the seed's
    /// rewind done first, so the rewind that follows is the removal's own.
    /// Last, a rewind a reader refused at close is made after the next
    /// open.
    #[test]
    fn a_removed_secret_is_rewound_out_of_the_log_while_the_store_runs() {
        use hxd_core::account::resolve::AccountRow;
        use hxd_core::account_store::password::{self, HopeKey, SealedSecret};
        use hxd_core::account_store::Expect;
        let marker = |i: usize| format!("SEALED{i:04}").repeat(8).into_bytes();
        let held = |dir: &std::path::Path, file: &str| {
            let bytes = std::fs::read(dir.join(file)).unwrap_or_default();
            (bytes.windows(10))
                .filter(|w| *w == &marker(0)[..10])
                .count()
        };
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + 10 * crate::CHECKPOINT_EVERY;
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(crate::CHECKPOINT_EVERY / 10);
            }
        };
        let u0 = |expect| StoreTx {
            expect,
            parts: vec![password::set_for_test("u0", "$y", None)],
        };
        let row = AccountRow {
            login: "u0".into(),
            name: Some("renamed".into()),
            ..AccountRow::default()
        };
        let one = |part| StoreTx {
            expect: vec![],
            parts: vec![part],
        };
        let read_from = |path: &std::path::Path| {
            let r = rusqlite::Connection::open(path).unwrap();
            r.execute_batch("BEGIN").unwrap();
            let _: i64 = (r.query_row("SELECT count(*) FROM account", [], |r| r.get(0))).unwrap();
            r
        };
        let seed = || {
            let key = HopeKey::from_bytes([7; 32]);
            let mut parts = Vec::new();
            for i in 0..3 {
                let login = format!("u{i}");
                let row = AccountRow {
                    login: login.clone(),
                    ..AccountRow::default()
                };
                let sealed = SealedSecret::from_stored(key.id().to_vec(), vec![0; 12], marker(i));
                parts.push(TxPart::CreateAccount(row, std::time::UNIX_EPOCH));
                parts.push(password::set_for_test(&login, "$x", Some(sealed)));
            }
            StoreTx {
                expect: vec![],
                parts,
            }
        };
        let cases: Vec<(&str, StoreTx, bool)> = vec![
            // (case, commit, removes u0's secret)
            ("a password change", u0(vec![]), true),
            (
                "a clear",
                one(password::clear_all(&HopeKey::from_bytes([8; 32]))),
                true,
            ),
            ("a delete", one(TxPart::DeleteAccount("u0".into())), true),
            (
                "a write with no password",
                one(TxPart::UpdateAccount(row)),
                false,
            ),
            (
                "a password change refused",
                u0(vec![Expect::Absent("u0".into())]),
                false,
            ),
        ];
        // A removal is run with the log held, for the bytes it leaves, and
        // free, for the rewind it asks for itself once the seed's is done.
        let runs = cases.into_iter().flat_map(|(case, tx, removes)| {
            let held_too = removes.then(|| (case, tx.clone(), removes, true));
            held_too.into_iter().chain([(case, tx, removes, false)])
        });
        for (case, tx, removes, held_log) in runs {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("core.db");
            let main = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            let commits = SqliteStore::open_for_commits(&path, Synchronous::Normal, &main).unwrap();
            assert!(main.checkpoints() && !commits.checkpoints(), "{case}");
            let reader = held_log.then(|| read_from(&path));
            commits.commit(&seed()).unwrap();
            if reader.is_none() {
                until(&format!("{case}: the seed's rewind"), &|| {
                    main.rewinds() > 0 && !main.rewind_owed()
                });
            }
            let before = main.rewinds();
            let refused = commits.commit(&tx).is_err();
            if let Some(r) = reader {
                std::thread::sleep(3 * crate::CHECKPOINT_EVERY);
                assert!(
                    main.rewind_owed(),
                    "{case}: a held log's rewind reported done"
                );
                assert_eq!(main.rewinds(), before, "{case}");
                assert!(
                    held(dir.path(), "core.db-wal") > 0,
                    "{case}: the log never held the secret"
                );
                r.execute_batch("COMMIT").unwrap();
            }
            match removes {
                true => {
                    until(&format!("{case}: never rewound"), &|| {
                        main.rewinds() > before && !main.rewind_owed()
                    });
                    for file in ["core.db", "core.db-wal"] {
                        assert_eq!(
                            held(dir.path(), file),
                            0,
                            "{case}: {file} kept the secret past its rewind"
                        );
                    }
                }
                false => {
                    assert_eq!(refused, case.ends_with("refused"), "{case}");
                    std::thread::sleep(3 * crate::CHECKPOINT_EVERY);
                    assert!(!main.rewind_owed(), "{case}");
                    assert_eq!(main.rewinds(), before, "{case}: rewound for nothing");
                    assert!(
                        held(dir.path(), "core.db") > 0,
                        "{case}: the secret is still u0's"
                    );
                }
            }
        }

        // A rewind refused as the store closes is owed by the next open,
        // however small the log it finds.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.db");
        let main = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let reader = read_from(&path);
        main.commit(&seed()).unwrap();
        main.commit(&u0(vec![])).unwrap();
        drop(main);
        assert!(
            held(dir.path(), "core.db-wal") > 0,
            "closed while held, the log keeps the secret"
        );
        let main = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        reader.execute_batch("COMMIT").unwrap();
        until("a log left at close never rewound", &|| {
            main.rewinds() > 0 && !main.rewind_owed()
        });
        for file in ["core.db", "core.db-wal"] {
            assert_eq!(held(dir.path(), file), 0, "{file} kept the secret");
        }
    }

    /// A commit that may take a token is synced however the store is
    /// opened, and no other is made to be; either way, refused or not, it
    /// leaves the connection as it was opened.
    #[test]
    fn a_commit_that_may_take_a_token_is_synced() {
        use hxd_core::account::resolve::AccountRow;
        use hxd_core::account_store::{link, password, token};
        let at = std::time::UNIX_EPOCH;
        let row = || AccountRow {
            login: "u0".into(),
            ..AccountRow::default()
        };
        for opened in [Synchronous::Normal, Synchronous::Full] {
            let dir = tempfile::tempdir().unwrap();
            let store = SqliteStore::open(dir.path().join("core.db"), opened).unwrap();
            let commit = |part| {
                let (expect, parts) = (vec![], vec![part]);
                store.commit(&StoreTx { expect, parts })
            };
            commit(TxPart::CreateAccount(row(), at)).unwrap();
            let conn = store.conn.lock().unwrap();
            let cred_gen: i64 = conn
                .query_row("SELECT cred_gen FROM account", [], |r| r.get(0))
                .unwrap();
            let issued = token::DeviceToken {
                verifier: [1; 32],
                cred_gen: cred_gen as u64,
                floor: 0,
                device: None,
                created_at: 0,
                used_at: 0,
                addr: None,
            };
            let issue = || token::issue("u0", [1; 16], issued.clone(), None);
            // What each commit ran at, read inside it.
            conn.execute_batch("CREATE TEMP TABLE ran (level INTEGER)")
                .unwrap();
            for (table, act) in [
                ("device_token", "INSERT"),
                ("device_token", "UPDATE"),
                ("device_token", "DELETE"),
                ("account", "UPDATE"),
                ("account", "DELETE"),
            ] {
                conn.execute_batch(&format!(
                    "CREATE TEMP TRIGGER {table}_{act} AFTER {act} ON main.{table}
                     BEGIN INSERT INTO ran SELECT synchronous FROM pragma_synchronous; END"
                ))
                .unwrap();
            }
            drop(conn);
            let pw = || password::set_for_test("u0", "$x", None);
            for (case, part, synced) in [
                ("an issue", issue(), false),
                ("a use", token::touch("u0", [1; 16], at, None), false),
                ("a revocation", token::revoke("u0", [1; 16]), true),
                ("an issue again", issue(), false),
                ("a sign-out", token::revoke_all("u0"), true),
                ("a password", pw(), true),
                ("a link", link::link("u0", [2; 32]), true),
                ("an edit", TxPart::UpdateAccount(row()), true),
                ("a delete", TxPart::DeleteAccount("u0".into()), true),
            ] {
                commit(part).unwrap_or_else(|e| panic!("{case}: {e}"));
                let conn = store.conn.lock().unwrap();
                let ran: (i64, i64) = conn
                    .query_row("SELECT min(level), max(level) FROM ran", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .unwrap_or_else(|e| panic!("{case} wrote nothing: {e}"));
                conn.execute("DELETE FROM ran", []).unwrap();
                drop(conn);
                let full = synced || opened == Synchronous::Full;
                let level = if full { 2 } else { 1 };
                assert_eq!(ran, (level, level), "{case}, {opened:?}");
                assert_eq!(store.synchronous(), Ok(opened), "{case}");
            }
            commit(pw()).unwrap_err();
            assert_eq!(store.synchronous(), Ok(opened), "a commit refused");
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
