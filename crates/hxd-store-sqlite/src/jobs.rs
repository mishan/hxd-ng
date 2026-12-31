//! The outbox on SQLite (`docs/proposals/account-store.md` §4.4): the
//! core's `owed_job` rows, and a separate store applying a job in one
//! transaction with its `applied_through:<store>` marker.

use hxd_core::history::LineId;
use hxd_core::inbox::{Mailbox, StoreError};
use hxd_core::outbox::{Applied, Job, JobKind, JobRow, JobSpec, JobStore, StoreName, Told};
use hxd_core::reaction::reactor_key;
use rusqlite::{params, Connection, OptionalExtension};

use crate::{avatar, news, push, unix, SqliteStore};

fn sql<T>(r: rusqlite::Result<T>) -> Result<T, StoreError> {
    r.map_err(StoreError::new)
}

pub(crate) fn job_in(tx: &Connection, spec: &JobSpec) -> Result<i64, StoreError> {
    sql(tx.execute(
        "INSERT INTO owed_job (store, kind, login, fp, to_fp, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            spec.store().as_str(),
            spec.kind().code(),
            spec.login(),
            spec.fp().map(|f| f.to_vec()),
            spec.to_fp().map(|f| f.to_vec()),
            unix(std::time::SystemTime::now()),
        ],
    ))?;
    Ok(tx.last_insert_rowid())
}

pub(crate) fn job_done_in(tx: &Connection, id: i64) -> Result<(), StoreError> {
    let found = sql(tx
        .query_row("SELECT 1 FROM owed_job WHERE id = ?1", params![id], |_| {
            Ok(())
        })
        .optional())?;
    if found.is_none() {
        return Err(StoreError(format!("no job {id}")));
    }
    sql(tx.execute(
        "UPDATE owed_job SET done_at = ?2 WHERE id = ?1 AND done_at IS NULL",
        params![id, unix(std::time::SystemTime::now())],
    ))
    .map(drop)
}

fn key(b: Option<Vec<u8>>) -> rusqlite::Result<Option<[u8; 32]>> {
    b.map(|b| {
        b.try_into().map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Blob,
                "a job's key is 32 bytes".into(),
            )
        })
    })
    .transpose()
}

pub(crate) fn jobs_in(
    conn: &Connection,
    store: StoreName,
    above: i64,
) -> Result<Vec<JobRow>, StoreError> {
    let mut stmt = sql(conn.prepare(
        "SELECT id, kind, login, fp, to_fp, done_at IS NOT NULL FROM owed_job
          WHERE store = ?1 AND id > ?2 AND NOT skipped ORDER BY id",
    ))?;
    let rows = sql(stmt.query_map(params![store.as_str(), above], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, Option<String>>(2)?,
            key(r.get(3)?)?,
            key(r.get(4)?)?,
            r.get::<_, bool>(5)?,
        ))
    }))?;
    rows.map(|row| {
        let (id, kind, login, fp, to_fp, done) = sql(row)?;
        let kind = JobKind::from_code(kind)
            .ok_or_else(|| StoreError(format!("job {id} of kind {kind}")))?;
        Ok(JobRow {
            job: Job {
                id,
                spec: JobSpec::read(store, kind, login, fp, to_fp)?,
            },
            done,
        })
    })
    .collect()
}

fn marker_in(conn: &Connection, store: StoreName) -> Result<i64, StoreError> {
    let value: Option<String> = sql(conn
        .query_row(
            "SELECT CAST(value AS TEXT) FROM store_meta WHERE key = ?1",
            params![store.marker()],
            |r| r.get(0),
        )
        .optional())?;
    value.map_or(Ok(0), |v| {
        v.parse()
            .map_err(|_| StoreError(format!("{} reads {v:?}", store.marker())))
    })
}

/// One op of `job`, and whether it finished. Only a history purge, a
/// prolific reactor's, is cut; the rest are one op.
fn op_in(tx: &Connection, job: &JobSpec, budget: usize) -> Result<(bool, Told), StoreError> {
    let (from, to) = (
        job.fp().unwrap_or_default(),
        job.to_fp().unwrap_or_default(),
    );
    let login = job.login().unwrap_or_default();
    match (job.store(), job.kind()) {
        (StoreName::History, JobKind::Purge) => {
            let reactors = [
                reactor_key(&job.mailbox()),
                reactor_key(&Mailbox::login(login)),
            ];
            let budget = i64::try_from(budget.max(1)).unwrap_or(i64::MAX);
            let mut stmt = sql(tx.prepare(
                "DELETE FROM chat_reaction WHERE id IN
                   (SELECT id FROM chat_reaction WHERE reactor IN (?1, ?2) LIMIT ?3)
                 RETURNING line",
            ))?;
            let rows = sql(
                stmt.query_map(params![reactors[0], reactors[1], budget], |r| {
                    r.get::<_, i64>(0)
                }),
            )?;
            let taken: Vec<i64> = sql(rows.collect())?;
            let finished = (taken.len() as i64) < budget;
            return Ok((finished, lines(taken.into_iter())));
        }
        (StoreName::History, JobKind::Claim) => {
            let lost = crate::rekey_reactions_in(tx, &Mailbox::login(login), &job.mailbox())?;
            return Ok((true, lines(lost.into_iter().map(|l| l as i64))));
        }
        (StoreName::History, JobKind::Rotate) => {
            let key = |fp| Mailbox::identified("", fp);
            let lost = crate::rekey_reactions_in(tx, &key(from), &key(to))?;
            return Ok((true, lines(lost.into_iter().map(|l| l as i64))));
        }
        (StoreName::News, JobKind::Purge) => {
            // What a session under no key followed is the account's too.
            news::subs_purge_in(tx, &job.mailbox())?;
            news::subs_purge_in(tx, &Mailbox::login(login))?;
        }
        (StoreName::News, JobKind::Claim) => {
            news::subs_claim_in(tx, login, &from)?;
            news::staged_claim_in(tx, login, &from)?;
        }
        (StoreName::News, JobKind::Rotate) => {
            news::subs_rotate_in(tx, &from, &to)?;
            news::authors_rotate_in(tx, &from, &to)?;
        }
        (StoreName::Avatars, JobKind::Purge) => avatar::purge_account_in(tx, login)?,
        (StoreName::Avatars, JobKind::Claim) => {}
        (StoreName::Avatars, JobKind::Rotate) => avatar::rotate_identity_in(tx, &from, &to)?,
        (StoreName::Push, kind) => {
            let devices = match kind {
                // What a session under no key registered is the account's too.
                JobKind::Purge => {
                    let mut gone = push::devices_purge_in(tx, &job.mailbox())?;
                    gone.extend(push::devices_purge_in(tx, &Mailbox::login(login))?);
                    gone
                }
                JobKind::Claim => push::devices_claim_in(tx, login, &from)?,
                JobKind::Rotate => push::devices_rotate_in(tx, &from)?,
            };
            let told = Told {
                devices,
                ..Told::default()
            };
            return Ok((true, told));
        }
    }
    Ok((true, Told::default()))
}

/// The distinct lines among `ids`.
fn lines(ids: impl Iterator<Item = i64>) -> Told {
    let mut lines: Vec<LineId> = ids.filter_map(|l| LineId::try_from(l).ok()).collect();
    lines.sort_unstable();
    lines.dedup();
    Told {
        lines,
        ..Told::default()
    }
}

impl JobStore for SqliteStore {
    fn applied_through(&self, store: StoreName) -> Result<i64, StoreError> {
        marker_in(&self.conn.lock().unwrap(), store)
    }

    fn apply_job(&self, job: &Job, budget: usize) -> Result<Applied, StoreError> {
        let store = job.spec.store();
        self.with_tx(|tx| {
            if job.id <= marker_in(tx, store)? {
                return Ok(Applied::Skipped);
            }
            let (finished, told) = op_in(tx, &job.spec, budget)?;
            if !finished {
                return Ok(Applied::More(told));
            }
            sql(tx.execute(
                "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![store.marker(), job.id.to_string()],
            ))?;
            Ok(Applied::Done(told))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};

    use hxd_core::account_store::AccountStore;
    use hxd_core::media::MediaType;
    use hxd_core::news::{Attachment, NewsStore, StagedAttachment};
    use hxd_core::outbox::{conformance, harness};

    use super::*;

    fn core() -> Arc<dyn AccountStore> {
        Arc::new(SqliteStore::in_memory().unwrap())
    }

    #[test]
    fn passes_the_job_conformance_suite() {
        conformance::run(&crate::tests::separate);
    }

    #[test]
    fn keeps_the_pinned_outbox_scenarios_and_catches_each_ablation() {
        harness::check_scenarios(&core);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
        #[test]
        fn keeps_every_outbox_invariant_over_drawn_sequences(
            steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..80)
        ) {
            harness::run_drawn(&core, &steps);
        }
    }

    #[test]
    fn keeps_every_outbox_invariant_with_installs_racing() {
        harness::run_threaded(&core, 1).unwrap();
    }

    /// What a login staged and has not posted is its key's after a claim,
    /// so the session that staged it, resolving to the key, still finds it.
    #[test]
    fn a_claim_moves_what_the_login_staged() {
        let s = SqliteStore::in_memory().unwrap();
        let (login, keyed) = (
            Mailbox::login("carol"),
            Mailbox::identified("carol", [3; 32]),
        );
        let staged = StagedAttachment {
            attachment: Attachment {
                id: [7; 16],
                mime: MediaType::Png,
                width: 3,
                height: 2,
                bytes: 81,
                name: None,
                legacy: None,
            },
            blob: [9; 32],
            owner: login.clone(),
            staged_at: UNIX_EPOCH + Duration::from_secs(20),
        };
        s.stage_attachment(&staged).unwrap();
        let found = |m: &Mailbox| {
            (s.attachment(&staged.attachment.id, Some(m), UNIX_EPOCH))
                .unwrap()
                .is_some()
        };
        assert!(found(&login) && !found(&keyed));
        let job = Job {
            id: 1,
            spec: JobSpec::claim(StoreName::News, "carol", [3; 32]),
        };
        assert_eq!(
            s.apply_job(&job, 1).unwrap(),
            Applied::Done(Told::default())
        );
        assert!(found(&keyed) && !found(&login));
    }

    /// A session that staged images, its account linking a key while it
    /// uploads another or posts one, and spared by the link, still has each.
    #[test]
    fn a_link_during_an_upload_or_a_post_keeps_what_was_staged() {
        use hxd_core::accounts::{account_parts, Accounts};
        use hxd_core::media::{Canonical, MediaCodec, MediaReject};
        use hxd_core::news::{BodyRenderer, BodyType, NewNode, NodeKind, PostRequest, Rendered};
        use hxd_core::outbox::JobStores;
        use hxd_core::roster::{test_attach_info, AttachInfo};
        use hxd_core::{access::bit, AccessBits, AttachmentPolicy, Core, MarkdownMode, NewsPolicy};
        use std::sync::Mutex;

        /// Runs what it was given once, in the middle of the next upload or
        /// post.
        #[derive(Default)]
        struct Midway(Mutex<Option<Box<dyn FnOnce() + Send>>>);
        impl Midway {
            fn reached(&self) {
                let act = self.0.lock().unwrap().take();
                act.into_iter().for_each(|act| act());
            }
        }
        impl BodyRenderer for Midway {
            fn render(&self, source: &str, _limit: usize) -> Rendered {
                self.reached();
                Rendered {
                    plain: source.into(),
                    refs: Vec::new(),
                }
            }
        }
        impl MediaCodec for Midway {
            fn canonicalize(&self, input: &[u8]) -> Result<Canonical, MediaReject> {
                self.reached();
                Ok(Canonical {
                    mime: MediaType::Png,
                    width: 1,
                    height: 1,
                    bytes: input.to_vec(),
                })
            }
        }
        for during_upload in [true, false] {
            let s = Arc::new(SqliteStore::in_memory().unwrap());
            let node = NewNode {
                parent: None,
                kind: NodeKind::Category,
                name: "General".into(),
                guid: [1; 16],
                at: UNIX_EPOCH,
            };
            let category = s.create_node(&node, 16).unwrap().id;
            let access = (AccessBits::empty().with(bit::READ_NEWS)).with(bit::POST_NEWS);
            Accounts::for_test(s.clone()).put(account_parts("carol", access, None));
            let accounts = Accounts::for_test(s.clone());
            let dir = tempfile::tempdir().unwrap();
            let blobs = crate::FileBlobStore::open(dir.path()).unwrap();
            let policy = NewsPolicy {
                attach: Some(AttachmentPolicy {
                    max_bytes: 1000,
                    max_count: 2,
                    max_total_bytes: 1000,
                    stage_ttl: Duration::from_secs(3600),
                    per_hour: 10,
                    legacy_derivative: false,
                }),
                markdown: MarkdownMode::Render,
                ..NewsPolicy::default()
            };
            let stores = JobStores {
                news: Some(s.clone()),
                ..JobStores::default()
            };
            let midway = Arc::new(Midway::default());
            let core = (Core::new())
                .with_admin(accounts.clone())
                .with_news(s.clone(), policy)
                .with_news_attachments(Arc::new(blobs), midway.clone())
                .with_body_renderer(midway.clone())
                .with_job_writers(s.clone(), stores);
            let core = Arc::new(core);
            (accounts.install_through(core.job_outbox().unwrap())).unwrap();
            let info = AttachInfo {
                account: Some(Box::new(accounts.stamped("carol"))),
                attach_news: true,
                is_person: true,
                ..test_attach_info("carol", access)
            };
            let (uid, _rx) = core.attach(info).unwrap();
            let stage = |bytes: &[u8]| {
                let staged = core.news_stage_attachment(uid, bytes, None).unwrap();
                staged.attachment.id
            };
            let found = |id: &_| core.news_attachment(uid, id, false).unwrap().is_some();
            let (posted, kept) = (stage(b"posted"), stage(b"kept"));
            let linking = core.clone();
            *midway.0.lock().unwrap() = Some(Box::new(move || {
                (linking.account_link_proving("carol", &[3; 32], true, Some(uid))).unwrap();
            }));
            let later = during_upload.then(|| stage(b"later"));
            let post = PostRequest {
                category,
                parent: None,
                subject: "hi".into(),
                body: "hi".into(),
                mime: BodyType::Markdown,
                attachments: vec![posted],
                signed: None,
            };
            let id = core.news_post(uid, post).unwrap();
            assert_eq!(
                accounts.stamped("carol").account.identity.fingerprint,
                Some([3; 32])
            );
            assert_eq!(s.article(id).unwrap().unwrap().attachments.len(), 1);
            assert!(found(&kept));
            assert!(later.is_none_or(|id| found(&id)));
        }
    }

    /// A prolific reactor's forget is cut: each op takes at most its
    /// budget, and only the last moves the marker.
    #[test]
    fn a_history_purge_takes_its_budget_an_op() {
        use hxd_core::history::{ChatLog, LineFlags, NewLine};
        use hxd_core::reaction::{ReactAct, ReactionKey};
        let s = SqliteStore::in_memory().unwrap();
        let line = NewLine {
            channel: 0,
            ghost: None,
            from_nick: "bob".into(),
            from_login: Some("bob".into()),
            from_fingerprint: None,
            from_proved: None,
            icon: 0,
            text: "hi".into(),
            flags: LineFlags::default(),
            at: UNIX_EPOCH,
            guid: None,
            signed: None,
            home_key: None,
            home: None,
            re: None,
            emoji: None,
        };
        let id = s.append_all(&[line]).unwrap()[0].id;
        let alice = Mailbox::identified("alice", [1; 32]);
        for e in ["👍", "🎉"] {
            s.react(&ReactAct {
                channel: 0,
                line: id,
                who: &alice,
                nick: "alice",
                key: &ReactionKey::emoji(e).unwrap(),
                add: true,
                at: UNIX_EPOCH,
                max_keys: 8,
                max_per_user: 8,
            })
            .unwrap();
        }
        let held = || s.reactors_on(&[id]).unwrap().len();
        let job = Job {
            id: 3,
            spec: JobSpec::purge(StoreName::History, &alice),
        };
        let mut ops = Vec::new();
        for left in [1, 0] {
            ops.push(s.apply_job(&job, 1).unwrap());
            assert_eq!(
                (held(), s.applied_through(StoreName::History).unwrap()),
                (left, 0)
            );
        }
        ops.push(s.apply_job(&job, 1).unwrap());
        let told = |lines: Vec<LineId>| Told {
            lines,
            ..Told::default()
        };
        assert_eq!(
            ops,
            [
                Applied::More(told(vec![id])),
                Applied::More(told(vec![id])),
                Applied::Done(told(vec![]))
            ]
        );
        assert_eq!(s.applied_through(StoreName::History).unwrap(), 3);
    }
}
