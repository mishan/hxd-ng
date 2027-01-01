//! The core file's record of itself (`docs/proposals/account-store.md`
//! §4.1): `store_meta`, written once per key, and what any file holds of
//! the core's data, read without migrating or creating anything.

use std::collections::BTreeMap;
use std::path::Path;

use hxd_core::reply::Reply;
use hxd_core::StoreError;
use rusqlite::{params, Connection, OptionalExtension};

use crate::SqliteStore;

/// The core tables of §4.1: a row in any of them is data that lives in
/// the core file and nowhere else. `emoji_meta` is not among them: every
/// file is seeded with its row.
const CORE_TABLES: &[&str] = &[
    "message",
    "message_reaction",
    "message_stub",
    "mailbox_seq",
    "relation",
    "relationship",
    "block",
    "messaging_account",
    "request_hold",
    "request_ledger",
    "identity_rotation",
    "friend_moved",
    "friend_offer",
    "friend_orphaned",
    "friend_owed",
    "friend_presentation",
    "friend_withdrawal",
    "ban",
    "network_ban",
    "link_ban",
    "moderation",
    "report",
    "media_block",
    "emoji",
    "identity_records",
    "identity_records_superseded",
    "identity_device_floor",
    "identity_first_seen",
    "owed_job",
    "run_log",
    "account",
    "account_access",
    "account_extra",
    "role",
    "role_access",
    "role_extra",
    "account_role",
    "hope_secret",
    "device_token",
    "identity_anchor",
    "identity_rotation_state",
];

/// Whether a `store_meta` key is one only the core writes: a separate
/// store's file records the core's id, its marker and its run id, and
/// nothing else, so any other key is the core's record of itself.
fn core_key(key: &str) -> bool {
    key != "core_id" && !key.starts_with("applied_through:") && !key.starts_with("run_id:")
}

/// What an existing file says about itself, whatever schema version it
/// was left at.
#[derive(Debug, Default)]
pub struct Peek {
    /// Any table at all: a file without one is as good as absent.
    pub schema: bool,
    /// `user_version`: the schema version the file was left at.
    pub version: i64,
    /// A row in any core table, or a `store_meta` key only the core
    /// writes.
    pub core_rows: bool,
    /// `store_meta`, empty in a file from before it.
    pub meta: BTreeMap<String, String>,
    /// `sqlite_sequence`: the highest id each `AUTOINCREMENT` table has
    /// issued, a table that has issued none absent.
    pub sequences: BTreeMap<String, i64>,
}

/// Read `path` without changing it: an older build's file is read as it
/// is, since this runs before any migration decides which file to make
/// the core.
pub fn peek(path: &Path) -> Result<Peek, StoreError> {
    let conn = crate::read_only_connection(path)?;
    let has = |table: &str| -> Result<bool, StoreError> {
        conn.query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![table],
            |_| Ok(()),
        )
        .optional()
        .map(|r| r.is_some())
        .map_err(StoreError::new)
    };
    let mut peek = Peek {
        version: conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(StoreError::new)?,
        schema: conn
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |_| Ok(()))
            .optional()
            .map_err(StoreError::new)?
            .is_some(),
        ..Peek::default()
    };
    for table in CORE_TABLES {
        if has(table)?
            && conn
                .query_row(&format!("SELECT 1 FROM {table} LIMIT 1"), [], |_| Ok(()))
                .optional()
                .map_err(StoreError::new)?
                .is_some()
        {
            peek.core_rows = true;
            break;
        }
    }
    if has("store_meta")? {
        let mut stmt = conn
            .prepare("SELECT key, CAST(value AS TEXT) FROM store_meta")
            .map_err(StoreError::new)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(StoreError::new)?;
        for row in rows {
            let (k, v) = row.map_err(StoreError::new)?;
            peek.meta.insert(k, v);
        }
        peek.core_rows |= peek.meta.keys().any(|k| core_key(k));
    }
    if has("sqlite_sequence")? {
        let mut stmt = conn
            .prepare("SELECT name, seq FROM sqlite_sequence")
            .map_err(StoreError::new)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(StoreError::new)?;
        for row in rows {
            let (k, v) = row.map_err(StoreError::new)?;
            peek.sequences.insert(k, v);
        }
    }
    Ok(peek)
}

impl SqliteStore {
    /// Record each key that is not yet recorded, in one transaction, and
    /// answer `store_meta` as it then reads: a key, once written, keeps
    /// its first value. Where one of `rows` already holds another value,
    /// nothing is written, and the answer shows the value that stands.
    pub fn store_meta_init(
        &self,
        rows: &[(String, String)],
    ) -> Result<BTreeMap<String, String>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(StoreError::new)?;
        for (k, v) in rows {
            tx.execute(
                "INSERT OR IGNORE INTO store_meta (key, value) VALUES (?1, ?2)",
                params![k, v],
            )
            .map_err(StoreError::new)?;
        }
        let meta = {
            let mut stmt = tx
                .prepare("SELECT key, CAST(value AS TEXT) FROM store_meta")
                .map_err(StoreError::new)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(StoreError::new)?;
            rows.collect::<Result<BTreeMap<_, _>, _>>()
                .map_err(StoreError::new)?
        };
        if rows.iter().all(|(k, v)| meta.get(k) == Some(v)) {
            tx.commit().map_err(StoreError::new)?;
        }
        Ok(meta)
    }
}

/// Fold `path`'s WAL into the file and empty it, so whatever was
/// committed is in the file itself, without migrating anything.
pub fn fold_log(path: &Path) -> Result<(), StoreError> {
    let conn = Connection::open(path).map_err(StoreError::new)?;
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
        .map_err(StoreError::new)?;
    match busy {
        0 => Ok(()),
        _ => Err(StoreError::new("its log is in use")),
    }
}

fn sql<T>(r: rusqlite::Result<T>) -> Result<T, StoreError> {
    r.map_err(StoreError::new)
}

fn meta_in(conn: &Connection) -> Result<BTreeMap<String, String>, StoreError> {
    let mut stmt = sql(conn.prepare("SELECT key, CAST(value AS TEXT) FROM store_meta"))?;
    let rows = sql(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?;
    sql(rows.collect())
}

/// The start-time checks' reads and writes (`docs/proposals/account-store.md`
/// §4.4, "A store that is not what it was").
impl SqliteStore {
    /// `store_meta` as it reads now.
    pub fn store_meta(&self) -> Result<BTreeMap<String, String>, StoreError> {
        meta_in(&self.conn.lock().unwrap())
    }

    /// Write each row over whatever it held, `None` deleting it, in one
    /// transaction.
    pub fn store_meta_set(&self, rows: &[(String, Option<String>)]) -> Result<(), StoreError> {
        self.with_tx(|tx| {
            for (k, v) in rows {
                match v {
                    Some(v) => sql(tx.execute(
                        "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
                         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                        params![k, v],
                    ))?,
                    None => sql(tx.execute("DELETE FROM store_meta WHERE key = ?1", params![k]))?,
                };
            }
            Ok(())
        })
    }

    /// The highest job id this core ever issued, which compaction does
    /// not lower: `owed_job`'s sequence, 0 for none.
    pub fn last_job(&self) -> Result<i64, StoreError> {
        let conn = self.conn.lock().unwrap();
        let seq = sql(conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'owed_job'",
                [],
                |r| r.get(0),
            )
            .optional())?;
        Ok(seq.unwrap_or(0))
    }

    /// The highest `chat_line` and `news_article` ids this core names, in
    /// its reports, its moderation trail and its messages' replies, by
    /// table: what a separate store's file must not issue again.
    pub fn named_ids(&self) -> Result<[(&'static str, i64); 2], StoreError> {
        let conn = self.conn.lock().unwrap();
        let max = |q: &str| -> Result<i64, StoreError> {
            sql(conn.query_row(q, [], |r| r.get::<_, Option<i64>>(0))).map(|n| n.unwrap_or(0))
        };
        let mut line = max(
            "SELECT max(n) FROM (SELECT max(target_line) n FROM moderation
                             UNION ALL SELECT max(target_line) FROM report)",
        )?;
        let mut stmt = sql(conn.prepare("SELECT re FROM message WHERE re IS NOT NULL"))?;
        let res = sql(stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)))?;
        for re in res {
            if let Some(Reply::Line { id, .. }) = Reply::unpack(&sql(re)?) {
                // An id past i64 is one no sequence issues, so no new
                // line can take it.
                if let Ok(id) = i64::try_from(id) {
                    line = line.max(id);
                }
            }
        }
        let article = max(
            "SELECT max(n) FROM (SELECT max(target_article) n FROM moderation
                            UNION ALL SELECT max(target_article) FROM report)",
        )?;
        Ok([("chat_line", line), ("news_article", article)])
    }

    /// Raise each table's sequence to at least its id, so the ids after
    /// it are new.
    pub fn raise_sequences(&self, ids: &[(&str, i64)]) -> Result<(), StoreError> {
        self.with_tx(|tx| {
            for (table, id) in ids {
                sql(tx.execute(
                    "UPDATE sqlite_sequence SET seq = ?2 WHERE name = ?1 AND seq < ?2",
                    params![table, id],
                ))?;
                sql(tx.execute(
                    "INSERT INTO sqlite_sequence (name, seq) SELECT ?1, ?2
                      WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = ?1)",
                    params![table, id],
                ))?;
            }
            Ok(())
        })
    }

    /// Every run id a start logged for `store`, oldest first.
    pub fn run_log(&self, store: &str) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            sql(conn.prepare("SELECT run_id FROM run_log WHERE store = ?1 ORDER BY rowid"))?;
        let rows = sql(stmt.query_map(params![store], |r| r.get(0)))?;
        sql(rows.collect())
    }

    /// Log `run` for each of `stores`, in one transaction.
    pub fn run_log_add(&self, stores: &[&str], run: &str) -> Result<(), StoreError> {
        self.with_tx(|tx| {
            for store in stores {
                sql(tx.execute(
                    "INSERT OR IGNORE INTO run_log (store, run_id) VALUES (?1, ?2)",
                    params![store, run],
                ))?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use hxd_core::reply::Reply;
    use rusqlite::params;

    use crate::SqliteStore;

    /// A reply naming a line id no sequence could issue raises no floor,
    /// which would leave the log nothing to issue; one it could, does.
    #[test]
    fn named_ids_counts_the_reply_ids_a_sequence_can_issue() {
        let s = SqliteStore::in_memory().unwrap();
        for id in [7, u64::MAX] {
            let re = Reply::Line { room: 0, id }.pack();
            s.conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO message (recipient, sender_nick, body, sent_at, re)
                     VALUES ('a', 'b', 'hi', 0, ?1)",
                    params![re],
                )
                .unwrap();
        }
        assert_eq!(s.named_ids().unwrap()[0], ("chat_line", 7));
    }
}
