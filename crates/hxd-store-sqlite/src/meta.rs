//! The core file's record of itself (`docs/proposals/account-store.md`
//! §4.1): `store_meta`, written once per key, and what any file holds of
//! the core's data, read without migrating or creating anything.

use std::collections::BTreeMap;
use std::path::Path;

use hxd_core::StoreError;
use rusqlite::{params, OptionalExtension};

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
];

/// What an existing file says about itself, whatever schema version it
/// was left at.
#[derive(Debug, Default)]
pub struct Peek {
    /// Any table at all: a file without one is as good as absent.
    pub schema: bool,
    /// A row in any core table.
    pub core_rows: bool,
    /// `store_meta`, empty in a file from before it.
    pub meta: BTreeMap<String, String>,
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
