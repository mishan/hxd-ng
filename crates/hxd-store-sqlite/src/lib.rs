//! The private-message inbox and public-chat history on SQLite — and,
//! in a file of its own, the registrar's store ([`SqliteRegistrarStore`]).
//!
//! A [`MessageStore`] backed by one file, so a server gains offline
//! messages without gaining an operations problem. Design and the
//! rusqlite-rather-than-sqlx reasoning: `docs/private-messages.md` §4.
//!
//! **One connection behind a mutex.** Not a pool: a store's reads are
//! single-row or single-page lookups on an indexed column, and
//! serializing them costs nothing at the scale this server is for. A pool
//! is the answer if that ever stops being true; it is not the answer to a
//! problem nobody has. The one other connection a store opens is its
//! checkpointer's (`Checkpointer`), which writes nothing but checkpoints.
//! One file can have a second store beside the first
//! (`SqliteStore::open_beside`) — the binary gives public chat one, so
//! its commits wait for no other store's reads — and then the file has
//! two writers, which SQLite serializes, and still one checkpointer.
//!
//! **Times are unix seconds** at this boundary. `SystemTime` is the
//! domain's type; the conversion is here and nowhere else, and it floors
//! at the epoch rather than failing — a clock set before 1970 should not
//! be able to refuse a message.

use hxd_core::instrument::TimedMutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hxd_core::emoji::EmojiRefs;
use hxd_core::history::{
    summarize, Appended, ChatLog, HistoryPage, HistoryQuery, LineFlags, LineHome, LineId, LogLine,
    MediaMeta, NewLine, Retention, Signature, SignedAt,
};
use hxd_core::inbox::{
    Cursor, Delivery, Found, InboxCounts, Mailbox, MessageGuid, MessageId, MessageKind, MessageRef,
    MessageStore, NewMessage, Pending, Pushed, Sent, StoreError, StoredMessage, Stub,
};
use hxd_core::reaction::{
    reactor_key, MessageReactAct, MessageReacted, MessageState, Parties, ReactAct, Reacted,
    ReactionKey, Reactions, REACTORS_SHOWN,
};
use hxd_core::relationships::{RelationId, SentOn};
use hxd_core::reply::Reply;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};

/// How hard a commit tries to survive the machine losing power.
///
/// `Normal` survives a process crash — which is the failure this subsystem
/// exists for — and not a power cut, because it does not fsync the WAL on
/// every commit. `Full` does, at a per-message cost the operator can
/// decide is worth paying.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Synchronous {
    #[default]
    Normal,
    Full,
}

impl Synchronous {
    fn pragma(self) -> &'static str {
        match self {
            Synchronous::Normal => "NORMAL",
            Synchronous::Full => "FULL",
        }
    }
}

fn synchronous_of(conn: &Connection) -> Result<Synchronous, StoreError> {
    let level: i64 = conn
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .map_err(StoreError::new)?;
    match level {
        1 => Ok(Synchronous::Normal),
        2 => Ok(Synchronous::Full),
        n => Err(StoreError::new(format!("synchronous is {n}"))),
    }
}

mod account_store;
mod accounts;
mod avatar;
mod blobs;
mod emoji;
mod identity_records;
mod jobs;
mod meta;
mod moderation;
mod news;
mod push;
mod registrar;
mod relationships;

pub use blobs::FileBlobStore;
pub use meta::{fold_log, peek, Peek};
pub use registrar::SqliteRegistrarStore;

/// The schema this build writes. Bumping it means adding an arm to
/// [`migrate`].
pub const SCHEMA_VERSION: i64 = 51;

const SCHEMA_V1: &str = "
CREATE TABLE message (
  id           INTEGER PRIMARY KEY,
  kind         INTEGER NOT NULL DEFAULT 0,
  recipient    TEXT    NOT NULL,
  recipient_fp TEXT,
  sender       TEXT,
  sender_fp    TEXT,
  sender_nick  TEXT    NOT NULL,
  body         TEXT    NOT NULL,
  guid         TEXT,
  sent_at      INTEGER NOT NULL,
  delivered_at INTEGER,
  read_at      INTEGER
);
-- Two index shapes, because a mailbox is addressed two ways and one
-- index cannot lead with both. A query for an identified mailbox filters
-- on recipient_fp alone; one for a bare login filters on recipient with
-- recipient_fp IS NULL. A single (recipient_fp, recipient, …) index made
-- the second read every row on a server with no identities — which is
-- every server today — and then sort them in a temp b-tree.
CREATE INDEX message_by_fp ON message (recipient_fp, kind, id)
  WHERE recipient_fp IS NOT NULL;
CREATE INDEX message_by_login ON message (recipient, kind, id)
  WHERE recipient_fp IS NULL;
CREATE INDEX message_pending_fp ON message (recipient_fp, kind, id)
  WHERE recipient_fp IS NOT NULL AND delivered_at IS NULL;
CREATE INDEX message_pending_login ON message (recipient, kind, id)
  WHERE recipient_fp IS NULL AND delivered_at IS NULL;
CREATE INDEX message_by_sender ON message (sender_fp, sender);
-- Retention scans these rather than the whole table.
CREATE INDEX message_read_at ON message (read_at) WHERE read_at IS NOT NULL;
CREATE INDEX message_unread_age ON message (sent_at) WHERE read_at IS NULL;
-- Retry safety: one message per (sender, recipient, guid). Leading with
-- `guid` is what makes this usable as a lookup index and not only as a
-- constraint.
--
-- The key is *the mailbox*, not the mailbox's two columns: an identified
-- mailbox is its fingerprint and an unidentified one is its login, and
-- including both meant (X, alice, ...) and (NULL, alice, ...) were
-- distinct rows -- until claim tried to stamp the second with X, hit the
-- constraint, rolled back the transaction, and stranded *all* of alice's
-- bare-login mail. Reachable by unlink, retry with the same guid, relink.
CREATE UNIQUE INDEX message_guid ON message (
  guid,
  IFNULL(recipient_fp, recipient),
  IFNULL(sender_fp, IFNULL(sender, ''))
) WHERE guid IS NOT NULL;

CREATE TABLE block (
  id         INTEGER PRIMARY KEY,
  owner      TEXT    NOT NULL,
  owner_fp   TEXT,
  other      TEXT    NOT NULL,
  other_fp   TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX block_by_owner ON block (owner_fp, owner, id);
CREATE INDEX block_by_other ON block (other_fp, other, id);
";

// History, media persistence seams, and moderation share one additive
// migration. Some tables are not called until their later stages land, but
// reserving their exact schema now prevents a build that already stamped v2
// from having to pretend the same version means two different databases.
const SCHEMA_V2: &str = "
ALTER TABLE message ADD COLUMN media_id BLOB;
ALTER TABLE message ADD COLUMN media_type TEXT;
ALTER TABLE message ADD COLUMN media_w INTEGER;
ALTER TABLE message ADD COLUMN media_h INTEGER;
ALTER TABLE message ADD COLUMN media_bytes INTEGER;

CREATE TABLE chat_line (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  channel     INTEGER NOT NULL DEFAULT 0,
  nick        TEXT    NOT NULL,
  login       TEXT,
  login_fp    TEXT,
  icon        INTEGER NOT NULL DEFAULT 0,
  flags       INTEGER NOT NULL DEFAULT 0,
  body        TEXT    NOT NULL,
  at          INTEGER NOT NULL,
  deleted_at  INTEGER,
  deleted_by  TEXT,
  media_id    BLOB,
  media_type  TEXT,
  media_w     INTEGER,
  media_h     INTEGER,
  media_bytes INTEGER
);
CREATE INDEX chat_line_by_channel ON chat_line (channel, id);
CREATE INDEX chat_line_at ON chat_line (at);

CREATE TABLE moderation (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         INTEGER NOT NULL,
  actor        TEXT    NOT NULL,
  actor_fp     TEXT,
  target_line  INTEGER,
  target_media BLOB,
  target_login TEXT,
  target_fp    TEXT,
  reason       TEXT    NOT NULL,
  evidence     TEXT,
  media_hash   BLOB,
  at           INTEGER NOT NULL
);
CREATE TABLE report (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         INTEGER NOT NULL,
  reporter     TEXT,
  reporter_fp  TEXT,
  target_line  INTEGER,
  target_media BLOB,
  target_msg   INTEGER,
  target_login TEXT,
  target_fp    TEXT,
  reason       TEXT    NOT NULL,
  evidence     TEXT,
  verified     INTEGER NOT NULL DEFAULT 1,
  at           INTEGER NOT NULL,
  closed_at    INTEGER,
  closed_by    TEXT,
  outcome      INTEGER,
  note         TEXT,
  duplicate_of INTEGER
);
CREATE INDEX report_open ON report (id) WHERE closed_at IS NULL;
CREATE TABLE media_block (
  hash BLOB PRIMARY KEY,
  at   INTEGER NOT NULL,
  by   TEXT NOT NULL
);
";

// The news tree (`docs/news.md` §4): what threaded news with plain bodies
// needs. Search, subscriptions and attachments arrive in later additive
// versions, each beside the code that fills it — a table nothing writes
// is a table whose contents a later build has to guess at.
//
// `news_article_root` is not in the design's list. It is what makes a
// thread's aggregates (reply count, last post) and retention's grouping a
// lookup by root rather than a scan, and it costs one index.
const SCHEMA_V3: &str = "
CREATE TABLE news_node (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  parent     INTEGER REFERENCES news_node(id),
  kind       INTEGER NOT NULL,
  name       TEXT    NOT NULL,
  guid       BLOB    NOT NULL,
  add_sn     INTEGER NOT NULL DEFAULT 1,
  delete_sn  INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);
-- IFNULL because SQLite treats NULLs as distinct in a unique index, and
-- two root-level nodes named alike must collide like any other siblings.
CREATE UNIQUE INDEX news_node_sibling ON news_node (IFNULL(parent, 0), name);

CREATE TABLE news_article (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  category   INTEGER NOT NULL REFERENCES news_node(id),
  parent     INTEGER REFERENCES news_article(id),
  root       INTEGER NOT NULL,
  path       BLOB    NOT NULL,
  depth      INTEGER NOT NULL,
  nick       TEXT    NOT NULL,
  login      TEXT,
  login_fp   TEXT,
  subject    TEXT    NOT NULL,
  body       TEXT    NOT NULL,
  mime       TEXT    NOT NULL DEFAULT 'text/plain',
  plain      TEXT,
  attach_names TEXT,
  at         INTEGER NOT NULL,
  deleted_at INTEGER,
  deleted_by TEXT,
  -- What the search index reads, by name (docs/news.md §6.1). Computed
  -- on read and stored nowhere, so the text exists once. Here from the
  -- start, with `attach_names` in the expression before anything writes
  -- it, because a generated column's expression cannot be changed
  -- without rebuilding the table.
  author      TEXT GENERATED ALWAYS AS (nick || ' ' || IFNULL(login, '')) VIRTUAL,
  search_body TEXT GENERATED ALWAYS AS
    (COALESCE(plain, body) || IFNULL(char(10) || attach_names, '')) VIRTUAL
);
CREATE INDEX news_article_thread ON news_article (category, path);
CREATE INDEX news_article_roots  ON news_article (category, id) WHERE parent IS NULL;
CREATE INDEX news_article_root   ON news_article (root, id);
CREATE INDEX news_article_author ON news_article (login_fp, login, id);
CREATE INDEX news_article_at     ON news_article (at);

CREATE TABLE news_ref (
  src  INTEGER NOT NULL REFERENCES news_article(id),
  dst  INTEGER NOT NULL REFERENCES news_article(id),
  ord  INTEGER NOT NULL,
  PRIMARY KEY (src, dst)
) WITHOUT ROWID;
CREATE INDEX news_ref_dst ON news_ref (dst, src);
";

// News search (`docs/news.md` §6). External content over `news_article`,
// reading the columns version 3 put there for it by name, so the text is
// stored once. The index holds live articles and only those — the
// invariant every write in `news.rs` keeps — so it is filled from them
// here rather than with FTS5's own `rebuild`, which would index
// tombstones too. `secure-delete` is what makes a removal overwrite the
// removed tokens instead of leaving them for a merge.
const SCHEMA_V4: &str = "
CREATE VIRTUAL TABLE news_fts USING fts5(
  subject, search_body, author,
  content = 'news_article',
  content_rowid = 'id',
  tokenize = 'unicode61 remove_diacritics 2'
);
INSERT INTO news_fts (news_fts, rank) VALUES ('secure-delete', 1);
INSERT INTO news_fts (rowid, subject, search_body, author)
  SELECT id, subject, search_body, author FROM news_article WHERE deleted_at IS NULL;
";

// News subscriptions (`docs/news.md` §10.4): a subscription and a cursor,
// and no notification table, because the article is already the durable
// thing. Unread is counted from `news_article` when asked.
//
// Keyed by mailbox the way `message` is, and for the reason `mailbox_sql`
// gives: two shapes of key, so two partial unique indexes, each of which
// is also the index its owner's lookups use. `news_sub_target` is not
// partial on `muted` as the design sketched it, because a post's audience
// has to see a muted row in order to honor it.
const SCHEMA_V5: &str = "
CREATE TABLE news_sub (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  owner     TEXT    NOT NULL,
  owner_fp  TEXT,
  scope     INTEGER NOT NULL,
  target    INTEGER NOT NULL,
  auto      INTEGER NOT NULL DEFAULT 0,
  muted     INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0,
  at        INTEGER NOT NULL
);
CREATE UNIQUE INDEX news_sub_fp    ON news_sub (owner_fp, scope, target) WHERE owner_fp IS NOT NULL;
CREATE UNIQUE INDEX news_sub_login ON news_sub (owner, scope, target) WHERE owner_fp IS NULL;
CREATE INDEX news_sub_target ON news_sub (scope, target);
";

// Durable news image metadata (§7). Bytes live in the filesystem blob
// store; this transactionally owns staging and article references.
const SCHEMA_V6: &str = "
CREATE TABLE news_blob (
  hash       BLOB PRIMARY KEY,
  mime       TEXT    NOT NULL,
  width      INTEGER NOT NULL,
  height     INTEGER NOT NULL,
  bytes      INTEGER NOT NULL,
  derivative INTEGER,
  refs       INTEGER NOT NULL DEFAULT 0,
  at         INTEGER NOT NULL
);
CREATE TABLE news_attach (
  handle      BLOB PRIMARY KEY,
  hash        BLOB NOT NULL REFERENCES news_blob(hash),
  article     INTEGER REFERENCES news_article(id),
  ord         INTEGER,
  name        TEXT,
  uploader    TEXT NOT NULL,
  uploader_fp TEXT,
  staged_at   INTEGER NOT NULL
);
CREATE INDEX news_attach_article ON news_attach (article, ord);
CREATE INDEX news_attach_staged ON news_attach (staged_at) WHERE article IS NULL;
CREATE INDEX news_attach_hash ON news_attach (hash);
";

/// Devices, for the Web Push gateway (`docs/webpush-gateway.md` §2).
/// Keyed `(mailbox, devid)` under the mailbox rule, as the inbox and the
/// news subscriptions are, and with the same pair of partial unique
/// indexes: an identified row is unique per fingerprint whatever login
/// sits beside it, and an unidentified one per login. Registering over
/// the key replaces, which is what keeps a re-provisioned phone one row
/// rather than two.
const SCHEMA_V7: &str = "
CREATE TABLE push_device (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  owner         TEXT    NOT NULL,
  owner_fp      TEXT,
  devid         TEXT    NOT NULL,
  endpoint      TEXT    NOT NULL,
  p256dh        BLOB    NOT NULL,
  auth          BLOB    NOT NULL,
  expires       INTEGER,
  registered_at INTEGER NOT NULL,
  last_push_at  INTEGER
);
CREATE UNIQUE INDEX push_device_fp    ON push_device (owner_fp, devid) WHERE owner_fp IS NOT NULL;
CREATE UNIQUE INDEX push_device_login ON push_device (owner, devid) WHERE owner_fp IS NULL;
CREATE INDEX push_device_expires ON push_device (expires) WHERE expires IS NOT NULL;
";

/// Avatars (`docs/avatars.md` §2): one row per owner, keyed `a:<login>`
/// or `i:<fingerprint hex>`, holding both renditions. Small enough to
/// live in the row; the id index is what `GET /avatars/{id}` reads when
/// nobody on the roster shows the picture.
const SCHEMA_V9: &str = "
CREATE TABLE avatar (
  owner      TEXT    PRIMARY KEY,
  id         BLOB    NOT NULL,
  mime       TEXT    NOT NULL,
  width      INTEGER NOT NULL,
  height     INTEGER NOT NULL,
  bytes      BLOB    NOT NULL,
  legacy_gif BLOB,
  set_at     INTEGER NOT NULL
);
CREATE INDEX avatar_id ON avatar (id);
";

/// Bans (`docs/moderation.md` §7, `hxd_core::ban`): one row per ban,
/// lifted rather than deleted, and at most one not yet lifted per
/// target — a re-ban extends it. `target` is the kind's canonical bytes,
/// an address as IPv6 with IPv4 mapped and `prefix_len` counted over
/// that form; one column for every kind is what lets the unique index
/// hold, where a nullable column per kind would count every NULL as
/// distinct. The ban row is the state; the `moderation` row it names is
/// the act that placed it.
const SCHEMA_V10: &str = "
CREATE TABLE ban (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  kind          INTEGER NOT NULL,
  target        BLOB    NOT NULL,
  prefix_len    INTEGER,
  reason        TEXT    NOT NULL,
  note          TEXT,
  actor         TEXT    NOT NULL,
  actor_fp      TEXT,
  source        INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER,
  lifted_at     INTEGER,
  lifted_by     TEXT,
  moderation_id INTEGER,
  CHECK (kind BETWEEN 1 AND 4),
  CHECK ((kind = 1) = (prefix_len IS NOT NULL)),
  CHECK (prefix_len IS NULL OR prefix_len BETWEEN 0 AND 128)
);
CREATE UNIQUE INDEX ban_standing
  ON ban (kind, target, coalesce(prefix_len, -1))
  WHERE lifted_at IS NULL;
CREATE INDEX ban_expiry ON ban (expires_at)
  WHERE lifted_at IS NULL AND expires_at IS NOT NULL;
";

/// Storage quotas. `news_usage` is what `[news] max_articles` and
/// `max_text_bytes` are checked against (`docs/news.md` §7.4): the live
/// articles and the UTF-8 bytes of their bodies and downgrades, kept by
/// triggers so a post reads one row rather than summing the archive.
/// Every write to `news_article` goes through them, the tombstone's
/// clearing update included, so no code path can forget to. It starts
/// from what is already there.
///
/// The two message indexes are the per-sender quota's
/// (`docs/private-messages.md` §9): what one sender has stored in the
/// last day, by the mailbox rule's two shapes of key, read as a range on
/// `sent_at` rather than every row that sender has in retention.
const SCHEMA_V11: &str = "
CREATE TABLE news_usage (
  id       INTEGER PRIMARY KEY CHECK (id = 1),
  articles INTEGER NOT NULL,
  bytes    INTEGER NOT NULL
);
INSERT INTO news_usage (id, articles, bytes)
  SELECT 1, COUNT(*),
         IFNULL(SUM(length(CAST(body AS BLOB)) + IFNULL(length(CAST(plain AS BLOB)), 0)), 0)
    FROM news_article WHERE deleted_at IS NULL;
CREATE TRIGGER news_usage_insert AFTER INSERT ON news_article
  WHEN NEW.deleted_at IS NULL
BEGIN
  UPDATE news_usage
     SET articles = articles + 1,
         bytes = bytes + length(CAST(NEW.body AS BLOB))
                       + IFNULL(length(CAST(NEW.plain AS BLOB)), 0)
   WHERE id = 1;
END;
CREATE TRIGGER news_usage_delete AFTER DELETE ON news_article
  WHEN OLD.deleted_at IS NULL
BEGIN
  UPDATE news_usage
     SET articles = articles - 1,
         bytes = bytes - length(CAST(OLD.body AS BLOB))
                       - IFNULL(length(CAST(OLD.plain AS BLOB)), 0)
   WHERE id = 1;
END;
CREATE TRIGGER news_usage_update AFTER UPDATE OF body, plain, deleted_at ON news_article
BEGIN
  UPDATE news_usage
     SET articles = articles - (OLD.deleted_at IS NULL) + (NEW.deleted_at IS NULL),
         bytes = bytes
           - CASE WHEN OLD.deleted_at IS NULL THEN length(CAST(OLD.body AS BLOB))
                   + IFNULL(length(CAST(OLD.plain AS BLOB)), 0) ELSE 0 END
           + CASE WHEN NEW.deleted_at IS NULL THEN length(CAST(NEW.body AS BLOB))
                   + IFNULL(length(CAST(NEW.plain AS BLOB)), 0) ELSE 0 END
   WHERE id = 1;
END;
CREATE INDEX message_sent_fp ON message (sender_fp, sent_at)
  WHERE sender_fp IS NOT NULL;
CREATE INDEX message_sent_login ON message (sender, sent_at)
  WHERE sender_fp IS NULL AND sender IS NOT NULL;
";

/// Avatar retention (`docs/avatars.md` §2): when each owner was last on
/// the server, which is what ages out an identity's picture. A row that
/// predates the column was last seen when it was set. The index leads
/// with the owner's kind so the sweep reads identities' rows only.
const SCHEMA_V12: &str = "
ALTER TABLE avatar ADD COLUMN seen_at INTEGER NOT NULL DEFAULT 0;
UPDATE avatar SET seen_at = set_at;
CREATE INDEX avatar_identity_seen ON avatar (seen_at) WHERE owner LIKE 'i:%';
";

/// A guest's share of the news (`docs/news.md` §7.4): which address a
/// guest's article came from, as `max_per_author` counts the guests by.
/// Not the address: the address as `hxd_core::limits::limit_key` has it
/// (IPv4 whole, IPv6 its /64) under HMAC-SHA-256 with the server's
/// secret, cut to 128 bits and kept as hex (`hxd_core::news::GuestKeyer`).
/// Equal addresses give equal keys, so the count is unchanged, and the
/// secret is kept in a file of its own beside the database, never in
/// it: IPv4 is small enough that a hash this file alone could recompute
/// would be read back by trying every address. Live guest rows only; a
/// tombstone clears it with the author's login. A lost or replaced
/// secret leaves the keys already here matching no new post.
///
/// Rows from before it are left NULL, which is its own pool: an old
/// guest article cannot be told apart from another, and charging them
/// to every address would be the shared allowance this column exists to
/// end. They still count toward `max_articles` and `max_text_bytes`.
/// The index is the count's, over the live guest rows alone.
const SCHEMA_V13: &str = "
ALTER TABLE news_article ADD COLUMN guest_key TEXT;
CREATE INDEX news_article_guest ON news_article (guest_key)
  WHERE login IS NULL AND login_fp IS NULL AND deleted_at IS NULL;
";

/// The bans placed for linked servers (`docs/server-link.md` §7.5): the
/// handle each requesting server was given, so it can lift its own ban
/// and no other. Rows go with their ban when it is pruned.
const SCHEMA_V14: &str = "
CREATE TABLE link_ban (
  handle    BLOB    PRIMARY KEY,
  requester BLOB    NOT NULL,
  ban_id    INTEGER NOT NULL,
  CHECK (length(handle) = 16 AND length(requester) = 8)
);
";

/// Public chat lines said by linked servers' users carry the key this
/// server gave each ghost (`docs/server-link.md` §6.3): a purge's only way
/// to name one, as a ghost has no login and its name may be anyone's.
const SCHEMA_V16: &str = "
ALTER TABLE chat_line ADD COLUMN ghost BLOB;
CREATE INDEX chat_line_ghost ON chat_line (ghost) WHERE ghost IS NOT NULL;
";

/// Feeds polled into news categories (`docs/news-feeds.md` §6): what
/// each remembers between polls, the items it has seen with a hash of
/// what each said, and which articles are a feed's. An item outlives its
/// article, so a pruned or deleted one is not posted again.
const SCHEMA_V17: &str = "
CREATE TABLE news_feed (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  name          TEXT    NOT NULL UNIQUE,
  url           TEXT    NOT NULL,
  etag          TEXT,
  last_modified TEXT,
  last_ok       INTEGER,
  last_error    TEXT,
  failures      INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE news_feed_item (
  feed      INTEGER NOT NULL REFERENCES news_feed(id),
  key       BLOB    NOT NULL,
  article   INTEGER REFERENCES news_article(id),
  hash      BLOB    NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (feed, key)
) WITHOUT ROWID;
CREATE INDEX news_feed_item_article ON news_feed_item (article) WHERE article IS NOT NULL;
CREATE INDEX news_feed_item_unlisted ON news_feed_item (last_seen) WHERE article IS NULL;
ALTER TABLE news_article ADD COLUMN feed INTEGER REFERENCES news_feed(id);
CREATE INDEX news_article_feed ON news_article (feed, id) WHERE feed IS NOT NULL;
";

/// The record lists the registrars this server trusts publish against
/// the identities it has admitted (`docs/identity-records.md` §2).
const SCHEMA_V18: &str = "
CREATE TABLE identity_records (
  identity  BLOB    NOT NULL,
  registrar TEXT    NOT NULL,
  list      BLOB    NOT NULL,
  fetched   INTEGER NOT NULL,
  keys      BLOB    NOT NULL,
  PRIMARY KEY (identity, registrar)
) WITHOUT ROWID;
";

/// When each identity key was first seen here, which the newcomer delay
/// counts from (`identity-registrar.md` §7.3); kept a day.
const SCHEMA_V19: &str = "
CREATE TABLE identity_first_seen (
  identity   BLOB    PRIMARY KEY,
  first_seen INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX identity_first_seen_at ON identity_first_seen (first_seen);
";

/// The legacy derivative's own type (`docs/news.md` §7.3): JPEG for an
/// opaque image and PNG otherwise, so not the canonical's. A derivative
/// of a JPEG is a JPEG; one written before this of anything else stays
/// unknown, and is not listed on the 1.5 wire.
const SCHEMA_V20: &str = "
ALTER TABLE news_blob ADD COLUMN derivative_mime TEXT;
UPDATE news_blob SET derivative_mime = 'image/jpeg'
 WHERE derivative IS NOT NULL AND mime = 'image/jpeg';
";

/// What a sidecar push gateway keeps beside the devices
/// (`docs/push-notifications.md` §4.1): the name it gave each row's
/// subscription, and one row of what it last handed the sidecar and how
/// far it has read the sidecar's log of removals.
const SCHEMA_V21: &str = "
ALTER TABLE push_device ADD COLUMN delivery_point TEXT;
CREATE TABLE push_sidecar (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  service    TEXT NOT NULL,
  public_key TEXT NOT NULL,
  contact    TEXT NOT NULL,
  cursor     TEXT
);
";

/// A public chat line's guid and the mailbox it is held under
/// (`docs/hotline-ng.md` §7.3), so a repeat after a restart is answered
/// as its line: one line per channel, sender and guid while the line is
/// kept. The sender is `hxd_core::history::guid_sender_key`'s, written
/// whole, so nothing here needs backfilling.
const SCHEMA_V22: &str = "
ALTER TABLE chat_line ADD COLUMN guid TEXT;
ALTER TABLE chat_line ADD COLUMN guid_from TEXT;
CREATE UNIQUE INDEX chat_line_guid ON chat_line (channel, guid_from, guid)
  WHERE guid IS NOT NULL;
";

/// A room as an act's target (`docs/moderation.md` §7): its deletion,
/// which outlives the room's name in the rooms file.
const SCHEMA_V23: &str = "
ALTER TABLE moderation ADD COLUMN target_room INTEGER;
";

/// Signed lines and messages (`docs/e2e-messages.md` §4.7, §4.9,
/// §4.12): the detached form each came with, and the hash of what it
/// says, which tells a line signed again under its id from an
/// equivocation; the index of signed lines by signer and id; and a
/// redacted line's form in its audit row, or a reported one's in its
/// report.
const SCHEMA_V24: &str = "
ALTER TABLE chat_line ADD COLUMN signed BLOB;
ALTER TABLE chat_line ADD COLUMN signed_content BLOB;
CREATE INDEX chat_line_signed ON chat_line (login_fp, guid)
  WHERE signed_content IS NOT NULL;
ALTER TABLE message ADD COLUMN signed BLOB;
ALTER TABLE message ADD COLUMN signed_content BLOB;
ALTER TABLE moderation ADD COLUMN evidence_signed BLOB;
ALTER TABLE report ADD COLUMN signed BLOB;
";

/// Signed articles and rooms that require signing
/// (`docs/e2e-messages.md` §4.8, §4.10): an article's detached form,
/// what it says, its signer and its id, which the index of signed
/// articles keys, all cleared with a deleted article's body; node guids
/// never shared, since a signed article names its category by one; and
/// each room's mark, kept beside its log so a rooms file cannot change
/// it.
const SCHEMA_V25: &str = "
ALTER TABLE news_article ADD COLUMN signed BLOB;
ALTER TABLE news_article ADD COLUMN signed_content BLOB;
ALTER TABLE news_article ADD COLUMN signed_by BLOB;
ALTER TABLE news_article ADD COLUMN signed_id BLOB;
CREATE UNIQUE INDEX news_article_signed ON news_article (signed_by, signed_id)
  WHERE signed_by IS NOT NULL;
CREATE UNIQUE INDEX news_node_guid ON news_node (guid);
CREATE TABLE room_mark (
  room   INTEGER PRIMARY KEY,
  signed INTEGER NOT NULL
);
";

/// A linked server's user's signed line keeps its home server's key, which
/// the line's scope names (`docs/e2e-messages.md` §5, §4.12).
const SCHEMA_V26: &str = "
ALTER TABLE chat_line ADD COLUMN home_key BLOB;
CREATE INDEX chat_line_home_key ON chat_line (home_key) WHERE home_key IS NOT NULL;
";

/// Every linked server's user's line keeps its home server's name and tag,
/// and whether its nick was logged tagged, which `history` serves as the
/// line's `remote` (`docs/chat-history.md` §4.1).
const SCHEMA_V27: &str = "
ALTER TABLE chat_line ADD COLUMN home_name TEXT;
ALTER TABLE chat_line ADD COLUMN home_tag TEXT;
ALTER TABLE chat_line ADD COLUMN home_tagged INTEGER;
";

/// The relationship store (`docs/instant-messaging.md` §3), which the
/// inbox's block list moves into, one row per pair as a merge always left
/// it, with the earliest block's time. Every table is keyed by mailbox as
/// `message` is, with an index per shape of key; `relationship_pair`
/// says the one row per pair that `claim` and `rotate` keep.
///
/// A friendship or an approval is a `relation` row while it is live, its
/// id never reused (AUTOINCREMENT), and what an inbox row was sent on is
/// `message.friendship`: 0 for a message request, else the id. A hold
/// keeps both keys of each mailbox and matches by either; a purge of a
/// bare login clears that login from a hold that has a fingerprint too. The ledger is
/// read by sender and time and by address and time, so a rolling day is
/// a range.
const SCHEMA_V28: &str = "
CREATE TABLE relation (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  kind    INTEGER NOT NULL,
  made_at INTEGER NOT NULL
);
CREATE TABLE relationship (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  owner             TEXT    NOT NULL,
  owner_fp          TEXT,
  other             TEXT    NOT NULL,
  other_fp          TEXT,
  alias             TEXT,
  blocked_at        INTEGER,
  friendship        INTEGER,
  approval          INTEGER,
  pending_at        INTEGER,
  pending_lapses    INTEGER,
  pending_delivered INTEGER,
  pending_note      TEXT,
  ignore_mode       INTEGER,
  ignore_until      INTEGER,
  CHECK ((pending_at IS NULL) = (pending_lapses IS NULL)
     AND (pending_at IS NULL) = (pending_delivered IS NULL))
);
CREATE UNIQUE INDEX relationship_pair
  ON relationship (IFNULL(owner_fp, owner), IFNULL(other_fp, other));
CREATE INDEX relationship_owner_fp ON relationship (owner_fp, id) WHERE owner_fp IS NOT NULL;
CREATE INDEX relationship_owner_login ON relationship (owner, id) WHERE owner_fp IS NULL;
CREATE INDEX relationship_other_fp ON relationship (other_fp) WHERE other_fp IS NOT NULL;
CREATE INDEX relationship_other_login ON relationship (other) WHERE other_fp IS NULL;
CREATE INDEX relationship_friendship ON relationship (friendship) WHERE friendship IS NOT NULL;
CREATE INDEX relationship_approval ON relationship (approval) WHERE approval IS NOT NULL;
CREATE INDEX relationship_pending_lapses ON relationship (pending_lapses)
  WHERE pending_lapses IS NOT NULL;
CREATE INDEX relationship_ignore_until ON relationship (ignore_until)
  WHERE ignore_until IS NOT NULL;
INSERT INTO relationship (owner, owner_fp, other, other_fp, blocked_at)
  SELECT owner, owner_fp, other, other_fp,
         (SELECT MIN(created_at) FROM block AS b
           WHERE IFNULL(b.owner_fp, b.owner) = IFNULL(block.owner_fp, block.owner)
             AND IFNULL(b.other_fp, b.other) = IFNULL(block.other_fp, block.other))
    FROM block
   WHERE id IN (SELECT MIN(id) FROM block
                 GROUP BY IFNULL(owner_fp, owner), IFNULL(other_fp, other))
   ORDER BY id;
DROP TABLE block;

CREATE TABLE request_hold (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  owner        TEXT,
  owner_fp     TEXT,
  held         TEXT,
  held_fp      TEXT,
  held_address TEXT,
  until        INTEGER NOT NULL,
  CHECK (owner IS NOT NULL OR owner_fp IS NOT NULL),
  CHECK ((held IS NULL AND held_fp IS NULL) <> (held_address IS NULL))
);
CREATE INDEX request_hold_owner ON request_hold (owner);
CREATE INDEX request_hold_owner_fp ON request_hold (owner_fp) WHERE owner_fp IS NOT NULL;
CREATE INDEX request_hold_held ON request_hold (held) WHERE held IS NOT NULL;
CREATE INDEX request_hold_held_fp ON request_hold (held_fp) WHERE held_fp IS NOT NULL;
CREATE INDEX request_hold_until ON request_hold (until);

CREATE TABLE request_ledger (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         INTEGER NOT NULL,
  sender       TEXT,
  sender_fp    TEXT,
  address      TEXT,
  recipient    TEXT    NOT NULL,
  recipient_fp TEXT,
  guid         TEXT,
  bytes        INTEGER NOT NULL,
  at           INTEGER NOT NULL
);
CREATE INDEX request_ledger_sender_fp ON request_ledger (sender_fp, at)
  WHERE sender_fp IS NOT NULL;
CREATE INDEX request_ledger_sender_login ON request_ledger (sender, at)
  WHERE sender_fp IS NULL AND sender IS NOT NULL;
CREATE INDEX request_ledger_address ON request_ledger (address, at) WHERE address IS NOT NULL;
CREATE INDEX request_ledger_recipient_fp ON request_ledger (recipient_fp)
  WHERE recipient_fp IS NOT NULL;
CREATE INDEX request_ledger_recipient_login ON request_ledger (recipient)
  WHERE recipient_fp IS NULL;
CREATE INDEX request_ledger_guid ON request_ledger (guid) WHERE guid IS NOT NULL;
CREATE INDEX request_ledger_at ON request_ledger (at);

CREATE TABLE messaging_account (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  owner              TEXT    NOT NULL,
  owner_fp           TEXT,
  status_text        TEXT,
  discoverable       INTEGER NOT NULL DEFAULT 0,
  takes_requests     INTEGER NOT NULL DEFAULT 1,
  requests_listed_at INTEGER,
  requests_dropped   INTEGER NOT NULL DEFAULT 0,
  nickname           TEXT,
  first_name         TEXT,
  last_name          TEXT,
  email              TEXT,
  gender             INTEGER NOT NULL DEFAULT 0,
  birth_year         INTEGER NOT NULL DEFAULT 0,
  birth_month        INTEGER NOT NULL DEFAULT 0,
  birth_day          INTEGER NOT NULL DEFAULT 0,
  country            TEXT,
  postcode           TEXT,
  language1          TEXT,
  language2          TEXT,
  language3          TEXT
);
CREATE UNIQUE INDEX messaging_account_fp ON messaging_account (owner_fp)
  WHERE owner_fp IS NOT NULL;
CREATE UNIQUE INDEX messaging_account_login ON messaging_account (owner)
  WHERE owner_fp IS NULL;

ALTER TABLE message ADD COLUMN friendship INTEGER;
CREATE INDEX message_friendship ON message (friendship) WHERE friendship IS NOT NULL;
";

/// An instant message handed to a session that acknowledges it, and not
/// yet acknowledged (`docs/instant-messaging.md` §5): counted as
/// delivered toward the queue cap, and handed over again at Get Roster.
/// When a read receipt for a message was told, so it is told once. And
/// taking requests made an opt-in (§4.1), which no session has made yet.
const SCHEMA_V29: &str = "
ALTER TABLE message ADD COLUMN handed_at INTEGER;
ALTER TABLE message ADD COLUMN receipt_at INTEGER;
ALTER TABLE messaging_account RENAME COLUMN requests_listed_at TO requests_opted_at;
UPDATE messaging_account SET takes_requests = 0, requests_opted_at = NULL;
";

/// Portable friendships (`docs/proposals/portable-friends.md`): what each
/// party presented here, one per presenter and other party, and the
/// device that made it, which a revocation drops by; the withdrawals held,
/// by pair hash, a server's own with no object, beside any signed one
/// for the same pair and party; the offers waiting, an
/// upgrade offer among them; and the rotation records this server
/// applied, the first for each predecessor standing. Every key is a
/// fingerprint in hex, as the relationship tables keep one.
const SCHEMA_V30: &str = "
CREATE TABLE friend_presentation (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  presenter  TEXT    NOT NULL,
  other      TEXT    NOT NULL,
  name_mine  BLOB    NOT NULL,
  name_other BLOB    NOT NULL,
  pair       BLOB    NOT NULL,
  hash       BLOB    NOT NULL,
  friendship BLOB,
  device     BLOB    NOT NULL,
  edge       INTEGER,
  at         INTEGER NOT NULL
);
CREATE UNIQUE INDEX friend_presentation_pair ON friend_presentation (presenter, other);
CREATE INDEX friend_presentation_other ON friend_presentation (other);
CREATE INDEX friend_presentation_device ON friend_presentation (device);

CREATE TABLE friend_withdrawal (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner      TEXT    NOT NULL,
  pair       BLOB    NOT NULL,
  party      BLOB    NOT NULL,
  before     INTEGER NOT NULL,
  withdrawal BLOB,
  own        INTEGER NOT NULL,
  checked    INTEGER NOT NULL,
  at         INTEGER NOT NULL
);
CREATE UNIQUE INDEX friend_withdrawal_key ON friend_withdrawal (owner, pair, party, own);
CREATE INDEX friend_withdrawal_pair ON friend_withdrawal (pair);

CREATE TABLE friend_offer (
  owner  TEXT    NOT NULL,
  other  TEXT    NOT NULL,
  offer  BLOB    NOT NULL,
  lapses INTEGER NOT NULL,
  PRIMARY KEY (owner, other)
);
CREATE INDEX friend_offer_other ON friend_offer (other);
CREATE INDEX friend_offer_lapses ON friend_offer (lapses);

CREATE TABLE identity_rotation (
  predecessor TEXT PRIMARY KEY,
  successor   TEXT NOT NULL,
  record      BLOB NOT NULL
);
CREATE INDEX identity_rotation_successor ON identity_rotation (successor);
";

/// The text an account's friends were last shown, which they read while
/// it has no session, so that text set while Invisible is not; it starts
/// as the status text. And a request's row marked for good, so that once
/// released onto an approval or a friendship the request ledger alone
/// still counts it; a row released before this cannot be told from other
/// mail, and counts twice for what is left of its day.
const SCHEMA_V31: &str = "
ALTER TABLE messaging_account ADD COLUMN shown_text TEXT;
UPDATE messaging_account SET shown_text = status_text;
ALTER TABLE message ADD COLUMN requested INTEGER NOT NULL DEFAULT 0;
UPDATE message SET requested = 1 WHERE friendship = 0;
";

/// The address key a guest's request came from, so an approval of one
/// guest releases its rows and no other address's.
const SCHEMA_V32: &str = "
ALTER TABLE message ADD COLUMN sender_address TEXT;
";

/// A message's names (`docs/private-messages.md` §5): `ref`, random and
/// the only name either party is given, and `seq`, its place in its
/// recipient's mailbox, numbered per mailbox in the order the rows came.
/// Receipts are not mail and take no place. A mailbox's last place is
/// kept apart from its rows, keyed as `message_guid` keys a mailbox, so
/// pruning the newest of them never hands its place out again.
///
/// A report on a message is kept by its reference too. One whose row is
/// gone keeps its row id, which nothing reads: and the reporter and the
/// time are checked as well as the id, since a rowid is handed out again
/// once the newest row goes, and could name someone else's. The reporter
/// by its login or its key, either: a claim or a rotation since the
/// report moved the message's key and not the report's.
const SCHEMA_V33: &str = "
ALTER TABLE message ADD COLUMN ref BLOB;
ALTER TABLE message ADD COLUMN seq INTEGER;
UPDATE message SET ref = randomblob(16);
UPDATE message SET seq = n.seq
  FROM (SELECT id, ROW_NUMBER() OVER (
          PARTITION BY IFNULL(recipient_fp, recipient) ORDER BY id) AS seq
          FROM message WHERE kind = 0) AS n
 WHERE message.id = n.id;
CREATE UNIQUE INDEX message_ref ON message (ref);
CREATE UNIQUE INDEX message_seq_fp ON message (recipient_fp, seq)
  WHERE recipient_fp IS NOT NULL AND seq IS NOT NULL;
CREATE UNIQUE INDEX message_seq_login ON message (recipient, seq)
  WHERE recipient_fp IS NULL AND seq IS NOT NULL;
CREATE TABLE mailbox_seq (
  mailbox TEXT    PRIMARY KEY,
  last    INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO mailbox_seq (mailbox, last)
  SELECT IFNULL(recipient_fp, recipient), MAX(seq) FROM message
   WHERE seq IS NOT NULL GROUP BY 1;
ALTER TABLE report ADD COLUMN target_ref BLOB;
UPDATE report SET target_ref = (
    SELECT ref FROM message
     WHERE message.id = report.target_msg AND message.sent_at <= report.at
       AND (message.recipient = report.reporter
            OR message.recipient_fp = report.reporter_fp))
 WHERE kind = 3;
UPDATE report SET target_msg = NULL WHERE target_ref IS NOT NULL;
";

/// What a line or a message answers (`docs/hotline-ng.md` §7.3), as
/// `hxd_core::Reply` packs it.
const SCHEMA_V34: &str = "
ALTER TABLE chat_line ADD COLUMN re BLOB;
ALTER TABLE message ADD COLUMN re BLOB;
";

/// Reactions on public lines (`hxd_core::reaction`), one row each: a key
/// as `ReactionKey::pack` writes it, and its account by the mailbox rule
/// in one column, `f:` and the fingerprint's hex or `l:` and the login,
/// so that one account holds a key on a line once. The nick is the one
/// it reacted under, for saying who reacted without a join. A line's go
/// with it, however it goes: no foreign keys are enforced here, so a
/// trigger rather than a cascade.
const SCHEMA_V35: &str = "
CREATE TABLE chat_reaction (
  id      INTEGER PRIMARY KEY,
  line    INTEGER NOT NULL,
  key     BLOB    NOT NULL,
  reactor TEXT    NOT NULL,
  nick    TEXT    NOT NULL,
  at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX chat_reaction_one ON chat_reaction (line, key, reactor);
CREATE INDEX chat_reaction_who ON chat_reaction (line, key, at);
CREATE INDEX chat_reaction_by ON chat_reaction (reactor, at);
CREATE TRIGGER chat_reaction_line_gone AFTER DELETE ON chat_line
BEGIN
  DELETE FROM chat_reaction WHERE line = old.id;
END;
";

/// Reactions on stored private messages, as `chat_reaction` holds them
/// on lines but by the message's `ref`, which is never reused, so no
/// reaction can attach to a later message as it could to a rowid.
///
/// And `message_stub`: what is left of a private message retention
/// deleted before its sender's window, `sent_at` plus `retain_unread`,
/// ended (`docs/private-messages.md` §9). Its parties' mailbox keys, for
/// its reactions, and its guid and what it signed, for a retry, until
/// the window ends, so that whether it was read shows nowhere.
///
/// A message's reactions go when its row goes, unless retention left a
/// stub, and then when the stub goes.
const SCHEMA_V36: &str = "
CREATE TABLE message_reaction (
  id      INTEGER PRIMARY KEY,
  ref     BLOB    NOT NULL,
  key     BLOB    NOT NULL,
  reactor TEXT    NOT NULL,
  nick    TEXT    NOT NULL,
  at      INTEGER NOT NULL
);
CREATE UNIQUE INDEX message_reaction_one ON message_reaction (ref, key, reactor);
CREATE INDEX message_reaction_who ON message_reaction (ref, key, at);
CREATE INDEX message_reaction_by ON message_reaction (reactor, at);
CREATE TABLE message_stub (
  ref            BLOB    PRIMARY KEY,
  recipient      TEXT    NOT NULL,
  recipient_fp   TEXT,
  sender         TEXT,
  sender_fp      TEXT,
  guid           TEXT,
  signed_content BLOB,
  sent_at        INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX message_stub_age ON message_stub (sent_at);
CREATE INDEX message_stub_recipient ON message_stub (recipient_fp, recipient);
CREATE INDEX message_stub_sender ON message_stub (sender_fp, sender);
CREATE INDEX message_stub_guid ON message_stub (guid) WHERE guid IS NOT NULL;
CREATE INDEX message_guid_age ON message (sent_at)
  WHERE guid IS NOT NULL AND kind = 0 AND friendship IS NULL;
CREATE TRIGGER message_reaction_row_gone AFTER DELETE ON message
WHEN NOT EXISTS (SELECT 1 FROM message_stub WHERE ref = old.ref)
BEGIN
  DELETE FROM message_reaction WHERE ref = old.ref;
END;
CREATE TRIGGER message_reaction_stub_gone AFTER DELETE ON message_stub
BEGIN
  DELETE FROM message_reaction WHERE ref = old.ref;
END;
";

/// The server's emoji catalog (`hxd_core::emoji`). `AUTOINCREMENT`, so
/// no id is given twice even once the highest is forgotten. A removed
/// row keeps its id and last name and nothing else of its image; live
/// names are unique, removed ones are not. `emoji_meta` is the
/// catalog's revision and the highest revision forgotten. And the refs
/// a line or a message binds, beside it as `re` is.
const SCHEMA_V37: &str = "
CREATE TABLE emoji (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  name       TEXT    NOT NULL,
  revision   INTEGER NOT NULL,
  hash       BLOB,
  mime       TEXT,
  width      INTEGER,
  height     INTEGER,
  animated   INTEGER NOT NULL DEFAULT 0,
  bytes      BLOB,
  added_at   INTEGER NOT NULL,
  removed_at INTEGER
);
CREATE UNIQUE INDEX emoji_live_name ON emoji (name) WHERE removed_at IS NULL;
CREATE INDEX emoji_removed ON emoji (revision) WHERE removed_at IS NOT NULL;
CREATE TABLE emoji_meta (revision INTEGER NOT NULL, floor INTEGER NOT NULL);
INSERT INTO emoji_meta (revision, floor) VALUES (0, 0);
ALTER TABLE chat_line ADD COLUMN emoji BLOB;
ALTER TABLE message ADD COLUMN emoji BLOB;
";

/// The device epoch records seen for each identity, by its fingerprint,
/// apart from the lists that carried them (`docs/identity-records.md`
/// §3): for each `epoch`, the record with the earliest `time` seen. The
/// highest `epoch` is the identity's floor. Beside it, the lists a
/// fetched one replaced while their resets could not be kept there, as
/// `identity_records` keeps lists, until they are.
const SCHEMA_V38: &str = "
CREATE TABLE identity_device_floor (
  identity BLOB    NOT NULL,
  epoch    INTEGER NOT NULL,
  time     INTEGER NOT NULL,
  record   BLOB    NOT NULL,
  PRIMARY KEY (identity, epoch)
) WITHOUT ROWID;
CREATE TABLE identity_records_superseded (
  identity  BLOB    NOT NULL,
  registrar TEXT    NOT NULL,
  list      BLOB    NOT NULL,
  fetched   INTEGER NOT NULL,
  keys      BLOB    NOT NULL,
  PRIMARY KEY (identity, registrar)
) WITHOUT ROWID;
";

/// The device epoch a push registration's certificate was issued in, so
/// a reset takes the rows below its floor (`docs/push-notifications.md`
/// §5.1). A row from before reads as 0, so the first floor installed
/// for its identity takes it, whatever its certificate's epoch: its
/// device is pushed at no more until it registers again at its next
/// login.
const SCHEMA_V39: &str = "
ALTER TABLE push_device ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0;
";

/// When each presentation of a friendship was first taken, which a device
/// epoch floor's grandfathering compares with a reset's `time`
/// (`docs/proposals/portable-friends.md` §6). A row from before takes the
/// time it was last presented: no earlier than the truth, so it holds no
/// more than it should.
const SCHEMA_V40: &str = "
ALTER TABLE friend_presentation ADD COLUMN taken INTEGER NOT NULL DEFAULT 0;
UPDATE friend_presentation SET taken = at;
";

/// The friendship a presentation answered `Reset` kept, on a row whose
/// `friendship` is NULL, so that it is never evidence; and a request's
/// offer moved onto the request's own row, so that `friend_offer` holds
/// upgrade offers alone. An offer is carried over where its request, live
/// and delivered, or its friendship stands, and dropped otherwise.
const SCHEMA_V41: &str = "
ALTER TABLE friend_presentation ADD COLUMN reset BLOB;
CREATE INDEX friend_presentation_reset ON friend_presentation (at) WHERE reset IS NOT NULL;
ALTER TABLE relationship ADD COLUMN pending_offer BLOB;
ALTER TABLE relationship ADD COLUMN pending_offer_lapses INTEGER;
ALTER TABLE relationship ADD COLUMN pending_upgrade INTEGER NOT NULL DEFAULT 0;
CREATE INDEX relationship_pending_offer_lapses ON relationship (pending_offer_lapses)
 WHERE pending_offer_lapses IS NOT NULL;
UPDATE relationship
   SET (pending_offer, pending_offer_lapses) =
       (SELECT o.offer, o.lapses FROM friend_offer o
         WHERE o.owner = relationship.owner_fp AND o.other = relationship.other_fp)
 WHERE friendship IS NULL AND pending_delivered
   AND pending_lapses > CAST(strftime('%s', 'now') AS INTEGER);
DELETE FROM friend_offer
 WHERE NOT EXISTS (SELECT 1 FROM relationship r
                    WHERE r.owner_fp = friend_offer.owner AND r.other_fp = friend_offer.other
                      AND r.friendship IS NOT NULL);
";

/// Friendship work an act left undone, kept until it is done or what
/// owed it is lifted. Keys are hex as everywhere here, and `''` where
/// there is none rather than NULL, which the unique key would count as
/// distinct, so that owing one piece of work twice keeps one row.
const SCHEMA_V42: &str = "
CREATE TABLE friend_owed (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  kind    INTEGER NOT NULL,
  key     TEXT    NOT NULL,
  other   TEXT    NOT NULL,
  device  TEXT    NOT NULL,
  cause   INTEGER NOT NULL,
  cause_a TEXT    NOT NULL,
  cause_b TEXT    NOT NULL,
  UNIQUE (kind, key, other, device, cause, cause_a, cause_b)
);
CREATE INDEX friend_owed_key ON friend_owed (key);
CREATE INDEX friend_owed_other ON friend_owed (other);
";

/// Each move a rotation made of a key's rows, recorded in the step that
/// made it whether or not its record was kept: what work owed under a key
/// since rotated from is written under. Apart from `identity_rotation`,
/// whose records are verified as they are read and served to clients.
const SCHEMA_V43: &str = "
CREATE TABLE friend_moved (
  \"from\" TEXT PRIMARY KEY,
  \"to\"   TEXT NOT NULL
);
";

/// When each key no account links any more was orphaned, for the
/// retention of what it keeps (`[messaging] unlinked_retention_days`);
/// a version that writes it also owes `friend_owed` kind 7.
const SCHEMA_V44: &str = "
CREATE TABLE friend_orphaned (
  key   TEXT    PRIMARY KEY,
  since INTEGER NOT NULL
);
CREATE INDEX friend_orphaned_since ON friend_orphaned (since);
";

/// The identity the sending session proved, beside the sender's mailbox
/// or login fingerprint, which may be the account's link alone. Set when
/// the row is made and never after; NULL on every row from before.
const SCHEMA_V45: &str = "
ALTER TABLE message ADD COLUMN sender_proved_fp TEXT;
ALTER TABLE chat_line ADD COLUMN proved_fp TEXT;
";

/// What the core file records about itself and the stores beside it
/// (`docs/proposals/account-store.md` §4.1, `meta.rs`).
const SCHEMA_V46: &str = "
CREATE TABLE store_meta (key TEXT PRIMARY KEY, value BLOB NOT NULL);
";

/// The outbox (`docs/proposals/account-store.md` §4.2, §4.4): what an
/// account act owes a separate store. Never deleted when done, only
/// marked, so a store restored from a backup is brought forward by
/// replaying it.
const SCHEMA_V47: &str = "
CREATE TABLE owed_job (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  store       TEXT    NOT NULL,
  kind        INTEGER NOT NULL,
  login       TEXT,
  fp          BLOB,
  to_fp       BLOB,
  created_at  INTEGER NOT NULL,
  done_at     INTEGER,
  skipped     INTEGER NOT NULL DEFAULT 0,
  attempts    INTEGER NOT NULL DEFAULT 0,
  last_error  TEXT
);
CREATE INDEX owed_job_pending ON owed_job (store, id) WHERE done_at IS NULL;
";

/// Every run id a start stamped, or began to stamp, on a separate store
/// (`docs/proposals/account-store.md` §4.4, the lineage check), in hex as
/// `store_meta` holds it. Never pruned: a store stamped long ago can
/// still be current.
const SCHEMA_V48: &str = "
CREATE TABLE run_log (
  store   TEXT NOT NULL,
  run_id  TEXT NOT NULL,
  PRIMARY KEY (store, run_id)
);
";

/// The accounts, the roles, the HOPE secrets, the successor commitments
/// and the rotations (`docs/proposals/account-store.md` §4.2). The
/// bundled SQLite enforces the `REFERENCES`; the account store deletes
/// what names a deleted row itself all the same, as the memory store
/// must.
const SCHEMA_V49: &str = "
CREATE TABLE account (
  login           TEXT    PRIMARY KEY
                  CHECK (login = lower(login) AND length(login) BETWEEN 1 AND 31),
  name            TEXT,
  password_hash   TEXT,
  bot             INTEGER NOT NULL DEFAULT 0,
  identity_fp     BLOB    UNIQUE CHECK (identity_fp IS NULL OR length(identity_fp) = 32),
  identity_login  INTEGER,
  allow_self_link INTEGER,
  reserve_name    INTEGER,
  pronouns        TEXT,
  generation      INTEGER NOT NULL,
  cred_gen        INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  CHECK (NOT bot OR (password_hash IS NULL AND identity_fp IS NULL AND login <> 'guest'))
);
CREATE TABLE account_access (
  login   TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  bit     INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 63),
  granted INTEGER NOT NULL CHECK (granted IN (0, 1)),
  PRIMARY KEY (login, bit)
) WITHOUT ROWID;
CREATE TABLE account_extra (
  login TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  key   TEXT    NOT NULL CHECK (key IN ('can_detach', 'set_subject', 'inbox', 'file_list',
                'file_getinfo', 'attach_news', 'set_avatar', 'pronouns', 'moderate',
                'can_spam', 'manage_roles', 'manage_rooms', 'personal')),
  value INTEGER NOT NULL CHECK (value IN (0, 1)),
  PRIMARY KEY (login, key)
) WITHOUT ROWID;
CREATE TABLE role (
  name        TEXT    PRIMARY KEY,
  title       TEXT    NOT NULL,
  color       INTEGER CHECK (color IS NULL OR color BETWEEN 0 AND 16777215),
  position    INTEGER NOT NULL DEFAULT 0,
  mentionable INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE role_access (
  role TEXT    NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  bit  INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 63),
  PRIMARY KEY (role, bit)
) WITHOUT ROWID;
CREATE TABLE role_extra (
  role TEXT NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  key  TEXT NOT NULL,
  PRIMARY KEY (role, key)
) WITHOUT ROWID;
CREATE TABLE account_role (
  login TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  role  TEXT    NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  ord   INTEGER NOT NULL,
  PRIMARY KEY (login, role)
) WITHOUT ROWID;
CREATE INDEX account_role_role ON account_role (role);
CREATE TABLE hope_secret (
  login  TEXT PRIMARY KEY REFERENCES account (login) ON DELETE CASCADE,
  key_id BLOB NOT NULL,
  nonce  BLOB NOT NULL,
  sealed BLOB NOT NULL
);
CREATE TABLE identity_anchor (
  identity  BLOB PRIMARY KEY CHECK (length(identity) = 32),
  successor BLOB NOT NULL    CHECK (length(successor) = 32),
  via_next  INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE TABLE identity_rotation_state (
  predecessor BLOB PRIMARY KEY CHECK (length(predecessor) = 32),
  successor   BLOB NOT NULL    CHECK (length(successor) = 32),
  state       INTEGER NOT NULL CHECK (state IN (0, 1, 2)),
  accepted_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX identity_rotation_state_into
  ON identity_rotation_state (successor) WHERE state <> 2;
";

/// A rotation waiting, or left half done by a build that kept them in
/// the successors file, with the login that then linked where it lands.
/// The table is rebuilt, its state's check being wider.
const SCHEMA_V50: &str = "
CREATE TABLE identity_rotation_state_new (
  predecessor BLOB PRIMARY KEY CHECK (length(predecessor) = 32),
  successor   BLOB NOT NULL    CHECK (length(successor) = 32),
  state       INTEGER NOT NULL CHECK (state IN (0, 1, 2, 3, 4)),
  accepted_at INTEGER NOT NULL,
  login       TEXT CHECK (login IS NULL OR state = 4)
) WITHOUT ROWID;
INSERT INTO identity_rotation_state_new (predecessor, successor, state, accepted_at)
  SELECT predecessor, successor, state, accepted_at FROM identity_rotation_state;
DROP TABLE identity_rotation_state;
ALTER TABLE identity_rotation_state_new RENAME TO identity_rotation_state;
CREATE UNIQUE INDEX identity_rotation_state_into
  ON identity_rotation_state (successor) WHERE state <> 2;
";

/// The devices that log in with a token in the password's place.
const SCHEMA_V51: &str = "
CREATE TABLE device_token (
  login      TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  selector   BLOB    NOT NULL CHECK (length(selector) = 16),
  verifier   BLOB    NOT NULL CHECK (length(verifier) = 32),
  cred_gen   INTEGER NOT NULL,
  floor      INTEGER NOT NULL,
  device     TEXT,
  created_at INTEGER NOT NULL,
  used_at    INTEGER NOT NULL,
  addr       TEXT,
  PRIMARY KEY (login, selector)
) WITHOUT ROWID;
";

/// The bans this server asked linked servers for (`docs/server-link.md`
/// §7.5), which its operator lists and lifts: a ban of another server's
/// user is that server's row, and this is only the record of asking.
const SCHEMA_V15: &str = "
CREATE TABLE network_ban (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  requester   BLOB    NOT NULL,
  home        BLOB    NOT NULL,
  home_tag    TEXT    NOT NULL,
  handle      BLOB    NOT NULL,
  nick        TEXT    NOT NULL,
  reason      TEXT    NOT NULL,
  actor       TEXT    NOT NULL,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER,
  lift_asked  INTEGER,
  lifted_at   INTEGER,
  CHECK (length(requester) = 8 AND length(home) = 8 AND length(handle) = 16)
);
";

/// Moderation (`docs/moderation.md` §7, `docs/news.md` §11). Version 2
/// reserved the audit trail, the reports and the block list; this is
/// what filling them needed besides. An article is a target of both an
/// act and a report; an act can be the close of a report; and a report
/// keeps the name its subject went by, because a moderator reading
/// "a guest" three days later has nothing else to go on. The two partial
/// indexes are the sweeper's: evidence still to scrub, and closed
/// reports still to age out.
const SCHEMA_V8: &str = "
ALTER TABLE moderation ADD COLUMN target_article INTEGER;
ALTER TABLE moderation ADD COLUMN target_report INTEGER;
ALTER TABLE report ADD COLUMN target_article INTEGER;
ALTER TABLE report ADD COLUMN target_nick TEXT;
CREATE INDEX moderation_evidence_at ON moderation (at)
  WHERE evidence IS NOT NULL AND evidence != '';
CREATE INDEX report_closed_at ON report (closed_at) WHERE closed_at IS NOT NULL;
";

/// A line, or for one whose guid is logged already, nothing, answering
/// that line's id: a repeat that raced its original past the caller's
/// lookup is still the one line.
fn insert_line(conn: &Connection, line: &NewLine) -> Result<Appended, StoreError> {
    let inserted = conn
        .prepare_cached(
            "INSERT INTO chat_line
           (channel, nick, login, login_fp, icon, flags, body, at, ghost, guid, guid_from,
            signed, signed_content, home_key, home_name, home_tag, home_tagged, re, emoji,
            proved_fp)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                 ?18, ?19, ?20)
         ON CONFLICT (channel, guid_from, guid) WHERE guid IS NOT NULL DO NOTHING",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                i64::from(line.channel),
                line.from_nick,
                line.from_login,
                line.from_fingerprint.as_ref().map(fp_hex),
                i64::from(line.icon),
                i64::from(line.flags.bits()),
                line.text,
                unix(line.at),
                line.ghost.as_ref().map(|k| &k[..]),
                line.guid.as_ref().map(|(_, g)| g.as_str()),
                line.guid.as_ref().map(|(sender, _)| sender),
                line.signed.as_ref().map(|s| &s.form),
                line.signed.as_ref().map(|s| &s.content[..]),
                line.home_key.as_ref().map(|k| &k[..]),
                line.home.as_ref().map(|h| &h.name),
                line.home.as_ref().map(|h| &h.tag),
                line.home.as_ref().map(|h| h.tagged),
                line.re.as_ref().map(Reply::pack),
                line.emoji.as_ref().map(EmojiRefs::pack),
                line.from_proved.as_ref().map(fp_hex),
            ])
        })
        .map_err(StoreError::new)?;
    if inserted == 0 {
        let (sender, guid) = line
            .guid
            .as_ref()
            .ok_or_else(|| StoreError::new("a chat line without a guid was not inserted"))?;
        let id = find_line_guid(conn, line.channel, sender, guid)?
            .ok_or_else(|| StoreError::new("a chat line's guid conflicts with no line"))?;
        return Ok(Appended { id, new: false });
    }
    let id = LineId::try_from(conn.last_insert_rowid())
        .map_err(|_| StoreError::new("SQLite issued a negative chat line id"))?;
    Ok(Appended { id, new: true })
}

fn find_line_guid(
    conn: &Connection,
    channel: u32,
    sender: &str,
    guid: &MessageGuid,
) -> Result<Option<LineId>, StoreError> {
    conn.prepare_cached(
        "SELECT id FROM chat_line WHERE channel = ?1 AND guid_from = ?2 AND guid = ?3",
    )
    .and_then(|mut stmt| {
        stmt.query_row(params![i64::from(channel), sender, guid.as_str()], |r| {
            r.get::<_, i64>(0)
        })
        .optional()
    })
    .map_err(StoreError::new)?
    .map(|id| LineId::try_from(id).map_err(|_| StoreError::new("negative chat line id")))
    .transpose()
}

/// The mailbox-matching rule (`hxd_core::inbox::Mailbox`) as a SQL
/// predicate over a `(<col>, <col>_fp)` pair — **one shape per kind of
/// mailbox**, and one bind either way ([`bind`] supplies it).
///
/// An identified mailbox is `<col>_fp = ?n`; an unidentified one is
/// `<col>_fp IS NULL AND <col> = ?n`. What neither ever does is let one
/// kind match the other — see `Mailbox`'s docs for why that strictness is
/// the point.
///
/// The earlier single shape, `<col>_fp IS ?a AND (?a IS NOT NULL OR <col>
/// = ?b)`, was right and unindexable: SQLite could only use the leading
/// `recipient_fp` column, so on a server with no identities — which is
/// every server today, `recipient_fp` NULL on every row — it read the
/// whole table and sorted it in a temp b-tree. Two shapes, two partial
/// indexes, and each query touches only its own rows.
fn mailbox_sql(m: &Mailbox, col: &str, n: usize) -> String {
    match m.fingerprint {
        Some(_) => format!("{col}_fp = ?{n}"),
        None => format!("{col}_fp IS NULL AND {col} = ?{n}"),
    }
}

/// The single bind value [`mailbox_sql`] expects: the fingerprint's
/// storage spelling, or the login.
fn bind(m: &Mailbox) -> String {
    match m.fingerprint.as_ref() {
        Some(fp) => fp_hex(fp),
        None => m.login.clone(),
    }
}

#[derive(Debug)]
pub struct SqliteStore {
    /// The WAL's checkpointer, for a file-backed store. Dropping it stops
    /// and joins its thread, so its connection is closed by the time the
    /// store is gone: whichever of the two closes last takes the WAL and
    /// its index with it, and a thread still running left them behind a
    /// closed store.
    _checkpointer: Option<Checkpointer>,
    conn: TimedMutex<Connection>,
    /// A rewind the file's checkpointer owes, shared by every store on
    /// the file: a commit that removed a secret leaves its old page in
    /// the log until the log is rewound (§6.2).
    rewind: Arc<AtomicBool>,
}

/// How often the checkpointer folds the WAL back into the database.
const CHECKPOINT_EVERY: Duration = Duration::from_secs(1);

/// Checkpoints the WAL from a connection of its own, on a thread of its
/// own.
///
/// **Never on the store's connection.** SQLite's own checkpoint runs
/// inside the commit that crosses its threshold, on the connection that
/// committed, and a checkpoint writes back and syncs everything since the
/// last one. The store has one connection, and public chat commits on it
/// under the log's lock (`hxd_core`'s `LogSerial`), so under load one line
/// in a hundred waited out a checkpoint and every line behind it waited
/// too: the load baseline's p99 of 12-19 ms with a p50 of 1-2 ms.
/// A PASSIVE checkpoint from another connection waits on no reader and no
/// writer, so the commits never see it.
#[derive(Debug)]
struct Checkpointer {
    /// Dropped with the store: the thread's wait ends, and so does the
    /// thread.
    stop: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// Rewinds done, for the tests: whether one ran is a fact the
    /// checkpointer knows, where the log's size at any moment only
    /// hints at it.
    #[cfg_attr(not(test), allow(dead_code))]
    rewinds: Arc<AtomicU64>,
    /// Rewinds tried and refused, and so backed off, for the same tests.
    #[cfg_attr(not(test), allow(dead_code))]
    refusals: Arc<AtomicU64>,
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Checkpointer {
    fn start(
        path: &Path,
        rewind_pages: i64,
        owed: Arc<AtomicBool>,
    ) -> Result<Checkpointer, StoreError> {
        let conn = Connection::open(path).map_err(StoreError::new)?;
        // Only a rewind waits on anything, and it waits holding the write
        // lock: briefly, or not at all (`checkpoint`).
        conn.busy_timeout(REWIND_WAIT).map_err(StoreError::new)?;
        let rewinds = Arc::new(AtomicU64::new(0));
        let refusals = Arc::new(AtomicU64::new(0));
        let mut state = CheckpointState {
            db: path
                .file_name()
                .map_or_else(|| "db".into(), |n| n.to_string_lossy().into_owned()),
            rewind_pages,
            rewind_after: None,
            rewinds: rewinds.clone(),
            refusals: refusals.clone(),
            owed,
            owed_refused: false,
            #[cfg(test)]
            before_take: None,
        };
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("sqlite-checkpoint".into())
            .spawn(move || {
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    stopped.recv_timeout(CHECKPOINT_EVERY)
                {
                    checkpoint(&conn, &mut state);
                }
                // A last one on the way out, so a clean shutdown leaves
                // little for the next start to replay.
                checkpoint(&conn, &mut state);
            })
            .map_err(StoreError::new)?;
        Ok(Checkpointer {
            stop: Some(stop),
            thread: Some(thread),
            rewinds,
            refusals,
        })
    }
}

/// What the checkpointer carries from one pass to the next.
struct CheckpointState {
    /// The database's file name, for the metrics.
    db: String,
    rewind_pages: i64,
    /// A rewind came back busy: not again before this.
    rewind_after: Option<std::time::Instant>,
    rewinds: Arc<AtomicU64>,
    refusals: Arc<AtomicU64>,
    /// A rewind asked for by a commit that removed a secret, whatever the
    /// log's size; kept until one goes through.
    owed: Arc<AtomicBool>,
    /// The owed rewind's refusal is logged, so the next is not.
    owed_refused: bool,
    /// What a test runs between a pass's read of `owed` and its take.
    #[cfg(test)]
    before_take: Option<Box<dyn FnOnce() + Send>>,
}

/// What one pass of the checkpointer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    /// Another checkpoint held the file's checkpoint lock, so nothing ran
    /// and nothing is recorded.
    Collided,
    /// The checkpoint failed outright.
    Failed,
    /// A passive pass, and nothing more.
    Passive,
    /// The log was due a rewind, and a reader kept the passive pass
    /// short, so none was tried.
    Refused,
    /// The log was rewound.
    Rewound,
    /// A rewind was tried and came back busy.
    RewindBusy,
}

fn checkpoint(conn: &Connection, state: &mut CheckpointState) -> Pass {
    let took = hxd_core::instrument::Timer::start();
    // (busy, pages in the log, pages copied back)
    let wal = |mode: &str| {
        conn.query_row(&format!("PRAGMA wal_checkpoint({mode})"), [], |r| {
            Ok((
                r.get::<_, i64>(0)? != 0,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
    };
    let (pages, copied) = match wal("PASSIVE") {
        // Busy, for a passive pass, means another checkpoint holds the
        // file's checkpoint lock — another process's store, a CLI command
        // on a running server's file — and the pass did nothing at all:
        // its page counts are -1, not a log that emptied. Recording it
        // would be a sample of nothing and a gauge reading zero.
        Ok((true, ..)) => return Pass::Collided,
        Ok((false, pages, copied)) => (pages, copied),
        Err(e) => {
            tracing::warn!("sqlite checkpoint: {e}");
            return Pass::Failed;
        }
    };
    hxd_core::instrument::checkpoint(&state.db, "passive", took, pages.max(0) as u64);
    // Past this many pages the log is rewound: a PASSIVE checkpoint never
    // leaves it rewindable while commits keep coming, since SQLite starts
    // the log over only when a write begins with every page already
    // copied back, and one always arrives between, so the log would grow
    // for as long as the server was busy. A TRUNCATE takes the write lock,
    // copies what arrived since the PASSIVE one, waits for any reader
    // still on the old log, and empties it.
    //
    // It holds the write lock for all of that, so it is only tried when
    // the PASSIVE pass copied everything back. A pass cannot copy past a
    // page some reader still reads the old version of, so a pass that
    // fell short means a reader is holding a snapshot: a long read on
    // one of the server's own connections, or a reader outside it — an
    // operator's shell, a backup — for as long as it likes. A rewind
    // would hold every commit, public chat's included, while it copied,
    // synced and waited. Nothing is tried then: the log goes on growing,
    // which costs disk and not a stall, and the refusal is counted. And
    // a rewind that is tried waits `REWIND_WAIT` at most for a reader
    // that arrived since, then backs off for `REWIND_BACKOFF`.
    let owed = state.owed.load(Ordering::SeqCst);
    if pages < state.rewind_pages && !owed {
        return Pass::Passive;
    }
    if copied < pages {
        hxd_core::instrument::checkpoint_busy(&state.db);
        if owed && !std::mem::replace(&mut state.owed_refused, true) {
            tracing::warn!(
                "sqlite checkpoint: a reader keeps {}'s log from being rewound, so it may \
                 still hold a removed password secret; retried until it is",
                state.db
            );
        }
        return Pass::Refused;
    }
    let due = state
        .rewind_after
        .is_none_or(|at| std::time::Instant::now() >= at);
    if !due {
        return Pass::Passive;
    }
    let took = hxd_core::instrument::Timer::start();
    #[cfg(test)]
    if let Some(f) = state.before_take.take() {
        f();
    }
    // Taken, not cleared, before the rewind: a request since the read
    // above is put back if the rewind fails, and one made after it began
    // is owed the next.
    let owed = state.owed.swap(false, Ordering::SeqCst);
    match wal("TRUNCATE") {
        Ok((false, ..)) => {
            if owed {
                tracing::info!(
                    "sqlite checkpoint: {}'s log rewound: it holds no removed password secret",
                    state.db
                );
            }
            state.owed_refused = false;
            state.rewind_after = None;
            state.rewinds.fetch_add(1, Ordering::Relaxed);
            hxd_core::instrument::checkpoint(&state.db, "rewind", took, 0);
            Pass::Rewound
        }
        Ok((true, ..)) | Err(_) => {
            if owed {
                state.owed.store(true, Ordering::SeqCst);
            }
            state.rewind_after = Some(std::time::Instant::now() + REWIND_BACKOFF);
            state.refusals.fetch_add(1, Ordering::Relaxed);
            hxd_core::instrument::checkpoint_busy(&state.db);
            tracing::debug!("sqlite checkpoint: a reader kept the log from being rewound");
            Pass::RewindBusy
        }
    }
}

/// Who checkpoints a store's file.
#[derive(Debug, Clone, Copy)]
enum Checkpoints {
    /// The store's own checkpointer, rewinding the log past this many
    /// pages.
    Own(i64),
    /// Another store's (`SqliteStore::open_beside`), or nobody's, for a
    /// store that only reads.
    Others,
}

/// How long two stores on one file wait for each other's writes
/// (`SqliteStore::open_beside`).
const SHARED_WRITE_WAIT: Duration = Duration::from_secs(600);

/// How large the log may grow, in pages, before the checkpointer rewinds
/// it (`checkpoint`).
const WAL_REWIND_PAGES: i64 = 16384;

/// The longest a rewind waits, holding the write lock, for a reader to
/// move off the log.
const REWIND_WAIT: Duration = Duration::from_millis(100);

/// How long after a rewind was refused before the next is tried.
const REWIND_BACKOFF: Duration = Duration::from_secs(10);

impl SqliteStore {
    /// Open (creating if absent) the store database at `path`.
    pub fn open(path: impl AsRef<Path>, sync: Synchronous) -> Result<Self, StoreError> {
        Self::open_inner(
            path,
            sync,
            false,
            Checkpoints::Own(WAL_REWIND_PAGES),
            &[],
            &[],
        )
    }

    /// [`Self::open`], with `meta` written to `store_meta`, and each of
    /// `sequences` set as its table's, in the transaction that creates
    /// the schema when there was none yet, so a file is never left with
    /// a schema and without what its creator knew about it.
    pub fn open_new(
        path: impl AsRef<Path>,
        sync: Synchronous,
        meta: &[(String, String)],
        sequences: &[(&str, i64)],
    ) -> Result<Self, StoreError> {
        Self::open_inner(
            path,
            sync,
            false,
            Checkpoints::Own(WAL_REWIND_PAGES),
            meta,
            sequences,
        )
    }

    /// Open a second store on the file `beside` already has open, in this
    /// process: a connection of its own, for writes that should not wait
    /// behind the other store's reads (public chat's, in the binary).
    ///
    /// It starts no checkpointer. `beside`'s already folds the file's log
    /// back, and a second would only collide with it: two threads taking
    /// turns at one checkpoint lock, each reporting under the file's name.
    ///
    /// And the two connections wait `SHARED_WRITE_WAIT` for each other's
    /// writes, where a store alone waits five seconds. On one connection
    /// they waited on its mutex, without limit, however long the other's
    /// write took — an hour's prune of a large inbox, a purge, a commit
    /// with `sync = "full"` on a slow disk. Five seconds of SQLite's busy
    /// handler would turn that wait into a failed write, and a failed
    /// chat commit refuses its whole batch. The wait is bounded all the
    /// same, so a file something has truly wedged is an error in the end
    /// rather than a hang.
    pub fn open_beside(
        path: impl AsRef<Path>,
        sync: Synchronous,
        beside: &SqliteStore,
    ) -> Result<Self, StoreError> {
        beside
            .conn
            .lock()
            .unwrap()
            .busy_timeout(SHARED_WRITE_WAIT)
            .map_err(StoreError::new)?;
        let store = Self::open_inner(path, sync, false, Checkpoints::Others, &[], &[])?;
        Ok(SqliteStore {
            rewind: beside.rewind.clone(),
            ..store
        })
    }

    /// Open an existing database without changing it: no migration, no
    /// WAL switch, no database created, and the file itself byte-identical
    /// afterwards.
    ///
    /// For `hxd inbox purge --dry-run`, whose whole promise is that it
    /// changes nothing. Opening normally created the file when it was
    /// missing and *migrated* it when it was not, so a dry run against a
    /// server one version back did the upgrade the operator was still
    /// deciding about. A read-only handle answers the same questions.
    ///
    /// The promise is about the database, not about the directory around
    /// it. Reading a WAL database needs its `-shm` sidecar, and where the
    /// directory allows it SQLite creates that — and an empty `-wal` —
    /// rather than refusing the read. So an ordinary dry run against a
    /// stopped server does leave the two sidecars behind, holding nothing
    /// the next `hxd` run does not rebuild. Only the case that cannot
    /// afford them takes the path that needs neither — see
    /// `can_use_immutable`.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_inner(
            path,
            Synchronous::Normal,
            true,
            Checkpoints::Others,
            &[],
            &[],
        )
    }

    fn open_inner(
        path: impl AsRef<Path>,
        sync: Synchronous,
        read_only: bool,
        checkpoints: Checkpoints,
        meta: &[(String, String)],
        sequences: &[(&str, i64)],
    ) -> Result<Self, StoreError> {
        if read_only {
            let conn = read_only_connection(path.as_ref())?;
            // The version is still checked: a database from a newer hxd
            // must not be read with this build's idea of the schema.
            let version: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .map_err(StoreError::new)?;
            if version == 0 {
                return Err(StoreError(
                    "inbox database has no schema yet, so it holds no messages".into(),
                ));
            }
            if version != SCHEMA_VERSION {
                return Err(StoreError(format!(
                    "inbox database is schema version {version}, but this build \
                     reads {SCHEMA_VERSION}; run hxd normally to migrate it"
                )));
            }
            return Ok(SqliteStore {
                _checkpointer: None,
                conn: TimedMutex::named("sqlite", conn),
                rewind: Arc::default(),
            });
        }
        let path = path.as_ref();
        // A log an earlier run could not rewind may hold a removed secret,
        // and below the threshold nothing else would rewind it.
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let left = std::fs::metadata(&wal).is_ok_and(|m| m.len() > 0);
        let conn = Connection::open(path).map_err(StoreError::new)?;
        // A write should wait for a concurrent one rather than failing the
        // send; five seconds is far longer than any statement here takes,
        // so hitting it means something is genuinely wrong. Beside another
        // store, its writes are ones this store used to wait out on a
        // mutex (`open_beside`).
        let wait = match checkpoints {
            Checkpoints::Own(_) => Duration::from_secs(5),
            Checkpoints::Others => SHARED_WRITE_WAIT,
        };
        conn.busy_timeout(wait).map_err(StoreError::new)?;
        // journal_mode returns the mode it settled on, so it is a query
        // rather than an exec. In-memory databases answer "memory" and
        // that is fine — there is no WAL to want.
        let mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .map_err(StoreError::new)?;
        conn.pragma_update(None, "synchronous", sync.pragma())
            .map_err(StoreError::new)?;
        // What a delete or an update leaves behind in a page is zeroed
        // rather than left readable in the file's free space: a
        // tombstone's cleared body and author and a guest's address key
        // (`docs/news.md` §7.4), a deleted private message. `FAST` zeroes
        // what is left inside a page being written anyway, at no cost in
        // I/O, which is where an update like a tombstone leaves the old
        // row; `ON` would also write zeroes over every page freed whole,
        // which is a write per page that no row still needs, and a purge
        // frees many. Any connection may write news, so every one that
        // can write has it. A page as it was before stays in the WAL
        // until the log, rewound by the checkpointer, is written over it.
        conn.pragma_update(None, "secure_delete", "FAST")
            .map_err(StoreError::new)?;
        migrate(&conn, meta, sequences)?;
        // The checkpoints move off this connection (`Checkpointer`), and
        // off every connection but one checkpointer's on the file.
        let rewind = Arc::new(AtomicBool::new(left));
        let checkpointer = if mode.eq_ignore_ascii_case("wal") {
            conn.pragma_update(None, "wal_autocheckpoint", 0)
                .map_err(StoreError::new)?;
            match checkpoints {
                Checkpoints::Own(rewind_pages) => {
                    Some(Checkpointer::start(path, rewind_pages, rewind.clone())?)
                }
                Checkpoints::Others => None,
            }
        } else {
            None
        };
        Ok(SqliteStore {
            _checkpointer: checkpointer,
            conn: TimedMutex::named("sqlite", conn),
            rewind,
        })
    }

    /// `f` in one transaction that takes the write lock as it begins: a
    /// deferred one taking it at its first write fails under WAL, beside
    /// another connection, where no busy wait can save it.
    pub(crate) fn with_tx<T>(
        &self,
        f: impl FnOnce(&Transaction) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let out = f(&tx)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(out)
    }

    /// The `synchronous` this store's connection commits with.
    pub fn synchronous(&self) -> Result<Synchronous, StoreError> {
        synchronous_of(&self.conn.lock().unwrap())
    }

    /// Whether this store checkpoints its file: every file-backed store
    /// but one opened [`beside`](Self::open_beside) another.
    pub fn checkpoints(&self) -> bool {
        self._checkpointer.is_some()
    }

    /// An in-memory database. For tests, and for anyone who wants the
    /// SQLite implementation's exact semantics without a file.
    pub fn in_memory() -> Result<Self, StoreError> {
        Self::open(":memory:", Synchronous::Normal)
    }

    /// How many times the checkpointer has rewound the log.
    #[cfg(test)]
    pub(crate) fn rewinds(&self) -> u64 {
        self._checkpointer
            .as_ref()
            .map_or(0, |c| c.rewinds.load(Ordering::Relaxed))
    }

    /// Have the file's checkpointer rewind the log at its next pass,
    /// however small the log, and at each after until one goes through.
    pub(crate) fn owe_rewind(&self) {
        self.rewind.store(true, Ordering::SeqCst);
    }

    /// Whether a rewind is owed.
    #[cfg(test)]
    pub(crate) fn rewind_owed(&self) -> bool {
        self.rewind.load(Ordering::SeqCst)
    }

    /// How many times a rewind the checkpointer tried came back busy.
    #[cfg(test)]
    fn rewind_refusals(&self) -> u64 {
        self._checkpointer
            .as_ref()
            .map_or(0, |c| c.refusals.load(Ordering::Relaxed))
    }
}

/// A connection that reads `path` and changes nothing in it.
fn read_only_connection(path: &Path) -> Result<Connection, StoreError> {
    use rusqlite::OpenFlags;
    // The ordinary read: it may create the `-shm` the WAL format needs,
    // which is why this is not the path for a directory nothing can be
    // written in. Immutable mode needs no sidecar, but it also *ignores*
    // one, so it is taken only where nothing can be writing at all.
    let conn = if can_use_immutable(path) {
        Connection::open_with_flags(
            immutable_uri(path)?,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
    } else {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
    }
    .map_err(StoreError::new)?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(StoreError::new)?;
    Ok(conn)
}

#[cfg(unix)]
fn can_use_immutable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let directory_is_read_only = path
        .parent()
        .and_then(|p| p.metadata().ok())
        .is_some_and(|m| m.permissions().mode() & 0o222 == 0);
    // Existing sidecars can belong to a live writer, or hold committed
    // data not checkpointed into the main file. Immutable mode ignores
    // them, so it is allowed only for a clean, stopped database. The
    // rollback journal is checked beside the two WAL ones: this store runs
    // in WAL mode, but a database interrupted before that switch would
    // leave a `-journal`, and immutable mode would read straight past the
    // rollback it describes.
    //
    // "No process can write here", rather than "this one cannot": a
    // directory the server's own user can still write is one where a
    // checkpoint can start mid-read, and an unlocked reader of the main
    // file would see it torn. A dry run that answers wrongly is worse than
    // one that leaves two sidecars behind.
    directory_is_read_only
        && ["-wal", "-shm", "-journal"]
            .iter()
            .all(|suffix| !sidecar(path, suffix).exists())
}

#[cfg(not(unix))]
fn can_use_immutable(_path: &Path) -> bool {
    false
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// A SQLite `file:` URI for immutable reads. Percent-encoding the path is
/// load-bearing: `?` and `#` are valid filename bytes and URI delimiters.
fn immutable_uri(path: &Path) -> Result<String, StoreError> {
    let path = path.canonicalize().map_err(StoreError::new)?;
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes = path
        .to_str()
        .ok_or_else(|| StoreError("inbox path is not valid Unicode".into()))?
        .as_bytes()
        .to_vec();
    let mut uri = String::from("file:");
    for byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~' | b':') {
            uri.push(char::from(byte));
        } else {
            use std::fmt::Write;
            write!(uri, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

fn migrate(
    conn: &Connection,
    meta: &[(String, String)],
    sequences: &[(&str, i64)],
) -> Result<(), StoreError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(StoreError::new)?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    if version > SCHEMA_VERSION {
        return Err(StoreError(format!(
            "inbox database is schema version {version}, but this build \
             writes {SCHEMA_VERSION} — it was made by a newer hxd"
        )));
    }
    // The schema and the version it declares go in together. Separately,
    // a crash between them leaves tables with user_version 0, and the
    // next open runs CREATE TABLE against tables that already exist.
    // `user_version` can't be a bound parameter, hence the format.
    let mut steps = String::from("BEGIN IMMEDIATE;\n");
    if version == 0 {
        steps.push_str(SCHEMA_V1);
    }
    let quote = |t: &str| format!("'{}'", t.replace('\'', "''"));
    let mut first: String = meta
        .iter()
        .filter(|_| version == 0)
        .map(|(k, v)| {
            format!(
                "INSERT INTO store_meta (key, value) VALUES ({}, {});\n",
                quote(k),
                quote(v)
            )
        })
        .collect();
    for (table, seq) in sequences.iter().filter(|_| version == 0) {
        first += &format!(
            "INSERT INTO sqlite_sequence (name, seq) VALUES ({}, {seq});\n",
            quote(table)
        );
    }
    if version < 2 {
        steps.push_str(SCHEMA_V2);
    }
    if version < 3 {
        steps.push_str(SCHEMA_V3);
    }
    if version < 4 {
        steps.push_str(SCHEMA_V4);
    }
    if version < 5 {
        steps.push_str(SCHEMA_V5);
    }
    if version < 6 {
        steps.push_str(SCHEMA_V6);
    }
    if version < 7 {
        steps.push_str(SCHEMA_V7);
    }
    if version < 8 {
        steps.push_str(SCHEMA_V8);
    }
    if version < 9 {
        steps.push_str(SCHEMA_V9);
    }
    if version < 10 {
        steps.push_str(SCHEMA_V10);
    }
    if version < 11 {
        steps.push_str(SCHEMA_V11);
    }
    if version < 12 {
        steps.push_str(SCHEMA_V12);
    }
    if version < 13 {
        steps.push_str(SCHEMA_V13);
    }
    if version < 14 {
        steps.push_str(SCHEMA_V14);
    }
    if version < 15 {
        steps.push_str(SCHEMA_V15);
    }
    if version < 16 {
        steps.push_str(SCHEMA_V16);
    }
    if version < 17 {
        steps.push_str(SCHEMA_V17);
    }
    if version < 18 {
        steps.push_str(SCHEMA_V18);
    }
    if version < 19 {
        steps.push_str(SCHEMA_V19);
    }
    if version < 20 {
        steps.push_str(SCHEMA_V20);
    }
    if version < 21 {
        steps.push_str(SCHEMA_V21);
    }
    if version < 22 {
        steps.push_str(SCHEMA_V22);
    }
    if version < 23 {
        steps.push_str(SCHEMA_V23);
    }
    if version < 24 {
        steps.push_str(SCHEMA_V24);
    }
    if version < 25 {
        steps.push_str(SCHEMA_V25);
    }
    if version < 26 {
        steps.push_str(SCHEMA_V26);
    }
    if version < 27 {
        steps.push_str(SCHEMA_V27);
    }
    if version < 28 {
        steps.push_str(SCHEMA_V28);
    }
    if version < 29 {
        steps.push_str(SCHEMA_V29);
    }
    if version < 30 {
        steps.push_str(SCHEMA_V30);
    }
    if version < 31 {
        steps.push_str(SCHEMA_V31);
    }
    if version < 32 {
        steps.push_str(SCHEMA_V32);
    }
    if version < 33 {
        steps.push_str(SCHEMA_V33);
    }
    if version < 34 {
        steps.push_str(SCHEMA_V34);
    }
    if version < 35 {
        steps.push_str(SCHEMA_V35);
    }
    if version < 36 {
        steps.push_str(SCHEMA_V36);
    }
    if version < 37 {
        steps.push_str(SCHEMA_V37);
    }
    if version < 38 {
        steps.push_str(SCHEMA_V38);
    }
    if version < 39 {
        steps.push_str(SCHEMA_V39);
    }
    if version < 40 {
        steps.push_str(SCHEMA_V40);
    }
    if version < 41 {
        steps.push_str(SCHEMA_V41);
    }
    if version < 42 {
        steps.push_str(SCHEMA_V42);
    }
    if version < 43 {
        steps.push_str(SCHEMA_V43);
    }
    if version < 44 {
        steps.push_str(SCHEMA_V44);
    }
    if version < 45 {
        steps.push_str(SCHEMA_V45);
    }
    if version < 46 {
        steps.push_str(SCHEMA_V46);
    }
    if version < 47 {
        steps.push_str(SCHEMA_V47);
    }
    if version < 48 {
        steps.push_str(SCHEMA_V48);
    }
    if version < 49 {
        steps.push_str(SCHEMA_V49);
    }
    if version < 50 {
        steps.push_str(SCHEMA_V50);
    }
    if version < 51 {
        steps.push_str(SCHEMA_V51);
    }
    steps.push_str(&first);
    steps.push_str(&format!(
        "\nPRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;\n"
    ));
    conn.execute_batch(&steps).map_err(StoreError::new)?;
    Ok(())
}

/// `from`'s chat reactions become `to`'s, one `to` already holds
/// dropped, answering the lines that lost one.
fn rekey_reactions_in(
    tx: &Connection,
    from: &hxd_core::inbox::Mailbox,
    to: &hxd_core::inbox::Mailbox,
) -> Result<Vec<LineId>, StoreError> {
    let (from, to) = (reactor_key(from), reactor_key(to));
    let lost: Vec<i64> = tx
        .prepare(
            "SELECT DISTINCT line FROM chat_reaction WHERE reactor = ?1 AND EXISTS (
               SELECT 1 FROM chat_reaction AS held
                WHERE held.line = chat_reaction.line AND held.key = chat_reaction.key
                  AND held.reactor = ?2)
              ORDER BY line",
        )
        .and_then(|mut stmt| stmt.query_map(params![from, to], |r| r.get(0))?.collect())
        .map_err(StoreError::new)?;
    tx.execute(
        "DELETE FROM chat_reaction WHERE reactor = ?1 AND EXISTS (
           SELECT 1 FROM chat_reaction AS held
            WHERE held.line = chat_reaction.line AND held.key = chat_reaction.key
              AND held.reactor = ?2)",
        params![from, to],
    )
    .map_err(StoreError::new)?;
    tx.execute(
        "UPDATE chat_reaction SET reactor = ?2 WHERE reactor = ?1",
        params![from, to],
    )
    .map_err(StoreError::new)?;
    Ok(lost
        .into_iter()
        .filter_map(|l| LineId::try_from(l).ok())
        .collect())
}

/// `SystemTime` → unix seconds, floored at the epoch.
fn unix(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn from_unix(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

/// `now - back`, floored at the epoch: a retention window longer than the
/// clock has been running prunes nothing rather than wrapping.
fn cutoff(now: SystemTime, back: Duration) -> i64 {
    unix(now.checked_sub(back).unwrap_or(UNIX_EPOCH))
}

/// When a merge would move a row into a guid that is already taken
/// (`message_guid`), which row goes: one predicate per half of that
/// index's key, because both halves move. `?1` is the destination
/// fingerprint and `?2` is what is being merged away (a login for
/// `claim`, the old fingerprint for `rotate`).
///
/// Each names the row this merge moves (`dup`) against a row already at
/// the destination (`kept`), so whichever half runs first, one of any
/// colliding pair survives. The comparison on the *other* half is over
/// the key as it will be after the merge: a row that keeps its recipient
/// can still collide because its sender is the one moving.
///
/// What they deliberately do not compare is the login text beside the
/// fingerprint. The unique index keys on `IFNULL(<col>_fp, <col>)`, so
/// after a rename the kept row carries an older login, and comparing
/// them would miss exactly the collision the index is about to raise.
struct Collapse {
    /// What makes `kept` the row that stays.
    destination: &'static str,
    /// What makes `dup` a row this merge moves onto `kept`'s key.
    duplicate: &'static str,
}

const CLAIM_COLLAPSE: [Collapse; 2] = [
    // Recipient side: rows addressed to the bare login.
    Collapse {
        destination: "kept.recipient_fp = ?1",
        duplicate: "dup.guid = kept.guid
                AND dup.ref <> kept.ref
                AND dup.recipient_fp IS NULL AND dup.recipient = ?2
                AND CASE WHEN dup.sender_fp IS NULL AND dup.sender = ?2 THEN ?1
                         ELSE IFNULL(dup.sender_fp, IFNULL(dup.sender, '')) END
                  = CASE WHEN kept.sender_fp IS NULL AND kept.sender = ?2 THEN ?1
                         ELSE IFNULL(kept.sender_fp, IFNULL(kept.sender, '')) END",
    },
    // Sender side: rows this login sent while it had no fingerprint.
    Collapse {
        destination: "kept.sender_fp = ?1",
        duplicate: "dup.guid = kept.guid
                AND dup.ref <> kept.ref
                AND dup.sender_fp IS NULL AND dup.sender = ?2
                AND CASE WHEN dup.recipient_fp IS NULL AND dup.recipient = ?2 THEN ?1
                         ELSE IFNULL(dup.recipient_fp, dup.recipient) END
                  = CASE WHEN kept.recipient_fp IS NULL AND kept.recipient = ?2 THEN ?1
                         ELSE IFNULL(kept.recipient_fp, kept.recipient) END",
    },
];

/// The same two, for a rotation: the rows that move are the ones
/// carrying the old fingerprint.
const ROTATE_COLLAPSE: [Collapse; 2] = [
    Collapse {
        destination: "kept.recipient_fp = ?1",
        duplicate: "dup.guid = kept.guid
                AND dup.ref <> kept.ref
                AND dup.recipient_fp = ?2
                AND CASE WHEN dup.sender_fp = ?2 THEN ?1
                         ELSE IFNULL(dup.sender_fp, IFNULL(dup.sender, '')) END
                  = CASE WHEN kept.sender_fp = ?2 THEN ?1
                         ELSE IFNULL(kept.sender_fp, IFNULL(kept.sender, '')) END",
    },
    Collapse {
        destination: "kept.sender_fp = ?1",
        duplicate: "dup.guid = kept.guid
                AND dup.ref <> kept.ref
                AND dup.sender_fp = ?2
                AND CASE WHEN dup.recipient_fp = ?2 THEN ?1
                         ELSE IFNULL(dup.recipient_fp, dup.recipient) END
                  = CASE WHEN kept.recipient_fp = ?2 THEN ?1
                         ELSE IFNULL(kept.recipient_fp, kept.recipient) END",
    },
];

impl Collapse {
    /// Carry what the duplicate knows onto the row that survives it.
    ///
    /// The two rows are one message by the guid rule, so what happened to
    /// either happened to the message: a duplicate that was delivered, or
    /// read, makes the survivor delivered or read. Without this the
    /// survivor is whichever row the merge happens to keep, and the
    /// obvious sequence — mail arrives while linked, the account unlinks,
    /// the sender retries, the reader reads the *retry*, the account
    /// relinks — deletes the row that was read and flushes the survivor
    /// again as unread.
    ///
    /// A duplicate stub was read, and stamps a survivor that was not as
    /// read when it was sent: the copy that was read is already pruned,
    /// so the survivor goes at the next prune, as that copy did, rather
    /// than starting a fresh `retain_read`. A survivor already read keeps
    /// its own stamp, as it does against a duplicate row: its reader read
    /// that copy then, and nothing a sender sees turns on when it goes.
    fn promote(&self) -> String {
        let (dest, dup) = (self.destination, self.duplicate);
        format!(
            "UPDATE message AS kept
                SET delivered_at = COALESCE(kept.delivered_at,
                      (SELECT MIN(dup.delivered_at) FROM message AS dup WHERE {dup}),
                      (SELECT MIN(dup.sent_at) FROM message_stub AS dup WHERE {dup})),
                    read_at = COALESCE(kept.read_at,
                      (SELECT MIN(dup.read_at) FROM message AS dup WHERE {dup}),
                      (SELECT MIN(dup.sent_at) FROM message_stub AS dup WHERE {dup}))
              WHERE {dest} AND kept.guid IS NOT NULL
                AND (EXISTS (SELECT 1 FROM message AS dup WHERE {dup})
                     OR EXISTS (SELECT 1 FROM message_stub AS dup WHERE {dup}))"
        )
    }

    /// Then the duplicate goes, row or stub, its reactions carried first
    /// onto the survivor but for a key it already holds from the same
    /// account: each pair is `(carry, delete)`. A stub at the
    /// destination is the message too, read and pruned, and is kept as a
    /// row there is: keeping the moving row instead would answer a retry
    /// under another reference, telling its sender the message was read.
    fn deletes(&self) -> impl Iterator<Item = (String, String)> + '_ {
        let (dest, dup) = (self.destination, self.duplicate);
        [
            ("message", "message"),
            ("message", "message_stub"),
            ("message_stub", "message"),
            ("message_stub", "message_stub"),
        ]
        .into_iter()
        .map(move |(moving, at)| {
            (
                format!(
                    "INSERT OR IGNORE INTO message_reaction (ref, key, reactor, nick, at)
                     SELECT kept.ref, r.key, r.reactor, r.nick, r.at
                       FROM {moving} AS dup
                       JOIN {at} AS kept ON {dest} AND {dup}
                       JOIN message_reaction AS r ON r.ref = dup.ref
                      WHERE dup.guid IS NOT NULL
                      ORDER BY r.id"
                ),
                format!(
                    "DELETE FROM {moving} AS dup
                      WHERE dup.guid IS NOT NULL
                        AND EXISTS (SELECT 1 FROM {at} AS kept WHERE {dest} AND {dup})"
                ),
            )
        })
    }
}

/// Move the mail `moving` names (with `?2` bound to `from`) into the
/// mailbox keyed `into`, and stamp it `into`'s. Into one that never
/// issued a cursor — a first link, a fresh key — it keeps its cursors and
/// `from`'s count carries over, so no client's go stale. Into one that
/// did, it is numbered after the last cursor of either, in the order it
/// had, so no cursor its owner saw in either is handed out again: in one
/// statement, so the unique `message_seq_*` indexes never see a row in
/// its new mailbox under its old number. Returns how many rows moved.
fn renumber(
    tx: &rusqlite::Transaction<'_>,
    moving: &str,
    into: &str,
    from: &str,
) -> Result<usize, StoreError> {
    let last = |key: &str| -> Result<i64, StoreError> {
        tx.query_row(
            "SELECT IFNULL(MAX(last), 0) FROM mailbox_seq WHERE mailbox = ?1",
            params![key],
            |r| r.get(0),
        )
        .map_err(StoreError::new)
    };
    let (from_last, into_last) = (last(from)?, last(into)?);
    let fresh = into_last == 0;
    let moved = tx
        .execute(
            &format!(
                "UPDATE message SET recipient_fp = ?1, seq = IIF(?3, seq, ?4 + n.place)
                   FROM (SELECT id, ROW_NUMBER() OVER (ORDER BY seq) AS place FROM message
                          WHERE {moving} AND seq IS NOT NULL) AS n
                  WHERE message.id = n.id"
            ),
            params![into, from, fresh, from_last.max(into_last)],
        )
        .map_err(StoreError::new)?;
    // Raised even when nothing moves: `from` issued its cursors whether
    // or not its rows are still here.
    let into_now = if fresh {
        from_last
    } else {
        into_last.max(from_last) + moved as i64
    };
    if into_now > into_last {
        tx.execute(
            "INSERT INTO mailbox_seq (mailbox, last) VALUES (?1, ?2)
               ON CONFLICT (mailbox) DO UPDATE SET last = excluded.last",
            params![into, into_now],
        )
        .map_err(StoreError::new)?;
    }
    Ok(moved)
}

/// A fingerprint's storage spelling: lowercase hex, chosen here and
/// nowhere else. The domain's key is the raw 32 bytes (see `Mailbox`), so
/// this is the only place a fingerprint is text at all — which is what
/// keeps two spellings of one key from ever meeting.
fn fp_hex(fp: &[u8; 32]) -> String {
    fp.iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn fp_from_hex(s: &str) -> Result<[u8; 32], StoreError> {
    // `is_ascii` before the byte slicing below: a hand-edited row with a
    // multibyte character in it would otherwise panic on a char boundary
    // inside `row()`, under the connection mutex — poisoning it, so every
    // later store call panics too.
    let bytes: Option<Vec<u8>> = (s.len() == 64 && s.is_ascii())
        .then(|| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
                .collect()
        })
        .flatten();
    bytes
        .and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| StoreError(format!("stored fingerprint is not 32 hex bytes: {s:?}")))
}

const COLUMNS: &str = "id, kind, recipient, recipient_fp, sender, sender_fp, \
                       sender_nick, body, guid, sent_at, delivered_at, read_at, \
                       media_id, media_type, media_w, media_h, media_bytes, \
                       signed, signed_content, friendship, ref, seq, re, emoji, \
                       sender_proved_fp";

/// Every read path the inbox exposes is mail only — a kind the wire
/// cannot carry must not be listed, counted, or handed to a flush.
const MAIL_ONLY: &str = "kind = 0";

/// The gate (`docs/instant-messaging.md` §5): a private message, or one
/// sent on a friendship or approval that is live, which is one with a
/// `relation` row. A message request's 0 never has one.
const LIVE: &str = "(friendship IS NULL OR friendship IN (SELECT id FROM relation))";

/// What leaves out a row sent under an approval, unless `approvals`.
fn friendships_unless(approvals: bool) -> &'static str {
    if approvals {
        ""
    } else {
        " AND friendship IN (SELECT id FROM relation WHERE kind = 1)"
    }
}

/// Mail waiting to be handed over: through the gate, and neither
/// delivered nor handed to a session that will acknowledge it.
const WAITING: &str = "kind = 0 AND delivered_at IS NULL AND handed_at IS NULL \
                       AND (friendship IS NULL OR friendship IN (SELECT id FROM relation))";

fn mailbox(login: String, fingerprint: Option<String>) -> Result<Mailbox, StoreError> {
    Ok(Mailbox {
        login,
        fingerprint: fingerprint.as_deref().map(fp_from_hex).transpose()?,
    })
}

/// A row's own corruption is not a reason to lose the whole page, but it
/// is a reason to stop: these columns are written by this file alone, so
/// anything unreadable in them means the database was edited by hand or
/// damaged, and guessing at a mailbox key is how mail reaches the wrong
/// person.
/// The five media columns, which `message` and `chat_line` both carry
/// in the same order and the same types. All five or none: a row with
/// some of them is a row this file did not write.
fn media_columns(
    r: &Row<'_>,
    first: usize,
) -> rusqlite::Result<Result<Option<MediaMeta>, StoreError>> {
    let id: Option<Vec<u8>> = r.get(first)?;
    let mime: Option<String> = r.get(first + 1)?;
    let width: Option<i64> = r.get(first + 2)?;
    let height: Option<i64> = r.get(first + 3)?;
    let bytes: Option<i64> = r.get(first + 4)?;
    Ok((|| match (id, mime, width, height, bytes) {
        (None, None, None, None, None) => Ok(None),
        (Some(id), Some(mime), Some(width), Some(height), Some(bytes)) => Ok(Some(MediaMeta {
            id,
            mime,
            width: u32::try_from(width)
                .map_err(|_| StoreError::new("stored media width is not a u32"))?,
            height: u32::try_from(height)
                .map_err(|_| StoreError::new("stored media height is not a u32"))?,
            bytes: u32::try_from(bytes)
                .map_err(|_| StoreError::new("stored media size is not a u32"))?,
        })),
        _ => Err(StoreError::new("stored media metadata is incomplete")),
    })())
}

fn row(r: &Row<'_>) -> rusqlite::Result<Result<StoredMessage, StoreError>> {
    let sender_login: Option<String> = r.get(4)?;
    let (id, kind): (i64, i64) = (r.get(0)?, r.get(1)?);
    let (rl, rfp): (String, Option<String>) = (r.get(2)?, r.get(3)?);
    let sfp: Option<String> = r.get(5)?;
    let (nick, body, guid): (String, String, Option<String>) = (r.get(6)?, r.get(7)?, r.get(8)?);
    let sent_at: i64 = r.get(9)?;
    let delivered: Option<i64> = r.get(10)?;
    let read: Option<i64> = r.get(11)?;
    let media = media_columns(r, 12)?;
    let signed: (Option<Vec<u8>>, Option<Vec<u8>>) = (r.get(17)?, r.get(18)?);
    let friendship: Option<i64> = r.get(19)?;
    let (reference, seq): (Option<Vec<u8>>, Option<i64>) = (r.get(20)?, r.get(21)?);
    let re: Option<Vec<u8>> = r.get(22)?;
    let emoji: Option<Vec<u8>> = r.get(23)?;
    let proved: Option<String> = r.get(24)?;
    Ok((|| {
        Ok(StoredMessage {
            sender_proved: proved.as_deref().map(fp_from_hex).transpose()?,
            reference: reference
                .and_then(|r| MessageRef::try_from(r).ok())
                .ok_or_else(|| StoreError::new(format!("message {id} has no reference")))?,
            cursor: match (kind, seq) {
                (0, Some(n)) => Cursor::try_from(n)
                    .map_err(|_| StoreError::new(format!("message cursor {n} is not one")))?,
                (0, None) => return Err(StoreError::new(format!("message {id} has no cursor"))),
                _ => 0,
            },
            // `INTEGER PRIMARY KEY` is signed and `MessageId` is not, so
            // a hand-edited negative id would wrap. It is not a mailbox
            // key, so it cannot misdeliver anything, but a wrapped id is
            // a cursor nobody can page from: refuse the row instead.
            id: MessageId::try_from(id)
                .map_err(|_| StoreError::new(format!("message id {id} is not an id")))?,
            kind: MessageKind::from_i64(kind)
                .ok_or_else(|| StoreError(format!("unknown message kind {kind}")))?,
            recipient: mailbox(rl, rfp)?,
            sender: match sender_login {
                Some(login) => Some(mailbox(login, sfp)?),
                None => None,
            },
            sender_nick: nick,
            body,
            guid: stored_guid(guid)?,
            sent_at: from_unix(sent_at),
            delivered_at: delivered.map(from_unix),
            read_at: read.map(from_unix),
            media: media?,
            signed: match signed {
                (None, None) => None,
                (Some(form), Some(content)) => Some(Signature {
                    form,
                    content: <[u8; 32]>::try_from(content).map_err(|_| {
                        StoreError::new("a signed message's content is not 32 bytes")
                    })?,
                }),
                _ => return Err(StoreError::new("a signed message is half stored")),
            },
            friendship: friendship
                .map(|n| {
                    SentOn::from_i64(n)
                        .ok_or_else(|| StoreError(format!("message friendship {n} is not one")))
                })
                .transpose()?,
            re: unpack_reply(re)?,
            emoji: unpack_emoji(emoji)?,
        })
    })())
}

fn stored_guid(guid: Option<String>) -> Result<Option<MessageGuid>, StoreError> {
    guid.map(|g| {
        MessageGuid::parse(&g).ok_or_else(|| StoreError(format!("stored guid is malformed: {g:?}")))
    })
    .transpose()
}

/// Prune's last step, under `message_guid_age`'s predicate word for word,
/// so that it reads the rows past the window and not every guid held.
const CLEAR_LATE_GUIDS: &str = "UPDATE message SET guid = NULL
  WHERE guid IS NOT NULL AND kind = 0 AND friendship IS NULL AND sent_at < ?1";

/// `message_stub`'s columns, which `message` has under the same names.
const STUB_COLUMNS: &str =
    "ref, recipient, recipient_fp, sender, sender_fp, guid, signed_content, sent_at";

fn stub(r: &Row<'_>) -> rusqlite::Result<Result<Stub, StoreError>> {
    let reference: Vec<u8> = r.get(0)?;
    let (rl, rfp): (String, Option<String>) = (r.get(1)?, r.get(2)?);
    let (sl, sfp): (Option<String>, Option<String>) = (r.get(3)?, r.get(4)?);
    let (guid, signed): (Option<String>, Option<Vec<u8>>) = (r.get(5)?, r.get(6)?);
    let sent_at: i64 = r.get(7)?;
    Ok((|| {
        Ok(Stub {
            reference: MessageRef::try_from(reference)
                .map_err(|_| StoreError::new("a stub's reference is not 16 bytes"))?,
            recipient: mailbox(rl, rfp)?,
            sender: sl.map(|l| mailbox(l, sfp)).transpose()?,
            guid: stored_guid(guid)?,
            signed: signed
                .map(|c| {
                    <[u8; 32]>::try_from(c)
                        .map_err(|_| StoreError::new("a stub's signed content is not 32 bytes"))
                })
                .transpose()?,
            sent_at: from_unix(sent_at),
        })
    })())
}

/// `?1, ?2, …` for `n` binds, numbered so one list can be named twice.
fn numbered(n: usize) -> String {
    (1..=n)
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn refs_from(rows: Vec<Vec<u8>>) -> Vec<MessageRef> {
    rows.into_iter()
        .filter_map(|r| MessageRef::try_from(r).ok())
        .collect()
}

/// A private message by its reference: its parties, `sent_at`, whether
/// a row holds it rather than a stub, and whether it was delivered.
type Held = (MessageRef, Parties, SystemTime, bool, bool);

/// [`Held`] for each of `refs` a private message row or a stub holds,
/// through `message_ref` and the stub's key.
fn held_in(conn: &Connection, refs: &[MessageRef]) -> Result<Vec<Held>, StoreError> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let marks = numbered(refs.len());
    let sql = format!(
        "SELECT ref, recipient, recipient_fp, sender, sender_fp, sent_at,
                delivered_at IS NOT NULL, 1
           FROM message WHERE ref IN ({marks}) AND kind = 0 AND friendship IS NULL
         UNION ALL
         SELECT ref, recipient, recipient_fp, sender, sender_fp, sent_at, 1, 0
           FROM message_stub WHERE ref IN ({marks})"
    );
    let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(refs.iter().map(|r| &r[..])),
            |r| {
                let reference: Vec<u8> = r.get(0)?;
                let (rl, rfp): (String, Option<String>) = (r.get(1)?, r.get(2)?);
                let (sl, sfp): (Option<String>, Option<String>) = (r.get(3)?, r.get(4)?);
                let (sent_at, delivered, row): (i64, bool, bool) =
                    (r.get(5)?, r.get(6)?, r.get(7)?);
                Ok((|| {
                    let parties = Parties {
                        recipient: mailbox(rl, rfp)?,
                        sender: sl.map(|l| mailbox(l, sfp)).transpose()?,
                    };
                    let reference = MessageRef::try_from(reference)
                        .map_err(|_| StoreError::new("a reference is not 16 bytes"))?;
                    Ok((reference, parties, from_unix(sent_at), row, delivered))
                })())
            },
        )
        .map_err(StoreError::new)?;
    rows.map(|r| r.map_err(StoreError::new).and_then(|inner| inner))
        .collect()
}

/// Every reaction on `refs` as `(ref, key, reactor)`, in the order made.
fn reactions_on(
    conn: &Connection,
    refs: &[MessageRef],
) -> Result<Vec<(MessageRef, Vec<u8>, String)>, StoreError> {
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT ref, key, reactor FROM message_reaction WHERE ref IN ({}) ORDER BY id",
        numbered(refs.len())
    );
    let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
    let rows = stmt
        .query_map(
            rusqlite::params_from_iter(refs.iter().map(|r| &r[..])),
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(StoreError::new)?;
    let mut out = Vec::new();
    for row in rows {
        let (reference, key, reactor) = row.map_err(StoreError::new)?;
        if let Ok(reference) = MessageRef::try_from(reference) {
            out.push((reference, key, reactor));
        }
    }
    Ok(out)
}

fn rows_of(on: &[(MessageRef, Vec<u8>, String)], r: MessageRef) -> Vec<(&[u8], &str)> {
    (on.iter())
        .filter(|x| x.0 == r)
        .map(|x| (&x.1[..], &x.2[..]))
        .collect()
}

/// The most refs [`states_in`] binds to one statement: far inside
/// SQLite's limit on binds, however many a purge hands it, and few
/// enough that matching a chunk's reactions to its messages stays cheap.
const STATES_AT_ONCE: usize = 100;

/// The state of each of `refs` a row or stub holds, in the order asked.
fn states_in(conn: &Connection, refs: &[MessageRef]) -> Result<Vec<MessageState>, StoreError> {
    let mut states = Vec::new();
    for refs in refs.chunks(STATES_AT_ONCE) {
        let on = reactions_on(conn, refs)?;
        let mut chunk: Vec<MessageState> = (held_in(conn, refs)?.into_iter())
            .map(|(r, parties, sent_at, row, delivered)| {
                MessageState::of(r, parties, sent_at, delivered, row, &rows_of(&on, r))
            })
            .collect();
        chunk.sort_by_key(|s| refs.iter().position(|r| *r == s.reference));
        states.extend(chunk);
    }
    Ok(states)
}

/// Collect a query's rows, surfacing the first unreadable one.
fn collect(
    rows: impl Iterator<Item = rusqlite::Result<Result<StoredMessage, StoreError>>>,
) -> Result<Vec<StoredMessage>, StoreError> {
    rows.map(|r| r.map_err(StoreError::new).and_then(|inner| inner))
        .collect()
}

/// What `which` reads of a mailbox's rows, as a `WHERE` clause beside
/// the mailbox's own.
fn pending_where(which: Pending) -> String {
    match which {
        Pending::All => WAITING.to_string(),
        Pending::Unapproved => format!(
            "{WAITING} AND (friendship IS NULL
                 OR friendship IN (SELECT id FROM relation WHERE kind = 1))"
        ),
        Pending::Mail => format!("{WAITING} AND friendship IS NULL"),
        Pending::MailApproved => format!(
            "{WAITING} AND (friendship IS NULL
                 OR friendship IN (SELECT id FROM relation WHERE kind = 2))"
        ),
        Pending::Instant { again, approvals } => format!(
            "{MAIL_ONLY} AND delivered_at IS NULL AND friendship IN (SELECT id FROM relation){}{}",
            if again { "" } else { " AND handed_at IS NULL" },
            friendships_unless(approvals)
        ),
        Pending::Receipts { approvals } => format!(
            "kind = 1 AND delivered_at IS NULL AND {LIVE}{}",
            friendships_unless(approvals)
        ),
    }
}

/// [`MessageStore::claim`] in `tx`.
pub(crate) fn claim_in(
    tx: &Transaction,
    login: &str,
    fingerprint: &[u8; 32],
) -> Result<usize, StoreError> {
    let fingerprint = fp_hex(fingerprint);
    // A guid is unique *per pair of mailboxes*, and this call merges
    // two mailboxes into one — so the same guid can legitimately
    // exist on both sides of the merge. Unlink, retry with the same
    // guid, relink, and the UPDATEs below would hit the constraint
    // and roll the whole transaction back, stranding every one of
    // this login's messages rather than the one that collided. On
    // the recipient side that strands mail *to* this login; on the
    // sender side it strands the same mail just as thoroughly,
    // because the transaction is one.
    //
    // After the merge those rows *are* one message by the guid rule
    // ("two sends of the same guid between the same pair are one
    // message"), and the one already on the fingerprint is the older
    // claim on the name. So collapse rather than collide, on both
    // sides.
    let mut collapsed = 0;
    for half in CLAIM_COLLAPSE {
        tx.execute(&half.promote(), params![fingerprint, login])
            .map_err(StoreError::new)?;
        for (carry, delete) in half.deletes() {
            tx.execute(&carry, params![fingerprint, login])
                .map_err(StoreError::new)?;
            collapsed += tx
                .execute(&delete, params![fingerprint, login])
                .map_err(StoreError::new)?;
        }
    }
    if collapsed > 0 {
        tracing::info!(
            collapsed,
            login,
            "claim: duplicate guids merged with the identity's mailbox"
        );
    }
    let mut moved = renumber(
        tx,
        "recipient = ?2 AND recipient_fp IS NULL",
        &fingerprint,
        login,
    )?;
    // Its count went with its mail: a later holder of the login must
    // not count on from it. An unlink raises it again.
    tx.execute("DELETE FROM mailbox_seq WHERE mailbox = ?1", params![login])
        .map_err(StoreError::new)?;
    for sql in [
        "UPDATE message SET recipient_fp = ?1 WHERE recipient = ?2 AND recipient_fp IS NULL",
        "UPDATE message SET sender_fp = ?1 WHERE sender = ?2 AND sender_fp IS NULL",
    ] {
        moved += tx
            .execute(sql, params![fingerprint, login])
            .map_err(StoreError::new)?;
    }
    for sql in [
        "UPDATE message_stub SET recipient_fp = ?1 WHERE recipient = ?2 AND recipient_fp IS NULL",
        "UPDATE message_stub SET sender_fp = ?1 WHERE sender = ?2 AND sender_fp IS NULL",
    ] {
        tx.execute(sql, params![fingerprint, login])
            .map_err(StoreError::new)?;
    }
    Ok(moved)
}

/// [`MessageStore::unlinked`] on `conn`.
pub(crate) fn unlinked_in(
    conn: &Connection,
    login: &str,
    fingerprint: &[u8; 32],
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO mailbox_seq (mailbox, last)
           SELECT ?1, MAX(last) FROM mailbox_seq WHERE mailbox IN (?1, ?2)
           HAVING MAX(last) IS NOT NULL
           ON CONFLICT (mailbox) DO UPDATE SET last = excluded.last",
        params![login, fp_hex(fingerprint)],
    )
    .map(drop)
    .map_err(StoreError::new)
}

/// [`MessageStore::rotate`] in `tx`.
pub(crate) fn rotate_in(
    tx: &Transaction,
    from: &[u8; 32],
    to: &[u8; 32],
) -> Result<usize, StoreError> {
    let (from, to) = (fp_hex(from), fp_hex(to));
    // The same merge `claim` does, for the same reason: a successor
    // key that already holds a row with this guid makes the update
    // hit the unique index, and a rotation that fails outright over
    // one duplicate strands every message the identity had.
    let mut collapsed = 0;
    for half in ROTATE_COLLAPSE {
        tx.execute(&half.promote(), params![to, from])
            .map_err(StoreError::new)?;
        for (carry, delete) in half.deletes() {
            tx.execute(&carry, params![to, from])
                .map_err(StoreError::new)?;
            collapsed += tx
                .execute(&delete, params![to, from])
                .map_err(StoreError::new)?;
        }
    }
    if collapsed > 0 {
        tracing::info!(
            collapsed,
            "rotate: duplicate guids merged with the successor"
        );
    }
    let mut moved = renumber(tx, "recipient_fp = ?2", &to, &from)?;
    for sql in [
        "UPDATE message SET recipient_fp = ?1 WHERE recipient_fp = ?2",
        "UPDATE message SET sender_fp = ?1 WHERE sender_fp = ?2",
    ] {
        moved += tx
            .execute(sql, params![to, from])
            .map_err(StoreError::new)?;
    }
    for sql in [
        "UPDATE message_stub SET recipient_fp = ?1 WHERE recipient_fp = ?2",
        "UPDATE message_stub SET sender_fp = ?1 WHERE sender_fp = ?2",
    ] {
        tx.execute(sql, params![to, from])
            .map_err(StoreError::new)?;
    }
    Ok(moved)
}

/// [`MessageStore::purge`] in `tx`.
pub(crate) fn purge_in(tx: &Transaction, of: &Mailbox) -> Result<usize, StoreError> {
    let mut gone = 0;
    for sql in [
        format!(
            "DELETE FROM message WHERE {}",
            mailbox_sql(of, "recipient", 1)
        ),
        format!("DELETE FROM message WHERE {}", mailbox_sql(of, "sender", 1)),
    ] {
        gone += tx
            .execute(&sql, params![bind(of)])
            .map_err(StoreError::new)?;
    }
    for side in ["recipient", "sender"] {
        tx.execute(
            &format!(
                "DELETE FROM message_stub WHERE {}",
                mailbox_sql(of, side, 1)
            ),
            params![bind(of)],
        )
        .map_err(StoreError::new)?;
    }
    tx.execute(
        "DELETE FROM mailbox_seq WHERE mailbox = ?1",
        params![bind(of)],
    )
    .map_err(StoreError::new)?;
    // So a later holder of the login holds none, wherever they are.
    tx.execute(
        "DELETE FROM message_reaction WHERE reactor = ?1",
        params![reactor_key(of)],
    )
    .map_err(StoreError::new)?;
    Ok(gone)
}

/// [`MessageStore::rekey_message_reactions`] in `tx`.
pub(crate) fn rekey_message_reactions_in(
    tx: &Transaction,
    from: &Mailbox,
    to: &Mailbox,
) -> Result<Vec<MessageRef>, StoreError> {
    let (from, to) = (reactor_key(from), reactor_key(to));
    if from == to {
        // Nothing moves, and the collision rule would take them all.
        return Ok(Vec::new());
    }
    const TWICE: &str = "reactor = ?1 AND EXISTS (
       SELECT 1 FROM message_reaction AS held
        WHERE held.ref = message_reaction.ref AND held.key = message_reaction.key
          AND held.reactor = ?2)";
    let lost: Vec<Vec<u8>> = tx
        .prepare(&format!(
            "SELECT DISTINCT ref FROM message_reaction WHERE {TWICE} ORDER BY ref"
        ))
        .and_then(|mut stmt| stmt.query_map(params![from, to], |r| r.get(0))?.collect())
        .map_err(StoreError::new)?;
    tx.execute(
        &format!("DELETE FROM message_reaction WHERE {TWICE}"),
        params![from, to],
    )
    .map_err(StoreError::new)?;
    tx.execute(
        "UPDATE message_reaction SET reactor = ?2 WHERE reactor = ?1",
        params![from, to],
    )
    .map_err(StoreError::new)?;
    Ok(refs_from(lost))
}

/// [`MessageStore::restamp`] in `tx`.
pub(crate) fn restamp_in(
    tx: &Transaction,
    merged: &[(RelationId, RelationId)],
) -> Result<usize, StoreError> {
    let mut n = 0;
    for (lost, kept) in merged {
        let (lost, kept) = (
            SentOn::Relation(*lost).as_i64(),
            SentOn::Relation(*kept).as_i64(),
        );
        n += tx
            .execute(
                "UPDATE message SET friendship = ?2 WHERE friendship = ?1",
                params![lost, kept],
            )
            .map_err(StoreError::new)?;
    }
    Ok(n)
}

impl MessageStore for SqliteStore {
    fn push(&self, m: &NewMessage, cap: usize) -> Result<Pushed, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        // One transaction, so the dedup lookup and the cap count both see
        // the state the insert lands in. Done as separate calls they are
        // check-then-insert, and the retry a guid exists for is exactly
        // what races the first while a parallel sender races the second.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        if let Some(guid) = m.guid.as_ref() {
            match find_guid_in(&tx, &m.recipient, m.sender.as_ref(), guid)? {
                Some(Found::Row(existing)) => return Ok(Pushed::Existing(existing)),
                Some(Found::Stub(stub)) => {
                    return Ok(Pushed::Pruned {
                        reference: stub.reference,
                        signed: stub.signed,
                    })
                }
                None => {}
            }
        }
        if m.kind == MessageKind::Message {
            let sql = format!(
                "SELECT COUNT(*) FROM message WHERE {} AND {WAITING}",
                mailbox_sql(&m.recipient, "recipient", 1)
            );
            let waiting: i64 = tx
                .query_row(&sql, params![bind(&m.recipient)], |r| r.get(0))
                .map_err(StoreError::new)?;
            if waiting as usize >= cap {
                return Ok(Pushed::Full);
            }
        }
        let mut reference: MessageRef = [0; 16];
        getrandom::getrandom(&mut reference).map_err(StoreError::new)?;
        let seq: Option<i64> = if m.kind == MessageKind::Message {
            Some(
                tx.query_row(
                    "INSERT INTO mailbox_seq (mailbox, last) VALUES (?1, 1)
                       ON CONFLICT (mailbox) DO UPDATE SET last = last + 1
                     RETURNING last",
                    params![bind(&m.recipient)],
                    |r| r.get(0),
                )
                .map_err(StoreError::new)?,
            )
        } else {
            None
        };
        tx.execute(
            "INSERT INTO message
               (kind, recipient, recipient_fp, sender, sender_fp, sender_nick,
                body, guid, sent_at, read_at,
                media_id, media_type, media_w, media_h, media_bytes, signed, signed_content,
                friendship, requested, sender_address, ref, seq, re, emoji, sender_proved_fp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
                     ?18, ?18 IS 0, ?19, ?20, ?21, ?22, ?23, ?24)",
            params![
                m.kind.as_i64(),
                m.recipient.login,
                m.recipient.fingerprint.as_ref().map(fp_hex),
                m.sender.as_ref().map(|s| &s.login),
                m.sender
                    .as_ref()
                    .and_then(|s| s.fingerprint.as_ref())
                    .map(fp_hex),
                m.sender_nick,
                m.body,
                m.guid.as_ref().map(|g| g.as_str()),
                unix(m.sent_at),
                // A receipt is not something anyone reads; stamping it on
                // arrival keeps it out of unread counts and ages it on the
                // read clock without prune needing to know what kinds are.
                (m.kind != MessageKind::Message).then(|| unix(m.sent_at)),
                m.media.as_ref().map(|x| &x.id),
                m.media.as_ref().map(|x| &x.mime),
                m.media.as_ref().map(|x| x.width),
                m.media.as_ref().map(|x| x.height),
                m.media.as_ref().map(|x| x.bytes),
                m.signed.as_ref().map(|x| &x.form),
                m.signed.as_ref().map(|x| &x.content[..]),
                m.friendship.map(SentOn::as_i64),
                m.sender_address,
                &reference[..],
                seq,
                m.re.as_ref().map(Reply::pack),
                m.emoji.as_ref().map(EmojiRefs::pack),
                m.sender_proved.as_ref().map(fp_hex),
            ],
        )
        .map_err(StoreError::new)?;
        let id = tx.last_insert_rowid() as MessageId;
        tx.commit().map_err(StoreError::new)?;
        Ok(Pushed::Stored {
            id,
            reference,
            cursor: seq.unwrap_or(0) as Cursor,
        })
    }

    fn find_guid(
        &self,
        to: &Mailbox,
        from: Option<&Mailbox>,
        guid: &MessageGuid,
    ) -> Result<Option<Found>, StoreError> {
        let conn = self.conn.lock().unwrap();
        find_guid_in(&conn, to, from, guid)
    }

    /// Through `message_guid` and `message_stub_guid`, whose keys begin
    /// with the guid.
    fn find_sent(&self, from: &Mailbox, guid: &MessageGuid) -> Result<Option<Found>, StoreError> {
        let conn = self.conn.lock().unwrap();
        find_in(
            &conn,
            &format!("guid = ?1 AND {}", mailbox_sql(from, "sender", 2)),
            &[guid.as_str().to_string(), bind(from)],
        )
    }

    fn pending_of(
        &self,
        to: &Mailbox,
        limit: usize,
        which: Pending,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {COLUMNS} FROM message
             WHERE {} AND {}
             ORDER BY id LIMIT ?2",
            mailbox_sql(to, "recipient", 1),
            pending_where(which)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(params![bind(to), limit as i64], row)
            .map_err(StoreError::new)?;
        collect(rows)
    }

    fn pending_count_of(&self, to: &Mailbox, which: Pending) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT COUNT(*) FROM message WHERE {} AND {}",
            mailbox_sql(to, "recipient", 1),
            pending_where(which)
        );
        let n: i64 = conn
            .prepare_cached(&sql)
            .and_then(|mut stmt| stmt.query_row(params![bind(to)], |r| r.get(0)))
            .map_err(StoreError::new)?;
        Ok(n as usize)
    }

    fn mark_handed(&self, ids: &[MessageId], at: SystemTime) -> Result<(), StoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(StoreError::new)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "UPDATE message SET handed_at = COALESCE(handed_at, ?1) WHERE id = ?2",
                )
                .map_err(StoreError::new)?;
            for id in ids {
                stmt.execute(params![unix(at), clamp_id(*id)])
                    .map_err(StoreError::new)?;
            }
        }
        tx.commit().map_err(StoreError::new)
    }

    fn receipt_told(&self, id: MessageId, at: SystemTime) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE message SET receipt_at = ?1 WHERE id = ?2 AND receipt_at IS NULL",
                params![unix(at), clamp_id(id)],
            )
            .map_err(StoreError::new)?;
        Ok(changed == 1)
    }

    fn pending_count(&self, to: &Mailbox) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT COUNT(*) FROM message WHERE {} AND {WAITING}",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        stmt.query_row(params![bind(to)], |r| r.get::<_, i64>(0))
            .map(|n| n as usize)
            .map_err(StoreError::new)
    }

    fn is_pending(&self, to: &Mailbox, id: MessageId) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT 1 FROM message WHERE id = ?2 AND {} AND {WAITING}",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let found: Option<i64> = stmt
            .query_row(params![bind(to), clamp_id(id)], |r| r.get(0))
            .optional()
            .map_err(StoreError::new)?;
        Ok(found.is_some())
    }

    fn mark_delivered(
        &self,
        ids: &[MessageId],
        at: SystemTime,
        what: Delivery,
    ) -> Result<(), StoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(StoreError::new)?;
        {
            // On the legacy wire the flush is the read (see `Delivery`),
            // so `read_at` is stamped in the same statement rather than
            // left for a `msg_read` that wire can never send.
            let sql = match what {
                Delivery::Delivered => {
                    "UPDATE message SET delivered_at = COALESCE(delivered_at, ?1)
                      WHERE id = ?2 AND delivered_at IS NULL"
                }
                Delivery::Read => {
                    "UPDATE message
                        SET delivered_at = COALESCE(delivered_at, ?1),
                            read_at = COALESCE(read_at, ?1)
                      WHERE id = ?2 AND (delivered_at IS NULL OR read_at IS NULL)"
                }
            };
            let mut stmt = tx.prepare_cached(sql).map_err(StoreError::new)?;
            for id in ids {
                stmt.execute(params![unix(at), clamp_id(*id)])
                    .map_err(StoreError::new)?;
            }
        }
        tx.commit().map_err(StoreError::new)
    }

    fn mark_read(&self, to: &Mailbox, up_to: Cursor, at: SystemTime) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        // COALESCE on delivered_at: a message read straight out of `list`
        // was never flushed, and stamping it here is what keeps `pending`
        // from handing it over a second time.
        let sql = format!(
            "UPDATE message
                SET read_at = ?2, delivered_at = COALESCE(delivered_at, ?2)
              WHERE {} AND {MAIL_ONLY} AND {LIVE} AND seq <= ?3 AND read_at IS NULL",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        stmt.execute(params![bind(to), unix(at), clamp_id(up_to)])
            .map_err(StoreError::new)
    }

    fn list(
        &self,
        to: &Mailbox,
        before: Option<Cursor>,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        // `seq IS NOT NULL` is what lets the `message_seq_*` index serve
        // the first page, whose bound is the OR's other half.
        let sql = format!(
            "SELECT {COLUMNS} FROM message
             WHERE {} AND {MAIL_ONLY} AND {LIVE} AND seq IS NOT NULL
               AND (?2 IS NULL OR seq < ?2)
             ORDER BY seq DESC LIMIT ?3",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let before = before.map(clamp_id);
        let rows = stmt
            .query_map(params![bind(to), before, limit as i64], row)
            .map_err(StoreError::new)?;
        collect(rows)
    }

    fn counts(&self, to: &Mailbox) -> Result<InboxCounts, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT COUNT(*), COALESCE(SUM(read_at IS NULL), 0)
               FROM message WHERE {} AND {MAIL_ONLY} AND {LIVE}",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let got = stmt
            .query_row(params![bind(to)], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .optional()
            .map_err(StoreError::new)?;
        let (total, unread) = got.unwrap_or((0, 0));
        Ok(InboxCounts {
            unread: unread as usize,
            total: total as usize,
        })
    }

    fn last_cursor(&self, of: &Mailbox) -> Result<Cursor, StoreError> {
        let conn = self.conn.lock().unwrap();
        let last: Option<i64> = conn
            .query_row(
                "SELECT last FROM mailbox_seq WHERE mailbox = ?1",
                params![bind(of)],
                |r| r.get(0),
            )
            .optional()
            .map_err(StoreError::new)?;
        Ok(last.unwrap_or(0) as Cursor)
    }

    fn unlinked(&self, login: &str, fingerprint: &[u8; 32]) -> Result<(), StoreError> {
        unlinked_in(&self.conn.lock().unwrap(), login, fingerprint)
    }

    fn claimable(&self, login: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM mailbox_seq WHERE mailbox = ?1)
                 OR EXISTS (SELECT 1 FROM message WHERE recipient = ?1 AND recipient_fp IS NULL)
                 OR EXISTS (SELECT 1 FROM message WHERE sender = ?1 AND sender_fp IS NULL)
                 OR EXISTS (SELECT 1 FROM message_stub WHERE recipient = ?1 AND recipient_fp IS NULL)
                 OR EXISTS (SELECT 1 FROM message_stub WHERE sender = ?1 AND sender_fp IS NULL)
                 OR EXISTS (SELECT 1 FROM message_reaction WHERE reactor = ?2)",
            params![login, reactor_key(&Mailbox::login(login))],
            |r| r.get(0),
        )
        .map_err(StoreError::new)
    }

    fn claim(&self, login: &str, fingerprint: &[u8; 32]) -> Result<usize, StoreError> {
        self.with_tx(|tx| claim_in(tx, login, fingerprint))
    }

    fn rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError> {
        self.with_tx(|tx| rotate_in(tx, from, to))
    }

    fn purge(&self, of: &Mailbox) -> Result<usize, StoreError> {
        self.with_tx(|tx| purge_in(tx, of))
    }

    fn purge_count(&self, of: &Mailbox) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT COUNT(*) FROM message WHERE ({}) OR ({})",
            mailbox_sql(of, "recipient", 1),
            mailbox_sql(of, "sender", 1),
        );
        conn.query_row(&sql, params![bind(of)], |r| r.get::<_, i64>(0))
            .map(|n| n as usize)
            .map_err(StoreError::new)
    }

    fn prune(
        &self,
        now: SystemTime,
        unread: Duration,
        read: Duration,
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let (read, unread) = (cutoff(now, read), cutoff(now, unread));
        // Before the delete, so the trigger leaves the stub's reactions.
        tx.execute(
            &format!(
                "INSERT OR IGNORE INTO message_stub ({STUB_COLUMNS})
                 SELECT {STUB_COLUMNS} FROM message
                  WHERE read_at IS NOT NULL AND read_at < ?1 AND sent_at >= ?2
                    AND kind = 0 AND friendship IS NULL"
            ),
            params![read, unread],
        )
        .map_err(StoreError::new)?;
        let gone = tx
            .execute(
                "DELETE FROM message
                  WHERE (read_at IS NOT NULL AND read_at < ?1)
                     OR (read_at IS NULL AND sent_at < ?2)",
                params![read, unread],
            )
            .map_err(StoreError::new)?;
        tx.execute(
            "DELETE FROM message_stub WHERE sent_at < ?1",
            params![unread],
        )
        .map_err(StoreError::new)?;
        // A read row kept past the window answers a retry as the unread
        // one deleted above does.
        tx.execute(CLEAR_LATE_GUIDS, params![unread])
            .map_err(StoreError::new)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(gone)
    }

    fn requests(
        &self,
        to: &Mailbox,
        since: SystemTime,
        limit: usize,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {COLUMNS} FROM message
             WHERE {} AND {MAIL_ONLY} AND friendship = 0 AND sent_at >= ?3
             ORDER BY id LIMIT ?2",
            mailbox_sql(to, "recipient", 1)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(params![bind(to), limit as i64, unix(since)], row)
            .map_err(StoreError::new)?;
        collect(rows)
    }

    fn release_requests(
        &self,
        to: &Mailbox,
        from: &Mailbox,
        on: RelationId,
        since: SystemTime,
    ) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "UPDATE message SET friendship = ?3
              WHERE {} AND {} AND friendship = 0 AND sent_at >= ?4",
            mailbox_sql(to, "recipient", 1),
            mailbox_sql(from, "sender", 2)
        );
        conn.execute(
            &sql,
            params![
                bind(to),
                bind(from),
                SentOn::Relation(on).as_i64(),
                unix(since)
            ],
        )
        .map_err(StoreError::new)
    }

    fn requests_to_mail(
        &self,
        to: &Mailbox,
        from: &Mailbox,
        address: Option<&str>,
        since: SystemTime,
    ) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "UPDATE message SET friendship = NULL, sender_address = NULL
              WHERE {} AND {} AND friendship = 0 AND (?3 IS NULL OR sender_address = ?3)
                AND sent_at >= ?4",
            mailbox_sql(to, "recipient", 1),
            mailbox_sql(from, "sender", 2)
        );
        conn.execute(&sql, params![bind(to), bind(from), address, unix(since)])
            .map_err(StoreError::new)
    }

    fn delete_requests_from(
        &self,
        to: &Mailbox,
        from: &Mailbox,
        address: &str,
    ) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "DELETE FROM message WHERE {} AND {} AND friendship = 0 AND sender_address = ?3",
            mailbox_sql(to, "recipient", 1),
            mailbox_sql(from, "sender", 2)
        );
        conn.execute(&sql, params![bind(to), bind(from), address])
            .map_err(StoreError::new)
    }

    fn delete_requests(&self, to: &Mailbox, from: &Mailbox) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "DELETE FROM message WHERE {} AND {} AND friendship = 0",
            mailbox_sql(to, "recipient", 1),
            mailbox_sql(from, "sender", 2)
        );
        conn.execute(&sql, params![bind(to), bind(from)])
            .map_err(StoreError::new)
    }

    fn message_party(
        &self,
        r: &MessageRef,
        who: &Mailbox,
        open_since: SystemTime,
    ) -> Result<Option<Parties>, StoreError> {
        let conn = self.conn.lock().unwrap();
        Ok((held_in(&conn, &[*r])?.into_iter())
            .find_map(|(_, p, sent_at, row, _)| p.seen_by(who, row, sent_at, open_since)))
    }

    fn react_message(&self, act: &MessageReactAct) -> Result<MessageReacted, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        // Immediate, as `react` is: the first statement is a read.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let seen = (held_in(&tx, &[act.reference])?.into_iter())
            .find_map(|(_, p, sent_at, row, _)| p.seen_by(act.who, row, sent_at, act.open_since));
        if seen.is_none() {
            return Ok(MessageReacted::Dropped);
        }
        let (r, key, reactor) = (&act.reference[..], act.key.pack(), reactor_key(act.who));
        let (keys, keyed, yours, held): (i64, i64, i64, i64) = tx
            .query_row(
                "SELECT COUNT(DISTINCT key), COUNT(*) FILTER (WHERE key = ?2),
                        COUNT(*) FILTER (WHERE reactor = ?3),
                        COUNT(*) FILTER (WHERE key = ?2 AND reactor = ?3)
                   FROM message_reaction WHERE ref = ?1",
                params![r, key, reactor],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?)),
            )
            .map_err(StoreError::new)?;
        if act.add == (held > 0) {
            return Ok(MessageReacted::Held);
        }
        let full =
            (keyed == 0 && keys as usize >= act.max_keys) || yours as usize >= act.max_per_user;
        if act.add && full {
            return Ok(MessageReacted::Dropped);
        }
        let write = match act.add {
            true => tx.execute(
                "INSERT INTO message_reaction (ref, key, reactor, nick, at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                params![r, key, reactor, act.nick, unix(act.at)],
            ),
            false => tx.execute(
                "DELETE FROM message_reaction WHERE ref = ?1 AND key = ?2 AND reactor = ?3",
                params![r, key, reactor],
            ),
        };
        write.map_err(StoreError::new)?;
        let state = (states_in(&tx, &[act.reference])?.pop())
            .ok_or_else(|| StoreError::new("a party's message went in its own reaction"))?;
        tx.commit().map_err(StoreError::new)?;
        Ok(MessageReacted::Applied(Box::new(state)))
    }

    fn message_reactions(
        &self,
        refs: &[MessageRef],
        reader: &Mailbox,
        open_since: SystemTime,
        key: Option<&ReactionKey>,
    ) -> Result<HashMap<MessageRef, (Reactions, Vec<String>)>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let seen: Vec<MessageRef> = (held_in(&conn, refs)?.into_iter())
            .filter_map(|(r, p, sent_at, row, _)| {
                p.seen_by(reader, row, sent_at, open_since).map(|_| r)
            })
            .collect();
        let on = reactions_on(&conn, &seen)?;
        let mine = reactor_key(reader);
        let mut out = HashMap::new();
        for r in seen {
            let shown = summarize(rows_of(&on, r), Some(&mine));
            if shown.keys.is_empty() {
                continue;
            }
            let holders = match key {
                None => Vec::new(),
                Some(key) => conn
                    .prepare_cached(
                        "SELECT nick FROM message_reaction WHERE ref = ?1 AND key = ?2
                          ORDER BY at DESC, id DESC LIMIT ?3",
                    )
                    .and_then(|mut stmt| {
                        let limit = REACTORS_SHOWN as i64;
                        stmt.query_map(params![&r[..], key.pack(), limit], |x| x.get(0))?
                            .collect()
                    })
                    .map_err(StoreError::new)?,
            };
            out.insert(r, (shown, holders));
        }
        Ok(out)
    }

    fn message_reaction_states(
        &self,
        refs: &[MessageRef],
    ) -> Result<Vec<MessageState>, StoreError> {
        states_in(&self.conn.lock().unwrap(), refs)
    }

    fn forget_message_reactions(
        &self,
        who: &Mailbox,
        since: SystemTime,
    ) -> Result<Vec<MessageRef>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let (reactor, since) = (reactor_key(who), unix(since));
        let lost: Vec<Vec<u8>> = tx
            .prepare(
                "SELECT DISTINCT ref FROM message_reaction WHERE reactor = ?1 AND at >= ?2
                  ORDER BY ref",
            )
            .and_then(|mut stmt| {
                stmt.query_map(params![reactor, since], |r| r.get(0))?
                    .collect()
            })
            .map_err(StoreError::new)?;
        tx.execute(
            "DELETE FROM message_reaction WHERE reactor = ?1 AND at >= ?2",
            params![reactor, since],
        )
        .map_err(StoreError::new)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(refs_from(lost))
    }

    fn rekey_message_reactions(
        &self,
        from: &Mailbox,
        to: &Mailbox,
    ) -> Result<Vec<MessageRef>, StoreError> {
        if reactor_key(from) == reactor_key(to) {
            return Ok(Vec::new());
        }
        self.with_tx(|tx| rekey_message_reactions_in(tx, from, to))
    }

    fn restamp(&self, merged: &[(RelationId, RelationId)]) -> Result<usize, StoreError> {
        if merged.is_empty() {
            return Ok(0);
        }
        self.with_tx(|tx| restamp_in(tx, merged))
    }

    fn sent_since(&self, from: &Mailbox, since: SystemTime) -> Result<Sent, StoreError> {
        let conn = self.conn.lock().unwrap();
        // `message_sent_fp` or `message_sent_login`, by which shape of
        // key the sender has: a range on `sent_at`, so what is read is
        // the window's rows and not the sender's whole retention.
        let sql = format!(
            "SELECT COUNT(*), IFNULL(SUM(length(CAST(body AS BLOB))), 0) FROM message
              WHERE {} AND {MAIL_ONLY} AND sent_at >= ?2 AND requested = 0",
            mailbox_sql(from, "sender", 1)
        );
        let (messages, bytes): (i64, i64) = conn
            .prepare_cached(&sql)
            .and_then(|mut stmt| {
                stmt.query_row(params![bind(from), unix(since)], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
            })
            .map_err(StoreError::new)?;
        Ok(Sent {
            messages: messages.max(0) as usize,
            bytes: bytes.max(0) as u64,
        })
    }
}

/// `find_guid` against whatever connection the caller holds — `push` runs
/// it inside its own transaction, so it cannot go back through the
/// non-reentrant connection mutex.
fn find_guid_in(
    conn: &Connection,
    to: &Mailbox,
    from: Option<&Mailbox>,
    guid: &MessageGuid,
) -> Result<Option<Found>, StoreError> {
    // A sender with no mailbox at all is its own scope, and `Mailbox`
    // cannot describe it — a mailbox always has a login. So that case
    // gets its own clause rather than an empty string standing in for
    // NULL, which would match nothing and silently duplicate.
    let sender_clause = match from {
        Some(m) => mailbox_sql(m, "sender", 3),
        // The `sender IS NULL` clause takes no bind, so the parameter
        // list is a bind shorter in that branch.
        None => "sender IS NULL AND sender_fp IS NULL".to_string(),
    };
    let mut binds = vec![guid.as_str().to_string(), bind(to)];
    binds.extend(from.map(bind));
    find_in(
        conn,
        &format!(
            "guid = ?1 AND {} AND {sender_clause}",
            mailbox_sql(to, "recipient", 2)
        ),
        &binds,
    )
}

/// The row `filter` names, or else its stub.
fn find_in(conn: &Connection, filter: &str, binds: &[String]) -> Result<Option<Found>, StoreError> {
    let binds = || rusqlite::params_from_iter(binds);
    let sql = format!("SELECT {COLUMNS} FROM message WHERE {filter} LIMIT 1");
    if let Some(m) = conn
        .query_row(&sql, binds(), row)
        .optional()
        .map_err(StoreError::new)?
    {
        return m.map(|m| Some(Found::Row(Box::new(m))));
    }
    let sql = format!("SELECT {STUB_COLUMNS} FROM message_stub WHERE {filter} LIMIT 1");
    conn.query_row(&sql, binds(), stub)
        .optional()
        .map_err(StoreError::new)?
        .transpose()
        .map(|s| s.map(|s| Found::Stub(Box::new(s))))
}

/// A `MessageId` as SQLite can hold it. Ids are `u64` in the domain and
/// `INTEGER PRIMARY KEY` here, so anything past `i64::MAX` is not an id
/// this store ever issued — clamping makes `msg_read {up_to: 2^63}` mean
/// "everything", which is what the in-memory store already does with it.
fn clamp_id(id: MessageId) -> i64 {
    id.min(i64::MAX as u64) as i64
}

const HISTORY_COLUMNS: &str = "id, channel, nick, login, login_fp, icon, flags, body, at, \
                               media_id, media_type, media_w, media_h, media_bytes, signed, \
                               home_key, home_name, home_tag, home_tagged, re, emoji, proved_fp";

fn history_row(r: &Row<'_>) -> rusqlite::Result<Result<LogLine, StoreError>> {
    let id: i64 = r.get(0)?;
    let channel: i64 = r.get(1)?;
    let nick: String = r.get(2)?;
    let login: Option<String> = r.get(3)?;
    let login_fp: Option<String> = r.get(4)?;
    let icon: i64 = r.get(5)?;
    let flags: i64 = r.get(6)?;
    let body: String = r.get(7)?;
    let at: i64 = r.get(8)?;
    let media = media_columns(r, 9)?;
    let signed: Option<Vec<u8>> = r.get(14)?;
    let home_key: Option<Vec<u8>> = r.get(15)?;
    let home: (Option<String>, Option<String>, Option<bool>) = (r.get(16)?, r.get(17)?, r.get(18)?);
    let home = match home {
        (Some(name), Some(tag), Some(tagged)) => Some(LineHome { name, tag, tagged }),
        _ => None,
    };
    let re: Option<Vec<u8>> = r.get(19)?;
    let emoji: Option<Vec<u8>> = r.get(20)?;
    let proved: Option<String> = r.get(21)?;
    Ok((|| {
        let media = media?;
        Ok(LogLine {
            from_proved: proved.as_deref().map(fp_from_hex).transpose()?,
            id: LineId::try_from(id)
                .map_err(|_| StoreError::new(format!("chat line id {id} is not an id")))?,
            channel: u32::try_from(channel)
                .map_err(|_| StoreError::new(format!("chat channel {channel} is not a u32")))?,
            from_nick: nick,
            from_login: login,
            from_fingerprint: login_fp.as_deref().map(fp_from_hex).transpose()?,
            icon: u16::try_from(icon)
                .map_err(|_| StoreError::new(format!("chat icon {icon} is not a u16")))?,
            text: body,
            flags: LineFlags::from_bits(
                u16::try_from(flags)
                    .map_err(|_| StoreError::new(format!("chat flags {flags} are not a u16")))?,
            ),
            at: from_unix(at),
            media,
            signed,
            home_key: home_key
                .map(|k| k.try_into())
                .transpose()
                .map_err(|_| StoreError::new("a chat line's home key is not 32 bytes"))?,
            home,
            re: unpack_reply(re)?,
            emoji: unpack_emoji(emoji)?,
        })
    })())
}

/// A `re` column as this file wrote it, or the row is refused: these
/// bytes are this file's alone.
fn unpack_reply(re: Option<Vec<u8>>) -> Result<Option<Reply>, StoreError> {
    re.map(|b| Reply::unpack(&b).ok_or_else(|| StoreError::new("a stored reply is not one")))
        .transpose()
}

/// An `emoji` column, as [`unpack_reply`] reads `re`.
fn unpack_emoji(emoji: Option<Vec<u8>>) -> Result<Option<EmojiRefs>, StoreError> {
    emoji
        .map(|b| {
            EmojiRefs::unpack(&b)
                .ok_or_else(|| StoreError::new("stored emoji refs are not ones this file wrote"))
        })
        .transpose()
}

fn collect_history(
    rows: impl Iterator<Item = rusqlite::Result<Result<LogLine, StoreError>>>,
) -> Result<Vec<LogLine>, StoreError> {
    rows.map(|r| r.map_err(StoreError::new).and_then(|inner| inner))
        .collect()
}

impl SqliteStore {
    /// How many reactions `who`'s account holds: what `hxd inbox purge`
    /// would take of them.
    pub fn reactions_held(&self, who: &Mailbox) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM chat_reaction WHERE reactor = ?1",
            params![reactor_key(who)],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n as usize)
        .map_err(StoreError::new)
    }

    /// How many stored messages' reactions `who`'s purge would take:
    /// those on its mail and its stubs, and those it made anywhere.
    pub fn message_reactions_held(&self, who: &Mailbox) -> Result<usize, StoreError> {
        let theirs = format!(
            "({}) OR ({})",
            mailbox_sql(who, "recipient", 1),
            mailbox_sql(who, "sender", 1)
        );
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM message_reaction WHERE reactor = ?2
                    OR ref IN (SELECT ref FROM message WHERE {theirs})
                    OR ref IN (SELECT ref FROM message_stub WHERE {theirs})"
            ),
            params![bind(who), reactor_key(who)],
            |r| r.get::<_, i64>(0),
        )
        .map(|n| n as usize)
        .map_err(StoreError::new)
    }
}

/// One reaction inside `tx`, which the caller commits.
fn react_in(tx: &rusqlite::Transaction, act: &ReactAct) -> Result<Reacted, StoreError> {
    let (line, key, reactor) = (clamp_id(act.line), act.key.pack(), reactor_key(act.who));
    let one = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Result<i64, StoreError> {
        tx.query_row(sql, p, |r| r.get(0)).map_err(StoreError::new)
    };
    let live = one(
        "SELECT COUNT(*) FROM chat_line WHERE id = ?1 AND channel = ?2 AND flags & ?3 = 0",
        params![
            line,
            i64::from(act.channel),
            i64::from(LineFlags::DELETED.bits())
        ],
    )?;
    if live == 0 {
        return Ok(Reacted::NoSuchLine);
    }
    let held = one(
        "SELECT COUNT(*) FROM chat_reaction WHERE line = ?1 AND key = ?2 AND reactor = ?3",
        params![line, key, reactor],
    )? > 0;
    if act.add && !held {
        let keyed = one(
            "SELECT COUNT(*) FROM chat_reaction WHERE line = ?1 AND key = ?2",
            params![line, key],
        )? > 0;
        let keys = one(
            "SELECT COUNT(DISTINCT key) FROM chat_reaction WHERE line = ?1",
            params![line],
        )?;
        if !keyed && keys as usize >= act.max_keys {
            return Ok(Reacted::TooManyKeys);
        }
        let yours = one(
            "SELECT COUNT(*) FROM chat_reaction WHERE line = ?1 AND reactor = ?2",
            params![line, reactor],
        )?;
        if yours as usize >= act.max_per_user {
            return Ok(Reacted::TooManyOfYours);
        }
        tx.execute(
            "INSERT INTO chat_reaction (line, key, reactor, nick, at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            params![line, key, reactor, act.nick, unix(act.at)],
        )
        .map_err(StoreError::new)?;
    } else if !act.add && held {
        tx.execute(
            "DELETE FROM chat_reaction WHERE line = ?1 AND key = ?2 AND reactor = ?3",
            params![line, key, reactor],
        )
        .map_err(StoreError::new)?;
    }
    let count = one(
        "SELECT COUNT(*) FROM chat_reaction WHERE line = ?1 AND key = ?2",
        params![line, key],
    )?;
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    Ok(match act.add == held {
        true => Reacted::Held(count),
        false => Reacted::Count(count),
    })
}

impl ChatLog for SqliteStore {
    /// One transaction: one commit, and one write of each page the lines
    /// touch, where a commit each wrote the table's and its indexes' last
    /// pages again for every line, and with `sync = "full"` synced them.
    fn append_all(&self, lines: &[NewLine]) -> Result<Vec<Appended>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(StoreError::new)?;
        let ids = lines
            .iter()
            .map(|line| insert_line(&tx, line))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(StoreError::new)?;
        Ok(ids)
    }

    fn query(&self, query: &HistoryQuery) -> Result<HistoryPage, StoreError> {
        let query = query.check()?;
        let conn = self.conn.lock().unwrap();
        let take = query.limit.saturating_add(1).min(i64::MAX as usize) as i64;
        let mut lines = if let Some(after) = query.after {
            let sql = if query.before.is_some() {
                format!(
                    "SELECT {HISTORY_COLUMNS} FROM chat_line
                      WHERE channel = ?1 AND id > ?2 AND id < ?3
                      ORDER BY id ASC LIMIT ?4"
                )
            } else {
                format!(
                    "SELECT {HISTORY_COLUMNS} FROM chat_line
                      WHERE channel = ?1 AND id > ?2 ORDER BY id ASC LIMIT ?3"
                )
            };
            let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
            let rows = match query.before {
                Some(before) => stmt
                    .query_map(
                        params![
                            i64::from(query.channel),
                            clamp_id(after),
                            clamp_id(before),
                            take
                        ],
                        history_row,
                    )
                    .map_err(StoreError::new)?,
                None => stmt
                    .query_map(
                        params![i64::from(query.channel), clamp_id(after), take],
                        history_row,
                    )
                    .map_err(StoreError::new)?,
            };
            collect_history(rows)?
        } else {
            let sql = if query.before.is_some() {
                format!(
                    "SELECT {HISTORY_COLUMNS} FROM chat_line
                      WHERE channel = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3"
                )
            } else {
                format!(
                    "SELECT {HISTORY_COLUMNS} FROM chat_line
                      WHERE channel = ?1 ORDER BY id DESC LIMIT ?2"
                )
            };
            let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
            let rows = match query.before {
                Some(before) => stmt
                    .query_map(
                        params![i64::from(query.channel), clamp_id(before), take],
                        history_row,
                    )
                    .map_err(StoreError::new)?,
                None => stmt
                    .query_map(params![i64::from(query.channel), take], history_row)
                    .map_err(StoreError::new)?,
            };
            let mut rows = collect_history(rows)?;
            rows.reverse();
            rows
        };
        let has_more = lines.len() > query.limit;
        if has_more {
            if query.after.is_some() {
                lines.truncate(query.limit);
            } else {
                lines.remove(0);
            }
        }
        Ok(HistoryPage { lines, has_more })
    }

    fn line(&self, id: LineId) -> Result<Option<LogLine>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!("SELECT {HISTORY_COLUMNS} FROM chat_line WHERE id = ?1");
        conn.query_row(&sql, params![clamp_id(id)], history_row)
            .optional()
            .map_err(StoreError::new)?
            .transpose()
    }

    fn lines(&self, channel: u32, ids: &[LineId]) -> Result<Vec<LogLine>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {HISTORY_COLUMNS} FROM chat_line
              WHERE channel = ?1 AND id IN ({}) ORDER BY id ASC",
            vec!["?"; ids.len()].join(", ")
        );
        let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
        let binds = std::iter::once(i64::from(channel)).chain(ids.iter().map(|&id| clamp_id(id)));
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), history_row)
            .map_err(StoreError::new)?;
        collect_history(rows)
    }

    fn lines_by_ghost(
        &self,
        channel: Option<u32>,
        ghost: [u8; 16],
        since: SystemTime,
    ) -> Result<Vec<LogLine>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql = format!(
            "SELECT {HISTORY_COLUMNS} FROM chat_line
              WHERE (?1 IS NULL OR channel = ?1) AND at >= ?2 AND deleted_at IS NULL
                AND ghost = ?3
              ORDER BY id ASC"
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(
                params![channel.map(i64::from), unix(since), &ghost[..]],
                history_row,
            )
            .map_err(StoreError::new)?;
        collect_history(rows)
    }

    fn lines_by(
        &self,
        channel: Option<u32>,
        who: &Mailbox,
        since: SystemTime,
    ) -> Result<Vec<LogLine>, StoreError> {
        let conn = self.conn.lock().unwrap();
        // `chat_line`'s sender columns are `login` and `login_fp`, the
        // pair `mailbox_sql` reads. A guest's line has neither and so
        // matches no mailbox, which is the rule's own answer.
        let sql = format!(
            "SELECT {HISTORY_COLUMNS} FROM chat_line
              WHERE (?1 IS NULL OR channel = ?1) AND at >= ?2 AND deleted_at IS NULL AND {}
              ORDER BY id ASC",
            mailbox_sql(who, "login", 3)
        );
        let mut stmt = conn.prepare_cached(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(
                params![channel.map(i64::from), unix(since), bind(who)],
                history_row,
            )
            .map_err(StoreError::new)?;
        collect_history(rows)
    }

    fn tombstone(&self, id: LineId, by: &str, at: SystemTime) -> Result<bool, StoreError> {
        Ok(!self.tombstone_all(&[id], by, at)?.is_empty())
    }

    /// One transaction for them all: a purge's chunk of lines.
    fn tombstone_all(
        &self,
        ids: &[LineId],
        by: &str,
        at: SystemTime,
    ) -> Result<Vec<LineId>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction().map_err(StoreError::new)?;
        let mut gone = Vec::with_capacity(ids.len());
        for &id in ids {
            // A second redaction of the same line keeps the first one's who
            // and when: the record of a removal is of the removal.
            let changed = tx
                .execute(
                    "UPDATE chat_line
                        SET nick = '', body = '', signed = NULL, signed_content = NULL,
                            home_name = NULL, home_tag = NULL, home_tagged = NULL, re = NULL,
                            emoji = NULL,
                            flags = flags | ?1,
                            deleted_at = IFNULL(deleted_at, ?2),
                            deleted_by = IFNULL(deleted_by, ?3)
                      WHERE id = ?4",
                    params![
                        i64::from(LineFlags::DELETED.bits()),
                        unix(at),
                        by,
                        clamp_id(id)
                    ],
                )
                .map_err(StoreError::new)?;
            tx.execute(
                "DELETE FROM chat_reaction WHERE line = ?1",
                params![clamp_id(id)],
            )
            .map_err(StoreError::new)?;
            if changed != 0 {
                gone.push(id);
            }
        }
        tx.commit().map_err(StoreError::new)?;
        Ok(gone)
    }

    fn prune(&self, keep: &Retention, now: SystemTime) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        // Immediate, since with no age to prune by the first statement is
        // a read, and SQLite will not upgrade a read to a write once the
        // connection beside has committed since: it answers busy at once,
        // however long the busy timeout.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let mut gone = 0;
        // By age: a channel with a rule of its own by that rule, and every
        // other in one statement, since `at` is indexed.
        for &(channel, _, age) in &keep.channels {
            if let Some(age) = age {
                gone += tx
                    .execute(
                        "DELETE FROM chat_line WHERE channel = ?1 AND at < ?2",
                        params![i64::from(channel), cutoff(now, age)],
                    )
                    .map_err(StoreError::new)?;
            }
        }
        if let Some(age) = keep.max_age {
            let own: Vec<String> = keep.channels.iter().map(|c| c.0.to_string()).collect();
            gone += tx
                .execute(
                    &format!(
                        "DELETE FROM chat_line WHERE at < ?1 AND channel NOT IN ({})",
                        own.join(",")
                    ),
                    params![cutoff(now, age)],
                )
                .map_err(StoreError::new)?;
        }
        // By count, a channel at a time.
        let channels: Vec<i64> = tx
            .prepare("SELECT DISTINCT channel FROM chat_line")
            .and_then(|mut stmt| stmt.query_map([], |r| r.get(0))?.collect())
            .map_err(StoreError::new)?;
        for channel in channels {
            let max = u32::try_from(channel).map_or(0, |c| keep.of(c).0);
            if max == 0 {
                continue;
            }
            gone += tx
                .execute(
                    "DELETE FROM chat_line WHERE channel = ?1 AND id < (
                       SELECT id FROM chat_line WHERE channel = ?1
                        ORDER BY id DESC LIMIT 1 OFFSET ?2
                     )",
                    params![channel, (max - 1).min(i64::MAX as usize) as i64],
                )
                .map_err(StoreError::new)?;
        }
        tx.commit().map_err(StoreError::new)?;
        Ok(gone)
    }

    fn channels(&self) -> Result<Vec<(u32, LineId)>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT channel, MAX(id) FROM chat_line GROUP BY channel ORDER BY channel")
            .map_err(StoreError::new)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(StoreError::new)?;
        rows.map(|row| {
            let (channel, id) = row.map_err(StoreError::new)?;
            Ok((
                u32::try_from(channel)
                    .map_err(|_| StoreError::new(format!("chat channel {channel} is not a u32")))?,
                LineId::try_from(id)
                    .map_err(|_| StoreError::new(format!("chat line id {id} is not an id")))?,
            ))
        })
        .collect()
    }

    fn delete_channel(&self, channel: u32) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM chat_line WHERE channel = ?1",
            params![i64::from(channel)],
        )
        .map_err(StoreError::new)
    }

    fn room_marks(&self) -> Result<HashMap<u32, bool>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare_cached("SELECT room, signed FROM room_mark")
            .map_err(StoreError::new)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)))
            .map_err(StoreError::new)?;
        rows.map(|row| {
            let (room, signed) = row.map_err(StoreError::new)?;
            let room = u32::try_from(room).map_err(|_| StoreError::new("room id is not a u32"))?;
            Ok((room, signed))
        })
        .collect()
    }

    fn set_room_mark(&self, room: u32, signed: bool) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO room_mark (room, signed) VALUES (?1, ?2)
             ON CONFLICT (room) DO UPDATE SET signed = excluded.signed",
            params![i64::from(room), signed],
        )
        .map_err(StoreError::new)?;
        Ok(())
    }

    fn holds_unsigned(&self, channel: u32) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM chat_line
                             WHERE channel = ?1 AND signed IS NULL AND flags & ?2 = 0)",
            params![i64::from(channel), i64::from(LineFlags::DELETED.bits())],
            |r| r.get(0),
        )
        .map_err(StoreError::new)
    }

    fn restore_signed(&self, id: LineId, form: &[u8]) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE chat_line SET signed = ?2 WHERE id = ?1 AND signed IS NOT NULL",
            params![clamp_id(id), form],
        )
        .map_err(StoreError::new)?;
        Ok(())
    }

    fn holds_home_key(&self, key: &[u8; 32]) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM chat_line WHERE home_key = ?1)",
            params![&key[..]],
            |r| r.get(0),
        )
        .map_err(StoreError::new)
    }

    fn react(&self, act: &ReactAct) -> Result<Reacted, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        // Immediate, as `prune` is: the first statement is a read.
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let reacted = react_in(&tx, act)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(reacted)
    }

    /// One transaction for them all: the desk's run of reactions
    /// committed together.
    fn react_all(&self, acts: &[ReactAct]) -> Result<Vec<Reacted>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let reacted = (acts.iter())
            .map(|act| react_in(&tx, act))
            .collect::<Result<Vec<_>, _>>()?;
        tx.commit().map_err(StoreError::new)?;
        Ok(reacted)
    }

    /// Two queries for a page, whatever its length: every line's keys
    /// and counts, and the reader's own.
    fn reactions(
        &self,
        ids: &[LineId],
        reader: Option<&hxd_core::inbox::Mailbox>,
    ) -> Result<HashMap<LineId, Reactions>, StoreError> {
        let mut out: HashMap<LineId, Reactions> = HashMap::new();
        if ids.is_empty() {
            return Ok(out);
        }
        let conn = self.conn.lock().unwrap();
        let marks = vec!["?"; ids.len()].join(", ");
        let binds = || ids.iter().map(|&id| clamp_id(id));
        let sql = format!(
            "SELECT line, key, COUNT(*) FROM chat_reaction WHERE line IN ({marks})
              GROUP BY line, key ORDER BY line, MIN(id)"
        );
        let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds()), |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(StoreError::new)?;
        for row in rows {
            let (line, key, count) = row.map_err(StoreError::new)?;
            if let (Ok(line), Some(key)) = (LineId::try_from(line), ReactionKey::unpack(&key)) {
                let count = u32::try_from(count).unwrap_or(u32::MAX);
                out.entry(line).or_default().keys.push((key, count));
            }
        }
        let Some(reader) = reader.filter(|_| !out.is_empty()) else {
            return Ok(out);
        };
        let sql =
            format!("SELECT line, key FROM chat_reaction WHERE line IN ({marks}) AND reactor = ?");
        let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
        let reactor = rusqlite::types::Value::Text(reactor_key(reader));
        let binds = binds()
            .map(rusqlite::types::Value::Integer)
            .chain(std::iter::once(reactor));
        let rows = stmt
            .query_map(rusqlite::params_from_iter(binds), |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .map_err(StoreError::new)?;
        for row in rows {
            let (line, key) = row.map_err(StoreError::new)?;
            let (Ok(line), Some(key)) = (LineId::try_from(line), ReactionKey::unpack(&key)) else {
                continue;
            };
            if let Some(shown) = out.get_mut(&line) {
                if let Some(i) = shown.keys.iter().position(|(k, _)| *k == key) {
                    shown.mine.extend(u8::try_from(i).ok());
                }
            }
        }
        for shown in out.values_mut() {
            shown.mine.sort_unstable();
        }
        Ok(out)
    }

    fn forget_reactions(
        &self,
        who: &hxd_core::inbox::Mailbox,
        since: SystemTime,
    ) -> Result<Vec<LineId>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let reactor = reactor_key(who);
        let lines: Vec<i64> = tx
            .prepare(
                "SELECT DISTINCT line FROM chat_reaction WHERE reactor = ?1 AND at >= ?2
                  ORDER BY line",
            )
            .and_then(|mut stmt| {
                stmt.query_map(params![reactor, unix(since)], |r| r.get(0))?
                    .collect()
            })
            .map_err(StoreError::new)?;
        tx.execute(
            "DELETE FROM chat_reaction WHERE reactor = ?1 AND at >= ?2",
            params![reactor, unix(since)],
        )
        .map_err(StoreError::new)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(lines
            .into_iter()
            .filter_map(|l| LineId::try_from(l).ok())
            .collect())
    }

    fn reactors_on(
        &self,
        ids: &[LineId],
    ) -> Result<Vec<(LineId, String, ReactionKey)>, StoreError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.conn.lock().unwrap();
        let marks = vec!["?"; ids.len()].join(", ");
        let sql = format!("SELECT line, reactor, key FROM chat_reaction WHERE line IN ({marks})");
        let mut stmt = conn.prepare(&sql).map_err(StoreError::new)?;
        let rows = stmt
            .query_map(
                rusqlite::params_from_iter(ids.iter().map(|&id| clamp_id(id))),
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .map_err(StoreError::new)?;
        let mut out = Vec::new();
        for row in rows {
            let (line, reactor, key) = row.map_err(StoreError::new)?;
            if let (Ok(line), Some(key)) = (LineId::try_from(line), ReactionKey::unpack(&key)) {
                out.push((line, reactor, key));
            }
        }
        Ok(out)
    }

    fn reactors(
        &self,
        line: LineId,
        key: &ReactionKey,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.prepare(
            "SELECT nick FROM chat_reaction WHERE line = ?1 AND key = ?2
              ORDER BY at DESC, id DESC LIMIT ?3",
        )
        .and_then(|mut stmt| {
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            stmt.query_map(params![clamp_id(line), key.pack(), limit], |r| r.get(0))?
                .collect()
        })
        .map_err(StoreError::new)
    }

    fn clear_reactions(&self, channel: u32, line: LineId) -> Result<Option<usize>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(StoreError::new)?;
        let line = clamp_id(line);
        let live: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM chat_line WHERE id = ?1 AND channel = ?2 AND flags & ?3 = 0",
                params![
                    line,
                    i64::from(channel),
                    i64::from(LineFlags::DELETED.bits())
                ],
                |r| r.get(0),
            )
            .map_err(StoreError::new)?;
        if live == 0 {
            return Ok(None);
        }
        let gone = tx
            .execute("DELETE FROM chat_reaction WHERE line = ?1", params![line])
            .map_err(StoreError::new)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(Some(gone))
    }

    fn rekey_reactions(
        &self,
        from: &hxd_core::inbox::Mailbox,
        to: &hxd_core::inbox::Mailbox,
    ) -> Result<Vec<LineId>, StoreError> {
        self.with_tx(|tx| rekey_reactions_in(tx, from, to))
    }

    fn find_guid(
        &self,
        channel: u32,
        sender: &str,
        guid: &MessageGuid,
    ) -> Result<Option<LineId>, StoreError> {
        find_line_guid(&self.conn.lock().unwrap(), channel, sender, guid)
    }

    fn find_signed(
        &self,
        signer: &[u8; 32],
        guid: &MessageGuid,
    ) -> Result<Option<SignedAt>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let found = conn
            .prepare_cached(
                "SELECT channel, id, signed_content FROM chat_line
                  WHERE login_fp = ?1 AND guid = ?2 AND signed_content IS NOT NULL",
            )
            .and_then(|mut stmt| {
                stmt.query_row(params![fp_hex(signer), guid.as_str()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .optional()
            })
            .map_err(StoreError::new)?;
        found
            .map(|(channel, id, content)| {
                Ok(SignedAt {
                    channel: u32::try_from(channel)
                        .map_err(|_| StoreError::new("chat channel is not a u32"))?,
                    id: LineId::try_from(id)
                        .map_err(|_| StoreError::new("negative chat line id"))?,
                    content: <[u8; 32]>::try_from(content)
                        .map_err(|_| StoreError::new("a signed line's content is not 32 bytes"))?,
                })
            })
            .transpose()
    }

    fn attach_media(&self, id: LineId, media: &MediaMeta) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "UPDATE chat_line SET media_id = ?1, media_type = ?2,
                                      media_w = ?3, media_h = ?4, media_bytes = ?5
                  WHERE id = ?6",
                params![
                    media.id,
                    media.mime,
                    i64::from(media.width),
                    i64::from(media.height),
                    i64::from(media.bytes),
                    clamp_id(id),
                ],
            )
            .map_err(StoreError::new)?;
        if changed == 0 {
            return Err(StoreError::new("no such chat line"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxd_core::inbox::conformance;
    use hxd_core::relationships::RelationshipStore;

    /// The WAL is folded back into the database by the checkpointer,
    /// never by a commit: what the store writes reaches the main file
    /// with no commit of its own having done it, and the commits never
    /// pay for a checkpoint.
    #[test]
    fn the_wal_is_checkpointed_off_the_stores_connection() {
        use hxd_core::history::{ChatLog, NewLine};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let auto: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auto, 0, "no checkpoint inside a commit");
        let size = || std::fs::metadata(&path).unwrap().len();
        let before = size();
        let text = "x".repeat(1000);
        for _ in 0..500 {
            store
                .append(&NewLine {
                    from_proved: None,
                    home_key: None,
                    home: None,
                    re: None,
                    emoji: None,
                    channel: 0,
                    ghost: None,
                    from_nick: "n".into(),
                    from_login: None,
                    from_fingerprint: None,
                    icon: 0,
                    text: text.clone(),
                    flags: Default::default(),
                    at: SystemTime::now(),
                    guid: None,
                    signed: None,
                })
                .unwrap();
        }
        let deadline = std::time::Instant::now() + 10 * CHECKPOINT_EVERY;
        while size() < before + 400_000 {
            assert!(
                std::time::Instant::now() < deadline,
                "the lines never left the WAL"
            );
            std::thread::sleep(CHECKPOINT_EVERY / 10);
        }
    }

    /// The log is rewound while commits keep coming: a PASSIVE checkpoint
    /// alone never leaves it rewindable under a steady stream of them, and
    /// it grew for as long as the stream lasted.
    ///
    /// Asked of the checkpointer rather than of the log's size: a size
    /// sampled at one moment says nothing of whether a rewind ran just
    /// before it or is about to, and a slow machine, whose commits are
    /// fewer and whose rewinds can be refused and backed off, moved every
    /// moment the test could sample. The stream goes on until the log has
    /// been rewound twice — so the second came while the stream continued
    /// past the first — however long the machine takes to get there.
    ///
    /// Rewinds refused along the way are counted and reported, but not
    /// held to a ratio with the ones that went through: what makes one
    /// busy is the machine's load, the very thing this test was made to
    /// stop depending on. What is asserted of them is what the design
    /// promises whatever the load — each is followed by `REWIND_BACKOFF`
    /// without another, so a checkpointer that stopped backing off, and
    /// so held the write lock over and over, fails here.
    #[test]
    fn the_wal_is_rewound_while_writes_keep_coming() {
        use hxd_core::history::{ChatLog, NewLine};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let rewind = 256;
        // Before the checkpointer starts, so no refusal predates it.
        let started = std::time::Instant::now();
        let store = SqliteStore::open_inner(
            &path,
            Synchronous::Normal,
            false,
            Checkpoints::Own(rewind),
            &[],
            &[],
        )
        .unwrap();
        let text = "x".repeat(64);
        // Long enough for a refused rewind's backoff, and more, on the
        // slowest runner; a healthy one is done in a few seconds.
        let deadline = std::time::Instant::now() + 6 * REWIND_BACKOFF;
        // A commit a millisecond, about what a busy room makes, so every
        // checkpoint has some arriving while it runs.
        while store.rewinds() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "the log was rewound {} times while writes kept coming, and refused {} times",
                store.rewinds(),
                store.rewind_refusals()
            );
            store
                .append(&NewLine {
                    from_proved: None,
                    home_key: None,
                    home: None,
                    re: None,
                    emoji: None,
                    channel: 0,
                    ghost: None,
                    from_nick: "n".into(),
                    from_login: None,
                    from_fingerprint: None,
                    icon: 0,
                    text: text.clone(),
                    flags: Default::default(),
                    at: SystemTime::now(),
                    guid: None,
                    signed: None,
                })
                .unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
        let (rewinds, refusals) = (store.rewinds(), store.rewind_refusals());
        let took = started.elapsed();
        eprintln!("rewound {rewinds} times and refused {refusals} in {took:?}");
        // The first refusal can come at once; each after it only once
        // the backoff since the one before has run out.
        let most = (took.as_secs_f64() / REWIND_BACKOFF.as_secs_f64()).floor() as u64 + 1;
        assert!(
            refusals <= most,
            "{refusals} rewinds refused in {took:?}, more than one per {REWIND_BACKOFF:?} \
             ({rewinds} went through)"
        );
    }

    /// A reader outside the server holding a snapshot keeps the log from
    /// being rewound, and the rewind gives up quickly rather than holding
    /// the write lock for as long as the reader likes: no commit waits
    /// long for it, however long the reader stays.
    ///
    /// Asked of SQLite's busy handler rather than of a commit's time: a
    /// commit held behind a rewind is one that found the write lock taken
    /// and waited for it, while a slow commit on a loaded runner may be
    /// only the scheduler.
    #[test]
    fn a_reader_holding_the_log_never_stalls_a_commit() {
        use hxd_core::history::{ChatLog, NewLine};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let store = SqliteStore::open_inner(
            &path,
            Synchronous::Normal,
            false,
            Checkpoints::Own(32),
            &[],
            &[],
        )
        .unwrap();
        let line = || NewLine {
            from_proved: None,
            home_key: None,
            home: None,
            re: None,
            emoji: None,
            channel: 0,
            ghost: None,
            from_nick: "n".into(),
            from_login: None,
            from_fingerprint: None,
            icon: 0,
            text: "x".repeat(64),
            flags: Default::default(),
            at: SystemTime::now(),
            guid: None,
            signed: None,
        };
        store.append(&line()).unwrap();
        thread_local!(static WAITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });
        fn waited(count: i32) -> bool {
            if count == 0 {
                WAITS.with(|w| w.set(w.get() + 1));
            }
            std::thread::sleep(Duration::from_millis(1));
            count < 5000
        }
        store
            .conn
            .lock()
            .unwrap()
            .busy_handler(Some(waited))
            .unwrap();
        // An operator's shell, say, in the middle of a read.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM chat_line", [], |r| r.get(0))
            .unwrap();
        let until = std::time::Instant::now() + 3 * CHECKPOINT_EVERY;
        while std::time::Instant::now() < until {
            store.append(&line()).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        reader.execute_batch("COMMIT").unwrap();
        let waits = WAITS.with(|w| w.get());
        assert_eq!(waits, 0, "commits waited for a lock {waits} times");
    }

    /// A passive pass that meets another checkpoint in progress did
    /// nothing, and records nothing: no sample, no gauge at zero, no
    /// refusal counted, no backoff.
    #[test]
    fn a_pass_that_meets_another_checkpoint_records_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(x); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        // A reader on the log, which a TRUNCATE must wait out, holding
        // the file's checkpoint lock while it does.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT count(*) FROM t", [], |r| r.get(0))
            .unwrap();
        let other = {
            let path = path.clone();
            std::thread::spawn(move || {
                let conn = Connection::open(&path).unwrap();
                conn.busy_timeout(Duration::from_secs(3)).unwrap();
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
            })
        };
        std::thread::sleep(Duration::from_millis(500));
        let conn = Connection::open(&path).unwrap();
        let mut state = CheckpointState {
            db: "server.db".into(),
            rewind_pages: 0,
            rewind_after: None,
            rewinds: Default::default(),
            refusals: Default::default(),
            owed: Default::default(),
            owed_refused: false,
            before_take: None,
        };
        assert_eq!(checkpoint(&conn, &mut state), Pass::Collided);
        assert_eq!(state.rewind_after, None);
        reader.execute_batch("COMMIT").unwrap();
        other.join().unwrap();
        // With the other checkpoint gone, a pass runs as ever.
        assert_ne!(checkpoint(&conn, &mut state), Pass::Collided);
    }

    /// A rewind asked for after a pass read the request and before it
    /// tried the rewind is still owed when that rewind fails.
    #[test]
    fn a_rewind_asked_for_during_a_failed_one_stays_owed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE t(x); INSERT INTO t VALUES (1);",
            )
            .unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.busy_timeout(REWIND_WAIT).unwrap();
        let owed = Arc::new(AtomicBool::new(false));
        let holding = Arc::new(std::sync::Mutex::new(None));
        let (asked, held) = (owed.clone(), holding.clone());
        let mut state = CheckpointState {
            db: "server.db".into(),
            rewind_pages: 0,
            rewind_after: None,
            rewinds: Default::default(),
            refusals: Default::default(),
            owed: owed.clone(),
            owed_refused: false,
            before_take: Some(Box::new(move || {
                asked.store(true, Ordering::SeqCst);
                // Another writer holding the file fails the rewind.
                let other = Connection::open(&path).unwrap();
                other.execute_batch("BEGIN IMMEDIATE").unwrap();
                *held.lock().unwrap() = Some(other);
            })),
        };
        assert_eq!(checkpoint(&conn, &mut state), Pass::RewindBusy);
        assert!(owed.load(Ordering::SeqCst), "the request was lost");
        drop(holding);
        drop(writer);
    }

    /// A store opened beside another on its file leaves the checkpoints
    /// to the first, and the two wait for each other's writes as long as
    /// one mutex would have.
    #[test]
    fn a_store_beside_another_leaves_it_the_checkpoints() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let first = SqliteStore::open(&path, Synchronous::Full).unwrap();
        assert!(first.checkpoints());
        let beside = SqliteStore::open_beside(&path, Synchronous::Full, &first).unwrap();
        assert!(!beside.checkpoints());
        assert_eq!(beside.synchronous().unwrap(), Synchronous::Full);
        for store in [&first, &beside] {
            let wait: i64 = store
                .conn
                .lock()
                .unwrap()
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            assert_eq!(wait, SHARED_WRITE_WAIT.as_millis() as i64);
        }
    }

    /// A chat commit on the connection beside waits out a write the
    /// other connection has open, and lands once it commits.
    #[test]
    fn a_write_beside_another_waits_for_it() {
        use hxd_core::history::{ChatLog, HistoryQuery, NewLine};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let first = std::sync::Arc::new(SqliteStore::open(&path, Synchronous::Normal).unwrap());
        let beside = SqliteStore::open_beside(&path, Synchronous::Normal, &first).unwrap();
        let held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let holder = {
            let (first, held) = (first.clone(), held.clone());
            std::thread::spawn(move || {
                let conn = first.conn.lock().unwrap();
                conn.execute_batch("BEGIN IMMEDIATE").unwrap();
                conn.execute(
                    "INSERT INTO chat_line (channel, nick, icon, flags, body, at)
                     VALUES (0, 'first', 0, 0, 'held', 0)",
                    [],
                )
                .unwrap();
                held.wait();
                std::thread::sleep(Duration::from_millis(300));
                conn.execute_batch("COMMIT").unwrap();
            })
        };
        held.wait();
        let line = NewLine {
            from_proved: None,
            home_key: None,
            home: None,
            re: None,
            emoji: None,
            channel: 0,
            ghost: None,
            from_nick: "n".into(),
            from_login: None,
            from_fingerprint: None,
            icon: 0,
            text: "beside".into(),
            flags: Default::default(),
            at: SystemTime::now(),
            guid: None,
            signed: None,
        };
        let began = std::time::Instant::now();
        let ids = beside.append_all(&[line.clone(), line]).unwrap();
        assert!(began.elapsed() >= Duration::from_millis(200));
        holder.join().unwrap();
        let page = first
            .query(&HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 10,
            })
            .unwrap();
        let bodies: Vec<_> = page.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(bodies, ["held", "beside", "beside"]);
        assert_eq!(
            page.lines.last().map(|l| l.id),
            ids.last().map(|done| done.id)
        );
    }

    /// A prune by count alone on the connection beside waits out a write
    /// the other connection has open, rather than failing once it lands.
    #[test]
    fn a_prune_beside_another_waits_for_its_write() {
        use hxd_core::history::{ChatLog, HistoryQuery, Retention};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        let first = std::sync::Arc::new(SqliteStore::open(&path, Synchronous::Normal).unwrap());
        let beside = SqliteStore::open_beside(&path, Synchronous::Normal, &first).unwrap();
        let insert = "INSERT INTO chat_line (channel, nick, icon, flags, body, at)
                      VALUES (0, 'n', 0, 0, 'old', 0)";
        for _ in 0..3 {
            first.conn.lock().unwrap().execute(insert, []).unwrap();
        }
        let held = std::sync::Arc::new(std::sync::Barrier::new(2));
        let holder = {
            let (first, held) = (first.clone(), held.clone());
            std::thread::spawn(move || {
                let conn = first.conn.lock().unwrap();
                conn.execute_batch("BEGIN IMMEDIATE").unwrap();
                conn.execute(insert, []).unwrap();
                held.wait();
                std::thread::sleep(Duration::from_millis(300));
                conn.execute_batch("COMMIT").unwrap();
            })
        };
        held.wait();
        let keep = Retention {
            max_lines: 1,
            max_age: None,
            channels: Vec::new(),
        };
        let began = std::time::Instant::now();
        let gone = ChatLog::prune(&beside, &keep, SystemTime::now()).unwrap();
        // It waited for the held write, so it overlapped it.
        assert!(began.elapsed() >= Duration::from_millis(200));
        holder.join().unwrap();
        assert_eq!(gone, 3);
        let page = first
            .query(&HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(page.lines.len(), 1);
    }

    /// A closed store leaves no WAL behind: the checkpointer's connection
    /// is closed before the store's, which, last to close, removes both
    /// sidecars. Asked of every store, every time, not left to timing.
    #[test]
    fn a_dropped_store_leaves_no_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.db");
        for _ in 0..20 {
            drop(SqliteStore::open(&path, Synchronous::Normal).unwrap());
            assert!(!dir.path().join("server.db-wal").exists());
            assert!(!dir.path().join("server.db-shm").exists());
        }
    }

    #[test]
    fn passes_the_conformance_suite() {
        conformance::run(&|| {
            let store = Arc::new(SqliteStore::in_memory().unwrap());
            conformance::Gated {
                inbox: store.clone(),
                relationships: store,
            }
        });
    }

    /// A purge can hand `message_reaction_states` every message one
    /// account ever reacted to: more refs than SQLite binds to one
    /// statement are read all the same, in the order asked.
    #[test]
    fn message_reaction_states_reads_more_refs_than_one_statement_binds() {
        let s = SqliteStore::in_memory().unwrap();
        let (dave, alice) = (Mailbox::login("dave"), Mailbox::login("alice"));
        let push = || {
            let m = NewMessage {
                sender_proved: None,
                recipient: dave.clone(),
                sender: Some(alice.clone()),
                sender_nick: "alice".into(),
                body: "hi".into(),
                sent_at: UNIX_EPOCH,
                guid: None,
                kind: MessageKind::Message,
                media: None,
                signed: None,
                friendship: None,
                sender_address: None,
                re: None,
                emoji: None,
            };
            match s.push(&m, usize::MAX).unwrap() {
                Pushed::Stored { reference, .. } => reference,
                other => panic!("not stored: {other:?}"),
            }
        };
        let (first, last) = (push(), push());
        let thumbs = ReactionKey::emoji("👍").unwrap();
        s.react_message(&MessageReactAct {
            reference: last,
            who: &alice,
            nick: "alice",
            key: &thumbs,
            add: true,
            at: UNIX_EPOCH,
            open_since: UNIX_EPOCH,
            max_keys: 8,
            max_per_user: 8,
        })
        .unwrap();
        // Past SQLite's default limit of 32766 binds a statement.
        let mut refs: Vec<MessageRef> = (0..40_000u32)
            .map(|n| {
                let mut r = [0xff; 16];
                r[..4].copy_from_slice(&n.to_be_bytes());
                r
            })
            .collect();
        refs.insert(0, last);
        refs.push(first);
        let states = s.message_reaction_states(&refs).unwrap();
        let read: Vec<_> = (states.iter())
            .map(|m| (m.reference, m.keys.clone()))
            .collect();
        assert_eq!(read, [(last, vec![(thumbs, 1)]), (first, vec![])]);
    }

    #[test]
    fn passes_the_relationship_conformance_suite() {
        hxd_core::relationships::conformance::run(&|| Box::new(SqliteStore::in_memory().unwrap()));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn the_moves_say_where_the_rows_are(
            steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..40)
        ) {
            let s = SqliteStore::in_memory().unwrap();
            hxd_core::relationships::conformance::the_moves_say_where_the_rows_are(&s, &steps);
        }
    }

    /// Every row of every table, for a test to tell whether an act
    /// changed any of it.
    fn dump(store: &SqliteStore) -> String {
        let conn = store.conn.lock().unwrap();
        let mut tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        // What the schema keeps of its own, the ids it handed out among
        // it, is part of what a rollback must put back.
        tables.retain(|t| !t.starts_with("sqlite_") || t == "sqlite_sequence");
        let mut out = String::new();
        for t in tables {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {t}")).unwrap();
            let n = stmt.column_count();
            let mut rows: Vec<String> = stmt
                .query_map([], |r| {
                    (0..n)
                        .map(|i| r.get::<_, rusqlite::types::Value>(i))
                        .collect::<Result<Vec<_>, _>>()
                })
                .unwrap()
                .map(|row| format!("{t} {:?}\n", row.unwrap()))
                .collect();
            rows.sort();
            out.extend(rows);
        }
        out
    }

    /// One file holding the accounts and the relationships of a run.
    fn sequence_stores() -> hxd_core::messaging::sequence::Stores {
        sequence_dumped().0
    }

    /// The separate stores, all in one file.
    pub(crate) fn separate() -> hxd_core::outbox::conformance::Stores {
        let s = std::sync::Arc::new(SqliteStore::in_memory().unwrap());
        hxd_core::outbox::conformance::Stores {
            history: (s.clone(), s.clone()),
            news: (s.clone(), s.clone()),
            avatars: (s.clone(), s.clone()),
            push: (s.clone(), s),
        }
    }

    fn sequence_dumped() -> (
        hxd_core::messaging::sequence::Stores,
        hxd_core::messaging::sequence::Dump,
    ) {
        let store = std::sync::Arc::new(SqliteStore::in_memory().unwrap());
        let dumped = store.clone();
        let stores = hxd_core::messaging::sequence::Stores {
            accounts: store.clone(),
            relationships: store.clone(),
            inbox: store,
        };
        (stores, Box::new(move || dump(&dumped)))
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(20))]
        #[test]
        fn is_left_as_it_was_by_a_friendship_step_that_fails(
            steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..9)
        ) {
            hxd_core::messaging::sequence::run_failing_each_call(&sequence_dumped, &steps);
        }
    }

    #[test]
    fn tells_what_each_friendship_act_left_whatever_fails_in_it() {
        for steps in hxd_core::messaging::sequence::FOUND_TELLING {
            hxd_core::messaging::sequence::run_failing_each_call(&sequence_dumped, steps);
        }
    }

    #[test]
    fn is_left_as_it_was_by_an_account_act_that_fails() {
        hxd_core::messaging::sequence::run_account_acts(&sequence_dumped);
    }

    #[test]
    fn keeps_every_fixed_account_scenario() {
        hxd_core::accounts::sequence::run_scenarios(&sequence_dumped);
    }

    #[test]
    fn answers_an_account_made_again_before_its_purges_as_another() {
        use hxd_core::accounts::sequence::{recreated, First};
        for linked in [false, true] {
            for first in [First::Reads, First::Writes] {
                recreated(&sequence_dumped, &separate, linked, first);
            }
        }
    }

    /// Each fixed scenario answered and loaded alike on this store and on
    /// the memory store, step by step.
    #[test]
    fn answers_every_fixed_account_scenario_as_the_memory_store_does() {
        use hxd_core::accounts::sequence::{differential, memory_dumped, SCENARIOS};
        for (_, steps) in SCENARIOS {
            differential(&memory_dumped, &sequence_dumped, steps);
        }
    }

    #[test]
    fn keeps_the_friendship_sequences_found_before() {
        for steps in hxd_core::messaging::sequence::FOUND {
            hxd_core::messaging::sequence::run(&sequence_stores, steps);
        }
    }

    #[test]
    fn keeps_the_crowded_friendship_sequences_found_before() {
        for (crowd, steps) in hxd_core::messaging::sequence::FOUND_CROWDED {
            hxd_core::messaging::sequence::run_crowded(&sequence_stores, steps, *crowd);
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn keeps_every_step_of_a_friendship_whole_on_full_rosters(
            steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..40),
            crowd in 1u32..32,
        ) {
            hxd_core::messaging::sequence::run_crowded(
                &sequence_stores,
                &steps,
                crowd,
            );
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]
        #[test]
        fn keeps_every_step_of_a_friendship_whole(
            steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..40)
        ) {
            hxd_core::messaging::sequence::run(
                &sequence_stores,
                &steps,
            );
        }
    }

    /// An ending that fails at its last write leaves the pair as it was:
    /// no edge active without its evidence, no block beside a friendship.
    #[test]
    fn an_ending_that_fails_part_way_changes_nothing() {
        use hxd_core::relationships::{Ending, Presentation};
        let s = SqliteStore::in_memory().unwrap();
        let (a, b) = (
            Mailbox::identified("a", [1; 32]),
            Mailbox::identified("b", [2; 32]),
        );
        let at = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(100);
        let id = s.befriend(&a, &b, at).unwrap();
        let mine = Presentation {
            presenter: [1; 32],
            other: [2; 32],
            names: [[1; 32], [2; 32]],
            pair: [3; 32],
            hash: [4; 32],
            friendship: Some(vec![4]),
            reset: None,
            device: [5; 32],
            edge: None,
            at,
            taken: at,
        };
        s.present(&mine).unwrap();
        s.conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refused BEFORE INSERT ON request_hold
                 BEGIN SELECT RAISE(ABORT, 'refused'); END",
            )
            .unwrap();
        let end = Ending {
            presentations: vec![[1; 32]],
            block: Some(at),
            friendship: true,
            hold: Some(at),
            ..Ending::default()
        };
        assert!(s.end_friendship(&a, &b, &end).is_err());
        let row = s.relationship(&a, &b, at).unwrap().unwrap();
        assert_eq!((row.friendship, row.blocked_at), (Some(id), None));
        assert_eq!(s.presentation(&[1; 32], &[2; 32]).unwrap(), Some(mine));
    }

    /// The inbox's block list moves into the relationship store: a pair
    /// a merge left blocked twice becomes one row, keeping the older
    /// block, and every block reads as it did.
    #[test]
    fn version_twenty_seven_moves_its_blocks_into_relationships() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let fp = [0x2bu8; 32];
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27,
            ] {
                conn.execute_batch(step).unwrap();
            }
            for (owner, owner_fp, other, at) in [
                ("dave", None, "spammer", 30),
                ("alice", Some(fp_hex(&fp)), "bob", 40),
                ("dave", None, "pest", 20),
                // The same pair under a login the identity was renamed
                // from, as a merge left it before blocks had one row.
                ("alicia", Some(fp_hex(&fp)), "bob", 10),
            ] {
                conn.execute(
                    "INSERT INTO block (owner, owner_fp, other, other_fp, created_at)
                     VALUES (?1, ?2, ?3, NULL, ?4)",
                    params![owner, owner_fp, other, at],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO message (recipient, sender_nick, body, sent_at)
                 VALUES ('dave', 'alice', 'kept', 1)",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 27).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let dave = Mailbox::login("dave");
        let names = |m: Vec<Mailbox>| m.into_iter().map(|m| m.login).collect::<Vec<_>>();
        assert_eq!(
            names(store.blocked(&dave).unwrap()),
            ["pest", "spammer"],
            "oldest block first"
        );
        let alice = Mailbox::identified("alice", fp);
        let row = store
            .relationship(&alice, &Mailbox::login("bob"), SystemTime::now())
            .unwrap()
            .unwrap();
        assert_eq!(
            row.blocked_at,
            Some(from_unix(10)),
            "the earlier of the two"
        );
        assert_eq!(store.blocked(&alice).unwrap().len(), 1, "one row per pair");
        assert!(!store.is_blocked(&Mailbox::login("spammer"), &dave).unwrap());
        assert_eq!(store.pending(&dave, 10).unwrap()[0].friendship, None);
        let conn = Connection::open(&path).unwrap();
        let block: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = 'block')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!block, "the old table is gone");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// Mail of every kind keeps each row as it was, and takes stubs and
    /// reactions from then on.
    #[test]
    fn version_thirty_five_migrates_into_messages_whose_retries_outlive_an_early_prune() {
        use rusqlite::types::Value;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let snapshot = |conn: &Connection| -> Vec<Vec<Value>> {
            let mut rows = Vec::new();
            for table in ["message", "mailbox_seq"] {
                let mut stmt = conn
                    .prepare(&format!("SELECT * FROM {table} ORDER BY 1"))
                    .unwrap();
                let n = stmt.column_count();
                let got = stmt
                    .query_map([], |r| (0..n).map(|i| r.get(i)).collect())
                    .unwrap();
                rows.extend(got.map(Result::unwrap));
            }
            rows
        };
        let before = {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // Read mail, unread mail, a read instant message, a request,
            // and a receipt for the first.
            conn.execute_batch(
                "INSERT INTO message (kind, recipient, sender, sender_nick, body, guid, sent_at,
                                      delivered_at, read_at, friendship, requested, ref, seq)
                 VALUES (0, 'dave', 'alice', 'alice', 'read', '00000001-0000-4000-8000-000000000000', 1, 2, 2, NULL, 0,
                         randomblob(16), 1),
                        (0, 'dave', 'alice', 'alice', 'unread', '00000002-0000-4000-8000-000000000000', 1, NULL, NULL, NULL, 0,
                         randomblob(16), 2),
                        (0, 'dave', 'alice', 'alice', 'instant', '00000003-0000-4000-8000-000000000000', 1, 2, 2, 5, 0,
                         randomblob(16), 3),
                        (0, 'dave', 'alice', 'alice', 'request', '00000004-0000-4000-8000-000000000000', 1, NULL, NULL, 0, 1,
                         randomblob(16), 4),
                        (1, 'alice', 'dave', 'dave', '00000001-0000-4000-8000-000000000000', NULL, 3, NULL, 3, NULL, 0,
                         randomblob(16), NULL);
                 INSERT INTO mailbox_seq (mailbox, last) VALUES ('dave', 4);"
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 35).unwrap();
            snapshot(&conn)
        };
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let refs: Vec<Vec<u8>> = {
            let conn = store.conn.lock().unwrap();
            let after = snapshot(&conn);
            assert_eq!(after.len(), before.len());
            for (row, was) in after.iter().zip(&before) {
                assert_eq!(row[..was.len()], was[..], "every row as it was");
                assert!(
                    row[was.len()..].iter().all(|v| *v == Value::Null),
                    "and nothing in a column added since"
                );
            }
            let objects: Vec<(String, String)> = conn
                .prepare(
                    "SELECT type, name FROM sqlite_master
                      WHERE name LIKE 'message_reaction%' OR name LIKE 'message_stub%'
                         OR name = 'message_guid_age'
                      ORDER BY type, name",
                )
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let named = |kind: &str, names: &[&str]| -> Vec<(String, String)> {
                names
                    .iter()
                    .map(|n| (kind.to_string(), n.to_string()))
                    .collect()
            };
            let mut want = named(
                "index",
                &[
                    "message_guid_age",
                    "message_reaction_by",
                    "message_reaction_one",
                    "message_reaction_who",
                    "message_stub_age",
                    "message_stub_guid",
                    "message_stub_recipient",
                    "message_stub_sender",
                ],
            );
            want.extend(named("table", &["message_reaction", "message_stub"]));
            want.extend(named(
                "trigger",
                &["message_reaction_row_gone", "message_reaction_stub_gone"],
            ));
            assert_eq!(objects, want);
            let plan: String = conn
                .query_row(
                    &format!("EXPLAIN QUERY PLAN {CLEAR_LATE_GUIDS}"),
                    [0],
                    |r| r.get(3),
                )
                .unwrap();
            assert!(plan.contains("message_guid_age"), "{plan}");
            let refs: Vec<Vec<u8>> = conn
                .prepare("SELECT ref FROM message WHERE kind = 0 ORDER BY id")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let react = |r: &Vec<u8>| {
                conn.execute(
                    "INSERT INTO message_reaction (ref, key, reactor, nick, at)
                     VALUES (?1, x'01', 'l:bob', 'bob', 1)",
                    params![r],
                )
            };
            for r in &refs {
                react(r).unwrap();
            }
            assert!(react(&refs[0]).is_err(), "one key a reactor, once");
            refs
        };
        let held = || -> Vec<Vec<u8>> {
            let conn = store.conn.lock().unwrap();
            let mut stmt = conn
                .prepare("SELECT ref FROM message_reaction ORDER BY id")
                .unwrap();
            let got = stmt.query_map([], |r| r.get(0)).unwrap();
            got.map(Result::unwrap).collect()
        };
        let day = Duration::from_secs(86_400);
        let prune = |now: Duration| {
            MessageStore::prune(&store, UNIX_EPOCH + now, day, Duration::from_secs(100)).unwrap()
        };
        let retry = NewMessage {
            sender_proved: None,
            recipient: Mailbox::login("dave"),
            sender: Some(Mailbox::login("alice")),
            sender_nick: "alice".into(),
            body: "read".into(),
            sent_at: UNIX_EPOCH,
            guid: MessageGuid::parse("00000001-0000-4000-8000-000000000000"),
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship: None,
            sender_address: None,
            re: None,
            emoji: None,
        };
        assert_eq!(
            prune(Duration::from_secs(1000)),
            3,
            "read, instant, receipt"
        );
        assert_eq!(
            held(),
            [refs[0].clone(), refs[1].clone(), refs[3].clone()],
            "the stub keeps its message's reactions, and the instant message's go"
        );
        assert_eq!(
            store.push(&retry, 100).unwrap(),
            Pushed::Pruned {
                reference: MessageRef::try_from(refs[0].clone()).unwrap(),
                signed: None,
            }
        );
        assert_eq!(prune(day * 2), 2, "unread, request");
        assert!(held().is_empty(), "the stub's go with it");
        assert!(matches!(
            store.push(&retry, 100).unwrap(),
            Pushed::Stored { .. }
        ));
    }

    #[test]
    fn version_thirty_seven_migrates_into_a_kept_floor_beside_the_lists_held() {
        use hxd_core::identity_records::{KeptEpoch, RecordCache};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO identity_records (identity, registrar, list, fetched, keys)
                 VALUES (x'09', 'hl.example', x'', 1, x'');",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 37).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let held = store.conn.lock().unwrap().query_row(
            "SELECT registrar FROM identity_records WHERE identity = x'09'",
            [],
            |r| r.get::<_, String>(0),
        );
        assert_eq!(held.unwrap(), "hl.example");
        let kept = KeptEpoch {
            epoch: 1,
            time: 10,
            record: vec![1],
        };
        store.keep_epoch(&[9; 32], &kept).unwrap();
        assert_eq!(store.epochs(&[9; 32]).unwrap(), [kept]);
        // What a build of schema 37 refuses as a newer hxd's.
        let version: i64 = store
            .conn
            .lock()
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// A push registration from before devices carried their epoch reads
    /// as epoch 0, so the identity's first reset takes it.
    #[test]
    fn version_thirty_eight_migrates_into_push_rows_a_first_reset_takes() {
        use hxd_core::push::PushStore;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let devid = "ab".repeat(32);
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37, SCHEMA_V38,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute(
                "INSERT INTO push_device (owner, owner_fp, devid, endpoint, p256dh, auth, \
                 registered_at) VALUES ('bob', ?1, ?2, 'https://a.example/1', ?3, ?4, 1)",
                rusqlite::params!["07".repeat(32), devid, [4u8; 65], [9u8; 16]],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 38).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let taken = store.devices_revoke_below(&[7; 32], 1).unwrap();
        assert_eq!(
            taken
                .iter()
                .map(|d| (d.devid.as_str(), d.epoch))
                .collect::<Vec<_>>(),
            [(devid.as_str(), 0)]
        );
    }

    /// Each offer kept apart before moves onto its request where that is
    /// live and delivered, stays an upgrade offer beside a friendship, and
    /// goes otherwise, a crossing pair's each way on its own.
    #[test]
    fn version_forty_carries_offers_where_their_request_or_friendship_stands() {
        use hxd_core::inbox::Mailbox;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let far: i64 = 4_000_000_000;
        let hex = |n: u8| format!("{n:02x}").repeat(32);
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37, SCHEMA_V38, SCHEMA_V39, SCHEMA_V40,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // (owner, other, keyed by fingerprint, friendship, request:
            // (lapses, delivered)), each with an offer from owner to other.
            type Seeded = (u8, u8, bool, Option<i64>, Option<(i64, bool)>);
            let rows: [Seeded; 7] = [
                (1, 2, true, None, Some((far, true))),
                (3, 4, true, Some(1), None),
                (5, 6, true, None, Some((far, false))),
                (9, 10, true, None, Some((far, true))),
                (10, 9, true, None, Some((far, true))),
                (11, 12, false, None, Some((far, true))),
                (13, 14, true, None, Some((5, true))),
            ];
            for (o, t, keyed, friendship, asked) in rows {
                let fps = keyed.then(|| (hex(o), hex(t)));
                conn.execute(
                    "INSERT INTO relationship (owner, owner_fp, other, other_fp, friendship, \
                     pending_at, pending_lapses, pending_delivered) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![
                        format!("m{o}"),
                        fps.as_ref().map(|f| f.0.clone()),
                        format!("m{t}"),
                        fps.as_ref().map(|f| f.1.clone()),
                        friendship,
                        asked.map(|_| 1),
                        asked.map(|a| a.0),
                        asked.map(|a| a.1),
                    ],
                )
                .unwrap();
            }
            for (o, t) in [
                (1, 2),
                (3, 4),
                (5, 6),
                (7, 8),
                (9, 10),
                (10, 9),
                (11, 12),
                (13, 14),
            ] {
                conn.execute(
                    "INSERT INTO friend_offer (owner, other, offer, lapses) VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![hex(o), hex(t), [o, t], far],
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", 40).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let now = SystemTime::now();
        let mb = |n: u8| Mailbox::identified(format!("m{n}"), [n; 32]);
        let carried = |o: u8, t: u8| {
            store
                .relationship(&mb(o), &mb(t), now)
                .unwrap()
                .and_then(|r| r.pending_out)
                .and_then(|p| p.offer)
                .map(|o| o.offer)
        };
        let upgrade = |o: u8, t: u8| {
            store
                .offer(&[o; 32], &[t; 32], now)
                .unwrap()
                .map(|o| o.offer)
        };
        assert_eq!(
            (carried(1, 2), upgrade(1, 2)),
            (Some(vec![1, 2]), None),
            "a live request's"
        );
        assert_eq!(
            (carried(3, 4), upgrade(3, 4)),
            (None, Some(vec![3, 4])),
            "a friendship's"
        );
        assert_eq!((carried(5, 6), upgrade(5, 6)), (None, None), "held");
        assert_eq!(upgrade(7, 8), None, "no request");
        assert_eq!(carried(9, 10), Some(vec![9, 10]), "a crossing, one way");
        assert_eq!(carried(10, 9), Some(vec![10, 9]), "and the other");
        assert!(
            store.offers_from(&[11; 32], now).unwrap().is_empty(),
            "keyed by login"
        );
        // Read raw: a lapsed request reads as gone whatever it holds.
        let lapsed: Option<Vec<u8>> = store
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT pending_offer FROM relationship WHERE owner_fp = ?1",
                rusqlite::params![hex(13)],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(lapsed, None, "a lapsed request's");
    }

    /// A presentation from before `Reset` records were kept is none, and
    /// a migrated file keeps one.
    #[test]
    fn version_forty_migrates_into_presentations_that_keep_a_reset_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37, SCHEMA_V38, SCHEMA_V39, SCHEMA_V40,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute(
                "INSERT INTO friend_presentation (presenter, other, name_mine, name_other, pair, \
                 hash, friendship, device, at, taken) VALUES (?1, ?2, ?3, ?3, ?3, ?3, ?3, ?3, 1, 1)",
                rusqlite::params!["07".repeat(32), "08".repeat(32), [1u8; 32]],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 40).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let p = store.presentation(&[7; 32], &[8; 32]).unwrap().unwrap();
        assert_eq!(p.reset, None);
        let record = hxd_core::relationships::Presentation {
            friendship: None,
            reset: Some(vec![1; 32]),
            ..p
        };
        store.present(&record).unwrap();
        assert_eq!(
            store.presentation(&[7; 32], &[8; 32]).unwrap(),
            Some(record)
        );
    }

    /// A file from before owed work was kept owes none, keeps what it
    /// held, and keeps what is owed from then on across a reopen.
    #[test]
    fn version_forty_one_migrates_into_a_store_that_keeps_owed_work() {
        use hxd_core::relationships::{Cause, Work};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37, SCHEMA_V38, SCHEMA_V39, SCHEMA_V40, SCHEMA_V41,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute(
                "INSERT INTO friend_presentation (presenter, other, name_mine, name_other, pair, \
                 hash, friendship, device, at, taken) VALUES (?1, ?2, ?3, ?3, ?3, ?3, ?3, ?3, 1, 1)",
                rusqlite::params!["07".repeat(32), "08".repeat(32), [1u8; 32]],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 41).unwrap();
        }
        let owing = [
            (Work::Judge([7; 32], [8; 32]), Cause::Always),
            (
                Work::DropOffersBy {
                    under: None,
                    device: [9; 32],
                },
                Cause::OperatorDevice([9; 32]),
            ),
        ];
        let ids = {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            assert!(store.presentation(&[7; 32], &[8; 32]).unwrap().is_some());
            assert_eq!(store.owed().unwrap(), []);
            store.owe(&owing).unwrap()
        };
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let owed: Vec<_> = (store.owed().unwrap().into_iter())
            .map(|o| (o.id, (o.work, o.cause)))
            .collect();
        assert_eq!(
            owed,
            ids.iter().copied().zip(owing.clone()).collect::<Vec<_>>()
        );
        assert_eq!(
            store.owe(&owing).unwrap(),
            ids,
            "the same rows, by the unique key"
        );
    }

    /// A file from before rotations' moves were recorded keeps what it
    /// owed, and records a move from then on, across a reopen.
    #[test]
    fn version_forty_two_migrates_into_a_store_that_records_moves() {
        use hxd_core::relationships::{Cause, Work};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let owing = [(Work::DropPresentationsOf([7; 32]), Cause::Unlinked)];
        let id = {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            let id = store.owe(&owing).unwrap()[0];
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "DROP TABLE friend_moved;
                 DROP TABLE friend_orphaned;
                 ALTER TABLE message DROP COLUMN sender_proved_fp;
                 ALTER TABLE chat_line DROP COLUMN proved_fp;
                 DROP TABLE store_meta;
                 DROP TABLE owed_job;
                 DROP TABLE run_log;
                 DROP TABLE account_access;
                 DROP TABLE account_extra;
                 DROP TABLE account_role;
                 DROP TABLE hope_secret;
                 DROP TABLE device_token;
                 DROP TABLE role_access;
                 DROP TABLE role_extra;
                 DROP TABLE account;
                 DROP TABLE role;
                 DROP TABLE identity_anchor;
                 DROP TABLE identity_rotation_state;
                 PRAGMA user_version = 42;",
            )
            .unwrap();
            id
        };
        {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            assert_eq!(store.owed().unwrap()[0].id, id, "kept what it owed");
            assert_eq!(store.moved(&[7; 32]).unwrap(), [7; 32]);
            RelationshipStore::rotate(&store, &[7; 32], &[8; 32]).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        assert_eq!(store.moved(&[7; 32]).unwrap(), [8; 32], "the move kept");
        let owed = store.owed().unwrap();
        assert_eq!(owed[0].work, Work::DropPresentationsOf([8; 32]));
    }

    /// A file from before orphans were clocked keeps what it owed, and
    /// clocks one, and owes its retire, from then on, across a reopen.
    #[test]
    fn version_forty_three_migrates_into_a_store_that_clocks_orphans() {
        use hxd_core::relationships::{Cause, Part, Report, Work};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let owing = [(Work::DropPresentationsOf([7; 32]), Cause::Unlinked)];
        let id = {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            let id = store.owe(&owing).unwrap()[0];
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "DROP TABLE friend_orphaned;
                 ALTER TABLE message DROP COLUMN sender_proved_fp;
                 ALTER TABLE chat_line DROP COLUMN proved_fp;
                 DROP TABLE store_meta;
                 DROP TABLE owed_job;
                 DROP TABLE run_log;
                 DROP TABLE account_access;
                 DROP TABLE account_extra;
                 DROP TABLE account_role;
                 DROP TABLE hope_secret;
                 DROP TABLE device_token;
                 DROP TABLE role_access;
                 DROP TABLE role_extra;
                 DROP TABLE account;
                 DROP TABLE role;
                 DROP TABLE identity_anchor;
                 DROP TABLE identity_rotation_state;
                 PRAGMA user_version = 43;",
            )
            .unwrap();
            id
        };
        let retire = Work::Retire {
            key: [7; 32],
            by: UNIX_EPOCH + Duration::from_secs(5),
        };
        {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            assert_eq!(store.owed().unwrap()[0].id, id, "kept what it owed");
            let parts = [
                Part::Orphan([7; 32], UNIX_EPOCH + Duration::from_secs(5)),
                Part::Owe(retire.clone(), Cause::Unlinked),
            ];
            store.write(&parts, &Report::none()).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let since = UNIX_EPOCH + Duration::from_secs(5);
        assert_eq!(store.orphaned(&[7; 32]).unwrap(), Some(since), "clocked");
        assert_eq!(store.owed().unwrap()[1].work, retire, "and owed");
    }

    /// Rotations of every state from before one could wait keep their
    /// rows and the one live rotation into a key.
    #[test]
    fn version_forty_nine_migrates_keeping_its_rotations() {
        use hxd_core::account_store::{
            AccountStore, RotationChange, RotationRow, RotationState, StoreTx, TxPart,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let old = SCHEMA_V49
            .split_once("CREATE TABLE identity_rotation_state")
            .unwrap()
            .1;
        {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(&format!(
                "DROP TABLE identity_rotation_state;
                 DROP TABLE device_token;
                 CREATE TABLE identity_rotation_state{old}
                 PRAGMA user_version = 49;"
            ))
            .unwrap();
            for (from, to, state) in [(1u8, 2u8, 0), (3, 4, 1), (5, 2, 2)] {
                conn.execute(
                    "INSERT INTO identity_rotation_state VALUES (?1, ?2, ?3, 7)",
                    params![[from; 32], [to; 32], state],
                )
                .unwrap();
            }
            // As an old file refuses it.
            conn.execute(
                "INSERT INTO identity_rotation_state VALUES (?1, ?2, 3, 7)",
                params![[6u8; 32], [8u8; 32]],
            )
            .unwrap_err();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let row = |to: u8, state| RotationRow {
            successor: [to; 32],
            state,
            accepted_at: 7,
        };
        let mut want = std::collections::BTreeMap::from([
            ([1; 32], row(2, RotationState::Pending)),
            ([3; 32], row(4, RotationState::Moved)),
            ([5; 32], row(2, RotationState::Held)),
        ]);
        assert_eq!(store.load().unwrap().rotations, want);
        let commit = |change| {
            store.commit(&StoreTx {
                expect: vec![],
                parts: vec![TxPart::Rotation(change)],
            })
        };
        let second = RotationChange::Accept {
            from: [6; 32],
            to: [2; 32],
            at: UNIX_EPOCH,
            record: None,
        };
        commit(second).unwrap_err();
        commit(RotationChange::Finishing([1; 32], Some("al".into()))).unwrap();
        want.get_mut(&[1; 32]).unwrap().state = RotationState::Finishing(Some("al".into()));
        assert_eq!(store.load().unwrap().rotations, want);
    }

    #[test]
    fn moves_that_loop_are_refused_rather_than_cut_short() {
        use hxd_core::relationships::{Cause, Work};
        let store = SqliteStore::in_memory().unwrap();
        let (a, b) = (fp_hex(&[1; 32]), fp_hex(&[2; 32]));
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO friend_moved (\"from\", \"to\") VALUES (?1, ?2), (?2, ?1)",
                params![a, b],
            )
            .unwrap();
        assert!(store.moved(&[1; 32]).is_err());
        assert!(store
            .owe(&[(Work::Settle([1; 32]), Cause::Always)])
            .is_err());
    }

    /// A presentation from before its taking time was kept takes the
    /// time it was last presented.
    #[test]
    fn version_thirty_nine_migrates_into_presentations_taken_when_last_presented() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36, SCHEMA_V37, SCHEMA_V38, SCHEMA_V39,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute(
                "INSERT INTO friend_presentation (presenter, other, name_mine, name_other, pair, \
                 hash, friendship, device, at) VALUES (?1, ?2, ?3, ?3, ?3, ?3, ?3, ?3, 1234)",
                rusqlite::params!["07".repeat(32), "08".repeat(32), [1u8; 32]],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 39).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let p = store.presentation(&[7; 32], &[8; 32]).unwrap().unwrap();
        assert_eq!(p.taken, from_unix(1234));
    }

    /// An empty catalog at revision 0, whose ids, kept in the file,
    /// outlive a forget and a reopen; and the refs' columns beside the
    /// lines and the mail already there.
    #[test]
    fn version_thirty_six_migrates_into_a_catalog_that_never_gives_an_id_twice() {
        use hxd_core::emoji::{conformance::image, EmojiStore, NewEmojiName};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34, SCHEMA_V35,
                SCHEMA_V36,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch("INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'hi', 1);")
                .unwrap();
            conn.pragma_update(None, "user_version", 36).unwrap();
        }
        let party = NewEmojiName::parse("party").unwrap();
        let last = {
            let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
            let catalog = store.load().unwrap();
            assert_eq!((catalog.revision, catalog.floor), (0, 0));
            assert!(catalog.entries.is_empty());
            {
                let conn = store.conn.lock().unwrap();
                let line: (String, Option<Vec<u8>>) = conn
                    .query_row("SELECT body, emoji FROM chat_line", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .unwrap();
                assert_eq!(line, ("hi".into(), None));
                conn.prepare("SELECT emoji FROM message").unwrap();
            }
            store.add(&party, &image(1), UNIX_EPOCH, 10).unwrap();
            let id = store.load().unwrap().entries[0].id;
            store.remove(id, UNIX_EPOCH, 0).unwrap();
            assert!(store.load().unwrap().entries.is_empty());
            id
        };
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        store.add(&party, &image(1), UNIX_EPOCH, 10).unwrap();
        let catalog = store.load().unwrap();
        assert!(catalog.entries[0].id > last, "{:?}", catalog.entries[0].id);
        assert_eq!((catalog.revision, catalog.floor), (3, 2));
    }

    #[test]
    fn version_thirty_four_migrates_into_lines_that_take_reactions_and_lose_them() {
        use hxd_core::history::Retention;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33, SCHEMA_V34,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'old', 1);
                 INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'new', 2);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 34).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let bob = Mailbox::login("bob");
        let key = ReactionKey::emoji("👍").unwrap();
        for line in [1, 2] {
            let act = ReactAct {
                channel: 0,
                line,
                who: &bob,
                nick: "bob",
                key: &key,
                add: true,
                at: UNIX_EPOCH,
                max_keys: 20,
                max_per_user: 5,
            };
            assert_eq!(store.react(&act).unwrap(), Reacted::Count(1));
        }
        let keep = Retention {
            max_lines: 1,
            max_age: None,
            channels: Vec::new(),
        };
        assert_eq!(ChatLog::prune(&store, &keep, UNIX_EPOCH).unwrap(), 1);
        let left: Vec<LineId> = store
            .reactions(&[1, 2], None)
            .unwrap()
            .into_keys()
            .collect();
        assert_eq!(left, [2]);
    }

    #[test]
    fn version_thirty_three_migrates_its_lines_and_mail_answering_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32, SCHEMA_V33,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO message (recipient, sender_nick, body, sent_at, ref, seq)
                   VALUES ('dave', 'bob', 'before replies', 1, randomblob(16), 1);
                 INSERT INTO mailbox_seq (mailbox, last) VALUES ('dave', 1);
                 INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'a line', 1);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 33).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let dave = Mailbox::login("dave");
        let mail = store.list(&dave, None, 1).unwrap().remove(0);
        assert_eq!((mail.body.as_str(), mail.re), ("before replies", None));
        let line = store.line(1).unwrap().unwrap();
        assert_eq!((line.text.as_str(), line.re), ("a line", None));
        let re = Reply::Line { room: 0, id: 1 };
        let id = store
            .append(&NewLine {
                from_proved: None,
                channel: 0,
                ghost: None,
                from_nick: "bob".into(),
                from_login: None,
                from_fingerprint: None,
                icon: 0,
                text: "yes".into(),
                flags: LineFlags::default(),
                at: UNIX_EPOCH,
                guid: None,
                signed: None,
                home_key: None,
                home: None,
                re: Some(re.clone()),
                emoji: None,
            })
            .unwrap();
        assert_eq!(store.line(id).unwrap().unwrap().re, Some(re));
    }

    #[test]
    fn version_thirty_two_names_its_mail_by_reference_and_numbers_each_mailbox() {
        use hxd_core::moderation::{ModerationStore, ReportTarget};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let fp = [0x2bu8; 32];
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30, SCHEMA_V31, SCHEMA_V32,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // Interleaved by id, the identified mailbox under two logins
            // (a rename), and a receipt, which is not mail.
            for (kind, to, to_fp, body) in [
                (0, "dave", None, "d1"),
                (0, "alice", Some(fp_hex(&fp)), "a1"),
                (0, "dave", None, "d2"),
                (1, "dave", None, "a receipt"),
                (0, "alicia", Some(fp_hex(&fp)), "a2"),
                (0, "dave", None, "d3"),
                // Reported, and then claimed and rotated (below).
                (0, "erin", Some(fp_hex(&[0xe1; 32])), "e1"),
                (0, "fred", Some(fp_hex(&[0xf2; 32])), "f1"),
            ] {
                conn.execute(
                    "INSERT INTO message (kind, recipient, recipient_fp, sender_nick, body, sent_at)
                     VALUES (?1, ?2, ?3, 'bob', ?4, 1)",
                    params![kind, to, to_fp, body],
                )
                .unwrap();
            }
            // Dave reports his first message; a row id that is alice's;
            // and one whose row is gone. Erin reported hers before she
            // linked an identity, and fred his under the key he has
            // since rotated from: the message's key moved, the report's
            // did not.
            for (reporter, reporter_fp, target) in [
                ("dave", None, 1),
                ("dave", None, 2),
                ("dave", None, 99),
                ("erin", None, 7),
                ("fred", Some(fp_hex(&[0xf1; 32])), 8),
            ] {
                conn.execute(
                    "INSERT INTO report (kind, reporter, reporter_fp, target_msg, reason, at)
                     VALUES (3, ?1, ?2, ?3, 'r', 5)",
                    params![reporter, reporter_fp, target],
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", 32).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let reported: Vec<ReportTarget> = (1..=5)
            .map(|id| ModerationStore::report(&store, id).unwrap().unwrap().target)
            .collect();
        let d1 = store.list(&Mailbox::login("dave"), Some(2), 1).unwrap()[0].reference;
        let only = |of: Mailbox| store.list(&of, None, 1).unwrap()[0].reference;
        let e1 = only(Mailbox::identified("erin", [0xe1; 32]));
        let f1 = only(Mailbox::identified("fred", [0xf2; 32]));
        assert_eq!(
            reported,
            [
                ReportTarget::Msg(Some(d1)),
                ReportTarget::Msg(None),
                ReportTarget::Msg(None),
                ReportTarget::Msg(Some(e1)),
                ReportTarget::Msg(Some(f1)),
            ],
            "a report takes its own message's reference, and no other's"
        );
        let listed = |of: &Mailbox| -> Vec<(Cursor, String)> {
            store
                .list(of, None, 10)
                .unwrap()
                .into_iter()
                .map(|m| (m.cursor, m.body))
                .collect()
        };
        let (dave, alice) = (Mailbox::login("dave"), Mailbox::identified("alice", fp));
        let named = |v: &[(Cursor, &str)]| -> Vec<(Cursor, String)> {
            v.iter().map(|(c, b)| (*c, b.to_string())).collect()
        };
        assert_eq!(
            listed(&dave),
            named(&[(3, "d3"), (2, "d2"), (1, "d1")]),
            "dave's, numbered in the order they came"
        );
        assert_eq!(
            listed(&alice),
            named(&[(2, "a2"), (1, "a1")]),
            "alice's, one mailbox under both logins"
        );
        let conn = Connection::open(&path).unwrap();
        let (refs, distinct, receipts): (i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT ref), SUM(kind = 1 AND seq IS NULL)
                   FROM message WHERE length(ref) = 16",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((refs, distinct), (8, 8), "every row a reference of its own");
        assert_eq!(receipts, 1, "and the receipt no place");
        let next = NewMessage {
            sender_proved: None,
            recipient: dave.clone(),
            sender: None,
            sender_nick: "bob".into(),
            body: "d4".into(),
            sent_at: UNIX_EPOCH + Duration::from_secs(2),
            guid: None,
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship: None,
            sender_address: None,
            re: None,
            emoji: None,
        };
        assert!(
            matches!(
                store.push(&next, 100).unwrap(),
                Pushed::Stored { cursor: 4, .. }
            ),
            "the mailbox counts on from what it had"
        );
    }

    #[test]
    fn a_v30_database_shows_friends_its_stored_text_and_marks_its_requests() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12, SCHEMA_V13, SCHEMA_V14,
                SCHEMA_V15, SCHEMA_V16, SCHEMA_V17, SCHEMA_V18, SCHEMA_V19, SCHEMA_V20, SCHEMA_V21,
                SCHEMA_V22, SCHEMA_V23, SCHEMA_V24, SCHEMA_V25, SCHEMA_V26, SCHEMA_V27, SCHEMA_V28,
                SCHEMA_V29, SCHEMA_V30,
            ] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO messaging_account (owner, status_text) VALUES ('alice', 'here');
                 INSERT INTO message (recipient, sender, sender_nick, body, sent_at, friendship)
                 VALUES ('bob', 'alice', 'alice', 'may I?', 1, 0),
                        ('carol', 'alice', 'alice', 'mail', 1, NULL);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 30).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
        assert_eq!(
            store.account(&alice).unwrap().shown_text.as_deref(),
            Some("here")
        );
        let approval = store.approve(&bob, &alice, from_unix(2)).unwrap();
        assert_eq!(
            store
                .release_requests(&bob, &alice, approval, UNIX_EPOCH)
                .unwrap(),
            1
        );
        assert_eq!(
            store.sent_since(&alice, UNIX_EPOCH).unwrap(),
            Sent {
                messages: 1,
                bytes: 4,
            },
            "the request released is the ledger's to count"
        );
    }

    #[test]
    fn moderation_passes_the_conformance_suite() {
        hxd_core::moderation::conformance::run(&|| Box::new(SqliteStore::in_memory().unwrap()));
    }

    #[test]
    fn a_kind_a_newer_build_recorded_reads_back_beside_the_rest() {
        use hxd_core::moderation::{Act, ActKind, ModerationStore};
        let store = SqliteStore::in_memory().unwrap();
        let act = |kind| Act {
            id: 0,
            kind,
            actor: "carol".into(),
            actor_fp: None,
            line: Some(17),
            media: None,
            article: None,
            report: None,
            room: None,
            login: Some("bob".into()),
            fingerprint: None,
            reason: "spam".into(),
            evidence: None,
            signed: None,
            media_hash: None,
            at: UNIX_EPOCH + Duration::from_secs(100),
        };
        store.record(&act(ActKind::Redact)).unwrap();
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO moderation (kind, actor, target_line, reason, at)
                 VALUES (9999, 'carol', 18, 'later', 200)",
                [],
            )
            .unwrap();
        store.record(&act(ActKind::Purge)).unwrap();
        let kinds: Vec<_> = store
            .acts(None, 10)
            .unwrap()
            .iter()
            .map(|a| a.kind)
            .collect();
        assert_eq!(
            kinds,
            [ActKind::Purge, ActKind::Unknown(9999), ActKind::Redact]
        );
    }

    #[test]
    fn chat_log_passes_the_conformance_suite() {
        hxd_core::history::conformance::run(&|| Box::new(SqliteStore::in_memory().unwrap()));
    }

    #[test]
    fn news_passes_the_conformance_suite() {
        hxd_core::news::conformance::run(&|| Box::new(SqliteStore::in_memory().unwrap()));
    }

    /// A timeline page reads each followed category's nearest threads,
    /// so it costs the same however much older news those categories
    /// hold. Counted in SQLite's own steps rather than timed.
    #[test]
    fn a_timeline_page_costs_the_same_however_deep_the_archive() {
        use hxd_core::news::{NewNode, NewsStore, NodeKind, SubScope, TimelineQuery};
        use std::sync::atomic::{AtomicU64, Ordering};
        let steps = |old: usize| {
            let store = SqliteStore::in_memory().unwrap();
            let bob = Mailbox::login("bob");
            let busy: Vec<_> = (0..2u8)
                .map(|n| {
                    let node = NewNode {
                        parent: None,
                        kind: NodeKind::Category,
                        name: format!("busy {n}"),
                        guid: [n; 16],
                        at: UNIX_EPOCH,
                    };
                    store.create_node(&node, 16).unwrap().id
                })
                .collect();
            for &c in &busy {
                store
                    .subscribe(&bob, SubScope::Category(c), 10, UNIX_EPOCH)
                    .unwrap();
            }
            for n in 0..old + 20 {
                news_post(&store, busy[n % 2], "s", "b", "Alice", Some("alice"));
            }
            let count = Arc::new(AtomicU64::new(0));
            let counter = count.clone();
            store
                .conn
                .lock()
                .unwrap()
                .progress_handler(
                    1,
                    Some(move || {
                        counter.fetch_add(1, Ordering::Relaxed);
                        false
                    }),
                )
                .unwrap();
            let q = TimelineQuery {
                before: None,
                after: None,
                limit: 10,
            };
            assert_eq!(store.timeline(&bob, &q).unwrap().threads.len(), 10);
            count.load(Ordering::Relaxed)
        };
        let (shallow, deep) = (steps(200), steps(2000));
        assert!(
            deep < shallow * 2,
            "{shallow} steps over a shallow archive, {deep} over one ten times as deep"
        );
    }

    #[test]
    fn push_devices_pass_the_conformance_suite() {
        hxd_core::push::conformance::run(&|| Box::new(SqliteStore::in_memory().unwrap()));
    }

    /// A row whose owner is not a fingerprint, as a hand edit leaves,
    /// is passed over: the other identities are still listed.
    #[test]
    fn a_damaged_owner_hides_no_other_identity() {
        use hxd_core::push::PushStore;
        let store = SqliteStore::in_memory().unwrap();
        let devid = "ab".repeat(32);
        for fp in ["07".repeat(32), "zz".repeat(32)] {
            store
                .conn
                .lock()
                .unwrap()
                .execute(
                    "INSERT INTO push_device (owner, owner_fp, devid, endpoint, p256dh, auth, \
                     registered_at) VALUES ('bob', ?1, ?2, 'https://a.example/1', x'00', x'00', 1)",
                    rusqlite::params![fp, devid],
                )
                .unwrap();
        }
        assert_eq!(store.device_identities().unwrap(), [[7; 32]]);
    }

    /// A category and a way to post into it, for the search tests.
    fn news_fixture() -> (SqliteStore, hxd_core::news::NodeId) {
        use hxd_core::news::{NewNode, NewsStore, NodeKind};
        let store = SqliteStore::in_memory().unwrap();
        let cat = store
            .create_node(
                &NewNode {
                    parent: None,
                    kind: NodeKind::Category,
                    name: "General".into(),
                    guid: [0; 16],
                    at: UNIX_EPOCH,
                },
                16,
            )
            .unwrap();
        (store, cat.id)
    }

    fn news_post(
        store: &SqliteStore,
        cat: hxd_core::news::NodeId,
        subject: &str,
        body: &str,
        nick: &str,
        login: Option<&str>,
    ) -> u32 {
        use hxd_core::news::{Author, BodyType, NewPost, NewsStore};
        store
            .post(
                &NewPost {
                    category: cat,
                    parent: None,
                    author: Author {
                        nick: nick.into(),
                        login: login.map(str::to_string),
                        fingerprint: None,
                    },
                    subject: subject.into(),
                    body: body.into(),
                    mime: BodyType::Plain,
                    plain: None,
                    refs: Vec::new(),
                    at: UNIX_EPOCH,
                    follow: None,
                    attachments: Vec::new(),
                    attachment_owner: None,
                    guest: None,
                    attachment_cutoff: UNIX_EPOCH,
                    feed: None,
                    signed: None,
                },
                32,
                32,
            )
            .unwrap()
            .id
    }

    fn news_search(store: &SqliteStore, q: &str) -> hxd_core::news::SearchPage {
        use hxd_core::news::{CompiledQuery, NewsStore, SearchOrder, SearchQuery};
        store
            .search(&SearchQuery {
                terms: CompiledQuery::parse(q),
                categories: None,
                before: None,
                after: None,
                order: SearchOrder::Relevance,
                offset: 0,
                limit: 50,
            })
            .unwrap()
    }

    #[test]
    fn a_listing_names_the_first_image_of_each_type() {
        use hxd_core::media::MediaType;
        use hxd_core::news::{Attachment, NewsStore, StagedAttachment};

        let (store, cat) = news_fixture();
        let alice = hxd_core::inbox::Mailbox::login("alice");
        let images = [
            (MediaType::Png, 10),
            (MediaType::Png, 20),
            (MediaType::Jpeg, 30),
        ];
        for (n, legacy) in images.into_iter().enumerate() {
            store
                .stage_attachment(&StagedAttachment {
                    attachment: Attachment {
                        id: [n as u8 + 1; 16],
                        mime: MediaType::Png,
                        width: 3,
                        height: 2,
                        bytes: 81,
                        name: None,
                        legacy: Some(legacy),
                    },
                    blob: [n as u8 + 1; 32],
                    owner: alice.clone(),
                    staged_at: UNIX_EPOCH + Duration::from_secs(20),
                })
                .unwrap();
        }
        store
            .post(
                &hxd_core::news::NewPost {
                    category: cat,
                    parent: None,
                    author: hxd_core::news::Author {
                        nick: "Alice".into(),
                        login: Some("alice".into()),
                        fingerprint: None,
                    },
                    subject: "Three pictures".into(),
                    body: "See them.".into(),
                    mime: hxd_core::news::BodyType::Plain,
                    plain: None,
                    refs: Vec::new(),
                    at: UNIX_EPOCH + Duration::from_secs(30),
                    follow: None,
                    attachments: vec![[1; 16], [2; 16], [3; 16]],
                    attachment_owner: Some(alice.clone()),
                    guest: None,
                    attachment_cutoff: UNIX_EPOCH,
                    feed: None,
                    signed: None,
                },
                32,
                32,
            )
            .unwrap();
        let listed = store.listing(cat, 10).unwrap();
        assert_eq!(
            listed[0].images,
            [(MediaType::Png, 10), (MediaType::Jpeg, 30)],
            "a second PNG could not be asked for by its type"
        );
    }

    #[test]
    fn a_news_attachment_is_private_while_staged_and_public_when_posted() {
        use hxd_core::media::MediaType;
        use hxd_core::news::{Attachment, NewsStore, StagedAttachment};

        let (store, cat) = news_fixture();
        let alice = hxd_core::inbox::Mailbox::login("alice");
        let bob = hxd_core::inbox::Mailbox::login("bob");
        let staged = StagedAttachment {
            attachment: Attachment {
                id: [7; 16],
                mime: MediaType::Png,
                width: 3,
                height: 2,
                bytes: 81,
                name: Some("diagram.png".into()),
                legacy: Some((MediaType::Png, 60)),
            },
            blob: [9; 32],
            owner: alice.clone(),
            staged_at: UNIX_EPOCH + Duration::from_secs(20),
        };
        store.stage_attachment(&staged).unwrap();
        assert!(store
            .attachment(&staged.attachment.id, Some(&alice), UNIX_EPOCH)
            .unwrap()
            .is_some());
        assert!(store
            .attachment(&staged.attachment.id, Some(&bob), UNIX_EPOCH)
            .unwrap()
            .is_none());

        assert!(
            store
                .attachment(&staged.attachment.id, None, UNIX_EPOCH)
                .unwrap()
                .is_none(),
            "a session that is not one person staged nothing"
        );
        assert_eq!(store.attachment_bytes().unwrap(), 81 + 60);

        let mut second = staged.clone();
        second.attachment.id = [6; 16];
        second.attachment.name = Some("chart.png".into());
        store.stage_attachment(&second).unwrap();
        assert_eq!(
            store.attachment_blobs().unwrap(),
            std::collections::HashSet::from([staged.blob]),
            "identical canonical bytes have one durable blob"
        );
        assert_eq!(
            store.attachment_bytes().unwrap(),
            81 + 60,
            "and are counted once"
        );

        let mut post = hxd_core::news::NewPost {
            category: cat,
            parent: None,
            author: hxd_core::news::Author {
                nick: "Alice".into(),
                login: Some("alice".into()),
                fingerprint: None,
            },
            subject: "With a picture".into(),
            body: "See it.".into(),
            mime: hxd_core::news::BodyType::Plain,
            plain: None,
            refs: Vec::new(),
            at: UNIX_EPOCH + Duration::from_secs(30),
            follow: None,
            attachments: vec![staged.attachment.id],
            attachment_owner: Some(bob.clone()),
            guest: None,
            attachment_cutoff: UNIX_EPOCH,
            feed: None,
            signed: None,
        };
        assert!(matches!(
            store.post(&post, 32, 32),
            Err(hxd_core::NewsError::NoSuchMedia)
        ));
        post.attachment_owner = Some(alice);
        post.attachment_cutoff = UNIX_EPOCH + Duration::from_secs(21);
        assert!(matches!(
            store.post(&post, 32, 32),
            Err(hxd_core::NewsError::NoSuchMedia)
        ));
        post.attachment_cutoff = UNIX_EPOCH;
        post.attachments.push(staged.attachment.id);
        assert!(matches!(
            store.post(&post, 32, 32),
            Err(hxd_core::NewsError::NoSuchMedia)
        ));
        post.attachments[1] = second.attachment.id;
        let posted = store.post(&post, 32, 32).unwrap();
        let article = store.article(posted.id).unwrap().unwrap();
        assert_eq!(
            article.attachments,
            vec![staged.attachment.clone(), second.attachment.clone()]
        );
        assert_eq!(news_search(&store, "diagram").hits[0].article, posted.id);
        assert_eq!(news_search(&store, "chart").hits[0].article, posted.id);
        assert!(
            store
                .attachment(&staged.attachment.id, None, UNIX_EPOCH)
                .unwrap()
                .is_some(),
            "a published attachment is every reader's"
        );
        assert!(store
            .attachment(&staged.attachment.id, Some(&bob), UNIX_EPOCH)
            .unwrap()
            .is_some());

        NewsStore::tombstone(
            &store,
            posted.id,
            "moderator",
            UNIX_EPOCH + Duration::from_secs(40),
        )
        .unwrap();
        assert!(store
            .attachment(&staged.attachment.id, Some(&bob), UNIX_EPOCH)
            .unwrap()
            .is_none());
        assert!(store.attachment_blobs().unwrap().is_empty());
        assert_eq!(store.unreferenced_blobs().unwrap(), vec![staged.blob]);

        post.attachments = vec![[8; 16]];
        assert!(matches!(
            store.post(&post, 32, 32),
            Err(hxd_core::NewsError::NoSuchMedia)
        ));
    }

    const NO_DRIFT: Vec<String> = Vec::new();

    /// How the index differs from indexing the live articles afresh,
    /// token by token: what it holds that they would not put there, and
    /// what they would that it lacks. Empty is the invariant every write
    /// in news.rs keeps.
    ///
    /// FTS5's own `integrity-check` cannot say this. Its structural form
    /// passes an index gone stale against its content, and the form that
    /// does compare content counts the tombstones the index leaves out on
    /// purpose as damage. The structural form is asked as well, for what
    /// it can see: a secure-delete from an older segment, which is every
    /// tombstone of an article posted in its own transaction, drew a false
    /// "malformed" from it until SQLite 3.46.1, so a store that stops
    /// passing it is a store bundling an SQLite from before then.
    fn index_drift(conn: &Connection) -> Vec<String> {
        conn.execute_batch(&format!(
            "CREATE VIRTUAL TABLE temp.fresh USING fts5(
               subject, search_body, author, tokenize = '{}');
             INSERT INTO temp.fresh (rowid, subject, search_body, author)
               SELECT id, subject, search_body, author FROM news_article
                WHERE deleted_at IS NULL;
             CREATE VIRTUAL TABLE temp.fresh_tokens USING fts5vocab(temp, fresh, instance);
             CREATE VIRTUAL TABLE temp.live_tokens USING fts5vocab(main, news_fts, instance);",
            news::TOKENIZER
        ))
        .unwrap();
        let mut drift = Vec::new();
        for (has, lacks, what) in [
            ("live_tokens", "fresh_tokens", "stale"),
            ("fresh_tokens", "live_tokens", "missing"),
        ] {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT term, doc, col, offset FROM temp.{has}
                     EXCEPT SELECT term, doc, col, offset FROM temp.{lacks}"
                ))
                .unwrap();
            let rows = stmt
                .query_map([], |r| {
                    Ok(format!(
                        "{what}: {:?} in {} {} at {}",
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?
                    ))
                })
                .unwrap();
            drift.extend(rows.map(Result::unwrap));
        }
        conn.execute_batch(
            "DROP TABLE temp.live_tokens; DROP TABLE temp.fresh_tokens; DROP TABLE temp.fresh;",
        )
        .unwrap();
        if let Err(e) =
            conn.execute_batch("INSERT INTO news_fts (news_fts) VALUES ('integrity-check')")
        {
            drift.push(format!("integrity-check: {e}"));
        }
        drift
    }

    #[test]
    fn every_write_keeps_the_index_to_the_live_articles() {
        use hxd_core::news::{NewNode, NewsStore, NodeKind};
        let (store, cat) = news_fixture();
        let drift = |store: &SqliteStore| index_drift(&store.conn.lock().unwrap());
        let a = news_post(&store, cat, "One", "phase four", "Alice", Some("alice"));
        news_post(&store, cat, "Two", "phase five", "Bob", Some("bob"));
        assert_eq!(drift(&store), NO_DRIFT, "posts");
        NewsStore::tombstone(&store, a, "moderator", UNIX_EPOCH).unwrap();
        assert_eq!(drift(&store), NO_DRIFT, "a tombstone");
        let other = store
            .create_node(
                &NewNode {
                    parent: None,
                    kind: NodeKind::Category,
                    name: "Other".into(),
                    guid: [1; 16],
                    at: UNIX_EPOCH,
                },
                16,
            )
            .unwrap()
            .id;
        news_post(&store, other, "Three", "phase six", "Carol", None);
        NewsStore::delete_node(&store, other).unwrap();
        assert_eq!(drift(&store), NO_DRIFT, "a category deleted");
        NewsStore::prune(
            &store,
            Duration::from_secs(1),
            UNIX_EPOCH + Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(drift(&store), NO_DRIFT, "a prune");

        // And it is a check that can fail: text changed under the index.
        let b = news_post(&store, cat, "Four", "phase seven", "Dave", None);
        store
            .conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE news_article SET subject = 'changed' WHERE id = ?1",
                [b],
            )
            .unwrap();
        assert!(!drift(&store).is_empty());
    }

    #[test]
    fn the_query_is_put_through_the_tokenizer_the_index_was_made_with() {
        assert!(SCHEMA_V4.contains(&format!("tokenize = '{}'", news::TOKENIZER)));
        let (store, cat) = news_fixture();
        let id = news_post(
            &store,
            cat,
            "Sizes",
            "the derivative is a u16",
            "Alice",
            Some("alice"),
        );
        // U+093E, a vowel sign: a letter to Rust, a separator to
        // unicode61. A phrase of nothing must not sink the rest.
        assert!(
            !hxd_core::news::CompiledQuery::parse("\u{93e}")
                .terms
                .is_empty(),
            "the grammar keeps it, so it is the store that has to drop it"
        );
        let found = |q: &str| {
            news_search(&store, q)
                .hits
                .iter()
                .map(|h| h.article)
                .collect::<Vec<_>>()
        };
        assert_eq!(found("derivative \u{93e}"), [id]);
        assert_eq!(found("derivative -\u{93e}"), [id]);
        assert!(found("\u{93e}").is_empty(), "alone it is nothing to find");
    }

    #[test]
    fn a_subject_match_outranks_a_body_match_and_accents_fold() {
        let (store, cat) = news_fixture();
        let body = news_post(
            &store,
            cat,
            "Unrelated",
            "the café sizes are fine",
            "Bob",
            Some("bob"),
        );
        let subject = news_post(
            &store,
            cat,
            "Attachment sizes",
            "nothing to see",
            "Bob",
            Some("bob"),
        );
        let page = news_search(&store, "sizes");
        assert_eq!(
            page.hits.iter().map(|h| h.article).collect::<Vec<_>>(),
            [subject, body],
            "the subject is weighted over the body"
        );
        // `remove_diacritics 2`: the index folds what a person typed.
        assert_eq!(news_search(&store, "cafe").hits[0].article, body);
        assert_eq!(news_search(&store, "CAFÉ").hits[0].article, body);
    }

    #[test]
    fn a_snippet_is_text_with_its_matches_marked() {
        let (store, cat) = news_fixture();
        news_post(
            &store,
            cat,
            "Sizes",
            "the derivative is a u16, and the derivative is small",
            "Alice",
            Some("alice"),
        );
        let marked = |hit: &hxd_core::news::Hit| -> Vec<String> {
            hit.marks
                .iter()
                .map(|&(a, b)| hit.snippet[a as usize..b as usize].to_owned())
                .collect()
        };
        let hit = news_search(&store, "derivative").hits.remove(0);
        assert_eq!(
            hit.snippet,
            "the derivative is a u16, and the derivative is small"
        );
        assert_eq!(marked(&hit), ["derivative", "derivative"]);

        // Any character may be in a body, the private-use ones included,
        // and a snippet keeps them as typed: they are text, not marks, and
        // an unmatched one around a match cannot stretch its range. Apart,
        // since `unicode61` counts them as letters of the word they touch.
        let tricks = "\u{e001} sneaky \u{e000} derivative \u{e000} unclosed \u{e001}";
        news_post(&store, cat, "Tricks", tricks, "Mallory", None);
        let hit = news_search(&store, "sneaky").hits.remove(0);
        assert_eq!(hit.snippet, tricks);
        assert_eq!(marked(&hit), ["sneaky"]);
        let hit = news_search(&store, "unclosed derivative").hits.remove(0);
        assert_eq!(hit.snippet, tricks);
        assert_eq!(marked(&hit), ["derivative", "unclosed"]);
    }

    #[test]
    fn a_rebuilt_index_answers_as_the_live_one_did() {
        use hxd_core::news::NewsStore;
        let (store, cat) = news_fixture();
        let a = news_post(&store, cat, "One", "phase four", "Alice", Some("alice"));
        news_post(&store, cat, "Two", "phase five", "Bob", Some("bob"));
        // Named, because `ChatLog` has a `tombstone` too.
        NewsStore::tombstone(&store, a, "moderator", UNIX_EPOCH).unwrap();
        let before = news_search(&store, "phase");
        assert_eq!(store.reindex().unwrap(), 1, "live articles only");
        assert_eq!(news_search(&store, "phase"), before);
        assert_eq!(index_drift(&store.conn.lock().unwrap()), NO_DRIFT);
    }

    #[test]
    fn version_three_migrates_into_a_searchable_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [SCHEMA_V1, SCHEMA_V2, SCHEMA_V3] {
                conn.execute_batch(step).unwrap();
            }
            conn.execute_batch(
                "INSERT INTO news_node (kind, name, guid, created_at) VALUES (1, 'General', X'00', 1);
                 INSERT INTO news_article (category, root, path, depth, nick, subject, body, at)
                   VALUES (1, 1, X'00000001', 0, 'alice', 'Before search', 'findable words', 1);
                 INSERT INTO news_article (category, root, path, depth, nick, subject, body, at,
                                           deleted_at)
                   VALUES (1, 2, X'00000002', 0, '', '', '', 1, 2);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 3).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let page = news_search(&store, "findable");
        assert_eq!(page.hits.iter().map(|h| h.article).collect::<Vec<_>>(), [1]);
        assert_eq!(index_drift(&store.conn.lock().unwrap()), NO_DRIFT);
    }

    #[test]
    fn the_article_table_feeds_the_index_the_right_text() {
        // `author` and `search_body` are what the index reads by name, so
        // they must hold the right text: the downgrade in place of the
        // body where there is one, and attachment names after it.
        let (store, cat) = news_fixture();
        let id = news_post(
            &store,
            cat,
            "Sizes",
            "the derivative is a u16",
            "Alice",
            Some("alice"),
        );
        let guest = news_post(&store, cat, "Sizes", "a guest says so too", "guest", None);

        let conn = store.conn.lock().unwrap();
        let computed = |id: u32| -> (String, String) {
            conn.query_row(
                "SELECT author, search_body FROM news_article WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };
        assert_eq!(
            computed(id),
            ("Alice alice".into(), "the derivative is a u16".into())
        );
        assert_eq!(computed(guest).0, "guest ");

        // The downgrade stands in for the body where there is one, and
        // attachment names follow it on their own line.
        conn.execute(
            "UPDATE news_article SET plain = 'the plain text', attach_names = 'crash.png'
              WHERE id = ?1",
            [id],
        )
        .unwrap();
        assert_eq!(computed(id).1, "the plain text\ncrash.png");
    }

    #[test]
    fn version_two_migrates_without_losing_anything() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_V1).unwrap();
            conn.execute_batch(SCHEMA_V2).unwrap();
            conn.execute(
                "INSERT INTO message (recipient, sender_nick, body, sent_at)
                 VALUES ('dave', 'alice', 'before news', 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'a line', 1)",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 2).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        assert_eq!(
            store.pending(&Mailbox::login("dave"), 10).unwrap()[0].body,
            "before news"
        );
        let page = store
            .query(&HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(page.lines[0].text, "a line");
        use hxd_core::news::NewsStore;
        assert!(store.nodes(None).unwrap().is_empty(), "news starts empty");
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn version_ten_migrates_into_news_usage_counting_what_is_there() {
        use hxd_core::news::{NewsStore, NewsUsage, Writer};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // A live article with a downgrade, its body two characters
            // and three bytes, and a tombstone, which holds nothing.
            conn.execute_batch(
                "INSERT INTO news_node (id, kind, name, guid, created_at)
                   VALUES (1, 1, 'General', x'00', 1);
                 INSERT INTO news_article
                   (category, root, path, depth, nick, login, subject, body, plain, at)
                   VALUES (1, 1, x'00000001', 0, 'Alice', 'alice', 's', char(104, 233),
                           'plain', 1);
                 INSERT INTO news_article
                   (category, root, path, depth, nick, subject, body, at, deleted_at)
                   VALUES (1, 2, x'00000002', 0, '', '', '', 2, 3);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 10).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        assert_eq!(
            store.usage().unwrap(),
            NewsUsage {
                articles: 1,
                bytes: 3 + 5,
            }
        );
        assert_eq!(
            store
                .written_by(&Writer::Account(Mailbox::login("alice")))
                .unwrap(),
            1
        );
    }

    #[test]
    fn every_connection_that_writes_zeroes_what_it_deletes_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let beside = SqliteStore::open_beside(&path, Synchronous::Normal, &store).unwrap();
        for s in [&store, &beside] {
            let mode: i64 = s
                .conn
                .lock()
                .unwrap()
                .query_row("PRAGMA secure_delete", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode, 2, "FAST");
        }
    }

    #[test]
    fn version_twelve_migrates_its_guest_articles_into_a_pool_of_their_own() {
        use hxd_core::news::{Author, BodyType, GuestKeyer, NewPost, NewsStore, NewsUsage, Writer};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11, SCHEMA_V12,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // Two guests' articles and an account's, from before a guest's
            // address was kept.
            conn.execute_batch(
                "INSERT INTO news_node (id, kind, name, guid, created_at)
                   VALUES (1, 1, 'General', x'00', 1);
                 INSERT INTO news_article
                   (category, root, path, depth, nick, subject, body, at)
                   VALUES (1, 1, x'00000001', 0, 'Guest', 's', 'one', 1);
                 INSERT INTO news_article
                   (category, root, path, depth, nick, subject, body, at)
                   VALUES (1, 2, x'00000002', 0, 'Guest', 's', 'two', 2);
                 INSERT INTO news_article
                   (category, root, path, depth, nick, login, subject, body, at)
                   VALUES (1, 3, x'00000003', 0, 'Alice', 'alice', 's', 'three', 3);",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 12).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let here = GuestKeyer::new([3; 32]).key("192.0.2.7".parse().unwrap());
        assert_eq!(
            store.written_by(&Writer::Guest(None)).unwrap(),
            2,
            "whoever wrote them, together"
        );
        assert_eq!(
            store.written_by(&Writer::Guest(Some(here))).unwrap(),
            0,
            "an address is charged for none of them"
        );
        assert_eq!(
            store.usage().unwrap(),
            NewsUsage {
                articles: 3,
                bytes: 3 + 3 + 5,
            },
            "and the ceilings still hold them"
        );
        store
            .post(
                &NewPost {
                    category: 1,
                    parent: None,
                    author: Author {
                        nick: "Guest".into(),
                        login: None,
                        fingerprint: None,
                    },
                    guest: Some(here),
                    subject: "s".into(),
                    body: "four".into(),
                    mime: BodyType::Plain,
                    plain: None,
                    refs: Vec::new(),
                    at: from_unix(4),
                    follow: None,
                    attachments: Vec::new(),
                    attachment_owner: None,
                    attachment_cutoff: from_unix(0),
                    feed: None,
                    signed: None,
                },
                32,
                32,
            )
            .unwrap();
        assert_eq!(store.written_by(&Writer::Guest(Some(here))).unwrap(), 1);
        assert_eq!(store.written_by(&Writer::Guest(None)).unwrap(), 2);
        let conn = Connection::open(&path).unwrap();
        let kept: Vec<Option<String>> = conn
            .prepare("SELECT guest_key FROM news_article ORDER BY id")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(kept, [None, None, None, Some(here.to_hex())]);
        assert!(
            !kept[3].as_ref().unwrap().contains("192.0.2"),
            "the key, never the address"
        );
        // The count reads the guests' own index, not every article.
        let plan: String = conn
            .query_row(
                "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM news_article
                  WHERE login_fp IS NULL AND login IS NULL AND guest_key IS ?1
                    AND deleted_at IS NULL",
                params![here.to_hex()],
                |r| r.get(3),
            )
            .unwrap();
        assert!(plan.contains("news_article_guest"), "{plan}");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn version_seven_migrates_into_a_moderation_store() {
        use hxd_core::moderation::{ModerationStore, ReportFilter};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
            ] {
                conn.execute_batch(step).unwrap();
            }
            // A block made by hand, the only way a version 7 server had.
            conn.execute(
                "INSERT INTO media_block (hash, at, by) VALUES (?1, 1, 'operator')",
                params![[4u8; 32].as_slice()],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 7).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        assert_eq!(store.blocked_hashes().unwrap(), [[4u8; 32]]);
        assert!(store
            .reports(ReportFilter::All, None, 10)
            .unwrap()
            .is_empty());
        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn version_eleven_migrates_its_avatars_as_last_seen_when_set() {
        use hxd_core::avatar::{AvatarOwner, AvatarStore};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            for step in [
                SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4, SCHEMA_V5, SCHEMA_V6, SCHEMA_V7,
                SCHEMA_V8, SCHEMA_V9, SCHEMA_V10, SCHEMA_V11,
            ] {
                conn.execute_batch(step).unwrap();
            }
            for (owner, set_at) in [("i:01", 1_000), ("i:02", 5_000), ("a:alice", 1_000)] {
                conn.execute(
                    "INSERT INTO avatar (owner, id, mime, width, height, bytes, set_at)
                     VALUES (?1, ?2, 'image/png', 8, 8, x'00', ?3)",
                    params![owner, [owner.len() as u8; 32].as_slice(), set_at],
                )
                .unwrap();
            }
            conn.pragma_update(None, "user_version", 11).unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        // Only the identity set before the cutoff goes; the account set
        // just as long ago stays.
        assert_eq!(store.prune_identities(from_unix(2_000)).unwrap(), 1);
        assert!(store
            .load(&AvatarOwner::Account("alice".into()))
            .unwrap()
            .is_some());
        let conn = Connection::open(&path).unwrap();
        let left: Vec<String> = conn
            .prepare("SELECT owner FROM avatar ORDER BY owner")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(left, ["a:alice", "i:02"]);
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    #[test]
    fn a_reopened_database_still_has_the_mail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let dave = Mailbox::identified("dave", [7u8; 32]);
        {
            let s = SqliteStore::open(&path, Synchronous::Full).unwrap();
            s.push(
                &NewMessage {
                    sender_proved: None,
                    recipient: dave.clone(),
                    sender: Some(Mailbox::login("alice")),
                    sender_nick: "alice".into(),
                    body: "still here?".into(),
                    sent_at: UNIX_EPOCH + Duration::from_secs(1),
                    guid: None,
                    kind: hxd_core::inbox::MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: None,
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                100,
            )
            .unwrap();
            s.set_blocked(&dave, &Mailbox::login("spammer"), true, SystemTime::now())
                .unwrap();
        }
        let s = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        assert_eq!(s.pending(&dave, 10).unwrap()[0].body, "still here?");
        assert!(s.is_blocked(&dave, &Mailbox::login("spammer")).unwrap());
        // Reopening migrates to a no-op, rather than a second CREATE TABLE.
        assert_eq!(s.counts(&dave).unwrap().total, 1);
    }

    #[test]
    fn version_one_migrates_without_losing_inbox_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA_V1).unwrap();
            conn.execute(
                "INSERT INTO message
                   (recipient, sender_nick, body, sent_at)
                 VALUES ('dave', 'alice', 'before history', 1)",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 1).unwrap();
        }

        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let pending = store.pending(&Mailbox::login("dave"), 10).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].body, "before history");
        assert!(store
            .query(&HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 10,
            })
            .unwrap()
            .lines
            .is_empty());

        let conn = Connection::open(&path).unwrap();
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, SCHEMA_VERSION);
        for table in ["chat_line", "moderation", "report", "media_block"] {
            let exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_schema
                                    WHERE type = 'table' AND name = ?1)",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "schema v2 must reserve {table}");
        }
    }

    #[test]
    fn a_database_from_the_future_is_refused_rather_than_mangled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
                .unwrap();
        }
        let err = SqliteStore::open(&path, Synchronous::Normal).unwrap_err();
        assert!(err.0.contains("newer hxd"), "{err}");
    }

    #[test]
    fn a_half_created_schema_is_not_left_behind() {
        // The tables and the `user_version` that declares them go in one
        // transaction. Apart, a crash between them left tables with
        // version 0 and the next open failed at CREATE TABLE.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        {
            let conn = Connection::open(&path).unwrap();
            // Exactly the state the old code could leave: the schema
            // present, the version not.
            conn.execute_batch(SCHEMA_V1).unwrap();
            let v: i64 = conn
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, 0, "the version was never written");
        }
        let err = SqliteStore::open(&path, Synchronous::Normal).unwrap_err();
        assert!(
            err.0.contains("already exists"),
            "the recovery is the operator's, and the error has to say so: {err}"
        );
        // And a clean create really does declare its version.
        let fresh = dir.path().join("fresh.db");
        SqliteStore::open(&fresh, Synchronous::Normal).unwrap();
        let conn = Connection::open(&fresh).unwrap();
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[test]
    fn a_malformed_row_is_an_error_and_not_a_panic() {
        // These columns are written by this file alone, so anything
        // unreadable means a hand edit or damage — and guessing at a
        // mailbox key is how mail reaches the wrong person. What it must
        // never be is a panic inside `row()`, which runs under the
        // connection mutex and would poison it for every later call.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let dave = Mailbox::identified("dave", [7u8; 32]);
        store
            .push(
                &NewMessage {
                    sender_proved: None,
                    recipient: dave.clone(),
                    sender: Some(Mailbox::login("alice")),
                    sender_nick: "alice".into(),
                    body: "hi".into(),
                    sent_at: UNIX_EPOCH + Duration::from_secs(1),
                    guid: None,
                    kind: MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: None,
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                100,
            )
            .unwrap();
        {
            let conn = Connection::open(&path).unwrap();
            // 64 *bytes*, not 64 characters: the old code sliced by byte
            // index after a byte-length check, so this landed mid-char.
            let multibyte = format!("é{}", "a".repeat(62));
            assert_eq!(multibyte.len(), 64);
            // The *sender's* fingerprint, so the row is still selected by
            // the recipient's mailbox and `row()` has to read it.
            conn.execute("UPDATE message SET sender_fp = ?1", params![multibyte])
                .unwrap();
        }
        let store = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let err = store.pending(&dave, 10).unwrap_err();
        assert!(err.0.contains("fingerprint"), "{err}");
        // The connection is still usable, which is the part that matters.
        assert_eq!(store.counts(&Mailbox::login("bob")).unwrap().total, 0);
        assert!(
            store.pending(&dave, 10).is_err(),
            "still an error, still not a panic"
        );
    }

    #[test]
    fn a_second_connection_sees_committed_writes_and_waits_its_turn() {
        // WAL, and the five-second busy timeout: a write should wait for
        // a concurrent one rather than failing somebody's send.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("messages.db");
        let a = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let b = SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let dave = Mailbox::login("dave");
        let write = |s: &SqliteStore, body: &str| {
            s.push(
                &NewMessage {
                    sender_proved: None,
                    recipient: dave.clone(),
                    sender: Some(Mailbox::login("alice")),
                    sender_nick: "alice".into(),
                    body: body.into(),
                    sent_at: UNIX_EPOCH + Duration::from_secs(1),
                    guid: None,
                    kind: MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: None,
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                100,
            )
            .unwrap()
        };
        write(&a, "from a");
        assert_eq!(
            b.counts(&dave).unwrap().total,
            1,
            "a committed write is visible to the other connection"
        );
        write(&b, "from b");
        assert_eq!(a.counts(&dave).unwrap().total, 2);
        // And the dedup constraint holds across connections, which is
        // what makes it a constraint rather than a convention.
        let mut m = NewMessage {
            sender_proved: None,
            recipient: dave.clone(),
            sender: Some(Mailbox::login("alice")),
            sender_nick: "alice".into(),
            body: "once".into(),
            sent_at: UNIX_EPOCH + Duration::from_secs(2),
            guid: MessageGuid::parse("11111111-2222-4333-8444-555555555555"),
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship: None,
            sender_address: None,
            re: None,
            emoji: None,
        };
        assert!(matches!(a.push(&m, 100).unwrap(), Pushed::Stored { .. }));
        m.body = "twice".into();
        assert!(
            matches!(b.push(&m, 100).unwrap(), Pushed::Existing(_)),
            "the retry is the same message from either connection"
        );
        assert_eq!(a.counts(&dave).unwrap().total, 3);
    }

    #[test]
    fn claim_survives_a_guid_the_bare_login_already_used() {
        // Unlink, retry with the same guid, relink. With the login beside
        // the fingerprint in the unique index, `(X, alice, …)` and
        // `(NULL, alice, …)` were distinct rows — and `claim`'s UPDATE
        // then hit the constraint, rolled its transaction back, and
        // stranded *every* one of alice's bare-login messages.
        let store = SqliteStore::in_memory().unwrap();
        let fp = [0x2bu8; 32];
        let g = MessageGuid::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap();
        let note = |to: &Mailbox, body: &str| NewMessage {
            sender_proved: None,
            recipient: to.clone(),
            sender: Some(Mailbox::login("bob")),
            sender_nick: "bob".into(),
            body: body.into(),
            sent_at: UNIX_EPOCH + Duration::from_secs(1),
            guid: Some(g.clone()),
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship: None,
            sender_address: None,
            re: None,
            emoji: None,
        };
        // While alice was linked, then after she unlinked: same guid,
        // two mailboxes as far as the store is concerned.
        store
            .push(&note(&Mailbox::identified("alice", fp), "linked"), 100)
            .unwrap();
        store
            .push(&note(&Mailbox::login("alice"), "unlinked"), 100)
            .unwrap();
        // And ordinary bare-login mail alongside it, which is what the
        // old rollback stranded: the collision was one row, the damage
        // was all of them.
        let mut plain = note(&Mailbox::login("alice"), "ordinary");
        plain.guid = None;
        store.push(&plain, 100).unwrap();

        // She links again.
        let moved = MessageStore::claim(&store, "alice", &fp).unwrap();
        assert!(moved > 0, "the bare-login mail moved onto the fingerprint");
        let mine = store
            .pending(&Mailbox::identified("alice", fp), 10)
            .unwrap();
        let bodies: Vec<&str> = mine.iter().map(|m| m.body.as_str()).collect();
        assert_eq!(
            bodies,
            ["linked", "ordinary"],
            "the duplicate guid collapsed into the row already on the \
             fingerprint; everything else came across"
        );
        assert!(
            store
                .pending(&Mailbox::login("alice"), 10)
                .unwrap()
                .is_empty(),
            "and nothing was left stranded under the bare login"
        );
    }

    #[test]
    fn a_mac_roman_body_survives_the_round_trip() {
        // The legacy edge converts Mac Roman to UTF-8 before the domain
        // sees it, so what reaches the store is UTF-8 — including the
        // characters a 1.5 client can actually type.
        let store = SqliteStore::in_memory().unwrap();
        let dave = Mailbox::login("dave");
        let body = "café — naïve ½ ünïcøde ‰ Ω";
        store
            .push(
                &NewMessage {
                    sender_proved: None,
                    recipient: dave.clone(),
                    sender: Some(Mailbox::login("alice")),
                    sender_nick: "älice".into(),
                    body: body.into(),
                    sent_at: UNIX_EPOCH + Duration::from_secs(1),
                    guid: None,
                    kind: MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: None,
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                100,
            )
            .unwrap();
        let back = store.pending(&dave, 10).unwrap();
        assert_eq!(back[0].body, body);
        assert_eq!(back[0].sender_nick, "älice");
    }
}
