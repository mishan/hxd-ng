//! The news tree on SQLite (`docs/news.md` §4).
//!
//! Every write that has an invariant to keep takes an immediate
//! transaction and checks it inside, so the check and the write see the
//! same database — the containment rules, reply depth, sibling names and
//! reference resolution are all decided here and nowhere upstream.
//!
//! **A thread is a range of `path`.** Each article stores the big-endian
//! ids of its ancestors and itself, root first, so byte order is preorder
//! and every article under root `r` has a path in `[be(r), be(r + 1))`.
//! That range on `news_article_thread (category, path)` is how a thread
//! comes back in display order with no recursive query.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime};

use hxd_core::inbox::{Mailbox, StoreError};
use hxd_core::media::MediaType;
use hxd_core::news::{
    Article, ArticleId, ArticlePage, ArticleSignature, Attachment, AttachmentFetch, Author, BlobId,
    BodyType, FeedId, FeedListing, FeedPoll, FeedState, Listed, NewNode, NewPost, NewsError,
    NewsStore, NewsUsage, Node, NodeId, NodeKind, Posted, Reference, SeenItem, StagedAttachment,
    SubScope, Subscriber, Subscription, TextLen, ThreadHead, ThreadPage, ThreadQuery, TimelineItem,
    TimelinePage, TimelineQuery, Writer,
};
use rusqlite::{params, Connection, OptionalExtension, Row, TransactionBehavior};

use super::{bind, cutoff, fp_from_hex, fp_hex, from_unix, mailbox_sql, unix, SqliteStore};

const ARTICLE_COLUMNS: &str = "id, category, parent, root, depth, nick, login, login_fp, \
                               subject, body, mime, at, deleted_at IS NOT NULL, plain, feed, \
                               signed, signed_content, signed_by, signed_id";

const NODE_COLUMNS: &str = "n.id, n.parent, n.kind, n.name, n.guid, n.add_sn, n.delete_sn, \
     n.created_at, \
     CASE n.kind \
       WHEN 0 THEN (SELECT COUNT(*) FROM news_node c WHERE IFNULL(c.parent, 0) = n.id) \
       ELSE (SELECT COUNT(*) FROM news_article a \
              WHERE a.category = n.id AND a.deleted_at IS NULL) \
     END";

/// A serial is a u32 on the legacy wire and wraps there, so it wraps here.
const WRAP: i64 = 1 << 32;

type AttachmentRow = (
    Vec<u8>,
    String,
    i64,
    i64,
    i64,
    Option<String>,
    Option<String>,
    Option<i64>,
);

/// A legacy derivative's type and size, from `news_blob`'s two columns:
/// none when there is no derivative or its type was never recorded.
fn legacy_of(mime: Option<String>, bytes: Option<i64>) -> Option<(MediaType, u64)> {
    Some((MediaType::from_mime(&mime?)?, u64::try_from(bytes?).ok()?))
}

fn sql<T>(r: rusqlite::Result<T>) -> Result<T, StoreError> {
    r.map_err(StoreError::new)
}

fn article_id(n: i64) -> Result<ArticleId, StoreError> {
    ArticleId::try_from(n).map_err(|_| StoreError::new(format!("article id {n} is not a u32")))
}

fn node_id(n: i64) -> Result<NodeId, StoreError> {
    NodeId::try_from(n).map_err(|_| StoreError::new(format!("node id {n} is not an id")))
}

fn serial(n: i64) -> Result<u32, StoreError> {
    u32::try_from(n).map_err(|_| StoreError::new(format!("serial {n} is not a u32")))
}

/// The raw columns of one `news_article` row, before anything about them
/// has been believed. Everything here is written by this file alone, so a
/// value that does not convert means a hand edit or damage, and the row
/// is refused rather than guessed at.
struct RawArticle {
    id: i64,
    category: i64,
    parent: Option<i64>,
    root: i64,
    depth: i64,
    nick: String,
    login: Option<String>,
    login_fp: Option<String>,
    subject: String,
    body: String,
    mime: String,
    at: i64,
    deleted: bool,
    plain: Option<String>,
    feed: Option<i64>,
    signed: [Option<Vec<u8>>; 4],
}

fn raw_article(r: &Row<'_>) -> rusqlite::Result<RawArticle> {
    Ok(RawArticle {
        id: r.get(0)?,
        category: r.get(1)?,
        parent: r.get(2)?,
        root: r.get(3)?,
        depth: r.get(4)?,
        nick: r.get(5)?,
        login: r.get(6)?,
        login_fp: r.get(7)?,
        subject: r.get(8)?,
        body: r.get(9)?,
        mime: r.get(10)?,
        at: r.get(11)?,
        deleted: r.get(12)?,
        plain: r.get(13)?,
        feed: r.get(14)?,
        signed: [r.get(15)?, r.get(16)?, r.get(17)?, r.get(18)?],
    })
}

impl RawArticle {
    /// The article, with its references resolved as their targets stand
    /// now.
    fn into_article(self, conn: &Connection) -> Result<Article, StoreError> {
        let id = article_id(self.id)?;
        let mut refs = Vec::new();
        {
            let mut stmt = sql(conn.prepare_cached(
                "SELECT t.id, t.subject, t.nick, t.at, t.deleted_at IS NOT NULL
                   FROM news_ref r JOIN news_article t ON t.id = r.dst
                  WHERE r.src = ?1 ORDER BY r.ord",
            ))?;
            let rows = sql(stmt.query_map(params![self.id], raw_reference))?;
            for row in rows {
                refs.push(sql(row)?.into_reference()?);
            }
        }
        let referenced_by: i64 = sql(conn
            .prepare_cached("SELECT COUNT(*) FROM news_ref WHERE dst = ?1")
            .and_then(|mut s| s.query_row(params![self.id], |r| r.get(0))))?;
        let mut attachments = Vec::new();
        {
            let mut stmt = sql(conn.prepare_cached(
                "SELECT a.handle, b.mime, b.width, b.height, b.bytes, a.name,
                        b.derivative_mime, b.derivative
                   FROM news_attach a JOIN news_blob b ON b.hash = a.hash
                  WHERE a.article = ?1 ORDER BY a.ord",
            ))?;
            let rows = sql(stmt.query_map(params![self.id], |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            }))?;
            for row in rows {
                let (handle, mime, width, height, bytes, name, legacy_mime, legacy_bytes) =
                    sql(row)?;
                attachments.push(Attachment {
                    id: handle
                        .try_into()
                        .map_err(|_| StoreError::new("a news attachment handle is not 16 bytes"))?,
                    mime: MediaType::from_mime(&mime)
                        .ok_or_else(|| StoreError::new(format!("unknown image type {mime:?}")))?,
                    width: u32::try_from(width)
                        .map_err(|_| StoreError::new("attachment width is not a u32"))?,
                    height: u32::try_from(height)
                        .map_err(|_| StoreError::new("attachment height is not a u32"))?,
                    bytes: u64::try_from(bytes)
                        .map_err(|_| StoreError::new("attachment size is negative"))?,
                    name,
                    legacy: legacy_of(legacy_mime, legacy_bytes),
                });
            }
        }
        let feed = match self.feed {
            Some(f) => Some(sql(conn
                .prepare_cached("SELECT name FROM news_feed WHERE id = ?1")
                .and_then(|mut s| s.query_row(params![f], |r| r.get(0))))?),
            None => None,
        };
        Ok(Article {
            id,
            category: node_id(self.category)?,
            parent: self.parent.map(article_id).transpose()?,
            root: article_id(self.root)?,
            depth: u16::try_from(self.depth)
                .map_err(|_| StoreError::new(format!("depth {} is not a u16", self.depth)))?,
            author: Author {
                nick: self.nick,
                login: self.login,
                fingerprint: self.login_fp.as_deref().map(fp_from_hex).transpose()?,
            },
            subject: self.subject,
            body: self.body,
            mime: BodyType::from_mime(&self.mime)
                .ok_or_else(|| StoreError::new(format!("unknown body type {:?}", self.mime)))?,
            plain: self.plain,
            at: from_unix(self.at),
            deleted: self.deleted,
            refs,
            referenced_by: u32::try_from(referenced_by).unwrap_or(u32::MAX),
            attachments,
            feed,
            signed: match self.signed {
                [None, None, None, None] => None,
                [Some(form), Some(content), Some(signer), Some(signed_id)] => {
                    let bad = || StoreError::new(format!("article {id}'s signature is damaged"));
                    Some(ArticleSignature {
                        form,
                        content: content.try_into().map_err(|_| bad())?,
                        signer: signer.try_into().map_err(|_| bad())?,
                        id: signed_id.try_into().map_err(|_| bad())?,
                    })
                }
                _ => return Err(StoreError::new(format!("article {id} is half signed"))),
            },
        })
    }
}

struct RawReference {
    id: i64,
    subject: String,
    nick: String,
    at: i64,
    deleted: bool,
}

fn raw_reference(r: &Row<'_>) -> rusqlite::Result<RawReference> {
    Ok(RawReference {
        id: r.get(0)?,
        subject: r.get(1)?,
        nick: r.get(2)?,
        at: r.get(3)?,
        deleted: r.get(4)?,
    })
}

impl RawReference {
    fn into_reference(self) -> Result<Reference, StoreError> {
        Ok(Reference {
            id: article_id(self.id)?,
            subject: self.subject,
            author_nick: self.nick,
            at: from_unix(self.at),
            deleted: self.deleted,
        })
    }
}

struct RawNode {
    id: i64,
    parent: Option<i64>,
    kind: i64,
    name: String,
    guid: Vec<u8>,
    add_sn: i64,
    delete_sn: i64,
    created_at: i64,
    children: i64,
}

fn raw_node(r: &Row<'_>) -> rusqlite::Result<RawNode> {
    Ok(RawNode {
        id: r.get(0)?,
        parent: r.get(1)?,
        kind: r.get(2)?,
        name: r.get(3)?,
        guid: r.get(4)?,
        add_sn: r.get(5)?,
        delete_sn: r.get(6)?,
        created_at: r.get(7)?,
        children: r.get(8)?,
    })
}

impl RawNode {
    fn into_node(self) -> Result<Node, StoreError> {
        Ok(Node {
            id: node_id(self.id)?,
            parent: self.parent.map(node_id).transpose()?,
            kind: NodeKind::from_i64(self.kind)
                .ok_or_else(|| StoreError::new(format!("unknown node kind {}", self.kind)))?,
            name: self.name,
            guid: <[u8; 16]>::try_from(self.guid.as_slice())
                .map_err(|_| StoreError::new("a node guid is not 16 bytes"))?,
            add_sn: serial(self.add_sn)?,
            delete_sn: serial(self.delete_sn)?,
            children: u32::try_from(self.children).unwrap_or(u32::MAX),
            created_at: from_unix(self.created_at),
            feed: None,
        })
    }
}

fn load_node(conn: &Connection, id: NodeId) -> Result<Option<Node>, StoreError> {
    let sql_text = format!("SELECT {NODE_COLUMNS} FROM news_node n WHERE n.id = ?1");
    let raw = sql(conn
        .prepare_cached(&sql_text)
        .and_then(|mut s| s.query_row(params![clamp_node(id)], raw_node).optional()))?;
    raw.map(RawNode::into_node).transpose()
}

fn load_article(conn: &Connection, id: ArticleId) -> Result<Option<Article>, StoreError> {
    let sql_text = format!("SELECT {ARTICLE_COLUMNS} FROM news_article WHERE id = ?1");
    let raw = sql(conn
        .prepare_cached(&sql_text)
        .and_then(|mut s| s.query_row(params![i64::from(id)], raw_article).optional()))?;
    raw.map(|r| r.into_article(conn)).transpose()
}

/// A node id as SQLite holds one. Ids past `i64::MAX` were never issued,
/// so clamping makes one a lookup that finds nothing.
fn clamp_node(id: NodeId) -> i64 {
    id.min(i64::MAX as u64) as i64
}

/// What a node's `kind` column says, or `None` when there is no such node.
fn kind_of(conn: &Connection, id: NodeId) -> Result<Option<NodeKind>, StoreError> {
    let kind: Option<i64> = sql(conn
        .prepare_cached("SELECT kind FROM news_node WHERE id = ?1")
        .and_then(|mut s| {
            s.query_row(params![clamp_node(id)], |r| r.get(0))
                .optional()
        }))?;
    kind.map(|k| {
        NodeKind::from_i64(k).ok_or_else(|| StoreError::new(format!("unknown node kind {k}")))
    })
    .transpose()
}

/// How many levels down from the root a node sits; a root-level node is
/// at 1. Walked in Rust rather than a recursive CTE: the depth is capped
/// at `max_node_depth`, so this is a handful of indexed lookups.
fn level(conn: &Connection, mut id: NodeId) -> Result<u16, StoreError> {
    let mut level = 0u16;
    loop {
        let parent: Option<Option<i64>> = sql(conn
            .prepare_cached("SELECT parent FROM news_node WHERE id = ?1")
            .and_then(|mut s| {
                s.query_row(params![clamp_node(id)], |r| r.get(0))
                    .optional()
            }))?;
        let Some(parent) = parent else {
            return Ok(level);
        };
        level = level.saturating_add(1);
        match parent {
            Some(p) => id = node_id(p)?,
            None => return Ok(level),
        }
    }
}

fn name_taken(
    conn: &Connection,
    parent: Option<NodeId>,
    name: &str,
    except: Option<NodeId>,
) -> Result<bool, StoreError> {
    let found: Option<i64> = sql(conn
        .prepare_cached(
            "SELECT 1 FROM news_node
              WHERE IFNULL(parent, 0) = ?1 AND name = ?2 AND id IS NOT ?3 LIMIT 1",
        )
        .and_then(|mut s| {
            s.query_row(
                params![parent.map_or(0, clamp_node), name, except.map(clamp_node)],
                |r| r.get(0),
            )
            .optional()
        }))?;
    Ok(found.is_some())
}

/// A write the sibling index refused is a name collision that raced the
/// check above it; anything else is the store failing.
fn unique_or(e: rusqlite::Error) -> NewsError {
    match e {
        rusqlite::Error::SqliteFailure(f, _)
            if f.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
        {
            NewsError::NameTaken
        }
        e => NewsError::Store(StoreError::new(e)),
    }
}

/// The first byte string past every path in root `r`'s thread, or `None`
/// for the last possible root, whose range runs to the end.
fn thread_end(root: ArticleId) -> Vec<u8> {
    match root.checked_add(1) {
        Some(n) => n.to_be_bytes().to_vec(),
        // The last id there is. Nothing can reply to it, since a reply's
        // id is higher than its parent's, so its thread is its own path
        // and a fifth byte of 0xFF is past it — and still a bound SQLite
        // can seek to, which `OR ?3 IS NULL` would not be.
        None => vec![0xFF; 5],
    }
}

/// Remove every article matching `which` (a predicate over
/// `news_article`, binding `?1`), with every reference either side of
/// them. Returns how many articles went.
fn remove_articles(conn: &Connection, which: &str, arg: i64) -> Result<u64, StoreError> {
    unindex(conn, which, arg)?;
    // The item stays seen; only its article is gone.
    sql(conn.execute(
        &format!(
            "UPDATE news_feed_item SET article = NULL
              WHERE article IN (SELECT id FROM news_article WHERE {which})"
        ),
        params![arg],
    ))?;
    release_attachments(conn, which, arg)?;
    sql(conn.execute(
        &format!(
            "DELETE FROM news_ref
              WHERE src IN (SELECT id FROM news_article WHERE {which})
                 OR dst IN (SELECT id FROM news_article WHERE {which})"
        ),
        params![arg],
    ))?;
    let gone = sql(conn.execute(
        &format!("DELETE FROM news_article WHERE {which}"),
        params![arg],
    ))?;
    Ok(gone as u64)
}

/// Give back the references the articles `which` names hold. Only the
/// blobs those articles name are touched, each counted on
/// `news_attach_hash`, so a category's deletion costs what it attached
/// rather than a scan of every attachment for every blob in the archive.
fn release_attachments(conn: &Connection, which: &str, arg: i64) -> Result<(), StoreError> {
    sql(conn.execute(
        &format!(
            "UPDATE news_blob SET refs = refs - (
               SELECT COUNT(*) FROM news_attach a
                WHERE a.hash = news_blob.hash AND a.article IN
                      (SELECT id FROM news_article WHERE {which})
             )
             WHERE hash IN (
               SELECT a.hash FROM news_attach a
                WHERE a.article IN (SELECT id FROM news_article WHERE {which})
             )"
        ),
        params![arg],
    ))?;
    sql(conn.execute(
        &format!(
            "DELETE FROM news_attach WHERE article IN
             (SELECT id FROM news_article WHERE {which})"
        ),
        params![arg],
    ))?;
    Ok(())
}

/// What a post's `guest_key` column holds: the key of the address a
/// guest's article came from (`hxd_core::news::GuestKeyer`), in hex, and
/// nothing for an account's, whose share is its login's.
fn guest_key(p: &NewPost) -> Option<String> {
    p.guest
        .filter(|_| p.author.login.is_none() && p.author.fingerprint.is_none())
        .map(|key| key.to_hex())
}

fn bump_delete_sn(conn: &Connection, category: i64) -> Result<(), StoreError> {
    sql(conn.execute(
        "UPDATE news_node SET delete_sn = (delete_sn + 1) % ?2 WHERE id = ?1",
        params![category, WRAP],
    ))?;
    Ok(())
}

// --- Subscriptions (docs/news.md §10.4) ---------------------------------
//
// A row is a scope and a cursor. Unread is counted from `news_article`
// every time it is asked — the thread's articles on `news_article_root`,
// a category's starters on `news_article_roots` — so a badge cannot
// drift from what it counts.

/// `?1`'s bind for a scope's target.
fn target_i64(scope: SubScope) -> i64 {
    match scope {
        SubScope::Thread(root) => i64::from(root),
        SubScope::Category(c) => clamp_node(c),
    }
}

/// The articles a scope is about, as a predicate over `news_article`
/// binding its target at `?1`: every article in a thread, the starters in
/// a category.
fn scope_sql(scope: SubScope) -> &'static str {
    match scope {
        SubScope::Thread(_) => "root = ?1",
        SubScope::Category(_) => "category = ?1 AND parent IS NULL",
    }
}

/// "Not written by `m`": the mailbox rule over an article's author
/// columns, binding [`bind`]'s value at `?n`. `IS` rather than `=`, because
/// a guest's article has no login, and `NULL = ?` would make it neither
/// someone's nor not.
fn not_by(m: &Mailbox, n: usize) -> String {
    match m.fingerprint {
        Some(_) => format!("login_fp IS NOT ?{n}"),
        None => format!("NOT (login_fp IS NULL AND login IS ?{n})"),
    }
}

/// The newest article in a scope, tombstones included — a cursor at a
/// tombstone is still a cursor past everything before it.
fn newest(conn: &Connection, scope: SubScope) -> Result<ArticleId, StoreError> {
    let n: Option<i64> = sql(conn.query_row(
        &format!(
            "SELECT MAX(id) FROM news_article WHERE {}",
            scope_sql(scope)
        ),
        params![target_i64(scope)],
        |r| r.get(0),
    ))?;
    Ok(n.map(article_id).transpose()?.unwrap_or(0))
}

fn unread(
    conn: &Connection,
    owner: &Mailbox,
    scope: SubScope,
    last_seen: ArticleId,
) -> Result<usize, StoreError> {
    let n: i64 = sql(conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM news_article
              WHERE {} AND id > ?2 AND deleted_at IS NULL AND {}",
            scope_sql(scope),
            not_by(owner, 3)
        ),
        params![target_i64(scope), i64::from(last_seen), bind(owner)],
        |r| r.get(0),
    ))?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// A post's audience and its counts (§10.5): every row on the thread `?1`
/// and on the category `?2`, each with its unread — what [`unread`]
/// counts — and how much of that is older than the article `?3`, the
/// catch-up rule's question (§10.7). One statement, the counts made by
/// the join, rather than two more queries per row under the connection's
/// lock. The author test is [`not_by`]'s mailbox rule, spelled against
/// each row's own owner columns; one arm per scope, so each join runs on
/// its own index.
const SUBSCRIBERS: &str = "
SELECT s.owner, s.owner_fp, s.scope, s.target, s.muted,
       COUNT(a.id), COUNT(CASE WHEN a.id < ?3 THEN 1 END),
       MIN(CASE WHEN a.id < ?3 THEN a.at END),
       MAX(CASE WHEN a.id < ?3 THEN a.at END)
  FROM news_sub s
  LEFT JOIN news_article a
         ON a.root = s.target AND a.id > s.last_seen AND a.deleted_at IS NULL
        AND CASE WHEN s.owner_fp IS NULL
                 THEN NOT (a.login_fp IS NULL AND a.login IS s.owner)
                 ELSE a.login_fp IS NOT s.owner_fp END
 WHERE s.scope = 0 AND s.target = ?1
 GROUP BY s.id
UNION ALL
SELECT s.owner, s.owner_fp, s.scope, s.target, s.muted,
       COUNT(a.id), COUNT(CASE WHEN a.id < ?3 THEN 1 END),
       MIN(CASE WHEN a.id < ?3 THEN a.at END),
       MAX(CASE WHEN a.id < ?3 THEN a.at END)
  FROM news_sub s
  LEFT JOIN news_article a
         ON a.category = s.target AND a.parent IS NULL
        AND a.id > s.last_seen AND a.deleted_at IS NULL
        AND CASE WHEN s.owner_fp IS NULL
                 THEN NOT (a.login_fp IS NULL AND a.login IS s.owner)
                 ELSE a.login_fp IS NOT s.owner_fp END
 WHERE s.scope = 1 AND s.target = ?2
 GROUP BY s.id";

/// A row of [`SUBSCRIBERS`]: owner, owner_fp, scope, target, muted,
/// unread, earlier, and the oldest and newest of those earlier articles
/// — the two the stale floor of §10.7 reads, aggregated in the same pass
/// rather than in a query of their own.
type AudienceRow = (
    String,
    Option<String>,
    i64,
    i64,
    bool,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
);

/// Is there something at `scope` to subscribe to?
fn check_target(conn: &Connection, scope: SubScope) -> Result<(), NewsError> {
    match scope {
        SubScope::Thread(root) => {
            let parent: Option<Option<i64>> = sql(conn
                .query_row(
                    "SELECT parent FROM news_article WHERE id = ?1",
                    params![i64::from(root)],
                    |r| r.get(0),
                )
                .optional())?;
            match parent {
                Some(None) => Ok(()),
                _ => Err(NewsError::NoSuchArticle),
            }
        }
        SubScope::Category(c) => match kind_of(conn, c)? {
            None => Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => Err(NewsError::NotACategory),
            Some(NodeKind::Category) => Ok(()),
        },
    }
}

/// A thread starter as a listing shows it, with what is under it.
fn head(conn: &Connection, raw: RawArticle) -> Result<ThreadHead, StoreError> {
    let article = raw.into_article(conn)?;
    let (count, last_at, last_id): (i64, i64, i64) = sql(conn
        .prepare_cached("SELECT COUNT(*), MAX(at), MAX(id) FROM news_article WHERE root = ?1")
        .and_then(|mut s| {
            s.query_row(params![i64::from(article.id)], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
        }))?;
    Ok(ThreadHead {
        replies: u32::try_from(count - 1).unwrap_or(0),
        last_at: from_unix(last_at),
        last_id: article_id(last_id)?,
        article,
    })
}

/// `owner`'s row for `scope`: its id and cursor.
fn sub_row(
    conn: &Connection,
    owner: &Mailbox,
    scope: SubScope,
) -> Result<Option<(i64, ArticleId)>, StoreError> {
    let row: Option<(i64, i64)> = sql(conn
        .query_row(
            &format!(
                "SELECT id, last_seen FROM news_sub
                  WHERE {} AND scope = ?2 AND target = ?3",
                mailbox_sql(owner, "owner", 1)
            ),
            params![bind(owner), scope.kind_i64(), target_i64(scope)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional())?;
    row.map(|(id, seen)| Ok((id, article_id(seen)?)))
        .transpose()
}

/// A new row for `owner`, caught up, or `TooManySubs`. Inside the
/// caller's transaction, so the count and the insert see one database.
/// Answers its cursor.
fn add_sub(
    conn: &Connection,
    owner: &Mailbox,
    scope: SubScope,
    auto: bool,
    muted: bool,
    max_subs: usize,
    at: SystemTime,
) -> Result<ArticleId, NewsError> {
    check_target(conn, scope)?;
    let held: i64 = sql(conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM news_sub WHERE {}",
            mailbox_sql(owner, "owner", 1)
        ),
        params![bind(owner)],
        |r| r.get(0),
    ))?;
    if usize::try_from(held).unwrap_or(usize::MAX) >= max_subs {
        return Err(NewsError::TooManySubs);
    }
    let last_seen = newest(conn, scope)?;
    sql(conn.execute(
        "INSERT INTO news_sub (owner, owner_fp, scope, target, auto, muted, last_seen, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            owner.login,
            owner.fingerprint.as_ref().map(fp_hex),
            scope.kind_i64(),
            target_i64(scope),
            auto,
            muted,
            i64::from(last_seen),
            unix(at),
        ],
    ))?;
    Ok(last_seen)
}

/// Rows whose thread or category has gone. Run inside every write that
/// removes either, so a `news_subs` listing never names nothing and a
/// dead row never counts against `max_subs`.
fn drop_orphan_subs(conn: &Connection) -> Result<(), StoreError> {
    sql(conn.execute(
        "DELETE FROM news_sub
          WHERE (scope = 0 AND NOT EXISTS (SELECT 1 FROM news_article a
                                            WHERE a.id = news_sub.target AND a.parent IS NULL))
             OR (scope = 1 AND NOT EXISTS (SELECT 1 FROM news_node n
                                            WHERE n.id = news_sub.target))",
        [],
    ))?;
    Ok(())
}

fn sub_owner(login: String, fp: Option<String>) -> Result<Mailbox, StoreError> {
    Ok(Mailbox {
        login,
        fingerprint: fp.as_deref().map(fp_from_hex).transpose()?,
    })
}

fn scope_of(kind: i64, target: i64) -> Result<SubScope, StoreError> {
    SubScope::from_parts(kind, target)
        .ok_or_else(|| StoreError::new(format!("news_sub scope {kind} target {target}")))
}

// --- The search index (docs/news.md §6) ---------------------------------
//
// **It holds live articles and only those.** An external-content index
// trusts the table to stay in step with it, so every write that makes or
// unmakes a live article writes the index in the same transaction: a post
// adds its row, and a tombstone, a category deletion and retention take
// theirs out — with the values it was indexed under, read off the row
// itself before the row changes. Tombstones are never in it, which is why
// every removal skips them.

/// Every live article, as the index reads it.
const INDEX_LIVE: &str = "INSERT INTO news_fts (rowid, subject, search_body, author)
  SELECT id, subject, search_body, author FROM news_article WHERE deleted_at IS NULL";

fn index_article(conn: &Connection, id: ArticleId) -> Result<(), StoreError> {
    sql(conn.execute(
        "INSERT INTO news_fts (rowid, subject, search_body, author)
         SELECT id, subject, search_body, author FROM news_article WHERE id = ?1",
        params![i64::from(id)],
    ))?;
    Ok(())
}

/// Take every live article matching `which` (binding `?1`) out of the
/// index. Called before the rows change, so what it reads is what was
/// indexed.
fn unindex(conn: &Connection, which: &str, arg: i64) -> Result<(), StoreError> {
    sql(conn.execute(
        &format!(
            "INSERT INTO news_fts (news_fts, rowid, subject, search_body, author)
             SELECT 'delete', id, subject, search_body, author FROM news_article
              WHERE ({which}) AND deleted_at IS NULL"
        ),
        params![arg],
    ))?;
    Ok(())
}

/// The compiled query as an FTS5 expression. Every word is letters and
/// digits (the grammar made sure of it), so a word inside quotes needs no
/// escaping and nothing here can be a syntax error. `None` when there is
/// nothing to look for — exclusions alone are not something FTS5 accepts,
/// and not something worth asking it.
fn fts_expression(q: &hxd_core::news::CompiledQuery) -> Option<String> {
    use hxd_core::news::{Field, Term};
    let render = |t: &Term| {
        let mut phrase = format!("\"{}\"", t.words.join(" "));
        if t.prefix {
            phrase.push_str(" *");
        }
        match t.field {
            Field::Any => phrase,
            Field::Subject => format!("subject : {phrase}"),
            Field::Author => format!("author : {phrase}"),
        }
    };
    let wanted: Vec<String> = q.terms.iter().filter(|t| !t.negated).map(render).collect();
    if wanted.is_empty() {
        return None;
    }
    let mut expr = format!("({})", wanted.join(" AND "));
    for t in q.terms.iter().filter(|t| t.negated) {
        expr.push_str(&format!(" NOT ({})", render(t)));
    }
    Some(expr)
}

/// The tokenizer `news_fts` was made with (lib.rs, schema version 4).
pub(crate) const TOKENIZER: &str = "unicode61 remove_diacritics 2";

/// The query without the terms the index's tokenizer finds nothing in.
/// The grammar's words are letters and digits by Rust's reckoning, and
/// `unicode61` disagrees at the edges: a lone vowel sign or combining
/// mark is a word to one and a separator to the other. A phrase of
/// nothing matches nothing, and ANDed with the rest it would take the
/// whole query down with it; dropped, it is what the grammar does with a
/// term that has no words at all.
///
/// The tokenizer is asked directly, through a temporary table it is the
/// tokenizer of, so what counts as a token here is what counts in the
/// index, and nothing about it lives in the database file.
fn searchable(
    conn: &Connection,
    q: &hxd_core::news::CompiledQuery,
) -> Result<hxd_core::news::CompiledQuery, StoreError> {
    sql(conn.execute_batch(&format!(
        "CREATE VIRTUAL TABLE IF NOT EXISTS temp.news_query
           USING fts5(words, tokenize = '{TOKENIZER}');
         CREATE VIRTUAL TABLE IF NOT EXISTS temp.news_query_tokens
           USING fts5vocab(temp, news_query, instance);
         DELETE FROM temp.news_query;"
    )))?;
    for (i, t) in (1i64..).zip(&q.terms) {
        sql(conn.execute(
            "INSERT INTO temp.news_query (rowid, words) VALUES (?1, ?2)",
            params![i, t.words.join(" ")],
        ))?;
    }
    let tokened: std::collections::HashSet<i64> = {
        let mut stmt = sql(conn.prepare_cached("SELECT DISTINCT doc FROM temp.news_query_tokens"))?;
        let rows = sql(stmt.query_map([], |r| r.get(0)))?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(StoreError::new)?
    };
    sql(conn.execute("DELETE FROM temp.news_query", []))?;
    Ok(hxd_core::news::CompiledQuery {
        terms: (1i64..)
            .zip(&q.terms)
            .filter(|(i, _)| tokened.contains(i))
            .map(|(_, t)| t.clone())
            .collect(),
    })
}

/// Where `snippet()` puts its marks: two bytes that never occur in UTF-8,
/// taken back out here and turned into byte ranges, so what leaves the
/// store is text and offsets rather than markup. Any character would do
/// until a body carried it — every one is valid in a body, and a body is
/// stored as typed — and these are the markers no body can.
const MARK_OPEN: u8 = 0xfe;
const MARK_CLOSE: u8 = 0xff;

/// A snippet without its markers, and the ranges they bracketed.
fn unmark(marked: &[u8]) -> Result<(String, Vec<(u32, u32)>), StoreError> {
    let mut text = Vec::with_capacity(marked.len());
    let mut marks = Vec::new();
    let mut open = None;
    for &b in marked {
        match b {
            MARK_OPEN => open = Some(text.len()),
            MARK_CLOSE => {
                if let Some(start) = open.take() {
                    marks.push((start as u32, text.len() as u32));
                }
            }
            b => text.push(b),
        }
    }
    let text = String::from_utf8(text).map_err(StoreError::new)?;
    Ok((text, marks))
}

struct RawHit {
    id: i64,
    subject: String,
    nick: String,
    category: i64,
    root: i64,
    at: i64,
    snippet: Vec<u8>,
}

impl NewsStore for SqliteStore {
    fn nodes(&self, parent: Option<NodeId>) -> Result<Vec<Node>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let sql_text = format!(
            "SELECT {NODE_COLUMNS} FROM news_node n WHERE IFNULL(n.parent, 0) = ?1 ORDER BY n.name"
        );
        let mut stmt = sql(conn.prepare_cached(&sql_text))?;
        let rows = sql(stmt.query_map(params![parent.map_or(0, clamp_node)], raw_node))?;
        rows.map(|r| sql(r).and_then(RawNode::into_node)).collect()
    }

    fn node(&self, id: NodeId) -> Result<Option<Node>, StoreError> {
        let conn = self.conn.lock().unwrap();
        load_node(&conn, id)
    }

    fn create_node(&self, n: &NewNode, max_depth: u16) -> Result<Node, NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let level = match n.parent {
            None => 1,
            Some(p) => match kind_of(&tx, p)? {
                None => return Err(NewsError::NoSuchNode),
                Some(NodeKind::Category) => return Err(NewsError::NotACategory),
                Some(NodeKind::Bundle) => level(&tx, p)?.saturating_add(1),
            },
        };
        if level > max_depth {
            return Err(NewsError::TooDeep);
        }
        if name_taken(&tx, n.parent, &n.name, None)? {
            return Err(NewsError::NameTaken);
        }
        let guid_taken = sql(tx
            .prepare_cached("SELECT 1 FROM news_node WHERE guid = ?1")
            .and_then(|mut stmt| {
                stmt.query_row(params![n.guid.as_slice()], |r| r.get::<_, i64>(0))
                    .optional()
            }))?;
        if guid_taken.is_some() {
            return Err(NewsError::Store(StoreError::new(
                "a node holds that guid already",
            )));
        }
        tx.execute(
            "INSERT INTO news_node (parent, kind, name, guid, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                n.parent.map(clamp_node),
                n.kind.as_i64(),
                n.name,
                n.guid.as_slice(),
                unix(n.at)
            ],
        )
        .map_err(unique_or)?;
        let id = node_id(tx.last_insert_rowid())?;
        let node = load_node(&tx, id)?.ok_or_else(|| StoreError::new("a node vanished"))?;
        sql(tx.commit())?;
        Ok(node)
    }

    fn rename_node(&self, id: NodeId, name: &str) -> Result<Node, NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let node = load_node(&tx, id)?.ok_or(NewsError::NoSuchNode)?;
        if name_taken(&tx, node.parent, name, Some(id))? {
            return Err(NewsError::NameTaken);
        }
        tx.execute(
            "UPDATE news_node SET name = ?1 WHERE id = ?2",
            params![name, clamp_node(id)],
        )
        .map_err(unique_or)?;
        let node = load_node(&tx, id)?.ok_or_else(|| StoreError::new("a node vanished"))?;
        sql(tx.commit())?;
        Ok(node)
    }

    fn delete_node(&self, id: NodeId) -> Result<u64, NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let gone = match kind_of(&tx, id)? {
            None => return Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => {
                let child: Option<i64> = sql(tx
                    .query_row(
                        "SELECT 1 FROM news_node WHERE IFNULL(parent, 0) = ?1 LIMIT 1",
                        params![clamp_node(id)],
                        |r| r.get(0),
                    )
                    .optional())?;
                if child.is_some() {
                    return Err(NewsError::NotEmpty);
                }
                0
            }
            Some(NodeKind::Category) => remove_articles(&tx, "category = ?1", clamp_node(id))?,
        };
        sql(tx.execute(
            "DELETE FROM news_node WHERE id = ?1",
            params![clamp_node(id)],
        ))?;
        drop_orphan_subs(&tx)?;
        sql(tx.commit())?;
        Ok(gone)
    }

    fn post(&self, p: &NewPost, max_depth: u16, max_refs: usize) -> Result<Posted, NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        match kind_of(&tx, p.category)? {
            None => return Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => return Err(NewsError::NotACategory),
            Some(NodeKind::Category) => {}
        }
        let (parent_path, depth, root) = match p.parent {
            None => (Vec::new(), 0u16, None),
            Some(pid) => {
                let found: Option<(i64, i64, Vec<u8>, i64)> = sql(tx
                    .query_row(
                        "SELECT category, depth, path, root FROM news_article WHERE id = ?1",
                        params![i64::from(pid)],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional())?;
                let (category, depth, path, root) = found.ok_or(NewsError::NoSuchArticle)?;
                if category != clamp_node(p.category) {
                    return Err(NewsError::WrongCategory);
                }
                let depth = u16::try_from(depth)
                    .map_err(|_| StoreError::new(format!("depth {depth} is not a u16")))?
                    .saturating_add(1);
                if depth > max_depth {
                    return Err(NewsError::TooDeep);
                }
                (path, depth, Some(article_id(root)?))
            }
        };
        // The path needs the id and the id needs the row, so the row goes
        // in with placeholders and is finished inside the same
        // transaction; nothing outside it ever sees the placeholder.
        sql(tx.execute(
            "INSERT INTO news_article
               (category, parent, root, path, depth, nick, login, login_fp,
                subject, body, mime, plain, at, guest_key, feed,
                signed, signed_content, signed_by, signed_id)
             VALUES (?1, ?2, 0, X'', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ?16, ?17)",
            params![
                clamp_node(p.category),
                p.parent.map(i64::from),
                i64::from(depth),
                p.author.nick,
                p.author.login,
                p.author.fingerprint.as_ref().map(fp_hex),
                p.subject,
                p.body,
                p.mime.mime(),
                p.plain,
                unix(p.at),
                guest_key(p),
                p.feed.map(|f| f.feed as i64),
                p.signed.as_ref().map(|s| &s.form),
                p.signed.as_ref().map(|s| &s.content[..]),
                p.signed.as_ref().map(|s| &s.signer[..]),
                p.signed.as_ref().map(|s| &s.id[..]),
            ],
        ))?;
        // Past u32 is an article the legacy wire cannot name (§3.2). The
        // transaction rolls back when `tx` drops.
        let id = ArticleId::try_from(tx.last_insert_rowid())
            .map_err(|_| NewsError::Store(StoreError::new("article ids exhausted")))?;
        let root = root.unwrap_or(id);
        let mut path = parent_path;
        path.extend_from_slice(&id.to_be_bytes());
        sql(tx.execute(
            "UPDATE news_article SET root = ?1, path = ?2 WHERE id = ?3",
            params![i64::from(root), path, i64::from(id)],
        ))?;
        let mut kept: Vec<ArticleId> = Vec::new();
        for &dst in &p.refs {
            if kept.len() >= max_refs {
                break;
            }
            if kept.contains(&dst) || dst == id {
                continue;
            }
            let exists: Option<i64> = sql(tx
                .query_row(
                    "SELECT 1 FROM news_article WHERE id = ?1",
                    params![i64::from(dst)],
                    |r| r.get(0),
                )
                .optional())?;
            if exists.is_some() {
                sql(tx.execute(
                    "INSERT INTO news_ref (src, dst, ord) VALUES (?1, ?2, ?3)",
                    params![i64::from(id), i64::from(dst), kept.len() as i64],
                ))?;
                kept.push(dst);
            }
        }
        sql(tx.execute(
            "UPDATE news_node SET add_sn = (add_sn + 1) % ?2 WHERE id = ?1",
            params![clamp_node(p.category), WRAP],
        ))?;
        if let Some(f) = p.feed {
            sql(tx.execute(
                "INSERT INTO news_feed_item (feed, key, article, hash, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (feed, key) DO UPDATE
                   SET article = excluded.article, hash = excluded.hash,
                       last_seen = excluded.last_seen",
                params![
                    f.feed as i64,
                    f.key.as_slice(),
                    i64::from(id),
                    f.hash.as_slice(),
                    unix(f.seen)
                ],
            ))?;
        }
        // In the article's transaction, so no later article is given an
        // id before the row exists. It starts at this one, the thread's
        // newest.
        if let Some(f) = &p.follow {
            let thread = SubScope::Thread(root);
            if sub_row(&tx, &f.owner, thread)?.is_none() {
                match add_sub(&tx, &f.owner, thread, true, false, f.max_subs, p.at) {
                    Ok(_) | Err(NewsError::TooManySubs) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let mut names = Vec::new();
        for (ord, handle) in p.attachments.iter().enumerate() {
            if p.attachments[..ord].contains(handle) {
                return Err(NewsError::NoSuchMedia);
            }
            let owner = p.attachment_owner.as_ref().ok_or(NewsError::NoSuchMedia)?;
            let row: Option<(Option<i64>, i64, Option<String>)> = sql(tx
                .query_row(
                    &format!(
                        "SELECT article, staged_at, name FROM news_attach
                          WHERE handle = ?1 AND {}",
                        mailbox_sql(owner, "uploader", 2)
                    ),
                    params![handle.as_slice(), bind(owner)],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional())?;
            let Some((None, staged_at, name)) = row else {
                return Err(NewsError::NoSuchMedia);
            };
            if staged_at < unix(p.attachment_cutoff) {
                return Err(NewsError::NoSuchMedia);
            }
            sql(tx.execute(
                "UPDATE news_attach SET article = ?1, ord = ?2 WHERE handle = ?3",
                params![i64::from(id), ord as i64, handle.as_slice()],
            ))?;
            if let Some(name) = name {
                names.push(name);
            }
        }
        if !names.is_empty() {
            sql(tx.execute(
                "UPDATE news_article SET attach_names = ?1 WHERE id = ?2",
                params![names.join("\n"), i64::from(id)],
            ))?;
        }
        index_article(&tx, id)?;
        sql(tx.commit())?;
        Ok(Posted { id, root })
    }

    fn article(&self, id: ArticleId) -> Result<Option<Article>, StoreError> {
        let conn = self.conn.lock().unwrap();
        load_article(&conn, id)
    }

    /// Through `news_article_signed`.
    fn find_signed(
        &self,
        signer: &[u8; 32],
        id: &[u8; 16],
    ) -> Result<Option<(ArticleId, [u8; 32])>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let found: Option<(i64, Vec<u8>)> = sql(conn
            .prepare_cached(
                "SELECT id, signed_content FROM news_article
                  WHERE signed_by = ?1 AND signed_id = ?2",
            )
            .and_then(|mut stmt| {
                stmt.query_row(params![&signer[..], &id[..]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()
            }))?;
        found
            .map(|(article, content)| {
                let content = content
                    .try_into()
                    .map_err(|_| StoreError::new("a signed article's content is not 32 bytes"))?;
                Ok((article_id(article)?, content))
            })
            .transpose()
    }

    fn threads(&self, q: &ThreadQuery) -> Result<ThreadPage, NewsError> {
        if q.limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        let conn = self.conn.lock().unwrap();
        match kind_of(&conn, q.category)? {
            None => return Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => return Err(NewsError::NotACategory),
            Some(NodeKind::Category) => {}
        }
        // Ascending when paging forward, so the page is the threads
        // nearest the cursor; descending otherwise. Reversed afterwards,
        // so either way a page reads newest first.
        let order = if q.after.is_some() { "ASC" } else { "DESC" };
        // Both cursors are always bound, an absent one as the end of the
        // id space, so the roots index is a range scan either way. An
        // `?2 IS NULL OR` bound is one SQLite cannot seek to, and a deep
        // page would walk every newer thread to reach its own.
        let sql_text = format!(
            "SELECT {ARTICLE_COLUMNS} FROM news_article a
              WHERE a.category = ?1 AND a.parent IS NULL
                AND a.id < ?2 AND a.id > ?3
                AND EXISTS (SELECT 1 FROM news_article d
                             WHERE d.root = a.id AND d.deleted_at IS NULL)
              ORDER BY a.id {order} LIMIT ?4"
        );
        let take = q.limit.saturating_add(1).min(i64::MAX as usize) as i64;
        let raws: Vec<RawArticle> = {
            let mut stmt = sql(conn.prepare_cached(&sql_text))?;
            let rows = sql(stmt.query_map(
                params![
                    clamp_node(q.category),
                    q.before.map_or(i64::MAX, i64::from),
                    q.after.map_or(0, i64::from),
                    take
                ],
                raw_article,
            ))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let has_more = raws.len() > q.limit;
        let mut threads = Vec::with_capacity(raws.len().min(q.limit));
        for raw in raws.into_iter().take(q.limit) {
            threads.push(head(&conn, raw)?);
        }
        if q.after.is_some() {
            threads.reverse();
        }
        Ok(ThreadPage { threads, has_more })
    }

    fn thread(
        &self,
        root: ArticleId,
        after: Option<ArticleId>,
        snapshot: Option<ArticleId>,
        limit: usize,
    ) -> Result<ArticlePage, NewsError> {
        if limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        let conn = self.conn.lock().unwrap();
        let starter: Option<(i64, Option<i64>, Option<i64>)> = sql(conn
            .query_row(
                "SELECT category, parent,
                        (SELECT MAX(id) FROM news_article WHERE root = ?1)
                   FROM news_article WHERE id = ?1",
                params![i64::from(root)],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional())?;
        let (category, newest) = match starter {
            Some((category, None, Some(newest))) => (category, article_id(newest)?),
            _ => return Err(NewsError::NoSuchArticle),
        };
        let snapshot = snapshot.unwrap_or(newest);
        if snapshot < root {
            return Err(NewsError::BadRequest("The snapshot predates this thread."));
        }
        // The cursor is a place in this thread, so it has to be in it.
        let from: Vec<u8> = match after {
            None => Vec::new(),
            Some(id) => {
                let found: Option<(i64, Vec<u8>)> = sql(conn
                    .query_row(
                        "SELECT root, path FROM news_article WHERE id = ?1",
                        params![i64::from(id)],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional())?;
                let path = match found {
                    Some((r, path)) if r == i64::from(root) => path,
                    _ => return Err(NewsError::NoSuchArticle),
                };
                if id > snapshot {
                    return Err(NewsError::BadRequest("The cursor is past this snapshot."));
                }
                path
            }
        };
        let take = limit.saturating_add(1).min(i64::MAX as usize) as i64;
        let sql_text = format!(
            "SELECT {ARTICLE_COLUMNS} FROM news_article
              WHERE category = ?1 AND path >= ?2 AND path < ?3 AND path > ?4
                AND id <= ?5
              ORDER BY path LIMIT ?6"
        );
        let raws: Vec<RawArticle> = {
            let mut stmt = sql(conn.prepare_cached(&sql_text))?;
            let rows = sql(stmt.query_map(
                params![
                    category,
                    root.to_be_bytes().as_slice(),
                    thread_end(root),
                    from,
                    i64::from(snapshot),
                    take
                ],
                raw_article,
            ))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let has_more = raws.len() > limit;
        let articles = raws
            .into_iter()
            .take(limit)
            .map(|r| r.into_article(&conn))
            .collect::<Result<_, _>>()?;
        Ok(ArticlePage {
            articles,
            has_more,
            snapshot,
        })
    }

    fn tombstone(
        &self,
        id: ArticleId,
        by: &str,
        at: SystemTime,
    ) -> Result<Option<Article>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let Some(before) = load_article(&tx, id)?.filter(|a| !a.deleted) else {
            return Ok(None);
        };
        sql(tx.execute(
            "DELETE FROM news_ref WHERE src = ?1",
            params![i64::from(id)],
        ))?;
        // Out of the index before its words go: a deletion that left the
        // body findable would not be one (§11).
        unindex(&tx, "id = ?1", i64::from(id))?;
        release_attachments(&tx, "id = ?1", i64::from(id))?;
        sql(tx.execute(
            "UPDATE news_article
                SET subject = '', body = '', plain = NULL, attach_names = NULL, nick = '',
                    login = NULL, login_fp = NULL, guest_key = NULL,
                    signed = NULL, signed_content = NULL, signed_by = NULL, signed_id = NULL,
                    deleted_at = ?1, deleted_by = ?2
              WHERE id = ?3",
            params![unix(at), by, i64::from(id)],
        ))?;
        bump_delete_sn(&tx, clamp_node(before.category))?;
        sql(tx.commit())?;
        Ok(Some(before))
    }

    fn articles_by(&self, who: &Mailbox, since: SystemTime) -> Result<Vec<ArticleId>, StoreError> {
        let conn = self.conn.lock().unwrap();
        // `news_article_author` is (login_fp, login, id): the mailbox rule
        // over the author's two columns, as the inbox keys its rows.
        let query = format!(
            "SELECT id FROM news_article
              WHERE {} AND deleted_at IS NULL AND at >= ?2
              ORDER BY id ASC",
            mailbox_sql(who, "login", 1)
        );
        let mut stmt = sql(conn.prepare_cached(&query))?;
        let rows = sql(stmt.query_map(params![bind(who), unix(since)], |r| r.get::<_, i64>(0)))?;
        rows.map(|r| {
            let id = sql(r)?;
            ArticleId::try_from(id)
                .map_err(|_| StoreError::new(format!("article id {id} is not an id")))
        })
        .collect()
    }

    fn usage(&self) -> Result<NewsUsage, StoreError> {
        let conn = self.conn.lock().unwrap();
        // One row the triggers of schema version 11 keep, so a post's
        // check reads two integers rather than every body in the archive.
        let (articles, bytes) = sql(conn
            .prepare_cached("SELECT articles, bytes FROM news_usage WHERE id = 1")
            .and_then(|mut stmt| {
                stmt.query_row([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            }))?;
        Ok(NewsUsage {
            articles: articles.max(0) as u64,
            bytes: bytes.max(0) as u64,
        })
    }

    fn written_by(&self, who: &Writer) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap();
        // `news_article_author` again, led by the author's key, and for
        // the guests `news_article_guest` (schema version 13), led by the
        // address's key over the rows carrying the two NULLs every guest
        // row does. `IS` rather than `=`, so the guests with no key are
        // a pool of their own rather than nobody's.
        let n: i64 = match who {
            Writer::Account(who) => {
                let query = format!(
                    "SELECT COUNT(*) FROM news_article WHERE {} AND deleted_at IS NULL",
                    mailbox_sql(who, "login", 1)
                );
                sql(conn
                    .prepare_cached(&query)
                    .and_then(|mut stmt| stmt.query_row(params![bind(who)], |r| r.get(0))))?
            }
            Writer::Guest(key) => sql(conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM news_article
                      WHERE login_fp IS NULL AND login IS NULL AND guest_key IS ?1
                        AND deleted_at IS NULL AND feed IS NULL",
                )
                .and_then(|mut stmt| {
                    stmt.query_row(params![key.map(|k| k.to_hex())], |r| r.get(0))
                }))?,
        };
        Ok(n.max(0) as u64)
    }

    fn refs_to(&self, id: ArticleId, limit: usize) -> Result<Vec<Reference>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = sql(conn.prepare_cached(
            "SELECT s.id, s.subject, s.nick, s.at, s.deleted_at IS NOT NULL
               FROM news_ref r JOIN news_article s ON s.id = r.src
              WHERE r.dst = ?1 ORDER BY r.src DESC LIMIT ?2",
        ))?;
        let rows = sql(stmt.query_map(
            params![i64::from(id), limit.min(i64::MAX as usize) as i64],
            raw_reference,
        ))?;
        rows.map(|r| sql(r).and_then(RawReference::into_reference))
            .collect()
    }

    fn prune(&self, max_age: Duration, now: SystemTime) -> Result<u64, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let stale: Vec<(i64, i64)> = {
            let mut stmt = sql(tx.prepare(
                "SELECT root, MIN(category) FROM news_article
                  GROUP BY root HAVING MAX(at) < ?1",
            ))?;
            let rows = sql(stmt.query_map(params![cutoff(now, max_age)], |r| {
                Ok((r.get(0)?, r.get(1)?))
            }))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let mut gone = 0;
        let mut touched: Vec<i64> = Vec::new();
        for (root, category) in stale {
            gone += remove_articles(&tx, "root = ?1", root)?;
            if !touched.contains(&category) {
                touched.push(category);
            }
        }
        for category in touched {
            bump_delete_sn(&tx, category)?;
        }
        drop_orphan_subs(&tx)?;
        sql(tx.commit())?;
        Ok(gone)
    }

    fn search(
        &self,
        q: &hxd_core::news::SearchQuery,
    ) -> Result<hxd_core::news::SearchPage, StoreError> {
        use hxd_core::news::{Hit, SearchOrder, SearchPage};
        use rusqlite::types::Value;
        let conn = self.conn.lock().unwrap();
        let terms = searchable(&conn, &q.terms)?;
        let Some(expr) = fts_expression(&terms) else {
            return Ok(SearchPage::default());
        };
        // Built from the query's shape, never its text: every value the
        // user chose is a bound parameter.
        let mut filter = String::new();
        let mut binds: Vec<Value> = vec![Value::Text(expr)];
        if let Some(categories) = &q.categories {
            if categories.is_empty() {
                return Ok(SearchPage::default());
            }
            filter.push_str(" AND a.category IN (");
            filter.push_str(&vec!["?"; categories.len()].join(", "));
            filter.push(')');
            binds.extend(categories.iter().map(|c| Value::Integer(clamp_node(*c))));
        }
        if let Some(t) = q.before {
            filter.push_str(" AND a.at < ?");
            binds.push(Value::Integer(unix(t)));
        }
        if let Some(t) = q.after {
            filter.push_str(" AND a.at > ?");
            binds.push(Value::Integer(unix(t)));
        }
        let from = format!(
            "FROM news_fts JOIN news_article a ON a.id = news_fts.rowid
             WHERE news_fts MATCH ?{filter}"
        );
        let total: i64 = sql(conn.query_row(
            &format!("SELECT COUNT(*) {from}"),
            rusqlite::params_from_iter(binds.iter()),
            |r| r.get(0),
        ))?;
        let mut hits = Vec::new();
        if q.limit > 0 {
            // BM25 with the subject weighted ten to the body's one and the
            // author three (§6.3); ties, and the recent order, newest first.
            let order = match q.order {
                SearchOrder::Relevance => "bm25(news_fts, 10.0, 1.0, 3.0), a.id DESC",
                SearchOrder::Recent => "a.id DESC",
            };
            let sql_text = format!(
                "SELECT a.id, a.subject, a.nick, a.category, a.root, a.at,
                        snippet(news_fts, 1, CAST(X'fe' AS TEXT), CAST(X'ff' AS TEXT),
                                '…', 16)
                 {from} ORDER BY {order} LIMIT ? OFFSET ?"
            );
            let mut all = binds.clone();
            all.push(Value::Integer(q.limit.min(i64::MAX as usize) as i64));
            all.push(Value::Integer(q.offset.min(i64::MAX as usize) as i64));
            let mut stmt = sql(conn.prepare(&sql_text))?;
            let rows = sql(stmt.query_map(rusqlite::params_from_iter(all.iter()), |r| {
                Ok(RawHit {
                    id: r.get(0)?,
                    subject: r.get(1)?,
                    nick: r.get(2)?,
                    category: r.get(3)?,
                    root: r.get(4)?,
                    at: r.get(5)?,
                    // As bytes: with its markers in, it is not UTF-8.
                    snippet: match r.get_ref(6)? {
                        rusqlite::types::ValueRef::Text(b) => b.to_vec(),
                        _ => Vec::new(),
                    },
                })
            }))?;
            for row in rows {
                let raw = sql(row)?;
                let (snippet, marks) = unmark(&raw.snippet)?;
                hits.push(Hit {
                    article: article_id(raw.id)?,
                    root: article_id(raw.root)?,
                    category: node_id(raw.category)?,
                    subject: raw.subject,
                    author_nick: raw.nick,
                    at: from_unix(raw.at),
                    snippet,
                    marks,
                });
            }
        }
        Ok(SearchPage {
            hits,
            total: u32::try_from(total).unwrap_or(u32::MAX),
            capped: false,
        })
    }

    fn reindex(&self) -> Result<u64, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute("INSERT INTO news_fts (news_fts) VALUES ('delete-all')", []))?;
        let indexed = sql(tx.execute(INDEX_LIVE, []))?;
        sql(tx.commit())?;
        Ok(indexed as u64)
    }

    fn listing(&self, category: NodeId, limit: usize) -> Result<Vec<Listed>, NewsError> {
        let conn = self.conn.lock().unwrap();
        match kind_of(&conn, category)? {
            None => return Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => return Err(NewsError::NotACategory),
            Some(NodeKind::Category) => {}
        }
        // Which threads, newest first, stopping at the first that does
        // not fit: a count per thread from the roots index, not a row per
        // article, since most of a big category is never listed.
        let mut roots: Vec<(i64, usize)> = Vec::new();
        {
            let mut stmt = sql(conn.prepare_cached(
                "SELECT a.id, (SELECT COUNT(*) FROM news_article d WHERE d.root = a.id)
                   FROM news_article a
                  WHERE a.category = ?1 AND a.parent IS NULL
                    AND EXISTS (SELECT 1 FROM news_article d
                                 WHERE d.root = a.id AND d.deleted_at IS NULL)
                  ORDER BY a.id DESC",
            ))?;
            let mut rows = sql(stmt.query(params![clamp_node(category)]))?;
            let mut total = 0usize;
            while let Some(row) = sql(rows.next())? {
                let (root, count): (i64, i64) = (sql(row.get(0))?, sql(row.get(1))?);
                let count = usize::try_from(count).unwrap_or(0);
                if !roots.is_empty() && total + count > limit {
                    break;
                }
                roots.push((root, count));
                total += count;
                if total >= limit {
                    break;
                }
            }
        }
        // Each text is measured as its row goes by and not kept. SQLite's
        // `length` would count the characters without reading them out,
        // but it stops at a NUL, which a body may hold, and so does every
        // string function that might have hidden one from it.
        let mut stmt = sql(conn.prepare_cached(
            "SELECT id, parent, root, at, subject, nick, mime, deleted_at IS NOT NULL,
                    body, plain
               FROM news_article
              WHERE category = ?1 AND path >= ?2 AND path < ?3
              ORDER BY path LIMIT ?4",
        ))?;
        let mut images = sql(conn.prepare_cached(
            "SELECT b.derivative_mime, b.derivative
               FROM news_attach a JOIN news_blob b ON b.hash = a.hash
              WHERE a.article = ?1 ORDER BY a.ord",
        ))?;
        let mut out = Vec::new();
        for (root, _) in roots {
            let root = article_id(root)?;
            let room = limit.saturating_sub(out.len()).min(i64::MAX as usize) as i64;
            let mut rows = sql(stmt.query(params![
                clamp_node(category),
                root.to_be_bytes().as_slice(),
                thread_end(root),
                room
            ]))?;
            while let Some(row) = sql(rows.next())? {
                let mime: String = sql(row.get(6))?;
                out.push(Listed {
                    id: article_id(sql(row.get(0))?)?,
                    parent: sql(row.get::<_, Option<i64>>(1))?
                        .map(article_id)
                        .transpose()?,
                    root: article_id(sql(row.get(2))?)?,
                    at: from_unix(sql(row.get(3))?),
                    subject: sql(row.get(4))?,
                    nick: sql(row.get(5))?,
                    mime: BodyType::from_mime(&mime)
                        .ok_or_else(|| StoreError::new(format!("unknown body type {mime:?}")))?,
                    deleted: sql(row.get(7))?,
                    body_len: TextLen::of(sql(row.get_ref(8))?.as_str().map_err(StoreError::new)?),
                    plain_len: sql(row.get_ref(9))?
                        .as_str_or_null()
                        .map_err(StoreError::new)?
                        .map(TextLen::of),
                    images: Vec::new(),
                });
                let listed = out.last_mut().expect("just pushed");
                if !listed.deleted {
                    let rows = sql(images
                        .query_map(params![listed.id], |r| Ok(legacy_of(r.get(0)?, r.get(1)?))))?;
                    for image in rows {
                        if let Some(image) = sql(image)? {
                            if !listed.images.iter().any(|(m, _)| *m == image.0) {
                                listed.images.push(image);
                            }
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    fn recent(&self, category: NodeId, limit: usize) -> Result<Vec<Article>, NewsError> {
        let conn = self.conn.lock().unwrap();
        match kind_of(&conn, category)? {
            None => return Err(NewsError::NoSuchNode),
            Some(NodeKind::Bundle) => return Err(NewsError::NotACategory),
            Some(NodeKind::Category) => {}
        }
        let sql_text = format!(
            "SELECT {ARTICLE_COLUMNS} FROM news_article
              WHERE category = ?1 ORDER BY id DESC LIMIT ?2"
        );
        let raws: Vec<RawArticle> = {
            let mut stmt = sql(conn.prepare_cached(&sql_text))?;
            let rows = sql(stmt.query_map(
                params![clamp_node(category), limit.min(i64::MAX as usize) as i64],
                raw_article,
            ))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        Ok(raws
            .into_iter()
            .map(|r| r.into_article(&conn))
            .collect::<Result<_, _>>()?)
    }

    fn stage_attachment(&self, staged: &StagedAttachment) -> Result<(), NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        sql(tx.execute(
            "INSERT INTO news_blob
               (hash, mime, width, height, bytes, derivative, derivative_mime, refs, at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?8, 0, ?7)
             ON CONFLICT(hash) DO UPDATE SET
               derivative = COALESCE(excluded.derivative, news_blob.derivative),
               derivative_mime = COALESCE(excluded.derivative_mime, news_blob.derivative_mime)",
            params![
                staged.blob.as_slice(),
                staged.attachment.mime.mime(),
                i64::from(staged.attachment.width),
                i64::from(staged.attachment.height),
                i64::try_from(staged.attachment.bytes).unwrap_or(i64::MAX),
                staged
                    .attachment
                    .legacy
                    .and_then(|(_, n)| i64::try_from(n).ok()),
                unix(staged.staged_at),
                staged.attachment.legacy.map(|(mime, _)| mime.mime()),
            ],
        ))?;
        sql(tx.execute(
            "INSERT INTO news_attach
               (handle, hash, name, uploader, uploader_fp, staged_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                staged.attachment.id.as_slice(),
                staged.blob.as_slice(),
                staged.attachment.name,
                staged.owner.login,
                staged.owner.fingerprint.as_ref().map(fp_hex),
                unix(staged.staged_at),
            ],
        ))?;
        sql(tx.execute(
            "UPDATE news_blob SET refs = refs + 1 WHERE hash = ?1",
            params![staged.blob.as_slice()],
        ))?;
        sql(tx.commit())?;
        Ok(())
    }

    fn attachment(
        &self,
        id: &hxd_core::media::Handle,
        uploader: Option<&Mailbox>,
        staged_after: SystemTime,
    ) -> Result<Option<AttachmentFetch>, StoreError> {
        let conn = self.conn.lock().unwrap();
        // Only an uploader has a staged row to see, so without one the
        // staged arm is left out rather than bound to a mailbox that
        // matches nothing.
        let staged = uploader.map_or(String::new(), |u| {
            format!(
                "OR (a.article IS NULL AND a.staged_at >= ?2 AND {})",
                mailbox_sql(u, "a.uploader", 3)
            )
        });
        let sql_text = format!(
            "SELECT a.hash, b.mime, b.width, b.height, b.bytes, a.name,
                    b.derivative_mime, b.derivative
               FROM news_attach a JOIN news_blob b ON b.hash = a.hash
               LEFT JOIN news_article n ON n.id = a.article
              WHERE a.handle = ?1 AND
                    ((a.article IS NOT NULL AND n.deleted_at IS NULL) {staged})"
        );
        let columns = |r: &Row| -> rusqlite::Result<AttachmentRow> {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        };
        let row: Option<AttachmentRow> = sql(match uploader {
            Some(u) => conn.query_row(
                &sql_text,
                params![id.as_slice(), unix(staged_after), bind(u)],
                columns,
            ),
            None => conn.query_row(&sql_text, params![id.as_slice()], columns),
        }
        .optional())?;
        row.map(
            |(hash, mime, width, height, bytes, name, legacy_mime, legacy_bytes)| {
                Ok(AttachmentFetch {
                    blob: hash
                        .try_into()
                        .map_err(|_| StoreError::new("a news blob hash is not 32 bytes"))?,
                    attachment: Attachment {
                        id: *id,
                        mime: MediaType::from_mime(&mime).ok_or_else(|| {
                            StoreError::new(format!("unknown image type {mime:?}"))
                        })?,
                        width: u32::try_from(width)
                            .map_err(|_| StoreError::new("attachment width is not a u32"))?,
                        height: u32::try_from(height)
                            .map_err(|_| StoreError::new("attachment height is not a u32"))?,
                        bytes: u64::try_from(bytes)
                            .map_err(|_| StoreError::new("attachment size is negative"))?,
                        name,
                        legacy: legacy_of(legacy_mime, legacy_bytes),
                    },
                })
            },
        )
        .transpose()
    }

    fn expire_attachments(&self, staged_before: SystemTime) -> Result<Vec<BlobId>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let counts: Vec<(Vec<u8>, i64)> = {
            let mut stmt = sql(tx.prepare(
                "SELECT hash, COUNT(*) FROM news_attach
                  WHERE article IS NULL AND staged_at < ?1 GROUP BY hash",
            ))?;
            let rows =
                sql(stmt.query_map(params![unix(staged_before)], |r| Ok((r.get(0)?, r.get(1)?))))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        sql(tx.execute(
            "DELETE FROM news_attach WHERE article IS NULL AND staged_at < ?1",
            params![unix(staged_before)],
        ))?;
        let mut remove = Vec::new();
        for (hash, count) in counts {
            sql(tx.execute(
                "UPDATE news_blob SET refs = refs - ?1 WHERE hash = ?2",
                params![count, hash],
            ))?;
            let refs: Option<i64> = sql(tx
                .query_row(
                    "SELECT refs FROM news_blob WHERE hash = ?1",
                    params![hash],
                    |r| r.get(0),
                )
                .optional())?;
            if refs.is_some_and(|n| n <= 0) {
                remove.push(
                    hash.as_slice()
                        .try_into()
                        .map_err(|_| StoreError::new("a news blob hash is not 32 bytes"))?,
                );
                sql(tx.execute("DELETE FROM news_blob WHERE hash = ?1", params![hash]))?;
            }
        }
        sql(tx.commit())?;
        Ok(remove)
    }

    fn attachment_blobs(&self) -> Result<HashSet<BlobId>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = sql(conn.prepare("SELECT hash FROM news_blob WHERE refs > 0"))?;
        let rows = sql(stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)))?;
        let mut ids = HashSet::new();
        for row in rows {
            ids.insert(
                sql(row)?
                    .try_into()
                    .map_err(|_| StoreError::new("a news blob hash is not 32 bytes"))?,
            );
        }
        Ok(ids)
    }

    fn unreferenced_blobs(&self) -> Result<Vec<BlobId>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let ids = {
            let mut stmt = sql(tx.prepare("SELECT hash FROM news_blob WHERE refs <= 0"))?;
            let rows = sql(stmt.query_map([], |r| r.get::<_, Vec<u8>>(0)))?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(
                    sql(row)?
                        .try_into()
                        .map_err(|_| StoreError::new("a news blob hash is not 32 bytes"))?,
                );
            }
            ids
        };
        sql(tx.execute("DELETE FROM news_blob WHERE refs <= 0", []))?;
        sql(tx.commit())?;
        Ok(ids)
    }

    fn attachment_bytes(&self) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = sql(conn.query_row(
            "SELECT COALESCE(SUM(bytes + COALESCE(derivative, 0)), 0) FROM news_blob",
            [],
            |r| r.get(0),
        ))?;
        Ok(u64::try_from(total).unwrap_or(0))
    }

    fn blob_blocked(&self, id: &BlobId) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let found: Option<i64> = sql(conn
            .query_row(
                "SELECT 1 FROM media_block WHERE hash = ?1",
                params![id.as_slice()],
                |r| r.get(0),
            )
            .optional())?;
        Ok(found.is_some())
    }

    fn subscribe(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<usize, NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        check_target(&tx, scope)?;
        let last_seen = match sub_row(&tx, owner, scope)? {
            Some((id, seen)) => {
                // Asking is explicit, and asking to hear about something
                // is not asking for it muted.
                sql(tx.execute(
                    "UPDATE news_sub SET auto = 0, muted = 0 WHERE id = ?1",
                    params![id],
                ))?;
                seen
            }
            None => add_sub(&tx, owner, scope, false, false, max_subs, at)?,
        };
        let n = unread(&tx, owner, scope, last_seen)?;
        sql(tx.commit())?;
        Ok(n)
    }

    fn unsubscribe(&self, owner: &Mailbox, scope: SubScope) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let gone = sql(conn.execute(
            &format!(
                "DELETE FROM news_sub WHERE {} AND scope = ?2 AND target = ?3",
                mailbox_sql(owner, "owner", 1)
            ),
            params![bind(owner), scope.kind_i64(), target_i64(scope)],
        ))?;
        Ok(gone > 0)
    }

    fn mute(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        muted: bool,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<(), NewsError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        match sub_row(&tx, owner, scope)? {
            Some((id, _)) => {
                sql(tx.execute(
                    "UPDATE news_sub SET muted = ?2 WHERE id = ?1",
                    params![id, muted],
                ))?;
            }
            None if muted => {
                add_sub(&tx, owner, scope, false, true, max_subs, at)?;
            }
            None => {}
        }
        sql(tx.commit())?;
        Ok(())
    }

    fn subscriptions(&self, owner: &Mailbox) -> Result<Vec<Subscription>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let rows: Vec<(i64, i64, bool, bool, i64, i64)> = {
            let mut stmt = sql(conn.prepare(&format!(
                "SELECT scope, target, auto, muted, last_seen, at FROM news_sub
                  WHERE {} ORDER BY id DESC",
                mailbox_sql(owner, "owner", 1)
            )))?;
            let rows = sql(stmt.query_map(params![bind(owner)], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            }))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let mut out = Vec::with_capacity(rows.len());
        for (kind, target, auto, muted, last_seen, at) in rows {
            let scope = scope_of(kind, target)?;
            let found: Option<(i64, String)> = match scope {
                SubScope::Thread(root) => sql(conn
                    .query_row(
                        "SELECT category, subject FROM news_article WHERE id = ?1",
                        params![i64::from(root)],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional())?,
                SubScope::Category(c) => sql(conn
                    .query_row(
                        "SELECT id, name FROM news_node WHERE id = ?1",
                        params![clamp_node(c)],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional())?,
            };
            // Every write that removes a target removes its rows too, so
            // this is a row that raced one; it is gone either way.
            let Some((category, label)) = found else {
                continue;
            };
            let last_seen = article_id(last_seen)?;
            out.push(Subscription {
                scope,
                category: node_id(category)?,
                label,
                auto,
                muted,
                last_seen,
                unread: unread(&conn, owner, scope, last_seen)?,
                at: from_unix(at),
            });
        }
        Ok(out)
    }

    fn seen(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        up_to: ArticleId,
    ) -> Result<Option<usize>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let Some((id, last_seen)) = sub_row(&tx, owner, scope)? else {
            return Ok(None);
        };
        let last_seen = last_seen.max(up_to.min(newest(&tx, scope)?));
        sql(tx.execute(
            "UPDATE news_sub SET last_seen = ?2 WHERE id = ?1",
            params![id, i64::from(last_seen)],
        ))?;
        let n = unread(&tx, owner, scope, last_seen)?;
        sql(tx.commit())?;
        Ok(Some(n))
    }

    fn subscribers(
        &self,
        root: ArticleId,
        category: Option<NodeId>,
        article: ArticleId,
    ) -> Result<Vec<Subscriber>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let rows: Vec<AudienceRow> = {
            let mut stmt = sql(conn.prepare_cached(SUBSCRIBERS))?;
            // No node has id -1, so a thread-only question binds that.
            let category = category.map_or(-1, clamp_node);
            let rows = sql(stmt.query_map(
                params![i64::from(root), category, i64::from(article)],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                    ))
                },
            ))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        rows.into_iter()
            .map(
                |(login, fp, kind, target, muted, unread, earlier, oldest, newest)| {
                    Ok(Subscriber {
                        owner: sub_owner(login, fp)?,
                        scope: scope_of(kind, target)?,
                        muted,
                        unread: usize::try_from(unread).unwrap_or(0),
                        earlier: usize::try_from(earlier).unwrap_or(0),
                        earlier_oldest: oldest.map(from_unix),
                        earlier_newest: newest.map(from_unix),
                    })
                },
            )
            .collect()
    }

    fn timeline(&self, owner: &Mailbox, q: &TimelineQuery) -> Result<TimelinePage, NewsError> {
        if q.limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        let conn = self.conn.lock().unwrap();
        let order = if q.after.is_some() { "ASC" } else { "DESC" };
        // A page's worth from each followed category, then the nearest of
        // those. Asked of them all at once, the live-thread test leaves
        // SQLite no early stop, and a page reads every followed thread in
        // range.
        let sql_text = format!(
            "WITH f(cat, seen) AS (
               SELECT target, last_seen FROM news_sub
                WHERE {} AND scope = 1 AND muted = 0)
             SELECT {ARTICLE_COLUMNS}, deleted_at IS NULL AND id > f.seen AND {}
               FROM f JOIN news_article a ON a.id IN (
                    SELECT r.id FROM news_article r
                     WHERE r.category = f.cat AND r.parent IS NULL
                       AND r.id < ?1 AND r.id > ?2
                       AND EXISTS (SELECT 1 FROM news_article d
                                    WHERE d.root = r.id AND d.deleted_at IS NULL)
                     ORDER BY r.id {order} LIMIT ?3)
              ORDER BY a.id {order} LIMIT ?3",
            mailbox_sql(owner, "owner", 4),
            not_by(owner, 4)
        );
        let take = q.limit.saturating_add(1).min(i64::MAX as usize) as i64;
        let rows: Vec<(RawArticle, bool)> = {
            let mut stmt = sql(conn.prepare_cached(&sql_text))?;
            let rows = sql(stmt.query_map(
                params![
                    q.before.map_or(i64::MAX, i64::from),
                    q.after.map_or(0, i64::from),
                    take,
                    bind(owner)
                ],
                |r| Ok((raw_article(r)?, r.get(19)?)),
            ))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let has_more = rows.len() > q.limit;
        let mut threads = Vec::with_capacity(rows.len().min(q.limit));
        for (raw, unread) in rows.into_iter().take(q.limit) {
            threads.push(TimelineItem {
                head: head(&conn, raw)?,
                unread,
            });
        }
        if q.after.is_some() {
            threads.reverse();
        }
        Ok(TimelinePage { threads, has_more })
    }

    fn seen_timeline(
        &self,
        owner: &Mailbox,
        from: ArticleId,
        up_to: ArticleId,
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let rows: Vec<(i64, i64, i64)> = {
            let mut stmt = sql(tx.prepare(&format!(
                "SELECT id, target, last_seen FROM news_sub
                  WHERE {} AND scope = 1 AND muted = 0",
                mailbox_sql(owner, "owner", 1)
            )))?;
            let rows = sql(stmt.query_map(params![bind(owner)], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            }))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let mut left = 0;
        for (id, target, last_seen) in rows {
            let scope = scope_of(1, target)?;
            let last_seen = article_id(last_seen)?;
            let unshown: Option<i64> = sql(tx.query_row(
                &format!(
                    "SELECT MIN(id) FROM news_article
                      WHERE category = ?1 AND parent IS NULL AND id > ?2 AND id < ?3
                        AND deleted_at IS NULL AND {}",
                    not_by(owner, 4)
                ),
                params![target, i64::from(last_seen), i64::from(from), bind(owner)],
                |r| r.get(0),
            ))?;
            let short_of = unshown.map_or(Ok(ArticleId::MAX), |u| article_id(u - 1))?;
            let to = last_seen.max(up_to.min(newest(&tx, scope)?).min(short_of));
            sql(tx.execute(
                "UPDATE news_sub SET last_seen = ?2 WHERE id = ?1",
                params![id, i64::from(to)],
            ))?;
            left += unread(&tx, owner, scope, to)?;
        }
        sql(tx.commit())?;
        Ok(left)
    }

    fn unread_total(&self, owner: &Mailbox) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let rows: Vec<(i64, i64, i64)> = {
            let mut stmt = sql(conn.prepare(&format!(
                "SELECT scope, target, last_seen FROM news_sub WHERE {} AND muted = 0",
                mailbox_sql(owner, "owner", 1)
            )))?;
            let rows = sql(stmt.query_map(params![bind(owner)], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            }))?;
            rows.collect::<rusqlite::Result<_>>()
                .map_err(StoreError::new)?
        };
        let mut total = 0;
        for (kind, target, last_seen) in rows {
            total += unread(
                &conn,
                owner,
                scope_of(kind, target)?,
                article_id(last_seen)?,
            )?;
        }
        Ok(total)
    }

    fn subs_claim(&self, login: &str, fingerprint: &[u8; 32]) -> Result<usize, StoreError> {
        self.with_tx(|tx| subs_claim_in(tx, login, fingerprint))
    }

    fn subs_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError> {
        self.with_tx(|tx| subs_rotate_in(tx, from, to))
    }

    fn authors_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError> {
        self.with_tx(|tx| authors_rotate_in(tx, from, to))
    }

    fn subs_purge(&self, of: &[Mailbox]) -> Result<usize, StoreError> {
        self.with_tx(|tx| of.iter().map(|m| subs_purge_in(tx, m)).sum())
    }

    fn feed_open(&self, name: &str, url: &str) -> Result<FeedState, StoreError> {
        let conn = self.conn.lock().unwrap();
        sql(conn.execute(
            "INSERT INTO news_feed (name, url) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET url = excluded.url",
            params![name, url],
        ))?;
        sql(conn.query_row(
            "SELECT id, etag, last_modified, last_ok, last_error, failures,
                    EXISTS (SELECT 1 FROM news_feed_item i WHERE i.feed = f.id)
               FROM news_feed f WHERE name = ?1",
            params![name],
            |r| {
                Ok(FeedState {
                    id: r.get::<_, i64>(0)? as FeedId,
                    etag: r.get(1)?,
                    last_modified: r.get(2)?,
                    last_ok: r.get::<_, Option<i64>>(3)?.map(from_unix),
                    last_error: r.get(4)?,
                    failures: r.get(5)?,
                    polled: r.get(6)?,
                })
            },
        ))
    }

    fn feed_seen(
        &self,
        feed: FeedId,
        keys: &[[u8; 32]],
        now: SystemTime,
    ) -> Result<HashMap<[u8; 32], SeenItem>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let mut seen = HashMap::new();
        {
            let mut stmt = sql(tx.prepare_cached(
                "UPDATE news_feed_item SET last_seen = ?3 WHERE feed = ?1 AND key = ?2
                 RETURNING article, hash",
            ))?;
            for key in keys {
                let found: Option<(Option<i64>, Vec<u8>)> = sql(stmt
                    .query_row(params![feed as i64, key.as_slice(), unix(now)], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .optional())?;
                if let Some((article, hash)) = found {
                    seen.insert(
                        *key,
                        SeenItem {
                            article: article.map(article_id).transpose()?,
                            hash: hash
                                .try_into()
                                .map_err(|_| StoreError::new("a feed item hash is not 32 bytes"))?,
                        },
                    );
                }
            }
        }
        sql(tx.commit())?;
        Ok(seen)
    }

    fn feed_skip(
        &self,
        feed: FeedId,
        items: &[([u8; 32], [u8; 32])],
        now: SystemTime,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        {
            let mut stmt = sql(tx.prepare_cached(
                "INSERT INTO news_feed_item (feed, key, hash, last_seen) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (feed, key) DO UPDATE SET hash = excluded.hash",
            ))?;
            for (key, hash) in items {
                sql(stmt.execute(params![
                    feed as i64,
                    key.as_slice(),
                    hash.as_slice(),
                    unix(now)
                ]))?;
            }
        }
        sql(tx.commit())
    }

    fn feed_revise(
        &self,
        article: ArticleId,
        post: &NewPost,
    ) -> Result<Option<NodeId>, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        if let Some(f) = post.feed {
            sql(tx.execute(
                "UPDATE news_feed_item SET hash = ?3 WHERE feed = ?1 AND key = ?2",
                params![f.feed as i64, f.key.as_slice(), f.hash.as_slice()],
            ))?;
        }
        let id = i64::from(article);
        let live: Option<i64> = sql(tx
            .query_row(
                "SELECT category FROM news_article WHERE id = ?1 AND deleted_at IS NULL",
                params![id],
                |r| r.get(0),
            )
            .optional())?;
        let Some(category) = live else {
            sql(tx.commit())?;
            return Ok(None);
        };
        // External-content FTS forgets a row by the text it indexed, so
        // the old text goes out of the index before the row changes.
        unindex(&tx, "id = ?1", id)?;
        sql(tx.execute(
            "UPDATE news_article SET nick = ?2, subject = ?3, body = ?4, mime = ?5, plain = ?6
              WHERE id = ?1",
            params![
                id,
                post.author.nick,
                post.subject,
                post.body,
                post.mime.mime(),
                post.plain
            ],
        ))?;
        index_article(&tx, article)?;
        sql(tx.execute(
            "UPDATE news_node SET add_sn = (add_sn + 1) % ?2 WHERE id = ?1",
            params![category, WRAP],
        ))?;
        sql(tx.commit())?;
        node_id(category).map(Some)
    }

    fn feeds(&self) -> Result<Vec<FeedListing>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = sql(conn.prepare(
            "SELECT f.name, f.url, f.id, f.etag, f.last_modified, f.last_ok, f.last_error,
                    f.failures,
                    (SELECT COUNT(*) FROM news_feed_item i WHERE i.feed = f.id),
                    (SELECT COUNT(*) FROM news_article a
                      WHERE a.feed = f.id AND a.deleted_at IS NULL)
               FROM news_feed f ORDER BY f.name",
        ))?;
        let rows = sql(stmt.query_map([], |r| {
            let items: i64 = r.get(8)?;
            Ok(FeedListing {
                name: r.get(0)?,
                url: r.get(1)?,
                state: FeedState {
                    id: r.get::<_, i64>(2)? as FeedId,
                    etag: r.get(3)?,
                    last_modified: r.get(4)?,
                    last_ok: r.get::<_, Option<i64>>(5)?.map(from_unix),
                    last_error: r.get(6)?,
                    failures: r.get(7)?,
                    polled: items > 0,
                },
                items: items as u64,
                articles: r.get::<_, i64>(9)? as u64,
            })
        }))?;
        rows.collect::<rusqlite::Result<_>>()
            .map_err(StoreError::new)
    }

    fn feed_prune(&self, feed: FeedId, keep: usize) -> Result<u64, StoreError> {
        if keep == 0 {
            return Ok(0);
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = sql(conn.transaction_with_behavior(TransactionBehavior::Immediate))?;
        let oldest_kept: Option<(i64, i64)> = sql(tx
            .query_row(
                "SELECT id, category FROM news_article
                  WHERE feed = ?1 AND deleted_at IS NULL
                  ORDER BY id DESC LIMIT 1 OFFSET ?2",
                params![feed as i64, keep as i64 - 1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional())?;
        let Some((oldest_kept, category)) = oldest_kept else {
            return Ok(0);
        };
        let gone = remove_articles(
            &tx,
            &format!(
                "feed = {} AND id < ?1 AND NOT EXISTS
                   (SELECT 1 FROM news_article c WHERE c.parent = news_article.id)",
                feed as i64
            ),
            oldest_kept,
        )?;
        if gone > 0 {
            bump_delete_sn(&tx, category)?;
            drop_orphan_subs(&tx)?;
        }
        sql(tx.commit())?;
        Ok(gone)
    }

    fn feed_polled(&self, feed: FeedId, poll: &FeedPoll, at: SystemTime) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        match poll {
            FeedPoll::Fetched {
                etag,
                last_modified,
            } => sql(conn.execute(
                "UPDATE news_feed SET etag = ?2, last_modified = ?3, last_ok = ?4,
                        failures = 0, last_error = NULL WHERE id = ?1",
                params![feed as i64, etag, last_modified, unix(at)],
            )),
            FeedPoll::NotModified => sql(conn.execute(
                "UPDATE news_feed SET last_ok = ?2, failures = 0, last_error = NULL
                  WHERE id = ?1",
                params![feed as i64, unix(at)],
            )),
            FeedPoll::Failed(why) => sql(conn.execute(
                "UPDATE news_feed SET failures = failures + 1, last_error = ?2 WHERE id = ?1",
                params![feed as i64, why],
            )),
        }?;
        Ok(())
    }

    fn feed_forget(&self, before: SystemTime) -> Result<u64, StoreError> {
        let conn = self.conn.lock().unwrap();
        let gone = sql(conn.execute(
            "DELETE FROM news_feed_item WHERE article IS NULL AND last_seen < ?1",
            params![unix(before)],
        ))?;
        Ok(gone as u64)
    }
}

pub(crate) fn subs_claim_in(
    tx: &Connection,
    login: &str,
    fingerprint: &[u8; 32],
) -> Result<usize, StoreError> {
    let fp = fp_hex(fingerprint);
    // A scope the identity already follows keeps the identity's row.
    let dropped = sql(tx.execute(
        "DELETE FROM news_sub
          WHERE owner_fp IS NULL AND owner = ?1
            AND EXISTS (SELECT 1 FROM news_sub s
                         WHERE s.owner_fp = ?2 AND s.scope = news_sub.scope
                           AND s.target = news_sub.target)",
        params![login, fp],
    ))?;
    let moved = sql(tx.execute(
        "UPDATE news_sub SET owner_fp = ?2 WHERE owner_fp IS NULL AND owner = ?1",
        params![login, fp],
    ))?;
    Ok(dropped + moved)
}

/// What the login staged and has not posted yet becomes its key's, so
/// its session, now resolving to the key, still finds it.
pub(crate) fn staged_claim_in(
    tx: &Connection,
    login: &str,
    fingerprint: &[u8; 32],
) -> Result<usize, StoreError> {
    sql(tx.execute(
        "UPDATE news_attach SET uploader_fp = ?2
          WHERE uploader_fp IS NULL AND uploader = ?1 AND article IS NULL",
        params![login, fp_hex(fingerprint)],
    ))
}

pub(crate) fn subs_rotate_in(
    tx: &Connection,
    from: &[u8; 32],
    to: &[u8; 32],
) -> Result<usize, StoreError> {
    let (from, to) = (fp_hex(from), fp_hex(to));
    let dropped = sql(tx.execute(
        "DELETE FROM news_sub
          WHERE owner_fp = ?1
            AND EXISTS (SELECT 1 FROM news_sub s
                         WHERE s.owner_fp = ?2 AND s.scope = news_sub.scope
                           AND s.target = news_sub.target)",
        params![from, to],
    ))?;
    let moved = sql(tx.execute(
        "UPDATE news_sub SET owner_fp = ?2 WHERE owner_fp = ?1",
        params![from, to],
    ))?;
    Ok(dropped + moved)
}

pub(crate) fn authors_rotate_in(
    tx: &Connection,
    from: &[u8; 32],
    to: &[u8; 32],
) -> Result<usize, StoreError> {
    let (from, to) = (fp_hex(from), fp_hex(to));
    let articles = sql(tx.execute(
        "UPDATE news_article SET login_fp = ?2 WHERE login_fp = ?1",
        params![from, to],
    ))?;
    let attachments = sql(tx.execute(
        "UPDATE news_attach SET uploader_fp = ?2 WHERE uploader_fp = ?1",
        params![from, to],
    ))?;
    Ok(articles + attachments)
}

pub(crate) fn subs_purge_in(tx: &Connection, of: &Mailbox) -> Result<usize, StoreError> {
    sql(tx.execute(
        &format!("DELETE FROM news_sub WHERE {}", mailbox_sql(of, "owner", 1)),
        params![bind(of)],
    ))
}
