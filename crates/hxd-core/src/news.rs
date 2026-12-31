//! Threaded news: bundles, categories, articles, and the references
//! between them.
//!
//! Designed in `docs/news.md`. The tree keeps the 1.5 wire's containment
//! rules — a bundle holds bundles and categories, a category holds
//! articles and nothing else, a reply lives in its parent's category —
//! because they cost the ng wire nothing and are what makes the legacy
//! binding a mapping rather than a translation (§2). Threading is a
//! materialized preorder path, so a thread comes back in display order
//! from one range scan (§3.3).
//!
//! **The store decides its own invariants.** Containment, reply depth, a
//! name unique among its siblings, and whether a referenced id names an
//! article are all settled inside the store's write, never by a caller
//! reading first — for the reason [`crate::inbox::MessageStore::push`]
//! gives: a check made outside the transaction is a check a concurrent
//! write can invalidate. So the writing methods answer [`NewsError`]
//! rather than [`StoreError`], and [`conformance`] holds both stores to
//! the same answers.
//!
//! **Wire-free and UTF-8**, like everything else in this crate. A
//! `NEWSPATH` is the legacy wire's address for a node and gets resolved
//! in `hxd-session` (§12.1); the domain names nodes by id.
//!
//! The trait grows with the stages of `docs/news.md` §16. What is here
//! is the tree, article bodies, `#51` references, durable attachments,
//! retention, search, and subscriptions with the notifications they earn
//! ([`subs`]).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};
use tracing::warn;

use crate::access::{bit, AccessBits};
use crate::inbox::{Mailbox, StoreError};
use crate::outbox::MailboxKey;
use crate::roster::{Core, Event, Uid, UserSession};

pub mod conformance;
mod feed;
#[cfg(test)]
mod feed_tests;
mod guest;
pub mod memory;

#[cfg(test)]
mod body_tests;
pub mod query;
mod queued;
#[cfg(test)]
mod queued_tests;
#[cfg(test)]
mod search_tests;
mod subs;
#[cfg(test)]
mod subs_tests;

pub use feed::{Feed, FeedImport, FeedItem, FeedRule, FeedSpec};
pub use guest::{GuestKey, GuestKeyer, GUEST_SECRET_LEN};
pub use memory::MemoryNews;
pub use query::{CompiledQuery, Field, Term};

/// A bundle or a category. A rowid, never reused.
pub type NodeId = u64;

/// An article. **A u32 because the legacy wire says so** (§3.2):
/// `CatPost.postid`, `parentid` and the `THREADID` chunk are all u32, and
/// an id that wire cannot carry is an article nobody on it can reply to.
/// Globally unique and never reused, so an ng client names an article by
/// id alone.
pub type ArticleId = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// The SDK's "news folder": holds bundles and categories.
    Bundle,
    /// Holds articles, and only articles.
    Category,
}

impl NodeKind {
    pub fn as_i64(self) -> i64 {
        match self {
            NodeKind::Bundle => 0,
            NodeKind::Category => 1,
        }
    }

    pub fn from_i64(n: i64) -> Option<Self> {
        match n {
            0 => Some(NodeKind::Bundle),
            1 => Some(NodeKind::Category),
            _ => None,
        }
    }

    /// The ng wire's spelling.
    pub fn name(self) -> &'static str {
        match self {
            NodeKind::Bundle => "bundle",
            NodeKind::Category => "category",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "bundle" => Some(NodeKind::Bundle),
            "category" => Some(NodeKind::Category),
            _ => None,
        }
    }
}

/// A bundle or a category, as a listing shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub id: NodeId,
    /// `None` for a node at the root of the tree.
    pub parent: Option<NodeId>,
    pub kind: NodeKind,
    /// Unique among its parent's children, because the legacy wire
    /// addresses a node by name and the ng wire is held to the same rule
    /// rather than allowed duplicates it would then have to explain.
    pub name: String,
    /// The 1.5 `CATEGORYITEM` guid: stable for the node's life. Filled
    /// from day one although only the legacy binding reads it, because a
    /// column left empty is a 1.5 client refetching everything forever
    /// (§4).
    pub guid: [u8; 16],
    /// Bumped on every post into a category.
    pub add_sn: u32,
    /// Bumped on every delete from one.
    pub delete_sn: u32,
    /// Sub-nodes for a bundle; live articles for a category.
    pub children: u32,
    pub created_at: SystemTime,
    /// The feed filling a category, which no one may start a thread in
    /// (news-feeds.md §3). `Core`'s to say: a store leaves it `None`.
    pub feed: Option<FeedRule>,
}

/// Who wrote an article, **as they were when they wrote it** (§3.1). A
/// rename two years later does not rewrite history.
///
/// `login` and `fingerprint` are what "is this yours" is decided on — the
/// same two columns, for the same reason, as `chat_line` and `message` —
/// and both are `None` for a guest, whose `guest` login several people
/// share and so names nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    pub nick: String,
    pub login: Option<String>,
    pub fingerprint: Option<[u8; 32]>,
}

impl Author {
    /// Did the account behind `who` write this? The mailbox rule
    /// ([`Mailbox::matches`]) over the author's two columns, so an
    /// identity-linked account is recognized across a rename and a login
    /// someone else has since taken is not.
    pub fn is(&self, who: &Mailbox) -> bool {
        self.login
            .as_deref()
            .is_some_and(|login| who.matches(login, self.fingerprint.as_ref()))
    }
}

/// How to read an article's body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyType {
    Plain,
    /// Accepted unless `[news] markdown = "off"`, and stored exactly as
    /// typed either way (§5).
    Markdown,
}

impl BodyType {
    pub fn mime(self) -> &'static str {
        match self {
            BodyType::Plain => "text/plain",
            BodyType::Markdown => "text/markdown",
        }
    }

    pub fn from_mime(s: &str) -> Option<Self> {
        match s {
            "text/plain" => Some(BodyType::Plain),
            "text/markdown" => Some(BodyType::Markdown),
            _ => None,
        }
    }
}

/// `[news] markdown` (§5.5). References and search work under all three;
/// only their quality differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkdownMode {
    /// Markdown is accepted, and a parser writes the plain-text downgrade
    /// the index and a legacy client read.
    Render,
    /// Markdown is accepted and stored, and nothing parses it: the pure
    /// client-side reading, for a server that wants no parser.
    Source,
    /// Every body is plain text.
    Off,
}

impl MarkdownMode {
    /// The config's and the ng wire's spelling.
    pub fn name(self) -> &'static str {
        match self {
            MarkdownMode::Render => "render",
            MarkdownMode::Source => "source",
            MarkdownMode::Off => "off",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "render" => Some(MarkdownMode::Render),
            "source" => Some(MarkdownMode::Source),
            "off" => Some(MarkdownMode::Off),
            _ => None,
        }
    }
}

/// What a markdown body reads as without markdown, and what it points at
/// (§5.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rendered {
    /// What the search index reads, and what a legacy client will be
    /// served. Text, never markup.
    pub plain: String,
    /// Candidate references in order of appearance, once each: the
    /// `news:` links, and the `#51` shorthand in prose but never in code.
    /// The store keeps the ones that name an article, as for a plain body.
    pub refs: Vec<ArticleId>,
}

/// The seam `hxd-markdown` implements, so a server that wants no parser
/// links none — the `MediaCodec` shape.
pub trait BodyRenderer: Send + Sync + 'static {
    /// Render `source` to plain text no longer than `limit` bytes.
    ///
    /// **The limit is the implementation's to keep, not the caller's to
    /// trim afterwards.** A downgrade can outgrow its source — every link
    /// grows — and a lazily continued quote nested thousands deep would
    /// repeat its prefix on every line, which is quadratic output from a
    /// body that passed every size check. Called once, at post time, off
    /// the reactor; never on a read.
    fn render(&self, source: &str, limit: usize) -> Rendered;

    /// Why `source` is refused before it is rendered, if it is: a body
    /// whose parse would cost far more than its size says. The article is
    /// refused with this as its reason, as one too long is (§5.4). Asked
    /// only of a body that would be rendered.
    fn refuses(&self, source: &str) -> Option<&'static str> {
        let _ = source;
        None
    }
}

/// One article.
///
/// A tombstone keeps its id, category, parent, place in its thread and
/// time, and loses its subject, body, author and outbound references
/// (§9.2). Its replies stay where they are: dropping it would reparent
/// them onto nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Article {
    pub id: ArticleId,
    pub category: NodeId,
    pub parent: Option<ArticleId>,
    /// Equal to `id` for a thread starter.
    pub root: ArticleId,
    /// 0 for a thread starter.
    pub depth: u16,
    pub author: Author,
    pub subject: String,
    /// Exactly as typed, with its line endings made LF.
    pub body: String,
    pub mime: BodyType,
    /// The plain-text downgrade of a markdown body posted under `render`
    /// (§5.4), and `None` for every other body, which is its own plain
    /// text. What a legacy client is served in the body's place.
    pub plain: Option<String>,
    pub at: SystemTime,
    pub deleted: bool,
    /// What the body pointed at, resolved when it was posted, reported as
    /// the targets stand now. In order of appearance.
    pub refs: Vec<Reference>,
    /// How many articles point at this one. The list is
    /// [`NewsStore::refs_to`].
    pub referenced_by: u32,
    /// Durable image attachments, in display order (§7).
    pub attachments: Vec<Attachment>,
    /// The name of the feed that posted it, for a feed's article
    /// (news-feeds.md §5).
    pub feed: Option<String>,
    /// What a signed article was signed with, until it is deleted.
    pub signed: Option<ArticleSignature>,
}

/// A signed article's detached form (`docs/e2e-messages.md` §4.10),
/// checked by the frontend that took it and served exactly as it came,
/// with what the index of signed articles keys and compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticleSignature {
    pub form: Vec<u8>,
    /// SHA-256 of what it says, which signing it again does not change
    /// (§3.6).
    pub content: [u8; 32],
    /// The fingerprint of the identity that signed it.
    pub signer: [u8; 32],
    /// Its `id`.
    pub id: [u8; 16],
}

/// What a signed post says of where it was posted, for the domain to
/// check against the store (§4.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPost {
    pub signature: ArticleSignature,
    /// `in.category`: the guid of the category it was signed for.
    pub category: [u8; 16],
    /// `parent.id` and `parent.by`, which a reply to a signed article
    /// carries and a reply to an unsigned one does not.
    pub parent: Option<([u8; 16], [u8; 32])>,
}

/// One article as the legacy 1.5 listing shows it (§12.3): what a
/// `CATLIST` entry carries, with the lengths of the texts rather than the
/// texts, so listing a category of thousands does not load thousands of
/// bodies to measure them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub id: ArticleId,
    pub parent: Option<ArticleId>,
    pub root: ArticleId,
    pub at: SystemTime,
    /// Empty for a tombstone, as is `nick`.
    pub subject: String,
    pub nick: String,
    pub mime: BodyType,
    pub deleted: bool,
    pub body_len: TextLen,
    /// The downgrade's, where [`Article::plain`] has one.
    pub plain_len: Option<TextLen>,
    /// Its attachments' legacy derivatives, the first of each type, in
    /// the order they were attached: one MIME type names one part on the
    /// 1.5 wire (§12.3), so a second of a type could not be fetched.
    pub images: Vec<(crate::media::MediaType, u64)>,
}

/// How long a text is, both ways a wire might ask: in characters, which
/// is its length in Mac Roman, and in UTF-8 bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TextLen {
    pub chars: usize,
    pub bytes: usize,
}

impl TextLen {
    pub fn of(s: &str) -> Self {
        TextLen {
            chars: s.chars().count(),
            bytes: s.len(),
        }
    }
}

/// The content-addressed identity of a durable news image.
pub type BlobId = [u8; 32];

/// One image attached to an article. The opaque handle is what crosses
/// the ng wire; the content hash remains server-private.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub id: crate::media::Handle,
    pub mime: crate::media::MediaType,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub name: Option<String>,
    /// The legacy derivative (§7.3), its type and size, when one was
    /// made: what the 1.5 wire lists and serves as an image part.
    pub legacy: Option<(crate::media::MediaType, u64)>,
}

/// A staged attachment and the fields the durable store needs to bind it
/// atomically to a later post.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedAttachment {
    pub attachment: Attachment,
    pub blob: BlobId,
    pub owner: crate::inbox::Mailbox,
    pub staged_at: SystemTime,
}

/// A fetch authorized by the news store. Bytes live behind [`BlobStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentFetch {
    pub attachment: Attachment,
    pub blob: BlobId,
}

/// Durable content-addressed bytes, deliberately separate from inline
/// chat media whose handles expire with the process (§7.1).
pub trait BlobStore: Send + Sync + 'static {
    fn put(&self, bytes: &[u8]) -> Result<BlobId, StoreError>;
    fn get(&self, id: &BlobId) -> Result<Option<Vec<u8>>, StoreError>;
    /// Does the canonical file exist? Staging and maintenance ask this
    /// without reading an archive-sized image into memory.
    fn contains(&self, id: &BlobId) -> Result<bool, StoreError> {
        Ok(self.get(id)?.is_some())
    }
    fn put_derivative(&self, id: &BlobId, bytes: &[u8]) -> Result<(), StoreError>;
    fn derivative(&self, id: &BlobId) -> Result<Option<Vec<u8>>, StoreError>;
    /// [`BlobStore::contains`], for the legacy derivative.
    fn contains_derivative(&self, id: &BlobId) -> Result<bool, StoreError> {
        Ok(self.derivative(id)?.is_some())
    }
    fn remove(&self, id: &BlobId) -> Result<(), StoreError>;
    /// Walk the store for the orphan sweep. The domain calls this without
    /// its blob lock, so it reports rather than decides: what has a file,
    /// and what was last written before `older_than`. What it unlinks
    /// itself is what no id leads to — the temporary file of a write that
    /// died before its rename, or a blob's file away from its path — once
    /// it is that old. A file it cannot unlink or a directory it cannot
    /// read is logged and passed over rather than ending the walk.
    fn survey(&self, older_than: SystemTime) -> Result<BlobSurvey, StoreError>;
}

/// What [`BlobStore::survey`] found.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BlobSurvey {
    /// Every blob with a canonical file.
    pub present: HashSet<BlobId>,
    /// Every blob with a file, canonical or derivative, last written
    /// before the cutoff: the only ones an orphan sweep may unlink.
    pub old: HashSet<BlobId>,
    /// Files no id leads to, unlinked.
    pub strays: u64,
}

/// A resolved reference. Unlike [`Author`] this is *current* state: a
/// reference is a pointer, so it reports its target as it is now (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    pub id: ArticleId,
    /// Empty when the target is a tombstone.
    pub subject: String,
    pub author_nick: String,
    pub at: SystemTime,
    pub deleted: bool,
}

/// A thread as a listing shows it: the starter, and what happened to it
/// since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadHead {
    /// The starter, body included — a listing that shows a first line
    /// needs it, and a round trip per row is what a phone cannot afford.
    pub article: Article,
    /// Everything under the starter, tombstones included.
    pub replies: u32,
    pub last_at: SystemTime,
    pub last_id: ArticleId,
}

/// Whose live articles [`NewsStore::written_by`] counts: one author's
/// share of the news ceilings (§7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Writer {
    /// An account that is one person, by [`Author::is`].
    Account(Mailbox),
    /// The guests from one address, by the key [`GuestKeyer`] makes of
    /// it: a shared `guest` login names nobody, and counting every guest
    /// together let one of them spend the allowance for all. `None` is
    /// the guests whose address is not known — articles written before
    /// the store kept one, and a session no transport gave an address —
    /// which are a pool of their own that no addressed guest spends from.
    Guest(Option<GuestKey>),
}

/// A post on its way into the store. Everything about it has been
/// checked except what only the store can check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPost {
    pub category: NodeId,
    pub parent: Option<ArticleId>,
    pub author: Author,
    /// For a guest's post, the key of the address it came from
    /// ([`GuestKeyer`]: the address as [`crate::limits::limit_key`] has
    /// it — IPv4 as itself, IPv6 as its /64 — hashed under the server's
    /// secret), which is whose share of `max_per_author` the article is
    /// (§7.4). `None` for an account's, and for a guest whose transport
    /// gave no address. Kept beside the article while it is live and
    /// never shown to anyone; a tombstone clears it with the author.
    pub guest: Option<GuestKey>,
    pub subject: String,
    pub body: String,
    pub mime: BodyType,
    /// The plain-text downgrade of a markdown body under `render` (§5.4),
    /// and `None` for everything else, whose body is its own plain text.
    pub plain: Option<String>,
    /// Candidate ids from [`scan_refs`], in order of appearance and
    /// deduplicated. The store keeps the ones that name an article.
    pub refs: Vec<ArticleId>,
    pub at: SystemTime,
    /// Who posting subscribes to the thread, when `auto_subscribe` says
    /// it does (§10.3).
    pub follow: Option<AutoFollow>,
    /// Staged handles to bind to this article in the same transaction.
    pub attachments: Vec<crate::media::Handle>,
    /// Whose staged handles those must be. `None` for a session that is
    /// not one person, which has none.
    pub attachment_owner: Option<crate::inbox::Mailbox>,
    pub attachment_cutoff: SystemTime,
    /// A feed's item, recorded as seen in the post's own write, so no
    /// crash between the two can post it twice.
    pub feed: Option<FeedPost>,
    pub signed: Option<ArticleSignature>,
}

pub type FeedId = u64;

/// The feed and item a post is (news-feeds.md §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedPost {
    pub feed: FeedId,
    /// SHA-256 of the item's identity.
    pub key: [u8; 32],
    /// SHA-256 of what the item said, so a later poll can tell it changed.
    pub hash: [u8; 32],
    /// The poll that listed it, which is what keeps it remembered; never
    /// the item's own date, which can be years old.
    pub seen: SystemTime,
}

/// A seen item, as [`NewsStore::feed_seen`] finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenItem {
    /// `None` once pruned, or for an item never posted.
    pub article: Option<ArticleId>,
    pub hash: [u8; 32],
}

/// A feed as `hxd news feeds` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedListing {
    pub name: String,
    pub url: String,
    pub state: FeedState,
    /// Live articles.
    pub articles: u64,
    /// Items remembered as seen.
    pub items: u64,
}

/// What the store remembers of a feed between polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedState {
    pub id: FeedId,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub last_ok: Option<SystemTime>,
    pub last_error: Option<String>,
    pub failures: u32,
    /// Has any item been seen? A feed that has not is on its first poll
    /// (news-feeds.md §5).
    pub polled: bool,
}

/// How a poll went, for [`NewsStore::feed_polled`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedPoll {
    Fetched {
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
    Failed(String),
}

/// The subscription a post makes for its poster, **in the post's own
/// write**. Made afterwards, a reply stored in between would be counted
/// unread against the new row without anyone having been told of it —
/// nobody followed the thread when that reply named its audience — and
/// under the catch-up rule the row would then never ring (§10.7).
///
/// On the post's thread, automatic, and caught up: the article just
/// written is the scope's newest. An existing row is never touched, muted
/// or not. At `max_subs` there is no row, and the article still posts:
/// the subscription is a courtesy, and refusing the post over it would be
/// the wrong way round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoFollow {
    pub owner: Mailbox,
    pub max_subs: usize,
}

/// What the store made of a post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Posted {
    pub id: ArticleId,
    pub root: ArticleId,
}

/// A node on its way into the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewNode {
    pub parent: Option<NodeId>,
    pub kind: NodeKind,
    pub name: String,
    pub guid: [u8; 16],
    pub at: SystemTime,
}

/// A page of one category's threads. **Newest first**, by starter id.
///
/// `before` pages toward older threads and `after` toward newer ones,
/// both exclusive, exactly as `history` does with lines; with `after`
/// the page is the threads nearest to it, still newest first. `has_more`
/// is about the direction asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreadQuery {
    pub category: NodeId,
    pub before: Option<ArticleId>,
    pub after: Option<ArticleId>,
    /// Clamped by the caller; zero is refused.
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadPage {
    pub threads: Vec<ThreadHead>,
    pub has_more: bool,
}

/// A page of the timeline: the threads started in every category an
/// account follows and has not muted, merged, and paged as
/// [`ThreadQuery`] pages one category's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineQuery {
    pub before: Option<ArticleId>,
    pub after: Option<ArticleId>,
    /// Clamped by the caller; zero is refused.
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelinePage {
    pub threads: Vec<TimelineItem>,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineItem {
    pub head: ThreadHead,
    /// Counted by its category's badge (§10.4): live, past that row's
    /// cursor, and not the reader's own.
    pub unread: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArticlePage {
    /// Preorder: every reply directly under the article it answers,
    /// siblings oldest first.
    pub articles: Vec<Article>,
    pub has_more: bool,
    /// The newest article admitted to this traversal. Echo it on every
    /// later page so replies posted meanwhile do not move behind the
    /// cursor and disappear from the walk.
    pub snapshot: ArticleId,
}

/// A node with the part of the tree under it that was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTree {
    pub node: Node,
    /// `Some` for a bundle the requested depth reached into; `None` for
    /// a category, and for a bundle below the requested depth.
    pub children: Option<Vec<NodeTree>>,
}

/// What a subscription is to (§10.3). Two scopes, and deliberately not a
/// third: there is no "all news", because an attached client already
/// hears `news_posted` for everything, and a push for every post on the
/// server is a setting nobody leaves on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubScope {
    /// A thread, named by its starter. Every live article in it counts.
    Thread(ArticleId),
    /// A category. **Only new threads count**: following a category is
    /// "tell me when something starts here", and a reply deep in one of
    /// its threads is the business of whoever follows that thread.
    Category(NodeId),
}

impl SubScope {
    /// The store's spelling of the kind: 0 a thread, 1 a category.
    pub fn kind_i64(self) -> i64 {
        match self {
            SubScope::Thread(_) => 0,
            SubScope::Category(_) => 1,
        }
    }

    pub fn target(self) -> u64 {
        match self {
            SubScope::Thread(id) => u64::from(id),
            SubScope::Category(id) => id,
        }
    }

    /// The inverse of [`Self::kind_i64`] and [`Self::target`]. `None` for
    /// a kind nothing writes, or a thread id the legacy wire could not
    /// name.
    pub fn from_parts(kind: i64, target: i64) -> Option<Self> {
        match kind {
            0 => ArticleId::try_from(target).ok().map(SubScope::Thread),
            1 => u64::try_from(target).ok().map(SubScope::Category),
            _ => None,
        }
    }

    /// The ng wire's spelling of the kind.
    pub fn kind_name(self) -> &'static str {
        match self {
            SubScope::Thread(_) => "thread",
            SubScope::Category(_) => "category",
        }
    }

    /// `thread:398` or `category:7`: the collapse key a gateway hands its
    /// provider, so two pushes for one scope collapse on the device
    /// (§10.7).
    pub fn key(self) -> String {
        format!("{}:{}", self.kind_name(), self.target())
    }
}

/// Why a mailbox is in a post's audience (§10.5). **Ordered by
/// precedence, highest first**, so when two reasons name one mailbox the
/// lesser of them is the one its notification says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NotifyReason {
    /// Someone answered your article.
    Reply,
    /// Someone's body cited your article — the mention feature, arrived
    /// at without guessing from a nick, because an article has exactly
    /// one author.
    Reference,
    /// Something new in a thread or category you follow.
    Subscription,
}

impl NotifyReason {
    /// The ng wire's spelling.
    pub fn name(self) -> &'static str {
        match self {
            NotifyReason::Reply => "reply",
            NotifyReason::Reference => "reference",
            NotifyReason::Subscription => "subscription",
        }
    }
}

/// When posting subscribes the poster (§10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoSubscribe {
    /// To any thread they post in: ask a question and you are subscribed
    /// to its answers, with nothing to click.
    Participated,
    /// Only to threads they start.
    OwnThread,
    /// Every subscription is explicit.
    Off,
}

impl AutoSubscribe {
    pub fn name(self) -> &'static str {
        match self {
            AutoSubscribe::Participated => "participated",
            AutoSubscribe::OwnThread => "own_thread",
            AutoSubscribe::Off => "off",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "participated" => Some(AutoSubscribe::Participated),
            "own_thread" => Some(AutoSubscribe::OwnThread),
            "off" => Some(AutoSubscribe::Off),
            _ => None,
        }
    }
}

/// `[news.notify]`: subscriptions, and who a post notifies. Absent from
/// [`NewsPolicy`] means the server keeps no subscriptions at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyPolicy {
    pub auto_subscribe: AutoSubscribe,
    /// Does citing someone's article notify them? On by default: a
    /// reference is deliberate — typed or picked — and much closer to an
    /// `@` than to a footnote (§10.5).
    pub reference: bool,
    /// Rows one account may hold, muted ones included.
    pub max_subs: usize,
    /// News pushes per account per hour, every scope together. Past it
    /// the push is dropped, never the event and never the unread count.
    pub max_per_hour: u32,
    /// How far behind a scope may fall before the catch-up rule stops
    /// silencing it (§10.7). The rule on its own tells a subscriber who
    /// never calls `news_seen` about a scope exactly once for the life
    /// of the subscription; past this, a scope that has been
    /// un-caught-up for longer is treated as caught up and the post
    /// rings. Measured from the oldest unread article and asked in units
    /// of this setting, so a thread nobody reads rings once a period
    /// rather than once a post. `Duration::ZERO` disables the floor and
    /// restores the bare rule.
    pub stale_after: Duration,
}

impl Default for NotifyPolicy {
    fn default() -> Self {
        NotifyPolicy {
            auto_subscribe: AutoSubscribe::Participated,
            reference: true,
            max_subs: 200,
            max_per_hour: 12,
            stale_after: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

/// One subscription, as its owner lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    pub scope: SubScope,
    /// The category the scope lives in: the category itself, or the one
    /// holding the thread.
    pub category: NodeId,
    /// The thread starter's subject, or the category's name. Empty for a
    /// starter that is now a tombstone.
    pub label: String,
    /// Made by posting rather than by asking (§10.3), so a client can
    /// offer "stop following threads I reply to" as one switch.
    pub auto: bool,
    /// A cursor without a doorbell.
    pub muted: bool,
    /// The highest article id its owner has said they have seen.
    pub last_seen: ArticleId,
    pub unread: usize,
    pub at: SystemTime,
}

/// A subscription row as a post's audience sees it (§10.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscriber {
    pub owner: Mailbox,
    pub scope: SubScope,
    /// Muted rows come back too: muting is something the audience has to
    /// see in order to honor it.
    pub muted: bool,
    /// Unread in the scope as the store stands — after the post, when the
    /// question is asked at post time.
    pub unread: usize,
    /// How many of those are older than the article being posted. 0 means
    /// the owner had caught up before it, which is the catch-up rule's
    /// question (§10.7). Asked this way rather than as "unread is 1",
    /// because two posts landing together would each count the other, and
    /// neither would ring.
    pub earlier: usize,
    /// When the oldest of those `earlier` articles was posted: how long
    /// this scope has been un-caught-up, which is what
    /// [`NotifyPolicy::stale_after`] is measured from (§10.7). `None`
    /// exactly when `earlier` is 0, where the rule rings anyway.
    pub earlier_oldest: Option<SystemTime>,
    /// When the newest of them was posted — the scope's previous ring,
    /// so the floor can ask whether this post crosses a period the last
    /// one did not. `None` on the same condition.
    pub earlier_newest: Option<SystemTime>,
}

/// A post that is someone's business, as it reaches their attached
/// sessions (`news_notify`, §10.6). Not `news_posted`, whose audience is
/// every reader and which must never raise a badge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notified {
    pub reason: NotifyReason,
    /// The subscription this counts against.
    pub scope: SubScope,
    pub article: ArticleId,
    pub root: ArticleId,
    pub category: NodeId,
    pub subject: String,
    /// The opening of the body, one line, capped.
    pub excerpt: String,
    pub from_nick: String,
    /// The poster's account, absent for a guest.
    pub from_login: Option<String>,
    pub at: SystemTime,
    /// Unread in `scope` after this article, or 1 — this one — for a
    /// reply or a citation to someone with no cursor in the thread.
    pub unread: usize,
}

/// Why a news operation did not happen. Each is a distinct ng error code
/// (§9.2); the mapping lives in the frontend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewsError {
    /// This server has no news at all — about the server, where
    /// `AccessDenied` is about you.
    Disabled,
    AccessDenied,
    NoSuchNode,
    NoSuchArticle,
    /// Posting into a bundle, or putting a node inside a category.
    NotACategory,
    /// A reply whose parent lives in another category.
    WrongCategory,
    TooDeep,
    NameTaken,
    /// Deleting a bundle that still holds something.
    NotEmpty,
    /// A body type this server does not take.
    BadBodyType,
    /// Malformed input the domain refuses, with what was wrong for a
    /// human.
    BadRequest(&'static str),
    /// A signed post that fails a check only the store can answer, or
    /// says something else under an id its signer already used
    /// (`docs/e2e-messages.md` §4.11), naming the check.
    BadSignature(&'static str),
    /// The session asking has gone.
    NoSession,
    /// This server answers no searches (`[news] search = false`).
    SearchOff,
    /// Too many searches from this session; wait and ask again.
    RateLimited,
    /// The image pipeline refused an attachment upload, with the coarse
    /// reason inline media gives for the same refusal (inline-media.md
    /// §8.2) — too large, not an image, busy, rate-limited, blocked.
    Media(crate::media::MediaReject),
    /// A session with no mailbox — a guest — asked for something only a
    /// mailbox can hold. About you, where `AccessDenied` is about the
    /// bits (§10.9).
    NoMailbox,
    /// Past `max_subs`.
    TooManySubs,
    /// This server keeps no subscriptions (`[news.notify]` is absent).
    NotifyOff,
    /// The author holds cant-be-disconnected and the deleter does not
    /// hold delete-users: the moderation ladder (§8).
    Protected,
    /// A staged handle is missing, expired, or belongs to someone else.
    NoSuchMedia,
    /// The post names more attachments than policy allows.
    AttachmentsFull,
    /// The durable blob volume, or the live articles, at a configured
    /// ceiling: `[news.attach] max_total_bytes`, `[news] max_articles`
    /// or `max_text_bytes`. About the server, where `TooManyArticles` is
    /// about you.
    NewsFull,
    /// A post into, or a change to, a category a feed fills
    /// (news-feeds.md §3).
    ReadOnly,
    /// The author already has `[news] max_per_author` live articles.
    /// `guests` when the author is a guest, whose allowance is the one
    /// every guest from its address shares, so the words cannot say it
    /// is theirs.
    TooManyArticles {
        guests: bool,
    },
    Store(StoreError),
}

impl From<StoreError> for NewsError {
    fn from(e: StoreError) -> Self {
        NewsError::Store(e)
    }
}

/// The store behind the tree. Synchronous, like [`crate::MessageStore`]
/// and [`crate::ChatLog`], for the reason their docs give: `Core` is sync
/// all the way down, and the frontends call through `off_reactor`.
pub trait NewsStore: Send + Sync + 'static {
    /// The children of `parent` (the root when `None`), by name.
    fn nodes(&self, parent: Option<NodeId>) -> Result<Vec<Node>, StoreError>;

    fn node(&self, id: NodeId) -> Result<Option<Node>, StoreError>;

    /// Create a node. Refuses a missing parent, a category as a parent,
    /// a name its siblings already use, a node deeper than `max_depth`
    /// levels from the root, and, as a store error, a guid another node
    /// holds: a signed article names its category by guid, so two nodes
    /// sharing one could show it where it was not posted
    /// (`docs/e2e-messages.md` §4.10).
    fn create_node(&self, n: &NewNode, max_depth: u16) -> Result<Node, NewsError>;

    fn rename_node(&self, id: NodeId, name: &str) -> Result<Node, NewsError>;

    /// Delete a node. A category takes its articles with it; a bundle
    /// must be empty — "delete this folder and the four hundred articles
    /// in it" should be four hundred decisions or a refusal, not one
    /// click (§8). Returns how many articles went.
    fn delete_node(&self, id: NodeId) -> Result<u64, NewsError>;

    /// Store a post: into a category, under a parent in the same
    /// category, no deeper than `max_depth`, with at most `max_refs` of
    /// its candidate references kept — only the ones that name an
    /// article, since an id naming nothing is the digits someone typed.
    /// Bumps the category's `add_sn`, and makes `p.follow`'s subscription
    /// in the same write ([`AutoFollow`]).
    fn post(&self, p: &NewPost, max_depth: u16, max_refs: usize) -> Result<Posted, NewsError>;

    fn article(&self, id: ArticleId) -> Result<Option<Article>, StoreError>;

    /// The live article `signer` signed under `id`, and what it says: the
    /// index of signed articles (`docs/e2e-messages.md` §4.10). A deleted
    /// article is not in it, since its signature goes with its body.
    fn find_signed(
        &self,
        signer: &[u8; 32],
        id: &[u8; 16],
    ) -> Result<Option<(ArticleId, [u8; 32])>, StoreError>;

    /// One category's threads. `NoSuchNode` or `NotACategory` for a
    /// query that names something else. A thread whose every article is
    /// a tombstone is not listed: there is nothing left in it to read.
    fn threads(&self, q: &ThreadQuery) -> Result<ThreadPage, NewsError>;

    /// A thread in preorder, from the start or from after `after` (an
    /// article in it). The first page chooses a `snapshot`; later pages
    /// echo it so the mutable preorder is stable for the whole walk.
    /// `NoSuchArticle` when `root` is not a thread starter.
    fn thread(
        &self,
        root: ArticleId,
        after: Option<ArticleId>,
        snapshot: Option<ArticleId>,
        limit: usize,
    ) -> Result<ArticlePage, NewsError>;

    /// Clear an article down to its tombstone, drop its outbound
    /// references, and bump its category's `delete_sn`. Returns the
    /// article as it was, or `None` when there was no live article with
    /// that id. `by` is who did it, for the moderation record.
    fn tombstone(
        &self,
        id: ArticleId,
        by: &str,
        at: SystemTime,
    ) -> Result<Option<Article>, StoreError>;

    /// Every live article `who` wrote at or after `since`, oldest first,
    /// by [`Author::is`]: the news arm of a purge (`docs/news.md` §11,
    /// `docs/moderation.md` §3.3).
    fn articles_by(&self, who: &Mailbox, since: SystemTime) -> Result<Vec<ArticleId>, StoreError>;

    /// The articles pointing at `id`, newest first. Tombstones are never
    /// among them — a tombstone's references went with its body.
    fn refs_to(&self, id: ArticleId, limit: usize) -> Result<Vec<Reference>, StoreError>;

    /// What the live articles hold: how many, and the bytes of their
    /// bodies and plain-text downgrades. What `max_articles` and
    /// `max_text_bytes` are checked against at every post, so it is kept
    /// rather than counted — a sum over every body in the archive per
    /// post would read the archive per post. Tombstones hold nothing.
    fn usage(&self) -> Result<NewsUsage, StoreError>;

    /// How many live articles `who` wrote: an account's by
    /// [`Author::is`], and the guests' from one address by the key
    /// [`NewPost::guest`] recorded (§7.4).
    fn written_by(&self, who: &Writer) -> Result<u64, StoreError>;

    /// Retention: remove every thread whose newest article is older than
    /// `max_age`, whole — pruning a starter out from under its live
    /// replies would leave them hanging off nothing. References into what
    /// went go with it. Returns how many articles went.
    fn prune(&self, max_age: Duration, now: SystemTime) -> Result<u64, StoreError>;

    /// Full-text search (§6). Tombstones are never found: what is
    /// searched is live articles, and nothing else. `total` counts every
    /// match whatever `offset` and `limit` say; a `limit` of 0 asks for
    /// the count alone.
    fn search(&self, q: &SearchQuery) -> Result<SearchPage, StoreError>;

    /// Rebuild the search index from the articles, answering how many
    /// were indexed. The repair for an index that has drifted, and what
    /// an import or a change in how bodies render ends with (§6.4).
    fn reindex(&self) -> Result<u64, StoreError>;

    // --- The legacy wire (§12) ----------------------------------------

    /// A category as one 1.5 listing shows it: whole threads, newest
    /// thread first and each in preorder, until the next would take the
    /// listing past `limit` articles. A newest thread longer than `limit`
    /// on its own comes back as its first `limit` articles, which being
    /// preorder leaves no reply without its parent. A thread whose every
    /// article is a tombstone is not listed, as in [`Self::threads`].
    /// `NoSuchNode` or `NotACategory` for anything but a category.
    fn listing(&self, category: NodeId, limit: usize) -> Result<Vec<Listed>, NewsError>;

    /// A category's newest `limit` articles, newest first by id,
    /// tombstones among them: the 1.2 flat view (§12.5), which has no
    /// threads to walk and shows a deletion as the place it left.
    fn recent(&self, category: NodeId, limit: usize) -> Result<Vec<Article>, NewsError>;

    // --- Attachments (§7) ---------------------------------------------

    fn stage_attachment(&self, _staged: &StagedAttachment) -> Result<(), NewsError> {
        Err(NewsError::Disabled)
    }

    /// Authorize a download. A live article grants every news reader;
    /// an unexpired staged row grants only its uploader, and a session
    /// with no `uploader` staged nothing.
    fn attachment(
        &self,
        _id: &crate::media::Handle,
        _uploader: Option<&crate::inbox::Mailbox>,
        _staged_after: SystemTime,
    ) -> Result<Option<AttachmentFetch>, StoreError> {
        Ok(None)
    }

    /// The canonical and derivative bytes every metadata row accounts
    /// for: what `max_total_bytes` is checked against (§7.4).
    fn attachment_bytes(&self) -> Result<u64, StoreError> {
        Ok(0)
    }

    /// Drop expired staged rows and return hashes no metadata row still
    /// references, so the byte store can remove them.
    fn expire_attachments(&self, _staged_before: SystemTime) -> Result<Vec<BlobId>, StoreError> {
        Ok(Vec::new())
    }

    fn attachment_blobs(&self) -> Result<HashSet<BlobId>, StoreError> {
        Ok(HashSet::new())
    }

    /// Remove zero-reference metadata rows and return their hashes so the
    /// byte store can unlink both canonical and derivative files.
    fn unreferenced_blobs(&self) -> Result<Vec<BlobId>, StoreError> {
        Ok(Vec::new())
    }

    /// W8's block table already exists; staging consults it now so a
    /// known-abusive image cannot be reintroduced under a new handle.
    fn blob_blocked(&self, _id: &BlobId) -> Result<bool, StoreError> {
        Ok(false)
    }

    // --- Subscriptions (§10) --------------------------------------------
    //
    // Keyed by mailbox, under the mailbox rule, exactly as the inbox is:
    // an identified row matches by fingerprint whatever login sits beside
    // it, and an unidentified row by login, and neither kind ever
    // matches the other. **Unread is counted, never stored** (§10.4): the
    // live articles in the scope past the cursor that the owner did not
    // write — every one of them for a thread, the thread starters for a
    // category. A deletion, a retention pass or a category going takes
    // the rows that pointed at what went.

    /// Subscribe `owner` to `scope`, because they asked, and answer its
    /// unread count. The automatic kind is made by [`Self::post`].
    ///
    /// A new row starts **caught up**, its cursor at the newest article in
    /// the scope: under the catch-up rule a subscription that starts
    /// behind would never ring. An existing row keeps its cursor, and
    /// asking turns it explicit and unmutes it — asking to follow is
    /// asking to hear about it.
    ///
    /// `NoSuchArticle` for a thread id that is not a thread starter,
    /// `NoSuchNode` and `NotACategory` for a category that is not one,
    /// and `TooManySubs` when a new row would pass `max_subs`.
    fn subscribe(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<usize, NewsError>;

    /// Remove `owner`'s row for `scope`, answering whether there was one.
    fn unsubscribe(&self, owner: &Mailbox, scope: SubScope) -> Result<bool, StoreError>;

    /// Mute or unmute. Muting a scope with no row makes one, muted and
    /// caught up, which is how a thread says "never" to auto-subscribe;
    /// unmuting a scope with no row does nothing. Refuses what
    /// [`Self::subscribe`] refuses.
    fn mute(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        muted: bool,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<(), NewsError>;

    /// Every row `owner` holds, newest first.
    fn subscriptions(&self, owner: &Mailbox) -> Result<Vec<Subscription>, StoreError>;

    /// Move `owner`'s cursor on `scope` to `up_to`, answering the unread
    /// count after. The cursor only moves forward, and never past the
    /// newest article in the scope, so an id from the future cannot mark
    /// tomorrow's posts read. `None` when there is no row.
    fn seen(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        up_to: ArticleId,
    ) -> Result<Option<usize>, StoreError>;

    /// Every row on `Thread(root)`, and on `Category(category)` when one
    /// is named, muted rows included, each with its unread count and how
    /// much of that is older than `article`.
    fn subscribers(
        &self,
        root: ArticleId,
        category: Option<NodeId>,
        article: ArticleId,
    ) -> Result<Vec<Subscriber>, StoreError>;

    /// `owner`'s timeline ([`TimelineQuery`]).
    fn timeline(&self, owner: &Mailbox, q: &TimelineQuery) -> Result<TimelinePage, NewsError>;

    /// `owner` has been shown the timeline's threads from `from` to
    /// `up_to`, both starters. Each followed, unmuted category's cursor
    /// moves to `up_to` as [`Self::seen`] moves it, but stops short of an
    /// unread starter older than `from`, which was never on screen: a
    /// busy category filling the page must not mark a quiet one's older
    /// threads seen. Answers the unread left across those rows.
    fn seen_timeline(
        &self,
        owner: &Mailbox,
        from: ArticleId,
        up_to: ArticleId,
    ) -> Result<usize, StoreError>;

    /// Unread across every unmuted row `owner` holds: the badge.
    fn unread_total(&self, owner: &Mailbox) -> Result<usize, StoreError>;

    /// An account linked an identity: stamp its rows with the
    /// fingerprint, the obligation `MessageStore::claim` pays for mail.
    /// A row the identity already holds for the same scope wins.
    fn subs_claim(&self, login: &str, fingerprint: &[u8; 32]) -> Result<usize, StoreError>;

    /// An identity rotated to a successor key: move its rows.
    fn subs_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError>;

    /// An identity rotated to a successor key: what it wrote and
    /// uploaded is the successor's, and with it the right to edit and
    /// delete it.
    fn authors_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError>;

    /// An account went: take its rows with it, every mailbox of `of` in
    /// one operation.
    fn subs_purge(&self, of: &[Mailbox]) -> Result<usize, StoreError>;

    /// The feed called `name`, made on first sight, its `url` kept
    /// current for the operator. The id outlives URL changes: a feed is
    /// its name (news-feeds.md §2).
    fn feed_open(&self, name: &str, url: &str) -> Result<FeedState, StoreError>;

    /// Which of `keys` `feed` has seen, each found one marked listed at
    /// `now`.
    fn feed_seen(
        &self,
        feed: FeedId,
        keys: &[[u8; 32]],
        now: SystemTime,
    ) -> Result<HashMap<[u8; 32], SeenItem>, StoreError>;

    /// Record items, each a key and a hash, as seen without posting
    /// them: a first poll's backlog, or a new hash for an item whose
    /// article is gone.
    fn feed_skip(
        &self,
        feed: FeedId,
        items: &[([u8; 32], [u8; 32])],
        now: SystemTime,
    ) -> Result<(), StoreError>;

    /// An item changed upstream: its article takes `post`'s subject,
    /// author, body and downgrade, unless a moderator deleted it, and its
    /// hash becomes `post`'s. Answers the article's category when the
    /// article changed.
    fn feed_revise(&self, article: ArticleId, post: &NewPost)
        -> Result<Option<NodeId>, StoreError>;

    /// Every feed the store has seen, by name.
    fn feeds(&self) -> Result<Vec<FeedListing>, StoreError>;

    /// Remove `feed`'s articles older than its `keep` newest live ones,
    /// tombstones among them, keeping their items seen. One with replies
    /// stays: they are people's. Answers how many went.
    fn feed_prune(&self, feed: FeedId, keep: usize) -> Result<u64, StoreError>;

    fn feed_polled(&self, feed: FeedId, poll: &FeedPoll, at: SystemTime) -> Result<(), StoreError>;

    /// Forget seen items with no article that no poll has listed since
    /// `before`: an item that long out of its feed is not coming back.
    fn feed_forget(&self, before: SystemTime) -> Result<u64, StoreError>;
}

/// How a search's hits are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchOrder {
    /// Best match first — BM25 with the subject weighted over the body
    /// (§6.3). Paged by offset, because one post landing between two
    /// pages reorders everything after it and a cursor would lie.
    Relevance,
    /// Newest first, by id.
    Recent,
}

/// A search as a store runs it: every field decided, nothing left to a
/// user's spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQuery {
    pub terms: CompiledQuery,
    /// Only articles in these categories; `None` for all of them.
    pub categories: Option<Vec<NodeId>>,
    pub before: Option<SystemTime>,
    pub after: Option<SystemTime>,
    pub order: SearchOrder,
    pub offset: usize,
    pub limit: usize,
}

/// One article a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub article: ArticleId,
    /// Its thread, so opening a hit costs no second request.
    pub root: ArticleId,
    pub category: NodeId,
    pub subject: String,
    pub author_nick: String,
    pub at: SystemTime,
    /// A stretch of the body around what matched. Text, never markup.
    pub snippet: String,
    /// Byte ranges in `snippet` that matched, in order. A client
    /// highlights them in its own style.
    pub marks: Vec<(u32, u32)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchPage {
    pub hits: Vec<Hit>,
    /// Every match, not only the reachable ones.
    pub total: u32,
    /// More matched than a search may reach (§6.3), so a client can say
    /// "500+" honestly.
    pub capped: bool,
}

/// What a frontend hands [`Core::news_search`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRequest {
    /// As typed. The grammar makes something of anything.
    pub q: String,
    /// A category, or a bundle standing for every category under it.
    pub category: Option<NodeId>,
    /// Only this author: `from:` as a parameter rather than typed.
    pub from: Option<String>,
    pub before: Option<SystemTime>,
    pub after: Option<SystemTime>,
    pub order: SearchOrder,
    pub offset: usize,
    pub limit: usize,
}

/// What [`NewsStore::usage`] answers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NewsUsage {
    pub articles: u64,
    pub bytes: u64,
}

/// The numbers the domain enforces, filled from `[news]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewsPolicy {
    /// The legacy `NEWSDATA` ceiling (§12.4): lower it freely, never
    /// raise it past 65 535.
    pub max_body: usize,
    /// The 1.5 pstring: 255.
    pub max_subject: usize,
    pub max_refs: usize,
    /// Reply nesting.
    pub max_depth: u16,
    /// Bundle nesting.
    pub max_node_depth: u16,
    pub max_page: usize,
    /// May an author delete their own article without `delete_articles`?
    /// A deliberate deviation from period behavior, where it is the bit
    /// or nothing (§8).
    pub self_delete: bool,
    /// Days a thread survives its last post; 0 keeps everything.
    pub retain_days: u32,
    /// Live articles the whole store may hold; 0 for no ceiling. A post
    /// past it is refused, never made room for: evicting the oldest
    /// thread would gut the archive to make room for whoever posts most
    /// (§7.4).
    pub max_articles: u64,
    /// Bytes of body and downgrade the live articles may hold together;
    /// 0 for no ceiling. Refused, like `max_articles`.
    pub max_text_bytes: u64,
    /// Live articles one author may hold, the guests counted as one; 0
    /// for no ceiling. What keeps one account from spending the two
    /// above for everyone.
    pub max_per_author: u64,
    /// Is `news_search` answered? The index is kept either way, so
    /// turning search back on needs no rebuild.
    pub search: bool,
    /// The deepest a search may page, and the count past which `total`
    /// is reported as capped (§6.3).
    pub search_max_results: usize,
    /// Searches per session per minute. A full-text query is a different
    /// unit of work from a keyed read, and this faces phones on the open
    /// internet.
    pub search_per_minute: u32,
    /// Subscriptions and notifications, or `None` for a server that keeps
    /// neither (§10).
    pub notify: Option<NotifyPolicy>,
    /// Whether markdown bodies are taken, and whether they are parsed.
    /// `Off` by default here, because a domain with no parser cannot
    /// render; the binary's default is `render` when it has one.
    pub markdown: MarkdownMode,
    pub attach: Option<AttachmentPolicy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentPolicy {
    pub max_bytes: usize,
    pub max_count: usize,
    pub max_total_bytes: u64,
    pub stage_ttl: Duration,
    pub per_hour: u32,
    pub legacy_derivative: bool,
}

impl Default for NewsPolicy {
    fn default() -> Self {
        NewsPolicy {
            max_body: 65_535,
            max_subject: 255,
            max_refs: 32,
            max_depth: 32,
            max_node_depth: 16,
            max_page: 200,
            self_delete: true,
            retain_days: 0,
            max_articles: 100_000,
            max_text_bytes: 1 << 30,
            max_per_author: 10_000,
            search: true,
            search_max_results: 500,
            search_per_minute: 30,
            notify: None,
            markdown: MarkdownMode::Off,
            attach: None,
        }
    }
}

/// What a frontend hands [`Core::news_post`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostRequest {
    pub category: NodeId,
    pub parent: Option<ArticleId>,
    pub subject: String,
    pub body: String,
    pub mime: BodyType,
    pub attachments: Vec<crate::media::Handle>,
    pub signed: Option<SignedPost>,
}

/// The longest node name, in bytes. The legacy wire carries a name as a
/// pstring of Mac Roman, where every character is one byte, so a UTF-8
/// byte bound is the conservative one.
pub const MAX_NODE_NAME: usize = 255;

/// How many candidate references one body may offer the store. Far past
/// any `max_refs`, and what stops a 64 KiB body of `#1 #2 #3 …` becoming
/// thousands of lookups for a cap of 32.
const MAX_REF_CANDIDATES: usize = 256;

/// How many times `max_body` a downgrade may run to before the renderer
/// stops writing it (§5.4). What a person writes downgrades to about its
/// own size — a link loses its brackets and gains a space, a nested list
/// line gains the indentation its source already had — so this is room
/// no ordinary article reaches, and search reads all of it. Only a body
/// built to expand meets it: a reference definition cited over and over,
/// a quote nested thousands deep and continued lazily. Cutting to
/// `max_body` for a legacy client is that edge's business, not this one.
const DOWNGRADE_ROOM: usize = 4;

/// The `#51` shorthand, found in a body (§5.3).
///
/// Recognized when the `#` starts the text or follows whitespace or
/// punctuation, and the digits end at the text's end, whitespace or
/// punctuation. Not recognized after `&`, where `&#51;` is an HTML
/// character reference; after another `#`; or glued to a word on either
/// side. An ATX heading never matches, because a heading's `#` is
/// followed by a space and this needs a digit. The neighbors are judged
/// as characters, not bytes, so an em dash, a curly quote or an
/// ideographic space bounds a reference as `-`, `"` and a space do, and a
/// letter from any script glues to it as `a` does.
///
/// Runs on plain bodies, which is what lets a 1.5 client typing `see #51`
/// produce a real link in an ng client. What comes back are candidates —
/// in order of appearance, deduplicated, nonzero — and the store decides
/// which of them name an article.
pub fn scan_refs(body: &str) -> Vec<ArticleId> {
    // Whitespace, or anything printable that is neither a letter, a digit
    // nor `_` — which in ASCII is exactly punctuation.
    fn delimits(c: char) -> bool {
        c.is_whitespace() || !(c.is_alphanumeric() || c == '_' || c.is_control())
    }
    let bytes = body.as_bytes();
    let mut out: Vec<ArticleId> = Vec::new();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_REF_CANDIDATES {
        if bytes[i] != b'#' {
            i += 1;
            continue;
        }
        // `#` and the digits are ASCII, so `i` and `end` are always
        // character boundaries and the neighbors decode whole.
        let opens = match body[..i].chars().next_back() {
            None => true,
            Some('&' | '#') => false,
            Some(c) => delimits(c),
        };
        let start = i + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        let closes = body[end..].chars().next().is_none_or(delimits);
        if opens && closes && end > start && end - start <= 10 {
            if let Ok(id) = body[start..end].parse::<ArticleId>() {
                if id != 0 && !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        i = end.max(i + 1);
    }
    out
}

/// A subject as the domain keeps it: one line, trimmed. Line breaks and
/// tabs become spaces rather than refusals — a pasted subject with a
/// trailing newline is not a mistake worth bouncing.
fn clean_subject(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn clean_attachment_name(name: Option<String>) -> Option<String> {
    let name = name?;
    let clean: String = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .chars()
        .take(255)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn blob_hex(id: &BlobId) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A body as the domain keeps it: exactly as typed, except that its line
/// endings are LF whatever the sender used. The legacy edge converts to
/// CR on the way out (§12.4).
fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// A node name, or why it cannot be one.
fn clean_name(s: &str) -> Result<String, NewsError> {
    let name = s.trim();
    if name.is_empty() {
        return Err(NewsError::BadRequest("A name cannot be empty."));
    }
    if name.len() > MAX_NODE_NAME {
        return Err(NewsError::BadRequest("That name is too long."));
    }
    if name.chars().any(char::is_control) {
        return Err(NewsError::BadRequest("A name is one line of text."));
    }
    Ok(name.to_string())
}

/// This session as the author of whatever it is about to write.
fn author_of(sess: &UserSession) -> Author {
    // Only a session with exactly one person behind its account is
    // somebody: neither the shared `guest` login nor a fingerprint it
    // happened to arrive with makes an article *its* to delete later.
    // `is_person` rather than `has_inbox`, which an operator may turn
    // off for an account's mail without meaning its articles too.
    Author {
        nick: sess.info.nick.clone(),
        login: sess.is_person.then(|| sess.login.clone()),
        fingerprint: sess.identity.filter(|_| sess.is_person),
    }
}

/// Whose share of the news a session's posts are when it is not one
/// person: its address, as [`crate::limits::limit_key`] keys it, the
/// rule guest media quotas follow. `None` for a person, and for a guest
/// with no address. What the store keeps of it is [`GuestKeyer::key`].
fn guest_addr(sess: &UserSession) -> Option<IpAddr> {
    if sess.is_person {
        return None;
    }
    sess.addr.map(crate::limits::limit_key)
}

/// What one request needs to know about the session making it, copied
/// out so the roster lock is released before the store is touched.
struct Asker {
    access: AccessBits,
    author: Author,
    /// What this session's own articles were recorded under, where it
    /// can own any (see [`author_of`]).
    owner: Option<Mailbox>,
    /// Where its subscriptions are kept: the mailbox rule, as private
    /// messages have it, which is not the same question as authorship.
    mailbox: Option<Mailbox>,
    /// What a block is held against: the mailbox, or the fingerprint an
    /// identity guest arrived with — the same test the inbox's
    /// `inbox_block_uid` makes, so a guest someone blocked in private
    /// messages cannot ring their phone from the news either.
    blockable: Option<Mailbox>,
    login: String,
    attach_news: bool,
    /// Whose share of the ceilings a guest's post is: see
    /// [`NewPost::guest`].
    guest: Option<GuestKey>,
}

/// Is there room for `post` under the ceilings (§7.4)? The author's
/// first, since that refusal is the one the poster can do something
/// about. Refused, never made room for, as the blob cap is.
fn news_room(store: &dyn NewsStore, post: &NewPost, policy: NewsPolicy) -> Result<(), NewsError> {
    let failed = |e: StoreError| store_failed(e.into());
    // A feed is bounded by its own `keep` (news-feeds.md §5).
    if policy.max_per_author > 0 && post.feed.is_none() {
        let who = match &post.author.login {
            Some(login) => Writer::Account(Mailbox {
                login: login.clone(),
                fingerprint: post.author.fingerprint,
            }),
            None => Writer::Guest(post.guest),
        };
        if store.written_by(&who).map_err(failed)? >= policy.max_per_author {
            return Err(NewsError::TooManyArticles {
                guests: matches!(who, Writer::Guest(_)),
            });
        }
    }
    if policy.max_articles > 0 || policy.max_text_bytes > 0 {
        let used = store.usage().map_err(failed)?;
        let adds = (post.body.len() + post.plain.as_ref().map_or(0, String::len)) as u64;
        let full = (policy.max_articles > 0 && used.articles >= policy.max_articles)
            || (policy.max_text_bytes > 0
                && used.bytes.saturating_add(adds) > policy.max_text_bytes);
        if full {
            // A server at its ceiling needs an operator, so the log says
            // so every time rather than once.
            warn!(
                articles = used.articles,
                bytes = used.bytes,
                "news is full: a post was refused; raise [news] max_articles or \
                 max_text_bytes, set retain_days, or delete threads"
            );
            return Err(NewsError::NewsFull);
        }
    }
    Ok(())
}

/// A signed post's category and parent against the store, and its id
/// against the index of signed articles (`docs/e2e-messages.md` §4.11):
/// `Some` with the article it is a retry of. Under the post serial, so
/// two posts under one id cannot both miss the index.
fn news_signed_check(
    store: &dyn NewsStore,
    post: &NewPost,
    signed: &SignedPost,
) -> Result<Option<ArticleId>, NewsError> {
    let sig = &signed.signature;
    let failed = |e: StoreError| store_failed(e.into());
    if let Some((id, content)) = store.find_signed(&sig.signer, &sig.id).map_err(failed)? {
        if content != sig.content {
            return Err(NewsError::BadSignature(
                "You signed something else under that id; sign this under another.",
            ));
        }
        return Ok(Some(id));
    }
    let node = store
        .node(post.category)
        .map_err(failed)?
        .ok_or(NewsError::NoSuchNode)?;
    if node.guid != signed.category {
        return Err(NewsError::BadSignature("Signed for another category."));
    }
    if let Some(parent) = post.parent {
        let parent = store
            .article(parent)
            .map_err(failed)?
            .ok_or(NewsError::NoSuchArticle)?;
        if parent.signed.as_ref().map(|s| (s.id, s.signer)) != signed.parent {
            return Err(NewsError::BadSignature(
                "Signed as a reply to another article.",
            ));
        }
    }
    Ok(None)
}

fn store_failed(e: NewsError) -> NewsError {
    if let NewsError::Store(err) = &e {
        warn!("news store: {err}");
    }
    e
}

impl Core {
    /// Give the domain a news store. Without one every news request is
    /// answered as a server without the feature answers it.
    pub fn with_news(mut self, store: Arc<dyn NewsStore>, policy: NewsPolicy) -> Self {
        self.news = Some(store);
        self.news_policy = policy;
        self
    }

    /// Key guests' shares of the news under `keyer` rather than a secret
    /// this process made up and forgets when it stops: a server keeps
    /// its secret, so a guest's articles are still its address's after
    /// a restart (§7.4).
    pub fn with_news_guest_keyer(mut self, keyer: GuestKeyer) -> Self {
        self.news_guest_keyer = keyer;
        self
    }

    /// Give news its durable byte store and the same image pipeline used
    /// by inline media. The policy remains the capability switch.
    pub fn with_news_attachments(
        mut self,
        blobs: Arc<dyn BlobStore>,
        codec: Arc<dyn crate::media::MediaCodec>,
    ) -> Self {
        self.news_blobs = Some(blobs);
        self.news_codec = Some(codec);
        self
    }

    /// Give the domain a markdown parser, for `[news] markdown =
    /// "render"`. Without one a markdown body is stored and served as its
    /// source, which is `"source"`'s behavior; the binary never pairs
    /// `"render"` with no parser.
    pub fn with_body_renderer(mut self, renderer: Arc<dyn BodyRenderer>) -> Self {
        self.body_renderer = Some(renderer);
        self
    }

    /// What a body resolves to and, for markdown under `render`, what it
    /// reads as without markdown (§5.3, §5.4). Once, here, at post time,
    /// and not at all for a body the renderer will not take.
    fn news_render(
        &self,
        body: &str,
        mime: BodyType,
        policy: NewsPolicy,
    ) -> Result<(Option<String>, Vec<ArticleId>), NewsError> {
        match (mime, policy.markdown, self.body_renderer.as_ref()) {
            (BodyType::Markdown, MarkdownMode::Render, Some(renderer)) => {
                if let Some(why) = renderer.refuses(body) {
                    return Err(NewsError::BadRequest(why));
                }
                let limit = policy.max_body.saturating_mul(DOWNGRADE_ROOM);
                let Rendered { plain, mut refs } = renderer.render(body, limit);
                refs.truncate(MAX_REF_CANDIDATES);
                Ok((Some(plain), refs))
            }
            // Plain text, or markdown nothing parses: the shorthand is
            // found in what was typed, as it always has been.
            _ => Ok((None, scan_refs(body))),
        }
    }

    /// What a markdown `body` would read as once posted: the downgrade
    /// [`Self::news_post`] would store, or `None` where it would store
    /// none (no parser, a mode that does not parse, a body the parser
    /// refuses). For a frontend that derives something from a body before
    /// posting it, and so should derive it from the words and not the
    /// syntax.
    pub fn news_downgrade(&self, body: &str) -> Option<String> {
        let policy = self.news_policy;
        match (policy.markdown, self.body_renderer.as_ref()) {
            (MarkdownMode::Render, Some(renderer)) => {
                // As `news_post` hands it over: LF, whatever the wire sent.
                let body = normalize_newlines(body);
                if renderer.refuses(&body).is_some() {
                    return None;
                }
                let limit = policy.max_body.saturating_mul(DOWNGRADE_ROOM);
                Some(renderer.render(&body, limit).plain)
            }
            _ => None,
        }
    }

    pub fn news_enabled(&self) -> bool {
        self.news.is_some()
    }

    pub fn news_policy(&self) -> Option<NewsPolicy> {
        self.news.as_ref().map(|_| self.news_policy)
    }

    /// The markdown mode this server actually runs, which is what a client
    /// should be told: `render` with no parser behind it behaves as
    /// `source` (see [`Self::with_body_renderer`]), and saying `render`
    /// would promise a downgrade and a search over it that never happen.
    pub fn news_markdown(&self) -> Option<MarkdownMode> {
        self.news.as_ref()?;
        Some(
            match (self.news_policy.markdown, self.body_renderer.is_some()) {
                (MarkdownMode::Render, false) => MarkdownMode::Source,
                (mode, _) => mode,
            },
        )
    }

    /// May this session post? The login reply says so, the way it says
    /// whether a session moderates, so a client can gray out the button
    /// rather than discover the refusal after someone has typed (§9.1).
    pub fn news_may_post(&self, uid: Uid) -> bool {
        self.access_of(uid)
            .is_some_and(|a| a.has(bit::READ_NEWS) && a.has(bit::POST_NEWS))
    }

    pub fn news_may_attach(&self, uid: Uid) -> bool {
        self.news_policy.attach.is_some()
            && self
                .roster
                .lock()
                .unwrap()
                .users
                .get(&uid)
                .is_some_and(|s| {
                    s.access.has(bit::READ_NEWS)
                        && s.access.has(bit::POST_NEWS)
                        && s.attach_news
                        && s.is_person
                })
    }

    fn news_store(&self) -> Result<&Arc<dyn NewsStore>, NewsError> {
        self.news.as_ref().ok_or(NewsError::Disabled)
    }

    /// The asking session, refused unless it may read news at all —
    /// every other news privilege is on top of that one.
    fn news_reader(&self, uid: Uid) -> Result<Asker, NewsError> {
        // An account that linked a key since this session logged in writes
        // under it. None is a session on its way out.
        let now = self.mailbox_now(uid);
        let r = self.roster.lock().unwrap();
        let sess = r.users.get(&uid).ok_or(NewsError::NoSession)?;
        if !sess.access.has(bit::READ_NEWS) {
            return Err(NewsError::AccessDenied);
        }
        let mailbox = now.unwrap_or_else(|| sess.mailbox());
        Ok(Asker {
            access: sess.access,
            author: author_of(sess),
            owner: sess.is_person.then(|| mailbox.clone()),
            mailbox: sess.has_inbox.then(|| mailbox.clone()),
            blockable: (sess.has_inbox || sess.identity.is_some()).then_some(mailbox),
            login: sess.login.clone(),
            attach_news: sess.attach_news,
            guest: guest_addr(sess).map(|a| self.news_guest_keyer.key(a)),
        })
    }

    /// Who a staged attachment belongs to: the session's person, never a
    /// shared login. Staging under `guest` would let every guest post or
    /// fetch every other guest's upload and spend one shared quota, so a
    /// session that is not one person has no owner and may not stage.
    fn attachment_owner(asker: &Asker) -> Option<Mailbox> {
        asker.owner.clone()
    }

    /// Take one upload from `owner`'s hourly allowance, or say there is
    /// none left. `refund` gives one back.
    /// Kept the way the push budget is, under the mailbox rule's key and
    /// pruned by the same rule, so a renamed identity does not start a
    /// fresh hour and the map does not grow with every account that ever
    /// staged.
    fn news_attach_charge(&self, owner: &Mailbox, per_hour: u32) -> bool {
        subs::spend(
            &mut self.news_attach_rate.lock().unwrap(),
            subs::budget_key(owner),
            per_hour,
        )
    }

    fn news_attach_refund(&self, owner: &Mailbox, per_hour: u32) {
        if let Some(bucket) = self
            .news_attach_rate
            .lock()
            .unwrap()
            .get_mut(&subs::budget_key(owner))
        {
            bucket.1 = (bucket.1 + 1.0).min(f64::from(per_hour));
        }
    }

    /// Would an image this session stages now be admitted? The questions
    /// [`Core::news_stage_attachment`] asks before it decodes anything,
    /// asked without spending the allowance, so a frontend can refuse an
    /// upload before it reads the bytes.
    pub fn news_attach_admits(&self, uid: Uid) -> Result<(), NewsError> {
        use crate::media::MediaReject;

        self.news_store()?;
        let asker = self.news_reader(uid)?;
        let policy = self.news_policy.attach.ok_or(NewsError::Disabled)?;
        if !asker.access.has(bit::POST_NEWS) || !asker.attach_news {
            return Err(NewsError::AccessDenied);
        }
        let owner = Self::attachment_owner(&asker).ok_or(NewsError::NoMailbox)?;
        let rate = self.news_attach_rate.lock().unwrap();
        if !subs::would_spend(&rate, &subs::budget_key(&owner), policy.per_hour) {
            return Err(NewsError::Media(MediaReject::RateLimited));
        }
        Ok(())
    }

    /// Validate, canonicalize, persist and stage one news image (§7.3).
    /// Frontends call this off their reactor thread.
    pub fn news_stage_attachment(
        &self,
        uid: Uid,
        input: &[u8],
        name: Option<String>,
    ) -> Result<StagedAttachment, NewsError> {
        use crate::media::MediaReject;

        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let policy = self.news_policy.attach.ok_or(NewsError::Disabled)?;
        if !asker.access.has(bit::POST_NEWS) || !asker.attach_news {
            return Err(NewsError::AccessDenied);
        }
        let owner = Self::attachment_owner(&asker).ok_or(NewsError::NoMailbox)?;
        if input.len() > policy.max_bytes {
            return Err(NewsError::Media(MediaReject::TooLarge));
        }
        let codec = self.news_codec.as_ref().ok_or(NewsError::Disabled)?;
        let blobs = self.news_blobs.as_ref().ok_or(NewsError::Disabled)?;
        // Charged before the decode, because the decode is the cost the
        // allowance exists to bound — but a pool too busy to start one
        // is the server's shortfall, not the uploader's, and gives the
        // upload back.
        if !self.news_attach_charge(&owner, policy.per_hour) {
            return Err(NewsError::Media(MediaReject::RateLimited));
        }
        let refused = |e: MediaReject| {
            if e == MediaReject::Busy {
                self.news_attach_refund(&owner, policy.per_hour);
            }
            NewsError::Media(e)
        };
        let canonical = codec.canonicalize(input).map_err(refused)?;
        let derivative = if policy.legacy_derivative {
            match codec.legacy_derivative(&canonical, 1024, 60_000) {
                Ok(derivative) => derivative,
                Err(MediaReject::Busy) => return Err(refused(MediaReject::Busy)),
                // The canonical bytes are sound — they are this server's
                // own encode — so this is §7.3's image with no derivative:
                // a 1.5 client reads a line about it. Refusing the upload
                // would cost the ng reader the picture too.
                Err(e) => {
                    warn!(login = %asker.login, "news legacy derivative failed: {e:?}");
                    None
                }
            }
        } else {
            None
        };
        let _serial = self.news_blob_serial.lock().unwrap();
        let expected: BlobId = Sha256::digest(&canonical.bytes).into();
        if store.blob_blocked(&expected)? {
            // The answer chat media gives a blocked hash (inline-media.md
            // §7): refused, without saying that a moderator is why.
            tracing::info!(login = %asker.login, "news upload refused: canonical hash is blocked");
            return Err(NewsError::Media(MediaReject::Generic));
        }
        // What this upload adds to the volume. Content addressing means
        // a re-post of stored bytes adds nothing; the total itself is
        // the metadata's sum rather than a walk of the directory, which
        // would stat every file in the archive while every other upload
        // waits on this lock.
        let incoming = if blobs.contains(&expected)? {
            0
        } else {
            canonical.bytes.len() as u64
        } + match &derivative {
            Some(d) if !blobs.contains_derivative(&expected)? => d.bytes.len() as u64,
            _ => 0,
        };
        if store.attachment_bytes()?.saturating_add(incoming) > policy.max_total_bytes {
            return Err(NewsError::NewsFull);
        }
        let blob = blobs.put(&canonical.bytes)?;
        assert_eq!(
            blob, expected,
            "blob store returned a hash other than SHA-256"
        );
        if let Some(d) = &derivative {
            blobs.put_derivative(&blob, &d.bytes)?;
        }
        let mut id = [0u8; crate::media::HANDLE_LEN];
        getrandom::getrandom(&mut id).map_err(|e| NewsError::Store(StoreError::new(e)))?;
        let mut staged = StagedAttachment {
            attachment: Attachment {
                id,
                mime: canonical.mime,
                width: canonical.width,
                height: canonical.height,
                bytes: canonical.bytes.len() as u64,
                name: clean_attachment_name(name),
                legacy: derivative.as_ref().map(|d| (d.mime, d.bytes.len() as u64)),
            },
            blob,
            owner,
            staged_at: SystemTime::now(),
        };
        self.news_write(uid, move |store, of| {
            staged.owner = of.clone();
            store.stage_attachment(&staged)?;
            Ok(staged)
        })
    }

    /// Fetch an attachment after store-side authorization. Every absent,
    /// expired and unauthorized handle has the same answer.
    pub fn news_attachment(
        &self,
        uid: Uid,
        id: &crate::media::Handle,
        legacy: bool,
    ) -> Result<Option<(Attachment, BlobId, Vec<u8>)>, NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let policy = self.news_policy.attach.ok_or(NewsError::Disabled)?;
        let blobs = self.news_blobs.as_ref().ok_or(NewsError::Disabled)?;
        let owner = Self::attachment_owner(&asker);
        let cutoff = SystemTime::now()
            .checked_sub(policy.stage_ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        // No `news_blob_serial` here: a read racing a removal finds no
        // file, which is the same 404 as any other absent handle, and
        // holding the lock would put every image on a page in one queue
        // behind every upload's disk work.
        // An article's is every reader's, and waits for nothing.
        let found = match store.attachment(id, None, cutoff)? {
            None if owner.is_some() => self.news_read(uid, |store, of| {
                Ok(store.attachment(id, Some(of), cutoff)?)
            })?,
            found => found,
        };
        let Some(found) = found else {
            return Ok(None);
        };
        let bytes = if legacy {
            blobs.derivative(&found.blob)?
        } else {
            blobs.get(&found.blob)?
        };
        Ok(bytes.map(|bytes| (found.attachment, found.blob, bytes)))
    }

    /// Expire abandoned stages and reap old orphan files. Called by the
    /// binary's hourly news maintenance task. Returns how many orphans and
    /// dead writes went.
    pub fn news_expire_attachments(&self, now: SystemTime) -> Result<u64, NewsError> {
        let store = self.news_store()?;
        let policy = self.news_policy.attach.ok_or(NewsError::Disabled)?;
        let blobs = self.news_blobs.as_ref().ok_or(NewsError::Disabled)?;
        let before = now
            .checked_sub(policy.stage_ttl)
            .unwrap_or(SystemTime::UNIX_EPOCH);
        // A row is gone before its file is unlinked, so a file that will
        // not go is an orphan the next sweep takes — and must not keep
        // the rest from going.
        let unlink = |id: &BlobId| match blobs.remove(id) {
            Ok(()) => true,
            Err(e) => {
                warn!(blob = %blob_hex(id), "news attachment sweep: {e}");
                false
            }
        };
        {
            let _serial = self.news_blob_serial.lock().unwrap();
            for id in store.expire_attachments(before)? {
                unlink(&id);
            }
            for id in store.unreferenced_blobs()? {
                unlink(&id);
            }
        }
        // The walk stats every file in the archive, so it holds no lock:
        // an upload waiting on it would wait on the size of the archive.
        // What it finds is only a lead. Each file is weighed against the
        // rows again under the lock before anything is unlinked, since an
        // upload may have staged those very bytes since the walk began.
        let keep = store.attachment_blobs()?;
        let survey = blobs.survey(before)?;
        let orphans: Vec<BlobId> = survey.old.difference(&keep).copied().collect();
        let missing: Vec<BlobId> = keep.difference(&survey.present).copied().collect();
        let mut removed = survey.strays;
        if orphans.is_empty() && missing.is_empty() {
            return Ok(removed);
        }
        let _serial = self.news_blob_serial.lock().unwrap();
        let keep = store.attachment_blobs()?;
        for id in orphans.iter().filter(|id| !keep.contains(*id)) {
            removed += u64::from(unlink(id));
        }
        for id in missing.iter().filter(|id| keep.contains(*id)) {
            if !blobs.contains(id)? {
                warn!(blob = %blob_hex(id), "news attachment metadata has no canonical file");
            }
        }
        Ok(removed)
    }

    pub(crate) fn news_remove_unreferenced(&self, store: &Arc<dyn NewsStore>) {
        let Some(blobs) = self.news_blobs.as_ref() else {
            return;
        };
        let _serial = self.news_blob_serial.lock().unwrap();
        let ids = match store.unreferenced_blobs() {
            Ok(ids) => ids,
            Err(e) => {
                warn!("news attachment cleanup: {e}");
                return;
            }
        };
        for id in ids {
            if let Err(e) = blobs.remove(&id) {
                warn!(blob = %blob_hex(&id), "news attachment cleanup: {e}");
            }
        }
    }

    pub(crate) fn news_fan_out(&self, ev: Event) {
        let mut r = self.roster.lock().unwrap();
        r.broadcast_where(&ev, None, |s| s.access.has(bit::READ_NEWS));
    }

    /// The tree under `parent` (the root when `None`), `depth` levels
    /// deep, between 1 and 4.
    pub fn news_tree(
        &self,
        uid: Uid,
        parent: Option<NodeId>,
        depth: u8,
    ) -> Result<Vec<NodeTree>, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        if let Some(id) = parent {
            store.node(id)?.ok_or(NewsError::NoSuchNode)?;
        }
        let feeds = self.news_feeds.read().unwrap().clone();
        fn level(
            store: &dyn NewsStore,
            feeds: &std::collections::HashMap<NodeId, FeedRule>,
            parent: Option<NodeId>,
            depth: u8,
        ) -> Result<Vec<NodeTree>, NewsError> {
            store
                .nodes(parent)?
                .into_iter()
                .map(|mut node| {
                    node.feed = feeds.get(&node.id).cloned();
                    let children = match node.kind {
                        NodeKind::Bundle if depth > 1 => {
                            Some(level(store, feeds, Some(node.id), depth - 1)?)
                        }
                        _ => None,
                    };
                    Ok(NodeTree { node, children })
                })
                .collect()
        }
        level(&**store, &feeds, parent, depth.clamp(1, 4)).map_err(store_failed)
    }

    pub fn news_threads(&self, uid: Uid, query: ThreadQuery) -> Result<ThreadPage, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        if query.limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        store.threads(&query).map_err(store_failed)
    }

    pub fn news_thread(
        &self,
        uid: Uid,
        root: ArticleId,
        after: Option<ArticleId>,
        snapshot: Option<ArticleId>,
        limit: usize,
    ) -> Result<ArticlePage, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        if limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        store
            .thread(root, after, snapshot, limit)
            .map_err(store_failed)
    }

    pub fn news_article(&self, uid: Uid, id: ArticleId) -> Result<Article, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        store
            .article(id)
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchArticle)
    }

    /// The articles pointing at `id` — backlinks, which the edge table's
    /// second index makes free (§5.3).
    pub fn news_refs(
        &self,
        uid: Uid,
        id: ArticleId,
        limit: usize,
    ) -> Result<Vec<Reference>, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        store
            .article(id)
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchArticle)?;
        store.refs_to(id, limit).map_err(|e| store_failed(e.into()))
    }

    /// A category as one legacy 1.5 listing shows it (§12.3):
    /// [`NewsStore::listing`], for a session that may read.
    pub fn news_listing(
        &self,
        uid: Uid,
        category: NodeId,
        limit: usize,
    ) -> Result<Vec<Listed>, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        if limit == 0 {
            return Err(NewsError::BadRequest(
                "A listing needs a limit of at least 1.",
            ));
        }
        store.listing(category, limit).map_err(store_failed)
    }

    /// A category's newest articles for the 1.2 flat view (§12.5):
    /// [`NewsStore::recent`], for a session that may read.
    pub fn news_recent(
        &self,
        uid: Uid,
        category: NodeId,
        limit: usize,
    ) -> Result<Vec<Article>, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        if limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        store.recent(category, limit).map_err(store_failed)
    }

    /// Take one of the posts `uid`'s account may make
    /// ([`crate::RequestLimits::news_posts`]), or say how long until one
    /// is there: asked by a frontend that refuses a post with that wait,
    /// before it posts. Taken rather than looked at, so two sessions of
    /// one account posting at once are not both let through on the one
    /// that was left; a post then refused for what it says gives it back
    /// ([`Self::news_post_refund`]). A session whose account
    /// `can_spam`, and the server account, are held to none, as they are
    /// held to no flood budget.
    pub fn news_post_reserve(&self, uid: Uid) -> Result<(), Duration> {
        match self.post_key(uid) {
            Some(key) => self.post_rates.reserve(
                key,
                (
                    self.request_limits.news_posts,
                    self.request_limits.news_posts_per,
                ),
                std::time::Instant::now(),
            ),
            None => Ok(()),
        }
    }

    /// Give back what [`Self::news_post_reserve`] took, for a post that
    /// did not land.
    pub fn news_post_refund(&self, uid: Uid) {
        if let Some(key) = self.post_key(uid) {
            self.post_rates.refund(&key, std::time::Instant::now());
        }
    }

    /// Count a post of `uid`'s that landed against what its account may
    /// post, from a wire held to its reference server's rules, which has
    /// no such limit and is never refused by it.
    pub fn news_post_counted(&self, uid: Uid) {
        if let Some(key) = self.post_key(uid) {
            self.post_rates.count(
                key,
                (
                    self.request_limits.news_posts,
                    self.request_limits.news_posts_per,
                ),
                std::time::Instant::now(),
            );
        }
    }

    /// Whose posts, or folders, `uid`'s count as, or `None` when they
    /// count as nobody's.
    pub(crate) fn post_key(&self, uid: Uid) -> Option<crate::limits::PostKey> {
        let r = self.roster.lock().unwrap();
        let sess = r.users.get(&uid)?;
        if sess.can_spam || sess.info.system {
            return None;
        }
        Some(Self::person_key(sess))
    }

    /// Whose transfers `uid`'s count as (`[files] downloads_per_account`):
    /// its account's, or a guest's address's, as its posts count. Every
    /// guest shares one login, so counted by it they would share one
    /// download.
    pub fn transfer_person(&self, uid: Uid) -> Option<String> {
        let r = self.roster.lock().unwrap();
        r.users
            .get(&uid)
            .map(|sess| format!("{:?}", Self::person_key(sess)))
    }

    fn person_key(sess: &crate::roster::UserSession) -> crate::limits::PostKey {
        match (sess.is_person, sess.identity) {
            (true, Some(fp)) => crate::limits::PostKey::Account(Some(fp), String::new()),
            (true, None) => crate::limits::PostKey::Account(None, sess.login.clone()),
            // A guest by its address, as its share of the articles is, so
            // logging in again is not a fresh allowance.
            (false, _) => match guest_addr(sess) {
                Some(addr) => crate::limits::PostKey::Guest(addr),
                None => crate::limits::PostKey::Session(sess.serial),
            },
        }
    }

    /// Post an article or a reply, tell every reader their view of that
    /// category is stale, and tell the people it is addressed to that it
    /// is theirs (§10).
    pub fn news_post(&self, uid: Uid, req: PostRequest) -> Result<ArticleId, NewsError> {
        let mut asker = self.news_reader(uid)?;
        if !asker.access.has(bit::POST_NEWS) {
            return Err(NewsError::AccessDenied);
        }
        if let Some(rule) = self.news_feed_rule(req.category) {
            if req.parent.is_none() || !rule.replies {
                return Err(NewsError::ReadOnly);
            }
        }
        let policy = self.news_policy;
        if req.mime == BodyType::Markdown && policy.markdown == MarkdownMode::Off {
            return Err(NewsError::BadBodyType);
        }
        let subject = clean_subject(&req.subject);
        // Signed text is refused rather than changed, since a change
        // would break its signature (`docs/e2e-messages.md` §4.10).
        if req.signed.is_some() && subject != req.subject {
            return Err(NewsError::BadRequest(
                "A signed subject has no tab and no space at either end; it is never changed.",
            ));
        }
        if subject.is_empty() {
            return Err(NewsError::BadRequest("An article needs a subject."));
        }
        if subject.len() > policy.max_subject {
            return Err(NewsError::BadRequest("That subject is too long."));
        }
        // Refused rather than cut: a body the legacy wire cannot carry is
        // one a 1.5 client silently truncates, and saying so up front is
        // better than a lossy conversion at the edge (§12.4).
        let body = normalize_newlines(&req.body);
        if body.len() > policy.max_body {
            return Err(NewsError::BadRequest("That article is too long."));
        }
        let (plain, refs) = self.news_render(&body, req.mime, policy)?;
        let post = NewPost {
            category: req.category,
            parent: req.parent,
            refs,
            author: asker.author.clone(),
            guest: asker.guest,
            subject,
            body,
            mime: req.mime,
            plain,
            at: SystemTime::now(),
            follow: subs::auto_follow(&asker, req.parent.is_none(), policy.notify),
            attachments: req.attachments,
            attachment_owner: Self::attachment_owner(&asker),
            attachment_cutoff: SystemTime::now()
                .checked_sub(policy.attach.map_or(Duration::ZERO, |a| a.stage_ttl))
                .unwrap_or(SystemTime::UNIX_EPOCH),
            feed: None,
            signed: req.signed.as_ref().map(|s| s.signature.clone()),
        };
        if !post.attachments.is_empty() {
            let attach = policy.attach.ok_or(NewsError::NoSuchMedia)?;
            if !asker.attach_news {
                return Err(NewsError::AccessDenied);
            }
            if post.attachment_owner.is_none() {
                return Err(NewsError::NoMailbox);
            }
            if post.attachments.len() > attach.max_count {
                return Err(NewsError::AttachmentsFull);
            }
        }
        // A person's under the mailbox its account has as it is queued: the
        // author, the follow, the staged images it takes, and whom it is not
        // told to.
        let keyed = asker.owner.is_some() || asker.mailbox.is_some();
        let (serial, signed) = (self.news_post_serial.clone(), req.signed);
        let made = self.news_write_if(|| {
            self.staying(uid).ok()?;
            let (mut post, mut names) = (post, Vec::new());
            if keyed {
                let by = self.mailbox_now(uid)?;
                names.push(MailboxKey::from(&by));
                if post.author.login.is_some() {
                    post.author.fingerprint = by.fingerprint;
                }
                let owners = [
                    post.follow.as_mut().map(|f| &mut f.owner),
                    post.attachment_owner.as_mut(),
                    asker.mailbox.as_mut(),
                    asker.blockable.as_mut(),
                ];
                for of in owners.into_iter().flatten() {
                    of.clone_from(&by);
                }
            }
            let op = move |store: &dyn NewsStore| {
                let _serial = serial.lock().unwrap();
                if let Some(signed) = &signed {
                    if let Some(id) = news_signed_check(store, &post, signed)? {
                        return Ok(Err(id));
                    }
                }
                news_room(store, &post, policy)?;
                let posted = store.post(&post, policy.max_depth, policy.max_refs)?;
                Ok(Ok((post, posted)))
            };
            Some((names, op))
        })?;
        let (post, posted) = match made.ok_or(NewsError::NoSession)? {
            Ok(made) => made,
            Err(already) => {
                // It posted nothing, so it takes back the post a signed
                // post's frontend reserved for it.
                self.news_post_refund(uid);
                return Ok(already);
            }
        };
        self.news_fan_out(Event::NewsPosted {
            id: posted.id,
            category: post.category,
            root: posted.root,
            parent: post.parent,
            subject: post.subject.clone(),
            from_nick: post.author.nick.clone(),
            at: post.at,
            attachments: post.attachments.len() as u32,
        });
        // After the broadcast, so a session that hears both hears "your
        // copy is stale" before "and this one is yours".
        if let Some(notify) = policy.notify {
            self.news_after_post(&asker, &post, posted, notify);
        }
        Ok(posted.id)
    }

    /// Would [`Self::news_delete`] be allowed? Asked of every article a
    /// legacy thread delete takes before it takes any, so the request is
    /// refused whole rather than done by halves.
    pub fn news_may_delete(&self, uid: Uid, id: ArticleId) -> Result<(), NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let article = store
            .article(id)
            .map_err(|e| store_failed(e.into()))?
            .filter(|a| !a.deleted)
            .ok_or(NewsError::NoSuchArticle)?;
        self.news_delete_allowed(uid, &asker, &article).map(|_| ())
    }

    /// The access rules and §8's ladder for deleting `article`. `true`
    /// when it is someone else's, which makes the delete a moderation act.
    fn news_delete_allowed(
        &self,
        uid: Uid,
        asker: &Asker,
        article: &Article,
    ) -> Result<bool, NewsError> {
        let mine = asker.owner.as_ref().is_some_and(|m| article.author.is(m));
        if self.news_policy.self_delete && mine {
            return Ok(false);
        }
        if !asker.access.has(bit::DELETE_ARTICLES) {
            return Err(NewsError::AccessDenied);
        }
        if mine {
            return Ok(false);
        }
        self.news_moderation_check(uid, &article.author)?;
        Ok(true)
    }

    /// Delete an article: its author's own (unless `self_delete` is off),
    /// or anyone's with `delete_articles`. What is left is a tombstone.
    /// See [`Self::news_delete_for`]; this is the legacy wire's, which
    /// carries no reason.
    pub fn news_delete(&self, uid: Uid, id: ArticleId) -> Result<(), NewsError> {
        self.news_delete_for(uid, id, "")
    }

    /// Delete an article, saying why.
    ///
    /// Someone else's article is a moderation act (§11): §8's ladder
    /// spares an author holding `cant_be_disconnected` from anyone
    /// without `delete_users` — asked of the author's sessions and
    /// account now, since an article does not record its author's
    /// privileges — and the audit row takes the article's words before
    /// the store clears them. An author's own delete is neither.
    pub fn news_delete_for(&self, uid: Uid, id: ArticleId, why: &str) -> Result<(), NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let article = store
            .article(id)
            .map_err(|e| store_failed(e.into()))?
            .filter(|a| !a.deleted)
            .ok_or(NewsError::NoSuchArticle)?;
        let moderated = self.news_delete_allowed(uid, &asker, &article)?;
        if moderated && why.chars().count() > crate::moderation::MAX_ACT_REASON {
            return Err(NewsError::BadRequest("That reason is too long."));
        }
        // `None` here is a delete that lost a race with another: the
        // article is a tombstone either way, and the other one announced
        // it — and recorded it, which is why the audit row waits for
        // this answer rather than going first.
        let was = store
            .tombstone(id, &asker.login, SystemTime::now())
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchArticle)?;
        if moderated {
            self.news_moderation_record(uid, &was, why);
        }
        self.news_remove_unreferenced(store);
        self.news_fan_out(Event::NewsDeleted {
            id,
            category: article.category,
        });
        self.news_moderation_closed(uid, id);
        Ok(())
    }

    pub fn news_node_create(
        &self,
        uid: Uid,
        parent: Option<NodeId>,
        kind: NodeKind,
        name: &str,
    ) -> Result<Node, NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        if !asker.access.has(create_bit(kind)) {
            return Err(NewsError::AccessDenied);
        }
        let mut guid = [0u8; 16];
        getrandom::getrandom(&mut guid)
            .map_err(|e| NewsError::Store(StoreError::new(format!("no randomness: {e}"))))?;
        let node = store
            .create_node(
                &NewNode {
                    parent,
                    kind,
                    name: clean_name(name)?,
                    guid,
                    at: SystemTime::now(),
                },
                self.news_policy.max_node_depth,
            )
            .map_err(store_failed)?;
        self.news_fan_out(Event::NewsNode(node.clone()));
        Ok(node)
    }

    /// Rename a node. Naming one is part of making one, so it takes the
    /// bit that creates that kind.
    pub fn news_node_rename(&self, uid: Uid, id: NodeId, name: &str) -> Result<Node, NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let node = store
            .node(id)
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchNode)?;
        if !asker.access.has(create_bit(node.kind)) {
            return Err(NewsError::AccessDenied);
        }
        // The config names a feed's category by path; renamed, or a
        // bundle above it renamed, the next start would make it again.
        if self.news_feed_beneath(&**store, id)? {
            return Err(NewsError::ReadOnly);
        }
        let node = store
            .rename_node(id, &clean_name(name)?)
            .map_err(store_failed)?;
        self.news_fan_out(Event::NewsNode(node.clone()));
        Ok(node)
    }

    /// Delete a node, answering how many articles went with it.
    pub fn news_node_delete(&self, uid: Uid, id: NodeId) -> Result<u64, NewsError> {
        let store = self.news_store()?;
        let asker = self.news_reader(uid)?;
        let node = store
            .node(id)
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchNode)?;
        let needed = match node.kind {
            NodeKind::Bundle => bit::DELETE_NEWS_BUNDLES,
            NodeKind::Category => bit::DELETE_CATEGORIES,
        };
        if !asker.access.has(needed) {
            return Err(NewsError::AccessDenied);
        }
        if self.news_feed_of(id).is_some() {
            return Err(NewsError::ReadOnly);
        }
        // A category takes its articles with it: who wrote what, and the
        // reports waiting on any of it, are read before they go, for the
        // audit row this delete writes (`docs/news.md` §11). A bundle
        // must be empty, and so takes nothing worth a row.
        let taken = match node.kind {
            NodeKind::Category => Some(self.news_category_contents(store, id)),
            NodeKind::Bundle => None,
        };
        let gone = store.delete_node(id).map_err(store_failed)?;
        if let Some(listed) = taken {
            self.news_node_moderation_record(uid, &node, gone, &listed);
        }
        self.news_remove_unreferenced(store);
        self.news_fan_out(Event::NewsNodeDeleted { id });
        Ok(gone)
    }

    /// Full-text search (§6). A malformed query is not an error — the
    /// grammar makes something of anything — and one that asks for
    /// nothing, only exclusions or no words at all, is an empty page.
    pub fn news_search(&self, uid: Uid, req: SearchRequest) -> Result<SearchPage, NewsError> {
        let store = self.news_store()?;
        self.news_reader(uid)?;
        let policy = self.news_policy;
        if !policy.search {
            return Err(NewsError::SearchOff);
        }
        if req.limit == 0 {
            return Err(NewsError::BadRequest("A page needs a limit of at least 1."));
        }
        if !self.allow_news_search(uid)? {
            return Err(NewsError::RateLimited);
        }
        let mut terms = CompiledQuery::parse(&req.q);
        if let Some(who) = req.from.as_deref() {
            terms.push_author(who);
        }
        if terms.matches_nothing() {
            return Ok(SearchPage::default());
        }
        let categories = match req.category {
            None => None,
            Some(id) => Some(self.categories_under(&**store, id)?),
        };
        // Past the deepest reachable result the page is empty, but the
        // total is still worth having: it is what says "500+".
        let limit = req
            .limit
            .min(policy.search_max_results.saturating_sub(req.offset));
        let mut page = store
            .search(&SearchQuery {
                terms,
                categories,
                before: req.before,
                after: req.after,
                order: req.order,
                offset: req.offset,
                limit,
            })
            .map_err(|e| store_failed(e.into()))?;
        page.capped = page.total as usize > policy.search_max_results;
        Ok(page)
    }

    /// The categories a search scope names: the category itself, or
    /// every category anywhere under a bundle.
    fn categories_under(
        &self,
        store: &dyn NewsStore,
        id: NodeId,
    ) -> Result<Vec<NodeId>, NewsError> {
        let node = store
            .node(id)
            .map_err(|e| store_failed(e.into()))?
            .ok_or(NewsError::NoSuchNode)?;
        if node.kind == NodeKind::Category {
            return Ok(vec![id]);
        }
        let mut out = Vec::new();
        let mut bundles = vec![id];
        while let Some(bundle) = bundles.pop() {
            for child in store
                .nodes(Some(bundle))
                .map_err(|e| store_failed(e.into()))?
            {
                match child.kind {
                    NodeKind::Category => out.push(child.id),
                    NodeKind::Bundle => bundles.push(child.id),
                }
            }
        }
        Ok(out)
    }

    /// `search_per_minute` per session, as a bucket that refills
    /// continuously: a burst up to the whole minute's worth, then one as
    /// each comes due. Session state, like history's, so a reconnect does
    /// not refill it.
    fn allow_news_search(&self, uid: Uid) -> Result<bool, NewsError> {
        let per_minute = f64::from(self.news_policy.search_per_minute);
        let mut r = self.roster.lock().unwrap();
        let sess = r.users.get_mut(&uid).ok_or(NewsError::NoSession)?;
        let now = std::time::Instant::now();
        let refilled = now.duration_since(sess.search_refill).as_secs_f64() * per_minute / 60.0;
        sess.search_tokens = (sess.search_tokens + refilled).min(per_minute);
        sess.search_refill = now;
        if sess.search_tokens < 1.0 {
            return Ok(false);
        }
        sess.search_tokens -= 1.0;
        Ok(true)
    }

    /// Rebuild the search index, for `hxd news-reindex` and anything else
    /// that holds a `Core`.
    pub fn news_reindex(&self) -> Result<u64, NewsError> {
        self.news_store()?
            .reindex()
            .map_err(|e| store_failed(e.into()))
    }

    /// Retention, off the request path like chat history's. Nothing is
    /// announced: a thread old enough to prune is not on anyone's screen
    /// in a way a refetch would not settle.
    pub fn prune_news(&self) -> u64 {
        let (Some(store), days) = (self.news.as_ref(), self.news_policy.retain_days) else {
            return 0;
        };
        if days == 0 {
            return 0;
        }
        let age = Duration::from_secs(u64::from(days) * 24 * 3600);
        let gone = store.prune(age, SystemTime::now()).unwrap_or_else(|e| {
            warn!("news retention: {e}");
            0
        });
        if gone > 0 {
            self.news_remove_unreferenced(store);
        }
        gone
    }
}

fn create_bit(kind: NodeKind) -> u8 {
    match kind {
        NodeKind::Bundle => bit::CREATE_NEWS_BUNDLES,
        NodeKind::Category => bit::CREATE_CATEGORIES,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roster::{drain, test_attach, AttachInfo, Transport};

    /// The upload allowance is the mailbox's, and an identity's mailbox
    /// is its fingerprint, not whatever it is called this week.
    #[test]
    fn an_upload_allowance_follows_the_identity_across_a_rename() {
        let core = crate::Core::new();
        let mut before = Mailbox::login("old");
        before.fingerprint = Some([1; 32]);
        let mut after = Mailbox::login("new");
        after.fingerprint = Some([1; 32]);
        assert!(core.news_attach_charge(&before, 1));
        assert!(
            !core.news_attach_charge(&after, 1),
            "a rename is not a fresh hour"
        );
        core.news_attach_refund(&after, 1);
        assert!(core.news_attach_charge(&before, 1));
    }

    fn reader() -> AccessBits {
        AccessBits::empty().with(bit::READ_NEWS)
    }

    fn poster() -> AccessBits {
        reader().with(bit::POST_NEWS)
    }

    fn editor() -> AccessBits {
        poster()
            .with(bit::CREATE_CATEGORIES)
            .with(bit::CREATE_NEWS_BUNDLES)
            .with(bit::DELETE_CATEGORIES)
            .with(bit::DELETE_NEWS_BUNDLES)
    }

    fn news_core() -> Core {
        Core::new().with_news(Arc::new(MemoryNews::default()), NewsPolicy::default())
    }

    /// A session with an account behind it, the way a real login gives
    /// one: `is_person` is what makes it somebody.
    fn member(core: &Core, login: &str, access: AccessBits) -> Uid {
        attach_as(core, login, access, true, true)
    }

    fn attach_as(
        core: &Core,
        login: &str,
        access: AccessBits,
        has_inbox: bool,
        is_person: bool,
    ) -> Uid {
        let (uid, _rx) = core
            .attach(AttachInfo {
                account: None,
                nick: login.to_string(),
                icon: 1,
                admin: false,
                access,
                login: login.to_string(),
                addr: None,
                can_detach: false,
                transport: Transport::default(),
                has_inbox,
                attach_news: false,
                set_avatar: false,
                moderate: false,
                can_spam: false,
                manage_rooms: false,
                set_subject: false,
                is_person,
                reads_on_delivery: false,
                identity: None,
                system: false,
            })
            .unwrap();
        core.announce(uid);
        uid
    }

    fn post(
        core: &Core,
        uid: Uid,
        category: NodeId,
        parent: Option<ArticleId>,
        body: &str,
    ) -> Result<ArticleId, NewsError> {
        core.news_post(
            uid,
            PostRequest {
                category,
                parent,
                subject: "subject".into(),
                body: body.into(),
                mime: BodyType::Plain,
                attachments: Vec::new(),
                signed: None,
            },
        )
    }

    #[test]
    fn the_shorthand_is_found_where_a_person_would_write_it() {
        assert_eq!(scan_refs("see #51"), [51]);
        assert_eq!(scan_refs("#51 at the start"), [51]);
        assert_eq!(scan_refs("(#51), and #47."), [51, 47]);
        assert_eq!(scan_refs("#51 then #51 again"), [51], "deduplicated");
        assert_eq!(scan_refs("line one\n#9\nline three"), [9]);
        // Unicode punctuation and whitespace bound it too: what a Mac
        // client's smart quotes and em dashes arrive as.
        assert_eq!(scan_refs("see #51—later"), [51]);
        assert_eq!(scan_refs("“#51” and (#47)…"), [51, 47]);
        assert_eq!(scan_refs("—#8\u{3000}#9"), [8, 9]);
    }

    #[test]
    fn the_shorthand_is_not_found_where_it_means_something_else() {
        for text in [
            "# 51 is a heading",
            "&#51; is a character reference",
            "##51",
            "issue#51",
            "#51st street",
            "#51_x",
            "#0",
            "#",
            "#99999999999",
            "#51é",
            "café#51",
            "#51٣",
        ] {
            assert!(
                scan_refs(text).is_empty(),
                "{text:?} gave {:?}",
                scan_refs(text)
            );
        }
    }

    #[test]
    fn a_scan_offers_a_bounded_number_of_candidates() {
        let body: String = (1..2000).map(|n| format!("#{n} ")).collect();
        assert_eq!(scan_refs(&body).len(), MAX_REF_CANDIDATES);
    }

    #[test]
    fn a_server_without_news_says_so_before_anything_else() {
        let core = Core::new();
        let (uid, _rx) = test_attach(&core, "alice", editor());
        assert_eq!(core.news_tree(uid, None, 1), Err(NewsError::Disabled));
        assert_eq!(post(&core, uid, 1, None, "hello"), Err(NewsError::Disabled));
        assert!(!core.news_enabled());
    }

    #[test]
    fn every_privilege_is_on_top_of_reading() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        // Posting without the read bit: whatever else it holds, a session
        // that cannot read the news cannot act on it.
        let blind = member(
            &core,
            "blind",
            AccessBits::empty()
                .with(bit::POST_NEWS)
                .with(bit::CREATE_CATEGORIES),
        );
        assert_eq!(
            post(&core, blind, cat.id, None, "x"),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(
            core.news_node_create(blind, None, NodeKind::Category, "Mine"),
            Err(NewsError::AccessDenied)
        );

        let lurker = member(&core, "lurker", reader());
        assert!(core.news_tree(lurker, None, 1).is_ok());
        assert_eq!(
            post(&core, lurker, cat.id, None, "x"),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(
            core.news_node_create(lurker, None, NodeKind::Bundle, "B"),
            Err(NewsError::AccessDenied)
        );
        assert!(!core.news_may_post(lurker));
        assert!(core.news_may_post(admin));
    }

    #[test]
    fn creating_and_deleting_each_kind_takes_that_kinds_bit() {
        let core = news_core();
        let cats = member(
            &core,
            "cats",
            reader()
                .with(bit::CREATE_CATEGORIES)
                .with(bit::DELETE_CATEGORIES),
        );
        let bundles = member(
            &core,
            "bundles",
            reader()
                .with(bit::CREATE_NEWS_BUNDLES)
                .with(bit::DELETE_NEWS_BUNDLES),
        );
        let c = core
            .news_node_create(cats, None, NodeKind::Category, "C")
            .unwrap();
        let b = core
            .news_node_create(bundles, None, NodeKind::Bundle, "B")
            .unwrap();
        assert_eq!(
            core.news_node_create(cats, None, NodeKind::Bundle, "no"),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(
            core.news_node_rename(bundles, c.id, "renamed"),
            Err(NewsError::AccessDenied),
            "renaming is part of making, so it takes the create bit"
        );
        assert_eq!(
            core.news_node_delete(cats, b.id),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(core.news_node_delete(bundles, b.id), Ok(0));
        assert_eq!(core.news_node_delete(cats, c.id), Ok(0));
    }

    #[test]
    fn a_post_is_announced_to_every_reader_and_nobody_else() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let (_r, mut reader_rx) = test_attach(&core, "reader", reader());
        let (_n, mut outsider_rx) = test_attach(&core, "outsider", AccessBits::empty());
        drain(&mut reader_rx);
        drain(&mut outsider_rx);

        let id = post(&core, admin, cat.id, None, "hello").unwrap();
        let seen = drain(&mut reader_rx);
        assert!(
            matches!(
                seen.as_slice(),
                [Event::NewsPosted { id: got, category, root, parent: None, .. }]
                    if *got == id && *category == cat.id && *root == id
            ),
            "{seen:?}"
        );
        assert!(
            drain(&mut outsider_rx).is_empty(),
            "a session that may not read news is not told it changed"
        );
    }

    #[test]
    fn an_author_may_delete_their_own_and_only_their_own() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let alice = member(&core, "alice", poster());
        let bob = member(&core, "bob", poster());
        let mine = post(&core, alice, cat.id, None, "alice's").unwrap();
        let theirs = post(&core, bob, cat.id, None, "bob's").unwrap();

        assert_eq!(
            core.news_delete(alice, theirs),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(core.news_delete(alice, mine), Ok(()));
        assert_eq!(
            core.news_delete(alice, mine),
            Err(NewsError::NoSuchArticle),
            "a tombstone has nothing left to delete"
        );
        assert!(core.news_article(alice, mine).unwrap().deleted);

        let moderator = member(&core, "mod", reader().with(bit::DELETE_ARTICLES));
        assert_eq!(core.news_delete(moderator, theirs), Ok(()));
    }

    #[test]
    fn a_guest_owns_nothing_it_posts() {
        // Everyone who walks through `guest` shares one login, so an
        // article one guest posts is not the next guest's to delete.
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let (guest, _rx) = test_attach(&core, "guest", poster());
        let id = post(&core, guest, cat.id, None, "drive-by").unwrap();
        let article = core.news_article(guest, id).unwrap();
        assert_eq!(article.author.login, None);
        assert_eq!(article.author.nick, "guest");
        let (next_guest, _rx) = test_attach(&core, "guest", poster());
        assert_eq!(
            core.news_delete(next_guest, id),
            Err(NewsError::AccessDenied)
        );
        assert_eq!(core.news_delete(guest, id), Err(NewsError::AccessDenied));
    }

    #[test]
    fn authorship_is_the_accounts_not_its_mailboxs() {
        // `[extra] inbox` is mail policy. Turning it off does not make an
        // account's articles nobody's, and turning it on for `guest` does
        // not make a guest's articles every guest's.
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();

        let staff = attach_as(&core, "staff", poster(), false, true);
        let mine = post(&core, staff, cat.id, None, "mine").unwrap();
        let article = core.news_article(staff, mine).unwrap();
        assert_eq!(article.author.login.as_deref(), Some("staff"));
        assert_eq!(core.news_delete(staff, mine), Ok(()));

        let guest = attach_as(&core, "guest", poster(), true, false);
        let id = post(&core, guest, cat.id, None, "drive-by").unwrap();
        assert_eq!(core.news_article(guest, id).unwrap().author.login, None);
        let next_guest = attach_as(&core, "guest", poster(), true, false);
        assert_eq!(
            core.news_delete(next_guest, id),
            Err(NewsError::AccessDenied)
        );
    }

    #[test]
    fn self_delete_off_is_the_period_behavior() {
        let core = Core::new().with_news(
            Arc::new(MemoryNews::default()),
            NewsPolicy {
                self_delete: false,
                ..NewsPolicy::default()
            },
        );
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let alice = member(&core, "alice", poster());
        let mine = post(&core, alice, cat.id, None, "mine").unwrap();
        assert_eq!(core.news_delete(alice, mine), Err(NewsError::AccessDenied));
    }

    #[test]
    fn a_post_is_checked_before_the_store_sees_it() {
        let core = Core::new().with_news(
            Arc::new(MemoryNews::default()),
            NewsPolicy {
                max_body: 10,
                max_subject: 5,
                ..NewsPolicy::default()
            },
        );
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let ask = |subject: &str, body: &str, mime| {
            core.news_post(
                admin,
                PostRequest {
                    category: cat.id,
                    parent: None,
                    subject: subject.into(),
                    body: body.into(),
                    mime,
                    attachments: Vec::new(),
                    signed: None,
                },
            )
        };
        assert!(matches!(
            ask("  \r\n ", "x", BodyType::Plain),
            Err(NewsError::BadRequest(_))
        ));
        assert!(matches!(
            ask("toolong", "x", BodyType::Plain),
            Err(NewsError::BadRequest(_))
        ));
        assert!(matches!(
            ask("ok", "this is too long", BodyType::Plain),
            Err(NewsError::BadRequest(_))
        ));
        assert_eq!(
            ask("ok", "x", BodyType::Markdown),
            Err(NewsError::BadBodyType)
        );
        // CRLF counts as one byte once it is LF, and a subject's stray
        // newline becomes a space and is trimmed away.
        let id = ask("ok\n", "a\r\nb\rc", BodyType::Plain).unwrap();
        let article = core.news_article(admin, id).unwrap();
        assert_eq!(article.subject, "ok");
        assert_eq!(article.body, "a\nb\nc");
    }

    #[test]
    fn references_in_a_body_resolve_against_what_exists() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let cat = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        let first = post(&core, admin, cat.id, None, "the first").unwrap();
        let second = post(
            &core,
            admin,
            cat.id,
            None,
            &format!("see #{first}, and #4000 which is nothing"),
        )
        .unwrap();
        let article = core.news_article(admin, second).unwrap();
        assert_eq!(
            article.refs.iter().map(|r| r.id).collect::<Vec<_>>(),
            [first]
        );
        assert_eq!(core.news_article(admin, first).unwrap().referenced_by, 1);
        let back = core.news_refs(admin, first, 10).unwrap();
        assert_eq!(back.iter().map(|r| r.id).collect::<Vec<_>>(), [second]);
        assert_eq!(
            core.news_refs(admin, 4000, 10),
            Err(NewsError::NoSuchArticle)
        );
    }

    #[test]
    fn the_tree_comes_back_as_deep_as_it_was_asked_for() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let top = core
            .news_node_create(admin, None, NodeKind::Bundle, "Projects")
            .unwrap();
        let mid = core
            .news_node_create(admin, Some(top.id), NodeKind::Bundle, "Servers")
            .unwrap();
        core.news_node_create(admin, Some(mid.id), NodeKind::Category, "hxd-ng")
            .unwrap();
        core.news_node_create(admin, None, NodeKind::Category, "Announcements")
            .unwrap();

        let shallow = core.news_tree(admin, None, 1).unwrap();
        assert_eq!(shallow.len(), 2);
        assert!(shallow.iter().all(|t| t.children.is_none()));

        let deep = core.news_tree(admin, None, 3).unwrap();
        let projects = deep.iter().find(|t| t.node.name == "Projects").unwrap();
        let servers = &projects.children.as_ref().unwrap()[0];
        assert_eq!(servers.node.name, "Servers");
        assert_eq!(servers.children.as_ref().unwrap()[0].node.name, "hxd-ng");
        let announcements = deep
            .iter()
            .find(|t| t.node.name == "Announcements")
            .unwrap();
        assert!(
            announcements.children.is_none(),
            "a category holds no nodes"
        );

        assert_eq!(
            core.news_tree(admin, Some(9999), 1),
            Err(NewsError::NoSuchNode)
        );
    }

    #[test]
    fn a_node_event_reaches_readers_on_create_rename_and_delete() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let (_r, mut rx) = test_attach(&core, "reader", reader());
        drain(&mut rx);
        let node = core
            .news_node_create(admin, None, NodeKind::Category, "General")
            .unwrap();
        core.news_node_rename(admin, node.id, "Chatter").unwrap();
        core.news_node_delete(admin, node.id).unwrap();
        let seen = drain(&mut rx);
        assert!(
            matches!(
                seen.as_slice(),
                [
                    Event::NewsNode(a),
                    Event::NewsNode(b),
                    Event::NewsNodeDeleted { id }
                ] if a.name == "General" && b.name == "Chatter" && *id == node.id
            ),
            "{seen:?}"
        );
    }

    #[test]
    fn a_name_is_one_trimmed_line() {
        let core = news_core();
        let admin = member(&core, "admin", editor());
        let node = core
            .news_node_create(admin, None, NodeKind::Category, "  General  ")
            .unwrap();
        assert_eq!(node.name, "General");
        for bad in ["", "   ", "two\nlines", &"x".repeat(MAX_NODE_NAME + 1)] {
            assert!(
                matches!(
                    core.news_node_create(admin, None, NodeKind::Category, bad),
                    Err(NewsError::BadRequest(_))
                ),
                "{bad:?}"
            );
        }
    }
}
