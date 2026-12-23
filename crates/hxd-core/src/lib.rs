//! hxd-ng's domain layer.
//!
//! Everything in this crate is wire-format-free: no transaction types, no
//! chunk tags, no sockets. The session layer (hxd-session) translates between
//! the Hotline wire and these types; a future protocol frontend (the
//! Hotline-ng phase) talks to the same types. Keeping wire vocabulary out of
//! this crate's API is a roadmap commitment, not an accident — see
//! ROADMAP.md's architecture section.

pub mod access;
pub mod account;
pub mod account_store;
pub mod accounts;
pub mod admin;
pub mod avatar;
pub mod ban;
pub mod budget;
pub mod chat;
pub mod clock;
pub mod coalesce;
pub mod emoji;
pub mod ending;
pub mod files;
pub mod history;
pub mod identity_records;
pub mod inbox;
pub mod instrument;
pub mod limits;
mod linking;
pub mod media;
pub mod messaging;
pub mod moderation;
pub mod news;
pub mod notify;
pub mod outbox;
pub mod pronouns;
pub mod push;
pub mod reaction;
pub mod relationships;
pub mod reply;
pub mod revoked;
pub mod rooms;
pub mod roster;
pub mod rotation;
pub mod sealed;
pub mod server_link;
pub mod system;
pub mod video;
pub mod voice;

pub use access::AccessBits;
pub use account::{
    nameless, Account, AccountAdmin, AccountConfig, AccountDirectory, AccountEdit, AccountStamp,
    AdminError, AuthBackend, AuthError, DenyMask, Extras, IdentityLink, LinkAuthority, LinkCheck,
    LinkOutcome, PreparedImport, Proof, RoleChange, RoleCheck, RoleEdit, RoleView, StampedAccount,
    UnlinkOutcome, WriteCheck,
};
pub use avatar::{
    Avatar, AvatarId, AvatarImages, AvatarLimits, AvatarOwner, AvatarPolicy, AvatarRef,
    AvatarStore, MemoryAvatars,
};
pub use budget::{Over, QueueBudget, Share, QUEUE_BUDGET};
pub use chat::{ChatError, Flooded, KickBan, Kicked, MsgOutcome, SignedLine, SignedMsg, SpamBan};
pub use ending::EndedBy;
pub use files::{
    FileBody, FileEntry, FileError, FileFuture, FileInfo, FileKind, FilePath, FilePrincipal,
    FileSource,
};
pub use history::{
    ChatLog, HistoryPage, HistoryPolicy, HistoryQuery, LineFlags, LineId, LogLine, MediaMeta,
    MemoryLog, NewLine, Retention,
};
pub use inbox::{
    Delivery, InboxCounts, MemoryStore, MessageId, MessageStore, NewMessage, Pushed, Sent,
    StoreError, StoredMessage,
};
pub use limits::{
    AccountRefused, AddrSet, ChatLimits, ConnGate, ConnLimits, ConnPermit, ConnRefused,
    FloodLimits, LoginAttempt, LoginLimits, RateBucket, RateGate, RequestLimits, SharedPlace,
};
pub use media::{
    Canonical, CodecLimits, Fetched, Handle, HistoryAccess, MediaCodec, MediaConfig, MediaRecord,
    MediaRef, MediaReject, MediaType, Principal, UploadOutcome, UploadPart,
};
pub use messaging::{
    FoundUser, FriendEntry, Im, ImSent, MessagingError, MessagingPolicy, OwnPresence, Presence,
    PresenceUpdate, RosterState,
};
pub use moderation::{
    Act, ActKind, Actor, Filed, MemoryModeration, ModError, ModerationPolicy, ModerationStore,
    Outcome, PersonRef, PurgeCheck, Purged, Report, ReportFilter, ReportRequest, ReportTarget,
    Subject,
};
pub use news::{
    Article, ArticleId, ArticlePage, Attachment, AttachmentFetch, AttachmentPolicy, Author,
    AutoFollow, AutoSubscribe, BlobId, BlobStore, BodyRenderer, BodyType, Listed, MarkdownMode,
    MemoryNews, NewsError, NewsPolicy, NewsStore, NewsUsage, Node, NodeId, NodeKind, NodeTree,
    Notified, NotifyPolicy, NotifyReason, PostRequest, Reference, Rendered, StagedAttachment,
    SubScope, Subscriber, Subscription, TextLen, ThreadHead, ThreadPage, ThreadQuery, TimelineItem,
    TimelinePage, TimelineQuery,
};
pub use notify::{MessageNotice, NewsNotice, Notification, NotificationGateway};
pub use push::{Device, DeviceId, MemoryDevices, PushStore, Registered};
pub use reaction::{Asked, ReactError, ReactionChange, ReactionKey, ReactionPolicy, Reactions};
pub use relationships::{MemoryRelationships, RelationId, RelationshipStore, SentOn};
pub use reply::Reply;
pub use revoked::{CertRef, KeyRefusal, Published, Revocations};
pub use rooms::{
    MemoryRooms, PartReason, Room, RoomEdit, RoomError, RoomFile, RoomPolicy, RoomStore, RoomView,
    Topic,
};
pub use roster::{
    AttachInfo, AttachRefused, Census, Core, Event, Events, HeldSession, IdentityTag, InboxPolicy,
    Lag, LoginPermit, Resume, SeqEvent, SessionStatus, Transport, Uid, UserDetails, UserInfo,
    DETACHED_PER_LOGIN, LIVE_QUEUE_BYTES, LIVE_QUEUE_CAP, LOGINS_IN_FLIGHT, OUTBOX_BUFFER_CAP,
};
pub use sealed::{
    BoxesError, DeviceCerts, SealedBox, SealedDevice, SealedError, SealedHolds, MAX_BOXES,
};
pub use system::SystemPolicy;
pub use video::{
    PublishRefusal, VideoConfig, VideoError, VideoKind, VideoLimits, VideoPublication, VideoStream,
};
pub use voice::{
    IceCandidate, MediaEvent, VoiceError, VoiceJoin, VoiceLimits, VoiceMedia, VoiceParticipant,
    DEFAULT_MAX_PER_ROOM,
};
