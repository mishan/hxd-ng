//! Server assembly: configuration file, context wiring, and the accept
//! loop. `main.rs` is a thin CLI over this; the integration tests drive
//! [`build_ctx`] + `hxd_session::serve` directly on an ephemeral port.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;

use hl_identity::ServerKey;
use hxd_auth_file::FileAuth;
use hxd_core::accounts::Accounts;
use hxd_core::{Core, LinkAuthority, Transport};
use hxd_ng_session::{
    ForwardedHeader, IdentityConfig, IdentityState, NewAccounts, NgConfig, NgCtx, Registry,
    TrustedProxies, TunnelSink, TunnelStream, Unattested,
};
use hxd_session::{cap, Caps, ServerConfig, ServerCtx, TrtpLogin};
use serde::Deserialize;

pub mod accounts;
pub mod admin;
pub mod banner;
pub mod device;
pub mod emoji;
#[cfg(feature = "feeds")]
pub mod feeds;
pub mod files;
pub mod handover;
pub mod hope;
pub mod import;
pub mod link;
pub mod metrics;
pub mod moderation;
pub mod push;
pub mod registrar;
pub mod roles;
pub mod rooms;
pub mod store;
pub mod tls;
pub mod voice;
pub use files::Files;
pub use push::Push;
pub use voice::Voice;
pub mod tracker;

/// The `hxd-ng.toml` schema. Everything has a default; an absent file is a
/// runnable server.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub server: ServerSection,
    /// What one address, and one session, is held to
    /// (`hxd_core::limits`). Always on, at mhxd's `nospam` defaults, with
    /// loopback exempt from the per-address ones.
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub paths: PathsSection,
    /// The identity successors kept in the core file, their file imported
    /// once ([`import`]): for the tests, until a rotation is one commit.
    #[doc(hidden)]
    #[serde(skip)]
    pub rotations_in_store: bool,
    /// The core file (`store::StoreSection`).
    #[serde(default)]
    pub store: store::StoreSection,
    /// Roles (`docs/roles.md`): grants accounts share by name. Without
    /// its file there are none, and every account reads as its own.
    #[serde(default)]
    pub roles: RolesSection,
    /// The Hotline-ng WebSocket frontend. Absent = disabled.
    pub ng: Option<NgSection>,
    /// Voice chat. Absent = disabled, which is the spec's default and
    /// the right one for a subsystem that opens a UDP port.
    pub voice: Option<VoiceSection>,
    /// Portable identity (`docs/hotline-ng-identity.md`). Absent =
    /// disabled: no identity endpoints, no TRTP tunnel path. Needs `[ng]`.
    pub identity: Option<IdentitySection>,
    /// The durable private-message inbox. Absent = disabled, and then
    /// private messaging behaves exactly as it did before there was one.
    pub inbox: Option<InboxSection>,
    /// Instant messaging: friends, presence and message requests
    /// (`docs/instant-messaging.md` §8). Absent, or `enabled` left off,
    /// = none on either wire. Needs `[inbox]`.
    pub messaging: Option<MessagingSection>,
    /// Server-held public-chat scrollback. Absent = disabled.
    pub history: Option<HistorySection>,
    /// Reactions on public lines, on the ng wire (`docs/hotline-ng.md`
    /// §7.3). Absent, or `enabled` left off, = none. Lines take them only
    /// where `[history]` keeps lines.
    pub reactions: Option<ReactionsSection>,
    /// The Structured Chat draft on the classic wire
    /// (`docs/chat-history.md` §12): capability bit 17. Absent, or
    /// `enabled` left off, = never confirmed. The ng wire's lines are
    /// structured already.
    pub structured_chat: Option<StructuredChatSection>,
    /// The Server Emoji draft's catalog. Absent, or `enabled` left off,
    /// = none. Kept in the core file.
    pub emoji: Option<EmojiSection>,
    /// Inline media (`docs/inline-media.md` §11). Absent = disabled: no
    /// capability bit 3 on the legacy wire, no `media` cap on the ng
    /// one, and no `/media` routes.
    pub media: Option<MediaSection>,
    /// Threaded news (`docs/news.md` §13). Absent = no news on either
    /// wire, answered the way a server without the feature answers.
    pub news: Option<NewsSection>,
    /// Manifest-backed or capability-rooted local files. Absent means no Files capability,
    /// control transactions, transfer listener, or ng download routes.
    pub files: Option<FilesSection>,
    /// UDP registration with Hotline trackers. Absent = the server stays
    /// unlisted and opens no registration sockets.
    pub tracker: Option<tracker::TrackerSection>,
    /// The reserved server account (`docs/system-account.md`). Absent =
    /// no account on the roster, and a private message is a private
    /// message on every wire.
    pub system: Option<SystemSection>,
    /// Web Push notifications (`docs/webpush-gateway.md` §8). Absent =
    /// no gateway, no `push` capability, and `push_register` answered
    /// `not_available`.
    pub push: Option<PushSection>,
    /// The identity registrar (`docs/identity-registrar.md` §11). Absent
    /// = not a registrar: discovery's `registrar` block is `null` and
    /// the `/registrar` routes 404. Needs `[identity]`.
    pub registrar: Option<registrar::RegistrarSection>,
    /// Moderation's retention and legacy behavior
    /// (`docs/moderation.md` §7). Absent = the defaults: moderation is
    /// always on, its trail kept in the core file.
    pub moderation: Option<moderation::ModerationSection>,
    /// The legacy wire over TLS, on a port of its own. Absent = the
    /// plaintext port only, as every Hotline server has always had.
    pub tls: Option<tls::TlsSection>,
    /// The server banner. Absent = none, as on a server that never had
    /// one: the login reply's banner id is 0 either way.
    pub banner: Option<banner::BannerSection>,
    /// Avatars on both wires (`docs/avatars.md` §6). Absent = neither wire
    /// offers them. Needs the `media` feature.
    pub avatars: Option<AvatarsSection>,
    /// `GET /metrics` on the ng port (`docs/metrics.md`). Absent = no
    /// route. Needs the `metrics` feature and `[ng]`.
    pub metrics: Option<metrics::MetricsSection>,
    /// Server linking (`docs/server-link.md`).
    pub link: Option<link::LinkSection>,
    /// HOPE, the secure login, on the classic ports (`docs/hope.md`).
    /// On unless `enabled = false`: a client that does not speak it
    /// never notices.
    #[serde(default)]
    pub hope: HopeSection,
    /// Curated rooms (`docs/chat-rooms.md` §12). On unless `enabled =
    /// false`; the rooms themselves are in `[rooms] file`.
    #[serde(default)]
    pub rooms: rooms::RoomsSection,
    /// What a detached session holds of sealed messages
    /// (`docs/e2e-messages.md` §4.3).
    #[serde(default)]
    pub sealed: SealedSection,
}

/// `[sealed]`, in KiB.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedSection {
    #[serde(default = "default_held_per_sender_kb")]
    pub held_per_sender_kb: usize,
    #[serde(default = "default_held_kb")]
    pub held_kb: usize,
}

fn default_held_per_sender_kb() -> usize {
    hxd_core::SealedHolds::default().per_sender / 1024
}

fn default_held_kb() -> usize {
    hxd_core::SealedHolds::default().all / 1024
}

impl Default for SealedSection {
    fn default() -> Self {
        SealedSection {
            held_per_sender_kb: default_held_per_sender_kb(),
            held_kb: default_held_kb(),
        }
    }
}

/// `[hope]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopeSection {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Refuse a HOPE login with no cipher in common rather than check its
    /// password and go on in plaintext, as mhxd does by default.
    #[serde(default)]
    pub require_cipher: bool,
    /// The key the HOPE secrets are sealed under (`hope.rs`), kept apart
    /// from the database so a copy of one alone yields no password.
    #[serde(default = "default_hope_secret_key")]
    pub secret_key: PathBuf,
}

fn default_hope_secret_key() -> PathBuf {
    PathBuf::from("hope-secret.key")
}

impl Default for HopeSection {
    fn default() -> Self {
        HopeSection {
            enabled: true,
            require_cipher: false,
            secret_key: default_hope_secret_key(),
        }
    }
}

impl HopeSection {
    fn policy(&self) -> Option<hxhope::server::Policy> {
        use hxhope::{Cipher, Mac};
        self.enabled.then(|| hxhope::server::Policy {
            macs: Mac::ALL.to_vec(),
            ciphers: vec![Cipher::ChaCha20Poly1305, Cipher::Blowfish],
            // None: hxhope's decoders hold up to 16 MiB each of what a
            // peer sends, which no budget here counts (`docs/hope.md` §3).
            compressions: vec![],
            require_cipher: self.require_cipher,
        })
    }
}

/// `[avatars]`: a user's picture, on both wires.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AvatarsSection {
    /// The largest upload, on either wire.
    #[serde(default = "default_avatar_max_bytes")]
    pub max_bytes: usize,
    /// What an avatar is fitted to, on its longer side.
    #[serde(default = "default_avatar_max_dimension")]
    pub max_dimension: u32,
    /// The legacy GIF rendition's ceiling: the GIF Icons extension's
    /// recommendation, and what GtkHx accepts.
    #[serde(default = "default_avatar_legacy_max_bytes")]
    pub legacy_max_bytes: usize,
    /// Seconds between one owner's changes; each is pushed to everyone.
    #[serde(default = "default_avatar_set_interval")]
    pub set_interval: u64,
    /// Days an identity's avatar is kept after the identity was last on
    /// the server; 0 keeps it for good. Accounts' are not aged.
    #[serde(default = "default_avatar_identity_retain_days")]
    pub identity_retain_days: u32,
    /// Where owners' avatars are kept. Defaults to the database `[inbox]`,
    /// `[history]` or `[news]` names; with none, avatars last until the
    /// server stops.
    pub db: Option<PathBuf>,
}

fn default_avatar_max_bytes() -> usize {
    256 * 1024
}
fn default_avatar_max_dimension() -> u32 {
    128
}
fn default_avatar_legacy_max_bytes() -> usize {
    32 * 1024
}
fn default_avatar_set_interval() -> u64 {
    10
}
fn default_avatar_identity_retain_days() -> u32 {
    90
}

impl AvatarsSection {
    fn check(&self) -> Result<(), String> {
        // A GIF Icons entry carries the GIF's length in two bytes, inside
        // a field whose own length is two bytes with the four-byte header.
        if !(1024..=65_531).contains(&self.legacy_max_bytes) {
            return Err("[avatars] legacy_max_bytes must be between 1024 and 65531".into());
        }
        if !(16..=1024).contains(&self.max_dimension) {
            return Err("[avatars] max_dimension must be between 16 and 1024".into());
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.max_bytes) {
            return Err("[avatars] max_bytes must be between 1 KiB and 16 MiB".into());
        }
        Ok(())
    }

    #[cfg_attr(not(feature = "media"), allow(dead_code))]
    fn to_policy(&self) -> hxd_core::AvatarPolicy {
        hxd_core::AvatarPolicy {
            limits: hxd_core::AvatarLimits {
                max_bytes: self.max_bytes,
                max_dimension: self.max_dimension,
                legacy_max_bytes: self.legacy_max_bytes,
            },
            set_interval: Duration::from_secs(self.set_interval),
            identity_retention: Duration::from_secs(
                u64::from(self.identity_retain_days) * 24 * 3600,
            ),
        }
    }
}

/// `[push]`: where a notification goes when nobody is watching.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PushSection {
    /// The VAPID `sub`: a `mailto:` or `https:` URL a push service can
    /// reach the operator at. Not decoration — a service may refuse a
    /// push without one, so it is required rather than defaulted.
    pub contact: String,
    /// How much of a message leaves the server: `full`, `sender` or
    /// `generic`. On Web Push the payload is encrypted to the device's
    /// own key and the push service cannot read it, which is what makes
    /// `full` a defensible default elsewhere; `sender` is the default
    /// here because a notification on a lock screen is read by whoever
    /// is looking at it.
    #[serde(default = "default_push_content")]
    pub content: String,
    /// The server's VAPID keypair. Created on first start with
    /// owner-only permissions, and never replaced: every subscription on
    /// the server is bound to it.
    #[serde(default = "default_vapid_key")]
    pub vapid_key: PathBuf,
    /// Where the devices are kept. Defaults to the file `[inbox]`,
    /// `[history]` or `[news]` names, in that order, which it then
    /// shares; with none of those it is required.
    pub db: Option<PathBuf>,
    /// Which gateway sends: `webpush`, this process itself, or
    /// `uniqush`, a uniqush-push sidecar that `[push.uniqush]` names
    /// (`docs/push-notifications.md` §4.1).
    #[serde(default = "default_push_gateway")]
    pub gateway: String,
    pub uniqush: Option<UniqushSection>,
    /// Seconds to wait for a push service before giving up on one
    /// notification: 10 by default, and through uniqush longer than its
    /// own wait for a push service, since `/push` answers only after it.
    pub timeout: Option<u64>,
    /// How long a push service should hold a private message's
    /// notification for a device that is offline.
    #[serde(default = "default_message_ttl")]
    pub message_ttl: u64,
    /// The same for a news notice, which is worth much less by tomorrow.
    #[serde(default = "default_news_ttl")]
    pub news_ttl: u64,
    /// Consecutive failures before an origin is skipped outright.
    #[serde(default = "default_breaker_failures")]
    pub breaker_failures: u32,
    /// Seconds it stays skipped, after which one probe is let through.
    #[serde(default = "default_breaker_cooldown")]
    pub breaker_cooldown: u64,
    /// Pushes in flight at once, across every account.
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
    /// Pushes in flight at once to any one push service, so that one
    /// answering slowly cannot hold every permit.
    #[serde(default = "default_max_inflight_per_origin")]
    pub max_inflight_per_origin: usize,
    /// Devices one account may register. Past it a new one is refused
    /// `too_many_devices`; one it already has may always re-register.
    #[serde(default = "default_max_devices")]
    pub max_devices: usize,
    /// For the operator running their own push service on a private
    /// network, and for nobody else.
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

/// `[push.uniqush]`: where the sidecar is, and this server's name in it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UniqushSection {
    /// `http://host:port` or `unix:/path`, as uniqush's `[WebFrontend]
    /// addr` has it.
    #[serde(default = "default_uniqush_addr")]
    pub addr: String,
    /// The file holding uniqush's bearer token, its `token_file`.
    /// Required over TCP: uniqush's API hands out devices and sends as
    /// this server to whoever reaches it (`docs/push-notifications.md`
    /// §7).
    pub token_file: Option<PathBuf>,
    /// This server's service in uniqush. Required, with no default: two
    /// servers on one name would push each other's accounts.
    pub service: String,
}

fn default_uniqush_addr() -> String {
    "http://localhost:9898".into()
}
fn default_push_gateway() -> String {
    "webpush".into()
}
fn default_push_content() -> String {
    "sender".into()
}
fn default_vapid_key() -> PathBuf {
    PathBuf::from("vapid.key")
}
fn default_message_ttl() -> u64 {
    4 * 7 * 24 * 60 * 60
}
fn default_news_ttl() -> u64 {
    24 * 60 * 60
}
fn default_breaker_failures() -> u32 {
    5
}
fn default_breaker_cooldown() -> u64 {
    60
}
fn default_max_inflight() -> usize {
    64
}
fn default_max_inflight_per_origin() -> usize {
    8
}
fn default_max_devices() -> usize {
    hxd_core::push::DEFAULT_MAX_DEVICES
}

/// `[system]`: the account commands are addressed to.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemSection {
    /// The reserved login. Nobody can authenticate as it, whatever
    /// account file of that name a migrated server may have.
    #[serde(default = "default_system_login")]
    pub login: String,
    /// What the roster shows.
    #[serde(default = "default_system_nick")]
    pub nick: String,
    #[serde(default)]
    pub icon: u16,
    /// Parse private messages to it. Off, it stays on the roster as the
    /// account notifications come from, and answers every message with
    /// one line saying commands are off.
    #[serde(default = "default_true")]
    pub commands: bool,
    /// Commands a minute, per session.
    #[serde(default = "default_system_rate")]
    pub rate: u32,
}

fn default_system_login() -> String {
    hxd_core::SystemPolicy::default().login
}
fn default_system_nick() -> String {
    hxd_core::SystemPolicy::default().nick
}
fn default_system_rate() -> u32 {
    hxd_core::SystemPolicy::default().rate
}

impl SystemSection {
    pub fn to_policy(&self) -> hxd_core::SystemPolicy {
        hxd_core::SystemPolicy {
            login: self.login.to_ascii_lowercase(),
            nick: self.nick.clone(),
            icon: self.icon,
            commands: self.commands,
            rate: self.rate,
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.login.trim().is_empty() {
            return Err("[system] login must be a login".into());
        }
        if self.nick.trim().is_empty() || hxd_core::nameless(&self.nick) {
            return Err("[system] nick must be a name".into());
        }
        Ok(())
    }
}

/// The Files service (`docs/files-plan.md`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesSection {
    /// Local JSON manifest. Must be paired with `origin` and excludes `root`.
    pub manifest: Option<PathBuf>,
    /// Fixed HTTP(S) base URL. Must be paired with `manifest` and excludes `root`.
    pub origin: Option<String>,
    /// Capability root for a writable local file area. Excludes manifest mode.
    pub root: Option<PathBuf>,
    /// HTXF listener. Omitted means the legacy control port plus one.
    pub bind: Option<String>,
    #[serde(default = "default_files_max_size")]
    pub max_file_size: u64,
    #[serde(default = "default_files_max_entries")]
    pub max_entries: usize,
    /// The most items one folder download or upload may hold.
    #[serde(default = "default_files_max_folder_items")]
    pub max_folder_items: usize,
    /// The deepest a folder may be made or moved to, from the area's root.
    #[serde(default = "default_files_max_depth")]
    pub max_depth: usize,
    /// Transfers one person may run at once, an account or a guest by its
    /// address, where mhxd's `individual_downloads` and
    /// `individual_uploads` count a connection; 0 for no limit.
    #[serde(default = "default_files_one")]
    pub downloads_per_account: usize,
    #[serde(default = "default_files_one")]
    pub uploads_per_account: usize,
    /// Transfers the server runs at once, and downloads that may wait for
    /// one; 0 for no limit.
    #[serde(default)]
    pub downloads: usize,
    #[serde(default)]
    pub uploads: usize,
    #[serde(default)]
    pub queue: usize,
    #[serde(default = "default_files_max_concurrent")]
    pub max_concurrent: usize,
    #[serde(default = "default_files_max_partial_bytes")]
    pub max_partial_bytes: u64,
    #[serde(default = "default_files_max_partials")]
    pub max_partials: usize,
    #[serde(default = "default_files_max_partials_per_account")]
    pub max_partials_per_account: usize,
    #[serde(default = "default_files_request_timeout")]
    pub request_timeout: u64,
    #[serde(default = "default_files_reference_ttl")]
    pub reference_ttl: u64,
    #[serde(default = "default_files_max_references")]
    pub max_references: usize,
    #[serde(default = "default_files_max_references_per_session")]
    pub max_references_per_session: usize,
    #[serde(default = "default_files_max_references_per_account")]
    pub max_references_per_account: usize,
    #[serde(default = "default_files_download_ttl")]
    pub download_ttl: u64,
    #[serde(default = "default_files_max_downloads")]
    pub max_downloads: usize,
    #[serde(default = "default_files_max_downloads_per_session")]
    pub max_downloads_per_session: usize,
    #[serde(default = "default_files_max_downloads_per_account")]
    pub max_downloads_per_account: usize,
    #[serde(default = "default_files_handshake_timeout")]
    pub handshake_timeout: u64,
    /// Seconds a download may make no progress toward its receiver, on
    /// either wire, before it is abandoned.
    #[serde(default = "default_files_idle_timeout")]
    pub idle_timeout: u64,
    #[serde(default = "default_files_partial_ttl")]
    pub partial_ttl: u64,
    #[serde(default = "default_files_upload_timeout")]
    pub upload_timeout: u64,
}

fn default_files_max_size() -> u64 {
    64 * 1024 * 1024 * 1024
}
fn default_files_max_entries() -> usize {
    100_000
}
fn default_files_max_folder_items() -> usize {
    hxd_files::MAX_FOLDER_ITEMS
}

fn default_files_one() -> usize {
    1
}

fn default_files_max_depth() -> usize {
    hxd_files::LocalLimits::default().max_depth
}

fn default_files_max_concurrent() -> usize {
    8
}
fn default_files_max_partial_bytes() -> u64 {
    64 * 1024 * 1024 * 1024
}
fn default_files_max_partials() -> usize {
    1_024
}
fn default_files_max_partials_per_account() -> usize {
    4
}
fn default_files_request_timeout() -> u64 {
    15
}
fn default_files_reference_ttl() -> u64 {
    60
}
fn default_files_max_references() -> usize {
    4096
}
fn default_files_max_references_per_session() -> usize {
    64
}
fn default_files_max_references_per_account() -> usize {
    256
}
fn default_files_download_ttl() -> u64 {
    60
}
fn default_files_max_downloads() -> usize {
    4096
}
fn default_files_max_downloads_per_session() -> usize {
    64
}
fn default_files_max_downloads_per_account() -> usize {
    256
}
fn default_files_handshake_timeout() -> u64 {
    10
}
fn default_files_idle_timeout() -> u64 {
    60
}
fn default_files_partial_ttl() -> u64 {
    7 * 24 * 60 * 60
}
fn default_files_upload_timeout() -> u64 {
    60 * 60
}

/// Threaded news (`docs/news.md` §13).
///
/// Only the keys this build acts on: naming another is a startup error
/// rather than a promise the server quietly does not keep.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewsSection {
    /// The SQLite file. May be omitted when `[inbox]` or `[history]`
    /// names one; the sections then share it and one connection.
    pub db: Option<PathBuf>,
    /// Filesystem root for durable content-addressed attachment bytes.
    #[serde(default = "default_news_blobs")]
    pub blobs: PathBuf,
    /// The secret a guest's address is kept under beside its articles
    /// (`docs/news.md` §7.4): 32 bytes in hex, created owner-only on
    /// first start. Absent, `news-guest.key` in the database's directory.
    /// Kept out of the database on purpose, so a copy of it is not a
    /// list of where guests posted from; lost or replaced, it leaves the
    /// guests' articles already kept counted under no address.
    pub guest_secret: Option<PathBuf>,
    /// The legacy `NEWSDATA` ceiling. ↓ freely, ↑ never: 65 535 is what
    /// the 1.5 wire can carry in one chunk (§12.4).
    #[serde(default = "default_news_max_body")]
    pub max_body: usize,
    /// The 1.5 pstring: 255 at most.
    #[serde(default = "default_news_max_subject")]
    pub max_subject: usize,
    /// `"render"` (markdown accepted, and parsed for the plain-text
    /// downgrade), `"source"` (accepted and stored, nothing parsed) or
    /// `"off"` (§5.5). The default is `"render"` in a build with the
    /// `markdown` feature and `"off"` in one without, where asking for
    /// `"render"` is a startup error.
    #[serde(default = "default_news_markdown")]
    pub markdown: String,
    /// References recorded per article; past that they stay as text.
    #[serde(default = "default_news_max_refs")]
    pub max_refs: usize,
    /// Reply nesting.
    #[serde(default = "default_news_max_depth")]
    pub max_depth: u16,
    /// Bundle nesting.
    #[serde(default = "default_news_max_node_depth")]
    pub max_node_depth: u16,
    /// The largest page of threads one request may ask for.
    #[serde(default = "default_news_max_page")]
    pub max_page: usize,
    /// Days a thread survives its last post. 0 keeps everything, which
    /// is what an operator coming from mhxd expects of news.
    #[serde(default)]
    pub retain_days: u32,
    /// Live articles the store may hold; a post past it is refused. 0
    /// for no ceiling.
    #[serde(default = "default_news_max_articles")]
    pub max_articles: u64,
    /// Bytes of body and plain-text downgrade the live articles may
    /// hold together; a post past it is refused. 0 for no ceiling.
    #[serde(default = "default_news_max_text_bytes")]
    pub max_text_bytes: u64,
    /// Live articles one author may hold, the guests from one address
    /// counted as one. 0 for no ceiling.
    #[serde(default = "default_news_max_per_author")]
    pub max_per_author: u64,
    /// May an author delete their own article? `false` is the period
    /// behavior, where only `delete_articles` can.
    #[serde(default = "default_true")]
    pub self_delete: bool,
    /// Answer `news_search`. `false` turns the request off and leaves the
    /// index alone — it is kept either way, so turning search back on
    /// needs no rebuild.
    #[serde(default = "default_true")]
    pub search: bool,
    /// The deepest a search pages, and the count past which a total is
    /// reported as capped.
    #[serde(default = "default_news_search_max_results")]
    pub search_max_results: usize,
    /// Searches per session per minute.
    #[serde(default = "default_news_search_per_minute")]
    pub search_per_minute: u32,
    /// `[news.notify]`: subscriptions and the notifications they earn
    /// (§10). Absent = neither; present, even empty, = the defaults.
    #[serde(default)]
    pub notify: Option<NewsNotifySection>,
    /// `[news.attach]`: durable image staging and article attachments.
    #[serde(default)]
    pub attach: Option<NewsAttachSection>,
    /// `[news.feeds]`: what every feed is held to (`docs/news-feeds.md`
    /// §2). Defaults when absent.
    #[serde(default)]
    pub feeds: NewsFeedsSection,
    /// `[[news.feed]]`: the feeds, each polled into a read-only category.
    #[serde(default)]
    pub feed: Vec<NewsFeedEntry>,
    /// The most articles one 1.5 category listing carries (§12.3). The
    /// listing is one chunk, so 65 535 bytes may decide first.
    #[serde(default = "default_news_legacy_catlist_max")]
    pub legacy_catlist_max: usize,
    /// The category 1.2 clients read and post into (§12.5), by its names
    /// from the root with `/` between. Absent: a 1.2 client is told this
    /// server's news is threaded. A category whose own name contains `/`
    /// cannot be named here; rename it, or pick another.
    #[serde(default)]
    pub flat_category: Option<String>,
    /// The most entries in the 1.2 document; 65 535 bytes usually decides
    /// first.
    #[serde(default = "default_news_flat_articles")]
    pub flat_articles: usize,
    /// Where a 1.2 post with no `Re:` goes: `"newest_thread"` (under the
    /// root of the newest live thread) or `"new_thread"` (a thread of its
    /// own, for an announcements feed).
    #[serde(default = "default_news_flat_reply")]
    pub flat_reply: String,
    /// The subject of a post whose body gives none to derive: a 1.2
    /// post, or a 1.5 one that sends no subject, flat view or not.
    #[serde(default = "default_news_flat_default_subject")]
    pub flat_default_subject: String,
    /// The line above the 1.2 document's entries. Absent: a built-in one
    /// naming the category and the two headers. `""`: none at all. At
    /// most `hxd_session::news::MASTHEAD_MAX` bytes.
    #[serde(default)]
    pub flat_masthead: Option<String>,
}

fn default_news_legacy_catlist_max() -> usize {
    hxd_session::LegacyNews::default().catlist_max
}
fn default_news_flat_articles() -> usize {
    100
}
fn default_news_flat_reply() -> String {
    "newest_thread".into()
}
fn default_news_flat_default_subject() -> String {
    "(no subject)".into()
}

/// `flat_category`'s names, root first.
fn flat_names(path: &str) -> Vec<String> {
    path.split('/')
        .map(|name| name.trim().to_string())
        .collect()
}

/// `[news.feeds]` (`docs/news-feeds.md` §2, §4).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct NewsFeedsSection {
    /// Seconds between polls; a feed's own `every` overrides it.
    pub every: u64,
    /// The shortest `every` the config may ask for, here or on a feed.
    pub min_every: u64,
    /// Newest live articles a feed keeps; 0 leaves it to `retain_days`.
    pub keep: usize,
    /// Items a feed's first poll takes from its backlog.
    pub first_import: usize,
    /// A response body's limit, after decompression.
    pub max_bytes: usize,
    /// Seconds for a whole fetch, redirects included.
    pub timeout: u64,
    /// `http://host:port`; the environment's proxy variables are never
    /// read.
    pub proxy: Option<String>,
}

impl Default for NewsFeedsSection {
    fn default() -> Self {
        NewsFeedsSection {
            every: 1800,
            min_every: 300,
            keep: 100,
            first_import: 20,
            max_bytes: 4 * 1024 * 1024,
            timeout: 30,
            proxy: None,
        }
    }
}

/// One `[[news.feed]]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewsFeedEntry {
    /// The feed's identity: what remembers the items it has seen, kept
    /// across a change of URL.
    pub name: String,
    pub url: String,
    /// The category's names from the root, as `flat_category` names one.
    pub category: String,
    pub every: Option<u64>,
    pub keep: Option<usize>,
    /// In place of each item's own author.
    pub author: Option<String>,
    /// May people reply to its articles?
    #[serde(default)]
    pub replies: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewsAttachSection {
    #[serde(default = "default_news_attach_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_news_attach_max_count")]
    pub max_count: usize,
    #[serde(default = "default_news_attach_max_total_bytes")]
    pub max_total_bytes: u64,
    #[serde(default = "default_news_attach_stage_ttl")]
    pub stage_ttl: u64,
    #[serde(default = "default_news_attach_per_hour")]
    pub per_hour: u32,
    #[serde(default = "default_true")]
    pub legacy_derivative: bool,
}

fn default_news_blobs() -> PathBuf {
    PathBuf::from("news-blobs")
}
fn default_news_attach_max_bytes() -> usize {
    2 * 1024 * 1024
}
fn default_news_attach_max_count() -> usize {
    8
}
fn default_news_attach_max_total_bytes() -> u64 {
    8 * 1024 * 1024 * 1024
}
fn default_news_attach_stage_ttl() -> u64 {
    1800
}
fn default_news_attach_per_hour() -> u32 {
    20
}

/// `[news.notify]` (`docs/news.md` §10, §13). Needs no feature and no
/// gateway: without `[push]` an attached client still gets its badge, and
/// only the doorbell for an absent one is missing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewsNotifySection {
    /// `"participated"` (posting anything in a thread follows it),
    /// `"own_thread"`, or `"off"`.
    #[serde(default = "default_news_auto_subscribe")]
    pub auto_subscribe: String,
    /// Does citing someone's article notify them?
    #[serde(default = "default_true")]
    pub reference: bool,
    /// Threads and categories one account may follow or mute.
    #[serde(default = "default_news_max_subs")]
    pub max_subs: usize,
    /// News pushes per account per hour, every scope together. 0 is
    /// badges and events with no pushes at all.
    #[serde(default = "default_news_max_per_hour")]
    pub max_per_hour: u32,
    /// Seconds a scope may stay un-caught-up before it rings anyway
    /// (§10.7). Without it a client that never marks anything seen hears
    /// about a scope once and never again. 0 disables the floor.
    #[serde(default = "default_news_stale_after")]
    pub stale_after: u64,
}

fn default_news_auto_subscribe() -> String {
    hxd_core::NotifyPolicy::default()
        .auto_subscribe
        .name()
        .into()
}
fn default_news_max_subs() -> usize {
    hxd_core::NotifyPolicy::default().max_subs
}
fn default_news_max_per_hour() -> u32 {
    hxd_core::NotifyPolicy::default().max_per_hour
}
fn default_news_stale_after() -> u64 {
    hxd_core::NotifyPolicy::default().stale_after.as_secs()
}

impl NewsSection {
    /// Where the guests' secret lives: `guest_secret`, or
    /// `news-guest.key` in the directory of the database the news is
    /// kept in, which is where an operator backing the data up will find
    /// it, and apart from the database file itself.
    pub fn guest_secret_path(&self, layout: &store::Layout) -> PathBuf {
        if let Some(path) = &self.guest_secret {
            return path.clone();
        }
        layout
            .path(store::Store::News)
            .and_then(Path::parent)
            .unwrap_or(Path::new(""))
            .join("news-guest.key")
    }

    pub fn to_policy(&self) -> hxd_core::NewsPolicy {
        hxd_core::NewsPolicy {
            max_body: self.max_body,
            max_subject: self.max_subject,
            max_refs: self.max_refs,
            max_depth: self.max_depth,
            max_node_depth: self.max_node_depth,
            max_page: self.max_page,
            self_delete: self.self_delete,
            retain_days: self.retain_days,
            max_articles: self.max_articles,
            max_text_bytes: self.max_text_bytes,
            max_per_author: self.max_per_author,
            search: self.search,
            search_max_results: self.search_max_results,
            search_per_minute: self.search_per_minute,
            notify: self.notify.as_ref().map(|n| hxd_core::NotifyPolicy {
                // `check` has refused any other spelling by now.
                auto_subscribe: hxd_core::AutoSubscribe::from_name(&n.auto_subscribe)
                    .unwrap_or(hxd_core::AutoSubscribe::Participated),
                reference: n.reference,
                max_subs: n.max_subs,
                max_per_hour: n.max_per_hour,
                stale_after: Duration::from_secs(n.stale_after),
            }),
            markdown: hxd_core::MarkdownMode::from_name(&self.markdown)
                .unwrap_or(hxd_core::MarkdownMode::Off),
            attach: self.attach.as_ref().map(|a| hxd_core::AttachmentPolicy {
                max_bytes: a.max_bytes,
                max_count: a.max_count,
                max_total_bytes: a.max_total_bytes,
                stage_ttl: Duration::from_secs(a.stage_ttl),
                per_hour: a.per_hour,
                legacy_derivative: a.legacy_derivative,
            }),
        }
    }

    /// The `[[news.feed]]` entries as the domain opens them.
    pub fn feed_specs(&self) -> Vec<hxd_core::news::FeedSpec> {
        self.feed
            .iter()
            .map(|f| hxd_core::news::FeedSpec {
                name: f.name.clone(),
                url: f.url.clone(),
                category: flat_names(&f.category),
                keep: f.keep.unwrap_or(self.feeds.keep),
                first_import: self.feeds.first_import,
                author: f.author.clone(),
                replies: f.replies,
            })
            .collect()
    }

    /// How `[news]` reaches the legacy wire (§12).
    pub fn to_legacy(&self) -> hxd_session::LegacyNews {
        hxd_session::LegacyNews {
            catlist_max: self.legacy_catlist_max,
            default_subject: self.flat_default_subject.clone(),
            flat: self
                .flat_category
                .as_deref()
                .map(|path| hxd_session::FlatNews {
                    category: flat_names(path),
                    articles: self.flat_articles,
                    // `check` has refused any other spelling by now.
                    reply: hxd_session::FlatReply::from_name(&self.flat_reply)
                        .unwrap_or(hxd_session::FlatReply::NewestThread),
                    masthead: self.flat_masthead.clone(),
                    pushes: Default::default(),
                }),
        }
    }

    /// The numbers a `Deserialize` cannot check. Each bound is a wire's:
    /// a body or subject past the legacy one is an article a 1.5 client
    /// truncates, and a page past the ng one is a request nobody sends.
    fn check(&self) -> Result<(), String> {
        match self.markdown.as_str() {
            "off" | "source" => {}
            "render" if cfg!(feature = "markdown") => {}
            "render" => {
                return Err(
                    "[news] markdown = \"render\": this build has no markdown parser \
                     (built without the `markdown` feature); \"source\" stores markdown \
                     without one"
                        .into(),
                )
            }
            other => {
                return Err(format!(
                    "[news] markdown = {other:?}: it is \"render\", \"source\" or \"off\""
                ))
            }
        }
        if !(1..=65_535).contains(&self.max_body) {
            return Err("[news] max_body must be between 1 and 65535".into());
        }
        if !(1..=255).contains(&self.max_subject) {
            return Err("[news] max_subject must be between 1 and 255".into());
        }
        if self.max_refs > 256 {
            return Err("[news] max_refs must be at most 256".into());
        }
        if !(1..=64).contains(&self.max_depth) {
            return Err("[news] max_depth must be between 1 and 64".into());
        }
        if !(1..=32).contains(&self.max_node_depth) {
            return Err("[news] max_node_depth must be between 1 and 32".into());
        }
        if !(1..=200).contains(&self.max_page) {
            return Err("[news] max_page must be between 1 and 200".into());
        }
        // Zero is not "unlimited" in either: one reaches no result at all,
        // the other answers no search ever.
        if !(1..=10_000).contains(&self.search_max_results) {
            return Err("[news] search_max_results must be between 1 and 10000".into());
        }
        if !(1..=600).contains(&self.search_per_minute) {
            return Err("[news] search_per_minute must be between 1 and 600".into());
        }
        if !(1..=10_000).contains(&self.legacy_catlist_max) {
            return Err("[news] legacy_catlist_max must be between 1 and 10000".into());
        }
        if let Some(path) = &self.flat_category {
            let names = flat_names(path);
            if names.iter().any(|name| name.is_empty()) {
                return Err(format!(
                    "[news] flat_category = {path:?}: it is a category's names from \
                     the root, with / between"
                ));
            }
        }
        if !(1..=1000).contains(&self.flat_articles) {
            return Err("[news] flat_articles must be between 1 and 1000".into());
        }
        // The document it heads is one chunk, and a masthead near it
        // would leave no room for the news.
        if self
            .flat_masthead
            .as_ref()
            .is_some_and(|m| m.len() > hxd_session::news::MASTHEAD_MAX)
        {
            return Err(format!(
                "[news] flat_masthead must be at most {} bytes: it heads a document \
                 that is one 65535-byte chunk, and the news needs the room",
                hxd_session::news::MASTHEAD_MAX
            ));
        }
        if hxd_session::FlatReply::from_name(&self.flat_reply).is_none() {
            return Err(format!(
                "[news] flat_reply = {:?}: it is \"newest_thread\" or \"new_thread\"",
                self.flat_reply
            ));
        }
        let subject = self.flat_default_subject.trim();
        if subject.is_empty()
            || subject.len() > self.max_subject
            || subject.chars().any(char::is_control)
        {
            return Err(
                "[news] flat_default_subject must be one line, and no longer than max_subject"
                    .into(),
            );
        }
        if let Some(notify) = &self.notify {
            if hxd_core::AutoSubscribe::from_name(&notify.auto_subscribe).is_none() {
                return Err(format!(
                    "[news.notify] auto_subscribe = {:?}: it is \"participated\", \
                     \"own_thread\" or \"off\"",
                    notify.auto_subscribe
                ));
            }
            // Zero would be a section that turns subscriptions on and then
            // lets nobody hold one.
            if !(1..=10_000).contains(&notify.max_subs) {
                return Err("[news.notify] max_subs must be between 1 and 10000".into());
            }
            if notify.max_per_hour > 3600 {
                return Err("[news.notify] max_per_hour must be at most 3600".into());
            }
        }
        self.check_feeds()?;
        if let Some(attach) = &self.attach {
            if !cfg!(feature = "media") {
                return Err(
                    "[news.attach] is configured, but this build has no image pipeline \
                     (built without the `media` feature)"
                        .into(),
                );
            }
            if attach.max_bytes == 0
                || attach.max_count == 0
                || attach.max_total_bytes == 0
                || attach.stage_ttl == 0
                || attach.per_hour == 0
            {
                return Err("[news.attach] limits must all be greater than zero".into());
            }
        }
        Ok(())
    }
}

/// The longest a feed may go between polls.
const MAX_FEED_EVERY: u64 = 7 * 24 * 3600;

impl NewsSection {
    fn check_feeds(&self) -> Result<(), String> {
        let f = &self.feeds;
        if f.min_every == 0 || f.every < f.min_every || f.every > MAX_FEED_EVERY {
            return Err(
                "[news.feeds] every must be at least min_every, which is above 0, \
                 and at most a week"
                    .into(),
            );
        }
        if f.timeout == 0 || f.max_bytes == 0 {
            return Err("[news.feeds] timeout and max_bytes must be greater than zero".into());
        }
        if self.feed.is_empty() {
            return Ok(());
        }
        if !cfg!(feature = "feeds") {
            return Err("[[news.feed]] is configured, but this build has no feeds \
                 (built without the `feeds` feature)"
                .into());
        }
        #[cfg(feature = "feeds")]
        if let Some(proxy) = &f.proxy {
            hxd_feeds::check_proxy(proxy).map_err(|e| format!("[news.feeds] proxy: {e}"))?;
        }
        let mut names = std::collections::HashSet::new();
        let mut replies: HashMap<Vec<String>, bool> = HashMap::new();
        for feed in &self.feed {
            let named = format!("[[news.feed]] {:?}", feed.name);
            if feed.name.trim().is_empty() || !names.insert(feed.name.as_str()) {
                return Err(format!("{named}: every feed needs a name of its own"));
            }
            #[cfg(feature = "feeds")]
            hxd_feeds::check_url(&feed.url).map_err(|e| format!("{named}: url: {e}"))?;
            if flat_names(&feed.category).iter().any(|n| n.is_empty()) {
                return Err(format!(
                    "{named}: category is a category's names from the root, with / between"
                ));
            }
            if feed
                .every
                .is_some_and(|every| every < f.min_every || every > MAX_FEED_EVERY)
            {
                return Err(format!(
                    "{named}: every must be at least [news.feeds] min_every, and at most a week"
                ));
            }
            // Feeds sharing a category share its rule, and the one that
            // lost would be ignored without a word.
            if *replies
                .entry(flat_names(&feed.category))
                .or_insert(feed.replies)
                != feed.replies
            {
                return Err(format!(
                    "{named}: feeds sharing a category must agree on replies"
                ));
            }
        }
        Ok(())
    }
}

fn default_news_search_max_results() -> usize {
    hxd_core::NewsPolicy::default().search_max_results
}
fn default_news_search_per_minute() -> u32 {
    hxd_core::NewsPolicy::default().search_per_minute
}

fn default_news_max_body() -> usize {
    hxd_core::NewsPolicy::default().max_body
}
fn default_news_max_subject() -> usize {
    hxd_core::NewsPolicy::default().max_subject
}
fn default_news_markdown() -> String {
    if cfg!(feature = "markdown") {
        "render"
    } else {
        "off"
    }
    .into()
}
fn default_news_max_refs() -> usize {
    hxd_core::NewsPolicy::default().max_refs
}
fn default_news_max_depth() -> u16 {
    hxd_core::NewsPolicy::default().max_depth
}
fn default_news_max_node_depth() -> u16 {
    hxd_core::NewsPolicy::default().max_node_depth
}
fn default_news_max_page() -> usize {
    hxd_core::NewsPolicy::default().max_page
}
fn default_news_max_articles() -> u64 {
    hxd_core::NewsPolicy::default().max_articles
}
fn default_news_max_text_bytes() -> u64 {
    hxd_core::NewsPolicy::default().max_text_bytes
}
fn default_news_max_per_author() -> u64 {
    hxd_core::NewsPolicy::default().max_per_author
}

/// Inline media (`docs/inline-media.md` §11).
///
/// Every figure here is the spec's recommended default. Tightening any
/// of them is free; relaxing one is the operator saying they know what
/// it costs, which is why the comments name the direction rather than
/// just the number.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaSection {
    /// The largest upload accepted, before canonicalization. ↓ freely.
    #[serde(default = "default_media_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_media_max_dimension")]
    pub max_dimension: u32,
    #[serde(default = "default_media_max_pixels")]
    pub max_pixels: u64,
    #[serde(default = "default_media_max_frames")]
    pub max_frames: u32,
    #[serde(default = "default_media_max_duration")]
    pub max_duration_ms: u32,
    /// How many images may be decoded at once. A decode holds a blocking
    /// thread and cannot be interrupted, so this is what bounds the
    /// damage a slow one does.
    #[serde(default = "default_media_decodes")]
    pub max_concurrent_decodes: usize,
    /// How long a handle answers, in seconds. The spec's clients are
    /// told not to cache handles across sessions, so this is a ceiling
    /// rather than a promise.
    #[serde(default = "default_media_ttl")]
    pub handle_ttl: u64,
    /// Canonical bytes held across every live handle. When an upload
    /// would cross it the oldest handles go, because evicting an old
    /// image beats refusing a new one.
    #[serde(default = "default_media_total")]
    pub max_total_bytes: usize,
    /// Whether reading a line out of the chat log grants the reader the
    /// image that line carried: `"recipients"` (the spec's answer, and
    /// the default) or `"readers"` (public chat only). See
    /// `docs/inline-media.md` §5.4.
    #[serde(default = "default_history_access")]
    pub history_access: String,
    #[serde(default)]
    pub rate: MediaRateSection,
}

/// `[media.rate]` — the quotas, all of them per hour except where the
/// name says otherwise.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MediaRateSection {
    /// Seconds between one account's uploads.
    #[serde(default = "default_upload_interval")]
    pub upload_interval: u64,
    #[serde(default = "default_upload_per_hour")]
    pub upload_per_hour: u32,
    /// Every guest shares the `guest` account's bucket, so this is what
    /// tells two guests apart.
    #[serde(default = "default_upload_per_hour_per_addr")]
    pub upload_per_hour_per_addr: u32,
    /// Downloads per minute, per session.
    #[serde(default = "default_download_per_minute")]
    pub download_per_minute: u32,
    /// Chunked uploads one account may have in flight at once.
    #[serde(default = "default_upload_sessions")]
    pub upload_sessions: usize,
}

impl Default for MediaRateSection {
    fn default() -> Self {
        MediaRateSection {
            upload_interval: default_upload_interval(),
            upload_per_hour: default_upload_per_hour(),
            upload_per_hour_per_addr: default_upload_per_hour_per_addr(),
            download_per_minute: default_download_per_minute(),
            upload_sessions: default_upload_sessions(),
        }
    }
}

impl MediaSection {
    /// The domain's view of this section, with the two halves — what the
    /// store enforces and what the codec does — filled from one place so
    /// no wire can advertise a number the pipeline does not hold.
    pub fn to_media_config(&self) -> Result<hxd_core::MediaConfig, String> {
        let history_access = match self.history_access.as_str() {
            "recipients" => hxd_core::HistoryAccess::Recipients,
            "readers" => hxd_core::HistoryAccess::Readers,
            other => {
                return Err(format!(
                    "[media] history_access: {other:?} is not one of \"recipients\", \"readers\""
                ))
            }
        };
        let defaults = hxd_core::CodecLimits::default();
        Ok(hxd_core::MediaConfig {
            max_bytes: self.max_bytes,
            handle_ttl: Duration::from_secs(self.handle_ttl),
            max_total_bytes: self.max_total_bytes,
            upload_interval: Duration::from_secs(self.rate.upload_interval),
            upload_per_hour: self.rate.upload_per_hour,
            upload_per_hour_per_addr: self.rate.upload_per_hour_per_addr,
            download_per_minute: self.rate.download_per_minute,
            upload_sessions: self.rate.upload_sessions,
            upload_idle: Duration::from_secs(30),
            history_access,
            codec: hxd_core::CodecLimits {
                max_bytes: self.max_bytes,
                max_dimension: self.max_dimension,
                max_pixels: self.max_pixels,
                max_frames: self.max_frames,
                max_duration_ms: self.max_duration_ms,
                max_concurrent_decodes: self.max_concurrent_decodes,
                ..defaults
            },
        })
    }
}

fn default_media_max_bytes() -> usize {
    256 * 1024
}

fn default_media_max_dimension() -> u32 {
    2048
}

fn default_media_max_pixels() -> u64 {
    2048 * 2048
}

fn default_media_max_frames() -> u32 {
    150
}

fn default_media_max_duration() -> u32 {
    15_000
}

fn default_media_decodes() -> usize {
    2
}

fn default_media_ttl() -> u64 {
    24 * 60 * 60
}

fn default_media_total() -> usize {
    256 * 1024 * 1024
}

fn default_history_access() -> String {
    "recipients".into()
}

fn default_upload_interval() -> u64 {
    10
}

fn default_upload_per_hour() -> u32 {
    30
}

fn default_upload_per_hour_per_addr() -> u32 {
    100
}

fn default_download_per_minute() -> u32 {
    60
}

fn default_upload_sessions() -> usize {
    2
}

/// Public chat history (`docs/chat-history.md` §9).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySection {
    /// SQLite file. May be omitted when `[inbox]` exists; both then share
    /// the inbox database, and public chat writes on a connection of its
    /// own beside the inbox's.
    pub db: Option<PathBuf>,
    #[serde(default = "default_history_max_lines")]
    pub max_lines: u32,
    #[serde(default)]
    pub max_days: u32,
    #[serde(default = "default_history_max_page")]
    pub max_page: usize,
    #[serde(default)]
    pub replay: usize,
}

/// The private-message inbox (docs/private-messages.md §8).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxSection {
    /// The SQLite file. Required — naming it is what turns the inbox on.
    ///
    /// **It holds every private message on this server in the clear**, so
    /// give it the same treatment as the accounts directory: readable by
    /// the server user and nobody else.
    pub db: PathBuf,
    /// Messages one account may have *waiting* before further sends to
    /// it are refused. A full mailbox refuses rather than evicting, so a
    /// sender is never told a message was delivered that then quietly
    /// disappeared.
    ///
    /// Queue depth, not unread count: a message the recipient already has
    /// and hasn't marked read is not congestion, and counting it would
    /// let a client that never marks anything read lock its own mailbox.
    #[serde(default = "default_max_queued")]
    pub max_queued: usize,
    /// How many queued messages one flush hands a client. The cap is for
    /// the legacy wire, where each private message opens a window; what
    /// is left waits for the next login rather than being dropped.
    #[serde(default = "default_deliver_at_flush")]
    pub deliver_at_flush: usize,
    /// Messages one account may *store* in a rolling day, delivered or
    /// waiting; 0 for no quota. Retention keeps a delivered message too,
    /// so this rather than `max_queued` is what bounds how fast one
    /// sender can fill the disk. Past it, a message to someone connected
    /// still arrives, unstored; one that would have to wait is refused.
    #[serde(default = "default_max_sent_per_day")]
    pub max_sent_per_day: usize,
    /// Body bytes, likewise; 0 for no quota.
    #[serde(default = "default_max_sent_bytes_per_day")]
    pub max_sent_bytes_per_day: u64,
    /// Seconds an *unread* message is kept, measured from when it was
    /// sent. Default 30 days.
    #[serde(default = "default_retain_unread")]
    pub retain_unread: u64,
    /// Seconds a *read* message is kept, measured from when it was read.
    /// Default 7 days.
    #[serde(default = "default_retain_read")]
    pub retain_read: u64,
    /// How hard a commit tries to survive the machine losing power.
    /// `normal` survives a process crash and not a power cut; `full`
    /// fsyncs every commit.
    #[serde(default)]
    pub sync: InboxSync,
}

impl InboxSection {
    pub fn policy(&self) -> hxd_core::InboxPolicy {
        hxd_core::InboxPolicy {
            max_queued: self.max_queued,
            deliver_at_flush: self.deliver_at_flush,
            max_sent_per_day: self.max_sent_per_day,
            max_sent_bytes_per_day: self.max_sent_bytes_per_day,
            retain_unread: Duration::from_secs(self.retain_unread),
            retain_read: Duration::from_secs(self.retain_read),
        }
    }
}

fn default_max_sent_per_day() -> usize {
    hxd_core::InboxPolicy::default().max_sent_per_day
}
fn default_max_sent_bytes_per_day() -> u64 {
    hxd_core::InboxPolicy::default().max_sent_bytes_per_day
}

/// `[structured_chat]`: the draft's `StructuredChat.Enabled`. Its window
/// and byte cap bound what the drafts built on it remember of unkept
/// lines, and nothing here remembers any.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StructuredChatSection {
    /// Off unless turned on, as the draft has it.
    pub enabled: bool,
}

/// `[emoji]`: the draft's `Emoji.*` settings, its defaults
/// [`hxd_core::emoji::EmojiPolicy`]'s.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EmojiSection {
    /// Off unless turned on, as the draft has it.
    pub enabled: bool,
    /// Live emoji, up to `MAX_COUNT_CEILING`; as many removed ones are
    /// kept.
    pub max_count: usize,
    /// The largest stored image, `MIN_BYTES` to `MAX_BYTES_CEILING`.
    pub max_bytes: usize,
    /// Images are fitted within this square, `MIN_DIMENSION` to
    /// `MAX_DIMENSION_CEILING`.
    pub max_dimension: u32,
    /// Frames in an animated emoji, `MIN_FRAMES` to `MAX_FRAMES_CEILING`.
    pub max_frames: u32,
}

impl Default for EmojiSection {
    fn default() -> Self {
        let p = hxd_core::emoji::EmojiPolicy::default();
        EmojiSection {
            enabled: false,
            max_count: p.max_count,
            max_bytes: p.max_bytes,
            max_dimension: p.max_dimension,
            max_frames: p.max_frames,
        }
    }
}

impl EmojiSection {
    pub fn policy(&self) -> Result<hxd_core::emoji::EmojiPolicy, String> {
        use hxd_core::emoji as e;
        if !(1..=e::MAX_COUNT_CEILING).contains(&self.max_count) {
            return Err(format!(
                "[emoji] max_count must be 1 to {}",
                e::MAX_COUNT_CEILING
            ));
        }
        if !(e::MIN_BYTES..=e::MAX_BYTES_CEILING).contains(&self.max_bytes) {
            return Err(format!(
                "[emoji] max_bytes must be {} to {}",
                e::MIN_BYTES,
                e::MAX_BYTES_CEILING
            ));
        }
        if !(e::MIN_DIMENSION..=e::MAX_DIMENSION_CEILING).contains(&self.max_dimension) {
            return Err(format!(
                "[emoji] max_dimension must be {} to {}",
                e::MIN_DIMENSION,
                e::MAX_DIMENSION_CEILING
            ));
        }
        if !(e::MIN_FRAMES..=e::MAX_FRAMES_CEILING).contains(&self.max_frames) {
            return Err(format!(
                "[emoji] max_frames must be {} to {}",
                e::MIN_FRAMES,
                e::MAX_FRAMES_CEILING
            ));
        }
        Ok(e::EmojiPolicy {
            max_count: self.max_count,
            max_bytes: self.max_bytes,
            max_dimension: self.max_dimension,
            max_frames: self.max_frames,
        })
    }
}

/// `[reactions]`: the draft's `Reactions.*` settings, its defaults
/// [`hxd_core::ReactionPolicy`]'s.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ReactionsSection {
    /// Off unless turned on, as the draft has it.
    pub enabled: bool,
    /// Distinct keys one line may carry, 1 to 255.
    pub max_keys: usize,
    /// Keys one account may hold on one line, 1 to `max_keys`.
    pub max_per_user: usize,
    /// One account's reactions at once, and how many a second it earns
    /// back.
    pub burst: u32,
    pub per_second: u32,
    /// Whether a reader who may not post in a room may react there:
    /// `allow` or `deny`.
    pub read_only_rooms: AllowDeny,
    /// Each room's most recent lines whose reactions are announced as
    /// they change, 1 to 500.
    pub live_window: usize,
    /// Seconds a room's changes are gathered for, so that a session hears
    /// at most one announcement a room in them, 1 to 60.
    pub batch_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AllowDeny {
    Allow,
    Deny,
}

impl Default for ReactionsSection {
    fn default() -> Self {
        let p = hxd_core::ReactionPolicy::default();
        ReactionsSection {
            enabled: false,
            max_keys: p.max_keys,
            max_per_user: p.max_per_user,
            burst: p.burst,
            per_second: p.per_second,
            read_only_rooms: AllowDeny::Allow,
            live_window: p.live_window,
            batch_seconds: p.batch.as_secs(),
        }
    }
}

impl ReactionsSection {
    pub fn policy(&self) -> Result<hxd_core::ReactionPolicy, String> {
        if !(1..=hxd_core::reaction::MAX_KEYS_CEILING).contains(&self.max_keys) {
            return Err("[reactions] max_keys must be 1 to 255".into());
        }
        if !(1..=self.max_keys).contains(&self.max_per_user) {
            return Err("[reactions] max_per_user must be 1 to max_keys".into());
        }
        if self.burst == 0 || self.per_second == 0 {
            return Err("[reactions] burst and per_second must be above 0".into());
        }
        if !(1..=hxd_core::reaction::MAX_LIVE_WINDOW).contains(&self.live_window) {
            return Err("[reactions] live_window must be 1 to 500".into());
        }
        if !(1..=60).contains(&self.batch_seconds) {
            return Err("[reactions] batch_seconds must be 1 to 60".into());
        }
        Ok(hxd_core::ReactionPolicy {
            max_keys: self.max_keys,
            max_per_user: self.max_per_user,
            burst: self.burst,
            per_second: self.per_second,
            read_only_rooms: self.read_only_rooms == AllowDeny::Allow,
            live_window: self.live_window,
            batch: Duration::from_secs(self.batch_seconds),
            ..hxd_core::ReactionPolicy::default()
        })
    }
}

/// Instant messaging (`docs/instant-messaging.md` §8), the extension's
/// settings and the requests' beside them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessagingSection {
    /// Off unless turned on, as the extension has it.
    #[serde(default)]
    pub enabled: bool,
    /// `MaxRosterSize`: friends, approvals, ignores and requests sent.
    #[serde(default = "default_max_roster")]
    pub max_roster: usize,
    /// An instant message's text, in UTF-8 bytes.
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    /// Message requests one sender may send one recipient until it
    /// answers.
    #[serde(default = "default_request_messages")]
    pub request_messages: usize,
    /// Distinct recipients one sender may send requests in a rolling day.
    #[serde(default = "default_requests_per_day")]
    pub requests_per_day: usize,
    /// Senders whose message requests one recipient may have waiting.
    #[serde(default = "default_max_requests")]
    pub max_requests: usize,
    /// Friend requests one recipient may have waiting.
    #[serde(default = "default_max_friend_requests")]
    pub max_friend_requests: usize,
    /// Days a request waits, and a declined or deleted sender is held.
    #[serde(default = "default_request_retention_days")]
    pub request_retention_days: u64,
    /// The secret a request's address is kept under in the ledger and
    /// the holds (§4.4): 32 bytes in hex, created owner-only on first
    /// start. Absent, `messaging-requests.key` in the directory of
    /// `[inbox] db`. Lost or replaced, every address's count starts
    /// again.
    pub request_secret: Option<PathBuf>,
    /// An approved identity guest's messages wait for a recipient that
    /// is not there, as an account's do. Off, they reach a session that
    /// is there or nobody, as a plain guest's always do.
    #[serde(default)]
    pub queue_identity_guests: bool,
    /// Days what an identity keeps here is kept after its account gives
    /// up its link, before its friendships end and the rest but its
    /// blocks and withdrawals goes; 0, the default, keeps it for good.
    #[serde(default)]
    pub unlinked_retention_days: u64,
}

impl MessagingSection {
    /// Where the requests' secret lives, as [`NewsSection::guest_secret_path`]
    /// finds the news's; `None` without an inbox, which keeps no requests.
    pub fn request_secret_path(&self, config: &Config) -> Option<PathBuf> {
        let db = &config.inbox.as_ref()?.db;
        Some(self.request_secret.clone().unwrap_or_else(|| {
            db.parent()
                .unwrap_or(Path::new(""))
                .join("messaging-requests.key")
        }))
    }

    pub fn policy(&self, limits: &LimitsSection) -> Result<hxd_core::MessagingPolicy, String> {
        let counts = [
            ("max_roster", self.max_roster),
            ("max_message_bytes", self.max_message_bytes),
            ("request_messages", self.request_messages),
            ("requests_per_day", self.requests_per_day),
            ("max_requests", self.max_requests),
            ("max_friend_requests", self.max_friend_requests),
        ];
        if let Some((key, _)) = counts.iter().find(|(_, n)| *n == 0) {
            return Err(format!("[messaging] {key} must be above 0"));
        }
        if self.max_message_bytes > hxd_session::MAX_IM_BYTES {
            return Err(format!(
                "[messaging] max_message_bytes must be at most {}",
                hxd_session::MAX_IM_BYTES
            ));
        }
        // A page of the classic wire's Get Message Requests holds one
        // sender's group whole, and the guests', which holds two
        // senders' worth.
        if !hxd_session::request_group_fits(
            self.request_messages.saturating_mul(2),
            self.max_message_bytes,
        ) {
            return Err(
                "[messaging] request_messages times max_message_bytes, doubled for the \
                 guests' group, is more than one page of message requests holds: lower either"
                    .into(),
            );
        }
        // Added to the clock as a deadline, so it is bounded well short of
        // where the arithmetic would overflow.
        if !(1..=MAX_REQUEST_RETENTION_DAYS).contains(&self.request_retention_days) {
            return Err(format!(
                "[messaging] request_retention_days must be 1 to {MAX_REQUEST_RETENTION_DAYS}"
            ));
        }
        if self.unlinked_retention_days > MAX_REQUEST_RETENTION_DAYS {
            return Err(format!(
                "[messaging] unlinked_retention_days must be 0 to {MAX_REQUEST_RETENTION_DAYS}"
            ));
        }
        Ok(hxd_core::MessagingPolicy {
            enabled: self.enabled,
            max_roster: self.max_roster,
            request_retention: Duration::from_secs(self.request_retention_days * 24 * 3600),
            max_friend_requests: self.max_friend_requests,
            requests_per_day: self.requests_per_day,
            requests_per_address: match limits.requests_per_address {
                0 => usize::MAX,
                n => n,
            },
            max_message_bytes: self.max_message_bytes,
            request_messages: self.request_messages,
            max_requests: self.max_requests,
            queue_identity_guests: self.queue_identity_guests,
            unlinked_retention: (self.unlinked_retention_days > 0)
                .then(|| Duration::from_secs(self.unlinked_retention_days * 24 * 3600)),
            ..hxd_core::MessagingPolicy::default()
        })
    }
}

const MAX_REQUEST_RETENTION_DAYS: u64 = 3650;

fn default_max_roster() -> usize {
    hxd_core::MessagingPolicy::default().max_roster
}
fn default_max_message_bytes() -> usize {
    hxd_core::MessagingPolicy::default().max_message_bytes
}
fn default_request_messages() -> usize {
    hxd_core::MessagingPolicy::default().request_messages
}
fn default_requests_per_day() -> usize {
    hxd_core::MessagingPolicy::default().requests_per_day
}
fn default_max_requests() -> usize {
    hxd_core::MessagingPolicy::default().max_requests
}
fn default_max_friend_requests() -> usize {
    hxd_core::MessagingPolicy::default().max_friend_requests
}
fn default_request_retention_days() -> u64 {
    hxd_core::MessagingPolicy::default()
        .request_retention
        .as_secs()
        / (24 * 3600)
}
fn default_requests_per_address() -> usize {
    hxd_core::MessagingPolicy::default().requests_per_address
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InboxSync {
    #[default]
    Normal,
    Full,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceSection {
    /// UDP listen address for WebRTC media. Default: the legacy bind
    /// address with the spec's base-port-plus-four.
    pub bind: Option<String>,
    /// The addresses clients should be told to send media to — the
    /// server's ICE candidates. Defaults to `bind` when that names a
    /// concrete address; required when it doesn't, because ICE-lite
    /// gives a client nothing else to go on. List both a v4 and a v6
    /// address to serve both.
    #[serde(default)]
    pub advertise: Vec<String>,
    /// The spec's `VoiceMaxPerRoom`, capped at [`MAX_PER_ROOM_CEILING`]
    /// because the participant list has to fit on the legacy wire.
    #[serde(
        default = "default_max_per_room",
        deserialize_with = "deserialize_max_per_room"
    )]
    pub max_per_room: usize,
    /// Joins one session may make in `join_seconds`, earned back
    /// steadily; 0 for no limit. A join renegotiates the whole room it
    /// enters and the one it leaves. A leave is never limited.
    #[serde(default = "default_voice_joins")]
    pub joins: u32,
    #[serde(default = "default_voice_join_seconds")]
    pub join_seconds: u64,
    /// How long a room's status waits after a mute (or pause) flip, so a
    /// burst of them is announced once with the state it ended in; 0
    /// announces each at once. The spec recommends about 100 ms.
    #[serde(default = "default_status_debounce_ms")]
    pub status_debounce_ms: u64,
    /// Inbound RTP is dropped past this multiple of each stream's
    /// ceiling — 64 kbps for PCMU audio, `max_bitrate` for a camera,
    /// `screen_max_bitrate` for a screen — rather than forwarded to
    /// everyone else in the room; 0 turns policing off. See
    /// `hxd_voice::police` for why the default is 1.5.
    #[serde(default = "default_police_factor")]
    pub police_factor: f64,
    /// Video chat. Absent = disabled, which is the video spec's
    /// `EnableVideo` default.
    ///
    /// It lives **inside** `[voice]` rather than beside it because video
    /// is layered on voice and shares its transport: the same peer
    /// connection, the same UDP port, the same room. A `[video]` section
    /// of its own would suggest there is a second thing to bind, and
    /// there isn't.
    pub video: Option<VideoSection>,
}

/// The largest `[voice] max_per_room` this server will accept.
///
/// The hard limit is the legacy wire's. A room's membership is sent as
/// the `DATA_VOICE_PARTICIPANTS` chunk, six bytes per participant, and a
/// Hotline chunk carries a `u16` length — so 10,922 participants is the
/// point at which `hxd_session::frame::pack_frame` can no longer encode
/// the blob at all. That limit is enforced by an assertion in a spawned
/// writer task, which is the worst place to hit it: the process lives,
/// that one connection's writer dies, and the session goes on reading
/// frames and answering none of them.
///
/// So the ceiling sits an order of magnitude below it. 4096 participants
/// is 24 KiB of blob against a 64 KiB chunk, which leaves the rest of the
/// frame — the cid, and whatever else a future notification carries
/// beside the roster — room it doesn't have to account for, and it is
/// still far past any room a human would speak in. The spec's default is
/// 16.
pub const MAX_PER_ROOM_CEILING: usize = 4096;

/// Refuse a `max_per_room` the wire can't carry, rather than clamping it.
///
/// A bad value here is a config error like any other in this file: the
/// video limits are `u16` and a `70000` in the TOML is rejected by serde
/// with the field named, and [`Config::load`] refuses a broken file
/// outright instead of half-configuring a server. Silently serving 4096
/// when the operator wrote 50000 would be the same kind of quiet
/// disagreement between config and behaviour that the cap exists to
/// prevent.
fn deserialize_max_per_room<'de, D>(d: D) -> Result<usize, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let n = usize::deserialize(d)?;
    if n > MAX_PER_ROOM_CEILING {
        return Err(serde::de::Error::custom(format!(
            "[voice] max_per_room {n} is above the {MAX_PER_ROOM_CEILING} this server \
             can send a room's participant list for"
        )));
    }
    Ok(n)
}

impl VoiceSection {
    /// The per-session signaling allowances this section describes,
    /// with `[voice.video]`'s.
    pub fn voice_limits(&self) -> Result<hxd_core::VoiceLimits, String> {
        let (changes, change_seconds) = self.video.as_ref().map_or(
            (default_video_changes(), default_video_change_seconds()),
            |v| (v.changes, v.change_seconds),
        );
        if (self.joins != 0 && self.join_seconds == 0) || (changes != 0 && change_seconds == 0) {
            return Err("[voice] a count needs its seconds: set both, or the count to 0".into());
        }
        // Below 1 the policer would drop an honest encoder's traffic
        // under the very `b=AS` ceiling this server advertised to it, so
        // it is refused rather than accepted as a stricter setting.
        let f = self.police_factor;
        if !f.is_finite() || f < 0.0 || (f > 0.0 && f < 1.0) {
            return Err(format!(
                "[voice] police_factor {f} must be 0 (off) or at least 1: \
                 below 1 it drops media that stays within the ceiling \
                 clients are told"
            ));
        }
        Ok(hxd_core::VoiceLimits {
            joins: self.joins,
            joins_per: Duration::from_secs(self.join_seconds),
            video_changes: changes,
            video_changes_per: Duration::from_secs(change_seconds),
            status_debounce: Duration::from_millis(self.status_debounce_ms),
        })
    }

    /// The per-kind ceilings this section describes.
    pub fn video_config(&self) -> hxd_core::VideoConfig {
        self.video.as_ref().map_or_else(
            hxd_core::VideoConfig::default,
            VideoSection::to_video_config,
        )
    }
}

/// The video ceilings, named after the spec's settings table
/// (`VideoMaxWidth`, `ScreenMaxFPS` and friends) so the two can be read
/// side by side.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VideoSection {
    /// `VideoMaxCamerasPerRoom` — simultaneous camera publications.
    #[serde(default = "default_max_cameras")]
    pub max_cameras_per_room: u16,
    /// `VideoMaxScreensPerRoom`. One by default: a second sharer is
    /// refused rather than preempting the first, and operators who want
    /// a free-for-all raise it.
    #[serde(default = "default_max_screens")]
    pub max_screens_per_room: u16,
    #[serde(default = "default_video_width")]
    pub max_width: u16,
    #[serde(default = "default_video_height")]
    pub max_height: u16,
    #[serde(default = "default_video_fps")]
    pub max_fps: u16,
    /// Bits per second.
    #[serde(default = "default_video_bitrate")]
    pub max_bitrate: u32,
    #[serde(default = "default_screen_width")]
    pub screen_max_width: u16,
    #[serde(default = "default_screen_height")]
    pub screen_max_height: u16,
    /// Lower than the camera's on purpose, and the resolution higher: a
    /// shared desktop is mostly still and wants detail, a face moves and
    /// doesn't.
    #[serde(default = "default_screen_fps")]
    pub screen_max_fps: u16,
    #[serde(default = "default_screen_bitrate")]
    pub screen_max_bitrate: u32,
    /// Video starts and subscription changes one session may make in
    /// `change_seconds`; 0 for no limit. Only a subscription change that
    /// adds a live publication counts. A stop, a pause or a narrowed
    /// subscription set is never limited: turning video off has to work
    /// every time.
    #[serde(default = "default_video_changes")]
    pub changes: u32,
    #[serde(default = "default_video_change_seconds")]
    pub change_seconds: u64,
}

impl VideoSection {
    fn to_video_config(&self) -> hxd_core::VideoConfig {
        hxd_core::VideoConfig {
            camera: hxd_core::VideoLimits {
                max_width: self.max_width,
                max_height: self.max_height,
                max_fps: self.max_fps,
                max_bitrate: self.max_bitrate,
                max_per_room: self.max_cameras_per_room,
            },
            screen: hxd_core::VideoLimits {
                max_width: self.screen_max_width,
                max_height: self.screen_max_height,
                max_fps: self.screen_max_fps,
                max_bitrate: self.screen_max_bitrate,
                max_per_room: self.max_screens_per_room,
            },
        }
    }
}

fn default_max_per_room() -> usize {
    hxd_core::DEFAULT_MAX_PER_ROOM
}
fn default_voice_joins() -> u32 {
    hxd_core::VoiceLimits::DEFAULT.joins
}
fn default_voice_join_seconds() -> u64 {
    hxd_core::VoiceLimits::DEFAULT.joins_per.as_secs()
}
fn default_status_debounce_ms() -> u64 {
    hxd_core::VoiceLimits::DEFAULT.status_debounce.as_millis() as u64
}
/// `hxd_voice::police::DEFAULT_FACTOR`, written out because `hxd-voice`
/// is an optional dependency and the config still parses without it; a
/// test with the `voice` feature holds the two together.
fn default_police_factor() -> f64 {
    1.5
}
fn default_video_changes() -> u32 {
    hxd_core::VoiceLimits::DEFAULT.video_changes
}
fn default_video_change_seconds() -> u64 {
    hxd_core::VoiceLimits::DEFAULT.video_changes_per.as_secs()
}
fn default_max_cameras() -> u16 {
    hxd_core::VideoLimits::CAMERA.max_per_room
}
fn default_max_screens() -> u16 {
    hxd_core::VideoLimits::SCREEN.max_per_room
}
fn default_video_width() -> u16 {
    hxd_core::VideoLimits::CAMERA.max_width
}
fn default_video_height() -> u16 {
    hxd_core::VideoLimits::CAMERA.max_height
}
fn default_video_fps() -> u16 {
    hxd_core::VideoLimits::CAMERA.max_fps
}
fn default_video_bitrate() -> u32 {
    hxd_core::VideoLimits::CAMERA.max_bitrate
}
fn default_screen_width() -> u16 {
    hxd_core::VideoLimits::SCREEN.max_width
}
fn default_screen_height() -> u16 {
    hxd_core::VideoLimits::SCREEN.max_height
}
fn default_screen_fps() -> u16 {
    hxd_core::VideoLimits::SCREEN.max_fps
}
fn default_screen_bitrate() -> u32 {
    hxd_core::VideoLimits::SCREEN.max_bitrate
}

/// `[identity]`, per `docs/hotline-ng-identity.md` §12.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySection {
    /// Where the server's Ed25519 seed lives; generated on first run.
    #[serde(default = "default_identity_key")]
    pub key: PathBuf,
    /// The successor's public key, which every challenge commits to
    /// (`docs/server-key-handover.md` §2); `hxd identity successor`
    /// writes it. No file, no commitment.
    #[serde(default = "default_next_key")]
    pub next_key: PathBuf,
    /// The handovers this server signed, oldest first (§4);
    /// `hxd identity handover` appends to it.
    #[serde(default = "default_handovers")]
    pub handovers: PathBuf,
    /// `deny`, `guest`, or `create` (spec §8.1).
    #[serde(default = "default_new_accounts")]
    pub new_accounts: String,
    /// Fingerprints or handles; non-empty restricts identity login to
    /// these.
    #[serde(default)]
    pub allow_list: Vec<String>,
    #[serde(default)]
    pub min_attestation_age: u64,
    /// `deny`, `guest`, or `allow`.
    #[serde(default = "default_unattested")]
    pub unattested: String,
    /// Registrar host → base64url public key: trusted, on the operator's
    /// word for its key (`docs/identity-registrar.md` §7.1).
    #[serde(default)]
    pub registrar_keys: HashMap<String, String>,
    /// Registrar hosts trusted on the key their discovery document
    /// publishes, fetched from `https://<host>` and believed for a day.
    #[serde(default)]
    pub trusted_registrars: Vec<String>,
    /// Registrar host → base URL, for a registrar not reached at
    /// `https://<host>`: one on the local network, asked for under its
    /// own name.
    #[serde(default)]
    pub registrar_urls: HashMap<String, String>,
    /// Seconds a login waits on registrars for an identity's records
    /// (`docs/identity-records.md`); past it, what is held decides.
    #[serde(default = "default_registrar_timeout")]
    pub registrar_timeout: u64,
    /// Seconds a registrar's record list is used for at most, whatever
    /// its own `expires` says.
    #[serde(default = "default_revocation_max_age")]
    pub revocation_max_age: u64,
    /// `cached`, `guest` or `deny`: an identity whose records cannot be
    /// had current (§7.2 there).
    #[serde(default = "default_revocation_stale")]
    pub revocation_stale: String,
    /// `deny` or `guest`: an identity frozen at its registrar.
    #[serde(default = "default_frozen")]
    pub frozen: String,
    /// Registrar hosts whose identities are refused with `denied`, before
    /// anything else is decided (`docs/identity-registrar.md` §7.3).
    #[serde(default)]
    pub banned_registrars: Vec<String>,
    /// Seconds a key nobody here answers for waits before it may chat,
    /// message or post (`docs/identity-registrar.md` §7.3); 0 disables.
    #[serde(default = "default_newcomer_delay")]
    pub newcomer_delay: u64,
    #[serde(default = "default_clock_skew")]
    pub clock_skew: u64,
    /// The `host[:port]` names this server answers as, which a `v = 2`
    /// login proof must name (`docs/hotline-ng-auth.md` §6.2). Empty is
    /// none, and only `v = 1` proofs log in.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Accept `v = 1` login proofs, which name no host and so can be
    /// relayed (§6.2).
    #[serde(default)]
    pub login_proof_v1: bool,
    /// The `host:port` names the classic ports answer as, which Get Device
    /// Challenge signs for (`docs/proposals/portable-friends.md` §3).
    /// Empty is none, and no classic session proves a device.
    #[serde(default)]
    pub classic_hosts: Vec<String>,
    /// `any` or `encrypted`: which classic sessions may prove a device.
    #[serde(default = "default_classic_proof")]
    pub classic_proof: String,
    /// Serve the TRTP-over-WebSocket path.
    #[serde(default = "default_true")]
    pub trtp: bool,
    /// `verify` or `trust` (spec §8.3): how a tunnelled classic login
    /// reconciles with the socket's identity.
    #[serde(default = "default_trtp_login")]
    pub trtp_login: String,
    /// Access bits for accounts made by `new_accounts = create`, as
    /// `[identity.default_access]` with the same key names as an account
    /// file's `[access]`. Absent means "whatever the guest account has",
    /// resolved at creation.
    #[serde(default)]
    pub default_access: Option<HashMap<String, bool>>,
    /// Ceiling on accounts `new_accounts = create` may write per hour.
    /// 0 disables creation; past the ceiling identities are admitted as
    /// guests. Only meaningful with `new_accounts = create`.
    #[serde(default = "default_max_new_accounts")]
    pub max_new_accounts_per_hour: usize,
    /// Where successor commitments (§3.4) are kept across restarts.
    /// Set it to `""` to keep them per-process, which the threat model
    /// calls the weaker mode: a restart forgets the commitment, and
    /// making the caches forget is the attack it exists to stop.
    #[serde(default = "default_anchors")]
    pub successors: PathBuf,
    /// Identity fingerprints refused by hand, every device of each
    /// (`docs/identity-registrar.md`). Consulted before anything
    /// else, and needs no registrar. Re-read on SIGHUP, which also ends
    /// the sessions a new entry refuses.
    #[serde(default)]
    pub revoked_identities: Vec<String>,
    /// Device fingerprints refused by hand: one stolen device, leaving
    /// the identity's others in. Re-read on SIGHUP with the other list.
    #[serde(default)]
    pub revoked_devices: Vec<String>,
    /// Serve the enrollment mailbox (`docs/identity-enrollment.md` §10).
    /// Off, the routes 404 and discovery omits the endpoint, so a device
    /// enrolls by the paste as before.
    #[serde(default = "default_true")]
    pub enroll: bool,
    /// Open enrollment sessions at once, server-wide.
    #[serde(default = "default_enroll_sessions")]
    pub enroll_sessions: usize,
    /// Open sessions and pending requests per source address.
    #[serde(default = "default_enroll_per_address")]
    pub enroll_per_address: usize,
    /// Where a web client for this server lives, advertised in discovery
    /// so a holder can render a QR code that opens it with the pairing
    /// code already filled in (§5.6). Absent means the holder prints the
    /// code alone, which is not a lesser flow, only a slower one.
    #[serde(default)]
    pub web: Option<String>,
}

fn default_enroll_sessions() -> usize {
    256
}
fn default_registrar_timeout() -> u64 {
    3
}
fn default_newcomer_delay() -> u64 {
    120
}
fn default_revocation_max_age() -> u64 {
    3600
}
fn default_revocation_stale() -> String {
    "cached".into()
}
fn default_frozen() -> String {
    "deny".into()
}
fn default_enroll_per_address() -> usize {
    4
}

fn default_identity_key() -> PathBuf {
    "identity-server.key".into()
}
fn default_next_key() -> PathBuf {
    "identity-server.next".into()
}
fn default_handovers() -> PathBuf {
    "identity-server.handovers".into()
}
fn default_new_accounts() -> String {
    "guest".into()
}
fn default_unattested() -> String {
    "guest".into()
}
fn default_clock_skew() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
fn default_coalesce() -> bool {
    hxd_core::coalesce::COALESCE_DEFAULT
}
fn default_max_new_accounts() -> usize {
    60
}
fn default_anchors() -> PathBuf {
    "identity-successors".into()
}
fn default_classic_proof() -> String {
    "any".into()
}
fn default_trtp_login() -> String {
    "verify".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NgSection {
    /// Listen address for the WebSocket endpoint. Plaintext — production
    /// puts a TLS-terminating reverse proxy in front (docs/hotline-ng.md).
    #[serde(default = "default_ng_bind")]
    pub bind: String,
    /// Seconds a detached session survives without a connection.
    #[serde(default = "default_grace")]
    pub grace: u64,
    /// Detached sessions one login may hold at one address (IPv6: its
    /// /64).
    #[serde(default = "default_max_detached_per_login")]
    pub max_detached_per_login: usize,
    /// Detached sessions every login together may hold at one address:
    /// the backstop.
    #[serde(default = "default_max_detached")]
    pub max_detached_per_addr: usize,
    /// Reverse-proxy addresses whose `X-Hotline-Client-Cert` header is
    /// believed (docs/hotline-ng-auth.md §6.3). Empty = mTLS binding off.
    /// Single addresses or CIDR blocks, e.g. `["127.0.0.1", "10.0.0.0/8"]`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Which header a trusted proxy writes the client's address into
    /// (docs/hotline-ng-auth.md §6.3): `"x-forwarded-for"` (the default),
    /// `"forwarded"`, or `"none"` to believe neither.
    #[serde(default = "default_forwarded_header")]
    pub forwarded_header: String,
}

fn default_forwarded_header() -> String {
    "x-forwarded-for".into()
}

fn default_ng_bind() -> String {
    "127.0.0.1:5700".into()
}
fn default_grace() -> u64 {
    300
}
fn default_max_detached_per_login() -> usize {
    hxd_core::DETACHED_PER_LOGIN
}
fn default_max_detached() -> usize {
    32
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Listen address, and the base the transfer and voice ports are
    /// derived from; with `classic` off, still the voice port's.
    #[serde(default = "default_bind")]
    pub bind: String,
    /// Serve the classic wire: this listener, `[tls]`, HTXF, and TRTP
    /// and HTXF over WebSocket. Off, the classic login, whose password
    /// is a plaintext equivalent, is not offered anywhere.
    #[serde(default = "default_true")]
    pub classic: bool,
    /// Show a person's sessions as one row of the roster
    /// (docs/operating.md, Persons). Off unless built with
    /// `coalesce-default`, until it becomes the default.
    #[serde(default = "default_coalesce")]
    pub coalesce: bool,
    /// Show the pronouns users set (`/pronouns`), and let them set some.
    /// Off, none are shown, a linked server's users' included, and none
    /// taken, though a user may still clear what is kept.
    #[serde(default = "default_true")]
    pub pronouns: bool,
    /// Appended to a bot's nick on the classic wire, which has no other
    /// way to say it is one. Empty: nothing.
    #[serde(default)]
    pub bot_suffix: String,
    /// Advertised server name.
    #[serde(default = "default_name")]
    pub name: String,
    /// Advertised server version; 0 mimics a pre-1.5 server (no agreement
    /// flow, uid-only login reply). The default is hxd-ng's own number
    /// ([`default_version`]).
    #[serde(default = "default_version")]
    pub version: u16,
    /// Seconds a connection may take to complete its login.
    #[serde(default = "default_login_timeout")]
    pub login_timeout: u64,
    /// Seconds a kick-with-ban's ban lasts: on the person kicked (the
    /// account's login, or the identity a guest proved) and on their
    /// address unless `[limits] exempt` holds it, so a plain guest on an
    /// exempt address is only kicked (`docs/moderation.md` §3.5).
    #[serde(default = "default_ban_time")]
    pub ban_time: u64,
    /// Set the cleartext marker bit in legacy user flags for unencrypted
    /// sessions (docs/hotline-ng-auth.md §8). Off until proven against every 1.x
    /// client we care about.
    #[serde(default)]
    pub mark_cleartext: bool,
    /// Mark a private message that waited in the inbox with the time it
    /// was sent, on the legacy wire (the ng wire carries `at` and
    /// `queued` as fields and renders them itself).
    #[serde(default = "default_stamp_queued")]
    pub stamp_queued: bool,
    /// MiB the server may hold for its clients, every connection's
    /// queues together (`hxd_core::budget`). Past it, the connections
    /// furthest behind are dropped as slow consumers.
    #[serde(default = "default_queue_budget_mb")]
    pub queue_budget_mb: usize,
    /// Logins the server works on at once; past it a login is refused
    /// as busy rather than queued (`hxd_core::LOGINS_IN_FLIGHT`).
    #[serde(default = "default_logins_in_flight")]
    pub logins_in_flight: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsSection {
    /// Accounts directory (one TOML per account). Created with a guest
    /// account on first run.
    #[serde(default = "default_accounts")]
    pub accounts: PathBuf,
    /// Agreement text file (UTF-8). Optional; absent = no agreement.
    pub agreement: Option<PathBuf>,
}

/// `[roles]`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolesSection {
    /// The roles file (`docs/roles.md` §2.3), edited by `hxd role`.
    #[serde(default = "default_roles_file")]
    pub file: PathBuf,
    /// How many roster rows one change sends `user_changed` for before an
    /// ng client is sent `roster_stale` instead (`docs/roles.md` §4).
    #[serde(default = "default_bulk_rows")]
    pub bulk_rows: usize,
}

impl Default for RolesSection {
    fn default() -> Self {
        RolesSection {
            file: default_roles_file(),
            bulk_rows: default_bulk_rows(),
        }
    }
}

fn default_bulk_rows() -> usize {
    hxd_core::admin::BULK_ROWS
}

fn default_roles_file() -> PathBuf {
    "roles.toml".into()
}

fn default_bind() -> String {
    "0.0.0.0:5500".into()
}
fn default_name() -> String {
    "hxd-ng".into()
}
/// 254 (0xFE), the number hxd-ng and GtkHx share. It was 185, which
/// the public client and server version registry also gives the
/// official 1.8.5 client and server and Pitbull Pro, so a client could
/// not tell this server from theirs.
fn default_version() -> u16 {
    254
}
fn default_login_timeout() -> u64 {
    10
}
fn default_ban_time() -> u64 {
    1800
}
fn default_accounts() -> PathBuf {
    "accounts".into()
}
fn default_stamp_queued() -> bool {
    true
}
fn default_logins_in_flight() -> usize {
    hxd_core::LOGINS_IN_FLIGHT
}
fn default_queue_budget_mb() -> usize {
    hxd_core::QUEUE_BUDGET >> 20
}
fn default_max_queued() -> usize {
    200
}
fn default_deliver_at_flush() -> usize {
    25
}
fn default_retain_unread() -> u64 {
    hxd_core::InboxPolicy::default().retain_unread.as_secs()
}
fn default_retain_read() -> u64 {
    hxd_core::InboxPolicy::default().retain_read.as_secs()
}
fn default_history_max_lines() -> u32 {
    10_000
}
fn default_history_max_page() -> usize {
    200
}

impl ServerSection {
    /// `queue_budget_mb` in bytes, or 0 for none a machine could count.
    pub fn queue_budget(&self) -> usize {
        self.queue_budget_mb.checked_mul(1 << 20).unwrap_or(0)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsSection {
    /// Connections one address may hold at once, until they log in; 0
    /// for no limit. A connection that logs in as an account with one
    /// person behind it counts against `connections_per_account` from
    /// there instead, and a guest's goes on counting here.
    #[serde(default = "default_connections_per_addr")]
    pub connections_per_addr: usize,
    /// Connections the /64s of one IPv6 /48 may hold at once between
    /// them, each still held to `connections_per_addr`; 0 for no limit.
    /// IPv4 has no wider count.
    #[serde(default = "default_connections_per_v6_48")]
    pub connections_per_v6_48: usize,
    /// Seconds one address waits for each new connection past a burst
    /// of `connections_per_addr` (mhxd's `conn_max` when that is 0); 0
    /// for no limit. One account is held to the same rate past a burst
    /// of `connections_per_account`, from every address, and a login
    /// spends from its account's burst as well as its address's, so it
    /// goes no faster than the slower of the two.
    #[serde(default = "default_reconnect_seconds")]
    pub reconnect_seconds: u64,
    /// Connections one account with one person behind it may hold at
    /// once, from wherever they come, once they have logged in; 0 for
    /// no limit. A login past it is refused with a reason on either
    /// wire. A detached ng session holds none.
    #[serde(default = "default_connections_per_account")]
    pub connections_per_account: usize,
    /// Addresses and CIDR blocks held to none of the per-address limits:
    /// connections, failed logins, and the ng port's — and kept a few
    /// places past `ng_connections`. The flood limits are a session's,
    /// and hold everywhere.
    #[serde(default = "default_limits_exempt")]
    pub exempt: Vec<String>,
    /// Distinct recipients sent message and friend requests from one
    /// address in a rolling day, whoever sent them, so that new accounts
    /// are not new budgets (`docs/instant-messaging.md` §4.4). Loose,
    /// since many people can share an address; 0 for no limit.
    #[serde(default = "default_requests_per_address")]
    pub requests_per_address: usize,
    /// Chat lines one session may send in each `chat_seconds` window,
    /// public and private rooms together and every line of a multi-line
    /// send counted, before it is kicked; 0 for no limit. mhxd's
    /// `chat_max` and `chat_time`.
    #[serde(default = "default_chat_lines")]
    pub chat_lines: u32,
    #[serde(default = "default_chat_seconds")]
    pub chat_seconds: u64,
    /// Spam points one session may spend in each `spam_seconds` window,
    /// every transaction costing what mhxd's table charges it, before it
    /// is kicked and banned for `[server] ban_time` as a kick-with-ban
    /// bans; 0 for no limit.
    /// mhxd's `spam_max` and `spam_time`.
    #[serde(default = "default_spam_points")]
    pub spam_points: u32,
    #[serde(default = "default_spam_seconds")]
    pub spam_seconds: u64,
    /// Private chats one session may have opened and still open; 0 for
    /// no limit. mhxd has none.
    #[serde(default = "default_private_chats_per_user")]
    pub private_chats_per_user: usize,
    /// Private chats open on the whole server; 0 for no limit.
    #[serde(default = "default_private_chats")]
    pub private_chats: usize,
    /// Weight of requests one ng session may send at once, earned
    /// back over `ng_request_seconds`, past which a request is answered
    /// `rate_limited` with how long to wait; 0 for no limit. Not mhxd's:
    /// the classic wire is held to the spam points instead.
    #[serde(default = "default_ng_requests")]
    pub ng_requests: u32,
    #[serde(default = "default_ng_request_seconds")]
    pub ng_request_seconds: u64,
    /// News articles and replies one account may post at once, earned
    /// back over `news_post_seconds`; 0 for no limit. Refuses ng posts
    /// only: a classic post counts, and is held to mhxd's spam points.
    #[serde(default = "default_news_posts")]
    pub news_posts: u32,
    #[serde(default = "default_news_post_seconds")]
    pub news_post_seconds: u64,
    /// The folders one account may make at once, one at a time or in a
    /// folder upload, earned back over `folder_seconds`; 0 for no limit.
    #[serde(default = "default_folders")]
    pub folders: u32,
    #[serde(default = "default_folder_seconds")]
    pub folder_seconds: u64,
    /// Wrong passwords one address may give for one login, on either
    /// wire, before a password from it for that login is refused until
    /// it earns one back, one every `login_failure_seconds`; 0 for no
    /// limit. A login that sends no password is not held to it.
    #[serde(default = "default_login_failures")]
    pub login_failures: u32,
    /// Wrong passwords one address may give for every login together,
    /// earned back at the same rate; 0 for no limit. The ceiling that
    /// keeps an address from guessing across every account.
    #[serde(default = "default_login_failures_per_addr")]
    pub login_failures_per_addr: u32,
    #[serde(default = "default_login_failure_seconds")]
    pub login_failure_seconds: u64,
    /// Connections one address may hold to the ng port, whatever they
    /// carry; 0 for no limit.
    #[serde(default = "default_http_connections_per_addr")]
    pub http_connections_per_addr: usize,
    /// Connections the /64s of one IPv6 /48 may hold to the ng port
    /// between them; 0 for no limit.
    #[serde(default = "default_http_connections_per_v6_48")]
    pub http_connections_per_v6_48: usize,
    /// Connections everyone together may hold to the ng port; 0 for no
    /// limit. Exempt addresses have a few places past it.
    #[serde(default = "default_ng_connections")]
    pub ng_connections: usize,
    /// `POST /identity/challenge` one address may make a minute; 0 for
    /// no limit.
    #[serde(default = "default_challenges_per_minute")]
    pub challenges_per_minute: u32,
    /// `GET /avatars/{id}` one address may make a minute, and as many
    /// `GET /emoji/{hash}` and `GET /identity/card/<fp>` apart; 0 for no
    /// limit.
    #[serde(default = "default_avatar_fetches_per_minute")]
    pub avatar_fetches_per_minute: u32,
}

fn default_private_chats_per_user() -> usize {
    hxd_core::ChatLimits::DEFAULT.per_creator
}
fn default_private_chats() -> usize {
    hxd_core::ChatLimits::DEFAULT.total
}
fn default_ng_requests() -> u32 {
    hxd_core::RequestLimits::DEFAULT.requests
}
fn default_ng_request_seconds() -> u64 {
    hxd_core::RequestLimits::DEFAULT.requests_per.as_secs()
}
fn default_news_posts() -> u32 {
    hxd_core::RequestLimits::DEFAULT.news_posts
}
fn default_news_post_seconds() -> u64 {
    hxd_core::RequestLimits::DEFAULT.news_posts_per.as_secs()
}
fn default_folders() -> u32 {
    hxd_core::RequestLimits::DEFAULT.folders
}
fn default_folder_seconds() -> u64 {
    hxd_core::RequestLimits::DEFAULT.folders_per.as_secs()
}
fn default_login_failures() -> u32 {
    hxd_core::LoginLimits::RECOMMENDED.failures
}
fn default_login_failures_per_addr() -> u32 {
    hxd_core::LoginLimits::RECOMMENDED.failures_per_addr
}
fn default_login_failure_seconds() -> u64 {
    hxd_core::LoginLimits::RECOMMENDED.every.as_secs()
}
fn default_http_connections_per_addr() -> usize {
    hxd_ng_session::HttpLimits::RECOMMENDED.connections_per_addr
}
fn default_http_connections_per_v6_48() -> usize {
    hxd_ng_session::HttpLimits::RECOMMENDED.connections_per_v6_48
}
fn default_ng_connections() -> usize {
    hxd_ng_session::HttpLimits::RECOMMENDED.connections
}
fn default_challenges_per_minute() -> u32 {
    hxd_ng_session::HttpLimits::RECOMMENDED.challenges_per_minute
}
fn default_avatar_fetches_per_minute() -> u32 {
    hxd_ng_session::HttpLimits::RECOMMENDED.avatar_fetches_per_minute
}

fn default_chat_lines() -> u32 {
    hxd_core::FloodLimits::MHXD.chat_lines
}
fn default_chat_seconds() -> u64 {
    hxd_core::FloodLimits::MHXD.chat_per.as_secs()
}
fn default_spam_points() -> u32 {
    hxd_core::FloodLimits::MHXD.spam_points
}
fn default_spam_seconds() -> u64 {
    hxd_core::FloodLimits::MHXD.spam_per.as_secs()
}

fn default_connections_per_addr() -> usize {
    hxd_core::limits::CONNECTIONS_PER_ADDR
}
fn default_connections_per_v6_48() -> usize {
    hxd_core::limits::CONNECTIONS_PER_V6_48
}
fn default_reconnect_seconds() -> u64 {
    hxd_core::limits::RECONNECT_EVERY.as_secs()
}
fn default_connections_per_account() -> usize {
    hxd_core::limits::CONNECTIONS_PER_ACCOUNT
}
fn default_limits_exempt() -> Vec<String> {
    vec!["127.0.0.0/8".into(), "::1".into()]
}

impl Default for LimitsSection {
    fn default() -> Self {
        LimitsSection {
            connections_per_addr: default_connections_per_addr(),
            connections_per_v6_48: default_connections_per_v6_48(),
            reconnect_seconds: default_reconnect_seconds(),
            connections_per_account: default_connections_per_account(),
            exempt: default_limits_exempt(),
            requests_per_address: default_requests_per_address(),
            chat_lines: default_chat_lines(),
            chat_seconds: default_chat_seconds(),
            spam_points: default_spam_points(),
            spam_seconds: default_spam_seconds(),
            private_chats_per_user: default_private_chats_per_user(),
            private_chats: default_private_chats(),
            ng_requests: default_ng_requests(),
            ng_request_seconds: default_ng_request_seconds(),
            news_posts: default_news_posts(),
            news_post_seconds: default_news_post_seconds(),
            folders: default_folders(),
            folder_seconds: default_folder_seconds(),
            login_failures: default_login_failures(),
            login_failures_per_addr: default_login_failures_per_addr(),
            login_failure_seconds: default_login_failure_seconds(),
            http_connections_per_addr: default_http_connections_per_addr(),
            http_connections_per_v6_48: default_http_connections_per_v6_48(),
            ng_connections: default_ng_connections(),
            challenges_per_minute: default_challenges_per_minute(),
            avatar_fetches_per_minute: default_avatar_fetches_per_minute(),
        }
    }
}

impl LimitsSection {
    pub fn chat_limits(&self) -> hxd_core::ChatLimits {
        hxd_core::ChatLimits {
            per_creator: self.private_chats_per_user,
            total: self.private_chats,
        }
    }

    /// The flood limits, banning a session past its spam points for
    /// `ban_time` seconds (`[server] ban_time`).
    pub fn flood_limits(&self, ban_time: u64) -> Result<hxd_core::FloodLimits, String> {
        if (self.chat_lines != 0 && self.chat_seconds == 0)
            || (self.spam_points != 0 && self.spam_seconds == 0)
        {
            return Err("[limits] a count needs its seconds: set both, or the count to 0".into());
        }
        Ok(hxd_core::FloodLimits {
            chat_lines: self.chat_lines,
            chat_per: Duration::from_secs(self.chat_seconds),
            spam_points: self.spam_points,
            spam_per: Duration::from_secs(self.spam_seconds),
            ban_for: Duration::from_secs(ban_time),
        })
    }

    /// The ng request limit, the news-post limit and the folder limit.
    pub fn request_limits(&self) -> Result<hxd_core::RequestLimits, String> {
        if (self.ng_requests != 0 && self.ng_request_seconds == 0)
            || (self.news_posts != 0 && self.news_post_seconds == 0)
            || (self.folders != 0 && self.folder_seconds == 0)
        {
            return Err("[limits] a count needs its seconds: set both, or the count to 0".into());
        }
        Ok(hxd_core::RequestLimits {
            requests: self.ng_requests,
            requests_per: Duration::from_secs(self.ng_request_seconds),
            news_posts: self.news_posts,
            news_posts_per: Duration::from_secs(self.news_post_seconds),
            folders: self.folders,
            folders_per: Duration::from_secs(self.folder_seconds),
        })
    }

    pub fn login_limits(&self) -> Result<hxd_core::LoginLimits, String> {
        if self.login_failures != 0 && self.login_failure_seconds == 0 {
            return Err("[limits] login_failures needs login_failure_seconds: set both, or login_failures to 0".into());
        }
        if self.login_failures_per_addr != 0 && self.login_failure_seconds == 0 {
            return Err("[limits] login_failures_per_addr needs login_failure_seconds: set both, or login_failures_per_addr to 0".into());
        }
        Ok(hxd_core::LoginLimits {
            failures: self.login_failures,
            failures_per_addr: self.login_failures_per_addr,
            every: Duration::from_secs(self.login_failure_seconds),
        })
    }

    pub fn http_limits(&self) -> Result<hxd_ng_session::HttpLimits, String> {
        wider_than_one(
            "http_connections_per_v6_48",
            self.http_connections_per_v6_48,
            "http_connections_per_addr",
            self.http_connections_per_addr,
        )?;
        Ok(hxd_ng_session::HttpLimits {
            connections_per_addr: self.http_connections_per_addr,
            connections_per_v6_48: self.http_connections_per_v6_48,
            connections: self.ng_connections,
            challenges_per_minute: self.challenges_per_minute,
            avatar_fetches_per_minute: self.avatar_fetches_per_minute,
        })
    }

    pub fn conn_limits(&self) -> Result<hxd_core::ConnLimits, String> {
        wider_than_one(
            "connections_per_v6_48",
            self.connections_per_v6_48,
            "connections_per_addr",
            self.connections_per_addr,
        )?;
        Ok(hxd_core::ConnLimits {
            per_addr: self.connections_per_addr,
            per_v6_48: self.connections_per_v6_48,
            reconnect: Duration::from_secs(self.reconnect_seconds),
            per_account: self.connections_per_account,
            exempt: hxd_core::AddrSet::parse(&self.exempt)
                .map_err(|e| format!("[limits] exempt: {e}"))?,
        })
    }
}

/// A /48's count below one /64's would refuse a single client short of
/// its own share, which is a typo rather than a policy: the /48 is the
/// wider of the two. Either at 0 is no limit, and anything goes with it.
fn wider_than_one(wide: &str, n: usize, one: &str, per: usize) -> Result<(), String> {
    if n != 0 && per != 0 && n < per {
        return Err(format!(
            "[limits] {wide} ({n}) is below {one} ({per}): a /48 holds many addresses, \
             so set it at least as high, or to 0 for no limit"
        ));
    }
    Ok(())
}

/// Out of a nick's 31 bytes.
const BOT_SUFFIX_MAX: usize = 12;

impl Default for ServerSection {
    fn default() -> Self {
        ServerSection {
            bind: default_bind(),
            classic: true,
            coalesce: default_coalesce(),
            pronouns: true,
            bot_suffix: String::new(),
            name: default_name(),
            version: default_version(),
            login_timeout: default_login_timeout(),
            ban_time: default_ban_time(),
            mark_cleartext: false,
            stamp_queued: default_stamp_queued(),
            queue_budget_mb: default_queue_budget_mb(),
            logins_in_flight: default_logins_in_flight(),
        }
    }
}

impl Default for PathsSection {
    fn default() -> Self {
        PathsSection {
            accounts: default_accounts(),
            agreement: None,
        }
    }
}

impl Config {
    /// Load from a TOML file; a missing file yields the defaults, a broken
    /// one is an error (never silently half-configure a server).
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }
}

/// The `DATA_CAPABILITIES` bits this build can honor for a legacy
/// session. A capability lands here only once the code behind it is
/// wired and enabled — never from a config key alone, because the echo
/// is a promise that the extension's transactions will work.
fn legacy_caps(config: &Config, voice: Option<&Voice>, files: Option<&Files>, emoji: bool) -> Caps {
    // Text-Encoding has nothing to wire: the domain is UTF-8 already, and
    // the session only has to stop converting. So it is always offered.
    let mut caps = Caps::empty().with(cap::TEXT_ENCODING);
    if config.history.is_some() {
        caps = caps.with(cap::CHAT_HISTORY);
    }
    if config.media.is_some() && cfg!(feature = "media") {
        caps = caps.with(cap::INLINE_MEDIA);
    }
    if voice.is_some() {
        caps = caps.with(cap::VOICE);
        // Bit 10 never without bit 2, and never from a config key alone:
        // an SFU has to be wired in for a video start to work, and the
        // echo is a promise that it will.
        if video_enabled(config) {
            caps = caps.with(cap::VIDEO);
        }
    }
    if files.is_some() {
        caps = caps.with(cap::LARGE_FILES);
    }
    if config.structured_chat.as_ref().is_some_and(|s| s.enabled) {
        // Replies and reactions are confirmed only beside bit 17, so
        // offered only with it; replies need nothing else.
        caps = caps.with(cap::STRUCTURED_CHAT).with(cap::REPLIES);
        if config.reactions.as_ref().is_some_and(|r| r.enabled) {
            caps = caps.with(cap::REACTIONS);
        }
    }
    // A catalog the server serves, which `[emoji] enabled` makes it.
    if emoji {
        caps = caps.with(cap::SERVER_EMOJI);
    }
    caps
}

/// Is video both configured and servable? `[voice.video]` present, with
/// a `[voice]` section that actually produced an SFU.
pub fn video_enabled(config: &Config) -> bool {
    config.voice.as_ref().is_some_and(|v| v.video.is_some())
}

/// The same answer for the ng wire, where capabilities are names rather
/// than bits. Kept beside [`legacy_caps`] so the two wires can't drift
/// into advertising different things.
fn ng_caps(config: &Config, voice: Option<&Voice>, files: Option<&Files>) -> Vec<String> {
    let mut caps = Vec::new();
    if config.history.is_some() {
        caps.push("history".to_string());
    }
    if voice.is_some() {
        caps.push("voice".to_string());
        // As on the classic wire, `"video"` never appears without
        // `"voice"` — which this ordering makes structural rather than a
        // rule to remember.
        if video_enabled(config) {
            caps.push("video".to_string());
        }
    }
    if config.inbox.is_some() {
        caps.push("inbox".to_string());
    }
    // `media` is also pushed by the login reply when a pipeline is
    // configured, which is what a server built without the feature
    // relies on; naming it here keeps the two wires' lists side by side.
    if config.media.is_some() && cfg!(feature = "media") {
        caps.push("media".to_string());
    }
    // ng only for now: the legacy news transactions are `docs/news.md`
    // W9, and 1.5 clients have never needed a capability bit for news.
    if config.news.is_some() {
        caps.push("news".to_string());
    }
    if files.is_some() {
        caps.push("files".to_string());
    }
    caps
}

/// How many avatar decodes may run at once, apart from `[media]`'s
/// `max_concurrent_decodes`.
///
/// Its own budget, because a shared one lets either kind of traffic
/// starve the other: avatar changes are rationed per owner and per
/// guest address, but a handful of accounts churning theirs could still
/// hold every shared permit and answer chat's images with Busy. One is
/// enough for the traffic: an avatar change is rare by construction —
/// once per owner per `set_interval` — and the work is bounded by the
/// same pixel and allocation caps as chat's, so a queue waits a decode
/// or two. The server's decode concurrency is `[media]`'s plus this,
/// still bounded, and a burst of avatar changes costs chat nothing.
#[cfg(feature = "media")]
const AVATAR_DECODES: usize = 1;

/// Give the domain an image pipeline when `[media]` asks for one, and
/// avatars when `[avatars]` does — the same pipeline and caps, with a
/// decode budget of their own ([`AVATAR_DECODES`]).
#[cfg(feature = "media")]
fn with_media(
    core: Core,
    config: &Config,
    avatars: Option<Arc<dyn hxd_core::AvatarStore>>,
) -> Result<Core, String> {
    let media = config
        .media
        .as_ref()
        .map(|m| m.to_media_config())
        .transpose()?;
    // One pipeline, and so one decode budget, for the whole server. News
    // attachments take a larger upload than chat and get their own byte
    // ceiling over the same limits and permits, so `[media]`'s caps and
    // `max_concurrent_decodes` hold for both (`docs/news.md` §7.1).
    let codec = hxd_media::Codec::new(media.as_ref().map_or_else(Default::default, |m| m.codec));
    let core = with_news_attachments(core, config, &codec)?;
    let core = match config.avatars.as_ref() {
        Some(section) => core.with_avatars(
            avatars.unwrap_or_else(|| Arc::new(hxd_core::MemoryAvatars::default())),
            Arc::new(
                codec
                    .with_max_bytes(section.max_bytes)
                    .with_own_permits(AVATAR_DECODES),
            ),
            section.to_policy(),
        ),
        None => core,
    };
    Ok(match media {
        Some(cfg) => core.with_media(Arc::new(codec), cfg),
        None => core,
    })
}

#[cfg(feature = "media")]
fn with_news_attachments(
    core: Core,
    config: &Config,
    codec: &hxd_media::Codec,
) -> Result<Core, String> {
    let Some(news) = config.news.as_ref() else {
        return Ok(core);
    };
    let Some(attach) = news.attach.as_ref() else {
        return Ok(core);
    };
    let blobs = hxd_store_sqlite::FileBlobStore::open(&news.blobs)
        .map_err(|e| format!("{}: {e}", news.blobs.display()))?;
    Ok(core.with_news_attachments(
        Arc::new(blobs),
        Arc::new(codec.with_max_bytes(attach.max_bytes)),
    ))
}

/// The parser behind `[news] markdown = "render"`. Only then: `"source"`
/// is the reading for an operator who does not want one running.
#[cfg(feature = "markdown")]
fn with_markdown(core: Core, config: &Config) -> Core {
    match config.news.as_ref().map(|n| n.markdown.as_str()) {
        Some("render") => core.with_body_renderer(Arc::new(hxd_markdown::Markdown)),
        _ => core,
    }
}

/// Without the feature there is nothing to give it, and `check` has
/// already refused a config that asked for `"render"`.
#[cfg(not(feature = "markdown"))]
fn with_markdown(core: Core, _config: &Config) -> Core {
    core
}

/// Without the feature there is no pipeline to give it, and a `[media]`
/// section is an operator promising their users something this binary
/// cannot do. Say so at startup rather than at the first upload.
#[cfg(not(feature = "media"))]
fn with_media(
    core: Core,
    config: &Config,
    _avatars: Option<Arc<dyn hxd_core::AvatarStore>>,
) -> Result<Core, String> {
    if config.avatars.is_some() {
        return Err(
            "[avatars] is configured, but this build has no image pipeline \
                    (built without the `media` feature)"
                .into(),
        );
    }
    if config.media.is_some() {
        return Err(
            "[media] is configured, but this build has no image pipeline \
                    (built without the `media` feature)"
                .into(),
        );
    }
    if config.news.as_ref().is_some_and(|n| n.attach.is_some()) {
        return Err("[news.attach] requires the `media` feature".into());
    }
    Ok(core)
}

/// The TRTP tunnel's other end: the legacy frontend, run on the byte
/// stream the ng layer hands over (docs/hotline-ng-auth.md §7.3).
pub struct LegacyTunnel(pub ServerCtx);

impl TunnelSink for LegacyTunnel {
    fn run(
        &self,
        stream: TunnelStream,
        peer: SocketAddr,
        transport: Transport,
        link: LinkAuthority,
        place: hxd_core::ConnPermit,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let ctx = self.0.clone();
        Box::pin(async move {
            let span = tracing::info_span!("tunnel", %peer);
            tracing::Instrument::instrument(
                hxd_session::run_session(stream, peer, ctx, transport, link, place),
                span,
            )
            .await
        })
    }

    fn transfer(
        &self,
        stream: TunnelStream,
        peer: SocketAddr,
        identity: [u8; 32],
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send>>> {
        let ctx = self.0.clone();
        let (_, timeouts) = tunnel_transfers(&ctx)?;
        Some(Box::pin(async move {
            let (registry, _) = tunnel_transfers(&ctx).expect("checked above");
            let served = hxd_files::serve_tunnelled(
                stream,
                peer,
                registry,
                ctx.core.clone(),
                timeouts,
                identity,
            )
            .await;
            if let Err(error) = served {
                tracing::info!(%peer, %error, "tunnelled HTXF transfer refused");
            }
        }))
    }

    fn has_transfers(&self) -> bool {
        tunnel_transfers(&self.0).is_some()
    }
}

/// The registry a tunnelled session's transfers were issued from — the
/// files', or a banner-only server's — and the timeouts to serve them
/// under: the files' own, or the defaults a banner-only listener has.
fn tunnel_transfers(
    ctx: &ServerCtx,
) -> Option<(&hxd_files::TransferRegistry, hxd_files::HtxfTimeouts)> {
    match (ctx.files.as_deref(), ctx.banner.as_deref()) {
        (Some(files), _) => Some((
            &files.transfers,
            hxd_files::HtxfTimeouts {
                handshake: Duration::from_secs(default_files_handshake_timeout()),
                idle: files.idle_timeout,
            },
        )),
        (None, Some(banner)) => banner.transfers().map(|registry| {
            (
                registry,
                hxd_files::HtxfTimeouts {
                    handshake: Duration::from_secs(default_files_handshake_timeout()),
                    idle: Duration::from_secs(default_files_idle_timeout()),
                },
            )
        }),
        (None, None) => None,
    }
}

/// Load or create a signing key: the server's identity key, or the
/// registrar's. Created with mode 0600 on Unix; the file is a 32-byte
/// seed, hex-encoded, so it can be backed up with the account directory.
pub(crate) fn load_key(path: &Path, what: &str) -> Result<ServerKey, String> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = ServerKey::generate();
            let hex: String = key.seed().iter().map(|b| format!("{b:02x}")).collect();
            if !write_private(path, &hex)? {
                return read_key(path);
            }
            tracing::info!("generated {what} key at {}", path.display());
            Ok(key)
        }
        _ => read_key(path),
    }
}

/// Read a key [`load_key`] wrote, failing if there is none.
pub(crate) fn read_key(path: &Path) -> Result<ServerKey, String> {
    read_seed(path).map(|seed| ServerKey::from_seed(&seed))
}

/// The 32-byte secret kept in hex at `path`, made from the OS CSPRNG and
/// written there owner-only the first time it is asked for, as
/// [`load_key`] makes a key.
pub(crate) fn load_secret(path: &Path, what: &str) -> Result<[u8; 32], String> {
    use rand_core::RngCore;
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut secret = [0u8; 32];
            rand_core::OsRng
                .try_fill_bytes(&mut secret)
                .map_err(|e| format!("{what}: the OS CSPRNG: {e}"))?;
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            if !write_private(path, &hex)? {
                return read_seed(path);
            }
            tracing::info!("generated the {what} at {}", path.display());
            Ok(secret)
        }
        _ => read_seed(path),
    }
}

/// 32 bytes in hex, as [`load_key`] and [`load_secret`] write them.
fn read_seed(path: &Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Warned of rather than refused: a key restored from a backup with
    // the wrong mode should not take the server down with it.
    #[cfg(unix)]
    if let Some(mode) = std::fs::metadata(path).ok().and_then(|m| loose_mode(&m)) {
        tracing::warn!(
            "{} is mode {mode:04o}: readable beyond its owner (chmod 600 it)",
            path.display()
        );
    }
    let hex = text.trim();
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2).unwrap_or("zz"), 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| format!("{}: not a hex seed", path.display()))?;
    bytes
        .try_into()
        .map_err(|_| format!("{}: seed must be 32 bytes", path.display()))
}

/// A public key as configuration and discovery spell it: base64url, 32
/// bytes.
pub(crate) fn decode_key(b64: &str) -> Result<[u8; 32], String> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|_| "not base64url".to_string())?
        .try_into()
        .map_err(|_| "key must be 32 bytes".to_string())
}

/// The mode of a file that grants anyone but its owner anything, if it is one.
#[cfg(unix)]
fn loose_mode(meta: &std::fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o7777;
    (mode & 0o077 != 0).then_some(mode)
}

/// Write `text` to `path` whole, owner-only from its first byte, unless
/// a file is there already: then nothing is written and the answer is
/// false.
fn write_private(path: &Path, text: &str) -> Result<bool, String> {
    hl_private_file::create(path, format!("{text}\n").as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

impl IdentitySection {
    /// `classic_hosts`, in the form a challenge is signed for, each with
    /// its port. Two that differ only in 80 and 443, which that form
    /// leaves off, would sign one challenge for both ports.
    pub fn classic_hosts(&self) -> Result<Vec<(String, u16)>, String> {
        let mut hosts: Vec<(String, u16)> = Vec::new();
        for h in &self.classic_hosts {
            let (Some(host), Some(port)) = (
                hl_identity::proof::canonical_host(h),
                hxd_ng_session::identity::host_port(h),
            ) else {
                return Err(format!("[identity] classic_hosts: {h:?} is not host:port"));
            };
            if hosts.iter().any(|(other, _)| *other == host) {
                return Err(format!(
                    "[identity] classic_hosts: {h:?} names {host:?} again, with 80 and 443 left off"
                ));
            }
            hosts.push((host, port));
        }
        Ok(hosts)
    }

    pub fn classic_proof(&self) -> Result<hxd_ng_session::ClassicProof, String> {
        match self.classic_proof.as_str() {
            "any" => Ok(hxd_ng_session::ClassicProof::Any),
            "encrypted" => Ok(hxd_ng_session::ClassicProof::Encrypted),
            other => Err(format!(
                "[identity] classic_proof: unknown value {other:?}, not any or encrypted"
            )),
        }
    }

    /// The two revocation lists, as the core holds them. Every entry must
    /// be a fingerprint in its display form: a typo that silently revoked
    /// nothing would leave a stolen key in, so it is a startup error, and
    /// on a reload the old lists stay.
    pub fn revocations(&self) -> Result<hxd_core::Revocations, String> {
        let parse = |key: &str, list: &[String]| {
            list.iter()
                .map(|entry| {
                    hl_identity::Fingerprint::parse(entry.trim())
                        .map(|fp| fp.0)
                        .ok_or_else(|| format!("[identity] {key}: {entry:?} is not a fingerprint"))
                })
                .collect::<Result<std::collections::HashSet<_>, _>>()
        };
        Ok(hxd_core::Revocations {
            identities: parse("revoked_identities", &self.revoked_identities)?,
            devices: parse("revoked_devices", &self.revoked_devices)?,
        })
    }
}

/// Re-read `[identity]`'s revocation lists from the config file and
/// install them, ending every session they now refuse. What SIGHUP does,
/// and all it does: nothing else in the file is re-read, and a file that
/// no longer loads, or no longer checks, leaves the lists as they were.
/// A file with no `[identity]` section at all revokes nothing.
///
/// A missing file is one that no longer loads, not an empty config:
/// `Config::load` reads it as the defaults, which would lift every
/// revocation because the file was moved.
///
/// Answers how many keys are listed and the sessions ended.
pub fn reload_revocations(
    core: &Core,
    path: &Path,
) -> Result<(usize, Vec<(hxd_core::Uid, String)>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config: Config = toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    check_config(&config)?;
    let list = match &config.identity {
        Some(section) => section.revocations()?,
        None => hxd_core::Revocations::default(),
    };
    let listed = list.identities.len() + list.devices.len();
    Ok((listed, core.set_revocations(list)))
}

/// Which of `[identity]`'s two lists `hxd identity revoke` edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeWhat {
    /// `revoked_identities`: every device of the identity.
    Identity,
    /// `revoked_devices`: the one device.
    Device,
}

/// What `hxd identity revoke` changed.
#[derive(Debug, PartialEq, Eq)]
pub enum RevokeOutcome {
    /// The fingerprint was added (or, with `lift`, removed).
    Changed,
    /// It was already listed (or, with `lift`, already absent); the file
    /// is untouched.
    Unchanged,
}

/// `hxd identity revoke`: add a fingerprint to one of `[identity]`'s
/// revocation lists in the config file at `path`, or with `lift` take it
/// out, and answer the fingerprint as written. Applied by the next
/// SIGHUP, or restart, of the server reading that file.
///
/// The file is edited rather than rewritten, so an operator's comments
/// and layout survive, and it is checked the way the server will check it
/// before anything is written: a command that left a config the server
/// then refused to reload would have revoked nothing. The write is a
/// rename, so a server reloading at the same moment reads the old file
/// or the new one, never half of either.
///
/// The temporary file beside it is also the lock: created exclusively
/// before the file is read, so a second command at the same moment is
/// refused rather than rewriting from the same original and dropping
/// the first one's entry.
pub fn revoke_command(
    path: &Path,
    fingerprint: &str,
    what: RevokeWhat,
    lift: bool,
) -> Result<(String, RevokeOutcome), String> {
    let fp = parse_fingerprint(fingerprint).map_err(|_| {
        format!("{fingerprint:?} is not a fingerprint: give the 52-character form hlid prints, or 64 hex characters")
    })?;
    let spelled = hl_identity::Fingerprint(fp).to_string();
    // The file itself, not a symlink to it: renaming over a link would
    // replace the link and leave the file it named unedited.
    let path = &std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let tmp = path.with_extension("toml.revoke");
    // Owner-only from its first byte: a config file can hold tracker
    // passwords and HMAC secrets, and one left behind by a command that
    // died must not be readable by anyone the original was not.
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&tmp).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} exists: another revoke is editing {}, or one died and left it (remove it if so)",
                tmp.display(),
                path.display()
            )
        } else {
            format!("{}: {e}", tmp.display())
        }
    })?;
    let result = revoke_locked(path, &tmp, file, fp, spelled, what, lift);
    if !matches!(result, Ok((_, RevokeOutcome::Changed))) {
        let _ = std::fs::remove_file(&tmp);
        return result;
    }
    // Until its directory is synced, a crash can take the rename back
    // after the revocation was reported made.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    result
}

/// `revoke_command` with `tmp` held: read, edit, check, and rename `tmp`
/// over `path`. The caller removes `tmp` on anything but a rename.
fn revoke_locked(
    path: &Path,
    tmp: &Path,
    mut file: std::fs::File,
    fp: [u8; 32],
    spelled: String,
    what: RevokeWhat,
    lift: bool,
) -> Result<(String, RevokeOutcome), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let identity = doc
        .get_mut("identity")
        .and_then(toml_edit::Item::as_table_mut)
        .ok_or_else(|| {
            format!(
                "{} has no [identity] section: identity login is off, so there is no key to revoke",
                path.display()
            )
        })?;
    let key = match what {
        RevokeWhat::Identity => "revoked_identities",
        RevokeWhat::Device => "revoked_devices",
    };
    if !identity.contains_key(key) {
        identity.insert(key, toml_edit::value(toml_edit::Array::new()));
    }
    let list = identity[key]
        .as_array_mut()
        .ok_or_else(|| format!("[identity] {key} is not a list"))?;
    // Compared as fingerprints rather than as text, so an entry written
    // in another case, or with the confusables the form tolerates, is
    // still the same key.
    let listed = |v: &toml_edit::Value| {
        v.as_str()
            .and_then(|s| hl_identity::Fingerprint::parse(s.trim()))
            .is_some_and(|f| f.0 == fp)
    };
    let present = list.iter().any(listed);
    let outcome = match (lift, present) {
        (false, true) | (true, false) => return Ok((spelled, RevokeOutcome::Unchanged)),
        (false, false) => {
            list.push(spelled.as_str());
            RevokeOutcome::Changed
        }
        (true, true) => {
            list.retain(|v| !listed(v));
            RevokeOutcome::Changed
        }
    };
    let edited = doc.to_string();
    let config: Config = toml::from_str(&edited).map_err(|e| format!("{}: {e}", path.display()))?;
    check_config(&config)?;
    {
        use std::io::Write;
        file.write_all(edited.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    // Then the original's mode, which is what the renamed file will have
    // anyway: an operator who made it owner-only keeps it owner-only, and
    // one who made it group-readable is not surprised by 0600.
    let perms = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .permissions();
    std::fs::set_permissions(tmp, perms).map_err(|e| format!("{}: {e}", tmp.display()))?;
    // Renamed only on the way out, so `revoke_command` sees `Changed`
    // exactly when `tmp` is gone.
    std::fs::rename(tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((spelled, outcome))
}

fn build_identity(
    section: &IdentitySection,
    rotations_in_store: bool,
    auth: Arc<dyn hxd_core::AuthBackend>,
    core: Arc<Core>,
) -> Result<IdentityState, String> {
    let key = load_key(&section.key, "server identity")?;
    let new_accounts = match section.new_accounts.as_str() {
        "deny" => NewAccounts::Deny,
        "guest" => NewAccounts::Guest,
        "create" => NewAccounts::Create,
        other => return Err(format!("[identity] new_accounts: unknown value {other:?}")),
    };
    let unattested = match section.unattested.as_str() {
        "deny" => Unattested::Deny,
        "guest" => Unattested::Guest,
        "allow" => Unattested::Allow,
        other => return Err(format!("[identity] unattested: unknown value {other:?}")),
    };
    let mut registrar_keys = HashMap::new();
    for (host, b64) in &section.registrar_keys {
        let key = decode_key(b64).map_err(|e| format!("[identity] registrar_keys.{host}: {e}"))?;
        registrar_keys.insert(host.to_lowercase(), key);
    }
    let frozen = match section.frozen.as_str() {
        "deny" => hxd_ng_session::identity::Frozen::Deny,
        "guest" => hxd_ng_session::identity::Frozen::Guest,
        other => return Err(format!("[identity] frozen: unknown value {other:?}")),
    };
    let stale = match section.revocation_stale.as_str() {
        "cached" => hxd_ng_session::registrars::Stale::Cached,
        "guest" => hxd_ng_session::registrars::Stale::Guest,
        "deny" => hxd_ng_session::registrars::Stale::Deny,
        other => {
            return Err(format!(
                "[identity] revocation_stale: unknown value {other:?}"
            ))
        }
    };
    if section.revocation_max_age == 0 {
        return Err(
            "[identity] revocation_max_age must be at least 1: at 0 no list is ever current".into(),
        );
    }
    let trusted: Vec<String> = section
        .trusted_registrars
        .iter()
        .map(|h| h.to_lowercase())
        .collect();
    let mut registrar_urls = HashMap::new();
    for (host, url) in &section.registrar_urls {
        hxd_fetch::check_url(url).map_err(|e| format!("[identity] registrar_urls.{host}: {e}"))?;
        let host = host.to_lowercase();
        if !registrar_keys.contains_key(&host) && !trusted.contains(&host) {
            tracing::warn!(
                "[identity] registrar_urls.{host}: not a trusted registrar, so never asked"
            );
        }
        registrar_urls.insert(host, url.clone());
    }
    let registrars = (!registrar_keys.is_empty() || !trusted.is_empty()).then(|| {
        Arc::new(hxd_ng_session::registrars::Registrars::new(
            hxd_ng_session::registrars::RegistrarsConfig {
                keys: registrar_keys.clone(),
                trusted,
                urls: registrar_urls,
                timeout: Duration::from_secs(section.registrar_timeout),
                max_age: Duration::from_secs(section.revocation_max_age),
                stale,
                user_agent: format!("hxd-ng/{}", env!("CARGO_PKG_VERSION")),
            },
            core.record_cache().unwrap_or_else(|| {
                Arc::new(hxd_core::identity_records::MemoryRecordCache::default())
            }),
            core.clock().clone(),
        ))
    });
    let default_access = match &section.default_access {
        None => None,
        Some(named) => {
            let mut bits = hxd_core::AccessBits::empty();
            for (key, on) in named {
                if !on {
                    continue;
                }
                match hxd_auth_file::named_bit(key) {
                    Some(b) => bits = bits.with(b),
                    None => {
                        return Err(format!(
                            "[identity.default_access]: unknown access key {key:?}"
                        ))
                    }
                }
            }
            Some(bits)
        }
    };
    if section.new_accounts != "create" && section.default_access.is_some() {
        tracing::warn!("[identity] default_access has no effect unless new_accounts = create");
    }
    let mut hosts = Vec::new();
    for h in &section.hosts {
        let host = hl_identity::proof::canonical_host(h)
            .ok_or_else(|| format!("[identity] hosts: {h:?} is not host[:port]"))?;
        hosts.push(host);
    }
    if hosts.is_empty() && !section.login_proof_v1 {
        return Err(
            "[identity] hosts is empty, so no identity could log in: a login proof \
             names the host it was made for, and this server answers as none \
             (hotline-ng-auth.md §6.2). Set [identity] hosts to the names clients \
             reach this server by, as host[:port] with the port left off for 80 \
             and 443, e.g. hosts = [\"hl.example\"] (HXD_IDENTITY_HOSTS in the \
             Docker image); or, to keep accepting clients that sign the old proof \
             for now, set [identity] login_proof_v1 = true, whose proofs a \
             relaying server can forward"
                .into(),
        );
    }
    if hosts.is_empty() {
        tracing::warn!(
            "[identity] hosts is empty: no challenge is signed and no v2 login proof \
             accepted, so hlid and clients that sign v2 cannot log in with an identity \
             here, and the v1 clients that can are relayable; list the names clients \
             reach this server by (hotline-ng-auth.md §6.2)"
        );
    }
    let state = IdentityState::new(
        key,
        IdentityConfig {
            new_accounts,
            allow_list: section.allow_list.clone(),
            min_attestation_age: section.min_attestation_age,
            unattested,
            registrar_keys,
            clock_skew: section.clock_skew,
            trtp: section.trtp,
            default_access,
            max_new_accounts_per_hour: Some(section.max_new_accounts_per_hour),
            anchors: match rotations_in_store {
                _ if section.successors.as_os_str().is_empty() => None,
                true => Some(hxd_ng_session::AnchorsIn::Store),
                false => Some(hxd_ng_session::AnchorsIn::File(section.successors.clone())),
            },
            frozen,
            banned_registrars: section
                .banned_registrars
                .iter()
                .map(|h| h.to_lowercase())
                .collect(),
            newcomer_delay: section.newcomer_delay,
            hosts,
            login_proof_v1: section.login_proof_v1,
            classic_hosts: section.classic_hosts()?,
            classic_proof: section.classic_proof()?,
        },
        auth,
        core,
    );
    state
        .set_handovers(handover::load(section)?)
        .map_err(|e| format!("[identity] handovers: {e}"))?;
    Ok(match registrars {
        Some(registrars) => state.with_registrars(registrars),
        None => state,
    })
}

/// Config-level checks a `Deserialize` can't make: sections whose
/// meaning depends on another section's presence, and values whose
/// validity depends on more than their own type.
///
/// Run before anything is built, so the operator hears about it at
/// startup rather than wondering why identity does nothing, or why
/// messages never arrive.
pub fn check_config(config: &Config) -> Result<(), String> {
    let suffix = &config.server.bot_suffix;
    // Printable ASCII, so it reads the same in Mac Roman and UTF-8 and can
    // be told in a name as it is sent, and no `?`, which Mac Roman writes
    // for what it cannot; and apart from the name, so a user's own nick
    // is never one with it.
    if !suffix.is_empty()
        && (suffix.len() > BOT_SUFFIX_MAX
            || !suffix
                .bytes()
                .all(|b| b == b' ' || (b.is_ascii_graphic() && b != b'?'))
            || suffix.trim().is_empty()
            || suffix.starts_with(|c: char| c.is_ascii_alphanumeric()))
    {
        return Err(format!(
            "[server] bot_suffix is up to {BOT_SUFFIX_MAX} printable ASCII characters, \
             not all spaces and with no `?`, beginning with a space or a mark rather than a \
             letter or digit: \" [bot]\", say"
        ));
    }
    if !config.server.classic {
        let refused = [
            (
                config.ng.is_none(),
                "[server] classic = false needs [ng]: without either frontend nothing \
                 listens for clients",
            ),
            (
                config.link.is_some(),
                "[link] needs [server] classic: links are made on the classic TLS port",
            ),
            (
                config.tls.is_some(),
                "[tls] needs [server] classic: it serves the classic wire, which \
                 classic = false turns off",
            ),
            (
                config.tracker.is_some(),
                "[tracker] needs [server] classic: trackers list the classic port, which \
                 classic = false does not open",
            ),
            (
                config.files.as_ref().is_some_and(|f| f.bind.is_some()),
                "[files] bind needs [server] classic: it is the classic clients' transfer \
                 port, and ng clients transfer on the ng port",
            ),
        ];
        if let Some((_, why)) = refused.iter().find(|(refused, _)| *refused) {
            return Err((*why).into());
        }
    }
    if config.identity.is_some() && config.ng.is_none() {
        return Err(
            "[identity] needs [ng]: the identity endpoints and the TRTP tunnel are \
             served by the ng listener, so [identity] without [ng] does nothing"
                .into(),
        );
    }
    if let Some(identity) = &config.identity {
        identity.revocations()?;
        identity.classic_hosts()?;
        identity.classic_proof()?;
    }
    if config.server.logins_in_flight == 0
        || config.server.logins_in_flight > tokio::sync::Semaphore::MAX_PERMITS
    {
        return Err("[server] logins_in_flight must be at least 1, and not absurd".into());
    }
    config.limits.conn_limits()?;
    config.limits.http_limits()?;
    config.limits.flood_limits(config.server.ban_time)?;
    if let Some(voice) = &config.voice {
        voice.voice_limits()?;
    }
    config.limits.request_limits()?;
    config.limits.login_limits()?;
    if config.server.queue_budget() == 0 {
        return Err(
            "[server] queue_budget_mb must be at least 1, and small enough to count in bytes"
                .into(),
        );
    }
    registrar::check(config)?;
    tls::check(config)?;
    banner::check(config)?;
    metrics::check(config)?;
    link::check(config)?;
    if let Some(inbox) = &config.inbox {
        inbox.policy().check()?;
    }
    if let Some(reactions) = &config.reactions {
        reactions.policy()?;
        if reactions.enabled && config.history.is_none() {
            return Err("[reactions] needs [history]: reactions are kept beside the lines".into());
        }
    }
    if let Some(emoji) = &config.emoji {
        emoji.policy()?;
    }
    if let Some(messaging) = &config.messaging {
        messaging.policy(&config.limits)?;
        if messaging.enabled && config.inbox.is_none() {
            return Err("[messaging] needs [inbox]: instant messages are kept there".into());
        }
    }
    if let Some(history) = &config.history {
        if !(1..=200).contains(&history.max_page) {
            return Err("[history] max_page must be between 1 and 200".into());
        }
    }
    if let Some(news) = &config.news {
        news.check()?;
    }
    if let Some(push) = &config.push {
        if push.max_devices == 0 {
            return Err("[push] max_devices must be at least 1".into());
        }
    }
    if let Some(system) = &config.system {
        system.check()?;
    }
    if let Some(moderation) = &config.moderation {
        moderation.check()?;
    }
    if let Some(files) = &config.files {
        if !matches!(
            (&files.manifest, &files.origin, &files.root),
            (Some(_), Some(_), None) | (None, None, Some(_))
        ) {
            return Err(
                "[files] requires either root, or both manifest and origin, but never both modes"
                    .into(),
            );
        }
        if files.max_file_size == 0 {
            return Err("[files] max_file_size must be non-zero".into());
        }
        if files.max_entries == 0
            || files.max_concurrent == 0
            || files.max_partial_bytes == 0
            || files.max_partials == 0
            || files.max_partials_per_account == 0
        {
            return Err(
                "[files] size, entry, concurrency, and partial limits must be non-zero".into(),
            );
        }
        if files.max_references == 0
            || files.max_references_per_session == 0
            || files.max_references_per_account == 0
            || files.max_downloads == 0
            || files.max_downloads_per_session == 0
            || files.max_downloads_per_account == 0
        {
            return Err("[files] registry limits must be non-zero".into());
        }
        if files.request_timeout == 0
            || files.reference_ttl == 0
            || files.download_ttl == 0
            || files.handshake_timeout == 0
            || files.idle_timeout == 0
            || files.partial_ttl == 0
            || files.upload_timeout == 0
        {
            return Err("[files] timeout and TTL values must be non-zero".into());
        }
        if !(1..=64).contains(&files.max_depth) {
            return Err("[files] max_depth must be between 1 and 64".into());
        }
    }
    if let Some(tracker) = &config.tracker {
        tracker.check(&config.server.name)?;
    }
    if let Some(avatars) = &config.avatars {
        avatars.check()?;
    }
    config.rooms.check()?;
    Ok(())
}

fn open_sqlite(
    path: &Path,
    sync: hxd_store_sqlite::Synchronous,
) -> Result<Arc<hxd_store_sqlite::SqliteStore>, String> {
    open_sqlite_with(path, |p| hxd_store_sqlite::SqliteStore::open(p, sync))
}

/// [`open_sqlite`], with the store opened by `open`.
fn open_sqlite_with(
    path: &Path,
    open: impl FnOnce(&Path) -> Result<hxd_store_sqlite::SqliteStore, hxd_core::StoreError>,
) -> Result<Arc<hxd_store_sqlite::SqliteStore>, String> {
    // History and inbox bodies are both cleartext. Create the main file
    // private before SQLite opens it, then apply the same mode to WAL
    // sidecars after migration.
    #[cfg(unix)]
    if !path.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let store = Arc::new(open(path).map_err(|e| format!("{}: {e}", path.display()))?);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_os_string();
            p.push(suffix);
            let p = PathBuf::from(p);
            if p.exists() {
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| format!("{}: {e}", p.display()))?;
            }
        }
    }
    Ok(store)
}

struct RuntimeStores {
    layout: store::Layout,
    /// The accounts, where they are served from the core file.
    accounts: Option<Arc<Accounts>>,
    inbox: Option<Arc<dyn hxd_core::MessageStore>>,
    /// In the inbox's file, where its block list was.
    relationships: Option<Arc<dyn hxd_core::RelationshipStore>>,
    history: Option<Arc<dyn hxd_core::ChatLog>>,
    news: Option<Arc<dyn hxd_core::NewsStore>>,
    devices: Option<Arc<dyn hxd_core::PushStore>>,
    moderation: Arc<dyn hxd_core::ModerationStore>,
    records: Arc<dyn hxd_core::identity_records::RecordCache>,
    avatars: Option<Arc<dyn hxd_core::AvatarStore>>,
    /// In the core file, which `hxd emoji` writes.
    emoji: Arc<dyn hxd_core::emoji::EmojiStore>,
    /// The core file and each configured separate store, for the jobs'
    /// writers.
    jobs: (
        Arc<dyn hxd_core::account_store::AccountStore>,
        hxd_core::outbox::JobStores,
    ),
    /// The chat log's store as itself, for the tests to ask how it was
    /// opened.
    #[cfg(test)]
    history_sqlite: Option<Arc<hxd_store_sqlite::SqliteStore>>,
}

/// [`open_runtime_stores_to`] the whole way, the accounts left to files.
#[cfg(test)]
fn open_runtime_stores(config: &Config) -> Result<RuntimeStores, String> {
    open_runtime_stores_to(config, store::Stamp::All, None)
}

/// A start's opening of its stores, its checks, replay and stamping, run
/// no further than `stamp`, as a crash would leave it: what the tests'
/// interrupted starts are.
#[doc(hidden)]
pub fn start_stores(config: &Config, stamp: store::Stamp) -> Result<(), String> {
    open_runtime_stores_to(config, stamp, None).map(drop)
}

/// A start's stores opened with the accounts served from the core file,
/// as far as `stop`: what the tests of the import at start drive.
#[doc(hidden)]
pub fn start_accounts(config: &Config, stop: import::Stop) -> Result<Arc<Accounts>, String> {
    let stores = open_runtime_stores_to(config, store::Stamp::All, Some(stop))?;
    Ok(stores.accounts.expect("asked for"))
}

/// Open the core file and the databases the config places beside it,
/// **one store object per file** however many sections name it, public
/// chat's excepted. Two objects opened alike on one file would be two
/// checkpointers taking turns at its checkpoint lock, and two connections
/// whose writes wait five seconds for each other where one mutex waited
/// as long as it took -- for no better reason than a config that spelled a
/// path twice. Public chat's second store on a file is opened for its own
/// sake, and as the second: `SqliteStore::open_beside`, which leaves the
/// checkpoints to the first and waits for its writes.
///
/// `accounts`, where given, serves the accounts from the core file, its
/// import or first guest made before the stores' jobs are replayed, so a
/// job the import writes is applied at the start that wrote it.
fn open_runtime_stores_to(
    config: &Config,
    stamp: store::Stamp,
    accounts: Option<import::Stop>,
) -> Result<RuntimeStores, String> {
    use hxd_store_sqlite::{SqliteStore, Synchronous};
    use store::Store;
    // Before any file is made, so a config naming no core file leaves none.
    if accounts.is_some() {
        import::named(config)?;
    }
    let layout = store::Layout::resolve(config)?;
    let placed = |s: Store, on: bool| on.then(|| layout.path(s).map(Path::to_path_buf))?;
    // Every path is resolved before any file is opened: opening creates
    // the file, and a path compared before and after its file exists is
    // resolved two different ways.
    let keyed = |p: Option<PathBuf>| -> Result<Option<(PathBuf, PathBuf)>, String> {
        p.map(|p| Ok((database_path(&p)?, p))).transpose()
    };
    let core_key = database_path(&layout.core)?;
    let history_path = keyed(placed(Store::History, config.history.is_some()))?;
    let news_path = keyed(placed(Store::News, config.news.is_some()))?;
    let push_path = keyed(placed(Store::Push, config.push.is_some()))?;
    let avatars_path = keyed(placed(Store::Avatars, config.avatars.is_some()))?;

    // The core first, with its `sync`: it holds what asked for durability.
    // Each store is checked against it before anything of the stores is
    // written, then the files to make are made whole and placed.
    let core = layout.open_core(true)?;
    let made = store::check(&layout, config, &core)?;
    store::make(&layout, &core, &made)?;
    layout.place(&core)?;
    let accounts = (accounts.map(|stop| import::open(config, core.clone(), stop)))
        .transpose()?
        .map(Arc::new);
    let mut opened: Vec<(PathBuf, Arc<SqliteStore>)> = vec![(core_key.clone(), core.clone())];
    let mut open = |(key, path): &(PathBuf, PathBuf)| -> Result<Arc<SqliteStore>, String> {
        if let Some((_, store)) = opened.iter().find(|(k, _)| k == key) {
            return Ok(store.clone());
        }
        let store = open_sqlite(path, Synchronous::Normal)?;
        opened.push((key.clone(), store.clone()));
        Ok(store)
    };
    let news = news_path.as_ref().map(&mut open).transpose()?;
    let devices = push_path.as_ref().map(&mut open).transpose()?;
    let avatars = avatars_path.as_ref().map(&mut open).transpose()?;
    // Public chat gets a connection of its own, on a shared file too:
    // every line is committed under the log's lock, and on the shared
    // connection it waited behind whatever else the file was doing — a
    // news search, an inbox flush, a report listing — for as long as that
    // took. With a connection of its own it waits only for another write
    // to commit, which is what SQLite serializes; reads never block it.
    // `synchronous` is a connection's, not a file's: the core's where
    // the two share a file, which is what the shared connection had.
    //
    // Opened last, so it knows whether any other section's store is on
    // its file, and is then opened beside that one: no checkpointer of
    // its own, and a wait for that store's writes as long as the shared
    // mutex's was, rather than a failed commit (`open_beside`).
    let history = match &history_path {
        Some((key, path)) => {
            let sync = if *key == core_key {
                layout.sync
            } else {
                Synchronous::Normal
            };
            let store = match opened.iter().find(|(k, _)| k == key) {
                Some((_, first)) => {
                    open_sqlite_with(path, |p| SqliteStore::open_beside(p, sync, first))?
                }
                None => open_sqlite(path, sync)?,
            };
            Some(store)
        }
        None => None,
    };
    let files: Vec<(Store, Arc<SqliteStore>)> = [
        (Store::History, &history),
        (Store::News, &news),
        (Store::Push, &devices),
        (Store::Avatars, &avatars),
    ]
    .into_iter()
    .filter_map(|(s, f)| Some((s, f.clone()?)))
    .collect();
    store::prepare(&layout, &core, &files, stamp)?;
    let job = |s: Store| {
        let file = files.iter().find(|(f, _)| *f == s);
        file.map(|(_, f)| f.clone() as Arc<dyn hxd_core::outbox::JobStore>)
    };
    let jobs = hxd_core::outbox::JobStores {
        history: job(Store::History),
        news: job(Store::News),
        avatars: job(Store::Avatars),
        push: job(Store::Push),
    };
    let news = news.map(|s| s as Arc<dyn hxd_core::NewsStore>);
    let devices = devices.map(|s| s as Arc<dyn hxd_core::PushStore>);
    let avatars = avatars.map(|s| s as Arc<dyn hxd_core::AvatarStore>);
    let inbox = config.inbox.as_ref().map(|_| core.clone());
    Ok(RuntimeStores {
        layout,
        accounts,
        inbox: inbox.clone().map(|s| s as Arc<dyn hxd_core::MessageStore>),
        relationships: inbox.map(|s| s as Arc<dyn hxd_core::RelationshipStore>),
        #[cfg(test)]
        history_sqlite: history.clone(),
        history: history.map(|h| h as Arc<dyn hxd_core::ChatLog>),
        news,
        devices,
        moderation: core.clone(),
        // Beside the bans: what the registrars publish refuses keys as a
        // ban does.
        records: core.clone(),
        avatars,
        emoji: core.clone(),
        jobs: (core, jobs),
    })
}

/// Resolve enough of a possibly-new database path to compare two spellings.
///
/// The database itself need not exist yet, so canonicalise its parent and
/// put the final component back. This catches `db` versus `./db` and a
/// symlinked directory without creating either file just to compare them.
fn database_path(path: &Path) -> Result<PathBuf, String> {
    if path.exists() {
        return path
            .canonicalize()
            .map_err(|e| format!("{}: {e}", path.display()));
    }
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} is not a database filename", path.display()))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent
        .canonicalize()
        .map(|parent| parent.join(name))
        .map_err(|e| format!("{}: {e}", parent.display()))
}

/// Open the inbox, which is in the core file, the way startup does,
/// migration included: what `inbox purge` needs when it is about to write.
fn open_inbox(config: &Config) -> Result<Option<Arc<hxd_store_sqlite::SqliteStore>>, String> {
    if config.inbox.is_none() {
        return Ok(None);
    }
    store::Layout::resolve(config)?.open_core(false).map(Some)
}

/// Where `store` is kept, as the server places it, for a command that
/// cleans up after an account: `None` where it never was.
fn placed(config: &Config, store: store::Store) -> Result<Option<PathBuf>, String> {
    Ok(store::Layout::resolve(config)?
        .path(store)
        .map(Path::to_path_buf))
}

/// What an operator command finds where the inbox database should be.
enum InboxKind {
    /// No `[inbox]` section at all.
    Unconfigured,
    /// Configured, and no file there yet.
    Missing(PathBuf),
    At(PathBuf),
}

fn open_inbox_kind(config: &Config) -> Result<InboxKind, String> {
    store::Layout::resolve(config)?;
    let Some(section) = &config.inbox else {
        return Ok(InboxKind::Unconfigured);
    };
    Ok(if section.db.exists() {
        InboxKind::At(section.db.clone())
    } else {
        InboxKind::Missing(section.db.clone())
    })
}

/// A handle that reads and does not write, for `--dry-run`.
fn open_read_only(path: &Path) -> Result<Arc<hxd_store_sqlite::SqliteStore>, String> {
    let store = hxd_store_sqlite::SqliteStore::open_read_only(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Arc::new(store))
}

/// `hxd inbox purge <login> [--fingerprint HEX]`: take an account's mail
/// and relationships with it (`docs/private-messages.md` §4,
/// `docs/instant-messaging.md` §6), and its news subscriptions,
/// which are keyed the same way (`docs/news.md` §10.2).
///
/// Deleting an account is `rm accounts/alice.toml`, which leaves the
/// login free for someone else — and, without this, leaves the previous
/// holder's mail sitting in a login-keyed mailbox for the next `alice` to
/// inherit. The store has always had `purge`; nothing called it.
///
/// The account file is read when it is still there, so an identity-linked
/// mailbox is purged by its fingerprint rather than by a login that no
/// longer addresses it. For an account already deleted, pass
/// `--fingerprint` — the value from its `[identity]` table, which is the
/// 52-character form an operator can actually copy from a file or a log.
pub fn inbox_purge(
    config: &Config,
    login: &str,
    fingerprint: Option<&str>,
    dry_run: bool,
) -> Result<usize, String> {
    // `open_inbox` creates the database when it is missing and migrates
    // it when it is not, the way startup does. Both are wrong for an
    // operator command, and `--dry-run`'s whole promise is that it
    // changes nothing — a dry run against a server one version back was
    // doing the schema upgrade the operator was still deciding about,
    // and against a server with no mail yet it left a file behind.
    //
    // So: the file first, then a handle that matches what the command is
    // for.
    let fingerprint = match fingerprint {
        Some(text) => Some(parse_fingerprint(text)?),
        None => None,
    };
    store::check_command(config)?;
    let mailbox = match fingerprint {
        Some(fp) => hxd_core::inbox::Mailbox::identified(login.to_ascii_lowercase(), fp),
        None => {
            let accounts = accounts::directory(config)?;
            // The account's own view of its mailbox where it still
            // exists, so a linked one is purged by fingerprint.
            (accounts.inbox_account(login))
                .unwrap_or_else(|| hxd_core::inbox::Mailbox::login(login.to_ascii_lowercase()))
        }
    };
    // The news and push halves need no inbox: either may keep a
    // database of its own, and a later holder of the login must not
    // inherit what the previous one followed, or their phone, on a
    // server that keeps no mail.
    let others = [
        store::Store::News,
        store::Store::Push,
        store::Store::History,
    ]
    .into_iter()
    .map(|s| placed(config, s))
    .collect::<Result<Vec<_>, _>>()?
    .iter()
    .any(|p| p.as_ref().is_some_and(|p| p.exists()));
    let mail = match (dry_run, open_inbox_kind(config)?) {
        (_, InboxKind::Unconfigured | InboxKind::Missing(_)) if others => 0,
        (_, InboxKind::Unconfigured) => {
            return Err("[inbox] is not configured; there is nothing to purge".into())
        }
        (_, InboxKind::Missing(path)) => {
            return Err(format!(
                "{}: no inbox database, so there is nothing to purge",
                path.display()
            ))
        }
        // What `purge` would take: everything in the mailbox, read or
        // not. Deleting mail is not undoable and the operator has just
        // deleted the account file, so it is worth being able to look
        // first.
        (true, InboxKind::At(path)) => {
            let store = open_read_only(&path)?;
            store
                .message_reactions_held(&mailbox)
                .map_err(|e| e.to_string())?
                + hxd_core::MessageStore::purge_count(&*store, &mailbox)
                    .map_err(|e| e.to_string())?
                + hxd_core::RelationshipStore::purge_count(&*store, &mailbox)
                    .map_err(|e| e.to_string())?
        }
        (false, InboxKind::At(_)) => match open_inbox(config)? {
            Some(store) => {
                store
                    .message_reactions_held(&mailbox)
                    .map_err(|e| e.to_string())?
                    + hxd_core::MessageStore::purge(&*store, &mailbox).map_err(|e| e.to_string())?
                    + hxd_core::RelationshipStore::purge(&*store, &mailbox)
                        .map_err(|e| e.to_string())?
            }
            None => return Err("[inbox] is not configured; there is nothing to purge".into()),
        },
    };
    Ok(mail
        + purge_news_subs(config, &mailbox, dry_run)?
        + purge_devices(config, &mailbox, dry_run)?
        + purge_reactions(config, &mailbox, dry_run)?)
}

/// The reactions half of a purge (`docs/hotline-ng.md` §7.3): keyed as
/// mail is, so a later holder of the login does not hold the previous
/// one's. Counted on a dry run.
fn purge_reactions(
    config: &Config,
    mailbox: &hxd_core::inbox::Mailbox,
    dry_run: bool,
) -> Result<usize, String> {
    let Some(path) = placed(config, store::Store::History)?.filter(|p| p.exists()) else {
        return Ok(0);
    };
    let store = match dry_run {
        true => open_read_only(&path)?,
        false => open_sqlite(&path, hxd_store_sqlite::Synchronous::Normal)?,
    };
    let held = store.reactions_held(mailbox).map_err(|e| e.to_string())?;
    if !dry_run {
        hxd_core::ChatLog::forget_reactions(&*store, mailbox, SystemTime::UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
    }
    Ok(held)
}

/// The news half of a purge. Subscriptions are keyed as mail is
/// (`docs/news.md` §10.2), so a later holder of the login must not
/// inherit those either — and a later holder would be rung about threads
/// the previous one followed. Counted on a dry run, the way mail is.
fn purge_news_subs(
    config: &Config,
    mailbox: &hxd_core::inbox::Mailbox,
    dry_run: bool,
) -> Result<usize, String> {
    let Some(path) = placed(config, store::Store::News)?.filter(|p| p.exists()) else {
        return Ok(0);
    };
    if dry_run {
        let store = hxd_store_sqlite::SqliteStore::open_read_only(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        return hxd_core::NewsStore::subscriptions(&store, mailbox)
            .map(|subs| subs.len())
            .map_err(|e| e.to_string());
    }
    let store = open_sqlite(&path, hxd_store_sqlite::Synchronous::Normal)?;
    hxd_core::NewsStore::subs_purge(&*store, mailbox).map_err(|e| e.to_string())
}

/// The push half of a purge (`docs/webpush-gateway.md` §2). Devices are
/// keyed as mail is, so a later holder of the login must not inherit the
/// previous one's phone — which would be that phone buzzing for a
/// stranger's private messages, the failure the mailbox rule exists to
/// prevent. Counted on a dry run, the way mail and subscriptions are.
fn purge_devices(
    config: &Config,
    mailbox: &hxd_core::inbox::Mailbox,
    dry_run: bool,
) -> Result<usize, String> {
    let Some(path) = placed(config, store::Store::Push)?.filter(|p| p.exists()) else {
        return Ok(0);
    };
    if dry_run {
        let store = hxd_store_sqlite::SqliteStore::open_read_only(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        // Every device, expired ones included: a dry run reports what a
        // purge would take, and a purge takes them all.
        return hxd_core::PushStore::devices(&store, mailbox, SystemTime::UNIX_EPOCH)
            .map(|d| d.len())
            .map_err(|e| e.to_string());
    }
    let store = open_sqlite(&path, hxd_store_sqlite::Synchronous::Normal)?;
    hxd_core::PushStore::devices_purge(&*store, mailbox)
        .map(|d| d.len())
        .map_err(|e| e.to_string())
}

/// `hxd friends retire --unlinked-for <days>`: each identity an unlink
/// left with no account linking it at least `days` ago, owed its retire,
/// as `[messaging] unlinked_retention_days` owes one: its friendships
/// end, each friend told, and what else it keeps here goes, its blocks and
/// withdrawals aside, by the server's next owed-work tick, or its start's.
/// With `dry_run`, nothing is written. Answers each identity, with when it
/// was orphaned and its friendships.
pub fn friends_retire(config: &Config, days: u64, dry_run: bool) -> Result<Vec<String>, String> {
    use hxd_core::relationships::{Cause, Part, Report, Work};
    use hxd_core::RelationshipStore;
    if days > MAX_REQUEST_RETENTION_DAYS {
        return Err(format!(
            "--unlinked-for must be 1 to {MAX_REQUEST_RETENTION_DAYS}"
        ));
    }
    if !config.messaging.as_ref().is_some_and(|m| m.enabled) {
        return Err("[messaging] is off; there is nothing to retire".into());
    }
    let path = match open_inbox_kind(config)? {
        InboxKind::At(path) => path,
        InboxKind::Unconfigured => {
            return Err("[inbox] is not configured; there is nothing to retire".into())
        }
        InboxKind::Missing(path) => {
            return Err(format!(
                "{}: no inbox database, so nothing to retire",
                path.display()
            ))
        }
    };
    // An accounts directory that is not there would read as every
    // identity unlinked.
    if !accounts::in_store(config)? {
        std::fs::read_dir(&config.paths.accounts)
            .map_err(|e| format!("{}: {e}", config.paths.accounts.display()))?;
    }
    let store = match dry_run {
        true => open_read_only(&path)?,
        false => open_inbox(config)?.ok_or("[inbox] is not configured")?,
    };
    let now = std::time::SystemTime::now();
    let by = now - Duration::from_secs(days * 24 * 3600);
    let auth = accounts::directory(config)?;
    let owing: Vec<[u8; 32]> = (store.owed().map_err(|e| e.to_string())?.into_iter())
        .filter_map(|o| match o.work {
            Work::Retire { key, .. } => Some(key),
            _ => None,
        })
        .collect();
    let (mut found, mut parts) = (Vec::new(), Vec::new());
    for (key, since) in store.orphans(by).map_err(|e| e.to_string())? {
        // Linked again by hand: no orphan, whatever its clock says.
        let linked = auth.account_by_key(&key);
        if linked.map_err(|e| e.to_string())?.is_some() {
            continue;
        }
        let me = hxd_core::inbox::Mailbox::identified("", key);
        let rows = store.relationships(&me, now).map_err(|e| e.to_string())?;
        let friends = rows.iter().filter(|r| r.friendship.is_some()).count();
        let ago = now.duration_since(since).unwrap_or_default().as_secs() / (24 * 3600);
        let fp = hl_identity::Fingerprint(key);
        found.push(format!(
            "{fp}: orphaned {ago} days ago, {friends} friendships"
        ));
        if !owing.contains(&key) {
            parts.push(Part::Owe(Work::Retire { key, by }, Cause::Unlinked));
        }
    }
    if !dry_run && !parts.is_empty() {
        store
            .write(&parts, &Report::none())
            .map_err(|e| e.to_string())?;
    }
    Ok(found)
}

/// `hxd news-reindex`: rebuild the news search index from the articles
/// (`docs/news.md` §6.4) — the repair for an index that has drifted.
///
/// It opens the database the way startup does, migration included: an
/// index is only rebuilt on a schema that has one. The database must
/// already exist, though; a reindex that created an empty one would be
/// an operator's typo answered with a new file.
pub fn news_reindex(config: &Config) -> Result<u64, String> {
    if config.news.is_none() {
        return Err("[news] is not configured; there is no index to rebuild".into());
    }
    let path = placed(config, store::Store::News)?.ok_or("[news] names no database")?;
    if !path.exists() {
        return Err(format!(
            "{}: no news database, so there is nothing to index",
            path.display()
        ));
    }
    let store = open_sqlite(&path, hxd_store_sqlite::Synchronous::Normal)?;
    hxd_core::NewsStore::reindex(&*store).map_err(|e| e.to_string())
}

/// `hxd news feeds`: every feed the news database remembers, one block
/// each — what it holds, when it last fetched, and what went wrong since
/// (`docs/news-feeds.md` §10).
pub fn news_feeds(config: &Config) -> Result<String, String> {
    let path = placed(config, store::Store::News)?
        .ok_or("[news] is not configured; there are no feeds")?;
    if !path.exists() {
        return Err(format!("{}: no news database yet", path.display()));
    }
    let store = hxd_store_sqlite::SqliteStore::open_read_only(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let feeds = hxd_core::NewsStore::feeds(&store).map_err(|e| e.to_string())?;
    if feeds.is_empty() {
        return Ok("no feeds".into());
    }
    let unix = |t: std::time::SystemTime| {
        t.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    Ok(feeds
        .iter()
        .map(|f| {
            let fetched = match f.state.last_ok {
                Some(at) => format!("last fetched {}", unix(at)),
                None => "never fetched".into(),
            };
            let mut block = format!(
                "{} {}\n  {} articles, {} items seen, {fetched}",
                f.name, f.url, f.articles, f.items
            );
            if let Some(why) = &f.state.last_error {
                block.push_str(&format!(
                    "\n  failing: {} in a row, last: {why}",
                    f.state.failures
                ));
            }
            block
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// A fingerprint as an operator has it: the 52-character Crockford form
/// the account file's `[identity]` table and the roster both show, or
/// raw hex for anyone reading it out of a hash. Crockford first — the
/// tooling that tells the operator to run this prints that form, and
/// requiring hex meant `rm alice.toml` left the mailbox unpurgeable.
// Not behind `inbox`: `hxd identity revoke` reads fingerprints too.
pub(crate) fn parse_fingerprint(text: &str) -> Result<[u8; 32], String> {
    let text = text.trim();
    if let Some(fp) = hl_identity::Fingerprint::parse(text) {
        return Ok(fp.0);
    }
    let hex: Option<Vec<u8>> = (text.len() == 64 && text.is_ascii())
        .then(|| {
            (0..32)
                .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok())
                .collect()
        })
        .flatten();
    hex.and_then(|v| <[u8; 32]>::try_from(v).ok())
        .ok_or_else(|| {
            "--fingerprint must be the account file's 52-character form, or 64 hex characters"
                .to_string()
        })
}

/// Retention: drop unread messages older than their window, and read ones
/// read longer ago than theirs. Runs beside the ng frontend's detached
/// sweeper, but is not its business — a legacy-only server has inboxes too.
pub async fn inbox_pruner(core: Arc<Core>) {
    // Hourly: retention is measured in days, so anything finer is work
    // for its own sake.
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        // On the blocking pool like every other store call: this is a
        // `DELETE` with a five-second busy timeout, and an external
        // `sqlite3` holding a write lock would otherwise stall every
        // session the reactor thread is carrying.
        let core = core.clone();
        let gone = crate::spawn_blocking("prune", move || core.prune_inbox())
            .await
            .unwrap_or(0);
        if gone > 0 {
            tracing::debug!(gone, "inbox messages pruned");
        }
    }
}

/// Public-chat retention, kept off the request and append paths.
pub async fn history_pruner(core: Arc<Core>, max_lines: u32, max_days: u32) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let core = core.clone();
        let max_age = (max_days != 0).then(|| Duration::from_secs(u64::from(max_days) * 24 * 3600));
        let gone = crate::spawn_blocking("prune", move || {
            core.prune_history(max_lines as usize, max_age)
        })
        .await
        .unwrap_or(0);
        if gone > 0 {
            tracing::debug!(gone, "chat-history lines pruned");
        }
    }
}

/// News retention: whole threads whose last post is older than `[news]
/// retain_days`, then the attachment sweep — abandoned stages, and files
/// no row keeps (`docs/news.md` §7.2) — and the feeds' items long gone
/// from their feeds (`docs/news-feeds.md` §6). Hourly and on the blocking pool,
/// like the other two — never on the request path.
pub async fn news_pruner(core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let core = core.clone();
        let gone = crate::spawn_blocking("prune", move || {
            let gone = core.prune_news();
            match core.news_expire_attachments(SystemTime::now()) {
                // A server without `[news.attach]`, which prunes anyway.
                Ok(_) | Err(hxd_core::NewsError::Disabled) => {}
                Err(e) => tracing::warn!("news attachment sweep: {e:?}"),
            }
            if let Err(e) = core.news_feeds_forget(SystemTime::now()) {
                tracing::warn!("news feed sweep: {e:?}");
            }
            gone
        })
        .await
        .unwrap_or(0);
        if gone > 0 {
            tracing::debug!(gone, "news articles pruned");
        }
    }
}

/// Avatar retention: identities' avatars not seen within `[avatars]
/// identity_retain_days` (`docs/avatars.md` §2). Hourly and on the
/// blocking pool, like the others.
pub async fn avatar_pruner(core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let core = core.clone();
        let gone = crate::spawn_blocking("prune", move || core.prune_avatars(SystemTime::now()))
            .await
            .unwrap_or(0);
        if gone > 0 {
            tracing::debug!(gone, "identity avatars pruned");
        }
    }
}

/// Tells each login's friends of its presence once a burst of changes
/// has settled (`hxd_core::Core::presence_flush`).
pub async fn presence_flusher(core: Arc<Core>) {
    let wake = core.presence_wake();
    loop {
        match core.presence_flush(std::time::Instant::now()) {
            Some(due) => {
                tokio::select! {
                    _ = tokio::time::sleep_until(due.into()) => {}
                    _ = wake.notified() => {}
                }
            }
            None => wake.notified().await,
        }
    }
}

/// Tries again, every `every`, the friendship work a failed store call
/// left owed (`hxd_core::Core::owed_tick`), and with `identity` the
/// rotations left pending (`hxd_ng_session::IdentityState::owed_tick`).
pub async fn owed_ticker(
    core: Arc<Core>,
    identity: Option<Arc<hxd_ng_session::IdentityState>>,
    every: Duration,
) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let (core, identity) = (core.clone(), identity.clone());
        let _ = crate::spawn_blocking("prune", move || match identity {
            Some(identity) => identity.owed_tick(),
            None => core.owed_tick(),
        })
        .await;
    }
}

/// Sends each room's reactions once its batch is due
/// (`hxd_core::Core::reactions_flush`), measured on the core's clock, off
/// the runtime's workers since a batch takes a room's serial and reads the
/// log; and hourly gives up the instant-message reactions that have
/// waited too long.
pub async fn reactions_flusher(core: Arc<Core>) {
    let wake = core.reactions_wake();
    let mut prune = tokio::time::interval(Duration::from_secs(3600));
    prune.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let c = core.clone();
        // A flush that did not finish leaves rooms owed: try again soon.
        let due = crate::spawn_blocking("reactions", move || c.reactions_flush(c.clock().now()))
            .await
            .unwrap_or_else(|_| Some(core.clock().now() + Duration::from_secs(1)));
        let wait = due.map(|due| due.saturating_duration_since(core.clock().now()));
        tokio::select! {
            _ = async {
                match wait {
                    Some(wait) => tokio::time::sleep(wait).await,
                    None => std::future::pending().await,
                }
            } => {}
            _ = wake.notified() => {}
            _ = prune.tick() => {
                let c = core.clone();
                let _ = crate::spawn_blocking("reactions", move || c.reactions_prune()).await;
            }
        }
    }
}

/// Delete the device rows whose certificates have expired. Skipping it
/// costs rows and never a wrong push: the gateway compares expiry
/// itself, so a lapsed device stops being sent to the moment it lapses
/// rather than the next time this runs.
pub async fn device_sweeper(core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let core = core.clone();
        let gone = crate::spawn_blocking("prune", move || core.sweep_devices())
            .await
            .unwrap_or(0);
        if gone > 0 {
            tracing::debug!(gone, "push devices expired");
        }
    }
}

/// The transfer queue's housekeeping: references that expired unclaimed
/// and downloads waiting for a session that has ended give their place
/// up, and what that makes room for starts. Every few seconds, since a
/// client waits on it.
pub async fn transfer_sweeper(registry: Arc<hxd_files::TransferRegistry>, core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        registry.sweep(&core);
    }
}

/// Media retention: expired handles and abandoned upload sessions.
///
/// Hourly, like the others, because a handle lives a day. Every
/// access re-checks expiry itself, so this is housekeeping — it frees
/// memory rather than deciding what is servable, and nothing is served
/// between sweeps that a sweep would have taken.
pub async fn media_sweeper(core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let gone = core.media_sweep();
        if gone > 0 {
            tracing::debug!(gone, "media handles expired");
        }
    }
}

/// Build the ng frontend context sharing the legacy context's core and
/// auth. `None` when the config has no `[ng]` section.
pub fn build_ng_ctx(
    config: &Config,
    legacy: &ServerCtx,
    voice: Option<&Voice>,
    files: Option<&Files>,
    push: Option<&Push>,
) -> Result<Option<NgCtx>, String> {
    let Some(ng) = config.ng.as_ref() else {
        return Ok(None);
    };
    let registrar = registrar::build(config, legacy.auth.clone())?;
    let identity = match config.identity.as_ref() {
        Some(section) => {
            // Installed before anything can connect, so there is no
            // session yet for it to end; a store read, so the binary calls
            // this off the reactor.
            legacy.core.set_revocations(section.revocations()?);
            Some(Arc::new(
                build_identity(
                    section,
                    config.rotations_in_store,
                    legacy.auth.clone(),
                    legacy.core.clone(),
                )?
                .with_registrar(registrar.clone()),
            ))
        }
        None => None,
    };
    // `/trtp` and `/htxf` are the classic wire too, so with it off
    // discovery lists neither and both are refused.
    let tunnel: Option<Arc<dyn TunnelSink>> = identity
        .as_ref()
        .filter(|_| config.server.classic)
        .map(|_| Arc::new(LegacyTunnel(legacy.clone())) as Arc<dyn TunnelSink>);
    // Needs `[identity]` for the same reason the other identity routes
    // do — it is part of that surface — but nothing inside it: the
    // mailbox reads no account and holds no key.
    let enroll = config.identity.as_ref().filter(|s| s.enroll).map(|s| {
        Arc::new(hxd_ng_session::enroll::Mailbox::new(
            hxd_ng_session::enroll::MailboxConfig {
                max_sessions: s.enroll_sessions,
                per_address: s.enroll_per_address,
            },
        ))
    });
    Ok(Some(NgCtx {
        core: legacy.core.clone(),
        auth: legacy.auth.clone(),
        cfg: Arc::new(NgConfig {
            server_name: config.server.name.clone(),
            web_client: config.identity.as_ref().and_then(|i| i.web.clone()),
            agreement: legacy.cfg.agreement.clone(),
            login_timeout: Duration::from_secs(config.server.login_timeout),
            grace: Duration::from_secs(ng.grace),
            max_detached_per_addr: ng.max_detached_per_addr,
            caps: ng_caps(config, voice, files),
            trusted_proxies: TrustedProxies::parse(&ng.trusted_proxies)?,
            forwarded_header: ForwardedHeader::parse(&ng.forwarded_header)?,
            http_limits: config.limits.http_limits()?,
        }),
        registry: Arc::new(Registry::new()),
        identity,
        tunnel,
        enroll,
        files: files.map(|value| value.service.clone()),
        push: push.and_then(Push::info),
        registrar,
        banner: legacy.banner.clone().map(|b| {
            Arc::new(banner::NgBanner(b)) as Arc<dyn hxd_ng_session::banner::BannerSource>
        }),
        metrics: metrics::build(config, &legacy.core)?,
    }))
}

/// The accounts [`build_ctx`] serves, imported from `accounts`
/// and `roles` into a core file in `dir` at its first start: for a test
/// that builds the rest of its server by hand.
#[doc(hidden)]
pub fn accounts_on_store(
    dir: &Path,
    accounts: &Path,
    roles: Option<&Path>,
) -> Result<Arc<Accounts>, String> {
    accounts_on_store_reserving(dir, accounts, roles, None)
}

/// [`accounts_on_store`] with `reserved` as `[system] login`, which the
/// import skips and no login can authenticate as.
#[doc(hidden)]
pub fn accounts_on_store_reserving(
    dir: &Path,
    accounts_dir: &Path,
    roles: Option<&Path>,
    reserved: Option<&str>,
) -> Result<Arc<Accounts>, String> {
    let roles = roles.map_or_else(|| dir.join("roles.toml"), Path::to_owned);
    let mut text = format!(
        "[paths]\naccounts = {accounts_dir:?}\n[roles]\nfile = {roles:?}\n\
         [hope]\nsecret_key = {:?}\n[store]\npath = {:?}\n",
        dir.join("hope.key"),
        dir.join("core.db"),
    );
    if let Some(login) = reserved {
        text.push_str(&format!("[system]\nlogin = {login:?}\n"));
    }
    let config: Config = toml::from_str(&text).map_err(|e| e.to_string())?;
    let core_db = std::path::absolute(dir.join("core.db")).map_err(|e| e.to_string())?;
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while (ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner()).iter())
        .any(|(db, _, a, _)| *db == core_db && a.strong_count() > 0)
    {
        assert!(
            std::time::Instant::now() < until,
            "a second account store on {} while the first server still holds it: \
             stop the first server before starting another on its directory",
            core_db.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let accounts = start_accounts(&config, import::Stop::Never)?;
    let dir = std::path::absolute(accounts_dir).map_err(|e| e.to_string())?;
    let mut held = ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner());
    held.retain(|(db, d, _, _)| *db != core_db && *d != dir);
    held.push((
        core_db,
        dir,
        Arc::downgrade(&accounts),
        reserved.map(str::to_owned),
    ));
    Ok(accounts)
}

/// The accounts of a test server whose fixture accounts directory is
/// `dir/accounts`, bootstrapped with the guest if it is not there yet.
#[doc(hidden)]
pub fn test_accounts(dir: &Path) -> Arc<Accounts> {
    let accounts = dir.join("accounts");
    hxd_auth_file::FileAuth::bootstrap(&accounts).unwrap();
    accounts_on_store(dir, &accounts, None).unwrap()
}

/// One backend as the three account traits.
pub(crate) type Backends = (
    Arc<dyn hxd_core::AuthBackend>,
    Arc<dyn hxd_core::AccountAdmin>,
    Arc<dyn hxd_core::AccountDirectory>,
);

pub(crate) fn backends<T>(b: Arc<T>) -> Backends
where
    T: hxd_core::AuthBackend + hxd_core::AccountAdmin + hxd_core::AccountDirectory,
{
    (b.clone(), b.clone(), b)
}

/// Assemble the shared server context from a config: the accounts served
/// from the core file and imported into it at its first start, the
/// agreement file read, the domain core wired.
pub fn build_ctx(
    config: &Config,
    voice: Option<&Voice>,
    files: Option<&Files>,
    push: Option<&Push>,
    banner: Option<Arc<hxd_session::Banner>>,
) -> Result<ServerCtx, String> {
    let agreement = match &config.paths.agreement {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };

    let budget = config.server.queue_budget();
    let conn_limits = config.limits.conn_limits()?;
    let flood_limits = config.limits.flood_limits(config.server.ban_time)?;
    let request_limits = config.limits.request_limits()?;
    let login_limits = config.limits.login_limits()?;
    let core = match voice {
        Some(v) => {
            let core = Core::new()
                .with_conn_limits(conn_limits)
                .with_flood_limits(flood_limits)
                .with_chat_limits(config.limits.chat_limits())
                .with_request_limits(request_limits)
                .with_login_limits(login_limits)
                .with_queue_budget(budget)
                .with_logins_in_flight(config.server.logins_in_flight)
                .with_voice(v.media(), v.max_per_room())
                .with_voice_limits(config.voice.as_ref().map_or(
                    Ok(hxd_core::VoiceLimits::DEFAULT),
                    VoiceSection::voice_limits,
                )?);
            // `with_video` is a no-op without a media layer, so the
            // dependency holds even if this ordering ever changes.
            if video_enabled(config) {
                core.with_video(
                    config
                        .voice
                        .as_ref()
                        .map_or_else(hxd_core::VideoConfig::default, |s| s.video_config()),
                )
            } else {
                core
            }
        }
        None => Core::new()
            .with_conn_limits(conn_limits)
            .with_flood_limits(flood_limits)
            .with_chat_limits(config.limits.chat_limits())
            .with_request_limits(request_limits)
            .with_login_limits(login_limits)
            .with_queue_budget(budget)
            .with_logins_in_flight(config.server.logins_in_flight),
    };

    let core = core
        .with_bulk_rows(config.roles.bulk_rows)
        .with_coalesce(config.server.coalesce)
        .with_pronouns(config.server.pronouns)
        .with_bot_suffix(config.server.bot_suffix.clone())
        .with_tagged_names(config.link.as_ref().is_some_and(|l| l.show_tags));
    let core = match &config.ng {
        Some(ng) => core.with_detached_per_login(ng.max_detached_per_login),
        None => core,
    };
    let core = core.with_sealed_holds(hxd_core::SealedHolds {
        per_sender: config.sealed.held_per_sender_kb.saturating_mul(1024),
        all: config.sealed.held_kb.saturating_mul(1024),
    });

    let stores = open_runtime_stores_to(config, store::Stamp::All, Some(import::Stop::Never))?;
    let accounts = (stores.accounts.clone()).expect("the accounts were asked for");
    let core = core.with_admin(accounts.clone());
    let (auth, _, directory) = backends(accounts);
    let core = match stores.inbox {
        // The same backend answers both "is this person who they say
        // they are" and "is there someone by that name to leave a message
        // for" — two traits, one backend.
        Some(store) => core.with_inbox(
            store,
            directory.clone(),
            config
                .inbox
                .as_ref()
                .map_or_else(hxd_core::InboxPolicy::default, InboxSection::policy),
        ),
        None => core,
    };
    let core = match stores.relationships {
        Some(store) => core.with_relationships(store),
        None => core,
    };
    let core = match &config.messaging {
        Some(messaging) => {
            let core = core.with_messaging(messaging.policy(&config.limits)?);
            match messaging.request_secret_path(config) {
                Some(path) => core.with_request_keyer(hxd_core::relationships::RequestKeyer::new(
                    load_secret(&path, "request address secret")?,
                )),
                None => core,
            }
        }
        None => core,
    };
    let core = match (stores.history, config.history.as_ref()) {
        (Some(log), Some(history)) => core.with_history(
            log,
            hxd_core::history::HistoryPolicy {
                max_lines: history.max_lines,
                max_days: history.max_days,
                max_page: history.max_page,
                replay: history.replay,
            },
        ),
        (None, None) => core,
        _ => return Err("[history] store was not opened".into()),
    };
    let core = match config.reactions.as_ref().filter(|r| r.enabled) {
        Some(reactions) => {
            let mut policy = reactions.policy()?;
            // An instant message's reactions wait as long as it would.
            if let Some(inbox) = &config.inbox {
                policy.im_keep = Duration::from_secs(inbox.retain_unread);
            }
            core.with_reactions(policy)
        }
        None => core,
    };
    // After the log, whose channels no room's id may be.
    let core = rooms::with_rooms(core, config)?.with_live_lines();
    let core = match (stores.news, config.news.as_ref()) {
        // The accounts too, whether or not there is an inbox: whether a
        // subscriber may still read the news is a question about an
        // account nobody may be logged into (§10.5).
        (Some(store), Some(news)) => core
            .with_news(store, news.to_policy())
            .with_news_guest_keyer(hxd_core::news::GuestKeyer::new(load_secret(
                &news.guest_secret_path(&stores.layout),
                "news guest secret",
            )?))
            .with_accounts(directory),
        (None, None) => core,
        _ => return Err("[news] store was not opened".into()),
    };
    let core = match config.system.as_ref() {
        Some(system) => core.with_system(system.to_policy()),
        None => core,
    };
    let core = with_markdown(core, config);
    let core = with_media(core, config, stores.avatars)?;
    // After media, so the durable block list reaches the image store.
    let core = core.with_moderation(stores.moderation, moderation::policy(config));
    // One cache, the registrars' and the core's, which reads the device
    // epochs kept in it.
    let core = core.with_record_cache(stores.records);
    let core = match config.emoji.as_ref().filter(|e| e.enabled) {
        Some(emoji) => core
            .with_emoji(stores.emoji, emoji.policy()?)
            .map_err(|e| format!("[emoji] catalog: {e}"))?,
        None => core,
    };
    // The registry and the gateway together or not at all: a registry
    // with nothing to send from would take registrations and drop every
    // notification, which is worse than saying there is no push.
    let core = match (stores.devices, push) {
        (Some(devices), Some(push)) => {
            let core = core.with_devices(devices).with_push_policy(push.policy());
            let devices = core.push_store().expect("given just now");
            core.with_notifications(push.start(devices)?)
        }
        (_, None) => core,
        (None, Some(_)) => return Err("[push] store was not opened".into()),
    };
    let core = core.with_job_writers(stores.jobs.0, stores.jobs.1);
    if let (Some(accounts), Some(outbox)) = (&stores.accounts, core.job_outbox()) {
        (accounts.install_through(outbox)).map_err(|e| format!("the accounts' commits: {e}"))?;
    }

    let emoji = core.emoji_policy().is_some();
    let core = Arc::new(core);
    let reserved = config.system.as_ref().map(|s| s.login.clone());
    let accounts = std::path::absolute(&config.paths.accounts).map_err(|e| e.to_string())?;
    let mut served = SERVED.lock().unwrap_or_else(|e| e.into_inner());
    served.retain(|(d, _, _)| *d != accounts);
    served.push((accounts, Arc::downgrade(&core), reserved));
    drop(served);
    Ok(ServerCtx {
        core,
        auth,
        cfg: Arc::new(ServerConfig {
            name: config.server.name.clone(),
            version: config.server.version,
            agreement,
            login_timeout: Duration::from_secs(config.server.login_timeout),
            ban_time: Duration::from_secs(config.server.ban_time),
            stamp_queued: config.server.stamp_queued,
            caps: legacy_caps(config, voice, files, emoji),
            mark_cleartext: config.server.mark_cleartext,
            trtp_login: match config.identity.as_ref().map(|i| i.trtp_login.as_str()) {
                None | Some("verify") => TrtpLogin::Verify,
                Some("trust") => TrtpLogin::Trust,
                Some(other) => {
                    return Err(format!("[identity] trtp_login: unknown value {other:?}"))
                }
            },
            news: config
                .news
                .as_ref()
                .map(NewsSection::to_legacy)
                .unwrap_or_default(),
            hope: config.hope.policy(),
        }),
        files: files.map(|value| value.service.clone()),
        banner,
        device_proof: None,
    })
}

/// Done once an install has left the accounts' view behind their store
/// (`docs/proposals/account-store.md` §5.3), when the server exits for
/// its supervisor to restart it; never on the files, which have no view.
pub async fn view_stale(core: &Core) {
    let Some(outbox) = core.job_outbox() else {
        return std::future::pending().await;
    };
    let told = Arc::new(tokio::sync::Notify::new());
    let tell = told.clone();
    outbox.when_stale(Box::new(move || tell.notify_one()));
    told.notified().await;
}

/// The cores serving their accounts from the store, by the accounts
/// directory each imported, for [`put_account`].
type Served = Vec<(PathBuf, std::sync::Weak<Core>, Option<String>)>;
static SERVED: std::sync::Mutex<Served> = std::sync::Mutex::new(Vec::new());
/// The accounts [`accounts_on_store`] opened, by the core file and the
/// directory each imported, and the login reserved there. A dead entry
/// stays, to say a directory's server has stopped.
type Opened = Vec<(PathBuf, PathBuf, std::sync::Weak<Accounts>, Option<String>)>;
static ACCOUNTS: std::sync::Mutex<Opened> = std::sync::Mutex::new(Vec::new());

/// An account file written where a running server takes its accounts
/// from, as the tests write one into a server they started: on the
/// files, the file; on the store, imported into the server that
/// imported that directory, or put over the account it names, or
/// written for one not started yet to import.
#[doc(hidden)]
pub fn put_account(path: impl AsRef<Path>, text: impl AsRef<str>) -> std::io::Result<()> {
    let (path, text) = (path.as_ref(), text.as_ref());
    let parent = path.parent().unwrap_or(Path::new(""));
    let Some((core, reserved)) = served(parent) else {
        if registered(parent) {
            return Err(std::io::Error::other(format!(
                "the server serving {} has stopped; a file written now would never be imported",
                parent.display()
            )));
        }
        return std::fs::write(path, text);
    };
    let login = path.file_stem().unwrap_or_default().to_string_lossy();
    let exists = core
        .account_admin()
        .is_ok_and(|a| a.read_account(&login).is_ok());
    let put = match exists {
        true => replace(&core, reserved.as_deref(), &login, text),
        false => admin::import(&core, reserved.as_deref(), &login, text, false).map(drop),
    };
    put.map_err(std::io::Error::other)
}

/// Make a server built by hand serve [`put_account`], [`account_at`],
/// [`replace_account`] and [`delete_account_at`] for the accounts
/// directory its accounts were imported from. Its core needs
/// `with_admin` over those accounts.
#[doc(hidden)]
pub fn serve_accounts(dir: &Path, core: &Arc<Core>) {
    let dir = std::path::absolute(dir).unwrap();
    let reserved = (ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner()).iter())
        .find(|(_, d, _, _)| *d == dir)
        .and_then(|(_, _, _, r)| r.clone());
    let mut served = SERVED.lock().unwrap_or_else(|e| e.into_inner());
    served.retain(|(d, _, _)| *d != dir);
    served.push((dir, Arc::downgrade(core), reserved));
}

/// The row, password and link of the account `login` of the server
/// serving `dir` set from `text`, a file's contents, in one commit. That
/// is more than [`put_account`] changes (`[identity]`'s keys) and less
/// than an operator's act: no session is told, and no mail is claimed
/// for a key it links. Its callers need exactly that: changing what an
/// identity login may do under a session already holding a token, and
/// linking a key as another device would, so that the login under test
/// is what claims its mail. Refused where no server serves `dir` or the
/// accounts it opened are not that server's, for an account that is not
/// there, and for a change of link or a cleared password, which no
/// caller makes.
#[doc(hidden)]
pub fn replace_account(dir: impl AsRef<Path>, login: &str, text: &str) -> Result<(), String> {
    use hxd_core::account::resolve::{Role, Roles};
    use hxd_core::account_store::{link, Expect, StoreTx, TxPart};
    use hxd_core::AccountAdmin;
    let dir = std::path::absolute(dir.as_ref()).map_err(|e| e.to_string())?;
    let (accounts, reserved) = (ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner()).iter())
        .rev()
        .find(|(_, d, _, _)| *d == dir)
        .and_then(|(_, _, a, r)| Some((a.upgrade()?, r.clone())))
        .ok_or("no accounts were opened for that directory")?;
    let (core, _) = served(&dir).ok_or("no server serves that directory")?;
    let admin = core.account_admin().map_err(|e| e.to_string())?;
    if Arc::as_ptr(&accounts).cast::<()>() != std::ptr::from_ref(admin).cast::<()>() {
        return Err("the accounts opened for that directory are not the serving core's".into());
    }
    let current = accounts.read_account(login).map_err(|e| e.to_string())?;
    let roles: Roles = (accounts.roles().iter())
        .map(|r| Role::empty(&r.name))
        .collect();
    let (found, _) = hxd_auth_file::import::one(login, text, &roles, reserved.as_deref())
        .map_err(|refused| refused.to_string())?;
    if current.identity.fingerprint.is_some() && found.fingerprint != current.identity.fingerprint {
        return Err(format!("{login}: replace_account changes no link it holds"));
    }
    if found.password().is_none() && current.has_password {
        return Err(format!("{login}: replace_account clears no password"));
    }
    let prepared = accounts
        .prepare_import(found.row.clone(), found.password(), found.fingerprint)
        .map_err(|e| e.to_string())?;
    let mut expect = Vec::new();
    let mut parts = vec![TxPart::UpdateAccount(prepared.row)];
    parts.extend(prepared.password);
    if let (None, Some(fp)) = (current.identity.fingerprint, found.fingerprint) {
        expect.push(Expect::Unlinked(fp));
        parts.push(link::link(login, fp));
    }
    (accounts.commit(&StoreTx { expect, parts }))
        .map(drop)
        .map_err(|e| e.to_string())
}

/// The account `login` of the server serving `dir` deleted.
#[doc(hidden)]
pub fn delete_account_at(dir: impl AsRef<Path>, login: &str) -> Result<(), String> {
    let (core, _) = served(dir.as_ref()).ok_or("no server serves that directory")?;
    core.operator_account_delete(login)
        .map_err(|e| e.to_string())
}

/// The account `login` as the server taking its accounts from `dir`
/// reads it: through that server on the store, from the directory on the
/// files.
#[doc(hidden)]
pub fn account_at(dir: impl AsRef<Path>, login: &str) -> Result<hxd_core::Account, String> {
    let dir = dir.as_ref();
    match served(dir) {
        Some((core, _)) => (core.account_admin().map_err(|e| e.to_string()))?
            .read_account(login)
            .map_err(|e| e.to_string()),
        None => {
            hxd_core::AuthBackend::lookup(&FileAuth::new(dir), login).map_err(|e| e.to_string())
        }
    }
}

/// Whether a server on the store was ever registered for the accounts
/// directory `dir`.
fn registered(dir: &Path) -> bool {
    let Ok(dir) = std::path::absolute(dir) else {
        return false;
    };
    (SERVED.lock().unwrap_or_else(|e| e.into_inner()).iter()).any(|(d, _, _)| *d == dir)
        || (ACCOUNTS.lock().unwrap_or_else(|e| e.into_inner()).iter()).any(|(_, d, _, _)| *d == dir)
}

/// The running server on the store that imported the accounts directory
/// `dir`, and its reserved login.
fn served(dir: &Path) -> Option<(Arc<Core>, Option<String>)> {
    let dir = std::path::absolute(dir).ok()?;
    (SERVED.lock().unwrap_or_else(|e| e.into_inner()).iter())
        .filter(|(d, _, _)| *d == dir)
        .find_map(|(_, core, reserved)| Some((core.upgrade()?, reserved.clone())))
}

/// An existing account given a file's name, password, bot flag, roles,
/// own access and pronouns, as a file written over it gave them; a file
/// that sets anything else, or another link, is refused.
fn replace(core: &Core, reserved: Option<&str>, login: &str, text: &str) -> Result<(), String> {
    use hxd_core::account::resolve::{Role, Roles};
    let admin = core.account_admin().map_err(|e| e.to_string())?;
    let roles: Roles = admin.roles().iter().map(|r| Role::empty(&r.name)).collect();
    let (found, _) = hxd_auth_file::import::one(login, text, &roles, reserved)
        .map_err(|refused| refused.to_string())?;
    let linked = admin.read_account(login).map_err(|e| e.to_string())?;
    if linked.identity.fingerprint != found.fingerprint {
        return Err(format!(
            "{login}: a file put over an account changes no link"
        ));
    }
    let row = &found.row;
    let unkept = [row.identity_login, row.allow_self_link, row.reserve_name];
    if unkept.iter().any(Option::is_some) {
        return Err(format!(
            "{login}: a file put over an account sets its name, password, bot flag, roles, \
             access, [extra] and pronouns alone, and this one sets more"
        ));
    }
    let held = admin.own_keys(login).map_err(|e| e.to_string())?;
    let held = held.iter().filter_map(|k| k.strip_prefix("extra."));
    if let Some(key) = held
        .filter_map(|k| k.split('=').next())
        .find(|k| !row.extra.contains_key(*k))
    {
        return Err(format!(
            "{login}: a file put over an account leaves out its [extra] {key}, which an edit would keep"
        ));
    }
    let bits = |want: bool| {
        (row.access.iter())
            .filter(|(_, on)| **on == want)
            .fold(hxd_core::access::AccessBits::empty(), |a, (b, _)| {
                a.with(*b)
            })
    };
    let edit = hxd_core::AccountEdit {
        login: login.to_owned(),
        // A file naming no one names its login, as the files read it.
        name: Some(row.name.clone().unwrap_or_else(|| login.to_owned())),
        password: Some(found.password().unwrap_or_default().to_owned()),
        bot: Some(row.bot),
        overrides: Some((bits(true), bits(false))),
        roles: vec![hxd_core::RoleChange::Set(row.roles.clone())],
        extra: row.extra.iter().map(|(k, v)| (k.clone(), *v)).collect(),
        ..Default::default()
    };
    let mode = hxd_core::admin::WriteMode::Modify;
    (core.operator_account_write(&edit, mode)).map_err(|e| e.to_string())?;
    (core.operator_pronouns(login, row.pronouns.as_deref())).map_err(|e| e.to_string())?;
    Ok(())
}

/// `tokio::task::spawn_blocking`, with the pool's queue time and
/// occupancy reported under `what` (`hxd_core::instrument::blocking`).
pub(crate) fn spawn_blocking<R: Send + 'static>(
    what: &'static str,
    f: impl FnOnce() -> R + Send + 'static,
) -> tokio::task::JoinHandle<R> {
    tokio::task::spawn_blocking(hxd_core::instrument::blocking(what, f))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret a guest's news share is kept under is made the first
    /// time, owner-only, and read back unchanged after: the same address
    /// is the same key across a restart, so a guest's articles stay its
    /// address's.
    #[test]
    fn the_news_guest_secret_is_made_once_owner_only_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("news-guest.key");
        let first = load_secret(&path, "news guest secret").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "owner-only from its first byte");
        }
        let again = load_secret(&path, "news guest secret").unwrap();
        assert_eq!(first, again, "read back, not made again");
        let addr: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(
            hxd_core::news::GuestKeyer::new(first).key(addr),
            hxd_core::news::GuestKeyer::new(again).key(addr),
            "the same address, the same key, after a restart"
        );
        assert_ne!(first, [0; 32]);
        std::fs::write(&path, "not hex\n").unwrap();
        assert!(load_secret(&path, "news guest secret").is_err());
    }

    /// A start that died writing a secret leaves a temporary file beside
    /// it, which may as well be another start's live one: it is left
    /// alone, the secret is written whole and owner-only, and a secret
    /// already there is kept.
    #[test]
    fn a_secret_is_made_beside_a_stray_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("news-guest.key");
        let stray = dir
            .path()
            .join(format!(".news-guest.key.{}.tmp", std::process::id()));
        std::fs::write(&stray, "half").unwrap();
        let made = load_secret(&path, "news guest secret").unwrap();
        assert_eq!(std::fs::read_to_string(&stray).unwrap(), "half");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(!write_private(&path, "other").unwrap(), "not replaced");
        assert_eq!(load_secret(&path, "news guest secret").unwrap(), made);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    /// A secret is made under the longest name a directory entry can
    /// have, which leaves no room to spell a temporary name from it.
    #[test]
    fn a_secret_is_made_under_the_longest_file_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("{}.key", "k".repeat(251)));
        let made = load_secret(&path, "news guest secret").unwrap();
        assert_eq!(load_secret(&path, "news guest secret").unwrap(), made);
    }

    /// A secret readable beyond its owner is still read, with a warning
    /// naming it and its mode.
    #[cfg(unix)]
    #[test]
    fn a_loose_secret_is_read_with_a_warning() {
        use std::os::unix::fs::PermissionsExt;
        #[derive(Clone, Default)]
        struct Log(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("link-server.key");
        let made = load_secret(&path, "link server").unwrap();
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let read = |mode| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            log.0.lock().unwrap().clear();
            assert_eq!(load_secret(&path, "link server").unwrap(), made);
            String::from_utf8(log.0.lock().unwrap().clone()).unwrap()
        };
        tracing::subscriber::with_default(subscriber, || {
            let warned = read(0o644);
            assert!(
                warned.contains(&path.display().to_string()) && warned.contains("0644"),
                "{warned}"
            );
            assert_eq!(read(0o600), "", "an owner-only file is read quietly");
        });
    }

    /// Unnamed, the secret lives beside the database the news is kept
    /// in, and a server built from the config makes it there.
    #[test]
    fn the_news_guest_secret_defaults_to_beside_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let text =
            format!("[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n[news]\n");
        let config: Config = toml::from_str(&text).unwrap();
        let news = config.news.as_ref().unwrap();
        let path = dir.path().join("news-guest.key");
        let layout = store::Layout::resolve(&config).unwrap();
        assert_eq!(news.guest_secret_path(&layout), path);
        assert!(!path.exists());
        build_ctx(&config, None, None, None, None).unwrap();
        assert!(path.exists(), "made at start");
        let named: Config = toml::from_str(&format!(
            "[news]\ndb = \"{d}/news.db\"\nguest_secret = \"{d}/elsewhere.key\"\n"
        ))
        .unwrap();
        assert_eq!(
            named.news.as_ref().unwrap().guest_secret_path(&layout),
            dir.path().join("elsewhere.key")
        );
    }

    /// The secret a request's address is kept under is made by the first
    /// start, owner-only, and read back unchanged by the next, so the
    /// per-address bound outlasts a restart; one that does not parse
    /// refuses the start.
    #[test]
    fn the_request_secret_is_made_once_owner_only_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let path = dir.path().join("requests.key");
        let config: Config = toml::from_str(&format!(
            "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n\
             [messaging]\nenabled = true\nrequest_secret = \"{}\"\n",
            path.display()
        ))
        .unwrap();
        build_ctx(&config, None, None, None, None).unwrap();
        let first = std::fs::read_to_string(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "owner-only from its first byte");
        }
        build_ctx(&config, None, None, None, None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first, "kept");
        std::fs::write(&path, "not hex\n").unwrap();
        assert!(build_ctx(&config, None, None, None, None).is_err());
    }

    /// Unnamed, the requests' secret lives beside the inbox's database.
    #[test]
    fn the_request_secret_defaults_to_beside_the_inbox_database() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let config: Config = toml::from_str(&format!(
            "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n[messaging]\n"
        ))
        .unwrap();
        let path = dir.path().join("messaging-requests.key");
        let messaging = config.messaging.as_ref().unwrap();
        assert_eq!(messaging.request_secret_path(&config), Some(path.clone()));
        assert!(!path.exists());
        build_ctx(&config, None, None, None, None).unwrap();
        assert!(path.exists(), "made at start");
    }

    /// `hxd identity revoke` against a file an operator wrote by hand.
    #[test]
    fn revoke_edits_the_file_in_place_and_keeps_what_the_operator_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hxd-ng.toml");
        let original =
            "# my server\n[ng]\n\n[identity]\n# lost laptop, 2026-09\nnew_accounts = \"guest\"\n";
        std::fs::write(&path, original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let fp = hl_identity::Fingerprint([7; 32]);
        let hex: String = [7u8; 32].iter().map(|b| format!("{b:02x}")).collect();

        // Hex in, the display form written, and the comments still there.
        let (spelled, outcome) = revoke_command(&path, &hex, RevokeWhat::Identity, false).unwrap();
        assert_eq!(
            (spelled.as_str(), outcome),
            (fp.to_string().as_str(), RevokeOutcome::Changed)
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("# my server") && text.contains("# lost laptop"),
            "{text}"
        );
        let listed = || {
            let config = Config::load(&path).unwrap();
            config.identity.unwrap().revocations().unwrap()
        };
        assert!(listed().identities.contains(&[7; 32]));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "an owner-only file stays owner-only");
        }

        // Again is nothing, in any spelling of the same key.
        let upper = fp.to_string().to_uppercase();
        assert_eq!(
            revoke_command(&path, &upper, RevokeWhat::Identity, false)
                .unwrap()
                .1,
            RevokeOutcome::Unchanged
        );

        // A device goes on the other list.
        revoke_command(
            &path,
            &hl_identity::Fingerprint([8; 32]).to_string(),
            RevokeWhat::Device,
            false,
        )
        .unwrap();
        assert!(listed().devices.contains(&[8; 32]));

        // Lifting takes it out, and lifting twice is nothing.
        assert_eq!(
            revoke_command(&path, &hex, RevokeWhat::Identity, true)
                .unwrap()
                .1,
            RevokeOutcome::Changed
        );
        assert!(listed().identities.is_empty());
        assert_eq!(
            revoke_command(&path, &hex, RevokeWhat::Identity, true)
                .unwrap()
                .1,
            RevokeOutcome::Unchanged
        );
    }

    #[test]
    fn revoke_holds_its_temporary_file_as_a_lock_and_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hxd-ng.toml");
        std::fs::write(&path, "[ng]\n[identity]\n").unwrap();
        let tmp = dir.path().join("hxd-ng.toml.revoke");
        let fp = |b: u8| hl_identity::Fingerprint([b; 32]).to_string();

        // Another command mid-edit: refused, and its file is left alone.
        std::fs::write(&tmp, "theirs").unwrap();
        let err = revoke_command(&path, &fp(7), RevokeWhat::Identity, false).unwrap_err();
        assert!(err.contains("another revoke"), "{err}");
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "theirs");
        std::fs::remove_file(&tmp).unwrap();

        // Changed, unchanged or refused, the lock goes with the command.
        revoke_command(&path, &fp(7), RevokeWhat::Identity, false).unwrap();
        assert!(!tmp.exists());
        revoke_command(&path, &fp(7), RevokeWhat::Identity, false).unwrap();
        assert!(!tmp.exists());
        revoke_command(&path, "not-a-key", RevokeWhat::Identity, false).unwrap_err();
        assert!(!tmp.exists());
    }

    #[test]
    fn a_reload_from_a_missing_file_keeps_the_lists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hxd-ng.toml");
        let core = Core::new();
        core.set_revocations(hxd_core::Revocations {
            identities: [[7; 32]].into_iter().collect(),
            devices: Default::default(),
        });
        let err = reload_revocations(&core, &path).unwrap_err();
        assert!(err.contains("hxd-ng.toml"), "{err}");
        let cert = hxd_core::CertRef {
            identity: [7; 32],
            device: [0; 32],
            epoch: 0,
        };
        assert!(core.refuses(&cert), "nothing was lifted");
    }

    #[test]
    fn revoke_refuses_what_would_revoke_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hxd-ng.toml");
        let fp = hl_identity::Fingerprint([7; 32]).to_string();

        std::fs::write(&path, "[ng]\n[identity]\n").unwrap();
        let err = revoke_command(&path, "not-a-key", RevokeWhat::Identity, false).unwrap_err();
        assert!(err.contains("not a fingerprint"), "{err}");

        // No [identity]: identity login is off, and a list there would be
        // read by nothing.
        std::fs::write(&path, "[ng]\n").unwrap();
        let err = revoke_command(&path, &fp, RevokeWhat::Identity, false).unwrap_err();
        assert!(err.contains("no [identity] section"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[ng]\n");

        // A file the server would refuse to load is not written, so the
        // command never leaves a reload that fails.
        std::fs::write(&path, "[identity]\n").unwrap();
        let err = revoke_command(&path, &fp, RevokeWhat::Identity, false).unwrap_err();
        assert!(err.contains("needs [ng]"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[identity]\n");
    }

    #[test]
    fn tracker_configuration_is_explicit_validated_and_redacts_secrets() {
        let cfg = parse(
            r#"
[server]
name = "Listed server"

[tracker]
description = "A community"
interval = 300
advertised_port = 5500
ack_timeout_ms = 1500

[tracker.v3]
hostname = "hl.example"
country_code = "US"
language = "en"
maturity = 1
listing_category = 10
tags = "chat,retro"

[[tracker.targets]]
address = "classic.example"
protocol = "v1"
password = "old secret"

[[tracker.targets]]
address = "[2001:db8::1]:5499"
protocol = "v3"
hmac_secret = "new secret"
"#,
        )
        .unwrap();
        check_config(&cfg).unwrap();
        let tracker = cfg.tracker.as_ref().unwrap();
        assert_eq!(tracker.targets.len(), 2);
        assert_eq!(tracker.targets[0].protocol, tracker::TrackerProtocol::V1);
        assert_eq!(tracker.targets[1].protocol, tracker::TrackerProtocol::V3);
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("old secret"));
        assert!(!debug.contains("new secret"));
        assert!(debug.contains("[redacted]"));

        let empty = parse("[tracker]\n").unwrap();
        assert!(check_config(&empty).unwrap_err().contains("targets"));
        let typo =
            parse("[tracker]\n[[tracker.targets]]\naddress = \"example.com\"\nprotocol = \"v4\"\n");
        assert!(typo.is_err());
    }

    #[test]
    fn account_and_login_limits_default_and_are_checked() {
        let cfg = parse("").unwrap();
        let conn = cfg.limits.conn_limits().unwrap();
        assert_eq!(conn.per_account, hxd_core::limits::CONNECTIONS_PER_ACCOUNT);
        assert_eq!(
            cfg.limits.login_limits().unwrap(),
            hxd_core::LoginLimits::RECOMMENDED
        );
        let cfg = parse(
            "[limits]\nconnections_per_account = 0\nlogin_failures = 0\n\
             login_failures_per_addr = 7\n",
        )
        .unwrap();
        check_config(&cfg).unwrap();
        assert_eq!(cfg.limits.conn_limits().unwrap().per_account, 0);
        assert_eq!(cfg.limits.login_limits().unwrap().failures_per_addr, 7);
        let cfg = parse(
            "[limits]\nlogin_failures = 0\nlogin_failures_per_addr = 7\n\
             login_failure_seconds = 0\n",
        )
        .unwrap();
        assert!(check_config(&cfg)
            .unwrap_err()
            .contains("login_failures_per_addr"));
        let cfg = parse(
            "[limits]\nlogin_failures = 0\nlogin_failures_per_addr = 0\n\
             login_failure_seconds = 0\n",
        )
        .unwrap();
        check_config(&cfg).unwrap();
    }

    #[test]
    fn an_ng_only_server_refuses_what_only_the_classic_wire_serves() {
        let ng_only = "[server]\nclassic = false\n[ng]\n";
        check_config(
            &parse(&format!(
                "{ng_only}[identity]\n[files]\nroot = \"files\"\n[banner]\nfile = \"b.gif\"\n"
            ))
            .unwrap(),
        )
        .unwrap();
        for (toml, says) in [
            ("[server]\nclassic = false\n".to_string(), "needs [ng]"),
            (
                format!("{ng_only}[link]\ntag = \"x\"\n"),
                "[link] needs [server] classic",
            ),
            (
                format!("{ng_only}[tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n"),
                "[tls] needs [server] classic",
            ),
            (
                format!("{ng_only}[tracker]\n"),
                "[tracker] needs [server] classic",
            ),
            (
                format!("{ng_only}[files]\nroot = \"files\"\nbind = \"0.0.0.0:5501\"\n"),
                "[files] bind needs [server] classic",
            ),
        ] {
            let err = check_config(&parse(&toml).unwrap()).unwrap_err();
            assert!(err.contains(says), "{toml:?}: {err}");
        }
    }

    #[test]
    fn a_system_nick_that_shows_as_nothing_is_refused() {
        for nick in ["", "\\u0000", "\\u0000bob"] {
            let toml = format!("[system]\nnick = \"{nick}\"\n");
            let err = check_config(&parse(&toml).unwrap()).unwrap_err();
            assert!(err.contains("nick must be a name"), "{toml:?}: {err}");
        }
    }

    #[test]
    fn the_server_reports_its_own_version_unless_told_otherwise() {
        assert_eq!(parse("").unwrap().server.version, 254);
        assert_eq!(ServerSection::default().version, 254);
        let old = parse("[server]\nversion = 185\n").unwrap();
        assert_eq!(old.server.version, 185);
        let pre_15 = parse("[server]\nversion = 0\n").unwrap();
        assert_eq!(pre_15.server.version, 0);
    }

    #[test]
    fn the_queue_budget_is_counted_in_bytes_and_refused_when_it_cannot_be() {
        let cfg = parse("[server]\nqueue_budget_mb = 64\n").unwrap();
        check_config(&cfg).unwrap();
        assert_eq!(cfg.server.queue_budget(), 64 << 20);
        let default = parse("").unwrap();
        assert_eq!(default.server.queue_budget(), hxd_core::QUEUE_BUDGET);
        for bad in ["0", &(usize::MAX >> 10).to_string()] {
            let cfg = parse(&format!("[server]\nqueue_budget_mb = {bad}\n")).unwrap();
            assert!(check_config(&cfg).unwrap_err().contains("queue_budget_mb"));
        }
    }

    #[test]
    fn a_48s_connection_cap_is_no_narrower_than_one_address() {
        let default = parse("").unwrap();
        check_config(&default).unwrap();
        let l = &default.limits;
        assert!(l.connections_per_v6_48 > l.connections_per_addr);
        assert!(l.http_connections_per_v6_48 > l.http_connections_per_addr);
        for ok in [
            "connections_per_v6_48 = 0",
            "connections_per_v6_48 = 5",
            "connections_per_addr = 0\nconnections_per_v6_48 = 1",
            "http_connections_per_v6_48 = 0",
            "http_connections_per_addr = 0\nhttp_connections_per_v6_48 = 1",
        ] {
            let cfg = parse(&format!("[limits]\n{ok}\n")).unwrap();
            check_config(&cfg).unwrap_or_else(|e| panic!("{ok:?}: {e}"));
        }
        for (bad, key) in [
            ("connections_per_v6_48 = 4", "connections_per_v6_48"),
            (
                "http_connections_per_v6_48 = 15",
                "http_connections_per_v6_48",
            ),
        ] {
            let cfg = parse(&format!("[limits]\n{bad}\n")).unwrap();
            assert!(check_config(&cfg).unwrap_err().contains(key), "{bad:?}");
        }
    }

    #[test]
    fn the_inbox_section_parses_and_refuses_numbers_that_disable_it() {
        let cfg = parse(
            r#"
[inbox]
db = "messages.db"
max_queued = 50
deliver_at_flush = 5
retain_unread = 100
retain_read = 10
sync = "full"
"#,
        )
        .unwrap();
        let inbox = cfg.inbox.as_ref().unwrap();
        assert_eq!(inbox.db, PathBuf::from("messages.db"));
        assert_eq!(inbox.max_queued, 50);
        assert_eq!(inbox.deliver_at_flush, 5);
        assert_eq!(inbox.retain_unread, 100);
        assert_eq!(inbox.retain_read, 10);
        assert_eq!(inbox.sync, InboxSync::Full);
        check_config(&cfg).unwrap();

        // The defaults are the documented ones.
        let cfg = parse("[inbox]\ndb = \"messages.db\"\n").unwrap();
        let inbox = cfg.inbox.as_ref().unwrap();
        assert_eq!(inbox.max_queued, 200);
        assert_eq!(inbox.deliver_at_flush, 25);
        assert_eq!(inbox.sync, InboxSync::Normal);

        // Zero is not "unlimited" in either: one stores nothing, the
        // other delivers nothing and never flushes what it stored.
        for key in ["max_queued", "deliver_at_flush"] {
            let cfg = parse(&format!("[inbox]\ndb = \"m.db\"\n{key} = 0\n")).unwrap();
            let err = check_config(&cfg).unwrap_err();
            assert!(err.contains(key), "{err}");
        }
        assert!(
            parse("[inbox]\nmax_queued = 5\n").is_err(),
            "db is required"
        );
        assert!(
            parse("[inbox]\ndb = \"m.db\"\nmax_qeued = 5\n").is_err(),
            "a misspelled key is a startup error, not a silent default"
        );
    }

    #[test]
    fn history_defaults_validates_and_is_advertised_on_both_wires() {
        let cfg = parse("[inbox]\ndb = \"server.sqlite\"\n[history]\n").unwrap();
        check_config(&cfg).unwrap();
        let history = cfg.history.as_ref().unwrap();
        assert_eq!(history.db, None);
        assert_eq!(history.max_lines, 10_000);
        assert_eq!(history.max_days, 0);
        assert_eq!(history.max_page, 200);
        assert_eq!(history.replay, 0);
        assert!(legacy_caps(&cfg, None, None, false).has(cap::CHAT_HISTORY));
        assert_eq!(
            ng_caps(&cfg, None, None),
            vec!["history".to_string(), "inbox".to_string()]
        );

        check_config(&parse("[history]\n").unwrap()).unwrap();
        let zero_page = parse("[history]\ndb = \"h.sqlite\"\nmax_page = 0\n").unwrap();
        assert!(check_config(&zero_page).unwrap_err().contains("max_page"));
        let huge_page = parse("[history]\ndb = \"h.sqlite\"\nmax_page = 201\n").unwrap();
        assert!(check_config(&huge_page).unwrap_err().contains("max_page"));
    }

    #[test]
    fn reactions_are_held_to_counts_a_line_can_take() {
        const HISTORY: &str = "[history]\ndb = \"h.sqlite\"\n";
        for (toml, refused) in [
            (format!("{HISTORY}[reactions]\nenabled = true\n"), None),
            ("[reactions]\nenabled = true\n".into(), Some("[history]")),
            (
                "[reactions]\nmax_keys = 255\nmax_per_user = 255\nread_only_rooms = \"deny\"\n"
                    .into(),
                None,
            ),
            (
                "[reactions]\nmax_keys = 256\n".into(),
                Some("max_keys must be 1 to 255"),
            ),
            (
                "[reactions]\nmax_keys = 0\n".into(),
                Some("max_keys must be 1 to 255"),
            ),
            (
                "[reactions]\nmax_keys = 3\nmax_per_user = 4\n".into(),
                Some("max_per_user must be 1 to max_keys"),
            ),
            (
                "[reactions]\nper_second = 0\n".into(),
                Some("must be above 0"),
            ),
            (
                "[reactions]\nlive_window = 500\nbatch_seconds = 60\n".into(),
                None,
            ),
            (
                "[reactions]\nlive_window = 501\n".into(),
                Some("live_window must be 1 to 500"),
            ),
            (
                "[reactions]\nbatch_seconds = 0\n".into(),
                Some("batch_seconds must be 1 to 60"),
            ),
            (
                "[reactions]\nlive_window = 1\nbatch_seconds = 1\n".into(),
                None,
            ),
            (
                "[reactions]\nlive_window = 0\n".into(),
                Some("live_window must be 1 to 500"),
            ),
            (
                "[reactions]\nbatch_seconds = 61\n".into(),
                Some("batch_seconds must be 1 to 60"),
            ),
        ] {
            let checked = check_config(&parse(&toml).unwrap());
            match refused {
                None => checked.unwrap_or_else(|e| panic!("{toml:?}: {e}")),
                Some(why) => assert!(checked.unwrap_err().contains(why), "{toml:?}"),
            }
        }
        assert!(parse("[reactions]\nread_only_rooms = \"maybe\"\n").is_err());
    }

    #[test]
    fn emoji_counts_a_catalog_can_hold() {
        for (toml, refused) in [
            ("[emoji]\nenabled = true\n", None),
            ("[emoji]\n", None),
            (
                "[emoji]\nmax_count = 1000\nmax_bytes = 65535\nmax_dimension = 256\nmax_frames = 150\n",
                None,
            ),
            (
                "[emoji]\nmax_count = 1\nmax_bytes = 64\nmax_dimension = 64\nmax_frames = 16\n",
                None,
            ),
            ("[emoji]\nmax_count = 0\n", Some("max_count must be 1 to 1000")),
            ("[emoji]\nmax_count = 1001\n", Some("max_count must be 1 to 1000")),
            ("[emoji]\nmax_bytes = 63\n", Some("max_bytes must be 64 to 65535")),
            ("[emoji]\nmax_bytes = 65536\n", Some("max_bytes must be 64 to 65535")),
            ("[emoji]\nmax_dimension = 63\n", Some("max_dimension must be 64 to 256")),
            ("[emoji]\nmax_dimension = 257\n", Some("max_dimension must be 64 to 256")),
            ("[emoji]\nmax_frames = 15\n", Some("max_frames must be 16 to 150")),
            ("[emoji]\nmax_frames = 151\n", Some("max_frames must be 16 to 150")),
        ] {
            let checked = check_config(&parse(toml).unwrap());
            match refused {
                None => checked.unwrap_or_else(|e| panic!("{toml:?}: {e}")),
                Some(why) => assert!(checked.unwrap_err().contains(why), "{toml:?}"),
            }
        }
    }

    #[test]
    fn messaging_needs_an_inbox_and_counts_above_zero() {
        const INBOX: &str = "[inbox]\ndb = \"server.sqlite\"\n";
        for (toml, refused) in [
            (format!("{INBOX}[messaging]\nenabled = true\n"), None),
            ("[messaging]\n".to_string(), None),
            ("[messaging]\nenabled = true\n".to_string(), Some("[inbox]")),
            (
                format!("{INBOX}[messaging]\nenabled = true\nmax_roster = 0\n"),
                Some("max_roster must be above 0"),
            ),
            (
                format!("{INBOX}[messaging]\nmax_friend_requests = 0\n"),
                Some("max_friend_requests must be above 0"),
            ),
            (
                format!("{INBOX}[messaging]\nrequest_retention_days = 3650\n"),
                None,
            ),
            (
                format!("{INBOX}[messaging]\nmax_message_bytes = 50000\nrequest_messages = 2\n"),
                None,
            ),
            (
                format!("{INBOX}[messaging]\nmax_message_bytes = 50000\nrequest_messages = 3\n"),
                Some("request_messages times max_message_bytes"),
            ),
            (
                format!("{INBOX}[messaging]\nmax_message_bytes = 65506\n"),
                Some("max_message_bytes must be at most 65505"),
            ),
            (
                format!("{INBOX}[messaging]\nrequest_retention_days = 0\n"),
                Some("request_retention_days must be 1 to 3650"),
            ),
            (
                format!("{INBOX}[messaging]\nrequest_retention_days = 3651\n"),
                Some("request_retention_days must be 1 to 3650"),
            ),
            (
                format!("{INBOX}[messaging]\nrequest_retention_days = 9223372036854775807\n"),
                Some("request_retention_days must be 1 to 3650"),
            ),
            (
                format!("{INBOX}[messaging]\nunlinked_retention_days = 3651\n"),
                Some("unlinked_retention_days must be 0 to 3650"),
            ),
        ] {
            let checked = check_config(&parse(&toml).unwrap());
            match refused {
                None => checked.unwrap_or_else(|e| panic!("{toml:?}: {e}")),
                Some(why) => assert!(checked.unwrap_err().contains(why), "{toml:?}"),
            }
        }
        for (key, want) in [
            ("", None),
            ("unlinked_retention_days = 0\n", None),
            ("unlinked_retention_days = 3650\n", Some(3650 * 24 * 3600)),
        ] {
            let cfg = parse(&format!("{INBOX}[messaging]\n{key}")).unwrap();
            let policy = cfg.messaging.as_ref().unwrap().policy(&cfg.limits).unwrap();
            let days = policy.unlinked_retention.map(|d| d.as_secs());
            assert_eq!(days, want, "{key:?}");
        }
        for (limits, want) in [
            ("", 100),
            ("requests_per_address = 7\n", 7),
            ("requests_per_address = 0\n", usize::MAX),
        ] {
            let cfg = parse(&format!(
                "{INBOX}[limits]\n{limits}[messaging]\nenabled = true\n"
            ))
            .unwrap();
            let policy = cfg.messaging.as_ref().unwrap().policy(&cfg.limits).unwrap();
            assert_eq!(policy.requests_per_address, want, "{limits:?}");
        }
    }

    #[test]
    fn the_chat_log_has_a_connection_of_its_own_on_a_shared_file() {
        use hxd_core::history::{HistoryQuery, NewLine};
        use hxd_core::inbox::Mailbox;
        use hxd_store_sqlite::Synchronous;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        // An existing server's file, which a section with none of its own
        // shares.
        hxd_store_sqlite::SqliteStore::open(&path, Synchronous::Normal).unwrap();
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\nsync = \"full\"\n[history]\n",
            path.to_string_lossy()
        ))
        .unwrap();
        let stores = open_runtime_stores(&cfg).unwrap();
        let inbox = stores.inbox.unwrap();
        let history = stores.history.unwrap();
        assert_ne!(
            Arc::as_ptr(&inbox) as *const (),
            Arc::as_ptr(&history) as *const (),
            "public chat commits on a connection nothing else waits on"
        );
        // Beside the inbox's store: its checkpointer is the file's only
        // one, and a commit is as durable on either connection.
        let sqlite = stores.history_sqlite.unwrap();
        assert!(!sqlite.checkpoints());
        assert_eq!(sqlite.synchronous().unwrap(), Synchronous::Full);
        // One file, two connections, each writing and reading its own.
        let id = history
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
                text: "hello".into(),
                flags: Default::default(),
                at: SystemTime::now(),
                guid: None,
                signed: None,
            })
            .unwrap();
        let page = history
            .query(&HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 10,
            })
            .unwrap();
        assert_eq!(page.lines.last().map(|l| l.id), Some(id));
        let bob = Mailbox {
            login: "bob".into(),
            fingerprint: None,
        };
        assert_eq!(inbox.purge_count(&bob).unwrap(), 0);
    }

    #[test]
    fn the_news_section_defaults_validates_and_is_advertised() {
        let cfg = parse("[inbox]\ndb = \"server.sqlite\"\n[news]\n").unwrap();
        check_config(&cfg).unwrap();
        let news = cfg.news.as_ref().unwrap();
        assert_eq!(news.db, None);
        let markdown = if cfg!(feature = "markdown") {
            hxd_core::MarkdownMode::Render
        } else {
            hxd_core::MarkdownMode::Off
        };
        assert_eq!(
            news.to_policy(),
            hxd_core::NewsPolicy {
                markdown,
                ..hxd_core::NewsPolicy::default()
            },
            "render wherever there is a parser to render with"
        );
        assert!(ng_caps(&cfg, None, None).contains(&"news".to_string()));
        assert!(
            !legacy_caps(&cfg, None, None, false).has(cap::CHAT_HISTORY),
            "news claims no legacy capability bit"
        );

        check_config(&parse("[news]\n").unwrap()).unwrap();
        let own = parse("[news]\ndb = \"news.sqlite\"\n").unwrap();
        check_config(&own).unwrap();
        let beside_history = parse("[history]\ndb = \"h.sqlite\"\n[news]\n").unwrap();
        check_config(&beside_history).unwrap();

        for (key, value) in [
            ("max_body", "65536"),
            ("max_body", "0"),
            ("max_subject", "256"),
            ("max_depth", "0"),
            ("max_node_depth", "33"),
            ("max_page", "201"),
            ("max_refs", "1000"),
            ("markdown", "\"html\""),
            ("search_max_results", "0"),
            ("search_per_minute", "0"),
            ("search_per_minute", "601"),
        ] {
            let cfg = parse(&format!("[news]\ndb = \"n.sqlite\"\n{key} = {value}\n")).unwrap();
            let err = check_config(&cfg).unwrap_err();
            assert!(err.contains(key), "{key} = {value}: {err}");
        }
        let searchless = parse("[news]\ndb = \"n.sqlite\"\nsearch = false\n").unwrap();
        check_config(&searchless).unwrap();
        assert!(!searchless.news.unwrap().to_policy().search);
        if cfg!(feature = "media") {
            let attached = parse(
                "[news]\ndb = \"n.sqlite\"\nblobs = \"pictures\"\n[news.attach]\nmax_count = 3\n",
            )
            .unwrap();
            check_config(&attached).unwrap();
            let news = attached.news.unwrap();
            assert_eq!(news.blobs, PathBuf::from("pictures"));
            assert_eq!(news.to_policy().attach.unwrap().max_count, 3);

            let zero = parse("[news]\ndb = \"n.sqlite\"\n[news.attach]\nstage_ttl = 0\n").unwrap();
            assert!(check_config(&zero).unwrap_err().contains("news.attach"));
        }
        assert!(
            parse("[news]\ndb = \"n.sqlite\"\nflat_category = \"General\"\n").is_ok(),
            "the 1.2 view is built"
        );
        assert!(
            parse("[news]\ndb = \"n.sqlite\"\nimport = \"old-news\"\n").is_err(),
            "a key for a stage this build does not have is refused, not ignored"
        );
        let legacy = parse(
            "[news]\ndb = \"n.sqlite\"\nflat_category = \"Projects / General\"\n\
             flat_reply = \"new_thread\"\nflat_masthead = \"\"\nlegacy_catlist_max = 50\n",
        )
        .unwrap();
        check_config(&legacy).unwrap();
        let legacy = legacy.news.unwrap().to_legacy();
        assert_eq!(legacy.catlist_max, 50);
        let flat = legacy.flat.unwrap();
        assert_eq!(flat.category, ["Projects", "General"]);
        assert_eq!(flat.reply, hxd_session::FlatReply::NewThread);
        assert_eq!(flat.masthead.as_deref(), Some(""));
        assert_eq!(flat.articles, 100);
        assert_eq!(legacy.default_subject, "(no subject)");
        let unflat = parse("[news]\ndb = \"n.sqlite\"\n").unwrap();
        assert!(unflat.news.unwrap().to_legacy().flat.is_none());
        for bad in [
            "flat_category = \"General//Old\"",
            "flat_reply = \"newest\"",
            "flat_articles = 0",
            "flat_default_subject = \"\"",
            "legacy_catlist_max = 0",
        ] {
            let cfg = parse(&format!("[news]\ndb = \"n.sqlite\"\n{bad}\n")).unwrap();
            assert!(check_config(&cfg).is_err(), "{bad} is refused");
        }
        let masthead = |len: usize| {
            parse(&format!(
                "[news]\ndb = \"n.sqlite\"\nflat_category = \"General\"\n\
                 flat_masthead = \"{}\"\n",
                "x".repeat(len)
            ))
            .unwrap()
        };
        let max = hxd_session::news::MASTHEAD_MAX;
        check_config(&masthead(max)).unwrap();
        let err = check_config(&masthead(max + 1)).unwrap_err();
        assert!(err.contains("flat_masthead"), "{err}");
    }

    #[test]
    fn every_section_naming_one_file_shares_one_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        // An existing server's file, which the sections with none of
        // their own share.
        hxd_store_sqlite::SqliteStore::open(&path, hxd_store_sqlite::Synchronous::Normal).unwrap();
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\n[history]\n[news]\n",
            path.to_string_lossy()
        ))
        .unwrap();
        let stores = open_runtime_stores(&cfg).unwrap();
        let inbox = Arc::as_ptr(&stores.inbox.unwrap()) as *const ();
        assert_eq!(inbox, Arc::as_ptr(&stores.news.unwrap()) as *const ());
        // Public chat excepted: the file, and a connection of its own.
        assert_ne!(inbox, Arc::as_ptr(&stores.history.unwrap()) as *const ());

        // Another server, its news never placed in the shared file.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sqlite");
        let apart = dir.path().join("news.sqlite");
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\n[news]\ndb = {:?}\n",
            path.to_string_lossy(),
            apart.to_string_lossy()
        ))
        .unwrap();
        let stores = open_runtime_stores(&cfg).unwrap();
        assert_ne!(
            Arc::as_ptr(&stores.inbox.unwrap()) as *const (),
            Arc::as_ptr(&stores.news.unwrap()) as *const (),
            "a section naming its own file gets its own store"
        );
    }

    #[test]
    fn equivalent_database_paths_share_one_store() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("server.sqlite");
        let dotted = dir.path().join(".").join("server.sqlite");
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\n[news]\ndb = {:?}\n",
            plain.to_string_lossy(),
            dotted.to_string_lossy()
        ))
        .unwrap();
        let stores = open_runtime_stores(&cfg).unwrap();
        let inbox = stores.inbox.unwrap();
        let news = stores.news.unwrap();
        assert_eq!(
            Arc::as_ptr(&inbox) as *const (),
            Arc::as_ptr(&news) as *const (),
            "equivalent paths must not create two schema owners"
        );
        assert_eq!(
            database_path(Path::new("server.sqlite")).unwrap(),
            std::env::current_dir().unwrap().join("server.sqlite")
        );

        // The chat log, spelled the other way, still finds the inbox's
        // file: it opens beside the inbox's store, with its `sync`.
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\nsync = \"full\"\n[history]\ndb = {:?}\n",
            plain.to_string_lossy(),
            dotted.to_string_lossy()
        ))
        .unwrap();
        let history = open_runtime_stores(&cfg).unwrap().history_sqlite.unwrap();
        assert!(!history.checkpoints(), "one checkpointer to a file");
        assert_eq!(
            history.synchronous().unwrap(),
            hxd_store_sqlite::Synchronous::Full
        );
    }

    /// A chat log on a file of its own checkpoints it, at the default
    /// `sync`, whatever the inbox asked of its own file; news on the
    /// chat log's file keeps a store of its own, and the chat log opens
    /// beside it.
    #[test]
    fn a_chat_log_on_its_own_file_checkpoints_it() {
        use hxd_store_sqlite::Synchronous;
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join("inbox.sqlite");
        let history = dir.path().join("history.sqlite");
        let cfg = parse(&format!(
            "[inbox]\ndb = {:?}\nsync = \"full\"\n[history]\ndb = {:?}\n",
            inbox.to_string_lossy(),
            history.to_string_lossy()
        ))
        .unwrap();
        let log = open_runtime_stores(&cfg).unwrap().history_sqlite.unwrap();
        assert!(log.checkpoints());
        assert_eq!(log.synchronous().unwrap(), Synchronous::Normal);
        drop(log);

        // Another server's, since this file was the first's store.
        let history = dir.path().join("own.sqlite");
        let cfg = parse(&format!(
            "[history]\ndb = {:?}\n[news]\ndb = {:?}\n",
            history.to_string_lossy(),
            history.to_string_lossy()
        ))
        .unwrap();
        let stores = open_runtime_stores(&cfg).unwrap();
        let log = stores.history_sqlite.unwrap();
        assert_ne!(
            Arc::as_ptr(&log) as *const (),
            Arc::as_ptr(&stores.news.unwrap()) as *const ()
        );
        assert!(!log.checkpoints(), "the news store checkpoints the file");
    }

    #[test]
    fn a_fingerprint_is_accepted_in_the_form_an_operator_has_it() {
        // The account file's `[identity] fingerprint` and the roster
        // both carry the 52-character form; requiring hex meant that
        // after `rm alice.toml` there was no way to purge her mail.
        let raw = [0x5au8; 32];
        let text = hl_identity::Fingerprint(raw).to_string();
        assert_eq!(text.len(), 52);
        assert_eq!(parse_fingerprint(&text), Ok(raw));
        assert_eq!(parse_fingerprint(&format!("  {text}  ")), Ok(raw));
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(parse_fingerprint(&hex), Ok(raw));
        assert!(parse_fingerprint("nonsense").is_err());
    }

    #[test]
    fn the_ng_sections_forwarded_header_is_optional_and_checked() {
        let cfg = parse("[ng]\nbind = \"127.0.0.1:5700\"\n").unwrap();
        assert_eq!(cfg.ng.as_ref().unwrap().forwarded_header, "x-forwarded-for");
        let cfg = parse("[ng]\nforwarded_header = \"none\"\n").unwrap();
        assert_eq!(
            ForwardedHeader::parse(&cfg.ng.unwrap().forwarded_header).unwrap(),
            ForwardedHeader::None
        );
        // A header we don't read is a startup error: an operator who
        // names one is asserting their proxy writes it, and believing
        // the wrong one is what §5.3 is about.
        let cfg = parse("[ng]\nforwarded_header = \"x-real-ip\"\n").unwrap();
        assert!(ForwardedHeader::parse(&cfg.ng.unwrap().forwarded_header).is_err());
    }

    #[test]
    fn purging_a_server_with_no_database_makes_none() {
        // `open_inbox` creates the file when it is missing, which is
        // right at startup and wrong for an operator command —
        // `--dry-run` in particular, whose whole promise is that it
        // changes nothing.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("messages.db");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        let err = inbox_purge(&cfg, "alice", None, true).unwrap_err();
        assert!(err.contains("nothing to purge"), "{err}");
        assert!(!db.exists(), "a dry run must not create a database");
        let err = inbox_purge(&cfg, "alice", None, false).unwrap_err();
        assert!(err.contains("nothing to purge"), "{err}");
        assert!(!db.exists());
    }

    #[test]
    fn a_push_section_is_checked_before_anything_binds() {
        let ok = parse("[push]\ncontact = \"mailto:admin@example.org\"\n")
            .expect("contact is the only key the section itself requires");
        let push = ok.push.unwrap();
        assert_eq!(push.content, "sender", "the default is not `full`");
        assert_eq!(push.vapid_key, PathBuf::from("vapid.key"));
        assert_eq!(push.max_inflight, 64);

        // The checks that happen where the operator can be told, rather
        // than at the first notification nobody was watching for.
        let refused = |toml: &str| {
            let config = parse(toml).expect("it parses; it is the section that is wrong");
            match crate::push::build(&config) {
                Err(e) => e,
                Ok(_) => panic!("{toml:?} should have been refused"),
            }
        };
        assert!(
            refused("[push]\ncontact = \"mailto:a@example.org\"\ncontent = \"loud\"\n")
                .contains("content")
        );
        assert!(
            refused("[push]\ncontact = \"admin@example.org\"\n").contains("mailto:"),
            "a contact a push service cannot use is refused at startup"
        );
        assert!(
            refused("[push]\ncontact = \"mailto:a@example.org\"\nmax_inflight = 0\n")
                .contains("max_inflight")
        );

        for toml in [
            "[push]\ncontact = \"mailto:a@example.org\"\n",
            "[push]\ncontact = \"mailto:a@example.org\"\ndb = \"push.sqlite\"\n",
            "[inbox]\ndb = \"inbox.sqlite\"\n\n[push]\ncontact = \"mailto:a@example.org\"\n",
            "[news]\ndb = \"news.sqlite\"\n\n[push]\ncontact = \"mailto:a@example.org\"\n",
        ] {
            check_config(&parse(toml).unwrap()).unwrap_or_else(|e| panic!("{toml:?}: {e}"));
        }
        let none =
            parse("[push]\ncontact = \"mailto:a@example.org\"\ndb = \"p\"\nmax_devices = 0\n")
                .unwrap();
        assert!(check_config(&none).unwrap_err().contains("max_devices"));
    }

    /// `gateway = "uniqush"`: the section it needs, a token over TCP, a
    /// service uniqush accepts, and a timeout longer than uniqush's own.
    #[cfg(feature = "uniqush")]
    #[test]
    fn a_uniqush_gateway_is_checked_before_anything_binds() {
        let dir = tempfile::tempdir().unwrap();
        let token = dir.path().join("api-token");
        std::fs::write(&token, "s3cret\n").unwrap();
        let push = "[push]\ncontact = \"mailto:a@example.org\"\n";
        let uniqush = format!("{push}gateway = \"uniqush\"\n");
        let section = format!("[push.uniqush]\nservice = \"hxd\"\ntoken_file = {token:?}\n");

        assert!(
            crate::push::build(&parse(&format!("{uniqush}{section}")).unwrap())
                .unwrap()
                .is_some()
        );
        assert!(
            crate::push::build(
                &parse(&format!(
                    "{uniqush}[push.uniqush]\nservice = \"hxd\"\naddr = \"unix:/run/uniqush.sock\"\n"
                ))
                .unwrap()
            )
            .is_ok(),
            "a socket needs no token"
        );
        assert!(
            parse(&format!(
                "{uniqush}[push.uniqush]\ntoken_file = {token:?}\n"
            ))
            .is_err(),
            "service has no default"
        );
        for (toml, says) in [
            (uniqush.clone(), "[push.uniqush]"),
            // A section the configured gateway would ignore.
            (format!("{push}{section}"), "gateway"),
            (
                format!("{uniqush}[push.uniqush]\nservice = \"hxd\"\n"),
                "token_file",
            ),
            (
                format!("{uniqush}[push.uniqush]\nservice = \"h x d\"\ntoken_file = {token:?}\n"),
                "service",
            ),
            (
                format!("{uniqush}timeout = 30\n{section}"),
                "request_timeout",
            ),
            (format!("{push}gateway = \"apns\"\n"), "gateway"),
        ] {
            match crate::push::build(&parse(&toml).unwrap()) {
                Err(e) => assert!(e.contains(says), "{toml:?}: {e}"),
                Ok(_) => panic!("{toml:?} should have been refused"),
            }
        }
    }

    /// A missing key is a first start only when there are no devices: a
    /// deleted file, or a moved `vapid_key`, must not mint a key every
    /// registered device is already invalid against.
    #[cfg(feature = "push")]
    #[tokio::test]
    async fn a_lost_key_with_devices_registered_refuses_to_start() {
        use hxd_core::push::{Device, DeviceId, MemoryDevices};
        use hxd_core::PushStore;

        let dir = tempfile::tempdir().unwrap();
        let mut config = parse("[push]\ncontact = \"mailto:a@example.org\"\ndb = \"p\"\n").unwrap();
        config.push.as_mut().unwrap().vapid_key = dir.path().join("vapid.key");
        let push = crate::push::build(&config).unwrap().unwrap();

        let devices = Arc::new(MemoryDevices::new());
        devices
            .register(
                &Device {
                    owner: hxd_core::inbox::Mailbox::login("alice"),
                    devid: DeviceId::parse("alices-phone").unwrap(),
                    endpoint: "https://push.example/1".into(),
                    p256dh: [4; 65],
                    auth: [9; 16],
                    expires: None,
                    registered_at: std::time::SystemTime::now(),
                    last_push_at: None,
                    delivery_point: None,
                    epoch: 0,
                },
                8,
            )
            .unwrap();
        let refused = match push.start(devices) {
            Err(e) => e,
            Ok(_) => panic!("a missing key with devices registered must not start"),
        };
        assert!(refused.contains("push rekey"), "{refused}");
        assert!(
            !dir.path().join("vapid.key").exists(),
            "and nothing was minted"
        );

        // An empty registry is a first start.
        push.start(Arc::new(MemoryDevices::new())).unwrap();
        assert!(dir.path().join("vapid.key").exists());
        assert!(push.info().is_some(), "and the login block has its key");
    }

    /// `hxd push rekey` replaces the key and drops the rows it
    /// invalidated, in the file the server keeps them in.
    #[cfg(feature = "push")]
    #[test]
    fn a_rekey_takes_the_devices_with_the_old_key() {
        use hxd_core::push::{Device, DeviceId};
        use hxd_core::PushStore;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("push.sqlite");
        let mut config = parse("[push]\ncontact = \"mailto:a@example.org\"\ndb = \"p\"\n").unwrap();
        let section = config.push.as_mut().unwrap();
        section.db = Some(db.clone());
        section.vapid_key = dir.path().join("vapid.key");
        let old = hxd_push_webpush::Vapid::load_or_create(
            &dir.path().join("vapid.key"),
            "mailto:a@example.org",
            true,
        )
        .unwrap()
        .public_key()
        .to_string();
        {
            let store =
                hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap();
            store
                .register(
                    &Device {
                        owner: hxd_core::inbox::Mailbox::login("alice"),
                        devid: DeviceId::parse("alices-phone").unwrap(),
                        endpoint: "https://push.example/1".into(),
                        p256dh: [4; 65],
                        auth: [9; 16],
                        expires: None,
                        registered_at: std::time::SystemTime::now(),
                        last_push_at: None,
                        delivery_point: None,
                        epoch: 0,
                    },
                    8,
                )
                .unwrap();
        }
        let (dropped, new) = crate::push::rekey(&config).unwrap();
        assert_eq!(dropped, 1);
        assert_ne!(new, old);
        let store = hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
            .unwrap();
        assert!(!store.any_devices().unwrap());
    }

    /// `hxd friends retire`: an identity orphaned long enough, and no
    /// other, listed by a dry run that writes nothing, then owed its
    /// retire.
    #[test]
    fn friends_retire_lists_what_a_dry_run_would_retire_and_owes_it_otherwise() {
        use hxd_core::relationships::{Part, Report, Work};
        use hxd_core::RelationshipStore;
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("server.sqlite");
        let toml = "[inbox]\ndb = \"placeholder\"\n[messaging]\nenabled = true\n";
        let mut cfg = parse(toml).unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        cfg.paths.accounts = dir.path().join("accounts");
        let unread = friends_retire(&cfg, 5, true);
        assert!(unread.is_err(), "no database: {unread:?}");
        let day = Duration::from_secs(24 * 3600);
        let now = std::time::SystemTime::now();
        {
            let store =
                hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap();
            let (old, new) = ([1; 32], [2; 32]);
            let parts = [
                Part::Orphan(old, now - 10 * day),
                Part::Orphan(new, now - day),
            ];
            store.write(&parts, &Report::none()).unwrap();
            let (a, b) = (
                hxd_core::inbox::Mailbox::identified("", old),
                hxd_core::inbox::Mailbox::identified("bob", [3; 32]),
            );
            store.befriend(&a, &b, now).unwrap();
        }
        let unread = friends_retire(&cfg, 5, true);
        assert!(unread.is_err(), "no accounts to read: {unread:?}");
        for dry_run in [true, false] {
            let unread = friends_retire(&cfg, 11, dry_run);
            assert!(unread.is_err(), "nor with none so old: {unread:?}");
        }
        std::fs::create_dir(&cfg.paths.accounts).unwrap();
        let found = friends_retire(&cfg, 5, true).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].ends_with("orphaned 10 days ago, 1 friendships"),
            "{found:?}"
        );
        let read = || {
            let store = open_read_only(&db).unwrap();
            store
                .owed()
                .unwrap()
                .into_iter()
                .map(|o| o.work)
                .collect::<Vec<_>>()
        };
        assert_eq!(read(), [], "a dry run writes nothing");
        assert_eq!(friends_retire(&cfg, 5, false).unwrap(), found);
        assert_eq!(friends_retire(&cfg, 6, false).unwrap(), found, "again");
        let by = std::time::SystemTime::now() - 5 * day;
        assert!(
            matches!(read()[..], [Work::Retire { key, by: b }] if key == [1; 32] && b <= by),
            "owed: {:?}",
            read()
        );
        assert_eq!(
            friends_retire(&cfg, 11, true).unwrap(),
            Vec::<String>::new()
        );
        assert!(friends_retire(&cfg, 3651, true).is_err(), "past the bound");
        cfg.messaging.as_mut().unwrap().enabled = false;
        assert!(friends_retire(&cfg, 5, true).is_err(), "messaging off");
    }

    #[test]
    fn a_purge_takes_the_push_devices_too() {
        use hxd_core::push::{Device, DeviceId};
        use hxd_core::PushStore;

        // A database at `path` in which alice has registered a phone.
        fn alice_has_a_phone(path: &Path) {
            let store =
                hxd_store_sqlite::SqliteStore::open(path, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap();
            store
                .register(
                    &Device {
                        owner: hxd_core::inbox::Mailbox::login("alice"),
                        devid: DeviceId::parse("alices-phone").unwrap(),
                        endpoint: "https://push.example/1".into(),
                        p256dh: [4; 65],
                        auth: [9; 16],
                        expires: None,
                        registered_at: std::time::SystemTime::now(),
                        last_push_at: None,
                        delivery_point: None,
                        epoch: 0,
                    },
                    8,
                )
                .unwrap();
        }

        // The shared file, found the way the news subscriptions are: a
        // later holder of the login must not inherit someone's phone.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("server.sqlite");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        cfg.paths.accounts = dir.path().join("accounts");
        alice_has_a_phone(&db);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
        assert_eq!(
            inbox_purge(&cfg, "alice", None, true).unwrap(),
            0,
            "and the next alice is pushed at nobody's phone"
        );

        // News keeping a file of its own does not move the devices: they
        // are where the server keeps them, beside the mail.
        let mail = dir.path().join("mail.sqlite");
        let news = dir.path().join("own-news.sqlite");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n\n[news]\n\n[news.notify]\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = mail.clone();
        cfg.news.as_mut().unwrap().db = Some(news);
        cfg.paths.accounts = dir.path().join("accounts");
        alice_has_a_phone(&mail);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 0);

        // `[push]` keeping a file of its own is where the server writes
        // them, so it is where the purge looks — beside mail or with no
        // mail at all.
        let own = dir.path().join("own-push.sqlite");
        let push = format!("[push]\ncontact = \"mailto:a@example.org\"\ndb = {own:?}\n");
        let mut cfg = parse(&format!("[inbox]\ndb = \"placeholder\"\n\n{push}")).unwrap();
        cfg.inbox.as_mut().unwrap().db = dir.path().join("mail-too.sqlite");
        cfg.paths.accounts = dir.path().join("accounts");
        alice_has_a_phone(&own);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);

        let mut cfg = parse(&push).unwrap();
        cfg.paths.accounts = dir.path().join("accounts");
        alice_has_a_phone(&own);
        assert_eq!(
            inbox_purge(&cfg, "alice", None, false).unwrap(),
            1,
            "a server that keeps push and no mail is purged too, not refused"
        );
    }

    #[test]
    fn a_purge_takes_the_reactions_too() {
        use hxd_core::history::{ChatLog, NewLine};
        use hxd_core::reaction::{ReactAct, ReactionKey};

        // A chat log at `path` with one line alice reacted to.
        fn alice_reacted(path: &Path) {
            let store =
                hxd_store_sqlite::SqliteStore::open(path, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap();
            let line = store
                .append(&NewLine {
                    from_proved: None,
                    channel: 0,
                    ghost: None,
                    from_nick: "bob".into(),
                    from_login: Some("bob".into()),
                    from_fingerprint: None,
                    icon: 0,
                    text: "hi".into(),
                    flags: Default::default(),
                    at: SystemTime::now(),
                    guid: None,
                    signed: None,
                    home_key: None,
                    home: None,
                    re: None,
                    emoji: None,
                })
                .unwrap();
            store
                .react(&ReactAct {
                    channel: 0,
                    line,
                    who: &hxd_core::inbox::Mailbox::login("alice"),
                    nick: "alice",
                    key: &ReactionKey::emoji("\u{1F44D}").unwrap(),
                    add: true,
                    at: SystemTime::now(),
                    max_keys: 20,
                    max_per_user: 5,
                })
                .unwrap();
        }

        // Beside the mail, and in a file of `[history]`'s own on a server
        // that keeps no mail.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("server.sqlite");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n[history]\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        cfg.paths.accounts = dir.path().join("accounts");
        alice_reacted(&db);
        let own = dir.path().join("chat.sqlite");
        let mut alone = parse("[history]\n").unwrap();
        alone.history.as_mut().unwrap().db = Some(own.clone());
        alone.paths.accounts = dir.path().join("accounts");
        alice_reacted(&own);
        for cfg in [cfg, alone] {
            assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
            assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
            assert_eq!(
                inbox_purge(&cfg, "alice", None, true).unwrap(),
                0,
                "a later alice holds none of them"
            );
        }
    }

    #[test]
    fn a_purge_takes_the_news_subscriptions_too() {
        use hxd_core::news::{NewNode, NodeKind, SubScope};
        use hxd_core::NewsStore;

        // A database at `path` in which alice follows one category.
        fn alice_follows_one(path: &Path) {
            let store =
                hxd_store_sqlite::SqliteStore::open(path, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap();
            let node = NewNode {
                parent: None,
                kind: NodeKind::Category,
                name: "General".into(),
                guid: [1; 16],
                at: std::time::SystemTime::now(),
            };
            let cat = store.create_node(&node, 16).unwrap().id;
            store
                .subscribe(
                    &hxd_core::inbox::Mailbox::login("alice"),
                    SubScope::Category(cat),
                    10,
                    std::time::SystemTime::now(),
                )
                .unwrap();
        }

        // No `db` of its own: news shares the inbox's file, as the design
        // recommends, and the purge has to find it there.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("server.sqlite");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n\n[news]\n\n[news.notify]\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        cfg.paths.accounts = dir.path().join("accounts");
        alice_follows_one(&db);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
        assert_eq!(
            inbox_purge(&cfg, "alice", None, true).unwrap(),
            0,
            "a later alice follows nothing she did not ask for"
        );

        // And on a server that keeps news and no mail at all.
        let news_only = dir.path().join("news.sqlite");
        let mut cfg = parse("[news]\ndb = \"placeholder\"\n\n[news.notify]\n").unwrap();
        cfg.news.as_mut().unwrap().db = Some(news_only.clone());
        cfg.paths.accounts = dir.path().join("accounts");
        alice_follows_one(&news_only);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 0);

        // And with `[news]` taken out since: the file it shared keeps what
        // it wrote, for a later alice to find when news comes back.
        let shared = dir.path().join("news-off.sqlite");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = shared.clone();
        cfg.paths.accounts = dir.path().join("accounts");
        alice_follows_one(&shared);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 1);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 0);
    }

    #[test]
    fn a_dry_run_against_a_real_database_leaves_the_database_alone() {
        // The other half: an existing file was opened the startup way,
        // which switches it to WAL and *migrates* it — so a dry run
        // against a server one version back did the upgrade the operator
        // was still deciding about, and one against a fresh 0-byte file
        // wrote a whole schema.
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("messages.db");
        std::fs::write(&db, b"").unwrap();
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();

        // A file with no schema in it holds no mail, and says so
        // without writing one.
        let err = inbox_purge(&cfg, "alice", None, true).unwrap_err();
        assert!(err.contains("no schema"), "{err}");
        assert_eq!(
            std::fs::metadata(&db).unwrap().len(),
            0,
            "a dry run must not create a schema"
        );
        assert!(
            !dir.path().join("messages.db-wal").exists(),
            "nor switch the journal mode"
        );

        // A real database, as a running server leaves it.
        inbox_purge(&cfg, "alice", None, false).unwrap();
        let before = std::fs::read(&db).unwrap();
        assert!(!before.is_empty());

        // And a dry run over that one reads it and leaves it alone.
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 0);
        assert_eq!(
            std::fs::read(&db).unwrap(),
            before,
            "a dry run must not migrate, vacuum or otherwise touch the file"
        );
        // What it does not promise is an untouched *directory*: reading a
        // WAL database creates the `-shm` the format needs, and an empty
        // `-wal` with it, wherever the directory allows. Asserted rather
        // than left implied, because the sibling test below asserts the
        // absence of both for the one case that cannot afford them, and
        // the difference between the two is the whole contract.
        assert!(
            dir.path().join("messages.db-shm").exists(),
            "the ordinary read takes the sidecar path"
        );
    }

    #[test]
    fn a_dry_run_counts_every_row_the_real_purge_removes() {
        use hxd_core::inbox::{Mailbox, MessageKind, MessageStore, NewMessage};
        use hxd_core::RelationshipStore;
        use std::time::SystemTime;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("messages.db");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        let store = hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
            .unwrap();
        let alice = Mailbox::login("alice");
        let bob = Mailbox::login("bob");
        let carol = Mailbox::login("carol");
        let push = |to: &Mailbox, from: &Mailbox, kind| {
            store
                .push(
                    &NewMessage {
                        sender_proved: None,
                        recipient: to.clone(),
                        sender: Some(from.clone()),
                        sender_nick: from.login.clone(),
                        body: "row".into(),
                        sent_at: SystemTime::UNIX_EPOCH,
                        guid: None,
                        kind,
                        media: None,
                        signed: None,
                        friendship: None,
                        sender_address: None,
                        re: None,
                        emoji: None,
                    },
                    usize::MAX,
                )
                .unwrap();
        };
        push(&alice, &bob, MessageKind::Message);
        push(&alice, &carol, MessageKind::Message);
        push(&alice, &bob, MessageKind::ReadReceipt);
        for _ in 0..3 {
            push(&bob, &alice, MessageKind::Message);
        }
        store
            .set_blocked(&alice, &bob, true, SystemTime::UNIX_EPOCH)
            .unwrap();
        store
            .set_blocked(&carol, &alice, true, SystemTime::UNIX_EPOCH)
            .unwrap();
        drop(store);

        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 8);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 8);
    }

    /// The reactions on a mailbox's mail and its stubs, each once though
    /// it is also the mailbox's own, and those it made elsewhere, and
    /// none of anyone else's on anyone else's mail.
    #[test]
    fn inbox_purge_dry_run_counts_the_message_reactions_it_would_take() {
        use hxd_core::inbox::{Delivery, Mailbox, MessageStore, NewMessage, Pushed};
        use hxd_core::reaction::{MessageReactAct, ReactionKey};
        use std::time::{Duration, UNIX_EPOCH};

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("messages.db");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        let store = hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
            .unwrap();
        let (alice, bob, carol) = (
            Mailbox::login("alice"),
            Mailbox::login("bob"),
            Mailbox::login("carol"),
        );
        let (thumbs, party) = (
            ReactionKey::emoji("\u{1F44D}").unwrap(),
            ReactionKey::emoji("\u{1F389}").unwrap(),
        );
        let send = |to: &Mailbox, reactions: &[(&Mailbox, &ReactionKey)]| {
            let sent = NewMessage {
                sender_proved: None,
                recipient: to.clone(),
                sender: Some(bob.clone()),
                sender_nick: "bob".into(),
                body: "hi".into(),
                sent_at: UNIX_EPOCH,
                guid: None,
                kind: hxd_core::inbox::MessageKind::Message,
                media: None,
                signed: None,
                friendship: None,
                sender_address: None,
                re: None,
                emoji: None,
            };
            let Pushed::Stored { id, reference, .. } = store.push(&sent, usize::MAX).unwrap()
            else {
                panic!("stored");
            };
            for (who, key) in reactions {
                store
                    .react_message(&MessageReactAct {
                        reference,
                        who,
                        nick: &who.login,
                        key,
                        add: true,
                        at: UNIX_EPOCH,
                        open_since: UNIX_EPOCH,
                        max_keys: 8,
                        max_per_user: 8,
                    })
                    .unwrap();
            }
            id
        };
        // Mail claimed by an identity before its reactions moved: alice's
        // own is reached by her key alone.
        send(&alice, &[(&alice, &party)]);
        store.claim("alice", &[1; 32]).unwrap();
        send(&alice, &[(&bob, &thumbs), (&alice, &party)]);
        let read = send(&alice, &[(&bob, &thumbs)]);
        send(&carol, &[(&carol, &thumbs)]);
        let secs = Duration::from_secs;
        store
            .mark_delivered(&[read], UNIX_EPOCH, Delivery::Read)
            .unwrap();
        assert_eq!(
            store.prune(UNIX_EPOCH + secs(200), secs(500), secs(100)),
            Ok(1),
            "the read one is left as a stub"
        );
        drop(store);

        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 5);
        assert_eq!(inbox_purge(&cfg, "alice", None, false).unwrap(), 5);
        assert_eq!(inbox_purge(&cfg, "alice", None, true).unwrap(), 0);
        let store = open_read_only(&db).unwrap();
        assert_eq!(
            store.message_reactions_held(&carol).unwrap(),
            1,
            "carol's own are hers"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_stopped_inbox_can_be_dry_run_from_a_read_only_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("messages.db");
        let mut cfg = parse("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = db.clone();
        drop(
            hxd_store_sqlite::SqliteStore::open(&db, hxd_store_sqlite::Synchronous::Normal)
                .unwrap(),
        );

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = inbox_purge(&cfg, "alice", None, true);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(result.unwrap(), 0);
        assert!(!dir.path().join("messages.db-shm").exists());
        assert!(!dir.path().join("messages.db-wal").exists());
    }

    #[test]
    fn a_bot_suffix_leaves_a_nick_room_for_its_name() {
        for (suffix, ok) in [
            ("", true),
            (" [bot]", true),
            (" bot", true),
            ("[123456789]", true),
            ("[1234567890]", true),
            ("[12345678901]", false),
            ("bot", false),
            ("   ", false),
            (" \u{2699}", false),
            ("?", false),
            (" [?]", false),
            (" bot\\t", true),
            (" bot\t", false),
        ] {
            let cfg = parse(&format!("[server]\nbot_suffix = {suffix:?}\n")).unwrap();
            assert_eq!(check_config(&cfg).is_ok(), ok, "{suffix:?}");
        }
    }

    /// Parse a config the way [`Config::load`] would, without a file.
    fn parse(toml_text: &str) -> Result<Config, String> {
        toml::from_str(toml_text).map_err(|e| e.to_string())
    }

    #[cfg(feature = "feeds")]
    #[test]
    fn feeds_are_checked_before_any_is_polled() {
        let feed = |extra: &str| {
            format!(
                "[news]\ndb = \"n.sqlite\"\n[[news.feed]]\nname = \"mobius\"\n\
                 url = \"https://e.org/releases.atom\"\ncategory = \"Software/Mobius\"\n{extra}"
            )
        };
        let good = parse(&format!(
            "{}[[news.feed]]\nname = \"lan\"\nurl = \"http://10.0.0.5/feed.xml\"\n\
             category = \"Local\"\nkeep = 5\nreplies = true\n",
            feed("every = 3600\n")
        ))
        .unwrap();
        check_config(&good).unwrap();
        let specs = good.news.as_ref().unwrap().feed_specs();
        assert_eq!(specs[0].category, ["Software", "Mobius"]);
        assert_eq!((specs[0].keep, specs[0].replies), (100, false));
        assert_eq!((specs[1].keep, specs[1].replies), (5, true));

        for (config, says) in [
            (feed("every = 60\n"), "min_every"),
            (feed("category = \"Software//Mobius\"\n").replace("category = \"Software/Mobius\"\n", ""), "category"),
            (feed("").replace("https://e.org", "ftp://e.org"), "url"),
            (feed("").replace("https://", "https://user:pw@"), "url"),
            (
                format!("{}[[news.feed]]\nname = \"mobius\"\nurl = \"https://e.org/b\"\ncategory = \"B\"\n", feed("")),
                "a name of its own",
            ),
            (feed("").replace("[[news.feed]]", "[news.feeds]\nproxy = \"socks5://p:1080\"\n[[news.feed]]"), "proxy"),
            (feed("").replace("[[news.feed]]", "[news.feeds]\nevery = 100\n[[news.feed]]"), "min_every"),
            (feed("every = 999999999\n"), "at most a week"),
            (
                format!(
                    "{}[[news.feed]]\nname = \"b\"\nurl = \"https://e.org/b\"\n\
                     category = \"Software/Mobius\"\nreplies = true\n",
                    feed("")
                ),
                "agree on replies",
            ),
        ] {
            let err = check_config(&parse(&config).unwrap()).unwrap_err();
            assert!(err.contains(says), "{config}\n=> {err}");
        }
    }

    /// A `[voice.video]` section with every field distinct, so a limit
    /// copied into the wrong slot shows up as a mismatched number rather
    /// than an equal one.
    fn distinct_video() -> VideoSection {
        VideoSection {
            max_cameras_per_room: 11,
            max_screens_per_room: 12,
            max_width: 1281,
            max_height: 721,
            max_fps: 31,
            max_bitrate: 1_500_001,
            screen_max_width: 1921,
            screen_max_height: 1081,
            screen_max_fps: 16,
            screen_max_bitrate: 2_500_001,
            changes: 13,
            change_seconds: 14,
        }
    }

    #[test]
    fn every_video_limit_lands_on_the_kind_it_names() {
        let cfg = distinct_video().to_video_config();
        assert_eq!(cfg.camera.max_width, 1281);
        assert_eq!(cfg.camera.max_height, 721);
        assert_eq!(cfg.camera.max_fps, 31);
        assert_eq!(cfg.camera.max_bitrate, 1_500_001);
        assert_eq!(cfg.camera.max_per_room, 11);
        assert_eq!(cfg.screen.max_width, 1921);
        assert_eq!(cfg.screen.max_height, 1081);
        assert_eq!(cfg.screen.max_fps, 16);
        assert_eq!(cfg.screen.max_bitrate, 2_500_001);
        assert_eq!(cfg.screen.max_per_room, 12);
    }

    #[test]
    fn a_video_section_is_read_out_of_the_voice_table() {
        // Nested, not beside `[voice]`: video shares the voice room's
        // transport, so the TOML nests the way the subsystems do.
        let c = parse(
            r#"
            [server]
            bind = "0.0.0.0:5500"

            [voice]
            advertise = ["198.51.100.9:5504"]
            max_per_room = 24

            [voice.video]
            max_cameras_per_room = 4
            max_screens_per_room = 2
            max_width = 1280
            max_height = 720
            max_fps = 24
            max_bitrate = 1200000
            "#,
        )
        .expect("a realistic voice-with-video config");
        let voice = c.voice.as_ref().expect("[voice]");
        assert_eq!(voice.max_per_room, 24);
        let video = voice.video.as_ref().expect("[voice.video]");
        assert_eq!(video.max_cameras_per_room, 4);
        assert_eq!(video.max_width, 1280);
        // Anything the snippet left out keeps the spec's default rather
        // than becoming zero.
        assert_eq!(video.screen_max_fps, default_screen_fps());
        assert!(video_enabled(&c));
    }

    #[test]
    fn a_voice_section_without_a_video_table_leaves_video_off() {
        let c = parse(
            r#"
            [voice]
            advertise = ["198.51.100.9:5504"]
            "#,
        )
        .expect("voice without video");
        assert!(c.voice.as_ref().unwrap().video.is_none());
        assert!(!video_enabled(&c));
        // And the ceilings still resolve, to the built-in defaults, so
        // nothing downstream has to special-case the absence.
        assert_eq!(
            c.voice.as_ref().unwrap().video_config().camera.max_width,
            hxd_core::VideoLimits::CAMERA.max_width
        );
    }

    #[test]
    fn the_voice_allowances_default_and_are_read_from_both_tables() {
        let c = parse("[voice]\nadvertise = [\"198.51.100.9:5504\"]\n").unwrap();
        let voice = c.voice.as_ref().unwrap();
        assert_eq!(
            voice.voice_limits().unwrap(),
            hxd_core::VoiceLimits::DEFAULT
        );
        assert_eq!(voice.police_factor, 1.5);

        let c = parse(
            r#"
            [voice]
            advertise = ["198.51.100.9:5504"]
            joins = 3
            join_seconds = 30
            status_debounce_ms = 0
            police_factor = 2

            [voice.video]
            changes = 7
            change_seconds = 21
            "#,
        )
        .expect("every allowance set");
        let voice = c.voice.as_ref().unwrap();
        assert_eq!(voice.police_factor, 2.0, "an integer is a factor too");
        assert_eq!(
            voice.voice_limits().unwrap(),
            hxd_core::VoiceLimits {
                joins: 3,
                joins_per: Duration::from_secs(30),
                video_changes: 7,
                video_changes_per: Duration::from_secs(21),
                status_debounce: Duration::ZERO,
            }
        );
    }

    #[cfg(feature = "voice")]
    #[test]
    fn the_default_police_factor_is_the_policers_own() {
        assert_eq!(default_police_factor(), hxd_voice::police::DEFAULT_FACTOR);
    }

    #[test]
    fn a_police_factor_of_zero_or_at_least_one_is_accepted() {
        for ok in ["0", "1", "1.0", "3"] {
            let c = parse(&format!(
                "[voice]\nadvertise = [\"198.51.100.9:5504\"]\npolice_factor = {ok}\n"
            ))
            .unwrap();
            assert!(check_config(&c).is_ok(), "police_factor = {ok} was refused");
        }
    }

    #[test]
    fn a_voice_allowance_without_its_seconds_or_a_factor_under_one_is_refused() {
        for bad in [
            "joins = 3\njoin_seconds = 0\n",
            "police_factor = -1\n",
            "police_factor = 0.5\n",
            "police_factor = nan\n",
            "[voice.video]\nchanges = 3\nchange_seconds = 0\n",
        ] {
            let c = parse(&format!(
                "[voice]\nadvertise = [\"198.51.100.9:5504\"]\n{bad}"
            ))
            .unwrap();
            assert!(check_config(&c).is_err(), "{bad:?} was accepted");
        }
    }

    #[test]
    fn max_per_room_defaults_to_the_spec_value_and_may_reach_the_ceiling() {
        let c = parse("[voice]\nadvertise = [\"198.51.100.9:5504\"]\n").unwrap();
        assert_eq!(
            c.voice.as_ref().unwrap().max_per_room,
            hxd_core::DEFAULT_MAX_PER_ROOM
        );
        let c = parse(&format!(
            "[voice]\nadvertise = [\"198.51.100.9:5504\"]\nmax_per_room = {MAX_PER_ROOM_CEILING}\n"
        ))
        .expect("the ceiling itself is a legal value");
        assert_eq!(c.voice.unwrap().max_per_room, MAX_PER_ROOM_CEILING);
    }

    #[test]
    fn a_max_per_room_the_wire_cannot_carry_is_a_config_error() {
        // Six bytes a participant in a `u16`-length chunk, so a room this
        // size would trip the assertion in `pack_frame` inside a writer
        // task and leave that connection mute. The operator hears about
        // it now instead.
        let err = parse(&format!(
            "[voice]\nadvertise = [\"198.51.100.9:5504\"]\nmax_per_room = {}\n",
            u16::MAX as usize / 6 + 1
        ))
        .unwrap_err();
        assert!(err.contains(&MAX_PER_ROOM_CEILING.to_string()), "{err}");
        assert!(err.contains("max_per_room"), "{err}");
    }

    #[test]
    fn neither_wire_advertises_voice_or_video_without_an_sfu() {
        // `[voice.video]` in the file is not enough: the bits and the
        // strings follow the SFU that was actually built, never the
        // config alone.
        let c = parse(
            r#"
            [voice]
            advertise = ["198.51.100.9:5504"]

            [voice.video]
            max_width = 1280
            "#,
        )
        .unwrap();
        assert!(video_enabled(&c));
        // Text-Encoding is the one bit that needs nothing built.
        assert_eq!(
            legacy_caps(&c, None, None, false),
            Caps::empty().with(cap::TEXT_ENCODING)
        );
        assert!(ng_caps(&c, None, None).is_empty());
    }

    #[test]
    fn bit_19_is_offered_where_reactions_are_kept_beside_bit_17() {
        let structured = "[structured_chat]\nenabled = true\n";
        let reactions = "[reactions]\nenabled = true\n";
        for (case, sections, want) in [
            ("both", format!("{structured}{reactions}"), true),
            ("no [reactions]", structured.to_string(), false),
            (
                "[reactions] off",
                format!("{structured}[reactions]\nenabled = false\n"),
                false,
            ),
            ("no [structured_chat]", reactions.to_string(), false),
            (
                "[structured_chat] off",
                format!("[structured_chat]\nenabled = false\n{reactions}"),
                false,
            ),
        ] {
            let c = parse(&format!("[history]\ndb = \"hx.db\"\n{sections}")).unwrap();
            check_config(&c).unwrap();
            let caps = legacy_caps(&c, None, None, false);
            assert_eq!(caps.has(cap::REACTIONS), want, "{case}");
        }
    }

    /// The capability answers with a real SFU behind them. Building one
    /// binds a UDP socket, which is all `Voice` needs — no `Core`, no
    /// listener, no session — so these can be unit tests. An ephemeral
    /// port keeps them from colliding with anything.
    #[cfg(feature = "voice")]
    mod with_an_sfu {
        use super::*;

        fn voiced(video: bool) -> (Config, Voice) {
            let mut text = String::from(
                "[voice]\nbind = \"127.0.0.1:0\"\nadvertise = [\"198.51.100.9:5504\"]\n",
            );
            if video {
                text.push_str("\n[voice.video]\nmax_width = 1280\n");
            }
            let config = parse(&text).unwrap();
            let voice = voice::build(&config)
                .expect("a concrete bind and one advertised address")
                .expect("[voice] is present");
            (config, voice)
        }

        #[test]
        fn voice_alone_is_advertised_when_video_is_not_configured() {
            let (config, voice) = voiced(false);
            let caps = legacy_caps(&config, Some(&voice), None, false);
            assert!(caps.has(cap::VOICE));
            assert!(!caps.has(cap::VIDEO));
            assert_eq!(
                ng_caps(&config, Some(&voice), None),
                vec!["voice".to_string()]
            );
        }

        #[test]
        fn video_is_advertised_only_alongside_voice() {
            let (config, voice) = voiced(true);
            let caps = legacy_caps(&config, Some(&voice), None, false);
            assert!(caps.has(cap::VOICE));
            assert!(caps.has(cap::VIDEO));
            assert_eq!(
                ng_caps(&config, Some(&voice), None),
                vec!["voice".to_string(), "video".to_string()]
            );
        }
    }

    #[test]
    fn files_requires_exactly_one_source_mode_and_secure_nonzero_limits() {
        let local = parse("[files]\nroot = \"files\"\n").unwrap();
        check_config(&local).unwrap();
        let files = local.files.unwrap();
        assert_eq!(files.root, Some(PathBuf::from("files")));
        assert!(files.manifest.is_none());
        assert_eq!(files.max_partials, 1_024);
        assert_eq!(files.max_partials_per_account, 4);
        assert_eq!(files.upload_timeout, 60 * 60);

        let manifest =
            parse("[files]\nmanifest = \"files.json\"\norigin = \"https://example.test/\"\n")
                .unwrap();
        check_config(&manifest).unwrap();

        for invalid in [
            "[files]\n",
            "[files]\nmanifest = \"files.json\"\n",
            "[files]\norigin = \"https://example.test/\"\n",
            "[files]\nroot = \"files\"\nmanifest = \"files.json\"\norigin = \"https://example.test/\"\n",
        ] {
            let config = parse(invalid).unwrap();
            assert!(check_config(&config).unwrap_err().contains("either root"));
        }
        for key in [
            "max_partial_bytes",
            "max_partials",
            "max_partials_per_account",
            "upload_timeout",
            "partial_ttl",
            "max_depth",
        ] {
            let config = parse(&format!("[files]\nroot = \"files\"\n{key} = 0\n")).unwrap();
            assert!(check_config(&config).is_err(), "{key}");
        }
        let deep = parse("[files]\nroot = \"files\"\nmax_depth = 65\n").unwrap();
        assert!(check_config(&deep).unwrap_err().contains("max_depth"));
    }
}
