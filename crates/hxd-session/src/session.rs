//! The per-connection session actor.
//!
//! Three tasks per connection: a **reader** that frames the socket and
//! feeds a channel, a **writer** that owns the write half and stamps the
//! push transaction counter in one place, and the **session loop** that
//! selects over incoming frames and domain events. The split keeps
//! `read_frame` cancel-safety out of the picture (the reader never races a
//! select) and gives moderation a clean lever: a kick event just breaks the
//! session loop.
//!
//! The protocol flow (magic exchange, login chunk-walk, the version-driven
//! agreement dance, chat formatting, private-chat lifecycle) mirrors mhxd's
//! `rcv.c` / `chat.c` / `protocol/hotline.c`, the behavioral reference for
//! what 1.2 and 1.5 clients expect. Deviations are deliberate and
//! commented.

use crate::names::Names;
use crate::peer::peer_answer;
use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use hxd_core::access::bit;
use hxd_core::instrument::{self, Dir, Kind};
use hxd_core::video::VideoKind;
use hxd_core::voice::VoiceError;
use hxd_core::{
    Account, AccountRefused, AttachInfo, AuthBackend, AuthError, ChatError, ConnPermit, Core,
    Event, Events, FileEntry, FileKind, FilePrincipal, LinkAuthority, LinkOutcome, MsgOutcome,
    Proof, ReactError, SessionStatus, Share, Transport, Uid, UserInfo,
};
use hxproto::messages::{tag, ClientHdr, ServerHdr, NICK_COLOR_NONE};
use hxproto::text;
use hxproto::HL_DATA_HDR_LEN;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::{self, Receiver, Sender, UnboundedReceiver, UnboundedSender};
use tokio::sync::Notify;
use tokio::time::timeout;
use tracing::{debug, info, warn, Instrument};

use crate::accounts;
use crate::banner::Banner;
use crate::caps::{cap, Caps};
use crate::device::{self, Arrival};
use crate::emoji;
use crate::encoding::TextEncoding;
use crate::file_manage;
use crate::files;
use crate::frame::{pack_frame, read_frame, Frame, ReadError, MAX_FRAME_DATA};
use crate::friends;
use crate::media;
use crate::news::{self, LegacyNews};
use crate::reactions;
use crate::replies;
use crate::structured;
use crate::target;
use crate::video;
use crate::voice;

/// Server → client transaction opcodes not covered by
/// `hxproto::messages::ServerHdr` (which only carries what the gtkhx
/// client routes on). Values from `hotline.h`.
mod hdr {
    pub const TASK: u32 = 0x0001_0000;
    pub const AGREEMENT: u32 = 0x0000_006d;
    pub const BANNER: u32 = 0x0000_007a;
    pub const USER_CHANGE: u32 = 0x0000_012d;
    pub const USER_PART: u32 = 0x0000_012e;
    pub const USER_SELFINFO: u32 = 0x0000_0162;
    pub const CHAT: u32 = 0x0000_006a;
    pub const MSG: u32 = 0x0000_0068;
    pub const MSG_BROADCAST: u32 = 0x0000_0163;
    pub const CHAT_INVITE: u32 = 0x0000_0071;
    pub const CHAT_USER_CHANGE: u32 = 0x0000_0075;
    pub const CHAT_USER_PART: u32 = 0x0000_0076;
    pub const CHAT_SUBJECT: u32 = 0x0000_0077;
    pub const ICON_CHANGE: u32 = 0x0000_0748;
    pub const DOWNLOAD_INFO: u32 = 0x0000_00d3;
}

/// The transactions that name another user by uid, which must each fail
/// for a ghost (`docs/server-link.md` §6). A test reads `dispatch` for
/// every arm that takes a uid and requires it here, and the link e2e
/// suite sends each of these to a ghost: a new one cannot quietly start
/// acting on another server's user.
pub const NAMES_A_USER: &[ClientHdr] = &[
    ClientHdr::Msg,
    ClientHdr::UserGetInfo,
    ClientHdr::UserKick,
    ClientHdr::ChatCreate,
    ClientHdr::ChatInvite,
];

/// fogWraith's GIF Icons extension (`docs/avatars.md` §3): client
/// opcodes hxproto routes no enum for.
mod gif_icons {
    pub const GET_LIST: u32 = 0x0000_0745;
    pub const SET: u32 = 0x0000_0746;
    pub const GET: u32 = 0x0000_0747;
}

/// What a transaction costs of a session's spam points
/// (`hxd_core::FloodLimits`): mhxd's `spamconf` table, entry for entry,
/// and its default of 10 for every type the table does not list, those it
/// handles and those it does not alike. The extensions this server speaks
/// that mhxd never did — chat history, inline media, voice and video —
/// cost nothing, a deliberate deviation: mhxd's default would charge
/// each piece of one photo's upload or one call's ICE trickle 10, and
/// ban its sender within the window.
///
/// Fetching icons costs nothing either, against mhxd's table. A GIF
/// Icons client asks for every icon in the user list as it logs in, and
/// at mhxd's price that bans it on any room of a few dozen people: the
/// client doing what it was built to do is not a flood.
fn spam_points(ty: u32) -> u32 {
    let free = [
        ClientHdr::GetChatHistory,
        ClientHdr::VoiceJoin,
        ClientHdr::VoiceLeave,
        ClientHdr::VoiceSdpAnswer,
        ClientHdr::VoiceIce,
        ClientHdr::VoiceMute,
        ClientHdr::VideoStart,
        ClientHdr::VideoStop,
        ClientHdr::VideoState,
        ClientHdr::VideoSubscribe,
    ];
    if free.iter().any(|h| h.as_u32() == ty)
        || ty == media::trans::UPLOAD_MEDIA
        || ty == media::trans::DOWNLOAD_MEDIA
        || ty == gif_icons::GET_LIST
        || ty == gif_icons::GET
    {
        return 0;
    }
    match ty {
        101 | 103 => 20,             // news get, news post
        105 | 108 => 2,              // chat, message
        110 => 1,                    // kick
        112 => 10,                   // chat create
        113 => 8,                    // chat invite
        114 | 115 | 120 => 2,        // chat decline, join, subject
        116 => 1,                    // chat part
        121 => 4,                    // agreement (mhxd's table: "SetInfo")
        200 | 202 | 203 => 3,        // file list, get, put
        204..=209 => 7,              // file delete .. alias
        210 | 213 => 3,              // folder get, put
        214 => 1,                    // transfer stop
        300 | 304 => 20,             // user list, user change
        303 => 1,                    // user info
        348..=351 | 353 | 355 => 20, // accounts, broadcast
        352 => 10,                   // account read
        1862 => 20,                  // icon set
        _ => 10,
    }
}

/// Data tags hxproto has no constants for (the gtkhx client ignores
/// or hand-rolls them).
const TAG_BANNERID: u16 = 0x00a1;
/// `HTLC_DATA_CHAT_AWAY` — away-toggle rider on a chat send. Parsed and
/// ignored until away state exists.
const TAG_CHAT_AWAY: u16 = 0x0ea1;

/// The client hello: `"TRTPHOTL" 0x0001 0x0002`.
const CLIENT_MAGIC: [u8; 12] = *b"TRTPHOTL\x00\x01\x00\x02";
/// The server's answer: `"TRTP"` + a zero error code.
const SERVER_MAGIC: [u8; 8] = *b"TRTP\x00\x00\x00\x00";

/// Longest accepted chat/message payload, matching the reference server's
/// buffer cap.
const MAX_CHAT_INPUT: usize = 4096;

/// Server-wide configuration the sessions need.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Advertised server name (UTF-8; converted to Mac Roman on the wire).
    pub name: String,
    /// Advertised server version. `0` mimics a 1.0/1.2-era server: no
    /// version/name chunks in the login reply, no agreement flow.
    pub version: u16,
    /// Agreement text (UTF-8), shown unless the account opts out.
    pub agreement: Option<String>,
    /// How long a connection may exist before completing its login.
    pub login_timeout: Duration,
    /// How long a kick-with-ban's ban lasts: on the person kicked (the
    /// account's login, or the identity a guest proved) and on their
    /// address unless `[limits] exempt` holds it, so a plain guest on an
    /// exempt address is only kicked (`docs/moderation.md` §3.5).
    pub ban_time: Duration,
    /// The `DATA_CAPABILITIES` bits this server can actually honor. A
    /// session negotiates the intersection of these and what the client
    /// offered; the binary derives them from what is wired and
    /// configured, so a bit is never advertised by a build that can't
    /// serve it.
    pub caps: Caps,
    /// Set the cleartext marker bit in user flags for unencrypted
    /// sessions (`docs/hotline-ng-auth.md` §8). Off by default: see
    /// [`wire_color`].
    pub mark_cleartext: bool,
    /// How a tunnelled session's classic login reconciles with the
    /// socket's transport identity (`docs/hotline-ng-identity.md` §8.3).
    pub trtp_login: TrtpLogin,
    /// Mark a private message that waited in the inbox with the time it
    /// was sent. A message that arrives three days late and looks like it
    /// arrived this second is a worse experience than a slightly ugly
    /// one; an operator who disagrees turns it off.
    pub stamp_queued: bool,
    /// How `[news]` reaches this wire: the 1.5 listing's cap and the 1.2
    /// flat category (`docs/news.md` §12). Read only when the core has
    /// news at all.
    pub news: LegacyNews,
    /// What a HOPE login may agree (`docs/hope.md`); `None` refuses one.
    pub hope: Option<hxhope::server::Policy>,
}

/// See [`ServerConfig::trtp_login`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrtpLogin {
    /// Classic credentials are checked as on the TCP port; a named
    /// account must be the linked one or self-linkable (then it gets
    /// linked). Identity adds marking and admission, never replaces a
    /// password.
    #[default]
    Verify,
    /// A linked account is used and the classic credentials ignored.
    Trust,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            name: "hxd-ng".into(),
            version: 254,
            agreement: None,
            login_timeout: Duration::from_secs(10),
            ban_time: Duration::from_secs(1800),
            caps: Caps::empty(),
            hope: None,
            mark_cleartext: false,
            trtp_login: TrtpLogin::Verify,
            stamp_queued: true,
            news: LegacyNews::default(),
        }
    }
}

/// Everything a session needs from the server. Cheap to clone.
#[derive(Clone)]
pub struct ServerCtx {
    pub core: Arc<Core>,
    pub auth: Arc<dyn AuthBackend>,
    pub cfg: Arc<ServerConfig>,
    pub files: Option<Arc<hxd_files::FileService>>,
    /// The banner every 1.5+ client is shown after its agreement. Absent =
    /// none, and no `HTLS_HDR_BANNER` is ever sent.
    pub banner: Option<Arc<Banner>>,
    /// What checks a device proof (`crate::device`). Absent = none, and
    /// capability bit 14 is never confirmed.
    pub device_proof: Option<Arc<dyn device::DeviceProver>>,
}

/// The next connection, however long that takes. An accept error —
/// descriptors exhausted, most often, which anyone able to open enough
/// idle connections can cause — is waited out rather than returned: a
/// returned error ends the process, taking every session with it.
async fn accept(listener: &TcpListener, backoff: &mut Duration) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => {
                *backoff = Duration::from_millis(10);
                return accepted;
            }
            Err(e) => {
                warn!("accept failed; retrying: {e}");
                tokio::time::sleep(*backoff).await;
                *backoff = (*backoff * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Accept loop: one [`run_session`] task per connection. Plain TCP, so
/// the transport is cleartext and carries no identity. Never returns.
pub async fn serve(listener: TcpListener, ctx: ServerCtx) {
    let mut backoff = Duration::from_millis(10);
    loop {
        let (stream, peer) = accept(&listener, &mut backoff).await;
        let _ = stream.set_nodelay(true);
        let ctx = ctx.clone();
        let arrival = Arrival {
            port: stream.local_addr().ok().map(|a| a.port()),
            ..Arrival::default()
        };
        tokio::spawn(async move {
            let span = tracing::info_span!("session", %peer);
            run_connection(
                stream,
                peer,
                ctx,
                Transport::default(),
                LinkAuthority::default(),
                Direct::Admit,
                None,
                arrival,
            )
            .instrument(span)
            .await;
        });
    }
}

/// TLS handshakes in progress at once. Past it a new connection is
/// closed unanswered: a handshake costs the server real work, and a
/// client that opens connections and never finishes one should run out
/// of room here rather than run the process out of descriptors.
const MAX_TLS_HANDSHAKES: usize = 256;

/// Accept loop for the TLS port: the same sessions as [`serve`], each
/// behind a handshake that must finish within the login timeout. The
/// handshake runs on the connection's own task, so a client that stalls
/// in it holds up nobody else's accept. A session here is encrypted and
/// carries no identity — a client certificate is not asked for. Never
/// returns.
pub async fn serve_tls(listener: TcpListener, ctx: ServerCtx, tls: Arc<crate::LegacyTls>) {
    serve_tls_with_peers(listener, ctx, tls, None).await
}

/// [`serve_tls`], accepting server links as well (`docs/server-link.md`
/// §7.1). Only this port does: a key-mode link proves its key over the
/// TLS session's exporter value, which only a session terminated here
/// has.
pub async fn serve_tls_with_peers(
    listener: TcpListener,
    ctx: ServerCtx,
    tls: Arc<crate::LegacyTls>,
    peers: Option<Arc<dyn crate::peer::PeerAcceptor>>,
) {
    let handshakes = Arc::new(tokio::sync::Semaphore::new(MAX_TLS_HANDSHAKES));
    let mut backoff = Duration::from_millis(10);
    loop {
        let (stream, peer) = accept(&listener, &mut backoff).await;
        // A banned address costs no handshake.
        if ctx.core.is_banned(peer.ip()) {
            info!(%peer, "refusing banned address");
            instrument::disconnect(WIRE, "banned");
            continue;
        }
        // The handshake slot is taken first: it is shared by every
        // address, so a connection closed for want of one must not also
        // spend its address's reconnect allowance, or a client arriving
        // while others hold every slot is refused `too_fast` once they
        // are free.
        let Ok(permit) = handshakes.clone().try_acquire_owned() else {
            debug!(%peer, "TLS handshakes at capacity; closing");
            continue;
        };
        // Nor does one past its limit cost a handshake, and the place
        // taken here is the connection's for its whole life, handshake
        // included: counted only after the handshake, one address could
        // hold every handshake slot at once.
        let place = match admit(&ctx, peer) {
            Some(place) => place,
            None => continue,
        };
        let _ = stream.set_nodelay(true);
        let port = stream.local_addr().ok().map(|a| a.port());
        let ctx = ctx.clone();
        let acceptor = tls.acceptor();
        let peers = peers.clone();
        tokio::spawn(async move {
            let span = tracing::info_span!("session", %peer, tls = true);
            let handshake = timeout(ctx.cfg.login_timeout, acceptor.accept(stream)).await;
            drop(permit);
            let stream = match handshake {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    debug!(parent: &span, "TLS handshake failed: {e}");
                    return;
                }
                Err(_) => {
                    debug!(parent: &span, "TLS handshake timed out");
                    return;
                }
            };
            let transport = Transport {
                encrypted: true,
                ..Transport::default()
            };
            let conn = stream.get_ref().1;
            let link_port = peers.map(|acceptor| crate::peer::LinkPort {
                acceptor,
                exporter: exporter(conn, crate::peer::EXPORTER_LABEL),
            });
            let arrival = Arrival {
                port,
                exporter: exporter(conn, device::EXPORTER_LABEL),
                tls: true,
            };
            run_connection(
                stream,
                peer,
                ctx,
                transport,
                LinkAuthority::default(),
                Direct::Admitted(place),
                link_port,
                arrival,
            )
            .instrument(span)
            .await;
        });
    }
}

/// The session's exporter value under `label`, for a key-mode link or a
/// device proof, on TLS 1.3 only: TLS 1.2 without extended master secret
/// is open to triple-handshake attacks, which would let a proof made for
/// one session serve another.
fn exporter(
    conn: &tokio_rustls::rustls::ServerConnection,
    label: &[u8],
) -> Option<[u8; crate::peer::EXPORTER_LEN]> {
    if conn.protocol_version() != Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3) {
        return None;
    }
    conn.export_keying_material([0u8; crate::peer::EXPORTER_LEN], label, Some(&[]))
        .ok()
}

/// One outbound frame, typed by who stamps the transaction id.
pub(crate) enum Outbound {
    /// Reply to a client request: `trans` echoes the request.
    Reply {
        trans: u32,
        error: bool,
        chunks: Vec<(u16, Vec<u8>)>,
    },
    /// Server-initiated push: the writer stamps its own counter.
    Push {
        ty: u32,
        chunks: Vec<(u16, Vec<u8>)>,
    },
    /// Server-initiated notification stamped with **task id 0**.
    ///
    /// The base protocol's pushes count their own transactions (mhxd's
    /// convention, which this frontend follows everywhere else), but the
    /// voice extension's transaction-semantics section says its three
    /// server-initiated notifications use task id 0 with the reply flag
    /// unset. GtkHx dispatches them by type and doesn't care either way;
    /// Janus sends 0; so we send 0, and only there.
    Notify {
        ty: u32,
        chunks: Vec<(u16, Vec<u8>)>,
    },
    /// A request this side originates with a task id of its choosing, the
    /// reply flag clear: only a server link sends one, and matches the
    /// reply to it by that id.
    Request {
        ty: u32,
        trans: u32,
        chunks: Vec<(u16, Vec<u8>)>,
    },
    /// A `Notify` packed once for every link it goes to.
    Packed(Arc<crate::peer::Packed>),
}

impl Outbound {
    /// What this frame will take on the wire, near enough: the header,
    /// and each chunk's four bytes of tag and length plus its data. For
    /// the write-queue gauges, which only need to be the same number on
    /// the way in and on the way out.
    fn wire_len(&self) -> usize {
        let chunks = match self {
            Outbound::Reply { chunks, .. }
            | Outbound::Push { chunks, .. }
            | Outbound::Notify { chunks, .. }
            | Outbound::Request { chunks, .. } => chunks,
            Outbound::Packed(p) => &p.chunks,
        };
        hxproto::HL_HDR_LEN + chunks.iter().map(|(_, d)| 4 + d.len()).sum::<usize>()
    }
}

/// The most one connection's writer may have queued, in bytes.
///
/// **A client that will not drain is disconnected, not buffered for.**
/// Every frame for a connection waits here until its socket takes it,
/// and before this bound a client that stopped reading made the server
/// hold everything addressed to it for as long as the socket stayed open.
/// This is minutes of a slow link's backlog even in a busy room, so an
/// old client on a modem that is merely behind is not what trips it; a
/// client that has stopped reading is. What does trip it ends the
/// session (`slow_consumer`).
const MAX_SEND_QUEUE: usize = 4 << 20;

/// How long one write may go without the socket taking a single byte.
/// Progress of any size resets it, so a slow link is never cut off for
/// being slow; a peer that stops reading is, once the kernel's buffers
/// in both directions have filled.
const WRITE_STALL: Duration = Duration::from_secs(60);

/// How long a finished session's writer gets to send what is still
/// queued — the last replies and pushes — before it is stopped.
pub(crate) const WRITER_FLUSH: Duration = Duration::from_secs(5);

/// The sending side of a connection: the writer's queue, and what the
/// queue shares with the writer and the session.
#[derive(Clone)]
pub(crate) struct Tx {
    pub(crate) out: UnboundedSender<Outbound>,
    pub(crate) backlog: Arc<Backlog>,
}

pub(crate) struct Backlog {
    /// Bytes queued and not yet written, drawn on the server's budget
    /// (`hxd_core::budget`).
    share: Share,
    /// The client stopped keeping up: the queue passed its bound, or a
    /// write stalled. Nothing more is queued once it is set.
    pub(crate) lagging: AtomicBool,
    /// Wakes the session loop when `lagging` is set.
    pub(crate) lagged: Notify,
    /// Tells the writer to stop, whatever it is in the middle of.
    pub(crate) stop: Notify,
    /// What was queued could not be put on the wire at all: a HOPE
    /// transport refused to encode it. Set with `lagging`, to end the
    /// session under its own reason.
    unsendable: AtomicBool,
    /// Frames and bytes queued since the write-queue gauges last heard:
    /// the gauges are shared by every connection, and told once a write,
    /// or once so much is queued, rather than once a frame, as a fan-out
    /// queues a frame for each.
    unpublished: (AtomicI64, AtomicI64),
}

impl Backlog {
    pub(crate) fn new(share: Share) -> Backlog {
        Backlog {
            share,
            lagging: AtomicBool::new(false),
            lagged: Notify::new(),
            stop: Notify::new(),
            unsendable: AtomicBool::new(false),
            unpublished: (AtomicI64::new(0), AtomicI64::new(0)),
        }
    }

    /// Tell the write-queue gauges what was queued since they last
    /// heard, less `frames` and `bytes` written or dropped.
    fn publish(&self, frames: i64, bytes: i64) {
        let frames = self.unpublished.0.swap(0, Ordering::Relaxed) - frames;
        let bytes = self.unpublished.1.swap(0, Ordering::Relaxed) - bytes;
        instrument::write_queued(WIRE, frames, bytes);
    }

    fn lag(&self) {
        if !self.lagging.swap(true, Ordering::AcqRel) {
            self.lagged.notify_one();
        }
    }
}

/// Queue a frame for the writer. Every frame goes through here, so the
/// bound and the write-queue gauges count what the writer later takes
/// off the queue.
pub(crate) fn enqueue(tx: &Tx, out: Outbound) {
    let b = &tx.backlog;
    if b.lagging.load(Ordering::Acquire) {
        return; // The session is ending; its client is not reading.
    }
    let len = out.wire_len();
    // Past its own bound, or past the server's budget while holding more
    // than its share of it.
    if b.share.take(len, MAX_SEND_QUEUE).is_err() {
        b.lag();
        return;
    }
    b.unpublished.0.fetch_add(1, Ordering::Relaxed);
    let unpublished = b.unpublished.1.fetch_add(len as i64, Ordering::Relaxed) + len as i64;
    // A writer stuck behind a client that stopped reading publishes
    // nothing until its write gives up, and that backlog is the one the
    // gauges are for.
    if unpublished >= WRITE_BATCH as i64 {
        b.publish(0, 0);
    }
    if tx.out.send(out).is_err() {
        b.share.give(len);
        // The writer is gone, and with it the next publish.
        b.publish(1, len as i64);
    }
}

/// Why a write did not finish.
enum WriteFailed {
    /// The socket took nothing for [`WRITE_STALL`].
    Stalled,
    /// The socket is gone.
    Closed,
    /// The socket is there, and what was written cannot go on it: a HOPE
    /// Blowfish transport takes no transaction over a megabyte.
    Unsendable,
}

/// `write_all` and `flush`, each step bounded by [`WRITE_STALL`] of no
/// progress rather than by a deadline for the whole: a large frame on a
/// slow link takes as long as it takes.
async fn write_stalling<W: AsyncWrite + Unpin>(
    wr: &mut W,
    mut bytes: &[u8],
) -> Result<(), WriteFailed> {
    while !bytes.is_empty() {
        match timeout(WRITE_STALL, wr.write(bytes)).await {
            Err(_) => return Err(WriteFailed::Stalled),
            Ok(Err(e))
                if e.get_ref()
                    .is_some_and(|e| e.is::<crate::hope::Unencodable>()) =>
            {
                return Err(WriteFailed::Unsendable)
            }
            Ok(Ok(0)) | Ok(Err(_)) => return Err(WriteFailed::Closed),
            Ok(Ok(n)) => bytes = &bytes[n..],
        }
    }
    match timeout(WRITE_STALL, wr.flush()).await {
        Err(_) => Err(WriteFailed::Stalled),
        Ok(Err(_)) => Err(WriteFailed::Closed),
        Ok(Ok(())) => Ok(()),
    }
}

/// This frontend's name in the metrics.
const WIRE: &str = "legacy";

/// Inbound transaction types the session answers: what an inbound frame
/// may be labeled as (`hxd_core::instrument`). Anything else, whatever a
/// client sends, is `other`, so a client cannot mint series.
const HANDLED: &[ClientHdr] = &[
    ClientHdr::AgreementAgree,
    ClientHdr::Chat,
    ClientHdr::ChatCreate,
    ClientHdr::ChatDecline,
    ClientHdr::ChatInvite,
    ClientHdr::ChatJoin,
    ClientHdr::ChatPart,
    ClientHdr::ChatSubject,
    ClientHdr::DownloadBanner,
    ClientHdr::FileGet,
    ClientHdr::FileGetFolder,
    ClientHdr::FileGetInfo,
    ClientHdr::FileList,
    ClientHdr::FilePut,
    ClientHdr::FilePutFolder,
    ClientHdr::GetChatHistory,
    ClientHdr::GetDeviceChallenge,
    ClientHdr::KillDownload,
    ClientHdr::Login,
    ClientHdr::Msg,
    ClientHdr::MsgBroadcast,
    ClientHdr::Ping,
    ClientHdr::ProveDevice,
    ClientHdr::UserChange,
    ClientHdr::UserGetInfo,
    ClientHdr::UserGetList,
    ClientHdr::UserKick,
    ClientHdr::VideoStart,
    ClientHdr::VideoState,
    ClientHdr::VideoStop,
    ClientHdr::VideoSubscribe,
    ClientHdr::VoiceIce,
    ClientHdr::VoiceJoin,
    ClientHdr::VoiceLeave,
    ClientHdr::VoiceMute,
    ClientHdr::VoiceSdpAnswer,
];

/// An inbound frame's type as a metric label.
fn type_label(ty: u32) -> Kind<'static> {
    let known = HANDLED.iter().any(|h| h.as_u32() == ty)
        || news::handles(ty)
        || file_manage::handles(ty)
        || accounts::handles(ty)
        || friends::handles(ty)
        || emoji::handles(ty)
        || reactions::handles(ty)
        || crate::peer::TYPES.contains(&ty)
        || ty == media::trans::UPLOAD_MEDIA
        || ty == media::trans::DOWNLOAD_MEDIA
        || matches!(ty, gif_icons::GET_LIST | gif_icons::GET | gif_icons::SET);
    if known {
        Kind::Type(ty)
    } else {
        Kind::Name("other")
    }
}

/// Ends the session of a writer that panics, which would otherwise leave
/// it listed and deaf behind a reader still open: as a writer that stalls
/// does, by lagging.
struct LagOnUnwind(Arc<Backlog>);

impl Drop for LagOnUnwind {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.lag();
        }
    }
}

pub(crate) async fn writer_task<W: AsyncWrite + Unpin>(
    mut wr: W,
    mut rx: UnboundedReceiver<Outbound>,
    backlog: Arc<Backlog>,
) {
    let _unwind = LagOnUnwind(backlog.clone());
    // Server pushes count their own transactions, starting at 1 (mhxd's
    // convention; clients ignore the value everywhere but task replies).
    let mut push_trans: u32 = 1;
    let mut last_write: Option<tokio::time::Instant> = None;
    loop {
        let out = tokio::select! {
            out = rx.recv() => match out {
                Some(out) => out,
                None => break,
            },
            _ = backlog.stop.notified() => break,
        };
        // A connection that wrote a moment ago and has nothing else queued
        // is one being sent a trickle: let what is on its way catch up with
        // this frame, and write them together. One with a backlog already
        // writes at once, or waiting would cap what it can be sent.
        // A task reply never waits: it answers a request, and a client
        // walking a tree or logging in is waiting on each one in turn.
        let recent = last_write.and_then(|at| COALESCE.checked_sub(at.elapsed()));
        let reply = matches!(out, Outbound::Reply { .. });
        if let Some(wait) = recent.filter(|_| rx.is_empty() && !reply) {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = backlog.stop.notified() => {
                    // What was taken for this write leaves the gauges
                    // with the rest of the queue, below.
                    let len = out.wire_len();
                    backlog.share.give(len);
                    backlog.publish(1, len as i64);
                    break;
                }
            }
        }
        instrument::queue_depth(WIRE, rx.len());
        // Whatever else is already waiting goes out in the same write.
        // One write and one flush per frame was the cost of a login
        // storm: every join and every part is a frame to everyone
        // present, and at a few hundred logins a second the server spent
        // most of its time in the system calls for them. An idle
        // connection's frame still goes out on its own, at once.
        let mut bytes = Vec::new();
        // Frames by kind, for the metrics: one count per kind per write.
        let mut frames: Vec<(Kind<'static>, usize, usize)> = Vec::new();
        let mut queued = 0;
        let mut next = Some(out);
        while let Some(out) = next {
            queued += out.wire_len();
            let (label, frame) = pack_out(&out, &mut push_trans);
            let same = |k: &Kind| match (k, &label) {
                (Kind::Name(a), Kind::Name(b)) => a == b,
                (Kind::Type(a), Kind::Type(b)) => a == b,
                _ => false,
            };
            match frames.iter_mut().find(|(k, ..)| same(k)) {
                Some((_, n, len)) => {
                    *n += 1;
                    *len += frame.len();
                }
                None => frames.push((label, 1, frame.len())),
            }
            bytes.extend_from_slice(&frame);
            next = if bytes.len() < WRITE_BATCH {
                rx.try_recv().ok()
            } else {
                None
            };
        }
        let took = instrument::Timer::start();
        let written = tokio::select! {
            written = write_stalling(&mut wr, &bytes) => written,
            _ = backlog.stop.notified() => Err(WriteFailed::Closed),
        };
        instrument::socket_write(WIRE, took);
        last_write = Some(tokio::time::Instant::now());
        let count: usize = frames.iter().map(|(_, n, _)| n).sum();
        backlog.publish(count as i64, queued as i64);
        backlog.share.give(queued);
        match written {
            Ok(()) => {
                for (label, n, len) in frames {
                    instrument::frames(WIRE, Dir::Out, label, n, len);
                }
            }
            // The peer stopped reading: the session ends as a slow
            // consumer rather than waiting on it for good.
            Err(WriteFailed::Stalled) => {
                backlog.lag();
                break;
            }
            Err(WriteFailed::Closed) => break, // The reader sees the dead socket.
            // The reader does not: the session is ended from here.
            Err(WriteFailed::Unsendable) => {
                backlog.unsendable.store(true, Ordering::Release);
                backlog.lag();
                break;
            }
        }
    }
    // What was queued and will now never be written leaves the gauges
    // with the connection.
    rx.close();
    let (mut frames, mut bytes) = (0, 0);
    while let Ok(out) = rx.try_recv() {
        let len = out.wire_len();
        backlog.share.give(len);
        (frames, bytes) = (frames + 1, bytes + len as i64);
    }
    backlog.publish(frames, bytes);
    let _ = timeout(Duration::from_secs(1), wr.shutdown()).await;
}

/// Past this many bytes a write takes no more of what is queued behind
/// it: enough frames to make the system calls cheap, and not so many
/// that one write holds a large buffer of its own.
const WRITE_BATCH: usize = 64 << 10;

/// How long after one write a connection being sent a trickle waits
/// before the next, to write what arrives meanwhile with it. A frame to
/// an idle connection goes at once, and so does a backlog; one frame at a
/// time in quick succession, which is what a login storm is to everyone
/// present, is written at most this often, and a system call per event
/// was most of what the storm cost.
const COALESCE: Duration = Duration::from_millis(2);

/// One queued frame on the wire, and what the metrics call it.
fn pack_out<'a>(out: &'a Outbound, push_trans: &mut u32) -> (Kind<'static>, Cow<'a, [u8]>) {
    let (kind, ty, trans, flag, chunks) = match out {
        Outbound::Reply {
            trans,
            error,
            chunks,
        } => (
            Kind::Name("reply"),
            hdr::TASK,
            *trans,
            *error as u32,
            chunks,
        ),
        // The server's own push types: a set the code fixes.
        Outbound::Push { ty, chunks } => {
            let trans = *push_trans;
            *push_trans = push_trans.wrapping_add(1);
            (Kind::Type(*ty), *ty, trans, 0, chunks)
        }
        Outbound::Notify { ty, chunks } => (Kind::Type(*ty), *ty, 0, 0, chunks),
        Outbound::Request { ty, trans, chunks } => (Kind::Type(*ty), *ty, *trans, 0, chunks),
        Outbound::Packed(p) => {
            trace_out(p.ty, 0, 0, &p.chunks);
            return (Kind::Type(p.ty), Cow::Borrowed(&p.frame));
        }
    };
    trace_out(ty, trans, flag, chunks);
    (kind, pack_frame(ty, trans, flag, chunks).into())
}

/// Reader task: frames the socket into a bounded channel (backpressure for
/// a flooding client). Exits on EOF, error, or a malformed frame.
/// Returns why it stopped, which is why the connection did when it was
/// the reader that ended it.
pub(crate) async fn reader_task<R: AsyncRead + Unpin>(
    mut rd: R,
    frames: Sender<Frame>,
) -> &'static str {
    loop {
        match read_frame(&mut rd).await {
            Ok(f) => {
                instrument::frame(WIRE, Dir::In, type_label(f.ty), f.wire_len());
                if frames.send(f).await.is_err() {
                    return "closed"; // Session loop is gone.
                }
            }
            Err(ReadError::Eof) => return "eof",
            Err(ReadError::Io(e)) => {
                debug!("read error: {e}");
                return "io_error";
            }
            Err(ReadError::Malformed(why)) => {
                warn!("malformed frame: {why}");
                return "malformed";
            }
        }
    }
}

fn trace_out(ty: u32, trans: u32, flag: u32, chunks: &[(u16, Vec<u8>)]) {
    if tracing::enabled!(target: "proto", tracing::Level::DEBUG) {
        let tags: Vec<String> = chunks
            .iter()
            .map(|(t, d)| format!("{t:#06x}/{}", d.len()))
            .collect();
        debug!(target: "proto", "out type={ty:#x} trans={trans} flag={flag} hc={} [{}]",
            chunks.len(), tags.join(" "));
    }
}

fn trace_in(f: &Frame) {
    if tracing::enabled!(target: "proto", tracing::Level::DEBUG) {
        let tags: Vec<String> = f
            .chunks()
            .map(|c| format!("{:#06x}/{}", c.tag, c.data.len()))
            .collect();
        debug!(target: "proto", "in  type={:#x} trans={} flag={} hc={} [{}]",
            f.ty, f.trans, f.flag, f.hc, tags.join(" "));
    }
}

fn reply(tx: &Tx, trans: u32, chunks: Vec<(u16, Vec<u8>)>) {
    enqueue(
        tx,
        Outbound::Reply {
            trans,
            error: false,
            chunks,
        },
    );
}

/// Task error texts are the server's own words and ASCII, which is the
/// same bytes in Mac Roman and in UTF-8 — so one conversion serves every
/// connection whatever it negotiated. The assertion keeps it that way: a
/// text that needed the connection's encoding would have to be passed it.
fn reply_error(tx: &Tx, trans: u32, msg: &str) {
    debug_assert!(msg.is_ascii(), "task error text must be ASCII: {msg:?}");
    enqueue(
        tx,
        Outbound::Reply {
            trans,
            error: true,
            chunks: vec![(tag::TASK_ERROR, text::from_utf8(msg))],
        },
    );
}

/// A task error is ASCII (`reply_error`), and a ban's reason is whatever
/// a moderator typed: what cannot be said in ASCII is left out.
fn banned_text(reason: &str) -> String {
    let reason: String = reason
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .take(200)
        .collect();
    if reason.trim().is_empty() {
        "You are banned from this server.".into()
    } else {
        format!("You are banned from this server: {}", reason.trim())
    }
}

/// A task error carrying extra fields beside its text — the shape the
/// inline-media extension's optional error code needs
/// (`docs/inline-media.md` §7.2).
fn reply_error_with(tx: &Tx, trans: u32, msg: &str, extra: Vec<(u16, Vec<u8>)>) {
    debug_assert!(msg.is_ascii(), "task error text must be ASCII: {msg:?}");
    let mut chunks = vec![(tag::TASK_ERROR, text::from_utf8(msg))];
    chunks.extend(extra);
    enqueue(
        tx,
        Outbound::Reply {
            trans,
            error: true,
            chunks,
        },
    );
}

fn push(tx: &Tx, ty: u32, chunks: Vec<(u16, Vec<u8>)>) {
    enqueue(tx, Outbound::Push { ty, chunks });
}

/// A server-initiated notification with task id 0 — see
/// [`Outbound::Notify`]. The voice extension's 602/604/605 and the video
/// extension's 611 use it.
fn notify(tx: &Tx, ty: u32, chunks: Vec<(u16, Vec<u8>)>) {
    enqueue(tx, Outbound::Notify { ty, chunks });
}

/// What a user's name is shown with on this wire: for a ghost of a
/// server whose operator tags them, `@tag`, and for a bot, the bot suffix.
fn marker(names: &Names, u: &UserInfo) -> Option<String> {
    tag(u).or_else(|| names.bot_marker().filter(|_| u.bot).map(str::to_owned))
}

/// A tagged ghost's `@tag`: the part of its marker its lines are logged
/// with.
fn tag(u: &UserInfo) -> Option<String> {
    u.remote
        .as_ref()
        .filter(|r| r.tagged)
        .map(|r| format!("@{}", r.home_tag))
}

/// The name a user is shown under: its own, then its [`marker`].
fn shown_nick(names: &Names, u: &UserInfo) -> Vec<u8> {
    names.nick(&u.nick, marker(names, u).as_deref())
}

/// A logged line's sender as a history entry names it, live or paged
/// back, so the two agree: a tagged ghost is logged under its shown name,
/// which is cut here as the user list cuts it, and a bot under its own.
fn line_name(names: &Names, nick: &str, home: Option<&hxd_core::history::LineHome>) -> Vec<u8> {
    let tagged = home.filter(|h| h.tagged).and_then(|h| {
        let name = nick.strip_suffix(&format!("@{}", h.tag))?;
        Some((name, h.tag.as_str()))
    });
    match tagged {
        Some((name, tag)) => names.nick(name, Some(&format!("@{tag}"))),
        None => names.nick(nick, None),
    }
}

/// A name as public chat's 13-column name field shows it: cut short so
/// the field never cuts its [`marker`].
fn chat_nick(names: &Names, u: &UserInfo) -> Vec<u8> {
    names.column(&u.nick, marker(names, u).as_deref())
}

/// A chat subject, cut to the wire's 255 bytes after conversion. Inbound
/// the cap is 255 characters, which UTF-8 can carry in up to four times
/// the bytes, and a subject can come from an ng client with no cap of
/// this wire's at all; a classic client reads the field as the 255 its
/// own sends are held to.
fn wire_subject(enc: TextEncoding, subject: &str) -> Vec<u8> {
    enc.encode_capped(subject, 255)
}

/// The legacy color field is a bitfield in practice: bit 1 away, bit 2
/// admin. The domain stores `admin` + status; the wire form is derived
/// here and only here.
///
/// Bit 4 (value 16) marks a session whose link is cleartext
/// (`docs/hotline-ng-auth.md` §8): a plain TCP legacy session. Old
/// clients ignore flag bits they don't know, but the reference server
/// never set one, so this is a deliberate deviation behind
/// `ServerConfig::mark_cleartext` (default off) until it has been seen
/// against every 1.x client we care about.
fn wire_color(u: &UserInfo, mark_cleartext: bool) -> u16 {
    // A ghost greys out what it cannot be sent: private chat always, a
    // private message when it refuses one or its path cannot carry one.
    // Its connection is another server's, so it is never marked cleartext.
    if let Some(r) = &u.remote {
        return (if u.status == SessionStatus::Active {
            0
        } else {
            1
        }) | (if r.refuses_msgs { 4 } else { 0 })
            | 8;
    }
    (if u.admin { 2 } else { 0 })
        | (if u.status == SessionStatus::Active {
            0
        } else {
            1
        })
        | (if mark_cleartext && !u.transport.encrypted {
            16
        } else {
            0
        })
}

/// A user's nick color as the wire carries it, `NO_NICK_COLOR` included,
/// so a client is told when a color is cleared, not only when it is set.
/// One the user chose wins over their role's (`docs/roles.md` §8).
fn nick_color(u: &UserInfo) -> [u8; 4] {
    u.color
        .or(u.role_color)
        .unwrap_or(NICK_COLOR_NONE)
        .to_be_bytes()
}

/// The `HTLS_DATA_USER_LIST` payload: uid, icon, color, nlen (all u16 BE),
/// then the name bytes. `struct hl_userlist_hdr` minus the chunk header.
/// For a client that sends nick colors, a 4-byte nick color follows the
/// name, as Janus sends it: a client that never sent one still knows the
/// name's length and never reads past it.
fn userlist_payload(
    u: &UserInfo,
    ctx: &ServerCtx,
    enc: TextEncoding,
    nick_colors: bool,
) -> Vec<u8> {
    let nick = shown_nick(&Names::of(enc, &ctx.core), u);
    let mut v = Vec::with_capacity(12 + nick.len());
    v.extend_from_slice(&u.uid.to_be_bytes());
    v.extend_from_slice(&u.icon.to_be_bytes());
    v.extend_from_slice(&wire_color(u, ctx.cfg.mark_cleartext).to_be_bytes());
    v.extend_from_slice(&(nick.len() as u16).to_be_bytes());
    v.extend_from_slice(&nick);
    if nick_colors {
        v.extend_from_slice(&nick_color(u));
    }
    v
}

fn user_change_chunks(
    u: &UserInfo,
    ctx: &ServerCtx,
    enc: TextEncoding,
    nick_colors: bool,
) -> Vec<(u16, Vec<u8>)> {
    let mut chunks = vec![
        (tag::UID, u.uid.to_be_bytes().to_vec()),
        (tag::ICON, u.icon.to_be_bytes().to_vec()),
        (
            tag::COLOUR,
            wire_color(u, ctx.cfg.mark_cleartext).to_be_bytes().to_vec(),
        ),
        (tag::NAME, shown_nick(&Names::of(enc, &ctx.core), u)),
    ];
    if nick_colors {
        chunks.push((tag::COLOR, nick_color(u).to_vec()));
    }
    chunks
}

/// The legacy XOR-0xff de-obfuscation of LOGIN/PASSWORD chunk payloads
/// (`hl_decode` in the C tree).
fn hl_decode(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| !b).collect()
}

/// The `CHAT_ID` of a voice transaction. Absent means the public chat,
/// which is also what `0` means — every voice transaction carries the
/// field, and a client that omits it is asking about the lobby.
/// A history entry's media sub-fields (Capabilities-Chat-History,
/// chat-history.md §8): the MIME type, dimensions and size of the image a
/// line carried, always, and its handle (`0x0010`, the `DATA_CHAT_MEDIA_ID`
/// bytes) only while the reader can still fetch it. A dimension that is
/// not known is omitted rather than sent as zero.
fn history_media_subfields(
    meta: &hxd_core::history::MediaMeta,
    fetchable: bool,
) -> Vec<(u16, Vec<u8>)> {
    const MEDIA_HANDLE: u16 = 0x0010;
    const MEDIA_MIME: u16 = 0x0011;
    const MEDIA_WIDTH: u16 = 0x0012;
    const MEDIA_HEIGHT: u16 = 0x0013;
    const MEDIA_BYTES: u16 = 0x0014;
    let mut out = Vec::with_capacity(5);
    if fetchable {
        out.push((MEDIA_HANDLE, meta.id.clone()));
    }
    out.push((MEDIA_MIME, meta.mime.as_bytes().to_vec()));
    if meta.width != 0 {
        out.push((MEDIA_WIDTH, meta.width.to_be_bytes().to_vec()));
    }
    if meta.height != 0 {
        out.push((MEDIA_HEIGHT, meta.height.to_be_bytes().to_vec()));
    }
    out.push((MEDIA_BYTES, meta.bytes.to_be_bytes().to_vec()));
    out
}

fn voice_cid(f: &Frame) -> u32 {
    f.chunks()
        .find(|c| c.tag == tag::CHAT_ID)
        .map_or(0, |c| c.as_uint())
}

/// The `DATA_VIDEO_KIND` of a video transaction, where it is required.
/// `None` covers both a missing field and a kind this revision doesn't
/// define — kind `0` is invalid on purpose, so a zeroed field is caught
/// rather than read as a camera.
///
/// The field is a UInt16, but `as_uint` widens a four-byte chunk to
/// `u32`; the conversion is checked so that a client sending a wide value
/// is refused rather than truncated into a kind it didn't name.
fn video_kind(f: &Frame) -> Option<VideoKind> {
    f.chunks()
        .find(|c| c.tag == tag::VIDEO_KIND)
        .and_then(|c| u16::try_from(c.as_uint()).ok())
        .and_then(VideoKind::from_wire)
}

fn err_text(e: ChatError) -> &'static str {
    match e {
        ChatError::NoSuchUser => "That user is not connected.",
        ChatError::NoSuchChat => "That chat does not exist.",
        ChatError::NotAMember => "You are not in that chat.",
        ChatError::AlreadyThere => "Already there.",
        ChatError::WrongPassword => "Wrong chat password.",
        ChatError::MailboxFull => "That user's mailbox is full.",
        ChatError::SendQuota => {
            "That user is not connected, and you have sent as much offline mail today as this \
             server allows."
        }
        ChatError::TooManyChats => "Too many private chats are open. Leave one first.",
        ChatError::Blocked => "That user is not accepting messages from you.",
        ChatError::NoInbox => "This account has no message inbox.",
        // Not theirs, expired, or revoked — one answer for all three, so
        // a send cannot be used to test whether a handle exists.
        ChatError::NoSuchMedia => "Media rejected",
        ChatError::Flooding => "You were kicked for flooding.",
        ChatError::ReadOnly => "That room is read-only.",
        ChatError::SignatureRequired => "That room takes signed lines only.",
        // A classic client cannot sign (`docs/e2e-messages.md` §6), so
        // these three never come back to it.
        ChatError::Equivocation | ChatError::SignedElsewhere | ChatError::NoIdentity => {
            "Signature refused."
        }
        // A message by login, which this wire sends to the system
        // account, whose answer is its own.
        ChatError::NotFriends | ChatError::RequestFull | ChatError::RosterFull => {
            "That user is not accepting messages from you."
        }
        // This wire names no stored message by its cursor, and
        // `replies::parse` drops a reference the core would refuse.
        ChatError::UnknownCursor | ChatError::ReplyScope => "No such message.",
        ChatError::IdentityGivenUp => {
            "Your account no longer links the identity this session logged in with. Log in again."
        }
        ChatError::ServerError => "Server error.",
    }
}

/// The longest instant message a classic client can be handed as mail:
/// the queued stamp and the text share one field, whose length is 16
/// bits, and a Mac Roman body is never longer than its UTF-8.
pub const MAX_IM_BYTES: usize = u16::MAX as usize - "[queued 0000-00-00 00:00 UTC]\r".len();

/// `YYYY-MM-DD HH:MM UTC`, for the queued-message stamp and the
/// operator's moderation listings.
///
/// UTC, and said so in the text: the server knows nothing about where the
/// reader is, and the legacy wire has no way for a client to tell it. A
/// stamp in an unstated zone would be worse than one in a stated one.
pub fn stamp(t: SystemTime) -> String {
    let c = civil(t);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        c.year, c.month, c.day, c.hour, c.minute
    )
}

/// A UTC calendar date and time.
pub(crate) struct Civil {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    /// 0 is Sunday.
    pub weekday: i64,
}

/// `t` on the UTC calendar. Hand-rolled rather than pulling in a calendar
/// crate for a line of presentation — this is Howard Hinnant's
/// `civil_from_days`, which is exact for every date this server will ever
/// format. A clock before the epoch reads as the epoch rather than
/// wrapping.
pub(crate) fn civil(t: SystemTime) -> Civil {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);

    Civil {
        year,
        month,
        day,
        hour,
        minute,
        second,
        // 1970-01-01 was a Thursday.
        weekday: (days + 4).rem_euclid(7),
    }
}

// --- Chat line formatting ----------------------------------------------
//
// Hotline chat is server-formatted: the server composes the display line
// and clients render it verbatim. These mirror the reference server's
// default formats — `"\r%13.13s:  %s"` and `"\r *** %s %s"` — byte for
// byte, name field right-aligned in 13 columns and truncated to 13.
//
// The leading `\r` is the line's framing, not a line ending in the text,
// so it stays `\r` on a UTF-8 connection too: it is what every client
// splits a chat push on, and the Text-Encoding spec's LF rule is about
// the text a line carries. That text never contains a break — it is
// split on CR and LF and each piece attributed on its own.

fn format_chat_line(out: &mut Vec<u8>, enc: TextEncoding, nick: &[u8], line: &[u8], style: u16) {
    out.push(b'\r');
    if style == 1 {
        out.extend_from_slice(b" *** ");
        out.extend_from_slice(nick);
        out.push(b' ');
    } else {
        out.extend(enc.name_column(nick));
        out.extend_from_slice(b":  ");
    }
    out.extend_from_slice(line);
}

/// Split multi-line input and format each line, mirroring the reference
/// server's `cr_strtok_r` loop: empty segments (consecutive or trailing
/// `\r`/`\n`, including CRLF pairs) are skipped rather than rendered as
/// blank attributed lines. Input that is *only* delimiters (or empty)
/// still formats one empty line — the reference's "no token found" path.
fn format_chat(enc: TextEncoding, nick: &[u8], text: &[u8], style: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() + 32);
    let mut wrote = false;
    for line in text.split(|b| *b == b'\r' || *b == b'\n') {
        if line.is_empty() {
            continue;
        }
        format_chat_line(&mut out, enc, nick, line, style);
        wrote = true;
    }
    if !wrote {
        format_chat_line(&mut out, enc, nick, b"", style);
    }
    out
}

/// Render one stored line for the legacy compatibility replay: a
/// timestamp, then the attribution, then the text.
///
/// Like [`format_chat`], the body is split on CR/LF and each segment is
/// attributed again. Appending it verbatim would let a line that
/// contains a carriage return replay as an unattributed line in every
/// non-capable client's scrollback — a forgery live delivery does not
/// allow, and the store keeps the body as it was said. The split is on
/// the encoded bytes so nothing the encoding produces can slip through
/// either.
fn format_replay(line: &hxd_core::LogLine, names: &Names) -> Vec<u8> {
    let enc = names.enc;
    let seconds = line
        .at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let day = seconds % 86_400;
    let prefix = format!(
        "\r[{hour:02}:{minute:02}] ",
        hour = day / 3600,
        minute = day / 60 % 60
    );
    let mut attribution = enc.encode(&prefix);
    if line.flags.contains(hxd_core::LineFlags::ACTION) {
        attribution.extend_from_slice(b"*** ");
        attribution.extend(line_name(names, &line.from_nick, line.home.as_ref()));
        attribution.push(b' ');
    } else {
        attribution.extend(line_name(names, &line.from_nick, line.home.as_ref()));
        attribution.extend_from_slice(b":  ");
    }
    let body = enc.encode(&line.text);
    let mut out = Vec::with_capacity(body.len() + attribution.len());
    let mut wrote = false;
    for segment in body.split(|b| *b == b'\r' || *b == b'\n') {
        if segment.is_empty() {
            continue;
        }
        out.extend_from_slice(&attribution);
        out.extend_from_slice(segment);
        wrote = true;
    }
    // A tombstone, or a body that is only delimiters: one empty line,
    // the same "no token found" path `format_chat` takes.
    if !wrote {
        out.extend_from_slice(&attribution);
    }
    out
}

/// Trim a page of history entries to what one transaction can carry,
/// returning what fits and whether anything was dropped.
///
/// The spec bounds a single entry — its lengths are u16 — but says
/// nothing about the reply, and a full page of long lines overruns
/// [`MAX_FRAME_DATA`]. A client clamps an oversized header rather than
/// refusing it, so the reply would arrive truncated and the rest of the
/// connection mis-framed. Dropping whole entries keeps the framing
/// honest.
///
/// Entries arrive and leave oldest-first, and are dropped from the end
/// the client is paging *away* from: an `after` query continues from the
/// newest id it was handed, so the newest go, as they do from lines
/// asked for by id, asked for again past the last one handed; every
/// other query continues from the oldest, so the oldest go. What is left
/// is still contiguous with the cursor the client will send next, and
/// the caller turns a drop into `has_more`, which means "more in the
/// direction of the query".
fn fit_history_entries(mut entries: Vec<Vec<u8>>, paging_newer: bool) -> (Vec<Vec<u8>>, bool) {
    // CHANNEL_ID and HAS_MORE ride along in the same transaction, and
    // the chunk count sits inside the counted data size.
    const FIXED: usize = 2 * HL_DATA_HDR_LEN + 4 + 1 + size_of::<u16>();
    let budget = MAX_FRAME_DATA as usize - FIXED;
    let cost = |entry: &Vec<u8>| HL_DATA_HDR_LEN + entry.len();
    if entries.iter().map(cost).sum::<usize>() <= budget {
        return (entries, false);
    }
    // One entry is at most `u16::MAX` plus its chunk header, which is
    // far inside the budget, so at least one always survives and the
    // client's cursor always advances.
    let mut used = 0;
    let mut kept = 0;
    let ordered: Box<dyn Iterator<Item = &Vec<u8>>> = if paging_newer {
        Box::new(entries.iter())
    } else {
        Box::new(entries.iter().rev())
    };
    for entry in ordered {
        if used + cost(entry) > budget {
            break;
        }
        used += cost(entry);
        kept += 1;
    }
    if paging_newer {
        entries.truncate(kept);
    } else {
        entries.drain(..entries.len() - kept);
    }
    (entries, true)
}

/// What the login chunk-walk yielded.
#[derive(Default)]
struct LoginRequest {
    login: Vec<u8>,
    password: Vec<u8>,
    nick: Option<Vec<u8>>,
    icon: u16,
    /// `None` when the login carried no version, as 1.2's does not.
    clientversion: Option<u16>,
    /// The extensions the client says it implements (`0x01F0`).
    caps: Caps,
    /// Whether it asked for notification types (the Replies draft's).
    notify: bool,
    /// A 1-byte all-zero LOGIN chunk: the HOPE session-key probe.
    hope_probe: bool,
    /// A key-mode link login's key and proof (`docs/server-link.md` §7.1).
    server_key: Option<[u8; 32]>,
    link_proof: Option<[u8; 64]>,
}

fn parse_login(f: &Frame) -> LoginRequest {
    let mut req = LoginRequest::default();
    for c in f.chunks() {
        match c.tag {
            tag::NAME => req.nick = Some(c.data.to_vec()),
            tag::ICON => req.icon = c.as_uint() as u16,
            tag::VERSION => req.clientversion = Some(c.as_uint() as u16),
            tag::CAPABILITIES => req.caps = Caps::from_wire(c.data),
            reactions::DATA_NOTIFY_TYPES => req.notify = true,
            crate::peer::field::SERVER_KEY => req.server_key = c.data.try_into().ok(),
            crate::peer::field::KEY_PROOF => req.link_proof = c.data.try_into().ok(),
            tag::LOGIN => {
                if c.data.len() == 1 && c.data[0] == 0 {
                    req.hope_probe = true;
                } else {
                    req.login = hl_decode(c.data);
                }
            }
            // A single NUL byte is "no password" on the wire.
            tag::PASSWORD if !(c.data.len() == 1 && c.data[0] == 0) => {
                req.password = hl_decode(c.data);
            }
            _ => {}
        }
    }
    req
}

/// What a classic client whose account may not set an icon is told.
const SET_ICON_REFUSED: &str = "You are not allowed to set an icon.";

/// Does this login look like GtkHx 1.2 through 1.4.0, whose re-send of
/// the saved icon after login goes out without a task of its own? Those
/// releases get the Set Icon stopgap (the `gif_icons::SET` arm).
///
/// The identification is positive, not a version threshold. GtkHx 1.2
/// through 1.4.0 send no name of their own on a plaintext login, but
/// they send version 185 on every path and a capability field whose
/// shape nobody else's has: large files, text encoding, inline media and
/// chat history always, voice when built with it, video only beside
/// voice, and nothing else. Version 185 alone would also catch the
/// official 1.8.5 client (mhxd names it "1.8.5 compatible"), but no
/// official client sends `DATA_CAPABILITIES` at all, so it is the pair
/// that identifies. A false positive costs what every client cost
/// before: a refused set answered as done.
///
/// GtkHx releases after 1.4.0 send version 254, a number of hxd-ng's and
/// GtkHx's own (185 is also the official 1.8.5 client's and server's,
/// and Pitbull Pro's, in the public client and server version
/// registry), and are answered with the real refusal, which they take
/// quietly. So the gate stays at 185: it describes releases that exist
/// and will not change, and nothing newer ever needs it.
fn resends_icon_untasked(req: &LoginRequest) -> bool {
    const ALWAYS: u64 = 1 << cap::LARGE_FILES
        | 1 << cap::TEXT_ENCODING
        | 1 << cap::INLINE_MEDIA
        | 1 << cap::CHAT_HISTORY;
    const OPTIONAL: u64 = 1 << cap::VOICE | 1 << cap::VIDEO;
    let bits = req.caps.bits();
    req.clientversion == Some(185)
        && bits & ALWAYS == ALWAYS
        && bits & !(ALWAYS | OPTIONAL) == 0
        && (!req.caps.has(cap::VIDEO) || req.caps.has(cap::VOICE))
}

/// Per-session protocol state after a successful login.
struct Session {
    uid: Uid,
    /// The serial of the session `uid` is: a later holder of the uid is
    /// another session.
    serial: u64,
    /// Lets the session go should this connection's task unwind before
    /// it reaches `end_session`.
    _held: hxd_core::HeldSession,
    account: Account,
    /// Visible on the roster yet? False while a 1.5 client is still inside
    /// the agreement dance.
    announced: bool,
    /// The extensions negotiated at LOGIN — what the client offered
    /// intersected with what this server supports. Extension traffic is
    /// gated on these: a client that didn't negotiate a capability must
    /// never be sent its transactions.
    caps: Caps,
    /// Every text field in and out, from bit 1 of `caps`. Fixed at login:
    /// the spec negotiates it once, and a connection whose encoding could
    /// change would have text in flight in the old one.
    enc: TextEncoding,
    history_replayed: bool,
    /// Download budget for 751, refilled continuously. Per connection
    /// rather than per account, because it bounds this socket's writes:
    /// an image is the largest thing this wire hands back outside a file
    /// transfer, and a client in a loop is the case it exists for.
    media_tokens: f64,
    media_refill: Instant,
    /// The sliced download in progress: the handle, and the next part
    /// index that continues it. One image costs one token however many
    /// 751s carry it — see `allow_download`.
    media_stream: Option<(hxd_core::media::Handle, u16)>,
    /// Where this session's file transfers must connect from: the control
    /// connection's own address, when that is a direct TCP connection. A
    /// tunnelled session's peer is whoever terminated its WebSocket, so it
    /// binds nothing.
    transfer_addr: Option<IpAddr>,
    /// The keys its file transfers are sealed with, when its HOPE login
    /// agreed ChaCha20-Poly1305 (`docs/hope.md` §5).
    transfer_keys: Option<hxd_files::SealKeys>,
    /// This session has sent a nick color, so it is sent everyone's
    /// (fogWraith's Colored Nicknames, which has no capability bit either).
    nick_colors: bool,
    /// This session has been sent the user list, so a client opting in to
    /// nick colors afterwards needs telling the ones it was not sent.
    listed: bool,
    /// This session has used the GIF Icons extension, so it is sent Icon
    /// Change. The extension has no capability bit; a client that never
    /// asked is not handed a transaction it may not know.
    gif_icons: bool,
    /// The login looked like GtkHx 1.4.0 or older
    /// ([`resends_icon_untasked`]), so a Set Icon this session may not
    /// make is answered as done rather than refused.
    quiet_icon_refusal: bool,
    /// Get Icon List's allowance ([`ICON_LISTS`]), refilled continuously.
    icon_list_tokens: f64,
    icon_list_refill: Instant,
    /// Get Emoji's ([`emoji::FETCH_BURST`]), likewise.
    emoji_tokens: f64,
    emoji_refill: Instant,
    /// The kinds of reaction target this session was told it may name,
    /// kept as told until it logs in again.
    reaction_targets: u16,
    /// The kinds of target its replies may name, as its login was told,
    /// and so the kinds of reference it is sent.
    reply_targets: u16,
    /// What it may be sent of lines' reaction summaries now.
    summaries: reactions::SummaryBudget,
    /// Whether this session has been sent the banner, which happens once.
    banner_sent: bool,
    /// The image this session was told of and may still download: once,
    /// as on mhxd, which is all a client showing it needs. Kept rather
    /// than read again, so the bytes are the ones the push described.
    banner_image: Option<crate::banner::Image>,
    /// The rooms this session has been told it may not send in, which it
    /// is told once a room rather than once a dropped line.
    told_read_only: Vec<u32>,
    /// The highest access bit this client's user editor can show
    /// ([`accounts::editor_tier`]).
    editor_tier: u8,
    /// The accounts the user editor has open, and the bits it showed.
    opened: accounts::Opened,
    /// What only the connection knows, for a device proof.
    arrival: Arrival,
    /// The device challenge it holds, one at a time.
    device_challenge: Option<device::Held>,
}

impl Session {
    fn can(&self, b: u8) -> bool {
        self.account.access.has(b)
    }

    /// Take a download token, refilling at `per_minute`. A burst of the
    /// full minute's worth is allowed and then the rate is the rate,
    /// which is what a client fetching every image in a busy room needs
    /// and a client in a loop does not get more of.
    ///
    /// **One image, one token**, however many parts it is sliced into.
    /// The ng wire hands an image back in a single `GET` and charges
    /// once for it, and `download_per_minute` is one knob with one
    /// meaning — charging per 751 part would quietly give a legacy
    /// client a fraction of the advertised budget, the fraction being
    /// whatever chunk size this server happens to advertise.
    ///
    /// So a part that *continues* the download just paid for is free,
    /// and anything else — a new handle, a restart, a part already
    /// served — is a fresh download and costs. Sequential fetching is
    /// therefore one token per image and re-asking for the same part in
    /// a loop is one token per request, which is the client this bound
    /// exists for.
    fn allow_download(
        &mut self,
        per_minute: u32,
        of: Option<hxd_core::media::Handle>,
        index: u16,
    ) -> bool {
        if let (Some(handle), Some((streaming, next))) = (of, self.media_stream) {
            if handle == streaming && index == next {
                self.media_stream = Some((handle, index.saturating_add(1)));
                return true;
            }
        }
        if !self.take_download_token(per_minute) {
            return false;
        }
        self.media_stream = of.map(|h| (h, index.saturating_add(1)));
        true
    }

    fn take_download_token(&mut self, per_minute: u32) -> bool {
        let cap = per_minute.max(1) as f64;
        let now = Instant::now();
        self.media_tokens = (self.media_tokens
            + now.duration_since(self.media_refill).as_secs_f64() * cap / 60.0)
            .min(cap);
        self.media_refill = now;
        if self.media_tokens < 1.0 {
            return false;
        }
        self.media_tokens -= 1.0;
        true
    }

    /// May this session have another Get Icon List now? See
    /// [`ICON_LISTS`].
    fn take_icon_list(&mut self) -> bool {
        let now = Instant::now();
        self.icon_list_tokens = (self.icon_list_tokens
            + now.duration_since(self.icon_list_refill).as_secs_f64()
                / ICON_LIST_EVERY.as_secs_f64())
        .min(ICON_LISTS);
        self.icon_list_refill = now;
        if self.icon_list_tokens < 1.0 {
            return false;
        }
        self.icon_list_tokens -= 1.0;
        true
    }

    /// May this session have another Get Emoji now?
    fn take_emoji_fetch(&mut self) -> bool {
        let now = Instant::now();
        self.emoji_tokens = (self.emoji_tokens
            + now.duration_since(self.emoji_refill).as_secs_f64() * emoji::FETCHES_PER_SECOND)
            .min(emoji::FETCH_BURST);
        self.emoji_refill = now;
        if self.emoji_tokens < 1.0 {
            return false;
        }
        self.emoji_tokens -= 1.0;
        true
    }

    /// Did this session negotiate capability bit `n`?
    fn has_cap(&self, n: u8) -> bool {
        self.caps.has(n)
    }
}

/// Run one legacy session over any byte stream: a TCP socket from
/// [`serve`], or a TRTP-over-WebSocket tunnel handed over by the ng
/// frontend (`docs/hotline-ng-auth.md` §7.3). `transport` says what
/// the caller knows about the link — encrypted or not, and the transport
/// identity if the caller authenticated one — and is carried to the
/// roster untouched. The protocol inside doesn't know which it got.
///
/// `place` is the connection's place in its address's count
/// ([`Core::admit_connection`]), taken by the caller before it accepted
/// the stream — the ng frontend asks at the upgrade, so a refused client
/// hears a 429 and keeps its token — and held here for the session's
/// life, moved to its account's count if it logs in as a person
/// ([`Core::admit_account`]).
pub async fn run_session<S>(
    stream: S,
    peer: SocketAddr,
    ctx: ServerCtx,
    transport: Transport,
    link: LinkAuthority,
    place: ConnPermit,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    run_connection(
        stream,
        peer,
        ctx,
        transport,
        link,
        Direct::Tunnelled(place),
        None,
        Arrival {
            tls: true,
            ..Arrival::default()
        },
    )
    .await
}

/// Whether a connection's `peer` is the client's own TCP address — only
/// then can a file transfer be required to come from it — and whether
/// its place in its address's count has been taken yet.
enum Direct {
    /// A direct connection; take its place.
    Admit,
    /// A direct connection whose place was taken at accept (the TLS
    /// port, so the handshake counts too).
    Admitted(ConnPermit),
    /// A tunnelled one, from the address the tunnel carries, whose place
    /// the tunnel took before accepting it.
    Tunnelled(ConnPermit),
}

/// A place for one connection from `peer`, held for the life of the
/// connection, or `None` and the refusal counted: closed unanswered past
/// it, as mhxd closes a connection past `conn_max` (`hxd_core::limits`).
fn admit(ctx: &ServerCtx, peer: SocketAddr) -> Option<ConnPermit> {
    match ctx.core.admit_connection(peer.ip()) {
        Ok(place) => Some(place),
        Err(refused) => {
            info!(
                %peer,
                reason = refused.reason(),
                "refusing a connection past its address's limit"
            );
            instrument::disconnect(WIRE, refused.reason());
            None
        }
    }
}

/// [`run_session`], told whether `peer` is the client's own TCP address
/// and whether its place is already taken ([`Direct`]), and what only
/// the connection knows ([`Arrival`]).
#[allow(clippy::too_many_arguments)]
async fn run_connection<S>(
    stream: S,
    peer: SocketAddr,
    ctx: ServerCtx,
    transport: Transport,
    link: LinkAuthority,
    direct: Direct,
    link_port: Option<crate::peer::LinkPort>,
    arrival: Arrival,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if ctx.core.is_banned(peer.ip()) {
        info!("refusing banned address");
        instrument::disconnect(WIRE, "banned");
        return;
    }
    // One place per connection, however it came to be taken: its
    // address's until it logs in, and its account's after if it logs in
    // as a person.
    let (mut place, direct) = match direct {
        Direct::Admitted(place) => (place, true),
        Direct::Tunnelled(place) => (place, false),
        Direct::Admit => match admit(&ctx, peer) {
            Some(place) => (place, true),
            None => return,
        },
    };
    let (mut rd, wr): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);

    // --- Magic exchange -------------------------------------------------
    // Read exactly the 12 client-hello bytes; anything the client pipelined
    // behind them (old hx logs in without waiting) stays in the socket
    // buffer and is handled by the normal frame loop.
    let began = instrument::Timer::start();
    let mut magic = [0u8; 12];
    match timeout(ctx.cfg.login_timeout, rd.read_exact(&mut magic)).await {
        Ok(Ok(_)) => {}
        _ => {
            instrument::disconnect(WIRE, "handshake");
            return;
        }
    }
    if magic != CLIENT_MAGIC {
        debug!("bad client magic, dropping");
        instrument::disconnect(WIRE, "handshake");
        return;
    }

    let (out, out_rx) = mpsc::unbounded_channel();
    let tx = Tx {
        out,
        backlog: Arc::new(Backlog::new(ctx.core.queue_budget().share())),
    };
    let mut wr_for_magic = wr;
    // TCP needs no flush; a tunnelled stream buffers frames until one
    // (`WsByteStream`), so flush after every write on the generic path.
    if wr_for_magic.write_all(&SERVER_MAGIC).await.is_err() || wr_for_magic.flush().await.is_err() {
        instrument::disconnect(WIRE, "handshake");
        return;
    }
    let slots = crate::hope::Slots::default();
    let mut writer = tokio::spawn(writer_task(
        slots.writer(wr_for_magic),
        out_rx,
        tx.backlog.clone(),
    ));
    let (frames_tx, mut frames) = mpsc::channel(32);
    let mut reader = tokio::spawn(reader_task(slots.reader(rd), frames_tx));

    // --- Login, then the session loop -----------------------------------
    let identified = transport.identity.is_some();
    let outcome = login_phase(
        &mut frames,
        &tx,
        &ctx,
        peer,
        transport,
        link,
        &mut place,
        link_port.as_ref(),
        &slots,
        arrival,
    )
    .await;
    let ended = if let Some(LoginOutcome::Link(grant, acceptor)) = outcome {
        info!("server link logged in");
        let io = crate::peer::LinkIo {
            frames,
            out: crate::peer::LinkOut(tx.clone()),
            place: Some(place),
            peer,
        };
        Some(acceptor.accept(grant, io).await)
    } else if let Some(LoginOutcome::Session(mut sess, mut events)) = outcome {
        let auth = if identified {
            "identity"
        } else if names_guest(&sess.account.login) {
            "guest"
        } else {
            "password"
        };
        instrument::login(WIRE, auth, began);
        sess.transfer_addr = direct.then(|| peer.ip());
        let uid = sess.uid;
        info!(uid, login = %sess.account.login, "logged in");
        let ended = session_loop(&mut frames, &mut events, &tx, &ctx, &mut sess).await;
        ctx.core.end_session(uid);
        info!(uid, "disconnected");
        ended
    } else {
        Some("login")
    };
    // `None` is the session loop saying the reader ended it, and the
    // reader knows why.
    let reason = match ended {
        Some(reason) => reason,
        None => (&mut reader).await.unwrap_or("closed"),
    };
    instrument::disconnect(WIRE, reason);
    reader.abort();
    // The writer sends what is left — a kick's message, say — unless the
    // client not reading is why the session ended, and never for longer
    // than a moment: a peer that has stopped reading holds a writer that
    // waits on it forever, and its task and socket with it.
    let backlog = tx.backlog.clone();
    drop(tx);
    if reason == "slow_consumer" {
        backlog.stop.notify_one();
    }
    if timeout(WRITER_FLUSH, &mut writer).await.is_err() {
        backlog.stop.notify_one();
        let _ = writer.await;
    }
}

/// What a login became.
enum LoginOutcome {
    Session(Box<Session>, Events),
    Link(crate::peer::LinkGrant, Arc<dyn crate::peer::PeerAcceptor>),
}

/// The refusal a login is given when its account already holds as many
/// connections as `[limits] connections_per_account` lets it.
const ACCOUNT_FULL: &str =
    "This account is already connected as many times as it may be. Disconnect one and try again.";

/// A login refused because its account has been logging in faster than
/// `[limits] reconnect_seconds` lets it.
const ACCOUNT_TOO_FAST: &str = "This account is logging in too often. Try again shortly.";

/// What an unresolved HOPE login counts against: a name no account can
/// have, so its guesses are its address's alone.
const UNKNOWN_HOPE_LOGIN: &str = "\u{1}hope";

/// Does this login name the guest account? Empty is guest by convention
/// (`AuthBackend::authenticate`), and so is the name itself.
fn names_guest(login: &str) -> bool {
    login.is_empty() || login.eq_ignore_ascii_case("guest")
}

/// What a login refused for its key is told.
fn key_refusal_text(refused: hxd_core::KeyRefusal) -> &'static str {
    match refused {
        hxd_core::KeyRefusal::Revoked | hxd_core::KeyRefusal::BelowFloor(_) => {
            "This key is revoked on this server."
        }
        hxd_core::KeyRefusal::Unrevoked => "This key is not admitted here.",
    }
}

/// Why [`reconcile_login`] refused. The client hears "Login failed." for
/// the first two — which one it was is nothing a guesser should learn —
/// but only the first is a guess, and only a guess counts against the
/// address (`Core::login_attempt`).
#[derive(Debug)]
enum LoginRefused {
    /// The backend's answer: a wrong password, an unknown login, or the
    /// backend itself failing.
    Auth(AuthError),
    /// The credentials were not what was wrong: the socket's identity
    /// may not have the account they named, or may not log in here at
    /// all (§8.1, §8.3).
    Policy,
    /// The address has given as many wrong passwords as it may for now,
    /// and this one was not checked. Carries how long until it may try.
    Throttled(Duration),
    /// An identity socket named a banned account not linked to it.
    Banned(hxd_core::ban::BanHit),
}

impl From<AuthError> for LoginRefused {
    fn from(e: AuthError) -> Self {
        LoginRefused::Auth(e)
    }
}

/// The classic login, reconciled with the socket's transport identity
/// when it has one (`docs/hotline-ng-identity.md` §8.3). Without an
/// identity this is just `authenticate`.
///
/// A login on an identity socket that names a banned account not linked
/// to it is [`LoginRefused::Banned`], whatever the account's linking rules.
#[allow(clippy::too_many_arguments)]
fn reconcile_login(
    auth: &dyn AuthBackend,
    core: &Core,
    addr: IpAddr,
    login: &str,
    password: &[u8],
    keyed: Option<&dyn Fn(&str) -> bool>,
    identity_fp: Option<[u8; 32]>,
    policy: TrtpLogin,
    link: LinkAuthority,
) -> Result<Account, LoginRefused> {
    // Whatever this login resolves to, an account that links an identity
    // has its mail claimed onto the fingerprint before it is handed a
    // session. `claim` is idempotent and does nothing on a mailbox that
    // has already moved; running it here closes the two windows a
    // link-time-only claim leaves — a `msg_login` that read the
    // directory before the link was written, and an account linked from
    // another device while a session of it was already up, both of which
    // leave rows on the bare login that nobody would look at again.
    let claim = |a: &Account| {
        if let Some(f) = a.identity.fingerprint {
            let moved = core.inbox_claim(&a.login, &f);
            if moved > 0 {
                info!(login = %a.login, moved, "inbox claimed at login");
            }
        }
    };
    // A password is a guess until it verifies. An address that has
    // guessed wrong as often as it may, on either wire, is refused before
    // this one is checked — a right one included, or the guessing would
    // go on. Asked where the password is going to be checked, rather
    // than before the login is looked at: a login that sends none, and
    // an identity `trtp_login = trust` admits without reading the one it
    // sent, make no guess and are not held to it. `held` is an attempt
    // already taken for this password; `no_account_admits` says that
    // naming no account is not a refusal here, so it is no guess either.
    let authenticate = |login: &str,
                        held: Option<hxd_core::LoginAttempt>,
                        no_account_admits: bool|
     -> Result<Account, LoginRefused> {
        let attempt = match held {
            Some(attempt) => attempt,
            None => core
                .login_attempt(addr, login, password)
                .map_err(LoginRefused::Throttled)?,
        };
        let proof = match keyed {
            Some(check) => Proof::Keyed(check),
            None => Proof::Plain(password),
        };
        let verdict = auth.authenticate(login, proof);
        match &verdict {
            // The login goes on to succeed on the identity alone: a
            // login that succeeds is not a failure.
            Err(AuthError::NoSuchAccount) if no_account_admits => core.login_refund(attempt),
            Err(AuthError::NoSuchAccount | AuthError::BadProof) => core.login_failed(attempt),
            // Verified, or the backend could not say: no guess failed.
            // What is refused after this — an identity that may not
            // have the account — is refused for something other than
            // the password.
            _ => core.login_refund(attempt),
        }
        Ok(verdict?)
    };
    let Some(fp) = identity_fp else {
        // No transport identity — and the claim still belongs here. The
        // obligation is the *account's*, not the socket's: someone who
        // linked once through ng and thereafter logs in from GtkHx with
        // their password has a fingerprint-keyed mailbox, and the rows
        // those two windows leave on the bare login would sit there
        // unread forever if the only claim were on the identity paths.
        let account = authenticate(login, None, false)?;
        claim(&account);
        return Ok(account);
    };
    // Under any policy but `trust` the password is checked whatever the
    // identity links, so a locked-out address is refused here, before
    // the accounts directory is scanned for the link. Under `trust` the
    // scan is what says whether the password is read at all, so the
    // attempt waits for it.
    let held = match policy {
        TrtpLogin::Trust => None,
        TrtpLogin::Verify => Some(
            core.login_attempt(addr, login, password)
                .map_err(LoginRefused::Throttled)?,
        ),
    };
    // Unfiltered: "no account links this identity" and "one does but the
    // operator turned identity login off" are different answers, and
    // §8.1 gives them different outcomes. Collapsing them here turned the
    // second into a silent guest session, where the ng path denies it.
    let linked = match auth.find_by_fingerprint(&fp) {
        Ok(linked) => linked,
        Err(e) => {
            // No password was checked.
            if let Some(attempt) = held {
                core.login_refund(attempt);
            }
            return Err(e.into());
        }
    };
    let identity_admits = linked.as_ref().is_some_and(|a| a.identity.identity_login);
    if policy == TrtpLogin::Trust && identity_admits {
        let a = linked.expect("identity_admits implies a linked account");
        debug!(login = %a.login, "trtp_login = trust: using the linked account");
        claim(&a);
        return Ok(a);
    }
    let account = match authenticate(login, held, names_guest(login) && identity_admits) {
        Ok(a) => Some(a),
        // Deleting `guest.toml` is the documented way to turn guests
        // off, and it used to refuse a linked identity's guest login on
        // this wire while the JSON wire admitted the same identity on
        // the link alone. Naming no account is a question about the
        // identity; only a linked account that may log in answers it.
        Err(LoginRefused::Auth(AuthError::NoSuchAccount))
            if names_guest(login) && identity_admits =>
        {
            None
        }
        Err(e) => return Err(e),
    };
    if account.as_ref().is_none_or(|a| a.login == "guest") {
        // §8.1: naming no account on an identity socket associates by
        // identity. A link the operator has disabled is a refusal, not a
        // fallback to guest — the account said no, and handing out a
        // guest session instead is answering a different question.
        return match linked {
            Some(a) if identity_admits => {
                claim(&a);
                Ok(a)
            }
            Some(a) => {
                info!(login = %a.login, "identity_login is off for the linked account");
                Err(LoginRefused::Policy)
            }
            // §8.1 `deny`, decided on this wire as it is on the JSON one:
            // nothing links this identity, so there is no guest to fall
            // back to. The token that opened the socket may have been
            // minted while an account still linked it — it lives a
            // minute — so this is re-decided here rather than trusted
            // from the upgrade.
            None if !link.unlinked_ok => {
                info!("new_accounts = deny: an identity with no linked account");
                Err(LoginRefused::Policy)
            }
            None => account.ok_or(LoginRefused::Auth(AuthError::NoSuchAccount)),
        };
    }
    let account = account.expect("a named account was authenticated");
    // A banned account gains no identity: the link would outlive the ban
    // as a second way in. Refused here, with the ban's reason, and never
    // handed back unlinked for the caller's ban check: a ban lifted or
    // run out by then would land this identity on an account it has no
    // business on unless it may link it.
    if account.identity.fingerprint.is_none() {
        if let Some(hit) = core.person_banned(Some(&account.login), None, None) {
            return Err(LoginRefused::Banned(hit));
        }
    }
    match account.identity.fingerprint {
        Some(f) if f == fp => {
            claim(&account);
            Ok(account)
        }
        Some(_) => {
            info!(login = %account.login, "tunnelled login names an account linked to another identity");
            Err(LoginRefused::Policy)
        }
        // Self-linking here writes an association exactly as
        // `/identity/link` does, so it needs the same `manage`
        // capability (identity spec §8.2) — and it goes through the
        // backend's exclusive op, so two tunnelled logins by one
        // identity can't both decide the identity is free.
        None if account.identity.allow_self_link && link.may_link => {
            let linked = core
                .friendships_linking(&fp, || auth.link_identity(&account.login, &fp, &|| Ok(())));
            match linked? {
                LinkOutcome::Linked(a) => {
                    info!(login = %a.login, "identity linked by tunnelled login");
                    // §4 of docs/private-messages.md: a link that doesn't
                    // claim strands the account's existing mail.
                    let moved = core.inbox_claim(&a.login, &fp);
                    if moved > 0 {
                        info!(login = %a.login, moved, "inbox claimed by the new identity link");
                    }
                    Ok(a)
                }
                LinkOutcome::Already(a) => Ok(a),
                // The identity already links someone else's account, or
                // this one refused. §8.3 `verify` allows exactly two
                // shapes — the account linked to this identity, or an
                // unlinked self-linkable one — so this is neither.
                LinkOutcome::Taken(_) | LinkOutcome::Refused(_) => {
                    info!(login = %account.login, "tunnelled login names an account this identity may not have");
                    Err(LoginRefused::Policy)
                }
            }
        }
        // Unlinked, and either not self-linkable or this socket's
        // certificate lacks `manage`. §8.3 `verify`: an identity socket
        // may land on the account linked to it, or on an unlinked
        // account it is allowed to link — nothing else. Admitting it
        // anyway would put an account that refused association on the
        // roster as identity-bound, which is the state `allow_self_link
        // = false` exists to prevent. The password still works on the
        // plain TCP port, which is where an account that wants nothing
        // to do with identities belongs.
        None => {
            info!(login = %account.login, "tunnelled login names an account that refuses self-linking");
            Err(LoginRefused::Policy)
        }
    }
}

/// HOPE's step 1 (`step1`) answered, and its step 2 read: the
/// handshake, and step 2's frame. `None` when the client ended it or the
/// two sides have nothing in common, which the client is told.
async fn hope_steps(
    policy: &hxhope::server::Policy,
    step1: &Frame,
    frames: &mut Receiver<Frame>,
    tx: &Tx,
    wait: Duration,
) -> Option<(crate::hope::Handshake, Frame)> {
    let mut session_key = [0u8; 64];
    getrandom::getrandom(&mut session_key).expect("the OS CSPRNG");
    let (server, answer) =
        match hxhope::server::answer(policy, step1.wire(), session_key, step1.trans) {
            Ok(answered) => answered,
            Err(e) => {
                info!("HOPE refused: {e}");
                reply_error(tx, step1.trans, "Secure login failed: nothing in common.");
                return None;
            }
        };
    let answer = read_frame(&mut &answer[..])
        .await
        .expect("hxhope packs whole frames");
    reply(
        tx,
        step1.trans,
        answer.chunks().map(|c| (c.tag, c.data.to_vec())).collect(),
    );
    let step2 = match timeout(wait, frames.recv()).await {
        Ok(Some(f)) => f,
        _ => return None,
    };
    trace_in(&step2);
    match server.step2(step2.wire()) {
        Ok(read) => Some((crate::hope::Handshake::new(server, read), step2)),
        Err(e) => {
            info!("HOPE refused: {e}");
            reply_error(tx, step2.trans, "Login failed.");
            None
        }
    }
}

/// A login refused for the server's load rather than its credentials.
const BUSY: &str = "The server is busy. Try again in a moment.";

/// Wait for the LOGIN transaction and run the login flow. `None` = close.
/// `place` is the connection's place in its address's count, moved to
/// its account's if the login is a person's.
#[allow(clippy::too_many_arguments)]
async fn login_phase(
    frames: &mut Receiver<Frame>,
    tx: &Tx,
    ctx: &ServerCtx,
    peer: SocketAddr,
    transport: Transport,
    link: LinkAuthority,
    place: &mut ConnPermit,
    link_port: Option<&crate::peer::LinkPort>,
    slots: &crate::hope::Slots,
    arrival: Arrival,
) -> Option<LoginOutcome> {
    let f = match timeout(ctx.cfg.login_timeout, frames.recv()).await {
        Ok(Some(f)) => f,
        _ => return None, // timeout or reader gone
    };
    trace_in(&f);
    if f.ty != ClientHdr::Login.as_u32() {
        reply_error(tx, f.trans, "Please log in first.");
        return None;
    }

    let mut f = f;
    let mut req = parse_login(&f);
    let mut hope = None;
    let mut handshake_len = 0;
    if req.hope_probe {
        // Refused on an encrypted transport, the TLS port's included: the
        // same protection twice buys nothing, and GtkHx refuses the
        // combination from its side too.
        // And on a tunnel with an identity, which can admit a login whose
        // password was never checked, and so agreed no keys.
        let policy = match ctx.cfg.hope.as_ref() {
            Some(policy) if !transport.encrypted && transport.identity.is_none() => policy,
            _ => {
                reply_error(tx, f.trans, "Secure login (HOPE) is not offered here.");
                return None;
            }
        };
        let (handshake, step2) = hope_steps(policy, &f, frames, tx, ctx.cfg.login_timeout).await?;
        handshake_len = f.wire_len() + step2.wire_len();
        // Step 2 is the login the rest of this reads, its login named only
        // as a MAC, which `Handshake::resolve` finds the account for.
        req = parse_login(&step2);
        req.login.clear();
        f = step2;
        hope = Some(handshake);
    }
    // The encoding comes from the same frame as the credentials, so it is
    // settled before anything in that frame is read as text. Bit 1 needs
    // nothing wired to be honored, but it is still only honored when the
    // server lists it: the echo below is what tells the client which
    // encoding it got, and the two must agree.
    let enc = TextEncoding::negotiated(req.caps.intersect(ctx.cfg.caps));
    // A server link: decided before any password is checked, so a link's
    // login is never counted as a failed one, and never downgraded to an
    // ordinary login (docs/server-link.md §7.1); and before the login
    // permit, since a link never joins the room and is never busy for it.
    if req.caps.has(cap::SERVER_LINK) {
        let Some(port) = link_port else {
            reply_error(tx, f.trans, "This port does not accept server links.");
            return None;
        };
        let login = crate::peer::LinkLogin {
            login: enc.decode_chars(&req.login, 31),
            server_key: req.server_key,
            proof: req.link_proof,
            exporter: port.exporter,
            text_encoding: req.caps.has(cap::TEXT_ENCODING),
            addr: peer.ip(),
        };
        return match port.acceptor.authorize(login) {
            Ok(mut grant) => {
                reply(tx, f.trans, std::mem::take(&mut grant.reply));
                Some(LoginOutcome::Link(grant, port.acceptor.clone()))
            }
            Err(why) => {
                info!("server link login refused: {why}");
                reply_error(tx, f.trans, why);
                None
            }
        };
    }
    // A key proof belongs to a link login alone: one that comes without
    // bit 11 is refused rather than read as an ordinary login.
    if req.server_key.is_some() || req.link_proof.is_some() {
        reply_error(tx, f.trans, "Login failed.");
        return None;
    }
    // Past the logins the server takes at once, refused at once with a
    // reason the client shows, rather than queued behind the others.
    let Some(mut permit) = ctx.core.admit_login(Some(peer.ip())) else {
        reply_error(tx, f.trans, BUSY);
        return None;
    };

    // Authenticate on the blocking pool — backends do file I/O. Login and
    // password are canonicalized to UTF-8 from the connection's encoding
    // before the backend sees them, so an accented password typed on a
    // legacy client matches the UTF-8 account file, and matches it
    // whichever encoding the client negotiated. (HOPE proofs will need
    // this same canonical form.) The wire's cap of 31 applies in
    // characters, which is bytes for Mac Roman as it always was, so a
    // password cuts at the same place whichever encoding sent it.
    // A banned identity, or one whose registrar is banned, is refused
    // before the backend is asked: that may link it to the account the
    // login names, and a link written for a banned person is a way back
    // in once the ban on them ends or is evaded.
    // So is a key refused since the tunnel authenticated.
    if let Some(t) = transport.identity.as_ref() {
        if let Some(hit) = ctx
            .core
            .person_banned(None, Some(&t.fingerprint), t.handle.as_deref())
        {
            info!(ban = hit.id, "tunnelled login refused: banned");
            reply_error(tx, f.trans, &banned_text(&hit.reason));
            return None;
        }
        if let Some(refused) = ctx.core.key_refusal(&t.cert()) {
            info!("tunnelled login refused: its key is refused here");
            reply_error(tx, f.trans, key_refusal_text(refused));
            return None;
        }
    }
    let epoch = ctx.core.account_epoch();
    let auth = ctx.auth.clone();
    let core = ctx.core.clone();
    let login_str = enc.decode_chars(&req.login, 31);
    let password = enc.decode_chars(&req.password, 31).into_bytes();
    let identity_fp = transport.identity.as_ref().map(|t| t.fingerprint);
    let policy = ctx.cfg.trtp_login;
    let addr = peer.ip();
    let hoped = hope.is_some();
    let (verdict, hope) = tokio::task::spawn_blocking(instrument::blocking("login", move || {
        let Some(h) = hope else {
            let verdict = reconcile_login(
                &*auth,
                &core,
                addr,
                &login_str,
                &password,
                None,
                identity_fp,
                policy,
                link,
            );
            return (verdict, None);
        };
        let logins = match auth.logins() {
            Ok(logins) => logins,
            Err(e) => return (Err(LoginRefused::Auth(e)), None),
        };
        // A login no account has is a guess at the address like any
        // other, under a name no account can have. An empty password is
        // no guess, as on the plain login.
        let login = h.resolve(&logins, enc);
        let guess: &[u8] = if h.empty_password() { &[] } else { &password };
        let check = |stored: &str| h.check(stored, enc);
        let verdict = reconcile_login(
            &*auth,
            &core,
            addr,
            login.as_deref().unwrap_or(UNKNOWN_HOPE_LOGIN),
            guess,
            Some(&check),
            identity_fp,
            policy,
            link,
        );
        (verdict, h.agreed())
    }))
    .await
    .ok()?;
    // Everything from the reply to step 2 on goes through the transport,
    // a refusal after the password included; a login admitted without
    // its password checked agreed none, and cannot go on.
    let mut transfer_keys = None;
    let transport = match (&verdict, hope) {
        (_, Some(agreed)) => {
            let negotiated = agreed.negotiated;
            info!(cipher = ?negotiated.cipher, compression = ?negotiated.compression, "HOPE login");
            if !slots.install(agreed.transport, handshake_len) {
                info!("HOPE login refused: the client sent more before the reply to step 2");
                reply_error(tx, f.trans, "Login failed.");
                return None;
            }
            transfer_keys = negotiated.transfer_keys.map(hxd_files::SealKeys::new);
            Transport {
                encrypted: transport.encrypted || (negotiated.cipher.is_some() && !agreed.keyless),
                ..transport
            }
        }
        (Ok(_), None) if hoped => {
            reply_error(tx, f.trans, "Login failed.");
            return None;
        }
        _ => transport,
    };

    let account = match verdict {
        Ok(a) => a,
        Err(LoginRefused::Auth(e @ (AuthError::NoSuchAccount | AuthError::BadProof))) => {
            info!(login = %String::from_utf8_lossy(&req.login), "login refused: {e}");
            // The reference server closes with an empty error reply; give
            // the human a reason too — clients render the text.
            reply_error(tx, f.trans, "Login failed.");
            return None;
        }
        // Refused by the identity's policy rather than its password: the
        // same reply, so the two stay indistinguishable, but no guess was
        // made and none is counted. A tunnel whose identity may not have
        // the account would otherwise lock its own address out of the
        // plain port too, by retrying a password that was right.
        Err(LoginRefused::Policy) => {
            info!(login = %String::from_utf8_lossy(&req.login), "login refused by identity policy");
            reply_error(tx, f.trans, "Login failed.");
            return None;
        }
        Err(LoginRefused::Banned(hit)) => {
            info!(login = %String::from_utf8_lossy(&req.login), ban = hit.id, "tunnelled login refused: banned");
            reply_error(tx, f.trans, &banned_text(&hit.reason));
            return None;
        }
        Err(LoginRefused::Auth(AuthError::Busy)) => {
            info!("login refused: too many password checks at once");
            reply_error(tx, f.trans, BUSY);
            return None;
        }
        Err(LoginRefused::Auth(AuthError::Backend(e))) => {
            warn!("auth backend failure: {e}");
            reply_error(tx, f.trans, "Server error.");
            return None;
        }
        // The refusal is the error reply every failed login already gets,
        // with a reason the client shows, and nothing a 1.2 client has
        // not seen before.
        Err(LoginRefused::Throttled(wait)) => {
            info!("login refused: too many failed logins from this address");
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            reply_error(
                tx,
                f.trans,
                &format!("Too many failed logins. Try again in {secs} seconds."),
            );
            return None;
        }
    };
    // A ban on the person (`docs/moderation.md` §3.5): the reference
    // server's refusal, with the ban's reason.
    let fp = account
        .identity
        .fingerprint
        .or_else(|| transport.identity.as_ref().map(|t| t.fingerprint));
    let handle = transport
        .identity
        .as_ref()
        .and_then(|t| t.handle.as_deref());
    if let Some(hit) = ctx
        .core
        .person_banned(Some(&account.login), fp.as_ref(), handle)
    {
        info!(login = %account.login, ban = hit.id, "login refused: banned");
        reply_error(tx, f.trans, &banned_text(&hit.reason));
        return None;
    }
    // From here the connection is a person's, and counts against its
    // account rather than its address (`hxd_core::limits`) — or is
    // refused, in the error reply every failed login already gets, when
    // the account holds as many connections as it may, or has been
    // logging in faster than it may. A guest stays its address's.
    if let Err(refused) = ctx
        .core
        .admit_account(place, &account.login, account.is_person())
    {
        info!(login = %account.login, reason = refused.reason(), "login refused by its account's limits");
        let text = match refused {
            AccountRefused::Full => ACCOUNT_FULL,
            AccountRefused::TooFast(_) => ACCOUNT_TOO_FAST,
        };
        reply_error(tx, f.trans, text);
        return None;
    }
    if account.is_person() {
        permit.logged_in();
    }

    // Resolve the visible name: the account must grant use_any_name for
    // the client's own nick to stick; otherwise the account name rules,
    // as it does for one that shows as nothing, as on mhxd.
    let got_name = req.nick.is_some();
    let nick = req
        .nick
        .as_ref()
        .filter(|_| account.access.has(bit::USE_ANY_NAME))
        .map(|n| enc.decode_chars(n, 31))
        .filter(|n| !hxd_core::nameless(n))
        .unwrap_or_else(|| account.name.clone());

    // The capability negotiation happens *before* the attach, because
    // one of its bits is something the domain needs: the authorization
    // set for an image is captured during fan-out, and fan-out has to
    // know which recipients can carry the reference at all
    // (`docs/inline-media.md` §5.2).
    let mut caps = req.caps.intersect(ctx.cfg.caps);
    // Bit 10 depends on bit 2. A client that asked for video without
    // voice gets neither the bit nor a video transaction that works,
    // because there is no voice room for video to live in — and echoing
    // a bit whose transactions would all fail is the one thing the
    // capability handshake must never do.
    if caps.has(cap::VIDEO) && !caps.has(cap::VOICE) {
        caps = Caps::from_bits(caps.bits() & !(1u64 << cap::VIDEO));
    }
    // Bit 20 only beside bit 1, as the draft has it: a Mac Roman session
    // keeps reading `:name:` as text.
    if caps.has(cap::SERVER_EMOJI) && !caps.has(cap::TEXT_ENCODING) {
        caps = Caps::from_bits(caps.bits() & !(1u64 << cap::SERVER_EMOJI));
    }
    // Bit 3 the same way: without a configured pipeline there are no
    // handles to issue and 750 would answer nothing but errors.
    if caps.has(cap::INLINE_MEDIA) && !ctx.core.media_enabled() {
        caps = Caps::from_bits(caps.bits() & !(1u64 << cap::INLINE_MEDIA));
    }
    // Bit 18 only beside bits 1 and 17, as the draft has it.
    if caps.has(cap::REPLIES) && !(caps.has(cap::TEXT_ENCODING) && caps.has(cap::STRUCTURED_CHAT)) {
        caps = Caps::from_bits(caps.bits() & !(1u64 << cap::REPLIES));
    }
    // Bit 19 the same way, and only where the core keeps reactions,
    // which the configured bits do not promise.
    if caps.has(cap::REACTIONS)
        && !(caps.has(cap::TEXT_ENCODING)
            && caps.has(cap::STRUCTURED_CHAT)
            && ctx.core.reaction_policy().is_some())
    {
        caps = Caps::from_bits(caps.bits() & !(1u64 << cap::REACTIONS));
    }
    // Bits 6 and 8 are the account's as much as the server's, so the
    // domain decides them rather than `ServerConfig::caps`, and bit 8 only
    // beside bit 6 (`docs/instant-messaging.md` §7).
    if req.caps.has(cap::MESSAGING)
        && ctx
            .core
            .account_takes_part(&account.login, account.access, account.is_person())
    {
        caps = caps.with(cap::MESSAGING);
        if req.caps.has(cap::MESSENGER_SESSION) {
            caps = caps.with(cap::MESSENGER_SESSION);
        }
    }
    // Bit 14 wherever a proof can be checked, whatever else the session
    // negotiated.
    if req.caps.has(cap::DEVICE_PROOF) && ctx.device_proof.is_some() {
        caps = caps.with(cap::DEVICE_PROOF);
    }
    // Bit 15 beside bit 6, to a client that offered bit 13 with it, so
    // that one of the identity draft's first version is never sent an
    // upgrade offer (`docs/proposals/portable-friends.md` §7), and only
    // where the session proved a device of its account's identity in the
    // tunnel or may prove one with bit 14: its friendship acts wait for
    // that proof. Bit 13 itself, signed and sealed messages, is not this
    // wire's yet, and is never confirmed.
    let proved = transport.identity.as_ref().is_some_and(|t| {
        account.identity.fingerprint == Some(t.fingerprint) && t.device_cert.is_some()
    });
    if req.caps.has(cap::FRIENDSHIPS)
        && req.caps.has(cap::IDENTITY)
        && caps.has(cap::MESSAGING)
        && (proved || caps.has(cap::DEVICE_PROOF))
    {
        caps = caps.with(cap::FRIENDSHIPS);
    }
    let transport = Transport {
        inline_media: caps.has(cap::INLINE_MEDIA),
        messaging: caps.has(cap::MESSAGING),
        messenger_session: caps.has(cap::MESSENGER_SESSION),
        friendships: caps.has(cap::FRIENDSHIPS),
        // Bit 15 is what lets this wire carry `DATA_FRIEND_IDENTITY`.
        guest_identities: caps.has(cap::FRIENDSHIPS),
        echoes_own_lines: caps.has(cap::STRUCTURED_CHAT),
        emoji: caps.has(cap::SERVER_EMOJI),
        reactions: caps.has(cap::REACTIONS),
        replies: caps.has(cap::REPLIES),
        identity: transport
            .identity
            .map(|t| t.on_account(account.identity.fingerprint)),
        ..transport
    };

    let attach = AttachInfo {
        account: Some(Box::new(account.clone())),
        nick,
        icon: req.icon,
        admin: account.access.has(bit::DISCONNECT_USERS),
        access: account.access,
        login: account.login.clone(),
        addr: Some(peer.ip()),
        can_detach: account.can_detach,
        has_inbox: account.has_inbox,
        attach_news: account.attach_news,
        set_avatar: account.set_avatar,
        moderate: account.moderate,
        can_spam: account.can_spam,
        manage_rooms: account.manage_rooms,
        set_subject: account.set_subject,
        is_person: account.is_person(),
        // This wire has no `msg_read` and never will — a private message
        // is a window that opens and nothing comes back — so handing one
        // over is as much as it will ever say about reading it
        // (`docs/private-messages.md` §11).
        reads_on_delivery: true,
        // The account's link first, the socket's identity only where
        // there is none — see `AttachInfo::identity`. On this wire the
        // socket's identity arrives through the TRTP tunnel.
        identity: account
            .identity
            .fingerprint
            .or_else(|| transport.identity.as_ref().map(|t| t.fingerprint)),
        system: false,
        transport,
    };
    // A key refused after the tunnel authenticated: `attach` refuses it,
    // and asking first only buys the right words.
    let cert = attach.transport.identity.as_ref().map(|t| t.cert());
    let refused = cert.and_then(|c| ctx.core.key_refusal(&c));
    let attached = if refused.is_some() {
        None
    } else {
        ctx.core.attach(attach)
    };
    let Some((uid, events)) = attached else {
        // Asked again: a list installed since the first asking refuses
        // the attach too.
        let refused = refused.or_else(|| cert.and_then(|c| ctx.core.key_refusal(&c)));
        reply_error(
            tx,
            f.trans,
            refused.map_or("Server full.", key_refusal_text),
        );
        return None;
    };
    let held = ctx.core.hold(uid, &events, None);
    let serial = events.serial();
    // Asked again now the session is on the roster: a ban placed since
    // the check above found no session to end. Ended here, before the
    // login is answered or anyone told of the join.
    if let Some(hit) = ctx.core.end_if_banned(uid) {
        info!(login = %account.login, ban = hit.id, "login refused: banned while attaching");
        reply_error(tx, f.trans, &banned_text(&hit.reason));
        return None;
    }
    // Likewise an account edited or deleted since it was read.
    if off_reactor(&ctx.core, move |c| c.account_settled(uid, epoch)).await == Some(false) {
        info!(login = %account.login, "login refused: account deleted, or its key rotated away, while attaching");
        ctx.core.end_session(uid);
        reply_error(tx, f.trans, "Login failed.");
        return None;
    }

    // Login reply. A version-0 server sends only the uid (and a 1.0/1.2
    // client wouldn't know what to do with more).
    let mut login_reply = if ctx.cfg.version == 0 {
        vec![(tag::UID, uid.to_be_bytes().to_vec())]
    } else {
        vec![
            (tag::UID, uid.to_be_bytes().to_vec()),
            (tag::VERSION, ctx.cfg.version.to_be_bytes().to_vec()),
            (TAG_BANNERID, 0u16.to_be_bytes().to_vec()),
            (tag::SERVERNAME, enc.encode(&ctx.cfg.name)),
        ]
    };
    // The capability echo: the bits we agreed to (settled above, before
    // the attach), and nothing when we agreed to none — the spec's "omit
    // it and the session is standard mode". It rides even a version-0
    // reply: only a modern client asks the question, and one that asked
    // deserves the answer.
    if !caps.is_empty() {
        login_reply.push((tag::CAPABILITIES, caps.to_wire()));
    }
    // The ceilings, one field per kind, so the client can configure its
    // encoders before the first join rather than discovering them by
    // rejection.
    if caps.has(cap::VIDEO) {
        login_reply.extend(video::limits_chunks(&ctx.core.video_config()));
    }
    // The six advisory limits, which the spec makes a MUST beside a
    // confirmed bit 3: a client configures its own pre-flight from them
    // instead of discovering them by rejection.
    if caps.has(cap::INLINE_MEDIA) {
        if let Some(cfg) = ctx.core.media_config() {
            login_reply.extend(media::limits_chunks(cfg));
        }
    }
    if caps.has(cap::MESSAGING) {
        login_reply.extend(friends::limits(&ctx.core, enc));
    }
    if caps.has(cap::SERVER_EMOJI) {
        login_reply.extend(emoji::login_fields(&ctx.core));
    }
    let reaction_targets = reactions::targets(
        ctx.core.rooms_enabled(),
        caps.has(cap::MESSAGING),
        ctx.core.inbox_enabled(),
    );
    if let Some(policy) = ctx
        .core
        .reaction_policy()
        .filter(|_| caps.has(cap::REACTIONS))
    {
        login_reply.extend(reactions::login_fields(&policy, reaction_targets));
    }
    let reply_targets = replies::targets(
        ctx.core.history_policy().is_some(),
        caps.has(cap::MESSAGING),
        ctx.core.inbox_enabled(),
    );
    if caps.has(cap::REPLIES) {
        login_reply.push((
            replies::DATA_REPLY_TARGETS,
            reply_targets.to_be_bytes().to_vec(),
        ));
    }
    if req.notify && (caps.has(cap::REACTIONS) || caps.has(cap::REPLIES)) {
        login_reply.push(reactions::notify_types());
    }
    if caps.has(cap::CHAT_HISTORY) {
        if let Some(history) = ctx.core.history_policy() {
            if history.max_lines != 0 {
                login_reply.push((
                    tag::HISTORY_MAX_MSGS,
                    history.max_lines.to_be_bytes().to_vec(),
                ));
            }
            if history.max_days != 0 {
                login_reply.push((
                    tag::HISTORY_MAX_DAYS,
                    history.max_days.to_be_bytes().to_vec(),
                ));
            }
        }
    }
    reply(tx, f.trans, login_reply);

    // Agreement dance (1.5 flow).
    let mut agreement_sent = false;
    if !account.access.has(bit::DONT_SHOW_AGREEMENT) {
        if let Some(text_utf8) = &ctx.cfg.agreement {
            push(tx, hdr::AGREEMENT, vec![(tag::BODY, enc.body(text_utf8))]);
            agreement_sent = true;
        }
    }
    if req.clientversion.unwrap_or(0) >= 150 && !agreement_sent {
        push(
            tx,
            hdr::AGREEMENT,
            vec![(tag::NOAGREEMENT, vec![0x00, 0x01])],
        );
    }

    let mut sess = Session {
        uid,
        serial,
        _held: held,
        account,
        announced: false,
        caps,
        enc,
        history_replayed: false,
        media_tokens: ctx
            .core
            .media_config()
            .map(|c| c.download_per_minute as f64)
            .unwrap_or(0.0),
        media_refill: Instant::now(),
        media_stream: None,
        transfer_addr: None,
        transfer_keys,
        nick_colors: false,
        listed: false,
        gif_icons: false,
        quiet_icon_refusal: resends_icon_untasked(&req),
        icon_list_tokens: ICON_LISTS,
        icon_list_refill: Instant::now(),
        emoji_tokens: emoji::FETCH_BURST,
        emoji_refill: Instant::now(),
        reaction_targets,
        reply_targets,
        summaries: reactions::SummaryBudget::new(Instant::now()),
        banner_sent: false,
        banner_image: None,
        told_read_only: Vec::new(),
        editor_tier: accounts::editor_tier(req.clientversion),
        opened: Default::default(),
        arrival,
        device_challenge: None,
    };

    // A 1.5+ client that sent no name finishes its login via
    // AGREEMENTAGREE or USER_CHANGE; everyone else is done now.
    if req.clientversion.unwrap_or(0) < 150 || got_name {
        complete_login(tx, ctx, &mut sess, Some(permit)).await;
    }
    Some(LoginOutcome::Session(Box::new(sess), events))
}

/// Run a domain call that touches the message store off the reactor.
///
/// `Core` is synchronous all the way down (`hxd_core::inbox` explains
/// why), so a flush or a `msg` is rusqlite with a five-second busy
/// timeout and `synchronous = FULL` fsyncs. On a tokio worker one slow
/// disk stalls every session that worker carries. This file already does
/// exactly this for `authenticate`.
pub(crate) async fn off_reactor<T: Send + 'static>(
    core: &Arc<hxd_core::Core>,
    f: impl FnOnce(&hxd_core::Core) -> T + Send + 'static,
) -> Option<T> {
    let core = core.clone();
    tokio::task::spawn_blocking(instrument::blocking(WIRE, move || f(&core)))
        .await
        .ok()
}

/// Tell the client what its account may do, as at login and again when
/// an administrator changes it.
fn push_self_info(tx: &Tx, ctx: &ServerCtx, sess: &Session) {
    if ctx.cfg.version != 0 {
        if let Some(me) = ctx.core.user(sess.uid) {
            // Real access bits — not the reference server's all-ones fake.
            // Clients use these to grey out what the account can't do,
            // which only works if they're true.
            push(
                tx,
                hdr::USER_SELFINFO,
                vec![
                    (tag::ACCESS, sess.account.access.to_wire().to_vec()),
                    (
                        tag::USER_LIST,
                        userlist_payload(&me, ctx, sess.enc, sess.nick_colors),
                    ),
                ]
                .into_iter()
                // GtkHx reads its own color from a field of its own here,
                // as the spec lists it, rather than from the row.
                .chain(
                    sess.nick_colors
                        .then(|| (tag::COLOR, nick_color(&me).to_vec())),
                )
                .collect(),
            );
        }
    }
}

/// The "loginupdate" moment: hand the client its self-info and make it
/// visible (which broadcasts the join to everyone else).
/// `permit` is the login's place ([`hxd_core::Core::admit_login`]), when
/// this is the login finishing at once: given back as soon as the room
/// has been told, before the inbox is flushed, which is store work the
/// room does not wait on. A 1.5 client that answers the agreement first
/// comes here from the session loop with none: its login's place went
/// with `login_phase`, so its join is outside the bound.
async fn complete_login(
    tx: &Tx,
    ctx: &ServerCtx,
    sess: &mut Session,
    permit: Option<hxd_core::LoginPermit>,
) {
    if sess.announced {
        return;
    }
    push_self_info(tx, ctx, sess);
    // The owner's avatar, before anyone is told the session exists. A
    // store read, so off the reactor — and only on a server with avatars,
    // so one without has nothing between the login and the join.
    if ctx.core.avatar_policy().is_some() {
        let uid = sess.uid;
        off_reactor(&ctx.core, move |c| c.restore_avatar(uid)).await;
    }
    ctx.core.announce(sess.uid);
    sess.announced = true;
    // Told again as the person it joined, whose row it is shown as and
    // whose mask it took.
    if ctx.core.row_uid(sess.uid) != sess.uid {
        if let Some(account) = ctx.core.session_account(sess.uid) {
            sess.account = account;
        }
        push_self_info(tx, ctx, sess);
    }
    drop(permit);
    // A pure messenger takes no private messages (bit 8), so its
    // account's mail waits for a session that does.
    if sess.has_cap(cap::MESSENGER_SESSION) {
        return;
    }
    // Mail waiting from before this login, now that the roster is
    // coherent. On this wire each one opens a window, which is why the
    // domain caps a single flush and leaves the rest for next time.
    //
    // Whether this counts as reading them is the session's own property
    // (`AttachInfo::reads_on_delivery`), so it applies to a message that
    // arrives live just as much as to one waiting here.
    let uid = sess.uid;
    off_reactor(&ctx.core, move |c| c.flush_inbox(uid)).await;
}

/// A private message from the system account, or — on a server with
/// none — in the shape mhxd uses for its own server messages: the
/// recipient's own uid, which a 1.x client renders through the PM path.
fn system_msg(tx: &Tx, ctx: &ServerCtx, sess: &Session, text: &str) {
    let (uid, nick) = match (ctx.core.system_uid(), ctx.core.system_nick()) {
        (Some(uid), Some(nick)) => (uid, nick),
        _ => (sess.uid, "Server".to_string()),
    };
    push(
        tx,
        hdr::MSG,
        vec![
            (tag::UID, uid.to_be_bytes().to_vec()),
            (tag::BODY, sess.enc.body(text)),
            (tag::NAME, Names::of(sess.enc, &ctx.core).nick(&nick, None)),
        ],
    );
}

/// A line from the server to this session alone, in a room or, for 0, the
/// lobby: mhxd's action form, `\r *** text`, from the system account's
/// uid where there is one (`docs/chat-rooms.md` §6), and else from 0, as
/// mhxd sends a line no user said. Never logged.
fn server_line(tx: &Tx, ctx: &ServerCtx, sess: &Session, cid: u32, text: &str) {
    let from = ctx.core.system_uid().unwrap_or(0);
    push_notice(tx, sess, cid, from, text, true, (None, SystemTime::now()));
}

/// The legacy rendering of a server notice: `\r<text>`, or mhxd's action
/// form, `\r *** text`, for the one notice it says that way. `stamp` is
/// its number in the chat's count, `None` for a line to this session
/// alone, and when it was written.
fn push_notice(
    tx: &Tx,
    sess: &Session,
    cid: u32,
    from: Uid,
    text: &str,
    action: bool,
    (ephemeral, at): (Option<u64>, SystemTime),
) {
    let mut line = Vec::with_capacity(text.len() + 6);
    if action {
        line.extend_from_slice(b"\r *** ");
        line.extend_from_slice(&sess.enc.encode(text));
    } else {
        line.push(b'\r');
        line.push(b'<');
        line.extend_from_slice(&sess.enc.encode(text));
        line.push(b'>');
    }
    let mut chunks = vec![(tag::BODY, line)];
    if cid != 0 {
        chunks.push((tag::CHAT_ID, cid.to_be_bytes().to_vec()));
    }
    chunks.push((tag::UID, from.to_be_bytes().to_vec()));
    if sess.has_cap(cap::STRUCTURED_CHAT) {
        // Drawn as a notice, so a server line whatever its uid names.
        let line = structured::Line {
            id: ephemeral.unwrap_or(0),
            at,
            flags: hxd_core::LineFlags::SERVER_MESSAGE.bits()
                | ephemeral.map_or(0, |_| structured::EPHEMERAL),
            icon: 0,
            nick: b"",
            text,
            subfields: &[],
        };
        chunks.push((
            structured::DATA_CHAT_LINE,
            structured::entry(sess.enc, &line),
        ));
    }
    push(tx, hdr::CHAT, chunks);
}

/// Encode one domain event onto the wire. Returns `false` when the session
/// must end (kicked).
async fn deliver_event(tx: &Tx, ctx: &ServerCtx, sess: &mut Session, ev: Event) -> bool {
    // A room is a private chat to this wire (`docs/chat-rooms.md` §6):
    // its events carry its id as their chat id, and are encoded as a
    // private chat's are. Only a member is sent them.
    let ev = match ev {
        Event::InRoom { room, event } => match *event {
            // The wire has no "you are no longer in this chat": a line
            // says so, and a part naming the session itself takes it out
            // of the window's list (§6.4).
            Event::RoomParted { uid, .. } => {
                let name = ctx
                    .core
                    .room_name(room)
                    .map_or_else(|| "this room".to_string(), |n| format!("#{n}"));
                server_line(
                    tx,
                    ctx,
                    sess,
                    room,
                    &format!("you were removed from {name}"),
                );
                // The part takes the session out of the window's list. A
                // device of a person is listed as its person's row, and
                // told by the line alone, as its person's other devices
                // are told a part on another device.
                if uid == sess.uid && !ctx.core.grouped(sess.uid) {
                    push(
                        tx,
                        hdr::CHAT_USER_PART,
                        vec![
                            (tag::CHAT_ID, room.to_be_bytes().to_vec()),
                            (tag::UID, uid.to_be_bytes().to_vec()),
                        ],
                    );
                }
                return true;
            }
            event => event,
        },
        ev => ev,
    };
    match ev {
        // Download Info (211): the client waits for position 0 before it
        // opens the transfer.
        Event::TransferQueue {
            reference,
            position,
        } => {
            push(
                tx,
                hdr::DOWNLOAD_INFO,
                vec![
                    (tag::HTXF_REF, reference.to_be_bytes().to_vec()),
                    (tag::QUEUE, position.to_be_bytes().to_vec()),
                ],
            );
        }
        Event::Changed(u) => {
            push(
                tx,
                hdr::USER_CHANGE,
                user_change_chunks(&u, ctx, sess.enc, sess.nick_colors),
            );
        }
        Event::Joined(u) => {
            push(
                tx,
                hdr::USER_CHANGE,
                user_change_chunks(&u, ctx, sess.enc, sess.nick_colors),
            );
            // A user list row cannot carry a picture, and a GIF-icon client
            // fetches one only on Icon Change: someone who joins already
            // wearing an avatar is announced as a change, as they were on
            // mhxd, where the client set it again after every login.
            if sess.gif_icons && u.avatar.is_some() {
                push(
                    tx,
                    hdr::ICON_CHANGE,
                    vec![(tag::UID, u.uid.to_be_bytes().to_vec())],
                );
            }
        }
        Event::Parted(uid) => {
            push(
                tx,
                hdr::USER_PART,
                vec![(tag::UID, uid.to_be_bytes().to_vec())],
            );
        }
        Event::AvatarChanged(u) => {
            if sess.gif_icons {
                push(
                    tx,
                    hdr::ICON_CHANGE,
                    vec![(tag::UID, u.uid.to_be_bytes().to_vec())],
                );
            }
        }
        Event::Chat {
            cid,
            from,
            text,
            style,
            media,
            id,
            ephemeral,
            at,
            emoji,
            re,
            ..
        } => {
            // Format at the edge, in the connection's encoding, so the
            // 13-column name alignment stays correct for its renderer.
            // An emote has no name column to fit.
            let nick = if style == 1 {
                shown_nick(&Names::of(sess.enc, &ctx.core), &from)
            } else {
                chat_nick(&Names::of(sess.enc, &ctx.core), &from)
            };
            let line = format_chat(sess.enc, &nick, &sess.enc.encode(&text), style);
            let mut chunks = vec![(tag::BODY, line)];
            if cid != 0 {
                chunks.push((tag::CHAT_ID, cid.to_be_bytes().to_vec()));
            }
            chunks.push((tag::UID, from.uid.to_be_bytes().to_vec()));
            // Per connection, not per event: the same relayed line is
            // two different frames for a capable and a classic client in
            // one room, and neither knows about the other. A client that
            // did not negotiate the bit sees the text and nothing else,
            // which is the spec's own fallback.
            let media_reader = sess.caps.has(cap::INLINE_MEDIA);
            if let Some(media) = media.as_ref().filter(|_| media_reader) {
                chunks.extend(media::companion_chunks(media));
            }
            // Beside the entry and never in it, so a bit-17 reader's 106
            // is the same with refs or without.
            if let Some(refs) = emoji.filter(|_| sess.has_cap(cap::SERVER_EMOJI)) {
                chunks.push((emoji::DATA_EMOJI_REFS, emoji::refs_field(&refs)));
            }
            // Id 0 names a line to one session, never one a chat shares: a
            // line with neither number was for a chat gone as it was
            // relayed, and goes without an entry.
            let numbered = match (id, ephemeral) {
                (Some(id), _) => Some((id, 0)),
                (None, Some(n)) => Some((n, structured::EPHEMERAL)),
                (None, None) => None,
            };
            if let Some((id, flags)) = numbered.filter(|_| sess.has_cap(cap::STRUCTURED_CHAT)) {
                let mut subfields = match &media {
                    // Relayed to this session just now, so its handle is
                    // one it may fetch.
                    Some(m) if media_reader => history_media_subfields(&m.to_meta(), true),
                    _ => Vec::new(),
                };
                if let Some(re) = re.as_deref().filter(|_| sess.has_cap(cap::REPLIES)) {
                    let t = replies::for_reader(re, sess.reply_targets);
                    subfields.extend(t.map(|t| (replies::REPLY_TO, t)));
                }
                // As a 700 entry reads to a session that cannot show
                // the image.
                let text = if text.is_empty() && media.is_some() && !media_reader {
                    "[image]"
                } else {
                    &text
                };
                let line = structured::Line {
                    id,
                    at,
                    flags: flags
                        | if style == 1 {
                            hxd_core::LineFlags::ACTION.bits()
                        } else {
                            0
                        },
                    icon: from.icon,
                    // As it is logged, so as a 700 entry names it.
                    nick: &Names::of(sess.enc, &ctx.core).nick(&from.nick, tag(&from).as_deref()),
                    text,
                    subfields: &subfields,
                };
                chunks.push((
                    structured::DATA_CHAT_LINE,
                    structured::entry(sess.enc, &line),
                ));
            }
            push(tx, hdr::CHAT, chunks);
        }
        Event::Notice {
            cid,
            from,
            text,
            action,
            ephemeral,
            at,
        } => push_notice(tx, sess, cid, from, &text, action, (ephemeral, at)),
        Event::ChatSubject { cid, subject } => {
            push(
                tx,
                hdr::CHAT_SUBJECT,
                vec![
                    (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                    (tag::CHAT_SUBJECT, wire_subject(sess.enc, &subject)),
                ],
            );
        }
        Event::ChatPassword { cid, password } => {
            push(
                tx,
                hdr::CHAT_SUBJECT,
                vec![
                    (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                    (tag::PASSWORD, sess.enc.encode(&password)),
                ],
            );
        }
        Event::ChatInvite {
            cid,
            from,
            from_nick,
        } => {
            push(
                tx,
                hdr::CHAT_INVITE,
                vec![
                    (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                    (tag::UID, from.to_be_bytes().to_vec()),
                    (
                        tag::NAME,
                        Names::of(sess.enc, &ctx.core).nick(&from_nick, None),
                    ),
                ],
            );
        }
        Event::ChatUserJoined { cid, user } => {
            push(
                tx,
                hdr::CHAT_USER_CHANGE,
                vec![
                    (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                    (tag::UID, user.uid.to_be_bytes().to_vec()),
                    (tag::ICON, user.icon.to_be_bytes().to_vec()),
                    (
                        tag::COLOUR,
                        wire_color(&user, ctx.cfg.mark_cleartext)
                            .to_be_bytes()
                            .to_vec(),
                    ),
                    (
                        tag::NAME,
                        shown_nick(&Names::of(sess.enc, &ctx.core), &user),
                    ),
                ]
                .into_iter()
                .chain(
                    sess.nick_colors
                        .then(|| (tag::COLOR, nick_color(&user).to_vec())),
                )
                .collect(),
            );
        }
        // Its own person's part: the chat was left on another device, and
        // 1.5 has no message that closes a window, so a line says it.
        Event::ChatUserParted { cid, uid } if uid == ctx.core.row_uid(sess.uid) => {
            let what = ctx
                .core
                .room_name(cid)
                .map_or_else(|| "this chat".to_string(), |n| format!("#{n}"));
            server_line(
                tx,
                ctx,
                sess,
                cid,
                &format!("you left {what} on another device"),
            );
        }
        Event::ChatUserParted { cid, uid } => {
            push(
                tx,
                hdr::CHAT_USER_PART,
                vec![
                    (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                    (tag::UID, uid.to_be_bytes().to_vec()),
                ],
            );
        }
        Event::Msg {
            from,
            from_nick,
            text,
            reference,
            sent_at,
            queued,
            media,
            emoji,
            im,
            re,
            reactions: shown,
            ..
        } => {
            let body = if queued && ctx.cfg.stamp_queued {
                format!("[queued {}]\r{text}", stamp(sent_at))
            } else {
                text
            };
            // `from` is 0 when a queued message's sender has no session
            // now — and a 104 with UID 0 is not a private message to a
            // 1.x client. GtkHx dispatches on the uid (`is_pm = uid > 0`,
            // `rcv.c`), so a uid-0 frame lands in the chat pane as a
            // broadcast line with the `[queued …]` stamp inline: no PM
            // window, nothing to reply to. Send the recipient's own uid
            // instead, which is the shape mhxd uses for its own server
            // messages and which renders through the PM path with the
            // wire NAME — the sender's — as the name. Replying goes to
            // yourself rather than to nobody, which is the better of the
            // two answers a wire with no "from an absent user" has.
            let uid = if from == 0 { sess.uid } else { from };
            let mut chunks = vec![
                (tag::UID, uid.to_be_bytes().to_vec()),
                (tag::BODY, sess.enc.body(&body)),
                (
                    tag::NAME,
                    Names::of(sess.enc, &ctx.core).nick(&from_nick, None),
                ),
            ];
            if let Some(media) = media.filter(|_| sess.caps.has(cap::INLINE_MEDIA)) {
                chunks.extend(media::companion_chunks(&media));
            }
            if let Some(refs) = emoji.filter(|_| sess.has_cap(cap::SERVER_EMOJI)) {
                chunks.push((emoji::DATA_EMOJI_REFS, emoji::refs_field(&refs)));
            }
            // An instant message handed over as mail is a target by its
            // guid alone, which a 104 has no field for.
            let named = sess.has_cap(cap::REACTIONS) || sess.has_cap(cap::REPLIES);
            let reference = reference.filter(|_| named && im.is_none());
            if let Some(r) = &reference {
                chunks.push((reactions::DATA_PM_ID, reactions::pm_id(r)));
            }
            let targets = sess.has_cap(cap::REPLIES).then_some(sess.reply_targets);
            if let Some(t) = re
                .zip(targets)
                .and_then(|(re, t)| replies::for_reader(&re, t))
            {
                chunks.push((replies::DATA_REPLY_TO, t));
            }
            push(tx, hdr::MSG, chunks);
            let reacting = sess.has_cap(cap::REACTIONS);
            if let Some((r, shown)) = reference.zip(shown).filter(|_| reacting) {
                let change = [reactions::waited(r, *shown)];
                let now = Instant::now();
                let messenger = sess.has_cap(cap::MESSENGER_SESSION);
                for chunks in
                    reactions::changed(&change, sess.enc, messenger, &mut sess.summaries, now)
                {
                    notify(tx, reactions::CHANGED, chunks);
                }
            }
        }
        Event::Broadcast {
            from,
            from_nick,
            text,
        } => {
            push(
                tx,
                hdr::MSG_BROADCAST,
                vec![
                    (tag::UID, from.to_be_bytes().to_vec()),
                    (tag::BODY, sess.enc.body(&text)),
                    (
                        tag::NAME,
                        Names::of(sess.enc, &ctx.core).nick(&from_nick, None),
                    ),
                ],
            );
        }
        // Voice notifications: task id 0, per the extension spec's
        // transaction semantics. Only a session that negotiated the
        // capability and then joined can be here at all.
        Event::VoiceOffer { cid, sdp } => {
            // A chunk's length is 16 bits, and `pack_frame` asserts it.
            // The SFU caps its own offers well under that, so this is
            // the belt to that braces: an offer that somehow outgrew the
            // wire is dropped and logged rather than turned into a
            // panic in this connection's writer.
            if sdp.len() > u16::MAX as usize {
                warn!(cid, len = sdp.len(), "voice offer too large for the wire");
                return true;
            }
            notify(
                tx,
                ServerHdr::VoiceSdpOffer as u32,
                vec![voice::chat_id(cid), (tag::VOICE_SDP, sdp.into_bytes())],
            );
        }
        Event::VoiceIce { cid, candidate } => {
            notify(
                tx,
                ServerHdr::VoiceIce as u32,
                vec![
                    voice::chat_id(cid),
                    (tag::VOICE_ICE, voice::ice_payload(&candidate)),
                ],
            );
        }
        Event::VoiceStatus { cid, participants } => {
            notify(
                tx,
                ServerHdr::VoiceRoomStatus as u32,
                vec![
                    voice::chat_id(cid),
                    (
                        tag::VOICE_PARTICIPANTS,
                        voice::participants_payload(&participants),
                    ),
                ],
            );
        }

        // Video's one notification. Dropped for a session that didn't
        // negotiate `CAPABILITY_VIDEO`: the domain sends the event to
        // everyone in the room on purpose, because whether a wire can
        // say "a camera is on" is the frontend's business, and this wire
        // can only say it to a client that asked for the extension.
        // Unlike the ng wire there is no seq accounting to keep here, so
        // dropping it really is dropping it.
        Event::VideoStatus { cid, publications } => {
            if !sess.has_cap(cap::VIDEO) {
                return true;
            }
            notify(
                tx,
                ServerHdr::VideoStatus as u32,
                vec![
                    video::chat_id(cid),
                    (
                        tag::VIDEO_PUBLISHERS,
                        video::publishers_payload(&publications),
                    ),
                    (tag::VIDEO_CODEC, ctx.core.video_codec().as_bytes().to_vec()),
                ],
            );
        }

        // Nothing to send. A 106 was pushed and this wire has no
        // transaction to unsend it, so a rendered line keeps its image
        // until the window scrolls; what the revocation does reach is
        // the next 751, which now answers "not found"
        // (moderation.md §6).
        Event::MediaRevoked { .. } => {}
        // The same limit, for a line: a 106 was sent and there is no
        // transaction to unsend it (moderation.md §6). History (700)
        // shows the tombstone, which is what a capable client reads.
        Event::ChatRedacted { .. } | Event::ChatPurged { .. } => {}
        // Sent only to a session that said it can open one, which this
        // wire has no way to say (`docs/e2e-messages.md` §6).
        Event::Sealed { .. } => {}
        // Unwrapped above, and a room's events are never nested. A
        // listing's changes go to rooms-aware sessions, which this wire's
        // never are.
        Event::InRoom { .. }
        | Event::RoomParted { .. }
        | Event::RoomAdded(..)
        | Event::RoomChanged(..)
        | Event::RoomRemoved { .. } => {}
        // A report reaches a legacy moderator as a private message from
        // the system account (moderation.md §4.5): a window that opens,
        // and nothing a period client has to understand beyond that.
        Event::Report(report) => {
            if ctx.core.moderation_policy().notify_legacy {
                system_msg(tx, ctx, sess, &report.summary());
            }
        }
        // The reporter hears how it ended; the moderators, who acted or
        // saw it acted on, need no window for it on this wire.
        Event::ReportClosed {
            id,
            outcome,
            yours: true,
        } => {
            system_msg(
                tx,
                ctx,
                sess,
                &format!("[report #{id}] closed: {}", outcome.name()),
            );
        }
        Event::ReportClosed { yours: false, .. } => {}
        // A post into the flat category grows a 1.2 client's pane, whichever
        // wire it came from (`docs/news.md` §12.5): mhxd's push, carrying
        // the one new entry for the client to prepend. Every reader gets
        // it, the poster included, as on mhxd — this wire has no way to
        // tell a 1.2 client from a 1.5 one, and GtkHx prepends it too.
        Event::NewsPosted { id, category, .. } => {
            let who = news::Asker {
                uid: sess.uid,
                enc: sess.enc,
            };
            if let Some(entry) = news::flat_push(&ctx.core, &ctx.cfg.news, who, id, category).await
            {
                push(
                    tx,
                    ServerHdr::NewsFilePost.as_u32(),
                    vec![(tag::NEWS, entry)],
                );
            }
        }
        // Nothing to say. A 1.5 client refetches a listing when it opens
        // one, and the period wire has no push for a threaded change.
        //
        // `NewsNotify` is a notice for one person: a legacy account is
        // notified through a system mailbox with a `stop` reply, which is
        // a feature of its own (`docs/news.md` §10.11).
        Event::NewsEdited { .. }
        | Event::NewsDeleted { .. }
        | Event::NewsPurged { .. }
        | Event::NewsNode(_)
        | Event::NewsNodeDeleted { .. }
        | Event::NewsNotify(_) => {}
        // Sent only where the transport shows roles, or to an ng session
        // that declared `persons`, which this one is neither.
        Event::RolesChanged(_) | Event::RosterStale | Event::PersonRow { .. } => {}
        // Sent only to a session that negotiated bit 19, with task id 0.
        Event::ReactionsChanged(changes) => {
            if sess.has_cap(cap::REACTIONS) {
                let messenger = sess.has_cap(cap::MESSENGER_SESSION);
                let frames = reactions::changed(
                    &changes,
                    sess.enc,
                    messenger,
                    &mut sess.summaries,
                    Instant::now(),
                );
                for chunks in frames {
                    notify(tx, reactions::CHANGED, chunks);
                }
            }
        }
        // Sent only to a session that negotiated bit 20, with task id 0.
        Event::EmojiChanged { revision } => {
            notify(tx, emoji::CATALOG_CHANGED, emoji::changed(revision));
        }
        // Sent only to a session that speaks the friend family, which on
        // this wire is one that negotiated bit 6.
        ev @ (Event::FriendEntry(_)
        | Event::FriendRequest { .. }
        | Event::Presence { .. }
        | Event::Im(_)
        | Event::Receipt { .. }
        | Event::Typing { .. }
        | Event::RequestsChanged { .. }) => {
            let (friendships, refs, replies) = (
                sess.has_cap(cap::FRIENDSHIPS),
                sess.has_cap(cap::SERVER_EMOJI),
                sess.has_cap(cap::REPLIES).then_some(sess.reply_targets),
            );
            if let Some((ty, chunks)) = friends::event(&ev, sess.enc, friendships, refs, replies)
                .filter(|_| sess.has_cap(cap::MESSAGING))
            {
                notify(tx, ty, chunks);
            }
        }
        // A 1.5 client has nothing to say "another device ended you" with:
        // it sees the connection go.
        Event::Kicked | Event::Ended => return false,
        Event::AccountChanged(account) => {
            sess.account = *account;
            push_self_info(tx, ctx, sess);
        }
    }
    true
}

async fn session_loop(
    frames: &mut Receiver<Frame>,
    events: &mut Events,
    tx: &Tx,
    ctx: &ServerCtx,
    sess: &mut Session,
) -> Option<&'static str> {
    // A request read while gathering public chat that was not a line of
    // it, next in turn.
    let mut held = None;
    loop {
        let f = tokio::select! {
            // Events first: one the session was handed before a request
            // arrived is in force for it. An administrator's change to
            // what this account may do is the one that matters — the
            // request is judged by the account as it now is.
            biased;
            maybe = events.recv() => match maybe {
                Some(se) => {
                    if !deliver_event(tx, ctx, sess, se.event).await {
                        info!(uid = sess.uid, "kicked");
                        return Some("kicked");
                    }
                    continue;
                }
                // The domain closed the stream: this client fell a whole
                // channel behind (`LIVE_QUEUE_CAP`), or the session was
                // ended elsewhere.
                None if events.lagged() => {
                    info!(uid = sess.uid, "not keeping up; disconnecting");
                    return Some("slow_consumer");
                }
                None => return Some("replaced"),
            },
            () = std::future::ready(()), if held.is_some() => {
                held.take().expect("held")
            }
            maybe = frames.recv(), if held.is_none() => match maybe {
                Some(f) => f,
                None => return None, // Reader exited: EOF, error, or bad frame.
            },
            _ = tx.backlog.lagged.notified() => {
                if tx.backlog.unsendable.load(Ordering::Acquire) {
                    info!(uid = sess.uid, "a reply the transport cannot carry; disconnecting");
                    return Some("unsendable");
                }
                info!(uid = sess.uid, "not keeping up; disconnecting");
                return Some("slow_consumer");
            }
        };
        trace_in(&f);
        if let Some(wait) = newcomer_frame(&f)
            .then(|| ctx.core.newcomer_wait(sess.uid))
            .flatten()
        {
            // Before the spam points, which the ng port charges only
            // after it too: a wait is not flooding. A chat line has
            // no reply to refuse it with, so it is dropped, as the
            // reference server drops what it will not relay.
            if f.ty != ClientHdr::Chat.as_u32() {
                let secs = wait.as_secs().max(1);
                reply_error(
                    tx,
                    f.trans,
                    &format!("You are new here: wait {secs} seconds before sending this."),
                );
            }
            continue;
        }
        if !spend(&f, ctx, sess).await {
            continue;
        }
        // The spec's pure messenger never chats, lists users or takes
        // part in the classic world, and must not: a session no list
        // shows that could chat, message, invite or fetch files would
        // make bit 8 a stealth mode for any messaging account. A chat
        // line has no reply to refuse it with, and is dropped.
        if sess.has_cap(cap::MESSENGER_SESSION)
            && !messenger_may(f.ty, sess.has_cap(cap::REACTIONS))
        {
            if f.ty != ClientHdr::Chat.as_u32() {
                reply_error(tx, f.trans, "A messenger session may not do that.");
            }
            continue;
        }
        let Some(cid) = public_chat_frame(&f, ctx) else {
            dispatch(&f, tx, ctx, sess).await;
            continue;
        };
        // A sender that got ahead of the log: the public lines it sent
        // since are already here, and are logged with this one rather
        // than each after the last, which is how a backlog clears at the
        // rate the log commits, not a line per commit.
        // A run goes no further than an event the session was handed
        // meanwhile, which is in force for what follows, or than the
        // spam points the session has left: a line that would spend the
        // last of them kicks it, and the lines before it are heard first.
        let mut run = vec![f];
        let mut room = ctx.core.spam_room(sess.uid);
        let price = spam_points(ClientHdr::Chat.as_u32());
        while run.len() < CHAT_RUN && events.is_empty() {
            let Ok(next) = frames.try_recv() else { break };
            if public_chat_frame(&next, ctx) != Some(cid) || room < price {
                held = Some(next);
                break;
            }
            room -= price;
            trace_in(&next);
            if !spend(&next, ctx, sess).await {
                break;
            }
            run.push(next);
        }
        let lines = run
            .iter()
            .filter_map(|f| chat_send(f, sess, cid != 0).map(|c| c.line))
            .collect();
        public_chat(tx, ctx, sess, cid, lines).await;
    }
}

/// What a messenger session (bit 8) may ask: the friend family, device
/// proof, with bit 19 a reaction, which it may make to an instant message
/// alone, and what any session needs to finish its login and stay up.
fn messenger_may(ty: u32, reactions: bool) -> bool {
    friends::handles(ty)
        || device::handles(ty)
        || (reactions && ty == reactions::SEND)
        || [
            ClientHdr::Ping,
            ClientHdr::AgreementAgree,
            // A 1.5 client may send its name here to finish its login.
            ClientHdr::UserChange,
        ]
        .iter()
        .any(|h| h.as_u32() == ty)
}

/// The most public lines one gathering takes.
const CHAT_RUN: usize = 64;

/// What a key new here may not send yet (`identity-registrar.md` §7.3):
/// chat, a private message, a news post.
fn newcomer_frame(f: &Frame) -> bool {
    [
        ClientHdr::Chat,
        ClientHdr::Msg,
        ClientHdr::NewsPost,
        ClientHdr::PostThread,
    ]
    .iter()
    .any(|h| h.as_u32() == f.ty)
}

/// The room `f` is a chat send to, 0 the lobby, when it is one rather
/// than a private chat's: a run of lines is gathered for one room.
fn public_chat_frame(f: &Frame, ctx: &ServerCtx) -> Option<u32> {
    if f.ty != ClientHdr::Chat.as_u32() {
        return None;
    }
    let cid = f
        .chunks()
        .filter(|c| c.tag == tag::CHAT_ID)
        .last()
        .map_or(0, |c| c.as_uint());
    (cid == 0 || ctx.core.is_room(cid)).then_some(cid)
}

/// Charge `f` to the session's spam points, as mhxd charges every
/// transaction after login before it looks at it. One that spends the
/// last of the budget is never answered: the kick that follows is the
/// reply. Nor is anything after it. The kick is already made; its ban is
/// a store write, placed off the reactor before this connection reads
/// the kick and closes, so it stands by the time the client can
/// reconnect.
async fn spend(f: &Frame, ctx: &ServerCtx, sess: &Session) -> bool {
    let points = friends::price(f.ty)
        .filter(|_| speaks_friends(sess, f.ty))
        .or_else(|| device::price(f.ty).filter(|_| sess.has_cap(cap::DEVICE_PROOF)))
        .or_else(|| emoji::price(f.ty).filter(|_| sess.has_cap(cap::SERVER_EMOJI)))
        .or_else(|| {
            let set_notifications = f.ty == reactions::SET_NOTIFICATIONS && notifies(sess);
            reactions::price(f).filter(|_| sess.has_cap(cap::REACTIONS) || set_notifications)
        })
        .unwrap_or_else(|| spam_points(f.ty));
    match ctx.core.spend_spam(sess.uid, points, f.ty) {
        Ok(()) => true,
        Err(flooded) => {
            // Told once the lines already under way are heard, and
            // banned: both block, so off the reactor.
            off_reactor(&ctx.core, move |c| c.spam_kicked(flooded)).await;
            false
        }
    }
}

/// May this session send Set Notifications (717): bit 18 or 19, as the
/// Replies draft has it?
fn notifies(sess: &Session) -> bool {
    sess.has_cap(cap::REPLIES) || sess.has_cap(cap::REACTIONS)
}

/// Is `ty` one of the friend family's that this session negotiated: bit
/// 6, and for Present Friendships and Get Friendships bit 15?
fn speaks_friends(sess: &Session, ty: u32) -> bool {
    friends::handles(ty)
        && sess.has_cap(cap::MESSAGING)
        && (!friends::friendships_only(ty) || sess.has_cap(cap::FRIENDSHIPS))
}

/// A chat send (105) as the session will act on it: the chat it is for,
/// 0 being the public room, and the line.
struct ChatSend {
    cid: u32,
    line: ChatLine,
}

/// A line as the core takes it: its text, style, image, what it answers
/// and the emoji refs sent beside it.
type ChatLine = (
    String,
    u16,
    Option<hxd_core::media::Handle>,
    Option<hxd_core::Reply>,
    Vec<hxd_core::emoji::EmojiRef>,
);

/// The chat send `f` is, or nothing when it is dropped, as the reference
/// server drops what it will not relay: there is no task reply to refuse
/// it with. A line for a `room` is left to the room's gates, bit 10 among
/// them, which tell a member that may not post there so.
fn chat_send(f: &Frame, sess: &Session, room: bool) -> Option<ChatSend> {
    let (mut cid, mut style, mut body) = (0u32, 0u16, String::new());
    let (mut handle, mut declared) = (None, false);
    for c in f.chunks() {
        match c.tag {
            tag::CHAT_ID => cid = c.as_uint(),
            tag::STYLE => style = c.as_uint() as u16,
            tag::BODY => body = sess.enc.decode_capped(c.data, MAX_CHAT_INPUT),
            tag::CHAT_MEDIA_ID => handle = media::parse_handle(c.data),
            tag::CHAT_MEDIA_TYPE => declared = true,
            TAG_CHAT_AWAY => {} // No away state yet; rider ignored.
            _ => {}
        }
    }
    if !room && !sess.can(bit::SEND_CHAT) {
        debug!(uid = sess.uid, "chat dropped: no send_chat access");
        return None;
    }
    // "Servers MUST drop these fields from any inbound
    // transaction whose sender did not negotiate the
    // capability" — the text still goes through as plain chat.
    let media = match (handle, declared) {
        _ if !sess.has_cap(cap::INLINE_MEDIA) => None,
        // The two travel together or not at all. One without
        // the other is a malformed send, and this transaction
        // has no task reply to refuse it with, so it goes the
        // way an unpermitted chat goes.
        (Some(_), false) | (None, true) => {
            debug!(uid = sess.uid, "chat dropped: media fields are unpaired");
            return None;
        }
        (handle, _) => handle,
    };
    let refs = emoji::refs_in(f, sess.has_cap(cap::SERVER_EMOJI));
    let said = match cid {
        0 => replies::Said::Lobby,
        _ if room => replies::Said::Room(cid),
        _ => replies::Said::Chat(cid),
    };
    let sent = (sess.has_cap(cap::REPLIES)).then(|| replies::reply_to(f, sess.reply_targets, said));
    let re = match sent {
        Some(Ok(re)) => re,
        Some(Err(why)) => {
            debug!(uid = sess.uid, "reply dropped: {why}");
            None
        }
        None => None,
    };
    Some(ChatSend {
        cid,
        line: (body, style, media, re, refs),
    })
}

/// Public chat lines this session sent into `room`, the lobby for 0,
/// logged together and in order.
async fn public_chat(
    tx: &Tx,
    ctx: &ServerCtx,
    sess: &mut Session,
    room: u32,
    lines: Vec<ChatLine>,
) {
    if lines.is_empty() {
        return;
    }
    let from = sess.uid;
    let Some(results) = off_reactor(&ctx.core, move |c| c.chat_public_all(from, room, lines)).await
    else {
        return;
    };
    for result in results {
        match result {
            // 105 has no reply, and a line that vanishes with no word is
            // a bug to the person typing it (`docs/chat-rooms.md` §6.3).
            Err(e @ (ChatError::ReadOnly | ChatError::SignatureRequired)) => {
                if !sess.told_read_only.contains(&room) {
                    sess.told_read_only.push(room);
                    let text = match e {
                        ChatError::ReadOnly => "this room is read-only",
                        _ => "this room takes signed lines only, which this client cannot send",
                    };
                    server_line(tx, ctx, sess, room, text);
                }
            }
            // Not in the room, or a room it may not see: dropped as a
            // line to a chat that does not exist is.
            Err(ChatError::NotAMember | ChatError::NoSuchChat) => {
                debug!(uid = sess.uid, room, "room chat dropped")
            }
            Err(ChatError::NoSuchMedia) => {
                debug!(
                    uid = sess.uid,
                    "chat dropped: media handle is not this sender's"
                )
            }
            // Kicked for it; the kick is the answer.
            Err(ChatError::Flooding) => debug!(uid = sess.uid, "chat dropped: flooding"),
            // Never: `replies::parse` drops what the core would refuse.
            Err(ChatError::ReplyScope) => warn!(uid = sess.uid, room, "reply out of scope"),
            Err(e) => warn!(uid = sess.uid, "public chat store failed: {e:?}"),
            Ok(_) => {}
        }
    }
}

/// 115 naming a room (`docs/chat-rooms.md` §6.2): the room's gates
/// decide, whatever invite came before. The reply is a private chat's,
/// and a line after it says what the window really is.
fn room_join(f: &Frame, tx: &Tx, ctx: &ServerCtx, sess: &Session, room: u32) {
    let (rows, topic) = match ctx.core.room_join(sess.uid, room) {
        Ok(joined) => joined,
        Err(hxd_core::RoomError::TooManyRooms) => {
            return reply_error(
                tx,
                f.trans,
                "You are in as many rooms as you may be. Leave one first.",
            );
        }
        Err(_) => return reply_error(tx, f.trans, err_text(ChatError::NoSuchChat)),
    };
    let mut chunks: Vec<(u16, Vec<u8>)> = rows
        .iter()
        .map(|u| {
            (
                tag::USER_LIST,
                userlist_payload(u, ctx, sess.enc, sess.nick_colors),
            )
        })
        .collect();
    chunks.push((tag::CHAT_SUBJECT, wire_subject(sess.enc, &topic.text)));
    reply(tx, f.trans, chunks);
    let Some(view) = ctx.core.room_view(sess.uid, room) else {
        return;
    };
    // The window promises a privacy the room does not have.
    let what = match (ctx.core.history_policy().is_some(), view.may_post) {
        (true, true) => "public and logged",
        (false, true) => "public",
        (true, false) => "public, logged and read-only",
        (false, false) => "public and read-only",
    };
    let text = format!("#{} — this room is {what}", view.room.name);
    server_line(tx, ctx, sess, room, &text);
}

async fn dispatch(f: &Frame, tx: &Tx, ctx: &ServerCtx, sess: &mut Session) {
    match f.ty {
        t if t == ClientHdr::Ping.as_u32() => reply(tx, f.trans, vec![]),

        t if t == ClientHdr::UserGetList.as_u32() => {
            let mut chunks: Vec<(u16, Vec<u8>)> = ctx
                .core
                .roster_rows()
                .iter()
                .map(|u| {
                    (
                        tag::USER_LIST,
                        userlist_payload(u, ctx, sess.enc, sess.nick_colors),
                    )
                })
                .collect();
            chunks.push((
                tag::CHAT_SUBJECT,
                wire_subject(sess.enc, &ctx.core.public_subject()),
            ));
            reply(tx, f.trans, chunks);
            let first_list = !sess.listed;
            sess.listed = true;
            // Optional compatibility replay, only for clients that did
            // not negotiate history and only after their first user list.
            if !sess.history_replayed
                && !sess.has_cap(cap::CHAT_HISTORY)
                && sess.can(bit::CHAT_HISTORY)
            {
                sess.history_replayed = true;
                if let Some(policy) = ctx.core.history_policy() {
                    if policy.replay > 0 {
                        let uid = sess.uid;
                        let query = hxd_core::HistoryQuery {
                            channel: 0,
                            before: None,
                            after: None,
                            limit: policy.replay.min(policy.max_page),
                        };
                        if let Some(Ok(page)) =
                            off_reactor(&ctx.core, move |c| c.history(uid, query)).await
                        {
                            for line in page.lines {
                                push(
                                    tx,
                                    hdr::CHAT,
                                    vec![(
                                        tag::BODY,
                                        format_replay(&line, &Names::of(sess.enc, &ctx.core)),
                                    )],
                                );
                            }
                        }
                    }
                }
            }
            // That rooms exist, at the moment replay picked: the client
            // is ready to draw (`docs/chat-rooms.md` §6.5).
            if first_list {
                if let Some(text) = ctx.core.rooms_announcement(sess.uid) {
                    server_line(tx, ctx, sess, 0, &text);
                }
            }
        }

        t if t == ClientHdr::UserChange.as_u32() => {
            let (mut nick, mut icon, mut color) = (None, None, None);
            for c in f.chunks() {
                match c.tag {
                    tag::NAME if sess.can(bit::USE_ANY_NAME) => {
                        nick = Some(sess.enc.decode_chars(c.data, 31));
                    }
                    tag::ICON => icon = Some(c.as_uint() as u16),
                    tag::COLOR if c.data.len() == 4 => {
                        let v = c.as_uint();
                        // The high byte is reserved; nothing but "no color"
                        // may set it.
                        color = Some((v != NICK_COLOR_NONE).then_some(v & 0x00ff_ffff));
                    }
                    _ => {}
                }
            }
            if color.is_some() && !sess.nick_colors {
                sess.nick_colors = true;
                // A client that already has the user list was sent it
                // without colors, so it is told everyone's that are set.
                // One that asks for it next (GtkHx does) finds them in the
                // rows, and would show a 301 for a user it has not listed
                // yet as that user joining.
                if sess.listed {
                    for u in ctx
                        .core
                        .roster_rows()
                        .iter()
                        .filter(|u| u.color.or(u.role_color).is_some())
                    {
                        push(
                            tx,
                            hdr::USER_CHANGE,
                            user_change_chunks(u, ctx, sess.enc, true),
                        );
                    }
                }
            }
            ctx.core.update_with_color(sess.uid, nick, icon, color);
            if !sess.announced {
                complete_login(tx, ctx, sess, None).await;
            }
            // No reply — USER_CHANGE is fire-and-forget on the wire.
        }

        t if t == ClientHdr::AgreementAgree.as_u32() => {
            let (mut nick, mut icon) = (None, None);
            for c in f.chunks() {
                match c.tag {
                    tag::NAME if sess.can(bit::USE_ANY_NAME) => {
                        nick = Some(sess.enc.decode_chars(c.data, 31));
                    }
                    tag::ICON => {
                        let v = c.as_uint() as u16;
                        if v != 0 {
                            icon = Some(v);
                        }
                    }
                    _ => {}
                }
            }
            reply(tx, f.trans, vec![]); // ack first, like the reference
            ctx.core.update(sess.uid, nick, icon);
            if !sess.announced {
                complete_login(tx, ctx, sess, None).await;
            }
            // The banner follows the agreement, as on mhxd: only a 1.5+
            // client agrees, and only one of those knows what a banner
            // is. Once per session, however often the client agrees.
            if let Some(banner) = ctx.banner.as_ref().filter(|_| !sess.banner_sent) {
                sess.banner_sent = true;
                // A tunnelled session fetches a held banner through the
                // tunnel's `/htxf` (`hotline-ng-auth.md` §7.4), which
                // `hlid tunnel` serves on its own port + 1, where a classic
                // client looks.
                let offer = banner.offer();
                sess.banner_image = offer.image;
                push(tx, hdr::BANNER, offer.chunks);
            }
        }

        // No access bit, as on mhxd: the banner is the server's own
        // decoration, shown to every account that was sent it.
        t if t == ClientHdr::DownloadBanner.as_u32() => {
            let transfers = ctx.banner.as_ref().and_then(|banner| banner.transfers());
            let (Some(image), Some(transfers)) = (sess.banner_image.clone(), transfers) else {
                // mhxd leaves this unanswered; a task error is kinder to a
                // client waiting on its reply.
                reply_error(tx, f.trans, "There is no banner to download.");
                return;
            };
            let Some(serial) = ctx.core.session_serial(sess.uid) else {
                reply_error(tx, f.trans, "Session ended.");
                return;
            };
            let size = image.bytes.len() as u32;
            let issued = transfers.issue(hxd_files::PreparedTransfer::Banner(
                hxd_files::PreparedBanner {
                    principal: FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    account: sess.account.login.clone(),
                    peer: sess.transfer_addr,
                    hope: sess.transfer_keys.clone(),
                    bytes: image.bytes,
                },
            ));
            let reference = match issued {
                Ok(reference) => reference,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            sess.banner_image = None;
            // mhxd sends the size in two bytes, truncating any banner past
            // 64 KiB. Those bytes exactly whenever they are right, and four
            // when they would not be: a client reads the field as an
            // integer of either width.
            let size = match u16::try_from(size) {
                Ok(short) => short.to_be_bytes().to_vec(),
                Err(_) => size.to_be_bytes().to_vec(),
            };
            reply(
                tx,
                f.trans,
                vec![
                    (tag::HTXF_SIZE, size),
                    (tag::HTXF_REF, reference.to_be_bytes().to_vec()),
                ],
            );
        }

        // --- Read-only Files -----------------------------------------
        // Listing and Get Info have no access bit; the bitmap defines none
        // for them. As on mhxd they are the server-local `file_list` and
        // `file_getinfo` extras, which every account has unless its file
        // turns them off (accounts.c), so a user who may not download can
        // still browse.
        t if t == ClientHdr::FileList.as_u32() => {
            if !sess.account.file_list {
                reply_error(tx, f.trans, "You are not allowed to list files.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let large = sess.has_cap(cap::LARGE_FILES);
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            // mhxd shows a drop box's contents only to accounts that may
            // view drop boxes (files.c, check_dropbox). Asked first of the
            // path as spelled, so a folder inside one is refused whether or
            // not it exists, and again of the path it resolves to.
            if !drop_boxes && files::spells_drop_box(sess.enc, dir.as_ref().map(|c| c.data), None) {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let path = match files::resolve_dir(
                service.source.as_ref(),
                dir.as_ref().map(|chunk| chunk.data),
                large,
                sess.enc,
                drop_boxes,
            )
            .await
            {
                Ok(path) => path,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            if path.is_drop_box() && !drop_boxes {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let entries = match files::list(service.source.as_ref(), &path, large, sess.enc).await {
                Ok(entries) => entries,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let mut chunks = Vec::with_capacity(entries.len() * if large { 2 } else { 1 });
            // DataSize includes the two-byte chunk count as well as every
            // chunk header and payload.
            let mut wire_len = 2usize;
            for entry in entries {
                let payload = files::list_payload(&entry);
                wire_len = wire_len.saturating_add(4 + payload.len());
                chunks.push((files::LIST_TAG, payload));
                if large {
                    wire_len = wire_len.saturating_add(12);
                    chunks.push((tag::FILESIZE64, entry.entry.size.to_be_bytes().to_vec()));
                }
            }
            if wire_len > MAX_FRAME_DATA as usize {
                reply_error(tx, f.trans, "This folder has too many entries.");
            } else {
                reply(tx, f.trans, chunks);
            }
        }

        t if t == ClientHdr::FileGetInfo.as_u32() => {
            if !sess.account.file_getinfo {
                reply_error(tx, f.trans, "You are not allowed to get file info.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let name = f.chunks().find(|chunk| chunk.tag == tag::FILE_NAME);
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let Some(name) = name else {
                reply_error(tx, f.trans, "No file name was supplied.");
                return;
            };
            let large = sess.has_cap(cap::LARGE_FILES);
            // Get Info on a drop box, or on anything inside one, is for
            // accounts that may view drop boxes, as mhxd's rcv_file_getinfo
            // checks it: what a drop box keeps from everyone else is its
            // contents, the entries inside and their names, sizes, dates
            // and comments, and the drop box's own dates move as they
            // arrive. (Its item count is no secret: the parent's File List
            // shows it, as mhxd's hxd_scandir does.) Asked of the path as
            // spelled before anything is looked up, and of the one found.
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            let dir = dir.as_ref().map(|chunk| chunk.data);
            if !drop_boxes && files::spells_drop_box(sess.enc, dir, Some(name.data)) {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let (path, info, wire_name) = match files::resolve_entry(
                service.source.as_ref(),
                dir,
                name.data,
                large,
                sess.enc,
                drop_boxes,
            )
            .await
            {
                Ok(value) => value,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            if path.is_drop_box() && !drop_boxes {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let entry = FileEntry {
                name: info.path.name().unwrap_or_default().to_owned(),
                kind: info.kind,
                size: info.size,
                media_type: info.media_type.clone(),
                modified: info.modified,
            };
            let (inferred_type, inferred_creator) = files::type_creator(&entry);
            let type_code = info.type_code.unwrap_or(inferred_type);
            // Get Info shows a folder's creator as "n/a ", as mhxd answers
            // it; listings keep the creator they have always carried.
            let creator = if info.kind == FileKind::Folder {
                *b"n/a "
            } else {
                info.creator_code.unwrap_or(inferred_creator)
            };
            let mut chunks = vec![
                (tag::FILE_NAME, wire_name),
                (tag::FILE_TYPE, type_code.to_vec()),
                (tag::FILE_CREATOR, creator.to_vec()),
                // Field 213, the type code the Get Info window draws its
                // icon from.
                (tag::FILE_ICON, type_code.to_vec()),
                (
                    tag::FILE_SIZE,
                    (info.size.min(u32::MAX as u64) as u32)
                        .to_be_bytes()
                        .to_vec(),
                ),
            ];
            if large {
                chunks.push((tag::FILESIZE64, info.size.to_be_bytes().to_vec()));
            }
            chunks.push((tag::FILE_DATE_CREATE, files::date(info.created)));
            chunks.push((tag::FILE_DATE_MODIFY, files::date(info.modified)));
            chunks.push((
                tag::FILE_COMMENT,
                sess.enc
                    .body_capped(info.comment.as_deref().unwrap_or_default(), 255),
            ));
            reply(tx, f.trans, chunks);
        }

        t if t == ClientHdr::FileGet.as_u32() => {
            if !sess.can(bit::DOWNLOAD_FILES) {
                reply_error(tx, f.trans, "You are not allowed to download files.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let name = f.chunks().find(|chunk| chunk.tag == tag::FILE_NAME);
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let Some(name) = name else {
                reply_error(tx, f.trans, "No file name was supplied.");
                return;
            };
            let large = sess.has_cap(cap::LARGE_FILES);
            // A drop box takes uploads from anyone and gives them back only
            // to accounts that may view it, as mhxd's rcv_file_get checks.
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            let dir = dir.as_ref().map(|chunk| chunk.data);
            if !drop_boxes && files::spells_drop_box(sess.enc, dir, Some(name.data)) {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let (path, info, wire_name) = match files::resolve_file(
                service.source.as_ref(),
                dir,
                name.data,
                large,
                sess.enc,
                drop_boxes,
            )
            .await
            {
                Ok(value) => value,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            if path.is_drop_box() && !drop_boxes {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            if info.kind != FileKind::File {
                reply_error(tx, f.trans, "That path is not a file.");
                return;
            }
            let resume = f
                .chunks()
                .find(|chunk| chunk.tag == tag::RFLT)
                .map(|chunk| hxfiles_xfer::rflt::parse_compatible(chunk.data))
                .unwrap_or_default();
            let mut offset = u64::from(resume.data);
            let resource_offset = u64::from(resume.resource);
            if let Some(chunk) = f.chunks().find(|chunk| chunk.tag == tag::OFFSET64) {
                if !large || chunk.data.len() != 8 {
                    reply_error(tx, f.trans, "Malformed file resume offset.");
                    return;
                }
                offset = u64::from_be_bytes(chunk.data.try_into().expect("eight bytes"));
            }
            // Offsets at the very end are a finished download asking again;
            // they get a transfer of headers alone, as mhxd sends it.
            if offset > info.size {
                reply_error(tx, f.trans, "Resume offset is beyond the file.");
                return;
            }
            if resource_offset > info.resource_size {
                reply_error(
                    tx,
                    f.trans,
                    "Resource-fork resume offset is beyond the file.",
                );
                return;
            }
            // A resume from inside the file needs a source that can start
            // there. Refused here, the client gets a task error; issued a
            // reference, it would only see its transfer socket close.
            if offset != 0 && offset < info.size && !service.source.supports_ranges(&path) {
                reply_error(tx, f.trans, "This file cannot be resumed.");
                return;
            }
            // Hotline's own client asks for a quick preview with 2, mhxd's
            // with 1; either way it reads the data fork's bytes alone, from
            // the resume offset if one comes with it. The field alone
            // decides (Capabilities-Large-File.md, Preview or Resume): a
            // resume carries none.
            let preview = match f.chunks().find(|chunk| chunk.tag == tag::FILE_PREVIEW) {
                None => false,
                Some(chunk) => match files::wire_uint(chunk.data) {
                    Some(option) => option != 0,
                    None => {
                        reply_error(tx, f.trans, "Malformed preview option.");
                        return;
                    }
                },
            };
            let Some(serial) = ctx.core.session_serial(sess.uid) else {
                reply_error(tx, f.trans, "Session ended.");
                return;
            };
            let (type_code, creator, comment) = files::file_metadata(sess.enc, &info);
            let prepared = hxd_files::prepare_legacy(
                &service.transfers,
                service.source.clone(),
                hxd_files::LegacyTransfer {
                    principal: FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    account: sess.account.login.clone(),
                    person: ctx.core.transfer_person(sess.uid).unwrap_or_default(),
                    peer: sess.transfer_addr,
                    hope: sess.transfer_keys.clone(),
                    path,
                    offset,
                    resource_offset,
                    large,
                    preview,
                    wire_name,
                    type_code,
                    creator,
                    wire_comment: comment,
                },
            )
            .await;
            let (reference, transfer_size, queue) = match prepared {
                Ok(value) => value,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let mut chunks = vec![
                (tag::HTXF_REF, reference.to_be_bytes().to_vec()),
                (
                    tag::HTXF_SIZE,
                    (transfer_size.min(u32::MAX as u64) as u32)
                        .to_be_bytes()
                        .to_vec(),
                ),
            ];
            if large {
                chunks.push((tag::XFERSIZE64, transfer_size.to_be_bytes().to_vec()));
                chunks.push((
                    tag::FILE_SIZE,
                    (info.size.min(u32::MAX as u64) as u32)
                        .to_be_bytes()
                        .to_vec(),
                ));
                chunks.push((tag::FILESIZE64, info.size.to_be_bytes().to_vec()));
                chunks.push((tag::OFFSET64, offset.to_be_bytes().to_vec()));
            }
            // Waiting: the client opens the transfer when Download Info
            // says 0 (hxd_core::Event::TransferQueue).
            if queue != 0 {
                chunks.push((tag::QUEUE, queue.to_be_bytes().to_vec()));
            }
            reply(tx, f.trans, chunks);
        }

        t if t == ClientHdr::FileGetFolder.as_u32() => {
            if !sess.can(bit::DOWNLOAD_FOLDERS) {
                reply_error(tx, f.trans, "You are not allowed to download folders.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let Some(name) = f.chunks().find(|chunk| chunk.tag == tag::FILE_NAME) else {
                reply_error(tx, f.trans, "No folder name was supplied.");
                return;
            };
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let dir = dir.as_ref().map(|chunk| chunk.data);
            let large = sess.has_cap(cap::LARGE_FILES);
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            if !drop_boxes && files::spells_drop_box(sess.enc, dir, Some(name.data)) {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let source = service.source.as_ref();
            let found =
                files::resolve_entry(source, dir, name.data, large, sess.enc, drop_boxes).await;
            let root = match found {
                Ok((path, info, _)) if info.kind == FileKind::Folder => path,
                Ok(_) => {
                    reply_error(tx, f.trans, "That path is not a folder.");
                    return;
                }
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            if root.is_drop_box() && !drop_boxes {
                reply_error(tx, f.trans, "You are not allowed to view drop boxes.");
                return;
            }
            let walked = files::walk_folder(
                source,
                &root,
                large,
                sess.enc,
                drop_boxes,
                service.max_folder_items,
            )
            .await;
            let walked = match walked {
                Ok(Some(walked)) => walked,
                Ok(None) => {
                    reply_error(
                        tx,
                        f.trans,
                        "That folder holds too many items to download at once.",
                    );
                    return;
                }
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let mut items = Vec::with_capacity(walked.len());
            for (wire, entry) in walked {
                let file = if entry.entry.kind == FileKind::Folder {
                    None
                } else {
                    let info = match source.info(&entry.path).await {
                        Ok(info) => info,
                        Err(error) => {
                            reply_error(tx, f.trans, file_error_text(&error));
                            return;
                        }
                    };
                    let (type_code, creator, wire_comment) = files::file_metadata(sess.enc, &info);
                    Some(hxd_files::FolderFile {
                        path: entry.path,
                        wire_name: entry.name,
                        type_code,
                        creator,
                        wire_comment,
                        created: info.created.unwrap_or(0),
                        modified: info.modified.unwrap_or(0),
                        data_len: info.size,
                        resource_len: info.resource_size,
                    })
                };
                items.push(hxd_files::FolderItem { path: wire, file });
            }
            let Some(serial) = ctx.core.session_serial(sess.uid) else {
                reply_error(tx, f.trans, "Session ended.");
                return;
            };
            let count = items.len() as u64;
            let prepared = hxd_files::prepare_folder(
                &service.transfers,
                service.source.clone(),
                hxd_files::FolderTransfer {
                    principal: FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    account: sess.account.login.clone(),
                    person: ctx.core.transfer_person(sess.uid).unwrap_or_default(),
                    peer: sess.transfer_addr,
                    hope: sess.transfer_keys.clone(),
                    large,
                    items,
                },
            );
            let (reference, size, queue) = match prepared {
                Ok(value) => value,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let clamp = |value: u64| (value.min(u32::MAX as u64) as u32).to_be_bytes().to_vec();
            let mut chunks = vec![
                (tag::HTXF_REF, reference.to_be_bytes().to_vec()),
                (tag::HTXF_SIZE, clamp(size)),
                (tag::FILE_NFILES, clamp(count)),
            ];
            if large {
                chunks.push((tag::XFERSIZE64, size.to_be_bytes().to_vec()));
                chunks.push((tag::FOLDER_ITEM_COUNT64, count.to_be_bytes().to_vec()));
            }
            if queue != 0 {
                chunks.push((tag::QUEUE, queue.to_be_bytes().to_vec()));
            }
            reply(tx, f.trans, chunks);
        }

        t if t == ClientHdr::FilePutFolder.as_u32() => {
            if !sess.can(bit::UPLOAD_FOLDERS) {
                reply_error(tx, f.trans, "You are not allowed to upload folders.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let Some(source) = service.uploads.as_ref() else {
                reply_error(tx, f.trans, "This file area is read-only.");
                return;
            };
            let Some(name) = f.chunks().find(|chunk| chunk.tag == tag::FILE_NAME) else {
                reply_error(tx, f.trans, "No folder name was supplied.");
                return;
            };
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            let path = match files::resolve_upload(
                service.source.as_ref(),
                dir.as_ref().map(|chunk| chunk.data),
                name.data,
                sess.has_cap(cap::LARGE_FILES),
                sess.enc,
                drop_boxes,
            )
            .await
            {
                Ok(path) => path,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            // Where a file may be uploaded, as FilePut has it.
            if !sess.can(bit::UPLOAD_ANYWHERE)
                && !path
                    .parent()
                    .is_some_and(|folder| folder.is_upload_folder())
            {
                reply_error(tx, f.trans, "You are not allowed to upload folders here.");
                return;
            }
            // Its own name included: a folder upload named like a drop box
            // would otherwise add to one.
            let blind = !drop_boxes && path.is_drop_box();
            let resume = match f.chunks().find(|chunk| chunk.tag == tag::FILE_PREVIEW) {
                None => false,
                Some(chunk) => match files::wire_uint(chunk.data) {
                    Some(option) => option != 0,
                    None => {
                        reply_error(tx, f.trans, "Malformed upload resume option.");
                        return;
                    }
                },
            };
            // A folder that is there is added to only when the client asks
            // to resume, as mhxd has it. A blind upload never asks: it is
            // made under a free name, so it learns nothing of what is taken.
            let merge = match service.source.info(&path).await {
                Err(hxd_core::FileError::NotFound) => false,
                _ if blind => false,
                Ok(info) if info.kind == FileKind::Folder && resume => true,
                Ok(_) => {
                    reply_error(tx, f.trans, "Something already exists at that path.");
                    return;
                }
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let Some(serial) = ctx.core.session_serial(sess.uid) else {
                reply_error(tx, f.trans, "Session ended.");
                return;
            };
            let enc = sess.enc;
            let person = ctx.core.transfer_person(sess.uid).unwrap_or_default();
            let issued = service.transfers.issue_as(
                hxd_files::PreparedTransfer::FolderUpload(hxd_files::PreparedFolderUpload {
                    principal: FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    peer: sess.transfer_addr,
                    hope: sess.transfer_keys.clone(),
                    source: source.clone(),
                    owner: sess.account.login.clone(),
                    root: path,
                    blind,
                    merge,
                    sees_drop_boxes: drop_boxes,
                    comment_utf8: enc == TextEncoding::Utf8,
                    decode: Arc::new(move |name: &[u8]| enc.decode(name)),
                    max_items: service.max_folder_items,
                }),
                person,
            );
            match issued {
                Ok((reference, _)) => reply(
                    tx,
                    f.trans,
                    vec![(tag::HTXF_REF, reference.to_be_bytes().to_vec())],
                ),
                Err(error) => reply_error(tx, f.trans, file_error_text(&error)),
            }
        }

        t if t == ClientHdr::KillDownload.as_u32() => {
            let reference = f
                .chunks()
                .find(|chunk| chunk.tag == tag::HTXF_REF)
                .and_then(|chunk| files::wire_uint(chunk.data))
                .and_then(|r| u32::try_from(r).ok());
            // Answered alike whether there was one: a cancel that crosses
            // its transfer's end is no error to show.
            if let (Some(service), Some(reference), Some(serial)) = (
                ctx.files.as_ref(),
                reference,
                ctx.core.session_serial(sess.uid),
            ) {
                service.transfers.kill(
                    FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    reference,
                );
            }
            reply(tx, f.trans, vec![]);
        }
        t if t == ClientHdr::FilePut.as_u32() => {
            if !sess.can(bit::UPLOAD_FILES) {
                reply_error(tx, f.trans, "You are not allowed to upload files.");
                return;
            }
            let Some(service) = ctx.files.as_ref() else {
                reply_error(tx, f.trans, "Files are not available on this server.");
                return;
            };
            let Some(source) = service.uploads.as_ref() else {
                reply_error(tx, f.trans, "This file area is read-only.");
                return;
            };
            let Some(name) = f.chunks().find(|chunk| chunk.tag == tag::FILE_NAME) else {
                reply_error(tx, f.trans, "No file name was supplied.");
                return;
            };
            let dir = f.chunks().find(|chunk| chunk.tag == tag::DIR);
            let large = sess.has_cap(cap::LARGE_FILES);
            // A drop box itself takes uploads from anyone, as mhxd's
            // rcv_file_put does. A folder inside one does not, for an
            // account that may not view drop boxes: it is not found, as
            // though it were not there. This is a deliberate deviation;
            // mhxd's rcv_file_put never calls check_dropbox, so on mhxd
            // such an account can upload into a folder inside a drop box
            // it may not list, and learn from the answer whether that
            // folder exists. Here it cannot target what it cannot see.
            let drop_boxes = sess.can(bit::VIEW_DROP_BOXES);
            let path = match files::resolve_upload(
                service.source.as_ref(),
                dir.as_ref().map(|chunk| chunk.data),
                name.data,
                large,
                sess.enc,
                drop_boxes,
            )
            .await
            {
                Ok(path) => path,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            // mhxd lets an account without upload-anywhere upload into any
            // folder whose path names an upload folder or a drop box
            // (files.c, rcv_file_put).
            if !sess.can(bit::UPLOAD_ANYWHERE)
                && !path
                    .parent()
                    .is_some_and(|folder| folder.is_upload_folder())
            {
                reply_error(tx, f.trans, "You are not allowed to upload files here.");
                return;
            }
            // Nor may such an account learn what a drop box holds from
            // uploading into it: a name that is taken is neither refused
            // nor replaced, the upload is published under a free one, and
            // no partial is offered for resume (UploadTransfer::blind).
            // mhxd refuses a taken name, and quotes a resume the length
            // of the file there, which lists the drop box one guess at a
            // time.
            let blind = !drop_boxes && path.parent().is_some_and(|folder| folder.is_drop_box());
            // A resume needs the client to ask for one. mhxd writes an upload
            // in place, so an interrupted one is listed and a client offers
            // to resume what it sees; here a partial stays unlisted until it
            // completes, so nobody is served half a file, and a client that
            // offers resume only for a listed file starts over instead.
            //
            // mhxd reads these fields as integers of whatever width they
            // come in, and a zero option asks for no resume.
            let resume_requested = match f.chunks().find(|chunk| chunk.tag == tag::FILE_PREVIEW) {
                None => false,
                Some(chunk) => match files::wire_uint(chunk.data) {
                    Some(option) => option != 0,
                    None => {
                        reply_error(tx, f.trans, "Malformed upload resume option.");
                        return;
                    }
                },
            };
            let legacy_size = match f.chunks().find(|chunk| chunk.tag == tag::HTXF_SIZE) {
                None => None,
                Some(chunk) => match files::wire_uint(chunk.data).map(u32::try_from) {
                    Some(Ok(size)) => Some(size),
                    _ => {
                        reply_error(tx, f.trans, "Malformed upload size.");
                        return;
                    }
                },
            };
            let wide_size = match f.chunks().find(|chunk| chunk.tag == tag::XFERSIZE64) {
                None => None,
                Some(_) if !large => {
                    reply_error(tx, f.trans, "64-bit upload size was not negotiated.");
                    return;
                }
                Some(chunk) if chunk.data.len() == 8 => Some(u64::from_be_bytes(
                    chunk.data.try_into().expect("eight bytes"),
                )),
                Some(_) => {
                    reply_error(tx, f.trans, "Malformed 64-bit upload size.");
                    return;
                }
            };
            let transfer_len = match (legacy_size, wide_size) {
                (Some(legacy), Some(wide)) => {
                    if legacy != wide.min(u64::from(u32::MAX)) as u32 {
                        reply_error(tx, f.trans, "Upload sizes disagree.");
                        return;
                    }
                    Some(wide)
                }
                // XFERSIZE64 is a SHOULD. Without it the 32-bit size stands,
                // unless it is clamped and so is not the length.
                (Some(legacy), None) if !large || legacy != u32::MAX => Some(u64::from(legacy)),
                (Some(_), None) => {
                    reply_error(tx, f.trans, "Large uploads require a 64-bit size.");
                    return;
                }
                (None, Some(wide)) => Some(wide),
                // The size is optional (Hotline.md, Upload File): mhxd's own
                // client never sends it, and a Large File resume request
                // leaves it out. The handshake states it instead.
                (None, None) => None,
            };
            let Some(serial) = ctx.core.session_serial(sess.uid) else {
                reply_error(tx, f.trans, "Session ended.");
                return;
            };
            let prepared = hxd_files::prepare_upload(
                &service.transfers,
                source.clone(),
                hxd_files::UploadTransfer {
                    principal: FilePrincipal {
                        uid: sess.uid,
                        serial,
                    },
                    peer: sess.transfer_addr,
                    hope: sess.transfer_keys.clone(),
                    path,
                    owner: sess.account.login.clone(),
                    person: ctx.core.transfer_person(sess.uid).unwrap_or_default(),
                    transfer_len,
                    large,
                    resume_requested,
                    blind,
                    comment_utf8: sess.enc == TextEncoding::Utf8,
                },
            )
            .await;
            let (reference, quote) = match prepared {
                Ok(value) => value,
                Err(error) => {
                    reply_error(tx, f.trans, file_error_text(&error));
                    return;
                }
            };
            let resumed = quote.as_ref().map_or(0, |value| {
                value.data_offset.saturating_add(value.resource_offset)
            });
            let mut chunks = vec![(tag::HTXF_REF, reference.to_be_bytes().to_vec())];
            // Without a declared size there is no remainder to echo, as in
            // mhxd's reply; the client works it out from the quoted offset.
            if let Some(transfer_len) = transfer_len {
                let Some(remaining) = transfer_len.checked_sub(resumed) else {
                    reply_error(tx, f.trans, "Stored partial exceeds the upload size.");
                    return;
                };
                chunks.push((
                    tag::HTXF_SIZE,
                    (remaining.min(u64::from(u32::MAX)) as u32)
                        .to_be_bytes()
                        .to_vec(),
                ));
                if large {
                    chunks.push((tag::XFERSIZE64, remaining.to_be_bytes().to_vec()));
                }
            }
            if let Some(quote) = quote {
                if !large
                    && (quote.data_offset > u64::from(u32::MAX)
                        || quote.resource_offset > u64::from(u32::MAX))
                {
                    reply_error(tx, f.trans, "Stored partial needs Large File support.");
                    return;
                }
                let rflt = hxfiles_xfer::rflt::encode(hxfiles_xfer::rflt::Resume {
                    data: quote.data_offset.min(u64::from(u32::MAX)) as u32,
                    resource: quote.resource_offset.min(u64::from(u32::MAX)) as u32,
                });
                chunks.push((tag::RFLT, rflt.to_vec()));
                if large {
                    chunks.push((tag::OFFSET64, quote.data_offset.to_be_bytes().to_vec()));
                    if let Some(digest) = quote.digest {
                        chunks.push((tag::PARTIAL_DIGEST, digest.to_vec()));
                    }
                }
            }
            reply(tx, f.trans, chunks);
        }

        // --- Chat -----------------------------------------------------
        t if t == ClientHdr::Chat.as_u32() => match chat_send(f, sess, false) {
            Some(ChatSend { cid: 0, line }) => public_chat(tx, ctx, sess, 0, vec![line]).await,
            Some(ChatSend {
                cid,
                line: (body, style, media, re, refs),
            }) => {
                // Off the reactor, as public chat is: a line that floods
                // kicks, and a kick waits out the commits under way.
                let uid = sess.uid;
                let sent = off_reactor(&ctx.core, move |c| {
                    c.chat_private(cid, uid, body, style, media, re, &refs)
                })
                .await;
                match sent {
                    Some(Err(ChatError::ReplyScope)) => warn!(uid, cid, "reply out of scope"),
                    Some(Err(e)) => debug!(uid, cid, "private chat dropped: {e:?}"),
                    Some(Ok(())) | None => {}
                }
            }
            None => {}
        },

        t if t == ClientHdr::GetChatHistory.as_u32() => {
            // Bit 18 makes 700 one of the Structured Chat family's
            // requests, by line id, so this server refuses every 700 from
            // it in the family's reply shape. Bit 17 alone sends no request
            // of the family's: every other session is refused with the
            // text alone, as is a refusal none of the family's codes
            // describes.
            let refuse = |text: &str, code: Option<u16>| {
                let code = code.filter(|_| sess.has_cap(cap::REPLIES));
                refuse_with_reason(tx, f.trans, (text, code))
            };
            if !sess.has_cap(cap::CHAT_HISTORY) {
                reply_error(tx, f.trans, "Chat history was not negotiated.");
                return;
            }
            if !sess.can(bit::CHAT_HISTORY) {
                let text = "You are not allowed to read chat history.";
                return refuse(text, Some(structured::NOT_ALLOWED));
            }
            if !ctx.core.allow_history_request(sess.uid).unwrap_or(false) {
                return refuse("Slow down.", Some(structured::RATE_LIMITED));
            }

            let (mut channel, mut before, mut after, mut limit) = (None, None, None, None);
            let mut malformed = false;
            for chunk in f.chunks() {
                match chunk.tag {
                    tag::CHANNEL_ID if chunk.data.len() == 4 => {
                        channel = Some(u32::from_be_bytes(chunk.data.try_into().unwrap()))
                    }
                    tag::HISTORY_BEFORE if chunk.data.len() == 8 => {
                        let id = u64::from_be_bytes(chunk.data.try_into().unwrap());
                        before = (id != 0).then_some(id);
                    }
                    tag::HISTORY_AFTER if chunk.data.len() == 8 => {
                        let id = u64::from_be_bytes(chunk.data.try_into().unwrap());
                        after = (id != 0).then_some(id);
                    }
                    tag::HISTORY_LIMIT if chunk.data.len() == 2 => {
                        limit = Some(u16::from_be_bytes(chunk.data.try_into().unwrap()))
                    }
                    tag::CHANNEL_ID
                    | tag::HISTORY_BEFORE
                    | tag::HISTORY_AFTER
                    | tag::HISTORY_LIMIT => malformed = true,
                    _ => {}
                }
            }
            // To a session without bit 18 the ids are no field it knows.
            let ids = match sess.has_cap(cap::REPLIES) {
                true => replies::line_ids(f),
                false => Ok(Vec::new()),
            };
            let ids = match ids {
                Ok(ids) if !malformed && channel.is_some() => ids,
                ids => {
                    let code = ids.err().filter(|_| !malformed && channel.is_some());
                    return refuse("Malformed chat history request.", code);
                }
            };
            if channel != Some(0) {
                return refuse("No such channel.", Some(structured::NO_SUCH_TARGET));
            }
            // The capability and the log come from the same config, but
            // `ServerConfig` is public and nothing makes the two agree,
            // so answer the way the ng wire does rather than panic.
            let Some(policy) = ctx.core.history_policy() else {
                reply_error(tx, f.trans, "Chat history is not available.");
                return;
            };
            let requested = limit.filter(|n| *n != 0).map_or(50, usize::from);
            let query = hxd_core::HistoryQuery {
                channel: 0,
                before,
                after,
                limit: requested.min(policy.max_page),
            };
            let uid = sess.uid;
            let reacting = sess.has_cap(cap::REACTIONS);
            // Lines by id ignore the cursors, as the draft has it.
            let by_ids = !ids.is_empty();
            let paged = off_reactor(&ctx.core, move |c| {
                let page = match by_ids {
                    true => hxd_core::HistoryPage {
                        lines: c.history_ids(uid, 0, &ids)?,
                        has_more: false,
                    },
                    false => c.history(uid, query)?,
                };
                let ids: Vec<_> = (page.lines.iter())
                    .filter(|l| !l.flags.contains(hxd_core::LineFlags::DELETED))
                    .map(|l| l.id)
                    .collect();
                // A log that will not answer leaves the page without them
                // rather than unanswered.
                let shown = match reacting {
                    false => Default::default(),
                    true => c.line_reactions(uid, &ids).unwrap_or_else(|e| {
                        warn!(uid, "chat log would not read reactions: {e}");
                        Default::default()
                    }),
                };
                Ok::<_, ChatError>((page, shown))
            });
            match paged.await {
                Some(Ok((page, shown))) => {
                    let mut entries = Vec::with_capacity(page.lines.len());
                    let media_reader = sess.has_cap(cap::INLINE_MEDIA);
                    for line in page.lines {
                        let deleted = line.flags.contains(hxd_core::LineFlags::DELETED);
                        let nick = if deleted {
                            Vec::new()
                        } else {
                            line_name(
                                &Names::of(sess.enc, &ctx.core),
                                &line.from_nick,
                                line.home.as_ref(),
                            )
                        };
                        // A line that was only an image reads as "[image]"
                        // to a reader that cannot show one, rather than as
                        // a gap where one was (Capabilities-Chat-History).
                        let body = if deleted {
                            ""
                        } else if line.text.is_empty() && line.media.is_some() && !media_reader {
                            "[image]"
                        } else {
                            &line.text
                        };
                        let mut subfields = match &line.media {
                            Some(meta) if media_reader && !deleted => {
                                let fetchable = ctx.core.history_media_fetchable(sess.uid, &line);
                                history_media_subfields(meta, fetchable)
                            }
                            _ => Vec::new(),
                        };
                        // In the draft's order, a sub-field's type ascending.
                        if let Some(re) =
                            (line.re.as_ref()).filter(|_| sess.has_cap(cap::REPLIES) && !deleted)
                        {
                            subfields.extend(target::pack(re).map(|t| (replies::REPLY_TO, t)));
                        }
                        let reacted = shown.get(&line.id);
                        if let Some(r) = reacted {
                            subfields.push((reactions::REACTIONS, reactions::summary(&r.keys)));
                        }
                        if let Some(refs) = line
                            .emoji
                            .as_ref()
                            .filter(|_| sess.has_cap(cap::SERVER_EMOJI) && !deleted)
                        {
                            subfields.push((emoji::EMOJI_REFS, emoji::refs_field(refs)));
                        }
                        if let Some(r) = reacted.filter(|r| !r.mine.is_empty()) {
                            subfields.push((reactions::REACTIONS_MINE, reactions::mine(&r.mine)));
                        }
                        entries.push(structured::entry(
                            sess.enc,
                            &structured::Line {
                                id: line.id,
                                at: line.at,
                                flags: line.flags.bits(),
                                icon: line.icon,
                                nick: &nick,
                                text: body,
                                subfields: &subfields,
                            },
                        ));
                    }
                    let (entries, trimmed) =
                        fit_history_entries(entries, by_ids || after.is_some());
                    let mut chunks = Vec::with_capacity(entries.len() + 2);
                    chunks.push((tag::CHANNEL_ID, 0u32.to_be_bytes().to_vec()));
                    chunks.extend(entries.into_iter().map(|e| (tag::HISTORY_ENTRY, e)));
                    let has_more = page.has_more || trimmed;
                    chunks.push((tag::HISTORY_HAS_MORE, vec![u8::from(has_more)]));
                    reply(tx, f.trans, chunks);
                }
                Some(Err(e)) => {
                    warn!(uid = sess.uid, "chat history query failed: {e:?}");
                    reply_error(tx, f.trans, "Server error.");
                }
                None => reply_error(tx, f.trans, "Server error."),
            }
        }

        t if t == ClientHdr::ChatSubject.as_u32() => {
            let (mut cid, mut subject, mut password) = (0u32, None, None);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    tag::CHAT_SUBJECT => subject = Some(sess.enc.decode_chars(c.data, 255)),
                    tag::PASSWORD => password = Some(sess.enc.decode_chars(c.data, 31)),
                    _ => {}
                }
            }
            // A room's topic, under its gates; rooms have no passwords.
            if ctx.core.is_room(cid) {
                if let Some(s) = subject {
                    if let Err(e) = ctx.core.room_topic(sess.uid, cid, s) {
                        debug!(uid = sess.uid, cid, "topic refused: {e:?}");
                    }
                }
                return;
            }
            // Public-subject policy: the account file's [extra]
            // set_subject flag (default: tracks the admin bit) — the
            // reference server's config-granted privilege, done properly.
            if cid == 0 && !sess.account.set_subject {
                debug!(uid = sess.uid, "public subject refused");
                return;
            }
            if let Some(s) = subject {
                if let Err(e) = ctx.core.chat_subject(cid, sess.uid, s) {
                    debug!(uid = sess.uid, cid, "subject refused: {e:?}");
                }
            }
            if cid != 0 {
                if let Some(p) = password {
                    let _ = ctx.core.chat_password(cid, sess.uid, p);
                }
            }
            // No task reply — the reference server never acks this opcode,
            // and clients are built around that.
        }

        // --- Private chats --------------------------------------------
        t if t == ClientHdr::ChatCreate.as_u32() => {
            if !sess.can(bit::CREATE_PCHATS) {
                reply_error(tx, f.trans, "You are not allowed to create private chats.");
                return;
            }
            let Some(invitee) = f
                .chunks()
                .find(|c| c.tag == tag::UID)
                .map(|c| c.as_uint() as Uid)
            else {
                reply_error(tx, f.trans, "Invite whom?");
                return;
            };
            match ctx.core.chat_create(sess.uid, invitee) {
                Ok((cid, me)) => reply(
                    tx,
                    f.trans,
                    vec![
                        (tag::CHAT_ID, cid.to_be_bytes().to_vec()),
                        (tag::UID, me.uid.to_be_bytes().to_vec()),
                        (tag::ICON, me.icon.to_be_bytes().to_vec()),
                        (
                            tag::COLOUR,
                            wire_color(&me, ctx.cfg.mark_cleartext)
                                .to_be_bytes()
                                .to_vec(),
                        ),
                        (tag::NAME, shown_nick(&Names::of(sess.enc, &ctx.core), &me)),
                    ],
                ),
                Err(e) => reply_error(tx, f.trans, err_text(e)),
            }
        }

        t if t == ClientHdr::ChatInvite.as_u32() => {
            let (mut cid, mut target) = (0u32, 0 as Uid);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    tag::UID => target = c.as_uint() as Uid,
                    _ => {}
                }
            }
            match ctx.core.chat_invite(cid, sess.uid, target) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, err_text(e)),
            }
        }

        t if t == ClientHdr::ChatDecline.as_u32() => {
            if let Some(cid) = f
                .chunks()
                .find(|c| c.tag == tag::CHAT_ID)
                .map(|c| c.as_uint())
            {
                ctx.core.chat_decline(cid, sess.uid);
            }
            // No reply, like the reference.
        }

        t if t == ClientHdr::ChatJoin.as_u32() => {
            let (mut cid, mut password) = (0u32, String::new());
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    tag::PASSWORD => password = sess.enc.decode_chars(c.data, 31),
                    _ => {}
                }
            }
            if ctx.core.is_room(cid) {
                room_join(f, tx, ctx, sess, cid);
                return;
            }
            match ctx.core.chat_join(cid, sess.uid, &password) {
                Ok((rows, subject)) => {
                    let mut chunks: Vec<(u16, Vec<u8>)> = rows
                        .iter()
                        .map(|u| {
                            (
                                tag::USER_LIST,
                                userlist_payload(u, ctx, sess.enc, sess.nick_colors),
                            )
                        })
                        .collect();
                    chunks.push((tag::CHAT_SUBJECT, wire_subject(sess.enc, &subject)));
                    reply(tx, f.trans, chunks);
                }
                Err(e) => reply_error(tx, f.trans, err_text(e)),
            }
        }

        t if t == ClientHdr::ChatPart.as_u32() => {
            if let Some(cid) = f
                .chunks()
                .find(|c| c.tag == tag::CHAT_ID)
                .map(|c| c.as_uint())
            {
                if ctx.core.is_room(cid) {
                    let _ = ctx.core.room_part(sess.uid, cid);
                } else {
                    ctx.core.chat_part(cid, sess.uid);
                }
            }
            // No reply, like the reference.
        }

        // --- Messaging ------------------------------------------------
        t if t == ClientHdr::Msg.as_u32() => {
            let (mut to, mut body) = (0 as Uid, String::new());
            let (mut handle, mut declared) = (None, false);
            for c in f.chunks() {
                match c.tag {
                    tag::UID => to = c.as_uint() as Uid,
                    tag::BODY => body = sess.enc.decode_capped(c.data, MAX_CHAT_INPUT),
                    tag::CHAT_MEDIA_ID => handle = media::parse_handle(c.data),
                    tag::CHAT_MEDIA_TYPE => declared = true,
                    _ => {}
                }
            }
            // A message to the system account is a command line, not a
            // private message, and `/block` or `/stop` needs no right to
            // message anyone (`docs/system-account.md` §3). The commands
            // that do reach a person, `/msg`, check the bit themselves.
            if !sess.can(bit::SEND_MSGS) && ctx.core.system_uid() != Some(to) {
                reply_error(tx, f.trans, "You are not allowed to send private messages.");
                return;
            }
            // Same rule as chat: dropped outright from a sender that did
            // not negotiate the bit. This transaction *does* have a task
            // reply, so an unpaired field is refused rather than
            // silently dropped.
            let media = match (handle, declared) {
                _ if !sess.has_cap(cap::INLINE_MEDIA) => None,
                (Some(_), false) | (None, true) => {
                    reply_error(tx, f.trans, "Media rejected");
                    return;
                }
                (handle, _) => handle,
            };
            // A message with an image may have no text at all: the image
            // is the message. Without one the old rule stands.
            if to == 0 || (body.is_empty() && media.is_none()) {
                reply_error(tx, f.trans, "Empty message or no recipient.");
                return;
            }
            // A user of another server: answered when that server answers,
            // on a task of its own, since a reply carries its task ID.
            if let Some(answer) = ctx
                .core
                .peer_msg(sess.uid, to, &body, media.is_some(), None)
            {
                let (tx, trans) = (tx.clone(), f.trans);
                tokio::spawn(async move {
                    match peer_answer(answer).await {
                        Ok(()) => reply(&tx, trans, vec![]),
                        Err(why) => reply_error(&tx, trans, why.text()),
                    }
                });
                return;
            }
            // No guid: the legacy wire has no way to carry one, so every
            // send from it is its own message and a retry is a resend.
            let (from, serial) = (sess.uid, sess.serial);
            let refs = emoji::refs_in(f, sess.has_cap(cap::SERVER_EMOJI));
            let re = match (sess.has_cap(cap::REPLIES))
                .then(|| replies::reply_to(f, sess.reply_targets, replies::Said::Pm))
            {
                Some(Ok(re)) => re,
                Some(Err(why)) => {
                    debug!(uid = sess.uid, "reply dropped: {why}");
                    None
                }
                None => None,
            };
            let sent = off_reactor(&ctx.core, move |c| {
                c.msg_signed(from, serial, to, body, None, media, None, re, &refs)
            });
            match sent.await {
                Some(Ok(MsgOutcome::Delivered(Some(r)) | MsgOutcome::Queued(r)))
                    if sess.has_cap(cap::REACTIONS) || sess.has_cap(cap::REPLIES) =>
                {
                    reply(
                        tx,
                        f.trans,
                        vec![(reactions::DATA_PM_ID, reactions::pm_id(&r))],
                    );
                }
                Some(Ok(_)) => reply(tx, f.trans, vec![]),
                Some(Err(e)) => reply_error(tx, f.trans, err_text(e)),
                None => reply_error(tx, f.trans, "Server error."),
            }
        }

        t if t == ClientHdr::MsgBroadcast.as_u32() => {
            if !sess.can(bit::CAN_BROADCAST) {
                reply_error(tx, f.trans, "You are not allowed to broadcast.");
                return;
            }
            let body = f
                .chunks()
                .find(|c| c.tag == tag::BODY)
                .map(|c| sess.enc.decode_capped(c.data, MAX_CHAT_INPUT))
                .unwrap_or_default();
            if body.is_empty() {
                reply_error(tx, f.trans, "Empty broadcast.");
                return;
            }
            let _ = ctx.core.broadcast(sess.uid, body);
            // The reference server never acks a broadcast, leaving the
            // sender's task dangling; we ack, which clients accept.
            reply(tx, f.trans, vec![]);
        }

        // --- User info & moderation -----------------------------------
        t if t == ClientHdr::UserGetInfo.as_u32() => {
            let target = f
                .chunks()
                .find(|c| c.tag == tag::UID)
                .map(|c| c.as_uint() as Uid)
                .unwrap_or(0);
            // Self-info is always allowed (the reference server's
            // options.self_info default); other users need the bit.
            if target != ctx.core.row_uid(sess.uid) && !sess.can(bit::GET_USER_INFO) {
                reply_error(tx, f.trans, "You are not allowed to get user information.");
                return;
            }
            // A user of another server: a line naming its server, then
            // what that server tells, or the line alone if it does not.
            if let Some(info) = ctx.core.peer_user_info(target) {
                let (tx, trans, enc) = (tx.clone(), f.trans, sess.enc);
                let pronouns = ctx.core.pronouns_enabled();
                let name = Names::of(enc, &ctx.core).nick(&info.nick, None);
                tokio::spawn(async move {
                    let mut text = format!("  server: {}\r", info.home);
                    if let Ok(more) = peer_answer(info.answer).await {
                        // As a local user's: left out where they would
                        // be shown as `?`, and on a server showing none.
                        for line in more.split_inclusive('\r') {
                            if !line
                                .strip_prefix("pronouns: ")
                                .is_some_and(|p| !pronouns || !enc.keeps(p.trim_end_matches('\r')))
                            {
                                text.push_str(line);
                            }
                        }
                    }
                    reply(
                        &tx,
                        trans,
                        vec![(tag::BODY, enc.body(&text)), (tag::NAME, name)],
                    );
                });
                return;
            }
            let Some(d) = ctx.core.user_details(target) else {
                reply_error(tx, f.trans, "That user is not connected.");
                return;
            };
            let secs = d.connected_at.elapsed().as_secs();
            // The one place a period client sees a role (`docs/roles.md`
            // §6.2).
            let roles = match ctx.core.role_titles(&d.roles)[..] {
                [] => String::new(),
                ref titles => format!("   roles: {}\r", titles.join(", ")),
            };
            // A login and an address are shown to the user and to a
            // moderator alone, where mhxd shows them to anyone with the
            // bit: the bootstrap guest holds it, and an address locates a
            // person while a login is half of a password guess.
            let full = target == ctx.core.row_uid(sess.uid) || sess.can(bit::DISCONNECT_USERS);
            // Left out where this connection would show them as `?`: a
            // misspelled pronoun misstates its user.
            let pronouns = match d.pronouns {
                Some(p) if sess.enc.keeps(&p) => format!("pronouns: {p}\r"),
                _ => String::new(),
            };
            let names = Names::of(sess.enc, &ctx.core);
            let info = format!(
                "    name: {}\r{pronouns}   login: {}\r{roles} address: {}\r  online: {}h {}m {}s\r",
                sess.enc.decode(&shown_nick(&names, &d.info)),
                if full { d.login.as_str() } else { "-" },
                d.addr
                    .filter(|_| full)
                    .map_or_else(|| "-".into(), |a| a.to_string()),
                secs / 3600,
                (secs % 3600) / 60,
                secs % 60,
            );
            reply(
                tx,
                f.trans,
                vec![
                    (tag::BODY, sess.enc.body(&info)),
                    (tag::NAME, shown_nick(&names, &d.info)),
                ],
            );
        }

        t if t == ClientHdr::UserKick.as_u32() => {
            if !sess.can(bit::DISCONNECT_USERS) {
                reply_error(tx, f.trans, "You are not allowed to disconnect users.");
                return;
            }
            let (mut target, mut ban) = (0 as Uid, false);
            for c in f.chunks() {
                match c.tag {
                    tag::UID => target = c.as_uint() as Uid,
                    tag::BAN => ban = c.as_uint() != 0,
                    _ => {}
                }
            }
            // A session no list shows is left to the kick, which answers
            // it as a uid nobody holds.
            if ctx.core.user_details(target).is_some()
                && ctx
                    .core
                    .access_of(target)
                    .is_some_and(|a| a.has(bit::CANT_BE_DISCONNECTED))
            {
                reply_error(tx, f.trans, "That user cannot be disconnected.");
                return;
            }
            // Every device of a person is kicked together, this one too.
            if ctx.core.kicks_own_row(sess.uid, target) {
                reply_error(tx, f.trans, "You cannot disconnect yourself.");
                return;
            }
            let ban_for = ban.then_some(ctx.cfg.ban_time);
            // A user of another server: hidden here at once, then purged
            // here if `kick_purges` asks, by the key taken before the kick,
            // as their server's answer may take them away; the kick or ban
            // is asked of their server, whose answer the reply waits for,
            // on a task of its own.
            let ghost = ctx.core.ghost_ref(target);
            // A ban time of zero is a kick, here as for a local user.
            let ghost_ban =
                (ban && !ctx.cfg.ban_time.is_zero()).then(|| hxd_core::server_link::GhostBan {
                    for_: Some(ctx.cfg.ban_time),
                    reason: "banned by a moderator".into(),
                });
            let banning = ghost_ban.is_some();
            if let Some(kick) = ctx.core.ghost_kick(sess.uid, target, ghost_ban) {
                let window = ctx.core.moderation_policy().kick_purges;
                if let Some(ghost) = ghost.filter(|_| !window.is_zero()) {
                    if ctx.core.is_moderator(sess.uid) {
                        let by = hxd_core::Actor::Session(sess.uid);
                        let why = if ban { "banned" } else { "kicked" };
                        let core = ctx.core.clone();
                        let purged =
                            tokio::task::spawn_blocking(instrument::blocking("purge", move || {
                                core.purge_ghost(by, &ghost, window, why)
                            }))
                            .await;
                        if let Ok(Err(e)) = purged {
                            debug!(target, "kick purge skipped: {e:?}");
                        }
                    }
                }
                let (tx, trans) = (tx.clone(), f.trans);
                tokio::spawn(async move {
                    match peer_answer(kick.answer).await {
                        Ok(()) => reply(&tx, trans, vec![]),
                        Err(why) => {
                            // A kick reaches no further than here when its server
                            // did not take it; a ban was then not placed.
                            let done = if banning {
                                "hidden here, but not banned"
                            } else {
                                "hidden here only"
                            };
                            let text = format!("{} is {done}: {}", kick.nick, why.text());
                            reply_error(&tx, trans, &text);
                        }
                    }
                });
                return;
            }
            // `[moderation] kick_purges` makes a kick take the target's
            // recent output with it, as the ng `kick { purge }` does —
            // and only for a kicker who may purge, since that is the
            // question the ng request asks too (moderation.md §6). Off
            // by default: a kick over this wire has meant one thing for
            // twenty-five years. Asked before the kick, while the target's
            // session still says who they are, and made after its first
            // step, so a person's other devices say nothing between the
            // two. A purge it may not make is skipped, and one that fails
            // said in the log, and the kick made all the same.
            let window = ctx.core.moderation_policy().kick_purges;
            let purges = !window.is_zero() && ctx.core.is_moderator(sess.uid);
            let by = hxd_core::Actor::Session(sess.uid);
            let why = if ban { "banned" } else { "kicked" };
            let kick_ban = ban_for.map(|for_| hxd_core::KickBan {
                by,
                for_,
                reason: "banned by a moderator".into(),
            });
            // A purge and a ban are store writes: off the reactor.
            let kicked = off_reactor(&ctx.core, move |c| {
                let check = purges
                    .then(|| c.purge_check(by, &hxd_core::PersonRef::Uid(target), why))
                    .and_then(|checked| {
                        checked
                            .map_err(|e| debug!(target, "kick purge skipped: {e:?}"))
                            .ok()
                    });
                c.kick_purging(target, kick_ban, check.map(|check| (check, window)))
                    .0
            })
            .await
            .unwrap_or(Err(ChatError::ServerError));
            match kicked {
                Ok(hxd_core::Kicked { nick, banned }) => {
                    reply(tx, f.trans, vec![]);
                    // The public-chat announcement, in the reference
                    // server's wording (each frontend adds its own framing
                    // — this edge renders it as `\r<text>`). "Banned"
                    // only when a ban was placed: a guest on an address
                    // `[limits] exempt` holds to nothing is only kicked
                    // (`Core::kick_ban_targets`), where mhxd bans the
                    // address and says so.
                    let by = ctx.core.user(sess.uid).map(|u| u.nick).unwrap_or_default();
                    let verb = if banned { "banned" } else { "kicked" };
                    ctx.core
                        .chat_notice(0, sess.uid, format!("{nick} has been {verb} by {by}"));
                }
                Err(e) => reply_error(tx, f.trans, err_text(e)),
            }
        }

        // --- Voice (fogWraith Capabilities-Voice.md) ------------------
        //
        // A client that didn't negotiate CAPABILITY_VOICE never sends
        // these, and never receives one: the gate is the first line of
        // every arm, and a task error is a base-protocol reply rather
        // than a voice transaction, so answering one doesn't break that
        // rule.
        // --- Inline media (docs/inline-media.md §7.2, §7.3) ----------
        t if t == media::trans::UPLOAD_MEDIA => {
            if !sess.has_cap(cap::INLINE_MEDIA) {
                reply_error(tx, f.trans, "Inline media was not negotiated.");
                return;
            }
            let (mut payload, mut declared, mut token) = (Vec::new(), None, None);
            let (mut index, mut count, mut last) = (0u16, None, false);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_MEDIA_PAYLOAD => payload = c.data.to_vec(),
                    tag::CHAT_MEDIA_DECLARED_TYPE => {
                        declared = Some(String::from_utf8_lossy(c.data).into_owned())
                    }
                    tag::CHAT_MEDIA_UPLOAD_TOKEN => token = media::parse_handle(c.data),
                    tag::CHAT_MEDIA_PART_INDEX => index = media::uint(c.data) as u16,
                    tag::CHAT_MEDIA_PART_COUNT => count = Some(media::uint(c.data) as u16),
                    tag::CHAT_MEDIA_PART_FINAL => last = media::flag(c.data),
                    _ => {}
                }
            }
            let uid = sess.uid;
            // The pipeline decodes and re-encodes an image, so it runs on
            // a blocking thread — and the awaiting side gives up before
            // the client does. A decode that outlives the budget is
            // abandoned to finish on its thread while its sender is told
            // to try again: a Rust decoder cannot be killed from
            // outside, and the dimension and allocation caps are what
            // bound the work in the first place.
            let budget = ctx
                .core
                .media_config()
                .map(|c| c.codec.permit_wait * 2)
                .unwrap_or(Duration::from_secs(4));
            let outcome = tokio::time::timeout(
                budget,
                off_reactor(&ctx.core, move |c| {
                    c.media_upload_part(
                        uid,
                        hxd_core::media::UploadPart {
                            payload: &payload,
                            declared: declared.as_deref(),
                            token,
                            index,
                            count,
                            last,
                        },
                    )
                }),
            )
            .await;
            match outcome {
                Ok(Some(Ok(hxd_core::media::UploadOutcome::Done(reference)))) => {
                    reply(tx, f.trans, media::upload_reply_chunks(&reference))
                }
                // An intermediate reply carries the token and nothing
                // else. Echoing it on every part (rather than only the
                // first) is what the spec calls safe and what GtkHx
                // tolerates.
                Ok(Some(Ok(hxd_core::media::UploadOutcome::Token(token)))) => reply(
                    tx,
                    f.trans,
                    vec![(tag::CHAT_MEDIA_UPLOAD_TOKEN, token.to_vec())],
                ),
                Ok(Some(Err(reject))) => {
                    debug!(target: "media", uid, code = reject.code(), "upload refused");
                    reply_error_with(tx, f.trans, reject.text(), media::error_chunks(reject))
                }
                Ok(None) | Err(_) => {
                    let busy = hxd_core::media::MediaReject::Busy;
                    reply_error_with(tx, f.trans, busy.text(), media::error_chunks(busy))
                }
            }
        }

        t if t == media::trans::DOWNLOAD_MEDIA => {
            if !sess.has_cap(cap::INLINE_MEDIA) {
                reply_error(tx, f.trans, "Inline media was not negotiated.");
                return;
            }
            let (mut handle, mut index) = (None, 0u16);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_MEDIA_ID => handle = media::parse_handle(c.data),
                    tag::CHAT_MEDIA_PART_INDEX => index = media::uint(c.data) as u16,
                    _ => {}
                }
            }
            let per_minute = ctx
                .core
                .media_config()
                .map(|c| c.download_per_minute)
                .unwrap_or(0);
            if !sess.allow_download(per_minute, handle, index) {
                let slow = hxd_core::media::MediaReject::RateLimited;
                reply_error_with(tx, f.trans, slow.text(), media::error_chunks(slow));
                return;
            }
            // Authorization is re-checked on every part, because a set
            // can only shrink: a session kicked between parts is exactly
            // the one that should stop receiving.
            let fetched = handle.and_then(|h| ctx.core.media_fetch(sess.uid, &h));
            match fetched.and_then(|f2| {
                media::download_chunks(&f2.bytes, f2.mime.mime(), index).map(|(c, _)| c)
            }) {
                Some(chunks) => reply(tx, f.trans, chunks),
                // "Not found", "expired", "revoked", "not yours" and "a
                // part past the end" are one answer, so none of them can
                // be told from the others.
                None => {
                    let no = hxd_core::media::MediaReject::NotAuthorized;
                    reply_error_with(tx, f.trans, "Media not found", media::error_chunks(no))
                }
            }
        }

        t if t == ClientHdr::VoiceJoin.as_u32() => {
            if !sess.has_cap(cap::VOICE) {
                reply_error(tx, f.trans, "Voice chat is not available on this server.");
                return;
            }
            // The privilege check lives here, with its wording, and says
            // only that the user may join voice *somewhere*. Which room
            // is the domain's membership check.
            if !sess.can(bit::VOICE_CHAT) {
                reply_error(tx, f.trans, "You are not allowed to join voice chat.");
                return;
            }
            // A transport we don't offer is refused before the domain
            // sees the join, so no room state changes, and never
            // substituted: a client asking for plain RTP has no DTLS
            // stack to fall back to. This server offers DTLS-SRTP only,
            // so any other value — plain RTP or one not yet defined —
            // gets the same answer.
            let transport = f
                .chunks()
                .find(|c| c.tag == voice::TAG_VOICE_TRANSPORT)
                .map_or(voice::TRANSPORT_DTLS_SRTP, |c| c.as_uint());
            if transport != voice::TRANSPORT_DTLS_SRTP {
                reply_error(
                    tx,
                    f.trans,
                    "This server does not offer that voice transport. It needs DTLS-SRTP.",
                );
                return;
            }
            let cid = voice_cid(f);
            match ctx.core.voice_join(sess.uid, cid) {
                Ok(join) => reply(
                    tx,
                    f.trans,
                    vec![
                        voice::chat_id(cid),
                        (tag::VOICE_SDP, join.sdp.into_bytes()),
                        (tag::VOICE_CODEC, join.codec.as_bytes().to_vec()),
                        (
                            tag::VOICE_PARTICIPANTS,
                            voice::participants_payload(&join.participants),
                        ),
                    ],
                ),
                Err(e) => reply_error(tx, f.trans, &voice::err_text(e)),
            }
        }

        t if t == ClientHdr::VoiceLeave.as_u32() => {
            if !sess.has_cap(cap::VOICE) {
                reply_error(tx, f.trans, "Voice chat is not available on this server.");
                return;
            }
            match ctx.core.voice_leave(sess.uid, voice_cid(f)) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &voice::err_text(e)),
            }
        }

        t if t == ClientHdr::VoiceSdpAnswer.as_u32() => {
            if !sess.has_cap(cap::VOICE) {
                reply_error(tx, f.trans, "Voice chat is not available on this server.");
                return;
            }
            let (mut cid, mut sdp) = (0u32, Ok(String::new()));
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    // SDP is UTF-8 by the spec and never Mac Roman: it is
                    // a media-plane blob that happens to travel on this
                    // wire, not text anyone reads. So it is validated
                    // rather than converted: a lossy decode would put
                    // U+FFFD into a fingerprint or an ICE password and
                    // hand the media layer an answer that is subtly not
                    // the one the client sent. A client that can't send
                    // us UTF-8 gets told its answer was rejected, which
                    // is what happened.
                    tag::VOICE_SDP => sdp = std::str::from_utf8(c.data).map(str::to_string),
                    _ => {}
                }
            }
            let Ok(sdp) = sdp else {
                debug!(uid = sess.uid, cid, "voice answer is not valid UTF-8");
                reply_error(tx, f.trans, &voice::err_text(VoiceError::BadAnswer));
                return;
            };
            match ctx.core.voice_answer(sess.uid, cid, sdp) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &voice::err_text(e)),
            }
        }

        t if t == ClientHdr::VoiceIce.as_u32() => {
            // A notification in both directions: no reply exists, so a
            // candidate we can't use is dropped rather than answered.
            if !sess.has_cap(cap::VOICE) {
                return;
            }
            let (mut cid, mut candidate) = (0u32, None);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    tag::VOICE_ICE => candidate = voice::parse_ice(c.data),
                    _ => {}
                }
            }
            match candidate {
                // The refusal is discarded, not ignored: this
                // transaction has no reply to put it in. A candidate for
                // a room the user isn't in is dropped, which is what the
                // domain did with it anyway.
                Some(c) => {
                    if let Err(e) = ctx.core.voice_ice(sess.uid, cid, c) {
                        debug!(uid = sess.uid, cid, "ICE candidate dropped: {e:?}");
                    }
                }
                None => debug!(uid = sess.uid, cid, "unparseable ICE candidate dropped"),
            }
        }

        t if t == ClientHdr::VoiceMute.as_u32() => {
            if !sess.has_cap(cap::VOICE) {
                reply_error(tx, f.trans, "Voice chat is not available on this server.");
                return;
            }
            let (mut cid, mut muted) = (0u32, false);
            for c in f.chunks() {
                match c.tag {
                    tag::CHAT_ID => cid = c.as_uint(),
                    tag::VOICE_MUTED => muted = c.as_uint() != 0,
                    _ => {}
                }
            }
            match ctx.core.voice_mute(sess.uid, cid, muted) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &voice::err_text(e)),
            }
        }

        // --- Video (docs/capabilities-video.md) -----------------------
        //
        // Video is layered on voice, so every transaction here needs both
        // capabilities and a voice session; the domain enforces the
        // second, this frontend the first. SDP and ICE are not repeated:
        // a video renegotiation is a 602/603 on the same peer connection,
        // handled above without knowing video exists.
        t if t == ClientHdr::VideoStart.as_u32() => {
            if !sess.has_cap(cap::VIDEO) {
                reply_error(tx, f.trans, "Video is not available on this server.");
                return;
            }
            let cid = voice_cid(f);
            let Some(kind) = video_kind(f) else {
                // Kind 0 is deliberately invalid and a reserved kind is a
                // later revision's, so neither is guessed at.
                reply_error(tx, f.trans, "That is not a video stream kind.");
                return;
            };
            // Camera and screen are separate trust decisions and neither
            // bit implies the other: an operator may reasonably let
            // someone show their face and not their desktop.
            let allowed = match kind {
                VideoKind::Camera => sess.can(bit::VIDEO_CHAT),
                VideoKind::Screen => sess.can(bit::SCREEN_SHARE),
            };
            if !allowed {
                reply_error(
                    tx,
                    f.trans,
                    match kind {
                        VideoKind::Camera => "You are not allowed to share video.",
                        VideoKind::Screen => "You are not allowed to share your screen.",
                    },
                );
                return;
            }
            match ctx.core.video_start(sess.uid, cid, kind) {
                // No SDP here, deliberately: a renegotiation may already
                // be outstanding toward this peer, and the offer follows
                // as a 602 when serialisation allows. A client must not
                // wait for it to consider the start to have succeeded.
                Ok(codec) => reply(
                    tx,
                    f.trans,
                    vec![
                        video::chat_id(cid),
                        video::kind_chunk(kind),
                        (tag::VIDEO_CODEC, codec.as_bytes().to_vec()),
                    ],
                ),
                Err(e) => reply_error(tx, f.trans, &video::err_text(e)),
            }
        }

        t if t == ClientHdr::VideoStop.as_u32() => {
            if !sess.has_cap(cap::VIDEO) {
                reply_error(tx, f.trans, "Video is not available on this server.");
                return;
            }
            // The kind is optional here and only here: omitting it stops
            // everything this client is publishing in the room.
            let kind = f
                .chunks()
                .find(|c| c.tag == tag::VIDEO_KIND)
                .map(|c| VideoKind::from_wire(u16::try_from(c.as_uint()).ok()?));
            let kind = match kind {
                Some(None) => {
                    reply_error(tx, f.trans, "That is not a video stream kind.");
                    return;
                }
                Some(Some(k)) => Some(k),
                None => None,
            };
            match ctx.core.video_stop(sess.uid, voice_cid(f), kind) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &video::err_text(e)),
            }
        }

        t if t == ClientHdr::VideoState.as_u32() => {
            if !sess.has_cap(cap::VIDEO) {
                reply_error(tx, f.trans, "Video is not available on this server.");
                return;
            }
            let Some(kind) = video_kind(f) else {
                reply_error(tx, f.trans, "That is not a video stream kind.");
                return;
            };
            let paused = f
                .chunks()
                .find(|c| c.tag == tag::VIDEO_PAUSED)
                .is_some_and(|c| c.as_uint() != 0);
            match ctx.core.video_state(sess.uid, voice_cid(f), kind, paused) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &video::err_text(e)),
            }
        }

        t if t == ClientHdr::VideoSubscribe.as_u32() => {
            if !sess.has_cap(cap::VIDEO) {
                reply_error(tx, f.trans, "Video is not available on this server.");
                return;
            }
            // No privilege check: receiving video needs nothing beyond
            // being in the room. The bits govern publishing.
            //
            // An absent field is an empty set, which is how a client
            // turns everything off in one request — and the state it
            // started in.
            let streams = f
                .chunks()
                .find(|c| c.tag == tag::VIDEO_SUBSCRIPTIONS)
                .map(|c| video::parse_subscriptions(c.data))
                .unwrap_or_default();
            match ctx.core.video_subscribe(sess.uid, voice_cid(f), &streams) {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(e) => reply_error(tx, f.trans, &video::err_text(e)),
            }
        }

        // File management. Each needs its own access bit, so there is no
        // one gate here; the replies carry nothing, as mhxd's do.
        t if file_manage::handles(t) => {
            let who = file_manage::Asker {
                account: &sess.account,
                enc: sess.enc,
                large: sess.has_cap(cap::LARGE_FILES),
                core: &ctx.core,
                uid: sess.uid,
            };
            let fields: Vec<_> = f.chunks().map(|c| (c.tag, c.data)).collect();
            match file_manage::transaction(ctx.files.as_deref(), who, t, &fields).await {
                Ok(()) => reply(tx, f.trans, vec![]),
                Err(file_manage::Refusal::Text(msg)) => reply_error(tx, f.trans, msg),
                Err(file_manage::Refusal::File(error)) => {
                    reply_error(tx, f.trans, file_error_text(&error))
                }
            }
        }

        t if accounts::handles(t) => {
            let fields: Vec<_> = f.chunks().map(|c| (c.tag, c.data.to_vec())).collect();
            let (uid, enc, tier) = (sess.uid, sess.enc, sess.editor_tier);
            let mut opened = std::mem::take(&mut sess.opened);
            // The account store is file I/O.
            let done = off_reactor(&ctx.core, move |c| {
                let done = accounts::transaction(c, uid, enc, tier, t, &fields, &mut opened);
                (done, opened)
            })
            .await
            .map(|(done, opened)| {
                sess.opened = opened;
                done
            });
            match done {
                Some(Ok(chunks)) => reply(tx, f.trans, chunks),
                Some(Err(msg)) => reply_error(tx, f.trans, &msg),
                None => reply_error(tx, f.trans, "The server could not reach its accounts."),
            }
        }

        // News, both eras of it (`docs/news.md` §12). The domain decides
        // who may do what; every answer is store I/O, so it happens off
        // the reactor.
        t if news::handles(t) => {
            let who = news::Asker {
                uid: sess.uid,
                enc: sess.enc,
            };
            let fields = f.chunks().map(|c| (c.tag, c.data.to_vec())).collect();
            match news::transaction(&ctx.core, &ctx.cfg.news, who, t, fields).await {
                Ok(chunks) => reply(tx, f.trans, chunks),
                Err(msg) => reply_error(tx, f.trans, msg),
            }
        }

        t if t == ClientHdr::Login.as_u32() => {
            reply_error(tx, f.trans, "Already logged in.");
        }

        // --- GIF Icons (`docs/avatars.md` §3) --------------------------
        // Without `[avatars]` these fall through to the unknown-transaction
        // error below, which is how a probing client learns the server has
        // no support.
        gif_icons::GET_LIST if ctx.core.avatar_policy().is_some() => {
            sess.gif_icons = true;
            // A request of a few bytes whose reply can reach a megabyte.
            // GtkHx asks once, as its probe right after login, which is
            // always inside the allowance: an error there would read as
            // a server without the extension. A client asking in a loop
            // is told to slow down.
            if !sess.take_icon_list() {
                reply_error(
                    tx,
                    f.trans,
                    hxd_core::media::MediaReject::RateLimited.text(),
                );
                return;
            }
            let (entries, left_out) = icon_list(&ctx.core.avatars());
            reply(tx, f.trans, entries);
            // What did not fit is announced as changed, which is what makes
            // a GIF-icon client fetch a user's icon on its own.
            for uid in left_out {
                push(
                    tx,
                    hdr::ICON_CHANGE,
                    vec![(tag::UID, uid.to_be_bytes().to_vec())],
                );
            }
        }

        gif_icons::GET if ctx.core.avatar_policy().is_some() => {
            sess.gif_icons = true;
            let Some(uid) = f
                .chunks()
                .find(|c| c.tag == tag::UID)
                .and_then(|c| u16::try_from(c.as_uint()).ok())
                .filter(|uid| ctx.core.user_details(*uid).is_some())
            else {
                reply_error(tx, f.trans, "No such user.");
                return;
            };
            let gif = ctx
                .core
                .avatar_of(uid)
                .and_then(|a| a.legacy_gif)
                .map(|g| g.to_vec())
                .unwrap_or_default();
            reply(
                tx,
                f.trans,
                vec![(tag::ICON_GIF, gif), (tag::UID, uid.to_be_bytes().to_vec())],
            );
        }

        gif_icons::SET if ctx.core.avatar_policy().is_some() => {
            sess.gif_icons = true;
            let gif = f
                .chunks()
                .find(|c| c.tag == tag::ICON_GIF)
                .map(|c| c.data.to_vec())
                .unwrap_or_default();
            // The extension's own rule, and the first thing this server
            // checks: anything else is refused before it reaches the codec.
            if !gif.is_empty() && !hxproto::gif_icons::is_gif(&gif) {
                reply_error(tx, f.trans, "An icon must be a GIF.");
                return;
            }
            let uid = sess.uid;
            let outcome = off_reactor(&ctx.core, move |c| {
                if gif.is_empty() {
                    c.clear_avatar(uid).map(|_| ())
                } else {
                    c.set_avatar(uid, &gif).map(|_| ())
                }
            })
            .await;
            match outcome {
                Some(Ok(())) => reply(tx, f.trans, vec![]),
                // `[extra] set_avatar`, for a login that looked like
                // GtkHx 1.4.0 or older: answered as the success a set
                // gets, and not applied — the core refused it before any
                // decode or turn, so nothing is stored or announced. A
                // deliberate stopgap for GtkHx 1.2 through 1.4.0, which
                // re-send the saved icon after every login untasked, so
                // a task error here is a toast at each one for every
                // guest. GtkHx after 1.4.0 sends it under a task of its
                // own and only logs a refusal. Every other client is
                // refused, and the ng wire answers `access_denied`.
                Some(Err(hxd_core::media::MediaReject::NotAuthorized))
                    if sess.quiet_icon_refusal =>
                {
                    debug!(uid, "set icon not allowed; answered as done, not applied");
                    reply(tx, f.trans, vec![])
                }
                // The core's text for this is "Media rejected", which is
                // shared with every media refusal and says nothing about
                // why; the icon has words of its own.
                Some(Err(hxd_core::media::MediaReject::NotAuthorized)) => {
                    reply_error(tx, f.trans, SET_ICON_REFUSED)
                }
                Some(Err(e)) => reply_error(tx, f.trans, e.text()),
                None => reply_error(tx, f.trans, hxd_core::media::MediaReject::Busy.text()),
            }
        }

        // The friend family, for a session that negotiated bit 6; any
        // other is answered below, as before the family existed.
        t if speaks_friends(sess, t) => {
            if t == ClientHdr::ImSend.as_u32() && !sess.can(bit::SEND_MSGS) {
                reply_error(tx, f.trans, "You are not allowed to send private messages.");
                return;
            }
            // As negotiated, though an unlink clears the domain's flag
            // after: what such a session sends then is refused by the
            // domain's gate, and the fingerprints it is shown are ones
            // this server shows anyone (hxd-ng has no hidden links).
            let friendships = sess.has_cap(cap::FRIENDSHIPS);
            let replies = (sess.has_cap(cap::REPLIES))
                .then_some((sess.reply_targets, sess.account.login.as_str()));
            let emoji = sess.has_cap(cap::SERVER_EMOJI);
            let op = match friends::parse(f, sess.enc, friendships, emoji, replies) {
                Ok(op) => op,
                Err(text) => {
                    if friends::answers(t) {
                        reply_error(tx, f.trans, text);
                    }
                    return;
                }
            };
            let (uid, enc) = (sess.uid, sess.enc);
            match off_reactor(&ctx.core, move |c| {
                friends::act(c, uid, enc, friendships, op)
            })
            .await
            {
                Some(friends::Answer::Reply { chunks, then }) => {
                    reply(tx, f.trans, chunks);
                    for (ty, chunks) in then {
                        notify(tx, ty, chunks);
                    }
                }
                Some(friends::Answer::Refused { text, reason }) => {
                    reply_error_with(tx, f.trans, text, friends::Answer::reason_chunks(reason))
                }
                Some(friends::Answer::Silent) => {}
                None if friends::answers(t) => reply_error(tx, f.trans, "Server error."),
                None => {}
            }
        }

        t if t == ClientHdr::GetDeviceChallenge.as_u32() && sess.has_cap(cap::DEVICE_PROOF) => {
            sess.device_challenge = None;
            let prover = ctx
                .device_proof
                .as_ref()
                .expect("bit 14 is confirmed with one");
            let mut challenge = [0u8; 32];
            getrandom::getrandom(&mut challenge).expect("the OS CSPRNG");
            let asked = device::host(f).zip(sess.arrival.port);
            if asked.is_some() && ctx.core.device_proof_spend(sess.uid).is_err() {
                reply_error(tx, f.trans, device::TOO_MANY);
                return;
            }
            let signed = asked.and_then(|(host, port)| {
                let signed = prover.challenge(&challenge, &host, port)?;
                Some((signed, host))
            });
            match signed {
                Some((signed, host)) => {
                    sess.device_challenge = Some(device::held(challenge, host));
                    reply(tx, f.trans, vec![(tag::SERVER_CHALLENGE, signed)]);
                }
                None => reply_error(tx, f.trans, device::NO_CHALLENGE),
            }
        }

        // The challenge is spent whatever follows, and a session proves
        // one device, once.
        t if t == ClientHdr::ProveDevice.as_u32() && sess.has_cap(cap::DEVICE_PROOF) => {
            let held = sess.device_challenge.take();
            let prover = ctx
                .device_proof
                .as_ref()
                .expect("bit 14 is confirmed with one");
            let me = ctx.core.user(sess.uid);
            let unproved = me.as_ref().is_some_and(|u| u.transport.identity.is_none());
            let encrypted = me.is_some_and(|u| u.transport.encrypted);
            let req = device::request(f, held, sess.arrival, &sess.account.login, encrypted)
                .filter(|_| unproved && ctx.core.device_proof_spend(sess.uid).is_ok());
            let proved = match req {
                Some(req) => (prover.prove(req).await)
                    .map(|identity| ctx.core.device_proved(sess.uid, identity)),
                None => Err(device::ProveRefused::Refused),
            };
            match proved {
                Ok(true) => {
                    info!(uid = sess.uid, "device proved");
                    reply(tx, f.trans, vec![]);
                }
                Err(device::ProveRefused::ClockSkew) => reply_error(tx, f.trans, device::SKEWED),
                _ => reply_error(tx, f.trans, device::NOT_PROVED),
            }
        }

        // --- Server emoji (docs/server-emoji.md) ----------------------
        // To a session without bit 20, answered below as any transaction
        // this server does not implement.
        t if t == emoji::GET_CATALOG && sess.has_cap(cap::SERVER_EMOJI) => {
            match emoji::catalog(&ctx.core, f) {
                Some(chunks) => reply(tx, f.trans, chunks),
                None => reply_error(tx, f.trans, "This server keeps no emoji."),
            }
        }
        t if t == emoji::GET_EMOJI && sess.has_cap(cap::SERVER_EMOJI) => {
            let reason =
                |code: u16| vec![(structured::DATA_CHAT_REASON, code.to_be_bytes().to_vec())];
            if !sess.take_emoji_fetch() {
                reply_error_with(tx, f.trans, "Slow down.", reason(structured::RATE_LIMITED));
                return;
            }
            match emoji::image(&ctx.core, f) {
                Some(chunks) => reply(tx, f.trans, chunks),
                None => {
                    reply_error_with(tx, f.trans, "No such emoji.", reason(emoji::NO_SUCH_EMOJI))
                }
            }
        }
        // The catalog is the operator's, kept with `hxd emoji`, whatever
        // was asked; the image is never read.
        t if t == emoji::MANAGE && sess.has_cap(cap::SERVER_EMOJI) => reply_error_with(
            tx,
            f.trans,
            "This server's emoji are kept by its operator.",
            vec![(
                structured::DATA_CHAT_REASON,
                structured::NOT_ALLOWED.to_be_bytes().to_vec(),
            )],
        ),

        // --- Reactions (the Reactions draft) --------------------------
        // To a session without bit 19, answered below as any transaction
        // this server does not implement.
        t if t == reactions::SEND && sess.has_cap(cap::REACTIONS) => {
            send_reaction(f, tx, ctx, sess).await;
        }
        t if t == reactions::GET && sess.has_cap(cap::REACTIONS) => {
            get_reactions(f, tx, ctx, sess).await;
        }
        t if t == reactions::SET_NOTIFICATIONS && notifies(sess) => {
            reply(tx, f.trans, vec![reactions::notify_types()]);
        }

        other => {
            debug!("unimplemented transaction {other:#x}");
            reply_error(tx, f.trans, "Not implemented.");
        }
    }
}

/// Send Reaction (710) on a line or a message: read, refused
/// here where the session alone can say so, and otherwise the core's to
/// answer.
async fn send_reaction(f: &Frame, tx: &Tx, ctx: &ServerCtx, sess: &Session) {
    let fields = f.chunks().map(|c| (c.tag, c.data));
    let sent = reactions::parse_send(
        fields,
        sess.reaction_targets,
        sess.has_cap(cap::SERVER_EMOJI),
        sess.enc,
    );
    let send = match sent {
        Ok(send) => send,
        Err(m) => return refuse_with_reason(tx, f.trans, reactions::malformed(m)),
    };
    let clearing = matches!(
        send,
        reactions::Send::Clear { .. } | reactions::Send::Unheld { clearing: true }
    );
    // A messenger is hidden from the lines' readers, which the core's
    // clear does not ask, and holds no stored message, whose mail waits
    // for a visible session; a line nobody keeps is answered only once who
    // may react, or clear, has been.
    let may = match send {
        reactions::Send::Im { .. } => true,
        _ if sess.has_cap(cap::MESSENGER_SESSION) => false,
        reactions::Send::Unheld { clearing: true } => sess.account.moderate,
        reactions::Send::Unheld { clearing: false } => {
            sess.account.is_person() && sess.can(bit::SEND_CHAT)
        }
        _ => true,
    };
    let unheld = matches!(send, reactions::Send::Unheld { .. });
    let refused = if !may {
        Some(ReactError::NotAllowed)
    } else if unheld {
        Some(ReactError::NoSuchTarget)
    } else {
        let uid = sess.uid;
        let reacted = off_reactor(&ctx.core, move |c| match send {
            reactions::Send::Line { room, id, key, add } => {
                c.react(uid, room, id, &key, add).map(Some)
            }
            reactions::Send::Clear { room, id } => c
                .react_clear(uid, room, id, reactions::CLEAR_REASON)
                .map(|()| None),
            reactions::Send::Im {
                target,
                with,
                key,
                add,
            } => c.react_im(uid, &target, &with, &key, add).map(|()| None),
            reactions::Send::Pm {
                reference,
                key,
                add,
            } => c.react_pm(uid, reference, &key, add).map(|()| None),
            reactions::Send::Unheld { .. } => unreachable!("answered above"),
        })
        .await;
        match reacted {
            Some(Ok(Some(count))) => {
                let count = count.to_be_bytes().to_vec();
                return reply(tx, f.trans, vec![(reactions::DATA_REACTION_COUNT, count)]);
            }
            Some(Ok(None)) => return reply(tx, f.trans, vec![]),
            Some(Err(e)) => Some(e),
            None => None,
        }
    };
    if matches!(refused, Some(ReactError::RateLimited(_))) {
        instrument::rate_limited(WIRE, "react");
    }
    refuse_with_reason(tx, f.trans, reactions::refusal(refused, clearing));
}

/// A refusal in the Structured Chat family's reply shape, its reason code
/// where it has one.
fn refuse_with_reason(tx: &Tx, trans: u32, (text, code): (&str, Option<u16>)) {
    let extra = code.map(|c| (structured::DATA_CHAT_REASON, c.to_be_bytes().to_vec()));
    reply_error_with(tx, trans, text, extra.into_iter().collect());
}

/// Get Reactions (712): the lines asked for that this session could have
/// read, and the stored messages asked for, as the core answers them.
async fn get_reactions(f: &Frame, tx: &Tx, ctx: &ServerCtx, sess: &Session) {
    let fields = f.chunks().map(|c| (c.tag, c.data));
    let asked = reactions::parse_get(
        fields,
        sess.reaction_targets,
        sess.has_cap(cap::SERVER_EMOJI),
    );
    let (targets, key) = match asked {
        Ok(asked) => asked,
        Err(m) => return refuse_with_reason(tx, f.trans, reactions::malformed(m)),
    };
    let uid = sess.uid;
    let answered = off_reactor(&ctx.core, move |c| {
        c.reactions_asked(uid, &targets, key.as_ref())
    })
    .await;
    match answered {
        Some(Ok(answers)) => match reactions::asked(&answers, &Names::of(sess.enc, &ctx.core)) {
            Some(chunks) => reply(tx, f.trans, chunks),
            None => refuse_with_reason(
                tx,
                f.trans,
                reactions::malformed(reactions::Malformed::TooManyTargets),
            ),
        },
        Some(Err(e)) => {
            warn!(uid, "chat log would not read reactions: {e}");
            reply_error(tx, f.trans, "Server error.");
        }
        None => reply_error(tx, f.trans, "Server error."),
    }
}

/// How many Get Icon Lists a session may have in a burst, and how often
/// one more comes back ([`ICON_LIST_EVERY`]). The first is always there,
/// which is GtkHx's probe after login; the rest are for a client that
/// refreshes, and a reconnect starts a fresh session with a fresh burst,
/// which the connection limits already ration.
const ICON_LISTS: f64 = 4.0;
const ICON_LIST_EVERY: Duration = Duration::from_secs(15);

/// The most a Get Icon List reply carries. GtkHx and mhxd's own client
/// both accept a transaction of up to 1 MiB (`MAX_HOTLINE_PACKET_LEN` on
/// the client side, `0x100000`), which holds a large roster's icons.
const ICON_LIST_BUDGET: usize = 0x10_0000;

/// The Get Icon List reply: one packed entry per user with a legacy GIF,
/// in uid order, until the next would pass [`ICON_LIST_BUDGET`] — and the
/// uids that did not fit, which the caller announces one by one instead
/// (`docs/avatars.md` §3).
fn icon_list(avatars: &[(Uid, hxd_core::Avatar)]) -> (Vec<(u16, Vec<u8>)>, Vec<Uid>) {
    let mut budget = ICON_LIST_BUDGET - 2;
    let mut chunks = Vec::new();
    let mut left_out = Vec::new();
    for (uid, avatar) in avatars {
        let Some(gif) = &avatar.legacy_gif else {
            continue;
        };
        // A GIF too long for the entry's two-byte length: the config's
        // ceiling keeps this from happening, and it is skipped if it does.
        let Ok(len) = u16::try_from(gif.len() + 4) else {
            continue;
        };
        let cost = 4 + usize::from(len);
        if cost > budget {
            left_out.push(*uid);
            continue;
        }
        budget -= cost;
        let mut entry = Vec::with_capacity(usize::from(len));
        entry.extend_from_slice(&uid.to_be_bytes());
        entry.extend_from_slice(&(gif.len() as u16).to_be_bytes());
        entry.extend_from_slice(gif);
        chunks.push((tag::ICON_LIST, entry));
    }
    (chunks, left_out)
}

fn file_error_text(error: &hxd_core::FileError) -> &'static str {
    match error {
        hxd_core::FileError::InvalidPath => "Malformed file path.",
        hxd_core::FileError::NotFound => "File not found.",
        hxd_core::FileError::NotFolder => "That path is not a folder.",
        hxd_core::FileError::NotFile => "That path is not a file.",
        hxd_core::FileError::AlreadyExists => "A file already exists at that path.",
        hxd_core::FileError::RangeUnsupported => "This file cannot be resumed.",
        hxd_core::FileError::RangeInvalid => "Invalid file range.",
        hxd_core::FileError::OriginChanged => "The file changed at its origin.",
        hxd_core::FileError::TooLarge => "This file needs Large File support.",
        hxd_core::FileError::CrossesFilesystems => "That cannot be moved across filesystems.",
        hxd_core::FileError::TooDeep => "Folders cannot be nested that deeply.",
        hxd_core::FileError::HoldsDropBox => "That folder holds a drop box.",
        hxd_core::FileError::Busy => "The file service is busy.",
        hxd_core::FileError::TooManyTransfers => {
            "You are already transferring as many files as you may at once."
        }
        hxd_core::FileError::Unavailable(_) => "The file service is unavailable.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suffixed_name_keeps_its_suffix_in_chat_on_either_encoding() {
        let user = |nick: &str, ghost: bool| UserInfo {
            uid: 9,
            transport: Default::default(),
            nick: nick.into(),
            icon: 0,
            admin: false,
            system: false,
            status: SessionStatus::Active,
            avatar: None,
            color: None,
            remote: ghost.then(|| hxd_core::server_link::RemoteRef {
                home_tag: "bb".into(),
                home_name: "B".into(),
                tagged: true,
                refuses_msgs: true,
                transport: None,
                fingerprint: None,
                signs: false,
                server_key: None,
            }),
            roles: Vec::new(),
            role_color: None,
            pronouns: None,
            bot: !ghost,
        };
        let names = |enc| Names::with(enc, " [bot]", false);
        let long = "\u{3042}".repeat(12);
        for (ghost, suffix, cut) in [
            (true, "@bb", &b"roberta-lo@bb"[..]),
            (false, " [bot]", b"roberta [bot]"),
        ] {
            for enc in [TextEncoding::MacRoman, TextEncoding::Utf8] {
                let chat = |nick| chat_nick(&names(enc), &user(nick, ghost));
                assert!(chat(&long).ends_with(suffix.as_bytes()), "{enc:?}");
                assert_eq!(chat("roberta-long"), cut);
                let listed = shown_nick(&names(enc), &user(&"r".repeat(31), ghost));
                assert_eq!(listed.len(), 31);
                assert!(listed.ends_with(suffix.as_bytes()));
            }
        }
        let bot = user("roberta", false);
        let off = Names::with(TextEncoding::Utf8, "", false);
        assert_eq!(shown_nick(&off, &bot), b"roberta");
        assert_eq!(chat_nick(&off, &bot), b"roberta");
    }

    #[test]
    fn only_gtkhxs_login_shape_gets_the_quiet_icon_refusal() {
        let login = |version: u16, caps: Option<u64>| LoginRequest {
            clientversion: Some(version),
            caps: caps.map(Caps::from_bits).unwrap_or_default(),
            ..LoginRequest::default()
        };
        // GtkHx 1.2 through 1.4.0: without voice, with it, and with
        // video beside it.
        for caps in [0x1b, 0x1f, 0x41f] {
            assert!(resends_icon_untasked(&login(185, Some(caps))), "{caps:#x}");
        }
        // The official 1.8.5 client sends the same version and no
        // capabilities; 1.5 and 1.9 send other versions.
        assert!(!resends_icon_untasked(&login(185, None)));
        assert!(!resends_icon_untasked(&login(151, None)));
        assert!(!resends_icon_untasked(&login(190, None)));
        // GtkHx after 1.4.0, which sends a version of its own.
        assert!(!resends_icon_untasked(&login(254, Some(0x41f))));
        // Some other client's capabilities at 185: a bit GtkHx never
        // sends, one it always does missing, video without voice.
        assert!(!resends_icon_untasked(&login(185, Some(0x3f))));
        assert!(!resends_icon_untasked(&login(185, Some(0x17))));
        assert!(!resends_icon_untasked(&login(185, Some(0x41b))));
    }

    #[test]
    fn fetching_icons_is_free_and_setting_one_is_not() {
        assert_eq!(spam_points(gif_icons::GET_LIST), 0);
        assert_eq!(spam_points(gif_icons::GET), 0);
        assert_eq!(spam_points(gif_icons::SET), 20);
        assert_eq!(spam_points(105), 2, "a chat line, as mhxd prices it");
    }

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn avatar(uid: u8, gif_len: usize) -> (Uid, hxd_core::Avatar) {
        let mut a = hxd_core::avatar::conformance::avatar(uid, hxd_core::media::MediaType::Gif);
        a.legacy_gif = Some(vec![uid; gif_len].into());
        (u16::from(uid), a)
    }

    #[test]
    fn the_icon_list_fits_one_transaction_and_names_what_did_not() {
        // 40 GIFs at the 32 KiB default pass 1 MiB: some must be left out,
        // and every one is either listed or named.
        let all: Vec<_> = (1..=40).map(|n| avatar(n, 32 * 1024)).collect();
        let (entries, left_out) = icon_list(&all);
        let total: usize = 2 + entries.iter().map(|(_, e)| 4 + e.len()).sum::<usize>();
        assert!(total <= ICON_LIST_BUDGET, "{total}");
        assert!(!left_out.is_empty());
        assert_eq!(entries.len() + left_out.len(), all.len());
        let (first, rest) = entries[0].1.split_at(4);
        assert_eq!(first, [0, 1, 0x80, 0x00], "uid 1, length 32768");
        assert_eq!(rest.len(), 32 * 1024);

        // A user with no legacy rendition is neither listed nor named.
        let mut none = avatar(9, 10);
        none.1.legacy_gif = None;
        assert_eq!(icon_list(&[none]), (vec![], vec![]));

        // The largest GIF an entry can carry fits its two-byte field.
        let (entries, left_out) = icon_list(&[avatar(3, 65_531)]);
        assert!(left_out.is_empty());
        assert_eq!(entries[0].1.len(), 65_535);
    }

    #[test]
    fn the_queued_stamp_reads_as_a_date_a_person_recognises() {
        assert_eq!(stamp(at(0)), "1970-01-01 00:00 UTC");
        assert_eq!(stamp(at(1_788_704_520)), "2026-09-06 14:22 UTC");
        // Leap day, and the year boundary either side of it — the two
        // places a hand-rolled calendar goes wrong.
        assert_eq!(stamp(at(1_709_164_800)), "2024-02-29 00:00 UTC");
        assert_eq!(stamp(at(1_735_689_540)), "2024-12-31 23:59 UTC");
        assert_eq!(stamp(at(1_735_689_600)), "2025-01-01 00:00 UTC");
        // 2000 was a leap year and 1900 was not; the algorithm has to
        // know the difference.
        assert_eq!(stamp(at(951_782_400)), "2000-02-29 00:00 UTC");
        // A clock before the epoch stamps the epoch rather than wrapping.
        assert_eq!(
            stamp(SystemTime::UNIX_EPOCH - Duration::from_secs(60)),
            "1970-01-01 00:00 UTC"
        );
    }

    /// The draft's requests are dispatched by a guard the scan below
    /// cannot read.
    #[test]
    fn reaction_requests_have_a_label() {
        for ty in [
            reactions::SEND,
            reactions::GET,
            reactions::SET_NOTIFICATIONS,
        ] {
            assert!(matches!(type_label(ty), Kind::Type(_)), "{ty}");
        }
    }

    /// Every type `dispatch` answers by name is in `HANDLED`. Read from
    /// this file's source, so that a transaction added to `dispatch`
    /// without a label fails here rather than counting as `other`.
    #[test]
    fn every_dispatched_type_has_a_label() {
        let src = include_str!("session.rs");
        let start = src.find("async fn dispatch(").unwrap();
        let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
        let mut seen = 0;
        for line in body.lines() {
            let Some(rest) = line.strip_prefix("        t if t == ClientHdr::") else {
                continue;
            };
            let name = &rest[..rest.find('.').unwrap()];
            let listed = format!("    ClientHdr::{name},");
            assert!(
                src.contains(&listed),
                "{name} is dispatched but not in HANDLED"
            );
            seen += 1;
        }
        assert!(seen > 10, "the dispatcher's arms were not found");
        assert!(matches!(
            type_label(ClientHdr::Chat.as_u32()),
            Kind::Type(_)
        ));
        assert!(matches!(type_label(gif_icons::GET), Kind::Type(_)));
        assert!(matches!(type_label(0x7ff), Kind::Name("other")));
    }

    /// Every arm of `dispatch` that reads a uid from the request is in
    /// `NAMES_A_USER`, whose transactions the link e2e suite sends to a
    /// ghost; an extension's arm, which has no `ClientHdr` to list, must
    /// look the uid up among the sessions, which hold no ghost.
    #[test]
    fn every_transaction_that_names_a_user_is_tested_against_a_ghost() {
        let src = include_str!("session.rs");
        let start = src.find("async fn dispatch(").unwrap();
        let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
        let mut arms: Vec<(String, String)> = vec![];
        for line in body.lines() {
            let header = line
                .strip_prefix("        ")
                .filter(|l| !l.starts_with([' ', '}', '/']) && l.contains(" => "));
            match (header, arms.last_mut()) {
                (Some(h), _) => arms.push((h.into(), String::new())),
                (None, Some((_, arm))) => arm.push_str(line),
                (None, None) => {}
            }
        }
        let mut seen = 0;
        let reads_uid = |a: &str| a.contains("== tag::UID") || a.contains("tag::UID =>");
        for (header, arm) in arms.iter().filter(|(_, a)| reads_uid(a)) {
            match header.split_once("ClientHdr::") {
                Some((_, rest)) => {
                    let name = &rest[..rest.find('.').unwrap()];
                    seen += 1;
                    assert!(
                        NAMES_A_USER.iter().any(|t| format!("{t:?}") == name),
                        "{name} reads a uid but is not in NAMES_A_USER"
                    );
                }
                None => assert!(
                    arm.contains("user_details("),
                    "{header} reads a uid without looking it up among the sessions"
                ),
            }
        }
        assert_eq!(seen, NAMES_A_USER.len());
    }

    /// A peer that takes nothing for `WRITE_STALL` stalls the write.
    #[tokio::test(start_paused = true)]
    async fn a_write_nobody_reads_stalls_after_the_deadline() {
        let (mut ours, _theirs) = tokio::io::duplex(64);
        let began = tokio::time::Instant::now();
        let got = write_stalling(&mut ours, &[0u8; 1024]).await;
        assert!(matches!(got, Err(WriteFailed::Stalled)));
        assert!(began.elapsed() >= WRITE_STALL);
    }

    /// Progress of any size resets the clock: a link far slower than the
    /// write is long is never cut off for being slow.
    #[tokio::test(start_paused = true)]
    async fn a_slow_reader_that_keeps_reading_never_stalls() {
        let (mut ours, mut theirs) = tokio::io::duplex(64);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            let mut total = 0;
            while total < 4096 {
                tokio::time::sleep(WRITE_STALL / 2).await;
                total += theirs.read(&mut buf).await.unwrap();
            }
        });
        let began = tokio::time::Instant::now();
        assert!(write_stalling(&mut ours, &[0u8; 4096]).await.is_ok());
        // Far longer than one deadline in all, and never one without a byte.
        assert!(began.elapsed() > WRITE_STALL * 10);
        reader.await.unwrap();
    }

    /// The writer that stalls marks its connection lagging — which ends
    /// the session as a slow consumer — and leaves nothing counted as
    /// queued behind it.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_writer_lags_its_connection_and_gives_back_its_queue() {
        let (ours, _theirs) = tokio::io::duplex(64);
        let (out, rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(hxd_core::QueueBudget::new(usize::MAX).share())),
        };
        for _ in 0..8 {
            enqueue(
                &tx,
                Outbound::Push {
                    ty: 0x6a,
                    chunks: vec![(tag::BODY, vec![b'x'; 1000])],
                },
            );
        }
        assert!(tx.backlog.share.held() > 0);
        let writer = tokio::spawn(writer_task(ours, rx, tx.backlog.clone()));
        tx.backlog.lagged.notified().await;
        assert!(tx.backlog.lagging.load(Ordering::Acquire));
        writer.await.unwrap();
        assert_eq!(tx.backlog.share.held(), 0);
        // And a lagging connection queues nothing more.
        enqueue(
            &tx,
            Outbound::Push {
                ty: 0x6a,
                chunks: vec![],
            },
        );
        assert_eq!(tx.backlog.share.held(), 0);
    }

    /// The bound on the queue: past `MAX_SEND_QUEUE` the connection lags,
    /// and what would have gone past it is not queued.
    #[test]
    fn a_queue_past_its_bound_lags_its_connection() {
        let (out, _rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(hxd_core::QueueBudget::new(usize::MAX).share())),
        };
        let frame = || Outbound::Push {
            ty: 0x6a,
            chunks: vec![(tag::BODY, vec![b'x'; 60_000])],
        };
        while !tx.backlog.lagging.load(Ordering::Acquire) {
            enqueue(&tx, frame());
        }
        assert!(tx.backlog.share.held() <= MAX_SEND_QUEUE);
    }

    /// And a queue that holds more than its share of the server's budget
    /// once that is spent lags long before its own bound.
    #[test]
    fn a_queue_past_its_share_of_the_server_budget_lags_its_connection() {
        let budget = hxd_core::QueueBudget::new(256 << 10);
        let _keeping_up = budget.share();
        let (out, _rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(budget.share())),
        };
        while !tx.backlog.lagging.load(Ordering::Acquire) {
            enqueue(
                &tx,
                Outbound::Push {
                    ty: 0x6a,
                    chunks: vec![(tag::BODY, vec![b'x'; 60_000])],
                },
            );
        }
        assert!(tx.backlog.share.held() <= 256 << 10);
        assert_eq!(budget.held(), tx.backlog.share.held());
    }

    /// Frames queued together are written together: in order, each whole,
    /// the pushes numbered as they would have been one by one.
    #[tokio::test]
    async fn frames_queued_together_go_out_in_order() {
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let (out, rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(hxd_core::QueueBudget::new(usize::MAX).share())),
        };
        for i in 0..5u8 {
            enqueue(
                &tx,
                Outbound::Push {
                    ty: 0x6a,
                    chunks: vec![(tag::BODY, vec![i; 10])],
                },
            );
        }
        let backlog = tx.backlog.clone();
        drop(tx);
        writer_task(ours, rx, backlog.clone()).await;
        for i in 0..5u8 {
            let f = read_frame(&mut theirs).await.unwrap();
            assert_eq!((f.ty, f.trans), (0x6a, u32::from(i) + 1));
            assert_eq!(f.chunks().next().unwrap().data, &[i; 10]);
        }
        assert_eq!(backlog.share.held(), 0);
    }

    /// A backlog is written as fast as the socket takes it: the pause that
    /// gathers a trickle into one write never holds up a queue that is
    /// already full, or it would cap what a connection can be sent.
    #[tokio::test(start_paused = true)]
    async fn a_backlog_is_written_without_pausing() {
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let (out, rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(hxd_core::QueueBudget::new(usize::MAX).share())),
        };
        let n = 16 * WRITE_BATCH / 4096;
        for _ in 0..n {
            enqueue(
                &tx,
                Outbound::Push {
                    ty: 0x6a,
                    chunks: vec![(tag::BODY, vec![b'x'; 4096])],
                },
            );
        }
        let backlog = tx.backlog.clone();
        drop(tx);
        let began = tokio::time::Instant::now();
        let writer = tokio::spawn(writer_task(ours, rx, backlog));
        for _ in 0..n {
            read_frame(&mut theirs).await.unwrap();
        }
        writer.await.unwrap();
        // At most the one pause a last straggler may take.
        assert!(began.elapsed() <= COALESCE, "{:?}", began.elapsed());
    }

    /// A task reply is never held back to gather company: it answers a
    /// request someone is waiting on.
    #[tokio::test(start_paused = true)]
    async fn a_reply_after_a_recent_write_is_not_held_back() {
        let (ours, mut theirs) = tokio::io::duplex(1 << 20);
        let (out, rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(hxd_core::QueueBudget::new(usize::MAX).share())),
        };
        let backlog = tx.backlog.clone();
        let writer = tokio::spawn(writer_task(ours, rx, backlog));
        enqueue(
            &tx,
            Outbound::Push {
                ty: 0x6a,
                chunks: vec![],
            },
        );
        read_frame(&mut theirs).await.unwrap();
        let began = tokio::time::Instant::now();
        enqueue(
            &tx,
            Outbound::Reply {
                trans: 7,
                error: false,
                chunks: vec![],
            },
        );
        let f = read_frame(&mut theirs).await.unwrap();
        assert_eq!(f.trans, 7);
        assert!(began.elapsed() < COALESCE, "{:?}", began.elapsed());
        drop(tx);
        writer.await.unwrap();
    }

    /// A client that has kept up is not cut off for one large answer —
    /// the user list of a crowded server — however spent the budget is.
    #[test]
    fn a_caught_up_queue_takes_one_large_reply_past_the_budget() {
        let budget = hxd_core::QueueBudget::new(256 << 10);
        let stalled = budget.share();
        stalled.take(256 << 10, usize::MAX).unwrap();
        // Idle connections, which bring the average down to well under
        // the answer's size.
        let _idle: Vec<_> = (0..8).map(|_| budget.share()).collect();
        let (out, _rx) = mpsc::unbounded_channel();
        let tx = Tx {
            out,
            backlog: Arc::new(Backlog::new(budget.share())),
        };
        enqueue(
            &tx,
            Outbound::Reply {
                trans: 1,
                error: false,
                chunks: vec![(tag::BODY, vec![b'x'; 120_000])],
            },
        );
        assert!(!tx.backlog.lagging.load(Ordering::Acquire));
        assert!(tx.backlog.share.held() > 120_000);
    }
}
