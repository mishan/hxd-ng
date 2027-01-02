//! One WebSocket connection: handshake (login / resume), then a select
//! loop over incoming requests and outgoing domain events.
//!
//! Requests are handled inline, in order, replies written directly — the
//! spec promises in-order replies and this is the cheapest way to keep the
//! promise. Domain events arrive on the session's outbox channel already
//! seq-stamped; this layer only encodes them.

use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hxd_core::access::bit;
use hxd_core::coalesce::DeviceRefusal;
use hxd_core::inbox::MessageGuid;
use hxd_core::instrument::{self, Dir, Kind};
use hxd_core::video::VideoKind;
use hxd_core::voice::IceCandidate;
use hxd_core::{
    AccessBits, AttachInfo, AttachRefused, AuthError, ChatError, Events, MsgOutcome, Proof, Resume,
    StampedAccount, Uid,
};
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};

use tokio::time::timeout;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, info, warn};

use crate::identity::{AuthRefused, Outcome, TransportIdentity};
use crate::proto::{
    b64url, blocked_json, event_json, history_line_json, parse_streams, participants_json,
    reply_err, reply_err_account, reply_err_banned, reply_err_retry, reply_err_revoked, reply_ok,
    reply_ok_with_roster, stored_msg_json, user_json, video_limits_json, video_reply_err,
    voice_reply_err, BlockParams, ChatParams, HistoryParams, InboxParams, LoginParams, MsgParams,
    MsgReadParams, NickParams, ReqEnvelope, ResumeParams, Signs, SignsParams, VideoStartParams,
    VideoStateParams, VideoStopParams, VideoSubscribeParams, VoiceAnswerParams, VoiceIceParams,
    VoiceMuteParams, VoiceRoomParams,
};
use crate::NgCtx;

/// This frontend's name in the metrics.
const WIRE: &str = "ng";

/// A request name as a metric label: the name when the server knows it,
/// the family for the families handled elsewhere, and `other` for
/// anything a client made up, so a client cannot mint series
/// (`hxd_core::instrument`).
fn req_label(req: &str) -> &'static str {
    const KNOWN: &[&str] = &[
        "avatar_clear",
        "block",
        "blocks",
        "chat",
        "device_cert",
        "device_end",
        "emoji_list",
        "history",
        "inbox",
        "login",
        "logout",
        "msg",
        "msg_read",
        "nick",
        "ping",
        "pronouns",
        "react",
        "reactions",
        "resume",
        "rooms",
        "signs",
        "sync",
        "unblock",
        "video_start",
        "video_state",
        "video_stop",
        "video_subscribe",
        "voice_answer",
        "voice_ice",
        "voice_join",
        "voice_leave",
        "voice_mute",
    ];
    if let Some(k) = KNOWN.iter().find(|k| **k == req) {
        return k;
    }
    for family in ["news_", "push_", "files_", "account_", "role_", "room_"] {
        if req.starts_with(family) {
            return family.trim_end_matches('_');
        }
    }
    if crate::moderation::handles(req) {
        return "moderation";
    }
    if crate::friends::handles(req) {
        return "messaging";
    }
    "other"
}

/// What a request spends of its session's request limit
/// (`hxd_core::RequestLimits`). A read costs the least; what writes, or
/// tells others, costs more; what fans out to many, searches, or
/// renegotiates media costs the most. Every request is priced here, so
/// one added to the dispatcher is a read until it is given a price, and
/// never free: only `logout` is, since ending the session is what a
/// limit would want of a client that floods.
///
/// `voice_ice` is priced as a read. A client trickles one per candidate
/// it gathers, one for each address a multi-homed device has and each
/// kind of candidate, all as the call is joined, and a candidate refused
/// is one the call silently goes without. Nothing else bounds how many a
/// peer may send, so it is not free. `receipt` is a read's price too: a
/// client acknowledges every `im` a `friends` read hands over, a batch
/// of them at once.
fn request_weight(req: &str) -> u32 {
    match req {
        "logout" => 0,
        "voice_ice" | "emoji_list" => 1,
        "chat" | "msg" | "nick" | "pronouns" | "signs" | "block" | "unblock" | "msg_read"
        | "avatar_clear" | "voice_answer" | "voice_mute" | "video_state" | "news_seen"
        | "news_subscribe" | "news_unsubscribe" | "news_mute" | "push_unregister"
        | "files_download" | "files_upload" | "files_mkdir" | "files_delete" | "files_move"
        | "files_comment" | "report_close" | "redact" | "revoke" | "kick" | "device_end"
        | "account_get" | "account_create" | "account_update" | "account_delete"
        | "role_create" | "role_update" | "role_delete" | "room_topic" | "room_join"
        | "room_part" | "friends" | "friend_respond" | "friend_remove" | "friend_alias"
        | "presence" | "typing" | "requests" | "request_answer" | "react" => 2,
        "news_post" | "news_delete" | "news_node_create" | "news_node_rename"
        | "news_node_delete" | "news_search" | "news_timeline" | "voice_join" | "voice_leave"
        | "video_start" | "video_stop" | "video_subscribe" | "push_register" | "report"
        | "purge" | "account_list" | "role_list" | "role_get" | "files_preview" | "room_create"
        | "room_edit" | "room_archive" | "room_unarchive" | "device_cert" | "friend_add"
        | "requests_clear" | "find_user" | "user_profile" | "friendships_fetch" => 4,
        _ => 1,
    }
}

/// The most line ids one `history` names (§7.3), and what the lines it
/// answers may take: past it the highest ids are left for the client to
/// ask for again, so one request reads a bounded part of the log and
/// writes a bounded frame.
const IDS_MAX: usize = 50;
const IDS_REPLY_BYTES: usize = 64 * 1024;

/// The reactions on a page's lines, for a session that declared them;
/// none for any other. A log that will not answer leaves the page
/// without them rather than unanswered.
fn reactions_of(
    core: &hxd_core::Core,
    uid: Uid,
    asked: bool,
    lines: &[hxd_core::LogLine],
) -> std::collections::HashMap<hxd_core::LineId, hxd_core::Reactions> {
    if !asked {
        return Default::default();
    }
    let ids: Vec<_> = lines.iter().map(|l| l.id).collect();
    core.line_reactions(uid, &ids).unwrap_or_else(|e| {
        warn!("chat log would not read reactions: {e}");
        Default::default()
    })
}

/// `history`'s `ids`: 1 to [`IDS_MAX`] line ids, or `None`.
fn line_ids(v: &Value) -> Option<Vec<u64>> {
    let ids: Option<Vec<u64>> = v.as_array()?.iter().map(Value::as_u64).collect();
    ids.filter(|ids| (1..=IDS_MAX).contains(&ids.len()))
}

/// How often a quiet connection is pinged, and how long it may stay
/// silent before the ping is treated as unanswered. The deadline is
/// three periods so that one lost ping, or one tick delayed behind a
/// slow handler, is not a disconnection.
const PING_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
const PONG_DEADLINE: std::time::Duration = std::time::Duration::from_secs(90);

/// The socket after the HTTP layer upgraded it.
type Ws = WebSocketStream<TokioIo<Upgraded>>;

/// Per-connection state once a session is attached.
pub(crate) struct SessState {
    pub(crate) uid: Uid,
    /// The serial of the session `uid` is, from its token's entry: a
    /// later holder of the uid is another session.
    pub(crate) serial: u64,
    /// Lets the session go, as a lost connection does, should this
    /// connection's task unwind before it reaches `connection_lost`.
    _held: hxd_core::HeldSession,
    session_id: String,
    pub(crate) access: AccessBits,
    /// This socket's device certificate, where it authenticated with
    /// one: what `push_register` files the registration under and what
    /// decides whether it may (`crate::push`).
    pub(crate) device: Option<crate::push::DeviceOnSocket>,
    /// The account's `[extra] file_list`, `file_getinfo` and
    /// `set_subject`, which the roster does not carry.
    pub(crate) file_list: bool,
    pub(crate) file_getinfo: bool,
    pub(crate) set_subject: bool,
    /// It declared `replies` (§7.3), as the session's transport keeps.
    pub(crate) replies: bool,
    /// And `reactions`, likewise.
    pub(crate) reactions: bool,
    /// And `emoji`, likewise.
    pub(crate) emoji: bool,
    /// And `persons`, likewise: the device acts are for a client that
    /// knows the devices it would name.
    pub(crate) persons: bool,
}

impl SessState {
    /// Keep up with an administrator's change to the account.
    fn note(&mut self, event: &hxd_core::Event) {
        if let hxd_core::Event::AccountChanged(account) = event {
            self.access = account.access;
            self.file_list = account.file_list;
            self.file_getinfo = account.file_getinfo;
            self.set_subject = account.set_subject;
        }
    }
}

/// Why the connection loop ended, deciding the session's fate.
enum Exit {
    /// Socket died or closed without logout → detach if permitted. The
    /// reason is for the disconnect counter.
    ConnectionLost(&'static str),
    /// Clean logout or kick → session already ended; registry cleaned.
    SessionOver(&'static str),
    /// The outbox channel closed under us, and not because this
    /// connection lagged: another connection took the session over (or it
    /// ended elsewhere). Not ours anymore.
    Replaced,
}

/// Run the JSON protocol on an upgraded socket. `identity` is the
/// transport identity the HTTP layer authenticated, if any
/// (`docs/hotline-ng-auth.md` §7.2); the ban check happened before
/// the upgrade. `place` is the socket's place in its address's count,
/// taken at the upgrade, held for as long as the socket is open, and
/// moved to its account's count when a login or a resume makes it a
/// person's (`hxd_core::limits`). A detached session holds none.
pub(crate) async fn run(
    ws: Ws,
    peer: SocketAddr,
    ctx: NgCtx,
    identity: Option<TransportIdentity>,
    mut place: hxd_core::ConnPermit,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let began = instrument::Timer::start();

    // --- Handshake: the first request must be login or resume. ----------
    let (first, first_len) = match timeout(ctx.cfg.login_timeout, next_request(&mut ws_rx)).await {
        Ok(Some(req)) => req,
        _ => {
            instrument::disconnect(WIRE, "handshake");
            return;
        }
    };
    instrument::frame(WIRE, Dir::In, Kind::Name(req_label(&first.req)), first_len);
    let auth = match first.req.as_str() {
        "resume" => "resume",
        _ if identity.is_some() => "identity",
        _ if first.params.get("device_token").is_some() => "token",
        _ => match first.params.get("login").and_then(Value::as_str) {
            None | Some("") => "guest",
            Some(l) if l.eq_ignore_ascii_case("guest") => "guest",
            Some(_) => "password",
        },
    };

    let (mut state, mut events) = match first.req.as_str() {
        "login" => match handle_login(
            &ctx,
            peer,
            &first,
            identity.as_ref(),
            &mut ws_tx,
            &mut place,
        )
        .await
        {
            Some(v) => v,
            None => {
                instrument::disconnect(WIRE, "login");
                return;
            }
        },
        "resume" => match handle_resume(&ctx, &first, &mut ws_tx, &mut place).await {
            Some(v) => v,
            None => {
                instrument::disconnect(WIRE, "login");
                return;
            }
        },
        _ => {
            let _ = send_frame(
                &mut ws_tx,
                Message::Text(reply_err(
                    first.id,
                    "not_logged_in",
                    "Log in or resume first.",
                )),
            )
            .await;
            instrument::disconnect(WIRE, "login");
            return;
        }
    };
    instrument::login(WIRE, auth, began);
    info!(uid = state.uid, session = %state.session_id, "ng session attached");

    // --- Main loop -------------------------------------------------------
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping.tick().await; // Consume the immediate first tick.

    // A ping with no deadline behind it asks a question and accepts no
    // answer: a peer that stops reading — a NAT that dropped the
    // mapping, a laptop in a bag — leaves the session attached until TCP
    // gives up, which can be many minutes and on some paths never. Any
    // inbound frame counts as an answer, pongs included (tungstenite
    // hands them up), so a client that talks at all never sees this.
    let mut heard = tokio::time::Instant::now();

    let lag = events.lag();
    let mut last_write: Option<tokio::time::Instant> = None;
    // An event waiting out `COALESCE` for others to go with it, and when
    // it goes regardless.
    let mut held: Option<(hxd_core::SeqEvent, tokio::time::Instant)> = None;
    let exit = loop {
        tokio::select! {
            // Biased, events first: a reply must never overtake an event
            // the session was handed before the request arrived. Without
            // it the two branches race for one sink, and a `sync` reply
            // could go out ahead of an event whose seq that reply says
            // the client is already past — which a client doing the
            // natural "drop anything at or below my seq" would then
            // discard, losing a message the store has marked delivered.
            //
            // A link slower than a room can keep this arm ready and delay
            // requests (including the ping tick). Each write is bounded by
            // the pong deadline, though, so a dead peer still ends after at
            // most the buffered backlog plus that deadline.
            //
            // A client the domain has cut off for falling behind goes at
            // once, ahead of everything, rather than after the events
            // already queued for it have been pushed at a socket that is
            // not taking them.
            biased;
            _ = lag.wait() => {
                info!(uid = state.uid, "not keeping up; disconnecting");
                break Exit::ConnectionLost("slow_consumer");
            }
            ev = events.recv(), if held.is_none() => match ev {
                Some(se) => {
                    // A connection that wrote a moment ago and has nothing
                    // else queued: let what is on its way catch up
                    // (`COALESCE`), held here rather than slept on, so a
                    // request that comes meanwhile is not kept waiting for
                    // it. One with a backlog sends at once.
                    let recent = last_write.and_then(|at| COALESCE.checked_sub(at.elapsed()));
                    if let Some(wait) = recent.filter(|_| events.is_empty()) {
                        held = Some((se, tokio::time::Instant::now() + wait));
                        continue;
                    }
                    let sent = send_events(&ctx, &mut state, se, &mut events, &mut ws_tx, &lag).await;
                    last_write = Some(tokio::time::Instant::now());
                    if let Some(exit) = sent {
                        break exit;
                    }
                }
                // Closed by the domain: another connection took the
                // session over, or this one fell a whole channel behind
                // (`LIVE_QUEUE_CAP`) and is to be dropped.
                None if events.lagged() => {
                    info!(uid = state.uid, "not keeping up; disconnecting");
                    break Exit::ConnectionLost("slow_consumer");
                }
                None => break Exit::Replaced,
            },
            () = async {
                if let Some((_, at)) = &held {
                    tokio::time::sleep_until(*at).await
                }
            }, if held.is_some() => {
                let (se, _) = held.take().expect("held");
                let sent = send_events(&ctx, &mut state, se, &mut events, &mut ws_tx, &lag).await;
                last_write = Some(tokio::time::Instant::now());
                if let Some(exit) = sent {
                    break exit;
                }
            }
            msg = ws_rx.next() => match msg {
                Some(Ok(Message::Text(text))) => {
                    heard = tokio::time::Instant::now();
                    // The events held for company go first, and all
                    // that came with them, a batch at a time: a reply
                    // never overtakes an event the session was handed
                    // before its request.
                    if let Some((mut se, _)) = held.take() {
                        let exit = loop {
                            let sent =
                                send_events(&ctx, &mut state, se, &mut events, &mut ws_tx, &lag)
                                    .await;
                            if sent.is_some() {
                                break sent;
                            }
                            match events.try_recv() {
                                Ok(next) => se = next,
                                Err(_) => break None,
                            }
                        };
                        last_write = Some(tokio::time::Instant::now());
                        if let Some(exit) = exit {
                            break exit;
                        }
                    }
                    let Ok(req) = serde_json::from_str::<ReqEnvelope>(&text) else {
                        debug!("unparseable request frame");
                        break Exit::ConnectionLost("malformed");
                    };
                    instrument::frame(WIRE, Dir::In, Kind::Name(req_label(&req.req)), text.len());
                    // Over the limit is a delay, not a failure: answered
                    // with how long to wait, and costing nothing, so a
                    // client that waits that long is served. The limit
                    // is the session's (§9), so a resume does not refill
                    // it.
                    // A signature costs two verifications, its certificate's
                    // and its own (`docs/e2e-messages.md` §7).
                    let signed = u32::from(req.params.get("signed").is_some());
                    let sealed = sealed_weight(&req.params);
                    let objects = crate::friends::object_weight(&req)
                        .saturating_add(crate::reactions::targets_weight(&req));
                    // `news_seen`'s timeline form reads and moves every
                    // followed category, as `news_timeline` reads them.
                    let timeline = req.req == "news_seen"
                        && req.params.get("timeline") == Some(&Value::Bool(true));
                    let timeline = u32::from(timeline) * request_weight("news_timeline")
                        .saturating_sub(request_weight("news_seen"));
                    // A request only a `persons` client has is, to any
                        // other, one it never had, and costs what such does.
                    let named = if req.req == "device_end" && !state.persons {
                        "unknown"
                    } else {
                        req.req.as_str()
                    };
                    let cost = request_weight(named)
                        .saturating_add(signed + sealed)
                        .saturating_add(objects)
                        .saturating_add(timeline);
                    let over = ctx.core.spend_request(state.uid, cost).err();
                    let newcomer = matches!(req.req.as_str(), "chat" | "msg" | "news_post")
                        .then(|| ctx.core.newcomer_wait(state.uid))
                        .flatten();
                    let flow = if let Some(wait) = over {
                        instrument::rate_limited(WIRE, "requests");
                        let secs = retry_secs(wait);
                        let out = reply_err_retry(req.id, "rate_limited", "Slow down.", secs);
                        finish(&mut ws_tx, out).await
                    } else if let Some(wait) = newcomer {
                        // identity-registrar.md §7.3: a key new here waits
                        // before it may chat, message or post.
                        instrument::rate_limited(WIRE, "newcomer");
                        let secs = retry_secs(wait);
                        let out = reply_err_retry(req.id, "rate_limited", "You are new here.", secs);
                        finish(&mut ws_tx, out).await
                    } else if req.req == "sync" {
                        // `sync` is the one request that needs the event
                        // channel itself; see `handle_sync`.
                        handle_sync(&ctx, &mut state, &req, &mut ws_tx, &mut events).await
                    } else {
                        dispatch(&ctx, &state, &req, &mut ws_tx, &lag).await
                    };
                    match flow {
                        Flow::Continue => {}
                        Flow::LoggedOut => break Exit::SessionOver("logout"),
                        Flow::Dead => break Exit::ConnectionLost("send_failed"),
                        Flow::Replaced => break Exit::Replaced,
                        Flow::Lagged => break Exit::ConnectionLost("slow_consumer"),
                    }
                }
                Some(Ok(Message::Close(_))) | None => break Exit::ConnectionLost("closed"),
                // A pong (or anything else) is the peer answering the
                // keep-alive; nothing to do with it but note that it
                // came.
                Some(Ok(_)) => heard = tokio::time::Instant::now(),
                Some(Err(e)) => {
                    debug!("ws error: {e}");
                    break Exit::ConnectionLost("io_error");
                }
            },
            _ = ping.tick() => {
                if heard.elapsed() >= PONG_DEADLINE {
                    info!(uid = state.uid, "ng connection silent past the pong deadline");
                    break Exit::ConnectionLost("pong_deadline");
                }
                if !send_frame(&mut ws_tx, Message::Ping(Vec::new())).await {
                    break Exit::ConnectionLost("send_failed");
                }
            }
        }
    };

    instrument::disconnect(
        WIRE,
        match exit {
            Exit::ConnectionLost(why) | Exit::SessionOver(why) => why,
            Exit::Replaced => "replaced",
        },
    );
    match exit {
        Exit::ConnectionLost(_) => {
            // Asked as this connection: one that was taken over while it
            // drained, and then failed, must not detach the session out
            // from under the connection that holds it now.
            match ctx
                .core
                .connection_lost_from(&events, state.uid, ctx.cfg.max_detached_per_addr)
            {
                Some(true) => info!(uid = state.uid, "ng session detached"),
                // Its entry is left for `prune`: a kicked session ends
                // here when its socket went before it heard so.
                Some(false) => info!(uid = state.uid, "ng session ended (no detach)"),
                None => info!(uid = state.uid, "ng connection lost after a takeover"),
            }
        }
        Exit::SessionOver(_) => {
            info!(uid = state.uid, "ng session ended");
        }
        Exit::Replaced => {
            info!(uid = state.uid, "ng connection replaced by a newer one");
            let _ = send_frame(
                &mut ws_tx,
                Message::Close(Some(CloseFrame {
                    code: CloseCode::Policy,
                    reason: "replaced".into(),
                })),
            )
            .await;
        }
    }
}

/// Read frames until a parseable request arrives (or the stream ends),
/// and how long its frame was.
async fn next_request(
    ws_rx: &mut futures_util::stream::SplitStream<Ws>,
) -> Option<(ReqEnvelope, usize)> {
    while let Some(msg) = ws_rx.next().await {
        match msg {
            Ok(Message::Text(text)) => match serde_json::from_str(&text) {
                Ok(req) => return Some((req, text.len())),
                Err(e) => {
                    debug!("bad handshake frame: {e}");
                    return None;
                }
            },
            Ok(Message::Close(_)) | Err(_) => return None,
            Ok(_) => continue,
        }
    }
    None
}

type WsTx = futures_util::stream::SplitSink<Ws, Message>;

/// Why a login did not happen. The backend's own answer, or the identity
/// policy's — which §8.1 calls `denied` and which is not a failed login:
/// an identity socket sends no credentials, so there was nothing to get
/// wrong.
enum Refused {
    Auth(AuthError),
    Denied,
    Backend,
}

async fn handle_login(
    ctx: &NgCtx,
    peer: SocketAddr,
    req: &ReqEnvelope,
    identity: Option<&TransportIdentity>,
    ws_tx: &mut WsTx,
    place: &mut hxd_core::ConnPermit,
) -> Option<(SessState, Events)> {
    // Past the logins the server takes at once, refused at once (§10's
    // `rate_limited`), rather than queued behind the others. Held until
    // the answer is ready, not while it is sent.
    let Some(mut permit) = ctx.core.admit_login(Some(peer.ip())) else {
        let _ = send_frame(
            ws_tx,
            Message::Text(reply_err_retry(req.id, "rate_limited", "Server busy.", 1)),
        )
        .await;
        return None;
    };
    // Absent params is a guest login; *malformed* params is an error, like
    // every other handler — never mistake a client bug for a guest.
    let p: LoginParams = if req.params.is_null() {
        LoginParams::default()
    } else {
        let one = |p: &LoginParams| p.password.is_none() || p.device_token.is_none();
        match serde_json::from_value(req.params.clone()) {
            Ok(p) if identity.is_some() || one(&p) => p,
            _ => {
                let _ = send_frame(
                    ws_tx,
                    Message::Text(reply_err(req.id, "bad_request", "Malformed login.")),
                )
                .await;
                return None;
            }
        }
    };
    let password = p.password.as_deref().unwrap_or_default();
    let by_token = p.device_token.as_deref().filter(|_| identity.is_none());

    // An authenticated socket ignores credentials (§6.2, §8.1): the
    // linked account if there is one (re-read now, so a link made since
    // the token was issued counts), else guest. A socket the identity
    // layer refused never got a token or a certificate admission, so it
    // can't reach here — `new_accounts = deny` is decided there, on
    // every admitting path.
    // A password is a guess until it verifies. An address that has
    // guessed wrong as often as it may is refused before this one is
    // checked, whichever wire the guesses came in on
    // (`Core::login_attempt`). An identity socket's password is not read,
    // and a guest's is empty: neither is a guess, and neither is held to
    // the count. Nor is a device token, which comes with no password:
    // nobody guesses one, and old ones would lock their owner's address out.
    let attempt = match identity {
        Some(_) => None,
        None => match ctx
            .core
            .login_attempt(peer.ip(), &p.login, password.as_bytes())
        {
            Ok(attempt) => Some(attempt),
            Err(wait) => {
                info!("ng login refused: too many failed logins from this address");
                let _ = send_frame(
                    ws_tx,
                    Message::Text(reply_err_retry(
                        req.id,
                        "rate_limited",
                        "Too many failed logins. Try again later.",
                        crate::http::retry_secs(wait),
                    )),
                )
                .await;
                return None;
            }
        },
    };
    let auth = ctx.auth.clone();
    let identity_state = ctx.identity.clone();
    let (login, password) = match identity {
        Some(_) => (String::new(), String::new()),
        None => (p.login.clone(), password.to_owned()),
    };
    let token = by_token.map(str::to_owned);
    let ident = identity.cloned();
    let core = ctx.core.clone();
    let verdict = crate::spawn_blocking("login", move || {
        let account = if let (Some(i), Some(st)) = (ident.as_ref(), identity_state.as_ref()) {
            match st.account_for(i) {
                Ok(Some(account)) => Ok(account),
                Ok(None) => auth
                    .authenticate_stamped(&login, Proof::Plain(password.as_bytes()))
                    .map_err(Refused::Auth),
                // §8.1's own word for this outcome, rather than "login
                // failed": nothing about a login failed — this socket
                // sent no credentials — the server's policy refused the
                // identity, and a client that is told the wrong one
                // will retry with a password it does not need.
                Err(AuthRefused::Backend) => Err(Refused::Backend),
                Err(_) => Err(Refused::Denied),
            }
        } else if let Some(token) = token {
            core.token_login(&login, &token).map_err(Refused::Auth)
        } else {
            auth.authenticate_stamped(&login, Proof::Plain(password.as_bytes()))
                .map_err(Refused::Auth)
        };
        // A linked account's mail is claimed onto the fingerprint before
        // the session starts: the link claimed what there was, but not
        // where the server kept no mail then, or let a session under no key
        // outlive the link.
        if let Ok(StampedAccount { account: a, .. }) = &account {
            if let Some(fp) = a.identity.fingerprint {
                match core.claim_at_login(&a.login, &fp) {
                    Ok(0) => {}
                    Ok(moved) => info!(login = %a.login, moved, "inbox claimed at login"),
                    Err(e) => warn!(login = %a.login, "claiming at login: {e}"),
                }
            }
        }
        account
    })
    .await;
    // Settled as the answer comes in: only a password that did not
    // verify, that named no account, or whose check never answered
    // stays counted.
    if let Some(attempt) = attempt {
        match &verdict {
            Ok(Err(Refused::Auth(AuthError::NoSuchAccount | AuthError::BadProof))) | Err(_) => {
                ctx.core.login_failed(attempt)
            }
            Ok(_) => ctx.core.login_refund(attempt),
        }
    }
    // The blocking task panicked. Nothing was attached, so there is
    // nothing to undo, but the client is owed an answer.
    let Ok(verdict) = verdict else {
        warn!("ng login task failed");
        let _ = send_frame(
            ws_tx,
            Message::Text(reply_err(req.id, "server_error", "Server error.")),
        )
        .await;
        return None;
    };

    let mut read = match verdict {
        Ok(read) => read,
        Err(Refused::Denied) => {
            info!("ng login denied by policy");
            let _ = send_frame(
                ws_tx,
                Message::Text(reply_err(
                    req.id,
                    "denied",
                    "This identity may not log in here.",
                )),
            )
            .await;
            return None;
        }
        Err(Refused::Backend) => {
            warn!("identity account lookup failed");
            let _ = send_frame(
                ws_tx,
                Message::Text(reply_err(req.id, "server_error", "Server error.")),
            )
            .await;
            return None;
        }
        Err(Refused::Auth(e @ (AuthError::NoSuchAccount | AuthError::BadProof))) => {
            info!(login = %p.login, "ng login refused: {e}");
            let _ = send_frame(
                ws_tx,
                Message::Text(reply_err(req.id, "login_failed", "Login failed.")),
            )
            .await;
            return None;
        }
        Err(Refused::Auth(AuthError::Busy)) => {
            info!(login = %p.login, "ng login refused: too many password checks at once");
            let _ = send_frame(
                ws_tx,
                Message::Text(reply_err_retry(req.id, "rate_limited", "Server busy.", 1)),
            )
            .await;
            return None;
        }
        Err(Refused::Auth(AuthError::Backend(e))) => {
            warn!("auth backend failure: {e}");
            let _ = send_frame(
                ws_tx,
                Message::Text(reply_err(req.id, "server_error", "Server error.")),
            )
            .await;
            return None;
        }
    };
    let account = read.account.clone();
    // A ban on the person: the account's login, the identity it links or
    // this socket proved, or the registrar that issued its handle
    // (`docs/moderation.md` §3.5). Told the reason, and until when.
    let fp = account
        .identity
        .fingerprint
        .or_else(|| identity.map(|i| i.fingerprint.0));
    let handle = identity.and_then(|i| i.handle.clone());
    if let Some(hit) = ctx
        .core
        .person_banned(Some(&account.login), fp.as_ref(), handle.as_deref())
    {
        info!(login = %account.login, ban = hit.id, "ng login refused: banned");
        let _ = send_frame(ws_tx, Message::Text(reply_err_banned(req.id, &hit))).await;
        return None;
    }
    // From here the socket is a person's, and counts against its account
    // rather than its address (`hxd_core::limits`) — or is refused when
    // the account holds as many connections as it may, or has been
    // logging in faster than it may. A guest stays its address's.
    if let Err(refused) = ctx
        .core
        .admit_account(place, &account.login, account.is_person())
    {
        info!(login = %account.login, reason = refused.reason(), "ng login refused by its account's limits");
        let _ = send_frame(ws_tx, Message::Text(reply_err_account(req.id, refused))).await;
        return None;
    }
    if account.is_person() {
        permit.logged_in();
    }

    let mut nick = match (&p.nick, account.access.has(bit::USE_ANY_NAME)) {
        (Some(n), true) if !hxd_core::nameless(n) => n.clone(),
        _ => account.name.clone(),
    };
    // The legacy wire truncates a nick to 31 Mac Roman bytes after
    // conversion, and this one is copied into every stored message's
    // `sender_nick` — up to `max_queued` rows per recipient — so it is
    // bounded here rather than only where it is rendered. In characters,
    // because that is what one Mac Roman byte is worth (§8).
    nick.truncate_to_chars(NICK_MAX_CHARS);
    // Whose device this session is, for the requests that are about a
    // device rather than an account: decided here, at login, and kept
    // with the session so a resume cannot change it.
    let device = identity.map(crate::push::DeviceOnSocket::of);
    let sealed = crate::sealed::device(device.as_ref(), p.sealed, ctx.core.clock().unix());
    let label = (p.device_label.as_ref())
        .and_then(Value::as_str)
        .map(str::to_owned);
    // Before the attach, so the session has it from its first moment.
    let issued = match p.remember && identity.is_none() && by_token.is_none() {
        true => remember(ctx, &read, label.clone(), peer.ip()).await,
        false => None,
    };
    if let Some(issued) = &issued {
        read = issued.read.clone();
    }
    let attach = AttachInfo {
        account: Some(Box::new(read)),
        nick,
        icon: p.icon.unwrap_or(128),
        admin: account.access.has(bit::DISCONNECT_USERS),
        access: account.access,
        login: account.login.clone(),
        addr: Some(peer.ip()),
        can_detach: account.can_detach,
        attach_news: account.attach_news,
        set_avatar: account.set_avatar,
        moderate: account.moderate,
        can_spam: account.can_spam,
        manage_rooms: account.manage_rooms,
        set_subject: account.set_subject,
        // The plaintext listener is loopback-only and WSS is mandatory in
        // production (`docs/hotline-ng.md` §9), so ng sockets are
        // encrypted by construction — unless the client told us at
        // `/identity/auth` that it forwards over a cleartext hop (§5.2
        // `downstream`). A client may make itself look less safe than it
        // is, never more, and the `/trtp` path already honoured this.
        transport: hxd_core::Transport {
            // Blanking a rendered line is part of this wire.
            redactions: true,
            joins_rooms: true,
            roles: true,
            encrypted: !identity.is_some_and(|i| i.downstream_cleartext),
            assumed: true,
            identity: identity.map(|i| {
                let signs = signs(ctx, device.as_ref(), p.signs);
                hxd_core::IdentityTag {
                    signs: signs == Some(Signs::Default),
                    can_sign: signs.is_some(),
                    sealed: sealed.clone().map(std::sync::Arc::new),
                    ..i.tag().on_account(account.identity.fingerprint)
                }
            }),
            // Always, when the server has a pipeline at all: an ng
            // client is told what it may ignore rather than asked what
            // it supports, so an event with a `media` object is safe to
            // send to any of them (`docs/inline-media.md` §5.2). A
            // client that renders nothing for it is a client that
            // renders the text, which is what a classic one does too.
            inline_media: ctx.core.media_enabled(),
            // Only for a client that said it speaks the friend family,
            // so one that did not is sent nothing new (§7.5).
            messaging: p.messaging && ctx.core.messaging_enabled(),
            // Capability bits 8 and 17 are the classic wire's alone.
            messenger_session: false,
            echoes_own_lines: false,
            // A device of the identity the account links, which may sign
            // messages, asked for by a client that speaks the family
            // (§7.5); whether the account takes part is the domain's.
            friendships: p.friendships
                && p.messaging
                && ctx.core.messaging_enabled()
                && identity.is_some_and(|i| {
                    account.identity.fingerprint == Some(i.fingerprint.0)
                        && i.tag().device_cert.is_some()
                }),
            guest_identities: p.guest_identities && p.messaging && ctx.core.messaging_enabled(),
            replies: p.replies && !crate::replies::targets(ctx).is_empty(),
            reactions: p.reactions && !crate::reactions::targets(ctx).is_empty(),
            emoji: p.emoji && ctx.core.emoji_policy().is_some(),
            ng: true,
            persons: p.persons && ctx.core.groups_persons(),
        },
        has_inbox: account.has_inbox,
        is_person: account.is_person(),
        // ng has `msg_read`; a client says for itself when it has read
        // something, and delivery is not that.
        reads_on_delivery: false,
        // The account's link first, the socket's identity only where
        // there is none — see `AttachInfo::identity`. A mailbox belongs
        // to the account, so it is the same mailbox whether its owner
        // arrived with a password or with their key; the transport's
        // fingerprint stands in only for an identity user admitted as a
        // guest, which gives that session something to be blocked by
        // without giving it a mailbox it must not have.
        identity: account
            .identity
            .fingerprint
            .or_else(|| identity.map(|i| i.fingerprint.0)),
        // Only `Core::start_system_session` ever sets this: a login
        // cannot ask to be the server.
        system: false,
    };
    let attach_friendships = attach.transport.friendships;
    let attach_guest_identities = attach.transport.guest_identities;
    let replies = attach.transport.replies;
    let reactions = attach.transport.reactions;
    let emoji = attach.transport.emoji;
    let persons = attach.transport.persons;
    let (uid, events) = match ctx.core.attach(attach) {
        Ok(attached) => attached,
        Err(refused) => {
            let reply = match refused {
                AttachRefused::Full => reply_err(req.id, "server_full", "Server full."),
                AttachRefused::Key(hxd_core::KeyRefusal::Revoked) => {
                    reply_err_revoked(req.id, None)
                }
                AttachRefused::Key(hxd_core::KeyRefusal::BelowFloor(floor)) => {
                    reply_err_revoked(req.id, Some(floor))
                }
                AttachRefused::Key(hxd_core::KeyRefusal::Unrevoked) => {
                    reply_err(req.id, "denied", "This key is not admitted here.")
                }
                AttachRefused::Account(why) => {
                    info!(login = %account.login, "ng login refused while attaching: {why}");
                    reply_err(req.id, "login_failed", "Login failed.")
                }
                AttachRefused::Relinked => {
                    info!(login = %account.login, "ng login refused: its account's link changed as it attached");
                    reply_err_retry(req.id, "rate_limited", "Server busy.", 1)
                }
                AttachRefused::Server(why) => {
                    warn!(login = %account.login, "ng login refused while attaching: {why}");
                    reply_err(req.id, "server_error", "Server error.")
                }
            };
            let _ = send_frame(ws_tx, Message::Text(reply)).await;
            return None;
        }
    };
    // Ended, not detached, until the client has its token: a session
    // nobody can resume would only hold a detached place.
    let held = ctx.core.hold(uid, &events, None);
    // Asked again now the session is on the roster: a ban placed since
    // the check above found no session to end. Ended here, before it is
    // announced or given a token.
    if let Some(hit) = ctx.core.end_if_banned(uid) {
        info!(login = %account.login, ban = hit.id, "ng login refused: banned while attaching");
        let _ = send_frame(ws_tx, Message::Text(reply_err_banned(req.id, &hit))).await;
        return None;
    }
    // Before it is announced, so its first device entry carries it.
    if let Some(label) = &label {
        ctx.core.label_device(uid, label);
    }
    // ng has no agreement dance: announce immediately (the snapshot below
    // then includes self), with the owner's avatar already on it.
    if ctx.core.avatar_policy().is_some() {
        off_reactor(&ctx.core, move |c| c.restore_avatar(uid)).await;
    }
    ctx.core.announce(uid);

    let Some((session_id, token)) = ctx.registry.issue(&ctx.core, uid, device.clone()) else {
        warn!(uid, "ng login could not issue a session token");
        ctx.core.end_session(uid);
        let _ = send_frame(
            ws_tx,
            Message::Text(reply_err(req.id, "server_error", "Server error.")),
        )
        .await;
        return None;
    };

    let Some(me) = ctx.core.self_view(uid) else {
        ctx.core.end_session(uid);
        ctx.registry.remove(&session_id);
        let _ = send_frame(
            ws_tx,
            Message::Text(reply_err(req.id, "server_error", "Server error.")),
        )
        .await;
        return None;
    };
    // The roster here, before anything is awaited, so it is the roster
    // the events from seq 1 change (docs/hotline-ng.md §6.1). Kept as
    // the domain's own records and made JSON only at the end: a login
    // storm holding a JSON tree of every user for each login waiting on
    // the blocking pool below held gigabytes.
    let (users, devices) = ctx.core.roster_for(uid);
    let detach = if account.can_detach {
        json!({ "grace": ctx.cfg.grace.as_secs() })
    } else {
        serde_json::Value::Null
    };
    let mut server = json!({
        "name": ctx.cfg.server_name,
        "subject": ctx.core.public_subject(),
    });
    if let Some(agreement) = &ctx.cfg.agreement {
        server["agreement"] = json!(agreement);
    }
    let mut me_json = self_json(&me);
    // A fact about this session, not a bitmap position: the client shows
    // the moderation controls (docs/moderation.md §2).
    if account.moderate {
        me_json["moderator"] = json!(true);
    }
    // Likewise the room management controls (docs/chat-rooms.md §7.1).
    if account.manage_rooms && ctx.core.rooms_enabled() {
        me_json["manage_rooms"] = json!(true);
    }
    if let Some(i) = identity {
        let (signs, sealed) = (
            me_json["identity"]["signs"].clone(),
            me_json["identity"]["sealed"].clone(),
        );
        // `age` and `outcome` are for the user themself, never the roster.
        // The outcome reflects the account this session actually landed
        // on, which can differ from the token's if a link was made in
        // between.
        let outcome = if account.identity.fingerprint == Some(i.fingerprint.0) {
            if i.outcome == Outcome::Created {
                "created"
            } else {
                "linked"
            }
        } else {
            i.outcome.as_str()
        };
        me_json["identity"] = json!({
            "fingerprint": i.fingerprint.to_string(),
            "handle": i.handle,
            "age": i.age,
            "outcome": outcome,
            "account": if account.login == "guest" { Value::Null } else { json!(account.login) },
        });
        if !signs.is_null() {
            me_json["identity"]["signs"] = signs;
        }
        if !sealed.is_null() {
            me_json["identity"]["sealed"] = sealed;
        }
    }
    // `identity` is a property of the server, not of the config's
    // extension list: it's on whenever the identity endpoints are.
    let mut caps = ctx.cfg.caps.clone();
    if ctx.identity.is_some() && !caps.iter().any(|c| c == "identity") {
        caps.push("identity".into());
    }
    // Likewise `media`: it is on whenever a pipeline is configured, and
    // a client that sees it knows `POST /media` will answer.
    if ctx.core.media_enabled() && !caps.iter().any(|c| c == "media") {
        caps.push("media".into());
    }
    // And `news`, whenever there is a tree to read.
    if ctx.core.news_enabled() && !caps.iter().any(|c| c == "news") {
        caps.push("news".into());
    }
    // And `push`, whenever a gateway is configured: a client that sees
    // it knows `push_register` will answer, and one that does not knows
    // not to ask its user for a permission it could not use.
    if ctx.push.is_some() && !caps.iter().any(|c| c == "push") {
        caps.push("push".into());
    }
    // And `avatars`, whenever the domain has them: `PUT /avatar` answers.
    if ctx.core.avatar_policy().is_some() && !caps.iter().any(|c| c == "avatars") {
        caps.push("avatars".into());
    }
    // And `accounts`, whenever accounts can be administered here, and
    // `roles` with it: the roles file is always configured, and an absent
    // one is `everyone` granting nothing.
    if ctx.core.accounts_enabled() && !caps.iter().any(|c| c == "accounts") {
        caps.push("accounts".into());
    }
    if ctx.core.accounts_enabled() && !caps.iter().any(|c| c == "roles") {
        caps.push("roles".into());
    }
    // And `pronouns`, wherever an account keeps some to show.
    if ctx.core.pronouns_enabled() && !caps.iter().any(|c| c == "pronouns") {
        caps.push("pronouns".into());
    }
    // And `rooms`, unless `[rooms] enabled = false`.
    if ctx.core.rooms_enabled() && !caps.iter().any(|c| c == "rooms") {
        caps.push("rooms".into());
    }
    // And `banner`, whenever there is one to show.
    if ctx.banner.is_some() && !caps.iter().any(|c| c == "banner") {
        caps.push("banner".into());
    }
    // And `chat_guid` always: a client that finds it may send a line
    // again under its guid, where to a server without it a retry is a
    // second line.
    if !caps.iter().any(|c| c == "chat_guid") {
        caps.push("chat_guid".into());
    }
    if ctx.core.remembers_devices() && !caps.iter().any(|c| c == "device_tokens") {
        caps.push("device_tokens".into());
    }
    if crate::signed::offered(ctx) && !caps.iter().any(|c| c == "signed") {
        caps.push("signed".into());
    }
    if ctx.core.messaging_enabled() && !caps.iter().any(|c| c == "messaging") {
        caps.push("messaging".into());
    }
    // Listed only where asked for, so a login that never asks is
    // answered as it always was (§7.5).
    if attach_friendships && ctx.core.takes_part(uid) {
        caps.push("friendships".into());
    }
    if attach_guest_identities && ctx.core.takes_part(uid) {
        caps.push("guest_identities".into());
    }
    if replies {
        caps.push("replies".into());
    }
    if reactions {
        caps.push("reactions".into());
    }
    if emoji {
        caps.push("emoji".into());
    }
    if persons {
        caps.push("persons".into());
    }
    let mut ok = json!({
        "session": session_id,
        "token": token,
        "self": me_json,
        "server": server,
        "detach": detach,
        // Always present, empty when this build offers no extensions:
        // absent and empty mean the same thing, and one shape is one
        // less case for a client to get wrong.
        "caps": caps,
        "seq": 0,
    });
    // Only one the session took: another has been revoked since.
    let issued = issued.filter(|_| ctx.core.session_token(uid).is_some());
    if let Some(issued) = &issued {
        ok["device_token"] = json!(issued.told);
    }
    if let Some(signs) = signs(ctx, device.as_ref(), p.signs) {
        ok["signs"] = json!(signs.as_str());
    }
    if sealed.is_some() {
        ok["sealed"] = json!(true);
    }
    // The ceilings, so a client configures its encoders before the first
    // join rather than discovering them by rejection. Present only when
    // video is — `"video"` never appears in `caps` without `"voice"`,
    // and this object never appears without `"video"`.
    if ctx.core.video_enabled() {
        ok["video"] = video_limits_json(&ctx.core.video_config());
    }
    // What is waiting, so a client can render a badge before any of it
    // arrives. Absent on a server with no inbox, like the video block.
    if ctx.core.inbox_enabled() {
        let counts = off_reactor(&ctx.core, move |c| c.inbox_counts(uid))
            .await
            // `None` is the blocking task itself failing — a panic in
            // the store. Same empty badge, and worth the same line in
            // the log as a store error, or a panicked count is the one
            // failure here nothing records.
            .unwrap_or_else(|| {
                warn!(
                    uid,
                    "inbox counts panicked at login; reporting an empty badge"
                );
                Ok(Default::default())
            })
            .unwrap_or_else(|e| {
                // A store that would not answer becomes an empty badge:
                // there is no shape in the login reply for "unknown",
                // and refusing the login over a count would be worse.
                // But an empty badge on a full mailbox is a lie, so it
                // is said here as well as in the domain's own log.
                warn!(
                    uid,
                    "inbox counts unavailable at login: {e:?}; reporting an empty badge"
                );
                Default::default()
            });
        ok["inbox"] = json!({ "unread": counts.unread, "total": counts.total });
    }
    if let Some(history) = ctx.core.history_policy() {
        ok["history"] = json!({
            "max_lines": history.max_lines,
            "max_days": history.max_days,
        });
    }
    // The pipeline's ceilings, so a file picker can filter and a
    // pre-flight can refuse locally instead of spending an upload to
    // find out (`docs/inline-media.md` §8.1).
    if let Some(cfg) = ctx.core.media_config() {
        ok["media"] = crate::media::limits_json(cfg);
    }
    if let Some(policy) = ctx.core.avatar_policy() {
        ok["avatars"] = crate::avatar::limits_json(&policy);
    }
    // What this session may change in the file area. Present exactly
    // when the `files` cap is.
    if let Some(files) = ctx.files.as_ref() {
        ok["files"] = crate::files::login_json(files, account.access);
    }
    // What this session may do with the news, and the ceilings it will
    // be held to. Present exactly when the `news` cap is. Off the
    // reactor, because its unread badge is a store read.
    let news = off_reactor(&ctx.core, move |c| crate::news::login_json(c, uid))
        .await
        .flatten();
    if let Some(news) = news {
        ok["news"] = news;
    }
    // What this session may do, for a client deciding what to offer.
    if ctx.core.accounts_enabled() {
        ok["accounts"] = crate::accounts::access_json(account.access);
    }
    if let Some(roles) = crate::accounts::roles_block(&ctx.core, uid) {
        ok["roles"] = roles;
    }
    // Open reports, for a moderator's badge (docs/moderation.md §4.5).
    let moderation = off_reactor(&ctx.core, move |c| crate::moderation::login_json(c, uid))
        .await
        .flatten();
    if let Some(moderation) = moderation {
        ok["moderation"] = moderation;
    }
    // What this session would be pushed at, offered only to a session
    // with a mailbox — a guest has nothing durable to be notified about,
    // so it is never asked for a notification permission.
    if let Some(push) = crate::push::login_json(ctx, account.has_inbox) {
        ok["push"] = push;
    }
    if let Some(banner) = ctx.banner.as_deref() {
        ok["banner"] = crate::banner::login_json(banner);
    }
    if let Some(rooms) = crate::rooms::login_json(&ctx.core, uid) {
        ok["rooms"] = rooms;
    }
    let messaging = off_reactor(&ctx.core, move |c| crate::friends::login_json(c, uid))
        .await
        .flatten();
    if let Some(messaging) = messaging {
        ok["messaging"] = messaging;
    }
    if replies {
        ok["replies"] = json!({ "targets": crate::replies::targets(ctx) });
    }
    if reactions {
        ok["reactions"] = crate::reactions::login_json(ctx);
    }
    if let Some(block) = emoji.then(|| crate::emoji::login_json(&ctx.core)).flatten() {
        ok["emoji"] = block;
    }
    let reply = reply_ok_with_roster(req.id, ok, &users, &devices);
    drop((users, devices));
    drop(permit);
    if !send_frame(ws_tx, Message::Text(reply)).await {
        // The client never learned it was logged in; a ghost session with
        // no transport (and a leaked token) must not linger.
        ctx.core.end_session(uid);
        ctx.registry.remove(&session_id);
        return None;
    }
    if let Some(issued) = issued {
        issued.keep();
    }
    info!(uid, login = %account.login, "ng logged in");
    if by_token.is_some() {
        off_reactor(&ctx.core, move |c| c.tokens_tick(Some(uid))).await;
    }
    // Mail from before this login, after the client has the roster it
    // needs to make sense of who sent it.
    off_reactor(&ctx.core, move |c| c.flush_inbox(uid)).await;

    Some((
        SessState {
            uid,
            serial: ctx.registry.serial(&session_id).unwrap_or_default(),
            _held: {
                drop(held);
                ctx.core
                    .hold(uid, &events, Some(ctx.cfg.max_detached_per_addr))
            },
            session_id,
            access: account.access,
            device,
            file_list: account.file_list,
            file_getinfo: account.file_getinfo,
            set_subject: account.set_subject,
            replies,
            reactions,
            emoji,
            persons,
        },
        events,
    ))
}

/// How long a login that asked for a device token waits for it: the
/// account commits' own deadline is longer, and a login goes on without.
const ISSUE_WAIT: Duration = Duration::from_secs(2);

/// How many may be under way, those nobody waits for any longer among
/// them: more than the logins in progress by default, so one goes without
/// only where the store has stalled, and then they leave the blocking
/// pool to everyone else.
static ISSUES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);

/// A device token issued to a login and not yet told. Revoked when it is
/// dropped, wherever that login ends and however late the store answers:
/// nobody would hold it, and it would take one of its account's places.
struct Issued {
    core: std::sync::Arc<hxd_core::Core>,
    /// What the login attaches with.
    read: StampedAccount,
    told: String,
    kept: bool,
}

impl Issued {
    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Issued {
    fn drop(&mut self) {
        let Some(hxd_core::accounts::SessionToken::Issued(selector)) = self.read.token else {
            return;
        };
        // No runtime is a server stopping.
        let Some(rt) = (!self.kept).then(tokio::runtime::Handle::try_current) else {
            return;
        };
        let (core, login) = (self.core.clone(), self.read.account.login.clone());
        let revoke = move || {
            if let Err(e) = core.revoke_token(&login, selector) {
                warn!(%login, "a device token nobody was told stays until it expires: {e}");
            }
        };
        if let Ok(rt) = rt {
            rt.spawn_blocking(hxd_core::instrument::blocking("login", revoke));
        }
    }
}

/// A device token for the password login that read `read`; `None` where
/// its account may have none or the store did not answer in time, and the
/// login goes on without.
async fn remember(
    ctx: &NgCtx,
    read: &StampedAccount,
    label: Option<String>,
    addr: std::net::IpAddr,
) -> Option<Issued> {
    let Ok(place) = ISSUES.try_acquire() else {
        warn!("no device token for a login that asked: too many wait for the store");
        return None;
    };
    let (core, mut read) = (ctx.core.clone(), read.clone());
    let issue = crate::spawn_blocking("login", move || {
        let _place = place;
        if let Some(fp) = read.account.identity.fingerprint {
            crate::registrars::install_kept_floor(&core, fp)?;
        }
        let label = label.as_deref().and_then(hxd_core::coalesce::device_label);
        let told = core.issue_token(&mut read, label, Some(addr))?;
        Ok::<_, hxd_core::StoreError>(told.map(|told| Issued {
            core,
            read,
            told,
            kept: false,
        }))
    });
    match tokio::time::timeout(ISSUE_WAIT, issue).await {
        Ok(Ok(Ok(issued))) => issued,
        Ok(Ok(Err(e))) => {
            warn!("no device token for a login that asked: {e}");
            None
        }
        Ok(Err(_)) | Err(_) => {
            warn!("no device token for a login that asked: the store did not answer");
            None
        }
    }
}

/// A resume of a session that is gone, told what ended it where that is
/// known (§6.2): told only that it expired, a client would log in again
/// and undo an end, a kick or a ban.
fn resume_gone(id: u64, ended: Option<hxd_core::EndedBy>) -> String {
    match ended {
        Some(hxd_core::EndedBy::Ended) => reply_err(
            id,
            "ended",
            "This device was ended by another of your devices.",
        ),
        Some(hxd_core::EndedBy::SignedOut) => {
            reply_err(id, "signed_out", "This device was signed out.")
        }
        Some(hxd_core::EndedBy::Kicked) => reply_err(id, "kicked", "You were disconnected."),
        Some(hxd_core::EndedBy::Revoked) => reply_err_revoked(id, None),
        Some(hxd_core::EndedBy::BelowFloor(floor)) => reply_err_revoked(id, Some(floor)),
        Some(hxd_core::EndedBy::Banned(hit)) => reply_err_banned(id, &hit),
        None => reply_err(id, "session_expired", "Session expired; log in again."),
    }
}

async fn handle_resume(
    ctx: &NgCtx,
    req: &ReqEnvelope,
    ws_tx: &mut WsTx,
    place: &mut hxd_core::ConnPermit,
) -> Option<(SessState, Events)> {
    let Ok(p) = serde_json::from_value::<ResumeParams>(req.params.clone()) else {
        let _ = send_frame(
            ws_tx,
            Message::Text(reply_err(req.id, "bad_request", "Malformed resume.")),
        )
        .await;
        return None;
    };
    let uid = match ctx
        .registry
        .resume(&ctx.core, &p.session, &p.token, ctx.cfg.grace)
    {
        Ok(uid) => uid,
        // Ended or kicked while away, a resume says so: told it lapsed, a
        // client would log in again and undo it.
        Err(ended) => {
            let _ = send_frame(ws_tx, Message::Text(resume_gone(req.id, ended))).await;
            return None;
        }
    };

    // A ban on the person placed while the session was away: the token
    // is no way back past it (`docs/moderation.md` §3.5). An address ban
    // was asked at the HTTP layer, of this connection's address. The
    // session ends, rather than waiting out its grace detached.
    if let Some(hit) = ctx.core.end_if_person_banned(uid) {
        ctx.registry.remove(&p.session);
        info!(uid, ban = hit.id, "ng resume refused: banned");
        let _ = send_frame(ws_tx, Message::Text(reply_err_banned(req.id, &hit))).await;
        return None;
    }
    // A resumed session is its account's, as a logged-in one is: this
    // socket leaves its address's count for the account's, or is refused
    // and the session is left as it was for another try. Asked before
    // the session is touched, so a refusal changes nothing about it.
    if let Err(refused) = ctx.core.admit_resume(place, uid) {
        info!(
            uid,
            reason = refused.reason(),
            "ng resume refused by its account's limits"
        );
        let _ = send_frame(ws_tx, Message::Text(reply_err_account(req.id, refused))).await;
        return None;
    }
    // Before the replay is taken, so what it holds sealed for a session
    // that no longer says it can open it is already the placeholder.
    let device = ctx.registry.device(&p.session);
    let sealed = crate::sealed::device(device.as_ref(), p.sealed, ctx.core.clock().unix());
    let signs = signs(ctx, device.as_ref(), p.signs);
    let marks = (signs == Some(Signs::Default), signs.is_some());
    let (events, replay) = match ctx
        .core
        .resume_sealed(uid, p.last_seq, sealed.clone(), marks)
    {
        Resume::Replayed(rx, replay) => (rx, Some(replay)),
        Resume::ResyncRequired(rx) => (rx, None),
        // Ended between the token's check and here: asked again, it
        // says why.
        Resume::Gone => {
            let ended = ctx
                .registry
                .resume(&ctx.core, &p.session, &p.token, ctx.cfg.grace)
                .err()
                .flatten();
            let _ = send_frame(ws_tx, Message::Text(resume_gone(req.id, ended))).await;
            return None;
        }
    };
    let held = ctx
        .core
        .hold(uid, &events, Some(ctx.cfg.max_detached_per_addr));
    let access = ctx.core.access_of(uid).unwrap_or_default();
    // The `[extra]` flags live in the account rather than on the roster, so
    // a resume reads them again, under the session's mask: the session
    // outlived its connection, not its account. An account that can no
    // longer be read gets none of them.
    let auth = ctx.auth.clone();
    let login = ctx.core.own_details(uid).map(|details| details.login);
    let mask = ctx.core.mask_of(uid);
    let account = crate::spawn_blocking("login", move || {
        login.and_then(|login| auth.lookup(&login).ok())
    })
    .await
    .ok()
    .flatten()
    .map(|account| account.masked(&mask));
    let state = SessState {
        uid,
        serial: ctx.registry.serial(&p.session).unwrap_or_default(),
        _held: held,
        session_id: p.session.clone(),
        access,
        // The device the session logged in as, whatever this socket did
        // or did not present: the token proves continuity, and the
        // certificate's rights are the session's.
        device,
        file_list: account.as_ref().is_some_and(|account| account.file_list),
        file_getinfo: account.as_ref().is_some_and(|account| account.file_getinfo),
        set_subject: account.as_ref().is_some_and(|account| account.set_subject),
        replies: ctx.core.user(uid).is_some_and(|u| u.transport.replies),
        reactions: ctx.core.user(uid).is_some_and(|u| u.transport.reactions),
        emoji: ctx.core.user(uid).is_some_and(|u| u.transport.emoji),
        persons: ctx.core.user(uid).is_some_and(|u| u.transport.persons),
    };

    // From here the session is attached: any send failure means the new
    // transport died mid-handshake, and the session must go back through
    // the connection-lost policy (detach or end) rather than sit live
    // with a dropped receiver.
    let lost = |ctx: &NgCtx| {
        if !ctx.core.connection_lost(uid, ctx.cfg.max_detached_per_addr) {
            ctx.registry.remove(&p.session);
        }
    };
    match replay {
        Some(replay) => {
            let Some(me) = ctx.core.self_view(uid) else {
                lost(ctx);
                return None;
            };
            let mut ok = json!({ "replay": replay.len(), "self": self_json(&me) });
            if let Some(signs) = signs {
                ok["signs"] = json!(signs.as_str());
            }
            if sealed.is_some() {
                ok["sealed"] = json!(true);
            }
            if !send_frame(ws_tx, Message::Text(reply_ok(req.id, ok))).await {
                lost(ctx);
                return None;
            }
            for se in &replay {
                if !send_frame(
                    ws_tx,
                    Message::Text(event_json(se, state.replies, state.emoji)),
                )
                .await
                {
                    lost(ctx);
                    return None;
                }
            }
            info!(uid, replayed = replay.len(), "ng resumed");
        }
        None => {
            // The session is attached and live, but the gap is gone —
            // the client follows with `sync` on this same connection.
            let err = reply_err(
                req.id,
                "resync_required",
                "Event gap unrecoverable; sync required.",
            );
            if !send_frame(ws_tx, Message::Text(err)).await {
                lost(ctx);
                return None;
            }
            info!(uid, "ng resumed with resync required");
            // **No flush here.** The client has been told to `sync`, and
            // the seq that reply reports is past whatever this flush
            // would emit — so the events would be marked delivered and
            // then skipped, which is the one way a stored message can be
            // lost outright. `sync` flushes, after its own reply.
            return Some((state, events));
        }
    }
    // Anything that arrived while this session had no connection at all
    // is in the inbox, not the replay buffer — one message, one place.
    off_reactor(&ctx.core, move |c| c.flush_inbox(uid)).await;
    Some((state, events))
}

/// Run a domain call that touches the message store off the reactor.
///
/// `Core` is synchronous all the way down (`hxd_core::inbox` explains
/// why), so `msg`, `msg_login`, `flush_inbox` and every `inbox_*` call is
/// rusqlite with a five-second busy timeout and `synchronous = FULL`
/// fsyncs — plus, for `msg_login`, the accounts-directory read behind
/// `inbox_account`. On a tokio worker one slow disk, or an external
/// `sqlite3` holding a write lock, stalls every session that worker is
/// carrying. This file already does exactly this for `authenticate`.
pub(crate) async fn off_reactor<T: Send + 'static>(
    core: &std::sync::Arc<hxd_core::Core>,
    f: impl FnOnce(&hxd_core::Core) -> T + Send + 'static,
) -> Option<T> {
    let core = core.clone();
    crate::spawn_blocking("ng", move || f(&core)).await.ok()
}

/// `Core::device_end`, off the reactor: it commits.
async fn end_device(
    core: &std::sync::Arc<hxd_core::Core>,
    uid: hxd_core::Uid,
    device: u64,
) -> Result<(), DeviceRefusal> {
    (off_reactor(core, move |core| core.device_end(uid, device)).await)
        .unwrap_or(Err(DeviceRefusal::Failed))
}

/// Parse a request's `params` where every field is optional, so that
/// omitting `params` altogether means the same as sending `{}`. Serde will
/// not build a struct from a JSON null, which is what an absent `params`
/// arrives as; without this, "no params" is `bad_request` for exactly the
/// requests that need none.
pub(crate) fn params_or_default<T: serde::de::DeserializeOwned + Default>(
    params: &Value,
) -> Result<T, serde_json::Error> {
    if params.is_null() {
        Ok(T::default())
    } else {
        serde_json::from_value(params.clone())
    }
}

/// Send one frame and continue, for the handful of places that answer
/// before the dispatch table's single exit.
async fn finish(ws_tx: &mut WsTx, out: String) -> Flow {
    if !send_frame(ws_tx, Message::Text(out)).await {
        return Flow::Dead;
    }
    Flow::Continue
}

enum Flow {
    Continue,
    LoggedOut,
    Dead,
    Replaced,
    /// The client fell a whole channel behind; the connection goes.
    Lagged,
}

/// Write one frame, giving up if the socket will not take it.
///
/// A send that never completes is the same peer the pong deadline is
/// about — one that stopped reading — and without a bound on it that
/// deadline never runs: the loop is parked inside `send`, and the arm
/// that would notice the silence does not get a turn. In a busy room
/// that is the ordinary shape of the failure, not an exotic one: the
/// kernel buffer fills, the next event blocks, and the session lives
/// until TCP gives up. Same window as a missed pong, for the same peer.
///
/// `false` means the connection is gone, which every caller already
/// treats as the end of it.
/// Past this many bytes a batch of events takes no more of what is
/// queued behind it (`send_events`).
const WRITE_BATCH: usize = 64 << 10;

/// How long after one batch of events a connection being sent a trickle
/// waits before the next, to send what arrives meanwhile with it. A frame
/// to an idle connection goes at once, and so does a backlog; a flush per
/// event was most of what a login storm cost.
const COALESCE: std::time::Duration = std::time::Duration::from_millis(2);

/// Send `first` and whatever else is already queued behind it, in one
/// flush: one per event was most of what a login storm cost, every join
/// and part being an event to everyone present. A kick is the batch's
/// last word. The way the connection ends, if it does.
async fn send_events(
    ctx: &NgCtx,
    state: &mut SessState,
    first: hxd_core::SeqEvent,
    events: &mut Events,
    ws_tx: &mut WsTx,
    lag: &hxd_core::Lag,
) -> Option<Exit> {
    instrument::queue_depth(WIRE, events.len());
    let mut kicked = ended_by(&first.event);
    state.note(&first.event);
    let mut batch = vec![event_json(&first, state.replies, state.emoji)];
    let mut bytes = batch[0].len();
    while kicked.is_none() && bytes < WRITE_BATCH {
        let Ok(se) = events.try_recv() else { break };
        kicked = ended_by(&se.event);
        state.note(&se.event);
        let text = event_json(&se, state.replies, state.emoji);
        bytes += text.len();
        batch.push(text);
    }
    // The cut can come while this send is blocked on the very client it
    // is about.
    let sent = tokio::select! {
        sent = send_texts(ws_tx, batch) => sent,
        _ = lag.wait() => {
            info!(uid = state.uid, "not keeping up; disconnecting");
            return Some(Exit::ConnectionLost("slow_consumer"));
        }
    };
    // A kick ends the session whether or not the client heard about it:
    // failing the send is no way to stay.
    if let Some(why) = kicked {
        end_kicked(ctx, state, ws_tx, why).await;
        return Some(Exit::SessionOver(why));
    }
    (!sent).then_some(Exit::ConnectionLost("send_failed"))
}

/// Send several text frames with one flush, all of it bounded by the pong
/// deadline as one send is.
async fn send_texts(ws_tx: &mut WsTx, texts: Vec<String>) -> bool {
    if texts.len() == 1 {
        let text = texts.into_iter().next().unwrap_or_default();
        return send_frame(ws_tx, Message::Text(text)).await;
    }
    let (count, bytes) = (texts.len(), texts.iter().map(String::len).sum());
    let took = instrument::Timer::start();
    let sent = timeout(PONG_DEADLINE, async {
        for text in texts {
            ws_tx.feed(Message::Text(text)).await?;
        }
        ws_tx.flush().await
    })
    .await;
    instrument::socket_write(WIRE, took);
    match sent {
        Ok(Ok(())) => {
            instrument::frames(WIRE, Dir::Out, Kind::Name("text"), count, bytes);
            true
        }
        Ok(Err(e)) => {
            debug!("ng send failed: {e}");
            false
        }
        Err(_) => {
            info!("ng send blocked past the pong deadline");
            false
        }
    }
}

async fn send_frame(ws_tx: &mut WsTx, msg: Message) -> bool {
    let (kind, len) = match &msg {
        Message::Text(t) => ("text", t.len()),
        Message::Binary(b) => ("binary", b.len()),
        Message::Ping(_) | Message::Pong(_) => ("ping", 0),
        Message::Close(_) => ("close", 0),
        Message::Frame(_) => ("frame", 0),
    };
    let took = instrument::Timer::start();
    let sent = timeout(PONG_DEADLINE, ws_tx.send(msg)).await;
    instrument::socket_write(WIRE, took);
    if matches!(sent, Ok(Ok(()))) {
        instrument::frame(WIRE, Dir::Out, Kind::Name(kind), len);
    }
    match sent {
        Ok(Ok(())) => true,
        Ok(Err(e)) => {
            debug!("ng send failed: {e}");
            false
        }
        Err(_) => {
            info!("ng send blocked past the pong deadline");
            false
        }
    }
}

/// Whether `ev` ends the session, and the close reason it goes with:
/// `ended` apart from `kicked`, and both apart from a takeover's
/// `replaced`, after which a client resumes or logs in again.
fn ended_by(ev: &hxd_core::Event) -> Option<&'static str> {
    match ev {
        hxd_core::Event::Kicked => Some("kicked"),
        hxd_core::Event::Ended => Some("ended"),
        hxd_core::Event::Relinked => Some("relinked"),
        hxd_core::Event::SignedOut => Some("signed_out"),
        _ => None,
    }
}

/// End a session the domain kicked or ended: the event has already gone
/// out, and this is the teardown that follows it.
async fn end_kicked(ctx: &NgCtx, state: &SessState, ws_tx: &mut WsTx, why: &'static str) {
    // Its entry stays for `prune`, so a resume from a client that missed
    // the close is told why too.
    ctx.core.end_session(state.uid);
    let _ = send_frame(
        ws_tx,
        Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: why.into(),
        })),
    )
    .await;
}

/// `sync` (`docs/hotline-ng.md` §6): the roster snapshot and the seq the
/// client continues from, then the mail it missed.
///
/// It lives here rather than in `dispatch` because it is the one request
/// that has to reach the event channel. The `seq` this reply reports is
/// what the client will treat as "everything up to here is accounted
/// for", so nothing at or below it may arrive afterwards — and events
/// already handed to this session were sitting in the channel, behind a
/// reply that shares their sink. Snapshotting the seq and then draining
/// everything at or below it makes the promise true rather than likely;
/// whatever is stamped after the snapshot gets a later seq by construction.
async fn handle_sync(
    ctx: &NgCtx,
    state: &mut SessState,
    req: &ReqEnvelope,
    ws_tx: &mut WsTx,
    events: &mut Events,
) -> Flow {
    // `Outbox::push` assigns the seq and sends the event while holding the
    // same roster lock `current_seq` takes. Therefore every event at or
    // below this snapshot is already in `events`, and every later enqueue
    // has a higher seq. Moving that send outside the lock would reopen MS9.
    let mut seq = ctx.core.current_seq(state.uid).unwrap_or(0);
    let mut kicked = None;
    loop {
        match events.try_recv() {
            Ok(se) => {
                seq = seq.max(se.seq);
                kicked = kicked.or(ended_by(&se.event));
                state.note(&se.event);
                if !send_frame(
                    ws_tx,
                    Message::Text(event_json(&se, state.replies, state.emoji)),
                )
                .await
                {
                    return Flow::Dead;
                }
            }
            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                return if events.lagged() {
                    Flow::Lagged
                } else {
                    Flow::Replaced
                };
            }
        }
    }
    if let Some(why) = kicked {
        end_kicked(ctx, state, ws_tx, why).await;
        return Flow::LoggedOut;
    }
    let mut ok = json!({
        "server": {
            "name": ctx.cfg.server_name,
            "subject": ctx.core.public_subject(),
        },
        "seq": seq,
    });
    // An `account_changed` the gap swallowed is said again here, from
    // the roster, which the gap did not touch.
    state.access = ctx.core.access_of(state.uid).unwrap_or(state.access);
    if ctx.core.accounts_enabled() {
        ok["accounts"] = crate::accounts::access_json(state.access);
        if ctx.core.rooms_enabled() && ctx.core.manages_rooms(state.uid) {
            ok["accounts"]["manage_rooms"] = json!(true);
        }
        if ctx.core.is_moderator(state.uid) {
            ok["accounts"]["moderator"] = json!(true);
        }
    }
    // The roles as they stand now, which the gap may have changed.
    if let Some(roles) = crate::accounts::roles_block(&ctx.core, state.uid) {
        ok["roles"] = roles;
    }
    // The rooms it is in and how far each has got, for a client to catch
    // up on each with `history` (docs/chat-rooms.md §7.4).
    if let Some(rooms) = crate::rooms::sync_json(&ctx.core, state.uid) {
        ok["rooms"] = rooms;
    }
    // And the account's own presence and switches, as the login's.
    let uid = state.uid;
    let messaging = off_reactor(&ctx.core, move |c| crate::friends::login_json(c, uid))
        .await
        .flatten();
    if let Some(messaging) = messaging {
        ok["messaging"] = messaging;
    }
    let (users, devices) = ctx.core.roster_for(state.uid);
    let out = reply_ok_with_roster(req.id, ok, &users, &devices);
    if !send_frame(ws_tx, Message::Text(out)).await {
        return Flow::Dead;
    }
    // After the seq this reply reports, so the mail arrives as events
    // the client has not already been told it is past.
    off_reactor(&ctx.core, move |c| c.flush_inbox(uid)).await;
    Flow::Continue
}

/// A stored reference as the media store has it *now*: the live handle
/// where the bytes are still there, and the row's own metadata without
/// one where they are not (`docs/inline-media.md` §9).
fn media_now(
    core: &hxd_core::Core,
    meta: &hxd_core::history::MediaMeta,
) -> Option<hxd_core::media::MediaRef> {
    let handle = <hxd_core::media::Handle>::try_from(meta.id.as_slice()).ok();
    handle.and_then(|h| core.media_meta(&h)).or_else(|| {
        hxd_core::media::MediaRef::from_meta(meta)
            .map(|r| hxd_core::media::MediaRef { id: None, ..r })
    })
}

/// What a session that said `signs` is taken to do: nothing, unless the
/// server carries signed messages and the session proved a device whose
/// certificate allows them, is unexpired and is at most 512 bytes, the
/// device it could also seal to (`docs/e2e-messages.md` §4.6).
fn signs(
    ctx: &NgCtx,
    device: Option<&crate::push::DeviceOnSocket>,
    asked: Option<Signs>,
) -> Option<Signs> {
    let now = ctx.core.clock().unix();
    let may = device
        .and_then(|d| d.sealable.as_ref())
        .is_some_and(|d| d.expires > now);
    asked.filter(|_| may && crate::signed::offered(ctx))
}

/// A signed line or message under an id its signer used for something
/// else (`docs/e2e-messages.md` §3.6).
fn equivocation(id: u64) -> String {
    reply_err(
        id,
        "bad_signature",
        "You signed something else under that id; sign this under another.",
    )
}

/// Is this `msg` addressed to the system account, by uid or by login?
fn to_system(core: &hxd_core::Core, p: &MsgParams) -> bool {
    match (p.to, p.to_login.as_deref()) {
        (Some(uid), None) => core.system_uid() == Some(uid),
        (None, Some(login)) => core.is_system_login(login),
        // Both or neither is a malformed request, answered below.
        _ => false,
    }
}

/// mhxd's spam points (`hxd_core::FloodLimits`), charged for the
/// requests that stand for a classic transaction it charges, at its
/// price and under its type: `chat` for its Chat and `msg` for its
/// Message, 2 each; `room_topic` for Set Chat Subject, 2, and
/// `room_join` and `room_part` for Join and Leave Chat, 2 and 1; `nick` for
/// User Change, 20, and `signs` too, since it is told as one, and
/// `pronouns`, priced as the system account's `/pronouns` is; and the
/// news writes for the 1.5 transactions they are, `news_post` a
/// threaded post, 10 each as the table's default prices every one of
/// them. (Its 20 for a post
/// is the 1.2 flat one's, which an ng post is not, and at that price an
/// editor who files a few replies in as many seconds is banned for
/// it.) The file-area changes are its Delete File, New Folder, Set File
/// Info and Move File, 7 each, an upload its Upload File, 3, and the
/// account requests its New, Delete,
/// Open and Set User, 20 each but Open's 10, and the role writes Set
/// User's; `emoji_list` its Get Emoji Catalog, at nothing, since a client
/// fetches the catalog as it joins and the classic wire prices 713 at 0.
/// Whatever else this wire asks
/// for, it has no classic counterpart to be priced by, and is held to the
/// request limit instead. So is the friend family but `msg`: mhxd's
/// table predates the extension and would price it only by its
/// catch-all, at which a receipt for every message read is a ban. As
/// `(type, points)`.
fn spam_charge(req: &str) -> Option<(u32, u32)> {
    match req {
        "chat" => Some((0x69, 2)),
        "msg" => Some((0x6c, 2)),
        "room_topic" => Some((0x78, 2)),
        "room_join" => Some((0x73, 2)),
        "room_part" => Some((0x74, 1)),
        "nick" | "signs" | "pronouns" => Some((0x130, 20)),
        // Ending a device is a kick of it, at the classic kick's price.
        "device_end" => Some((0x6e, 1)),
        "emoji_list" => Some((0x2c9, 0)),
        "news_post" => Some((0x19a, 10)),
        "news_delete" => Some((0x19b, 10)),
        "news_node_create" => Some((0x17e, 10)),
        "news_node_delete" => Some((0x17c, 10)),
        "files_upload" => Some((0xcb, 3)),
        "files_delete" => Some((0xcc, 7)),
        "files_mkdir" => Some((0xcd, 7)),
        "files_comment" => Some((0xcf, 7)),
        "files_move" => Some((0xd0, 7)),
        "account_create" => Some((0x15e, 20)),
        "account_delete" => Some((0x15f, 20)),
        "account_get" => Some((0x160, 10)),
        "account_update" => Some((0x161, 20)),
        // A role edit is an edit of every account holding it: Set User.
        "role_create" | "role_update" | "role_delete" => Some((0x161, 20)),
        _ => None,
    }
}

async fn dispatch(
    ctx: &NgCtx,
    state: &SessState,
    req: &ReqEnvelope,
    ws_tx: &mut WsTx,
    lag: &hxd_core::Lag,
) -> Flow {
    let send = |s: String| Message::Text(s);
    let charge = spam_charge(&req.req).filter(|_| req.req != "device_end" || state.persons);
    if let Some((trans, points)) = charge {
        if let Err(flooded) = ctx.core.spend_spam(state.uid, points, trans) {
            // Kicked or ended already: its connection is about to close
            // with the real reason, which a flooding reply would belie.
            if flooded.already_out() {
                return Flow::Continue;
            }
            // The kick is made; it is told once the lines already under
            // way are heard, and its ban is a store write, so both are off
            // the reactor, and before the reply, so the ban stands by the
            // time the client can be back.
            off_reactor(&ctx.core, move |c| c.spam_kicked(flooded)).await;
            // The kick that follows is the session's end; this says why.
            let out = reply_err(req.id, "flooding", "You were kicked for flooding.");
            return finish(ws_tx, out).await;
        }
    }
    // Before the request acts, so what it sets off reaches it.
    if crate::rooms::makes_aware(req) {
        ctx.core.rooms_aware(state.uid);
    }
    let out = match req.req.as_str() {
        "ping" => reply_ok(req.id, json!({})),

        // Only a client that declared `persons` knows a device to name;
        // to any other this is a request it never had.
        "device_end" if state.persons => match req.params.get("device").and_then(Value::as_u64) {
            None => reply_err(req.id, "bad_request", "`device` is a device id."),
            Some(device) => match end_device(&ctx.core, state.uid, device).await {
                Ok(()) => reply_ok(req.id, json!({})),
                Err(DeviceRefusal::NoSuchUser) => {
                    reply_err(req.id, "no_such_user", "No such user.")
                }
                Err(DeviceRefusal::NoSuchDevice) => {
                    reply_err(req.id, "no_such_device", "No such device.")
                }
                Err(DeviceRefusal::Failed) => reply_err(req.id, "server_error", "Server error."),
            },
        },

        "chat" => match serde_json::from_value::<ChatParams>(req.params.clone()) {
            Ok(p) if !state.access.has(bit::SEND_CHAT) => {
                let _ = p;
                reply_err(req.id, "access_denied", "You are not allowed to send chat.")
            }
            Ok(p) => {
                let style = if p.style.as_deref() == Some("action") {
                    1
                } else {
                    0
                };
                // A handle that does not parse is refused rather than
                // dropped: the client asked for an image to go with this
                // line, and a line that quietly arrives without one is
                // worse than a refusal it can act on.
                let media = match p.media.as_deref().map(hxd_core::media::handle_from_str) {
                    None => None,
                    Some(Some(h)) => Some(h),
                    Some(None) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", "No such media."))
                            .await
                    }
                };
                // Parsed as `msg`'s is, so the room's memory of guids
                // holds only canonical UUIDs.
                let guid = match p.guid.as_deref().map(MessageGuid::parse) {
                    None => None,
                    Some(Some(g)) => Some(g),
                    Some(None) => {
                        return finish(
                            ws_tx,
                            reply_err(req.id, "bad_request", "`guid` is not a UUID."),
                        )
                        .await
                    }
                };
                let re = match crate::replies::param(
                    ctx,
                    state.replies,
                    p.re.as_ref(),
                    p.signed.is_some(),
                    &["line", "signed"],
                ) {
                    Ok(re) => re,
                    Err(text) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", text)).await
                    }
                };
                let refs = match crate::emoji::param(state.emoji, p.emoji.as_ref()) {
                    Ok(refs) => refs,
                    Err(text) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", text)).await
                    }
                };
                let (uid, room) = (state.uid, p.room);
                // Refused rather than cut over its limit: cutting would
                // break the signature (`docs/e2e-messages.md` §4.7).
                let signed = match p.signed.as_deref() {
                    None => None,
                    Some(signed) => {
                        let text = (p.text.as_str(), style == 1);
                        match crate::signed::line(ctx, state, room, guid.as_ref(), text, signed) {
                            Ok(signed) => Some(signed),
                            Err(refused) => return finish(ws_tx, refused.reply(req.id)).await,
                        }
                    }
                };
                let mut text = p.text;
                text.truncate_to_char_boundary(4096);
                let said = off_reactor(&ctx.core, move |c| {
                    c.chat_public_signed(uid, room, (text, style, media), guid, signed, re, refs)
                })
                .await;
                match said {
                    Some(Ok(None)) => reply_ok(req.id, json!({})),
                    Some(Ok(Some(id))) => reply_ok(req.id, json!({ "id": id })),
                    // Sending does not join (docs/chat-rooms.md §7.2).
                    Some(Err(ChatError::NoSuchChat)) => {
                        reply_err(req.id, "no_such_room", "No such room.")
                    }
                    Some(Err(ChatError::NotAMember)) => {
                        reply_err(req.id, "not_a_member", "You are not in that room.")
                    }
                    Some(Err(ChatError::ReadOnly)) => {
                        reply_err(req.id, "read_only", "You may not send in that room.")
                    }
                    Some(Err(ChatError::SignatureRequired)) => reply_err(
                        req.id,
                        "signature_required",
                        "That room takes signed lines only.",
                    ),
                    // Not this session's upload, or its bytes have gone.
                    // One answer for both, so a send cannot be used to
                    // test whether someone else's handle exists.
                    Some(Err(ChatError::NoSuchMedia)) => {
                        reply_err(req.id, "bad_request", "No such media.")
                    }
                    // The kick that follows is the session's end; this
                    // says why.
                    Some(Err(ChatError::Flooding)) => {
                        reply_err(req.id, "flooding", "You were kicked for flooding.")
                    }
                    Some(Err(ChatError::Equivocation)) => equivocation(req.id),
                    Some(Err(ChatError::ReplyScope)) => {
                        reply_err(req.id, "bad_request", "`re` names no line of this room.")
                    }
                    _ => reply_err(req.id, "server_error", "Server error."),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed chat."),
        },

        "history" => {
            let Some(policy) = ctx.core.history_policy() else {
                return finish(
                    ws_tx,
                    reply_err(req.id, "not_available", "Chat history is not available."),
                )
                .await;
            };
            if !state.access.has(bit::CHAT_HISTORY) {
                reply_err(
                    req.id,
                    "access_denied",
                    "You are not allowed to read chat history.",
                )
            } else if !ctx.core.allow_history_request(state.uid).unwrap_or(false) {
                instrument::rate_limited(WIRE, "history");
                reply_err(req.id, "rate_limited", "Slow down.")
            } else {
                match params_or_default::<HistoryParams>(&req.params) {
                    // Lines by id in place of the cursors, for the quotes
                    // of a page of replies (§7.3).
                    Ok(HistoryParams {
                        room,
                        before: None,
                        after: None,
                        ids: Some(ids),
                        ..
                    }) if state.replies && line_ids(&ids).is_some() => {
                        let ids = line_ids(&ids).expect("checked by the guard");
                        let uid = state.uid;
                        let reactions = state.reactions;
                        match off_reactor(&ctx.core, move |c| {
                            c.history_ids(uid, room, &ids).map(|lines| {
                                let reacted = reactions_of(c, uid, reactions, &lines);
                                (lines, reacted)
                            })
                        })
                        .await
                        {
                            Some(Ok((lines, reacted))) => {
                                // The whole reply is held to the bound: its
                                // envelope, at its longest, and each line
                                // with the comma before it.
                                let empty = json!({ "lines": [], "has_more": false });
                                let mut bytes = reply_ok(req.id, empty).len();
                                let mut shown = Vec::with_capacity(lines.len());
                                for line in &lines {
                                    let fetchable = ctx.core.history_media_fetchable(uid, line);
                                    let mut v = history_line_json(line, fetchable);
                                    crate::replies::add(&mut v, line.re.as_ref(), true);
                                    crate::emoji::add(&mut v, line.emoji.as_ref(), state.emoji);
                                    crate::reactions::add(&mut v, reacted.get(&line.id));
                                    let more = v.to_string().len() + usize::from(!shown.is_empty());
                                    if bytes + more > IDS_REPLY_BYTES && !shown.is_empty() {
                                        break;
                                    }
                                    bytes += more;
                                    shown.push(v);
                                }
                                let has_more = shown.len() < lines.len();
                                reply_ok(req.id, json!({ "lines": shown, "has_more": has_more }))
                            }
                            Some(Err(ChatError::NoSuchChat)) => {
                                reply_err(req.id, "no_such_room", "No such room.")
                            }
                            _ => reply_err(req.id, "server_error", "Server error."),
                        }
                    }
                    Ok(HistoryParams { ids: Some(_), .. }) if state.replies => reply_err(
                        req.id,
                        "bad_request",
                        "`ids` takes 1 to 50 line ids, and no cursors.",
                    ),
                    Ok(p) if p.limit.is_none_or(|n| n != 0) => {
                        let query = hxd_core::HistoryQuery {
                            channel: p.room,
                            before: p.before.filter(|id| *id != 0),
                            after: p.after.filter(|id| *id != 0),
                            limit: p.limit.unwrap_or(50).min(policy.max_page),
                        };
                        let uid = state.uid;
                        let reactions = state.reactions;
                        match off_reactor(&ctx.core, move |c| {
                            c.history(uid, query).map(|page| {
                                let shown = reactions_of(c, uid, reactions, &page.lines);
                                (page, shown)
                            })
                        })
                        .await
                        {
                            Some(Ok((page, shown))) => {
                                let lines: Vec<_> = page
                                    .lines
                                    .iter()
                                    .map(|line| {
                                        let fetchable = ctx.core.history_media_fetchable(uid, line);
                                        let mut v = history_line_json(line, fetchable);
                                        crate::replies::add(
                                            &mut v,
                                            line.re.as_ref(),
                                            state.replies,
                                        );
                                        crate::emoji::add(&mut v, line.emoji.as_ref(), state.emoji);
                                        crate::reactions::add(&mut v, shown.get(&line.id));
                                        v
                                    })
                                    .collect();
                                reply_ok(
                                    req.id,
                                    json!({ "lines": lines, "has_more": page.has_more }),
                                )
                            }
                            Some(Err(ChatError::NoSuchChat)) => {
                                reply_err(req.id, "no_such_room", "No such room.")
                            }
                            _ => reply_err(req.id, "server_error", "Server error."),
                        }
                    }
                    _ => reply_err(req.id, "bad_request", "Malformed history request."),
                }
            }
        }

        "nick" => match params_or_default::<NickParams>(&req.params) {
            // Refused rather than dropped, so the client can say why its
            // name did not change; the legacy wire has no reply to say it in.
            Ok(p)
                if p.nick.as_deref().is_some_and(|n| !n.is_empty())
                    && !state.access.has(bit::USE_ANY_NAME) =>
            {
                reply_err(
                    req.id,
                    "access_denied",
                    "Your account may not choose its own name.",
                )
            }
            Ok(p) => {
                let nick = p.nick.filter(|n| !n.is_empty()).map(|mut n| {
                    n.truncate_to_chars(NICK_MAX_CHARS);
                    n
                });
                ctx.core.update(state.uid, nick, p.icon);
                reply_ok(req.id, json!({}))
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed nick."),
        },

        // A string sets, `null` clears; a value is refused, never cut.
        "pronouns" => match req.params.get("pronouns") {
            Some(v @ (Value::String(_) | Value::Null)) => {
                let (uid, serial) = (state.uid, state.serial);
                let value = v.as_str().map(str::to_owned);
                use hxd_core::pronouns::PronounsError as E;
                match off_reactor(&ctx.core, move |c| {
                    c.set_pronouns(uid, serial, value.as_deref())
                })
                .await
                {
                    Some(Ok(_)) => reply_ok(req.id, json!({})),
                    Some(Err(E::Off)) => reply_err(
                        req.id,
                        "not_available",
                        "This server does not show pronouns.",
                    ),
                    Some(Err(E::NotAllowed)) => reply_err(
                        req.id,
                        "access_denied",
                        "Your account may not set pronouns.",
                    ),
                    Some(Err(E::BadValue)) => reply_err(
                        req.id,
                        "bad_request",
                        "Pronouns are 1 to 32 characters, with no line breaks, invisible \
                         characters, doubled spaces or space at either end.",
                    ),
                    Some(Err(E::RateLimited(wait))) => {
                        instrument::rate_limited(WIRE, "pronouns");
                        reply_err_retry(req.id, "rate_limited", "Slow down.", retry_secs(wait))
                    }
                    _ => reply_err(req.id, "server_error", "Server error."),
                }
            }
            _ => reply_err(req.id, "bad_request", "Malformed pronouns."),
        },

        "msg" => match serde_json::from_value::<MsgParams>(req.params.clone()) {
            // A message to the system account is a command line, and
            // `/block` or `/stop` needs no right to message anyone
            // (`docs/system-account.md` §3); `/msg` checks the bit itself.
            Ok(p) if !state.access.has(bit::SEND_MSGS) && !to_system(&ctx.core, &p) => reply_err(
                req.id,
                "access_denied",
                "You are not allowed to send private messages.",
            ),
            Ok(p) if p.sealed.is_some() || p.cert.is_some() || p.boxes.is_some() => {
                crate::sealed::msg(ctx, state, req.id, p).await
            }
            Ok(mut p) => {
                let Some(text) = p.text.take() else {
                    return finish(ws_tx, reply_err(req.id, "bad_request", "Malformed msg.")).await;
                };
                // Parsed, not stored as it arrived: this indexes a
                // column, and an index over arbitrary client text is a
                // place to put anything.
                let guid = match p.guid.as_deref().map(MessageGuid::parse) {
                    None => None,
                    Some(Some(g)) => Some(g),
                    Some(None) => {
                        return finish(
                            ws_tx,
                            reply_err(req.id, "bad_request", "`guid` is not a UUID."),
                        )
                        .await
                    }
                };
                let re = match crate::replies::param(
                    ctx,
                    state.replies,
                    p.re.as_ref(),
                    p.signed.is_some(),
                    &["pm", "im", "signed"],
                ) {
                    Ok(re) => re,
                    Err(text) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", text)).await
                    }
                };
                let refs = match crate::emoji::param(state.emoji, p.emoji.as_ref()) {
                    Ok(refs) => refs,
                    Err(text) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", text)).await
                    }
                };
                let signed = match p.signed.as_deref() {
                    None => None,
                    Some(signed) => {
                        match crate::signed::msg(ctx, state, guid.as_ref(), &text, signed) {
                            Ok(signed) => Some(signed),
                            Err(refused) => return finish(ws_tx, refused.reply(req.id)).await,
                        }
                    }
                };
                let mut text = text;
                text.truncate_to_char_boundary(4096);
                let media = match p.media.as_deref().map(hxd_core::media::handle_from_str) {
                    None => None,
                    Some(Some(h)) => Some(h),
                    Some(None) => {
                        return finish(ws_tx, reply_err(req.id, "bad_request", "No such media."))
                            .await
                    }
                };
                // The legacy wire refuses an empty message and so does
                // this one: it would take a queue slot, notify, and
                // render as a bare `[queued …]` stamp with nothing
                // under it. An image *is* something under it, so a
                // message carrying one needs no text.
                if text.is_empty() && media.is_none() {
                    return finish(
                        ws_tx,
                        reply_err(req.id, "bad_request", "A message needs text or media."),
                    )
                    .await;
                }
                let (from, serial) = (state.uid, state.serial);
                let (signed, link) = match signed {
                    Some((signed, link)) => (Some(signed), link),
                    None => (None, None),
                };
                let outcome = match (p.to, p.to_login.clone()) {
                    (Some(uid), None) => {
                        // To a ghost, signed to the identity its home
                        // server says it proved, which checks it (§4.9,
                        // §5); and never without its signature (§4.11).
                        if let Some(signed) = signed.as_ref().filter(|_| ctx.core.is_ghost(uid)) {
                            let out = match ctx.core.ghost_fingerprint(uid) {
                                None => Some(reply_err(
                                    req.id,
                                    "bad_request",
                                    "That user proved no identity to sign a message to.",
                                )),
                                Some(fp) if fp != signed.to => Some(reply_err(
                                    req.id,
                                    "bad_signature",
                                    "Signed to someone else.",
                                )),
                                Some(_) if link.is_none() => Some(reply_err(
                                    req.id,
                                    "not_delivered",
                                    "That signed message is too large to cross a link.",
                                )),
                                Some(_) => None,
                            };
                            if let Some(out) = out {
                                return finish(ws_tx, out).await;
                            }
                        }
                        // A user of another server, answered here and now:
                        // replies keep their requests' order (§5), and the
                        // wait is bounded by `PEER_WAIT`.
                        if let Some(answer) =
                            ctx.core
                                .peer_msg(from, uid, &text, media.is_some(), link.clone())
                        {
                            let wait = hxd_core::server_link::PEER_WAIT;
                            let answer = tokio::select! {
                                answer = tokio::time::timeout(wait, answer) => answer,
                                // Cut off meanwhile: the wait is no excuse.
                                () = lag.wait() => return Flow::Lagged,
                            };
                            use hxd_core::server_link::PeerRefusal;
                            let why = match answer {
                                Ok(Ok(Ok(()))) => None,
                                Ok(Ok(Err(why))) => Some(why),
                                Ok(Err(_)) => Some(PeerRefusal::Unreachable),
                                Err(_) => Some(PeerRefusal::Unanswered),
                            };
                            let out = match why {
                                None => reply_ok(req.id, json!({ "queued": false })),
                                // Sent, and not answered: it may yet arrive,
                                // so it is not called undelivered.
                                Some(why @ PeerRefusal::Unanswered) => {
                                    reply_err(req.id, "unconfirmed", why.text())
                                }
                                Some(why) => reply_err(req.id, "not_delivered", why.text()),
                            };
                            return finish(ws_tx, out).await;
                        }
                        off_reactor(&ctx.core, move |c| {
                            c.msg_signed(from, serial, uid, text, guid, media, signed, re, &refs)
                        })
                        .await
                    }
                    (None, Some(login)) => {
                        off_reactor(&ctx.core, move |c| {
                            c.msg_login_signed(
                                from, serial, &login, text, guid, media, signed, re, &refs,
                            )
                        })
                        .await
                    }
                    // A client that sent both meant something, and
                    // guessing which is how a message reaches the wrong
                    // person.
                    _ => {
                        return finish(
                            ws_tx,
                            reply_err(
                                req.id,
                                "bad_request",
                                "Name exactly one of `to` and `to_login`.",
                            ),
                        )
                        .await
                    }
                };
                let Some(outcome) = outcome else {
                    return finish(ws_tx, reply_err(req.id, "server_error", "Server error.")).await;
                };
                // One mapping for both ways of addressing, so a code
                // cannot be added to one and forgotten on the other.
                match outcome {
                    // The reference, never the recipient's cursor, which
                    // is theirs alone (`docs/private-messages.md` §5).
                    Ok(MsgOutcome::Delivered(None)) => reply_ok(req.id, json!({ "queued": false })),
                    Ok(MsgOutcome::Delivered(Some(r))) => {
                        reply_ok(req.id, json!({ "queued": false, "ref": b64url(&r) }))
                    }
                    Ok(MsgOutcome::Queued(r)) => {
                        reply_ok(req.id, json!({ "queued": true, "ref": b64url(&r) }))
                    }
                    // What names it as an `im` target for `re` and `react`
                    // rather than a `pm` (§7.3).
                    Ok(MsgOutcome::Im {
                        queued,
                        reference,
                        guid,
                    }) => {
                        let mut ok = json!({ "queued": queued, "im": true, "guid": guid.as_str() });
                        if let Some(r) = reference {
                            ok["ref"] = json!(b64url(&r));
                        }
                        reply_ok(req.id, ok)
                    }
                    // The one answer a request has (`docs/instant-messaging.md`
                    // §4.2).
                    Ok(MsgOutcome::Requested) => {
                        reply_ok(req.id, json!({ "queued": true, "requested": true }))
                    }
                    Err(ChatError::MailboxFull) => {
                        reply_err(req.id, "mailbox_full", "That user's mailbox is full.")
                    }
                    // The sender's quota, which only mail that would have
                    // to wait meets: to an attached recipient it arrives.
                    Err(ChatError::SendQuota) => reply_err(
                        req.id,
                        "quota_exceeded",
                        "That user is not connected, and you have sent as much offline mail \
                         today as this server allows.",
                    ),
                    Err(ChatError::Blocked) => reply_err(
                        req.id,
                        "blocked",
                        "That user is not accepting messages from you.",
                    ),
                    // A store that would not answer is our failure, not
                    // the sender's — telling them their correspondent
                    // does not exist because the disk is full is a lie
                    // they will act on.
                    Err(ChatError::ServerError) => {
                        reply_err(req.id, "server_error", "Server error.")
                    }
                    // The handle was not this session's, or its bytes
                    // have gone. Nothing was sent.
                    Err(ChatError::NoSuchMedia) => {
                        reply_err(req.id, "bad_request", "No such media.")
                    }
                    Err(ChatError::Flooding) => {
                        reply_err(req.id, "flooding", "You were kicked for flooding.")
                    }
                    Err(ChatError::IdentityGivenUp) => reply_err(
                        req.id,
                        "access_denied",
                        "Your account's identity changed. Log in again.",
                    ),
                    Err(ChatError::Equivocation) => equivocation(req.id),
                    Err(ChatError::SignedElsewhere) => {
                        reply_err(req.id, "bad_signature", "Signed to someone else.")
                    }
                    Err(ChatError::NoIdentity) => reply_err(
                        req.id,
                        "bad_request",
                        "That user proved no identity to sign a message to.",
                    ),
                    // `docs/instant-messaging.md` §4.1, §7.
                    Err(ChatError::NotFriends) => {
                        reply_err(req.id, "not_friends", "That user is not your friend.")
                    }
                    Err(ChatError::RequestFull) => reply_err(
                        req.id,
                        "request_full",
                        "You have sent that user as many requests as you may.",
                    ),
                    Err(ChatError::RosterFull) => {
                        reply_err(req.id, "roster_full", "Your roster is full.")
                    }
                    Err(ChatError::ReplyScope) => reply_err(
                        req.id,
                        "bad_request",
                        "`re` names an instant message of neither of you.",
                    ),
                    // One answer for "no such user", "no such account" and
                    // "that account takes no offline messages", so none of
                    // them can be told apart from outside.
                    Err(_) => reply_err(req.id, "no_such_user", "No such user."),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed msg."),
        },

        "device_cert" => crate::sealed::device_cert(ctx, state, req.id, &req.params).await,
        "emoji_list" => crate::emoji::list(ctx, state.emoji, req.id, &req.params),
        "react" => crate::reactions::react(ctx, state, req.id, &req.params).await,
        "reactions" => crate::reactions::asked(ctx, state, req.id, &req.params).await,

        // --- The inbox (docs/private-messages.md §6) -------------------
        //
        // The pull side of the same mail the `msg` event pushes: what a
        // client that woke to a push, or resynced, or simply opened,
        // reads to find out where it is.
        // `params` may be omitted entirely: both fields are optional, so
        // "the first page" needs nothing said.
        "inbox" => match params_or_default::<InboxParams>(&req.params) {
            Ok(p) => {
                let limit = p.limit.unwrap_or(50).clamp(1, 200);
                let (uid, before, reactions) = (state.uid, p.before, state.reactions);
                let listed = off_reactor(&ctx.core, move |c| {
                    c.inbox_list(uid, before, limit).map(|m| {
                        let counts = c.inbox_counts(uid).unwrap_or_else(|e| {
                            warn!(uid, "inbox counts unavailable: {e:?}; reporting zeros");
                            Default::default()
                        });
                        let refs: Vec<_> = m.iter().map(|m| m.reference).collect();
                        let reacted = match reactions {
                            true => c.message_reactions(uid, &refs).unwrap_or_else(|e| {
                                warn!("inbox would not read reactions: {e}");
                                Default::default()
                            }),
                            false => Default::default(),
                        };
                        (m, counts, reacted)
                    })
                })
                .await;
                let Some(listed) = listed else {
                    return finish(ws_tx, reply_err(req.id, "server_error", "Server error.")).await;
                };
                match listed {
                    Ok((messages, counts, reacted)) => reply_ok(
                        req.id,
                        json!({
                            "messages": messages
                                .iter()
                                .map(|m| {
                                    let media = m
                                        .media
                                        .as_ref()
                                        .and_then(|meta| media_now(&ctx.core, meta));
                                    let mut v = stored_msg_json(m, media.as_ref());
                                    crate::replies::add(&mut v, m.re.as_ref(), state.replies);
                                    crate::emoji::add(&mut v, m.emoji.as_ref(), state.emoji);
                                    crate::reactions::add(&mut v, reacted.get(&m.reference));
                                    v
                                })
                                .collect::<Vec<_>>(),
                            "unread": counts.unread,
                            "total": counts.total,
                        }),
                    ),
                    Err(ChatError::ServerError) => {
                        reply_err(req.id, "server_error", "Server error.")
                    }
                    Err(ChatError::UnknownCursor) => {
                        reply_err(req.id, "bad_request", "No message of yours has that id.")
                    }
                    Err(_) => reply_err(req.id, "no_inbox", "This account has no inbox."),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed inbox."),
        },

        // Blocking: a minimum viable fogWraith Block User (806), here
        // because account addressing means anyone can put mail in anyone's
        // queue and a queue has a cap. See docs/private-messages.md §9.
        "block" | "unblock" => match serde_json::from_value::<BlockParams>(req.params.clone()) {
            Ok(p) => {
                let on = req.req == "block";
                let me = state.uid;
                let named = [p.uid.is_some(), p.login.is_some(), p.fingerprint.is_some()]
                    .iter()
                    .filter(|x| **x)
                    .count();
                let fingerprint = p
                    .fingerprint
                    .as_deref()
                    .and_then(hl_identity::Fingerprint::parse);
                let done = match (p.uid, p.login.clone(), fingerprint) {
                    _ if named != 1 => {
                        return finish(
                            ws_tx,
                            reply_err(
                                req.id,
                                "bad_request",
                                "Name exactly one of `uid`, `login` and `fingerprint`.",
                            ),
                        )
                        .await
                    }
                    _ if p.withdraw.is_some() && (!on || p.login.is_none()) => {
                        return finish(
                            ws_tx,
                            reply_err(
                                req.id,
                                "bad_request",
                                "A withdrawal goes with `block` by `login`.",
                            ),
                        )
                        .await
                    }
                    (Some(uid), _, _) => {
                        off_reactor(&ctx.core, move |c| c.inbox_block_uid(me, uid, on)).await
                    }
                    (_, Some(login), _) if p.withdraw.is_some() => {
                        let w = p.withdraw.unwrap_or_default();
                        return finish(
                            ws_tx,
                            crate::friends::block(ctx, me, req.id, login, &w).await,
                        )
                        .await;
                    }
                    (_, Some(login), _) => {
                        off_reactor(&ctx.core, move |c| c.inbox_block(me, &login, on)).await
                    }
                    // A fingerprint names a block, not a person: the
                    // guest who left has no roster row and no login of
                    // their own, so `blocks` reports the fingerprint and
                    // `unblock` takes it back. Blocking still needs
                    // someone you can see.
                    (_, _, Some(fp)) if !on => {
                        off_reactor(&ctx.core, move |c| c.inbox_unblock_fingerprint(me, &fp.0))
                            .await
                    }
                    (_, _, Some(_)) => {
                        return finish(
                            ws_tx,
                            reply_err(
                                req.id,
                                "bad_request",
                                "Block by `uid` or `login`; `fingerprint` unblocks.",
                            ),
                        )
                        .await
                    }
                    (None, None, None) => {
                        return finish(
                            ws_tx,
                            reply_err(req.id, "bad_request", "Malformed fingerprint."),
                        )
                        .await
                    }
                };
                match done {
                    None | Some(Err(ChatError::ServerError)) => {
                        reply_err(req.id, "server_error", "Server error.")
                    }
                    Some(Ok(())) => reply_ok(req.id, json!({})),
                    // A session with no mailbox of its own has nowhere to
                    // keep a block, and that is a different thing from
                    // the target not existing — the same `no_inbox` the
                    // other inbox requests answer.
                    Some(Err(ChatError::NoInbox)) => {
                        reply_err(req.id, "no_inbox", "This account has no inbox.")
                    }
                    Some(Err(ChatError::IdentityGivenUp)) => reply_err(
                        req.id,
                        "access_denied",
                        "Your account's identity changed. Log in again.",
                    ),
                    // Otherwise the same one answer msg_login gives, so
                    // this cannot be used to find out which accounts
                    // exist either.
                    Some(Err(_)) => reply_err(req.id, "no_such_user", "No such user."),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed block."),
        },

        "blocks" => {
            let uid = state.uid;
            match off_reactor(&ctx.core, move |c| c.inbox_blocked(uid)).await {
                None | Some(Err(ChatError::ServerError)) => {
                    reply_err(req.id, "server_error", "Server error.")
                }
                Some(Ok(who)) => reply_ok(
                    req.id,
                    json!({
                        "blocked": who.iter().map(blocked_json).collect::<Vec<_>>(),
                    }),
                ),
                Some(Err(_)) => reply_err(req.id, "no_inbox", "This account has no inbox."),
            }
        }

        "msg_read" => match serde_json::from_value::<MsgReadParams>(req.params.clone()) {
            // A cursor in the caller's own mailbox: the domain scopes
            // it by account, so no `up_to` can mark another account's
            // mail read.
            Ok(p) => {
                let (uid, up_to) = (state.uid, p.up_to);
                match off_reactor(&ctx.core, move |c| c.inbox_mark_read(uid, up_to)).await {
                    None | Some(Err(ChatError::ServerError)) => {
                        reply_err(req.id, "server_error", "Server error.")
                    }
                    Some(Ok(counts)) => reply_ok(
                        req.id,
                        json!({ "unread": counts.unread, "total": counts.total }),
                    ),
                    Some(Err(ChatError::UnknownCursor)) => {
                        reply_err(req.id, "bad_request", "No message of yours has that id.")
                    }
                    Some(Err(_)) => reply_err(req.id, "no_inbox", "This account has no inbox."),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed msg_read."),
        },

        // --- Voice (docs/voice.md §8) ---------------------------------
        //
        // The same six messages the legacy wire carries as 600–606. No
        // capability gate here: the ng handshake has no per-session
        // negotiation, and its `caps` list is a hint for feature
        // detection rather than a switch — a client that calls these on a
        // server without an SFU gets `voice_disabled` from the domain.
        "voice_join" => match params_or_default::<VoiceRoomParams>(&req.params) {
            Ok(_) if !state.access.has(bit::VOICE_CHAT) => reply_err(
                req.id,
                "access_denied",
                "You are not allowed to join voice chat.",
            ),
            Ok(p) => match ctx.core.voice_join(state.uid, p.cid) {
                Ok(join) => reply_ok(
                    req.id,
                    json!({
                        "cid": p.cid,
                        "sdp": join.sdp,
                        "codec": join.codec,
                        "participants": participants_json(&join.participants),
                    }),
                ),
                Err(e) => voice_reply_err(req.id, e),
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed voice_join."),
        },

        "voice_leave" => match params_or_default::<VoiceRoomParams>(&req.params) {
            Ok(p) => match ctx.core.voice_leave(state.uid, p.cid) {
                Ok(()) => reply_ok(req.id, json!({})),
                Err(e) => voice_reply_err(req.id, e),
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed voice_leave."),
        },

        "voice_answer" => match serde_json::from_value::<VoiceAnswerParams>(req.params.clone()) {
            Ok(p) => match ctx.core.voice_answer(state.uid, p.cid, p.sdp) {
                Ok(()) => reply_ok(req.id, json!({})),
                Err(e) => voice_reply_err(req.id, e),
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed voice_answer."),
        },

        "voice_ice" => match serde_json::from_value::<VoiceIceParams>(req.params.clone()) {
            Ok(p) => {
                // `null` is end-of-candidates, which the domain carries
                // as a candidate with an empty string.
                let candidate = p.candidate.map(IceCandidate::from).unwrap_or_default();
                // Every request on this wire gets an answer, so a
                // candidate for a room the caller isn't in is refused
                // rather than acknowledged — `docs/voice.md` §8, and the
                // same shape as voice_leave, voice_answer and
                // voice_mute. The legacy wire, which has no reply here,
                // drops it instead.
                match ctx.core.voice_ice(state.uid, p.cid, candidate) {
                    Ok(()) => reply_ok(req.id, json!({})),
                    Err(e) => voice_reply_err(req.id, e),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed voice_ice."),
        },

        "voice_mute" => match serde_json::from_value::<VoiceMuteParams>(req.params.clone()) {
            Ok(p) => match ctx.core.voice_mute(state.uid, p.cid, p.muted) {
                Ok(()) => reply_ok(req.id, json!({})),
                Err(e) => voice_reply_err(req.id, e),
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed voice_mute."),
        },

        // --- Video (docs/capabilities-video.md §"Hotline-ng Binding") -
        //
        // Layered on voice exactly as on the classic wire: the same peer
        // connection, the same SFU, the same room, and `voice_offer` /
        // `voice_answer` / `voice_ice` carrying every SDP and ICE
        // exchange without changing shape. No capability gate, for the
        // same reason voice has none here.
        "video_start" => match serde_json::from_value::<VideoStartParams>(req.params.clone()) {
            Ok(p) => match VideoKind::from_name(&p.kind) {
                None => reply_err(req.id, "bad_request", "Unknown video stream kind."),
                // Camera and screen are separate trust decisions; neither
                // bit implies the other.
                Some(kind)
                    if !state.access.has(match kind {
                        VideoKind::Camera => bit::VIDEO_CHAT,
                        VideoKind::Screen => bit::SCREEN_SHARE,
                    }) =>
                {
                    reply_err(
                        req.id,
                        "access_denied",
                        match kind {
                            VideoKind::Camera => "You are not allowed to share video.",
                            VideoKind::Screen => "You are not allowed to share your screen.",
                        },
                    )
                }
                Some(kind) => match ctx.core.video_start(state.uid, p.cid, kind) {
                    // No SDP in the reply: the offer follows as a
                    // `voice_offer` when serialisation allows, and a
                    // client must not wait for it to consider the start
                    // to have succeeded.
                    Ok(codec) => reply_ok(req.id, json!({ "codec": codec })),
                    Err(e) => video_reply_err(req.id, e),
                },
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed video_start."),
        },

        "video_stop" => match params_or_default::<VideoStopParams>(&req.params) {
            // An absent kind stops everything this session is publishing
            // in the room; a kind we don't know is a mistake rather than
            // a wildcard, so it must not fall through to the wildcard.
            Ok(p)
                if p.kind
                    .as_deref()
                    .is_some_and(|k| VideoKind::from_name(k).is_none()) =>
            {
                reply_err(req.id, "bad_request", "Unknown video stream kind.")
            }
            Ok(p) => {
                let kind = p.kind.as_deref().and_then(VideoKind::from_name);
                match ctx.core.video_stop(state.uid, p.cid, kind) {
                    Ok(()) => reply_ok(req.id, json!({})),
                    Err(e) => video_reply_err(req.id, e),
                }
            }
            Err(_) => reply_err(req.id, "bad_request", "Malformed video_stop."),
        },

        "video_state" => match serde_json::from_value::<VideoStateParams>(req.params.clone()) {
            Ok(p) => match VideoKind::from_name(&p.kind) {
                None => reply_err(req.id, "bad_request", "Unknown video stream kind."),
                Some(kind) => match ctx.core.video_state(state.uid, p.cid, kind, p.paused) {
                    Ok(()) => reply_ok(req.id, json!({})),
                    Err(e) => video_reply_err(req.id, e),
                },
            },
            Err(_) => reply_err(req.id, "bad_request", "Malformed video_state."),
        },

        "video_subscribe" => {
            match params_or_default::<VideoSubscribeParams>(&req.params) {
                // Receiving needs no privilege bit beyond being in the
                // room; the bits govern publishing. An absent or empty
                // array is "no video at all", which is where every
                // session starts.
                Ok(p) => {
                    let streams = parse_streams(&p.streams);
                    match ctx.core.video_subscribe(state.uid, p.cid, &streams) {
                        Ok(()) => reply_ok(req.id, json!({})),
                        Err(e) => video_reply_err(req.id, e),
                    }
                }
                Err(_) => reply_err(req.id, "bad_request", "Malformed video_subscribe."),
            }
        }

        // --- News (docs/news.md §9) -----------------------------------
        //
        // One family, handled in its own module: the requests are many
        // and all of them are translations of one domain call.
        r if r.starts_with("news_") => crate::news::handle(ctx, state, req).await,

        r if r.starts_with("push_") => crate::push::handle(ctx, state, req).await,

        // Reports and the acts (docs/moderation.md §5).
        r if crate::moderation::handles(r) => crate::moderation::handle(ctx, state, req).await,
        r if crate::accounts::handles(r) => crate::accounts::handle(ctx, state, req).await,
        r if crate::rooms::handles(r) => crate::rooms::handle(ctx, state, req).await,
        // Without messaging the family is unknown, as it was before it
        // existed.
        r if crate::friends::handles(r) && ctx.core.messaging_enabled() => {
            crate::friends::handle(ctx, state, req).await
        }

        // --- Files (docs/files-plan.md) -------------------------------
        r if r.starts_with("files_") => crate::files::handle(ctx, state, req).await,

        "logout" => {
            let uid = state.uid;
            let out = off_reactor(&ctx.core, move |core| core.log_out(uid)).await;
            if !matches!(out, Some(Ok(()))) {
                warn!(uid, "a logout whose token could not be revoked: {out:?}");
                let text = reply_err(req.id, "server_error", "Server error.");
                return match send_frame(ws_tx, send(text)).await {
                    true => Flow::Continue,
                    false => Flow::Dead,
                };
            }
            ctx.registry.remove(&state.session_id);
            // `LoggedOut`, not `Dead`, if the acknowledgement does not go
            // out: the session is over either way, and `Dead` routes the
            // exit through `connection_lost` on a uid `end_session` has
            // just released — a call that means nothing here and, if the
            // uid had been handed to someone else in the meantime, would
            // mean it about them.
            if !send_frame(ws_tx, send(reply_ok(req.id, json!({})))).await {
                return Flow::LoggedOut;
            }
            let _ = send_frame(
                ws_tx,
                Message::Close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "logout".into(),
                })),
            )
            .await;
            return Flow::LoggedOut;
        }

        "login" | "resume" => reply_err(req.id, "bad_request", "Already logged in."),

        // Its user turned signing every lobby line on or off
        // (`docs/e2e-messages.md` §4.6).
        "signs" if crate::signed::offered(ctx) => {
            match serde_json::from_value::<SignsParams>(req.params.clone()) {
                Ok(p) => match signs(ctx, state.device.as_ref(), Some(p.signs)) {
                    Some(signs) => {
                        ctx.core.set_signs(state.uid, signs == Signs::Default, true);
                        reply_ok(req.id, json!({}))
                    }
                    None => reply_err(
                        req.id,
                        "bad_request",
                        "This session proved no device that may sign: its certificate must allow messages, be unexpired and be at most 512 bytes.",
                    ),
                },
                Err(_) => reply_err(req.id, "bad_request", "Malformed signs."),
            }
        }

        "avatar_clear" if ctx.core.avatar_policy().is_some() => {
            let uid = state.uid;
            match off_reactor(&ctx.core, move |c| c.clear_avatar(uid)).await {
                Some(Ok(_)) => reply_ok(req.id, json!({})),
                Some(Err(e)) => reply_err(req.id, crate::media::reject_status(e).1, e.text()),
                None => reply_err(req.id, "server_busy", "Server busy"),
            }
        }

        _ => reply_err(req.id, "unknown_method", "Unknown request."),
    };
    finish(ws_tx, out).await
}

/// A wait as `retry_after`'s whole seconds, rounded up so that a client
/// that waits that long finds the request paid for.
pub(crate) fn retry_secs(wait: std::time::Duration) -> u64 {
    wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
}

/// What a nick may weigh, in *characters*. The legacy wire's field is 31
/// bytes of Mac Roman and every character converts to exactly one of
/// those (or to `?`), so 31 characters is that same bound one step
/// earlier — a truncation the ng client can see coming rather than one
/// that happens on the way out to a 1.x client.
///
/// Counting UTF-8 bytes here instead cut a 28-character accented nick
/// that a 1.x client would have carried whole, and cut it for every
/// viewer including the ng ones.
pub(crate) const NICK_MAX_CHARS: usize = 31;

/// `String::truncate` panics off char boundaries; caps shouldn't.
pub(crate) trait TruncateToCharBoundary {
    /// Truncate to at most `max` *bytes*, at a character boundary.
    fn truncate_to_char_boundary(&mut self, max: usize);
    /// Truncate to at most `max` *characters*.
    fn truncate_to_chars(&mut self, max: usize);
}

impl TruncateToCharBoundary for String {
    fn truncate_to_char_boundary(&mut self, max: usize) {
        if self.len() <= max {
            return;
        }
        let mut end = max;
        while end > 0 && !self.is_char_boundary(end) {
            end -= 1;
        }
        self.truncate(end);
    }

    fn truncate_to_chars(&mut self, max: usize) {
        if let Some((end, _)) = self.char_indices().nth(max) {
            self.truncate(end);
        }
    }
}

/// A session's own `user` object: the row it is shown under, its device
/// id where it declared `persons`, and the devices it may see under its
/// person's row.
fn self_json(me: &hxd_core::coalesce::SelfView) -> Value {
    let mut v = user_json(&me.info);
    if let Some(device) = me.device {
        v["device"] = json!(device);
    }
    if let Some(devices) = &me.devices {
        v["devices"] = json!(devices
            .iter()
            .map(crate::proto::device_json)
            .collect::<Vec<_>>());
    }
    v
}

/// What a sealed message weighs beyond its request: one for each 2048
/// bytes of its box (§4.3), or of a person's boxes together, each being
/// delivered, here as their base64url's length says. The message is
/// still one for its spam points.
fn sealed_weight(params: &Value) -> u32 {
    let boxes = params.get("boxes").and_then(Value::as_array);
    let bytes: usize = params
        .get("sealed")
        .into_iter()
        .chain(boxes.into_iter().flatten().map(|b| &b["sealed"]))
        .filter_map(Value::as_str)
        .map(|b| b.len() * 3 / 4)
        .sum();
    u32::try_from(bytes / 2048).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sealed_message_weighs_its_boxes_bytes_together() {
        // Of bytes a multiple of three, so its base64url says them exactly.
        let b64 = |bytes: usize| "A".repeat(bytes * 4 / 3);
        let boxes = |n: usize, bytes: usize| serde_json::json!({ "boxes": vec![serde_json::json!({ "sealed": b64(bytes) }); n] });
        for (case, params, weight) in [
            ("one box", serde_json::json!({ "sealed": b64(4098) }), 2),
            ("boxes of over 2048 each", boxes(2, 2049), 2),
            ("boxes of less than 2048 each", boxes(2, 1500), 1),
            ("eight small boxes", boxes(8, 513), 2),
            ("none", serde_json::json!({ "text": "hi" }), 0),
        ] {
            assert_eq!(sealed_weight(&params), weight, "{case}");
        }
    }

    #[test]
    fn ending_a_device_is_priced_as_kicking_one() {
        assert_eq!(request_weight("device_end"), request_weight("kick"));
    }

    #[test]
    fn a_nick_is_bounded_in_characters_not_utf8_bytes() {
        // 28 accented characters: 56 UTF-8 bytes, 28 Mac Roman bytes.
        // The wire's field holds it whole, so the ng side must not cut
        // it — which counting bytes did, for every viewer at once.
        let mut nick = "é".repeat(28);
        nick.truncate_to_chars(NICK_MAX_CHARS);
        assert_eq!(nick.chars().count(), 28);

        // And a nick that really is too long is cut to the bound.
        let mut nick = "é".repeat(40);
        nick.truncate_to_chars(NICK_MAX_CHARS);
        assert_eq!(nick.chars().count(), NICK_MAX_CHARS);

        // The byte-counting form is still what chat text uses.
        let mut text = "é".repeat(10);
        text.truncate_to_char_boundary(5);
        assert_eq!(text, "éé");
    }

    /// Every request the dispatcher answers by name has a label of its
    /// own. Read from this file's source, so that a request added to
    /// `dispatch` without one fails here rather than counting as
    /// `other` in every scrape from then on.
    #[test]
    fn every_dispatched_request_has_a_label() {
        let src = include_str!("conn.rs");
        let start = src.find("async fn dispatch(").unwrap();
        let body = &src[start..start + src[start..].find("\n}\n").unwrap()];
        let mut seen = 0;
        for line in body.lines() {
            let Some(arm) = line.strip_prefix("        \"") else {
                continue;
            };
            for name in std::iter::once(arm)
                .chain(line.split("| \"").skip(1))
                .map(|a| &a[..a.find('"').unwrap()])
            {
                assert_eq!(req_label(name), name, "{name} has no metric label");
                seen += 1;
            }
        }
        assert!(seen > 10, "the dispatcher's arms were not found");
        assert_eq!(req_label("sync"), "sync");
        assert_eq!(req_label("news_post"), "news");
        assert_eq!(req_label("made_up_by_a_client"), "other");
    }
}
