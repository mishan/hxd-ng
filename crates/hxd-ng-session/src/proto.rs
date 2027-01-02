//! The Hotline-ng wire shapes: JSON envelopes and the domain-event → event
//! encoding. The normative description is `docs/hotline-ng.md` §5–§7; this
//! module is its executable form.

use std::collections::HashMap;

use hxd_core::coalesce::Device;
use hxd_core::media::MediaRef;
use hxd_core::server_link::RemoteTransport;
use hxd_core::video::{
    VideoConfig, VideoError, VideoKind, VideoLimits, VideoPublication, VideoStream,
};
use hxd_core::voice::{IceCandidate, VoiceError, VoiceParticipant};
use hxd_core::{Event, LineFlags, LogLine, SentOn, SeqEvent, SessionStatus, UserInfo};
use serde::Deserialize;
use serde_json::{json, Value};

/// A client → server request envelope. Unknown fields inside `params` are
/// ignored per spec (forward compatibility).
#[derive(Debug, Deserialize)]
pub struct ReqEnvelope {
    pub id: u64,
    pub req: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Default, Deserialize)]
pub struct LoginParams {
    #[serde(default)]
    pub login: String,
    #[serde(default, deserialize_with = "there")]
    pub password: Option<String>,
    /// A device token, in the password's place (`docs/hotline-ng.md` §6.1).
    #[serde(default, deserialize_with = "there")]
    pub device_token: Option<String>,
    /// Whether it asks for one.
    #[serde(default)]
    pub remember: bool,
    pub nick: Option<String>,
    pub icon: Option<u16>,
    /// Whether the client signs (`docs/e2e-messages.md` §4.6).
    pub signs: Option<Signs>,
    /// Whether it can open sealed messages (§4.1).
    #[serde(default)]
    pub sealed: bool,
    /// Whether it speaks the friend family (`docs/hotline-ng.md` §7.5).
    #[serde(default)]
    pub messaging: bool,
    /// Whether it speaks the family's portable part (§7.5).
    #[serde(default)]
    pub friendships: bool,
    /// Whether it names identity guests apart (§7.5).
    #[serde(default)]
    pub guest_identities: bool,
    /// Whether it sends and reads `re` (§7.3).
    #[serde(default)]
    pub replies: bool,
    /// Whether it reacts and reads reactions (§7.3).
    #[serde(default)]
    pub reactions: bool,
    /// Whether it knows the server's own emoji (`docs/server-emoji.md`).
    #[serde(default)]
    pub emoji: bool,
    /// Whether it may be shown the devices under a person's row.
    #[serde(default)]
    pub persons: bool,
    /// What it calls this device: a hint, kept only if it is a string a
    /// label may be (`hxd_core::coalesce::device_label`), and dropped
    /// otherwise rather than refusing the login.
    #[serde(default)]
    pub device_label: Option<Value>,
}

/// A credential that is there, `null` being malformed: taken for absent,
/// it would make a login with a broken one a login with none.
fn there<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Debug, Deserialize)]
pub struct ResumeParams {
    pub session: String,
    pub token: String,
    #[serde(default)]
    pub last_seq: u64,
    pub signs: Option<Signs>,
    #[serde(default)]
    pub sealed: bool,
}

/// The `signs` request: the session's `signs` changed.
#[derive(Debug, Deserialize)]
pub struct SignsParams {
    pub signs: Signs,
}

/// `signs` on `login`, `resume` and its own request: any other value is
/// `bad_request`, as a malformed `params` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Signs {
    /// Signs every lobby line, which the roster shows.
    Default,
    /// Signs only where asked or required.
    Able,
}

impl Signs {
    pub fn as_str(self) -> &'static str {
        match self {
            Signs::Default => "default",
            Signs::Able => "able",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ChatParams {
    pub text: String,
    #[serde(default)]
    pub style: Option<String>,
    /// A handle from `POST /media`, which must be this session's own
    /// upload and still live. The text may be empty when one is
    /// present: the image is the message.
    #[serde(default)]
    pub media: Option<String>,
    /// The room it is said in; 0 or absent is the lobby.
    #[serde(default)]
    pub room: u32,
    /// The client's own id for the line, as on `msg`: sent again under
    /// the same guid into the same room, lately, it is the same line.
    #[serde(default)]
    pub guid: Option<String>,
    /// The line's detached form, base64url (`docs/e2e-messages.md` §4.7).
    #[serde(default)]
    pub signed: Option<String>,
    /// What it answers, with `replies` (§7.3).
    #[serde(default)]
    pub re: Option<Value>,
    /// The server emoji its text names, with `emoji`
    /// (`docs/server-emoji.md` §8).
    #[serde(default)]
    pub emoji: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub struct NickParams {
    pub nick: Option<String>,
    pub icon: Option<u16>,
}

/// An absent `room` and `room: 0` are both the lobby
/// (`docs/chat-rooms.md` §7).
#[derive(Debug, Deserialize)]
pub struct RoomTopicParams {
    #[serde(default)]
    pub room: u32,
    pub topic: String,
}

/// A private message names its recipient one of two ways: `to` is a uid
/// on the roster, `to_login` an account whether or not it holds a session.
/// Exactly one, and the frontend refuses both or neither rather than
/// picking — a client that sent both meant something, and guessing which
/// is how a message reaches the wrong person.
#[derive(Debug, Deserialize)]
pub struct MsgParams {
    #[serde(default)]
    pub to: Option<u16>,
    #[serde(default)]
    pub to_login: Option<String>,
    /// Absent only beside `sealed`, which carries a message in its place.
    #[serde(default)]
    pub text: Option<String>,
    /// The client's own id for this message. Sending it again with the
    /// same guid is the same message — stored once — which is what makes
    /// a retry safe after a socket died between the send and the reply.
    /// The answer is as of now, not as of the first send: a recipient
    /// who has arrived in the meantime gets it, and the retry says
    /// `queued: false` where the original said `true`.
    #[serde(default)]
    pub guid: Option<String>,
    /// The same handle rule as `chat`: this session's own upload, still
    /// live. A retry with the same guid is the same message, image and
    /// all.
    #[serde(default)]
    pub media: Option<String>,
    /// The message's detached form, base64url (`docs/e2e-messages.md`
    /// §4.9).
    #[serde(default)]
    pub signed: Option<String>,
    /// A sealed message, base64url, and the SHA-256 of the `device_enc`
    /// key it was sealed to (§4.3).
    #[serde(default)]
    pub sealed: Option<String>,
    #[serde(default)]
    pub cert: Option<String>,
    /// A box for each device of a person, from a `persons` client, in
    /// place of `sealed` and `cert`.
    #[serde(default)]
    pub boxes: Option<Vec<BoxParams>>,
    /// What it answers, with `replies` (§7.3).
    #[serde(default)]
    pub re: Option<Value>,
    /// As on `chat`.
    #[serde(default)]
    pub emoji: Option<Value>,
}

/// One box of `msg`'s `boxes`: a sealed message for one device, and the
/// SHA-256 of the `device_enc` key it was sealed to.
#[derive(Debug, Deserialize)]
pub struct BoxParams {
    pub device: u64,
    pub sealed: String,
    pub cert: String,
}

/// Both fields are optional, so `inbox` with no `params` at all is a
/// valid request for the first page — `from_value::<InboxParams>(Null)`
/// is not, which is why the handler treats a null as `{}`.
#[derive(Debug, Default, Deserialize)]
pub struct InboxParams {
    /// Page backwards from this cursor, exclusive.
    #[serde(default)]
    pub before: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
pub struct HistoryParams {
    /// The room it pages; 0 or absent is the lobby.
    #[serde(default)]
    pub room: u32,
    #[serde(default)]
    pub before: Option<u64>,
    #[serde(default)]
    pub after: Option<u64>,
    #[serde(default)]
    pub limit: Option<usize>,
    /// Lines by id in place of the cursors, with `replies` (§7.3). Read
    /// as it came, so that a session without `replies` has it ignored
    /// whatever it holds, as an unknown param is (§5).
    #[serde(default)]
    pub ids: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
pub struct FilesPathParams {
    /// Slash-separated UTF-8 path relative to the configured Files root.
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub struct FilesDownloadParams {
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub struct FilesUploadParams {
    pub path: String,
    /// Decimal, as every size on this wire.
    pub size: String,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default)]
    pub fresh: bool,
}

#[derive(Debug, Deserialize)]
pub struct FilesMoveParams {
    pub path: String,
    /// The entry's new path: another folder, another name, or both.
    pub to: String,
}

#[derive(Debug, Deserialize)]
pub struct FilesCommentParams {
    pub path: String,
    /// Empty clears the comment.
    pub comment: String,
}

#[derive(Debug, Deserialize)]
pub struct MsgReadParams {
    pub up_to: u64,
}

/// Who to block. A login names an account; a uid names whoever is on the
/// roster under it, which is the only way to name an identity user
/// admitted as a guest — they have a fingerprint to hold a block against
/// but no account login of their own.
///
/// `unblock` may instead take a `fingerprint`, which `blocks` reports: once
/// that guest has left, the roster cannot answer for their uid and their
/// login is `guest`, so the fingerprint is the only name left.
#[derive(Debug, Deserialize)]
pub struct BlockParams {
    #[serde(default)]
    pub login: Option<String>,
    #[serde(default)]
    pub uid: Option<u16>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    /// A withdrawal, taken before the block (§7.5).
    #[serde(default)]
    pub withdraw: Option<String>,
}

/// One entry of the `blocks` list.
pub fn blocked_json(m: &hxd_core::inbox::Mailbox) -> serde_json::Value {
    let mut v = json!({ "login": m.login });
    if let Some(fp) = m.fingerprint {
        v["fingerprint"] = json!(hl_identity::Fingerprint(fp).to_string());
    }
    v
}

// --- Voice (docs/voice.md §8) -------------------------------------------
//
// A transliteration of the same six messages the legacy wire carries as
// transactions 600-606. `cid` defaults to 0 because the ng MVP has no
// private chats and its voice is the lobby's; the field is here from the
// start so nothing changes when they land.

#[derive(Debug, Default, Deserialize)]
pub struct VoiceRoomParams {
    #[serde(default)]
    pub cid: u32,
}

#[derive(Debug, Deserialize)]
pub struct VoiceAnswerParams {
    #[serde(default)]
    pub cid: u32,
    pub sdp: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct VoiceIceParams {
    #[serde(default)]
    pub cid: u32,
    /// The `RTCIceCandidateInit` dictionary, or `null` for
    /// end-of-candidates. An object rather than the JSON *string* the
    /// legacy wire carries, because this transport is already JSON and a
    /// browser hands the result straight to `addIceCandidate`.
    #[serde(default)]
    pub candidate: Option<IceJson>,
}

#[derive(Debug, Deserialize)]
pub struct VoiceMuteParams {
    #[serde(default)]
    pub cid: u32,
    pub muted: bool,
}

/// `RTCIceCandidateInit`, spelled the way the WebRTC API spells it.
#[derive(Debug, Default, Deserialize)]
pub struct IceJson {
    /// Required, and deliberately not defaulted. An empty string here is
    /// meaningful — it is end-of-candidates — so letting a missing field
    /// produce one would turn `{"candidate": {}}` into a signal the
    /// client never sent. Absent means malformed, and gets said so.
    pub candidate: String,
    #[serde(default, rename = "sdpMid")]
    pub sdp_mid: Option<String>,
    #[serde(default, rename = "sdpMLineIndex")]
    pub sdp_mline_index: Option<u32>,
    #[serde(default, rename = "usernameFragment")]
    pub username_fragment: Option<String>,
}

impl From<IceJson> for IceCandidate {
    fn from(j: IceJson) -> Self {
        IceCandidate {
            candidate: j.candidate,
            sdp_mid: j.sdp_mid,
            sdp_mline_index: j.sdp_mline_index,
            username_fragment: j.username_fragment,
        }
    }
}

/// A candidate on its way out. End-of-candidates is `null` rather than an
/// object with an empty string: a browser passes `null` to
/// `addIceCandidate` to mean exactly that.
pub fn ice_json(c: &IceCandidate) -> Value {
    if c.is_end_of_candidates() {
        return Value::Null;
    }
    let mut v = json!({ "candidate": c.candidate });
    if let Some(m) = &c.sdp_mid {
        v["sdpMid"] = json!(m);
    }
    if let Some(i) = c.sdp_mline_index {
        v["sdpMLineIndex"] = json!(i);
    }
    if let Some(u) = &c.username_fragment {
        v["usernameFragment"] = json!(u);
    }
    v
}

pub fn participants_json(ps: &[VoiceParticipant]) -> Value {
    Value::Array(
        ps.iter()
            .map(|p| json!({ "uid": p.uid, "muted": p.muted }))
            .collect(),
    )
}

// --- Video (docs/capabilities-video.md §"Hotline-ng Binding") -----------
//
// The same four requests and one event the classic wire carries as
// 607-611, transliterated. `kind` is a string here rather than an
// integer, `paused` a boolean rather than a flags word, and `streams` an
// array of objects rather than a packed blob — for the same reason the
// voice binding sends a participant array: the transport is already JSON
// and a mobile client should not be decoding bit fields.
//
// SDP and ICE are *not* transliterated, because there is nothing to
// transliterate: video renegotiation is `voice_offer` / `voice_answer` /
// `voice_ice` on the same peer connection, unchanged in shape.

#[derive(Debug, Deserialize)]
pub struct VideoStartParams {
    #[serde(default)]
    pub cid: u32,
    pub kind: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct VideoStopParams {
    #[serde(default)]
    pub cid: u32,
    /// Omitted stops every publication this session holds in the room.
    #[serde(default)]
    pub kind: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct VideoStateParams {
    #[serde(default)]
    pub cid: u32,
    pub kind: String,
    pub paused: bool,
}

#[derive(Debug, Default, Deserialize)]
pub struct VideoSubscribeParams {
    #[serde(default)]
    pub cid: u32,
    /// The **complete** desired set; `[]` turns all video off in one
    /// request. For a mobile client this is the whole point of the
    /// binding — the ng protocol exists for clients on cellular
    /// connections, and this is the message that keeps a video room
    /// affordable on one.
    #[serde(default)]
    pub streams: Vec<VideoStreamJson>,
}

#[derive(Debug, Deserialize)]
pub struct VideoStreamJson {
    pub uid: u16,
    pub kind: String,
}

/// Read a subscription array, dropping entries that name a kind this
/// revision doesn't define rather than failing the whole request — a
/// client from a later revision asking for screen audio should lose that
/// one stream, not its subscription set.
pub fn parse_streams(v: &[VideoStreamJson]) -> Vec<VideoStream> {
    v.iter()
        .filter_map(|s| {
            Some(VideoStream {
                uid: s.uid,
                kind: VideoKind::from_name(&s.kind)?,
            })
        })
        .collect()
}

pub fn publishers_json(ps: &[VideoPublication]) -> Value {
    Value::Array(
        ps.iter()
            .map(|p| json!({ "uid": p.uid, "kind": p.kind.name(), "paused": p.paused }))
            .collect(),
    )
}

fn limits_json(l: &VideoLimits) -> Value {
    json!({
        "max_width": l.max_width,
        "max_height": l.max_height,
        "max_fps": l.max_fps,
        "max_bitrate": l.max_bitrate,
        "max_per_room": l.max_per_room,
    })
}

/// The login reply's `video` object: the ceilings, reported once as an
/// object rather than as a repeated field.
pub fn video_limits_json(c: &VideoConfig) -> Value {
    json!({
        "camera": limits_json(&c.camera),
        "screen": limits_json(&c.screen),
    })
}

/// The error code and text for a refused video operation. Codes are the
/// closed set the spec's ng-binding table lists.
pub fn video_err(e: VideoError) -> (&'static str, &'static str) {
    match e {
        VideoError::Disabled => ("video_disabled", "Video is not available on this server."),
        VideoError::NotInVoice => ("not_in_voice", "You are not in that voice chat."),
        VideoError::AlreadyPublishing => ("already_publishing", "You are already publishing that."),
        VideoError::NotPublishing => ("not_publishing", "You are not publishing that."),
        VideoError::Full(VideoKind::Screen) => (
            "video_full",
            "Someone else is already sharing. Ask them to stop first.",
        ),
        VideoError::Full(VideoKind::Camera) => (
            "video_full",
            "This room has as many cameras on as it allows.",
        ),
        VideoError::RateLimited { .. } => ("rate_limited", "You are changing video too often."),
    }
}

/// The error reply for a refused video operation, with `retry_after`
/// when the refusal was the session's allowance.
pub fn video_reply_err(id: u64, e: VideoError) -> String {
    let (code, text) = video_err(e);
    match e {
        VideoError::RateLimited { retry_after } => reply_err_retry(id, code, text, retry_after),
        _ => reply_err(id, code, text),
    }
}

/// The error code and text for a refused voice operation. Codes are the
/// closed set docs/voice.md §8 lists; the text is for a human.
pub fn voice_err(e: VoiceError) -> (&'static str, &'static str) {
    match e {
        VoiceError::Disabled => (
            "voice_disabled",
            "Voice chat is not available on this server.",
        ),
        VoiceError::NoSuchChat => ("no_such_chat", "That chat does not exist."),
        VoiceError::NotAMember => ("not_a_member", "You are not in that chat."),
        VoiceError::RoomFull => ("voice_full", "That voice chat is full."),
        VoiceError::NotInVoice => ("not_in_voice", "You are not in that voice chat."),
        VoiceError::BadAnswer => ("bad_answer", "Your client's voice session was rejected."),
        VoiceError::RateLimited { .. } => ("rate_limited", "You are joining voice chat too often."),
    }
}

/// The error reply for a refused voice operation, with `retry_after`
/// when the refusal was the session's allowance.
pub fn voice_reply_err(id: u64, e: VoiceError) -> String {
    let (code, text) = voice_err(e);
    match e {
        VoiceError::RateLimited { retry_after } => reply_err_retry(id, code, text, retry_after),
        _ => reply_err(id, code, text),
    }
}

pub fn reply_ok(id: u64, ok: Value) -> String {
    json!({ "reply": id, "ok": ok }).to_string()
}

/// [`reply_ok`] for a reply that carries the roster as `users`, written
/// from the domain's records rather than built as a tree first.
pub fn reply_ok_with_users(id: u64, ok: Value, users: &[UserInfo]) -> String {
    reply_ok_with_roster(id, ok, users, &HashMap::new())
}

/// [`reply_ok_with_users`], each person's row the viewer may see the
/// devices under carrying them.
pub fn reply_ok_with_roster(
    id: u64,
    mut ok: Value,
    users: &[UserInfo],
    devices: &HashMap<hxd_core::Uid, Vec<Device>>,
) -> String {
    // `users` is this function's to write: one in `ok` would be written
    // twice, and a reply that is not an object has nowhere to put it.
    assert!(ok.is_object(), "a reply carrying the roster is an object");
    if let Some(ok) = ok.as_object_mut() {
        ok.remove("users");
    }
    #[derive(serde::Serialize)]
    struct Ok<'a> {
        #[serde(flatten)]
        rest: Value,
        users: Vec<RowOut<'a>>,
    }
    #[derive(serde::Serialize)]
    struct Reply<'a> {
        reply: u64,
        ok: Ok<'a>,
    }
    serde_json::to_string(&Reply {
        reply: id,
        ok: Ok {
            rest: ok,
            users: users
                .iter()
                .map(|u| RowOut(u, devices.get(&u.uid).map(Vec::as_slice)))
                .collect(),
        },
    })
    .expect("these types always serialize")
}

pub fn reply_err(id: u64, code: &str, text: &str) -> String {
    json!({ "reply": id, "error": { "code": code, "text": text } }).to_string()
}

/// A login or resume refused as revoked, with the floor as `epoch` where
/// the certificate was issued below it (§6.1).
pub fn reply_err_revoked(id: u64, floor: Option<u64>) -> String {
    let mut reply = json!({ "reply": id, "error": {
        "code": "revoked",
        "text": "This key is revoked on this server.",
    } });
    if let Some(floor) = floor {
        reply["error"]["epoch"] = json!(floor);
    }
    reply.to_string()
}

/// A login refused by a ban: `banned`, with the ban's reason and when it
/// runs out, if it does (`docs/moderation.md` §3.5).
pub fn reply_err_banned(id: u64, hit: &hxd_core::ban::BanHit) -> String {
    json!({ "reply": id, "error": {
        "code": "banned",
        "text": format!("You are banned: {}", hit.reason),
        "reason": hit.reason,
        "expires_at": hit.expires_at.map(unix),
    } })
    .to_string()
}

/// A login or resume refused by its account's limits (§6.1). One whose
/// account already holds as many connections as `[limits]
/// connections_per_account` lets it is `too_many_connections`, with no
/// `retry_after`: waiting does not help, closing one of the others does.
/// One whose account has been logging in faster than
/// `reconnect_seconds` lets it is `rate_limited`, with how long to wait.
pub fn reply_err_account(id: u64, refused: hxd_core::AccountRefused) -> String {
    match refused {
        hxd_core::AccountRefused::Full => reply_err(
            id,
            "too_many_connections",
            "This account is already connected as many times as it may be. \
             Disconnect one and try again.",
        ),
        hxd_core::AccountRefused::TooFast(wait) => reply_err_retry(
            id,
            "rate_limited",
            "This account is logging in too often. Try again shortly.",
            crate::conn::retry_secs(wait),
        ),
    }
}

/// [`reply_err`] with the seconds to wait before asking again (§10).
pub fn reply_err_retry(id: u64, code: &str, text: &str, retry_after: u64) -> String {
    json!({ "reply": id, "error": { "code": code, "text": text, "retry_after": retry_after } })
        .to_string()
}

pub fn status_str(s: SessionStatus) -> &'static str {
    match s {
        SessionStatus::Active => "active",
        SessionStatus::Idle => "idle",
        SessionStatus::Detached => "detached",
    }
}

pub fn user_json(u: &UserInfo) -> Value {
    serde_json::to_value(UserOut(u)).unwrap_or(Value::Null)
}

/// A device entry (`hxd_core::coalesce::Device`): the server's facts,
/// then the client's label, and `identity` only where there is something
/// true to say in it.
pub fn device_json(d: &Device) -> Value {
    let mut v = json!({
        "device": d.device,
        "wire": if d.ng { "ng" } else { "classic" },
        "proved": d.proved,
        "transport": if d.encrypted { "encrypted" } else { "cleartext" },
        "status": status_str(d.status),
        "since": d.since,
    });
    if let Some(login) = &d.login {
        v["login"] = json!(login);
    }
    if let Some(addr) = d.addr {
        v["addr"] = json!(addr.to_string());
    }
    if let Some(label) = &d.label {
        v["label"] = json!(label);
    }
    if d.sealed || d.signs {
        let mut identity = json!({});
        if d.sealed {
            identity["sealed"] = json!(true);
        }
        if d.signs {
            identity["signs"] = json!(true);
        }
        v["identity"] = identity;
    }
    v
}

/// A `user` object with the devices under it, for a viewer that may see
/// them; with none, a [`UserOut`].
pub struct RowOut<'a>(pub &'a UserInfo, pub Option<&'a [Device]>);

impl serde::Serialize for RowOut<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        write_user(&mut m, self.0)?;
        if let Some(devices) = self.1 {
            let devices: Vec<Value> = devices.iter().map(device_json).collect();
            m.serialize_entry("devices", &devices)?;
        }
        m.end()
    }
}

/// A `user` object as it is written, without building it as a
/// [`Value`] first. The roster in every login reply and every join goes
/// through here: once per login for everyone present, and once per
/// person present for every login, which a login storm multiplies.
pub struct UserOut<'a>(pub &'a UserInfo);

impl serde::Serialize for UserOut<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        write_user(&mut m, self.0)?;
        m.end()
    }
}

fn write_user<M: serde::ser::SerializeMap>(m: &mut M, u: &UserInfo) -> Result<(), M::Error> {
    m.serialize_entry("uid", &u.uid)?;
    m.serialize_entry("nick", &u.nick)?;
    m.serialize_entry("icon", &u.icon)?;
    m.serialize_entry("admin", &u.admin)?;
    m.serialize_entry("status", status_str(u.status))?;
    // `docs/hotline-ng-auth.md` §7.2, §8: what other users may
    // know about this session's link.
    // A ghost's connection is another server's, which this one knows
    // only as that server said, over a link trying the user transport
    // draft.
    let transport = if let Some(remote) = &u.remote {
        match remote.transport {
            Some(RemoteTransport::Encrypted) => "encrypted",
            Some(RemoteTransport::Cleartext) => "cleartext",
            Some(RemoteTransport::Weak) => "weak",
            None => "unknown",
        }
    } else if u.transport.encrypted {
        "encrypted"
    } else {
        "cleartext"
    };
    m.serialize_entry("transport", transport)?;
    // Present only where it is true, so a roster row costs nothing for
    // the 65,534 sessions that are people.
    if u.system {
        m.serialize_entry("system", &true)?;
    }
    if u.bot {
        m.serialize_entry("bot", &true)?;
    }
    // Present only when there is one, like `identity`: a change that
    // clears it is a `user_changed` without the key (`docs/avatars.md`).
    if let Some(avatar) = &u.avatar {
        m.serialize_entry("avatar", &crate::avatar::avatar_json(avatar))?;
    }
    if let Some(color) = u.color {
        m.serialize_entry("color", &color)?;
    }
    if !u.roles.is_empty() {
        m.serialize_entry("roles", &u.roles)?;
    }
    if let Some(pronouns) = &u.pronouns {
        m.serialize_entry("pronouns", pronouns)?;
    }
    if let Some(r) = &u.remote {
        m.serialize_entry("remote", &remote_json(r))?;
        // As its home server says, over a link trying the user keys
        // draft; nothing more of an identity is shown.
        if let Some(fp) = r.fingerprint {
            let mut identity = json!({ "fingerprint": hl_identity::Fingerprint(fp).to_string() });
            if r.signs {
                identity["signs"] = json!(true);
            }
            m.serialize_entry("identity", &identity)?;
        }
    }
    if let Some(id) = &u.transport.identity {
        let mut identity = json!({
            "fingerprint": hl_identity::Fingerprint(id.fingerprint).to_string(),
            "handle": id.handle,
        });
        if id.signs {
            identity["signs"] = json!(true);
        }
        if id.sealed.is_some() {
            identity["sealed"] = json!(true);
        }
        m.serialize_entry("identity", &identity)?;
    }
    Ok(())
}

/// Where a ghost is from (`docs/server-link.md` §5), with its home
/// server's key when that server gave one (`docs/e2e-messages.md` §5).
fn remote_json(r: &hxd_core::server_link::RemoteRef) -> Value {
    home_json(&r.home_name, &r.home_tag, r.tagged, r.server_key)
}

fn home_json(server: &str, tag: &str, tagged: bool, server_key: Option<[u8; 32]>) -> Value {
    let mut v = json!({ "server": server, "tag": tag, "tagged": tagged });
    if let Some(key) = server_key {
        v["server_key"] = json!(b64url(&key));
    }
    v
}

/// An event on the wire, written as it goes.
#[derive(serde::Serialize)]
struct EventOut<'a, D: serde::Serialize> {
    seq: u64,
    ev: &'a str,
    data: D,
}

#[derive(serde::Serialize)]
struct UserData<'a> {
    user: UserOut<'a>,
}

#[derive(serde::Serialize)]
struct UidData {
    uid: hxd_core::Uid,
}

#[derive(serde::Serialize)]
struct ChatData<'a> {
    from: FromData<'a>,
    text: &'a str,
    style: &'static str,
    at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<hxd_core::history::LineId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    media: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    re: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    emoji: Option<Value>,
}

#[derive(serde::Serialize)]
struct FromData<'a> {
    uid: hxd_core::Uid,
    nick: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<Value>,
}

/// Encode one domain event as a wire event frame.
///
/// Events without an ng mapping in the MVP (the private-chat family) are
/// not skipped — skipping would put holes in the seq stream that a client
/// couldn't distinguish from loss. They become a placeholder frame
/// instead, which clients ignore per the unknown-`ev` rule, keeping
/// `last_seq` accounting exact.
///
/// `replies` is whether this session declared `replies`: only such a
/// session is sent what a line or message answers. `emoji` likewise, for
/// the server emoji a line or message names.
pub fn event_json(se: &SeqEvent, replies: bool, emoji: bool) -> String {
    // The presence events first, written without a tree: every login and
    // every departure is one of these to everyone present.
    let out = |ev, data| {
        serde_json::to_string(&EventOut {
            seq: se.seq,
            ev,
            data,
        })
        .expect("these types always serialize")
    };
    match &se.event {
        Event::Joined(u) => return out("user_joined", UserData { user: UserOut(u) }),
        Event::PersonRow {
            joined,
            user,
            devices,
        } => {
            #[derive(serde::Serialize)]
            struct RowData<'a> {
                user: RowOut<'a>,
            }
            let ev = if *joined {
                "user_joined"
            } else {
                "user_changed"
            };
            return serde_json::to_string(&EventOut {
                seq: se.seq,
                ev,
                data: RowData {
                    user: RowOut(user, Some(devices)),
                },
            })
            .expect("these types always serialize");
        }
        // An avatar change is a change to the user object on this wire;
        // only the legacy one says it with a transaction of its own.
        Event::Changed(u) | Event::AvatarChanged(u) => {
            return out("user_changed", UserData { user: UserOut(u) })
        }
        _ => {}
    }
    // Public chat too: every line is one of these to everyone present.
    if let Event::Chat {
        cid: 0,
        from,
        text,
        style,
        id,
        at,
        media,
        guid,
        signed,
        re,
        emoji: refs,
        ..
    } = &se.event
    {
        let data = ChatData {
            from: FromData {
                uid: from.uid,
                nick: &from.nick,
                remote: from.remote.as_ref().map(remote_json),
            },
            text,
            style: if *style == 1 { "action" } else { "normal" },
            at: unix(*at),
            id: *id,
            media: media.as_ref().map(crate::media::media_json),
            guid: guid.as_ref().map(|g| g.as_str()),
            signed: signed.as_deref().map(b64url),
            re: re
                .as_deref()
                .filter(|_| replies)
                .and_then(crate::replies::json),
            emoji: refs.as_ref().filter(|_| emoji).map(crate::emoji::json),
        };
        return serde_json::to_string(&EventOut {
            seq: se.seq,
            ev: "chat",
            data,
        })
        .expect("these types always serialize");
    }
    if let Event::Parted(uid) = &se.event {
        return serde_json::to_string(&EventOut {
            seq: se.seq,
            ev: "user_parted",
            data: UidData { uid: *uid },
        })
        .expect("these types always serialize");
    }
    let (ev, data) = match &se.event {
        Event::Notice { cid: 0, text, .. } => ("notice", json!({ "text": text })),
        Event::ChatSubject { cid: 0, subject } => ("subject", json!({ "subject": subject })),
        Event::Msg {
            from,
            from_nick,
            from_login,
            text,
            cursor,
            reference,
            sent_at,
            queued,
            media,
            signed,
            re,
            im,
            reactions,
            emoji: refs,
            ..
        } => {
            // `uid` is 0 when a queued message's sender has no session
            // now; `login` is the account that survives either way, and
            // is *absent* when there is nobody to reply to — a guest, or
            // a sender whose account has since gone. Absent rather than
            // null, so a client can test for the key; likewise `id` and
            // `ref`, which only exist for a message the store holds.
            let mut from_obj = json!({ "uid": from, "nick": from_nick });
            if let Some(login) = from_login {
                from_obj["login"] = json!(login);
            }
            let mut data = json!({
                "from": from_obj,
                "text": text,
                "at": unix(*sent_at),
                "queued": queued,
            });
            if let Some(cursor) = cursor {
                data["id"] = json!(cursor);
            }
            if let Some(r) = reference {
                data["ref"] = json!(b64url(r));
            }
            // Present without an `id` for a message whose handle died
            // while it waited: the placeholder is still worth rendering
            // (`docs/inline-media.md` §9).
            if let Some(media) = media {
                data["media"] = crate::media::media_json(media);
            }
            if let Some(signed) = signed {
                data["signed"] = json!(b64url(signed));
            }
            if let Some(guid) = im {
                data["im"] = json!(true);
                data["guid"] = json!(guid.as_str());
            }
            crate::reactions::add(&mut data, reactions.as_deref());
            crate::replies::add(&mut data, re.as_deref(), replies);
            crate::emoji::add(&mut data, refs.as_ref(), emoji);
            ("msg", data)
        }
        // `id` and `queued: true` never: a sealed message is never stored.
        Event::Sealed {
            from,
            from_nick,
            from_login,
            from_fingerprint,
            from_device,
            sealed,
            at,
        } => {
            let mut from_obj = json!({
                "uid": from,
                "nick": from_nick,
                "fingerprint": hl_identity::Fingerprint(*from_fingerprint).to_string(),
            });
            if let Some(login) = from_login {
                from_obj["login"] = json!(login);
            }
            if let Some(device) = from_device {
                from_obj["device"] = json!(device);
            }
            let mut data = json!({
                "from": from_obj,
                "text": "[Encrypted message]",
                "at": unix(*at),
                "queued": false,
            });
            match sealed {
                Some(sealed) => data["sealed"] = json!(b64url(sealed)),
                None => data["sealed_lost"] = json!(true),
            }
            ("msg", data)
        }
        Event::Broadcast {
            from,
            from_nick,
            text,
        } => (
            "broadcast",
            json!({ "from": { "uid": from, "nick": from_nick }, "text": text }),
        ),
        Event::Kicked => ("kicked", json!({})),
        Event::Ended => ("ended", json!({})),
        Event::Relinked => ("relinked", json!({})),
        Event::SignedOut => ("signed_out", json!({})),
        Event::AccountChanged(account) => {
            let mut data = crate::accounts::access_json(account.access);
            // Not bits, so the bitmap cannot say they were lost; as the
            // login reply's `self` says them (docs/account-admin.md §5.4).
            if account.manage_rooms {
                data["manage_rooms"] = json!(true);
            }
            if account.moderate {
                data["moderator"] = json!(true);
            }
            if account.manage_roles {
                data["manage_roles"] = json!(true);
            }
            ("account_changed", data)
        }
        Event::RosterStale => ("roster_stale", json!({})),
        Event::RolesChanged(list) => (
            "roles_changed",
            json!({ "list": list.iter().map(crate::accounts::role_shown_json).collect::<Vec<_>>() }),
        ),
        // A client blanks the line in place (moderation.md §5); history
        // already answers it as the tombstone.
        Event::ChatRedacted { id } => ("chat_redacted", json!({ "id": id })),
        Event::ChatPurged { ids } => ("chat_purged", json!({ "ids": ids })),
        Event::Report(report) => ("report", crate::moderation::report_json(report)),
        Event::ReportClosed { id, outcome, yours } => (
            "report_closed",
            json!({ "id": id, "outcome": outcome.name(), "yours": yours }),
        ),
        // A client drops the image and keeps the placeholder the line or
        // message already carries (moderation.md §5).
        Event::MediaRevoked { id } => (
            "media_revoked",
            json!({ "id": hxd_core::media::handle_str(id) }),
        ),
        Event::VoiceOffer { cid, sdp } => ("voice_offer", json!({ "cid": cid, "sdp": sdp })),
        Event::VoiceIce { cid, candidate } => (
            "voice_ice",
            json!({ "cid": cid, "candidate": ice_json(candidate) }),
        ),
        Event::VoiceStatus { cid, participants } => (
            "voice_status",
            json!({ "cid": cid, "participants": participants_json(participants) }),
        ),
        // The complete publication list on every emission, exactly as
        // transaction 611 carries it: a client replaces its whole view of
        // the room's video state on each one.
        Event::VideoStatus { cid, publications } => (
            "video_status",
            json!({ "cid": cid, "publishers": publishers_json(publications) }),
        ),
        // "Your copy is stale", to everyone who may read news
        // (`docs/news.md` §9.3). A header, so a client showing that
        // category can splice one row in rather than refetch.
        Event::NewsPosted {
            id,
            category,
            root,
            parent,
            subject,
            from_nick,
            at,
            attachments,
        } => (
            "news_posted",
            json!({
                "id": id,
                "category": category,
                "root": root,
                "parent": parent,
                "subject": subject,
                "from": { "nick": from_nick },
                "at": unix(*at),
                "attachments": attachments,
            }),
        ),
        Event::NewsEdited { id, category } => {
            ("news_edited", json!({ "id": id, "category": category }))
        }
        Event::NewsDeleted { id, category } => {
            ("news_deleted", json!({ "id": id, "category": category }))
        }
        Event::NewsPurged { articles } => (
            "news_purged",
            json!({
                "articles": articles
                    .iter()
                    .map(|(id, category)| json!({ "id": id, "category": category }))
                    .collect::<Vec<_>>(),
            }),
        ),
        Event::NewsNode(node) => ("news_node", json!({ "node": crate::news::node_json(node) })),
        Event::NewsNodeDeleted { id } => ("news_node_deleted", json!({ "id": id })),
        // Addressed to one account, where the ones above go to every
        // reader: the one a client raises a badge on (§10.6).
        Event::NewsNotify(n) => ("news_notify", crate::news::notified_json(n)),
        // A room's, only ever to a session that asked about rooms
        // (`docs/chat-rooms.md` §7.3); the lobby's never carry `room`.
        Event::InRoom { room, event } => in_room_json(*room, event, replies, emoji),
        Event::RoomAdded(v) => ("room_added", json!({ "room": crate::rooms::room_json(v) })),
        Event::RoomChanged(v) => (
            "room_changed",
            json!({ "room": crate::rooms::room_json(v) }),
        ),
        Event::RoomRemoved { room } => ("room_removed", json!({ "room": room })),
        // Only ever to a session that speaks the friend family (§7.5).
        Event::FriendEntry(e) => (
            "friend",
            json!({ "friend": crate::friends::friend_json(e) }),
        ),
        Event::FriendRequest {
            login,
            fingerprint,
            note,
            offer,
        } => {
            let mut data = crate::friends::named(login, fingerprint.as_ref());
            if let Some(note) = note {
                data["note"] = json!(note);
            }
            // Only ever in the event a friendships session is sent.
            if let Some(offer) = offer {
                data["offer"] = json!(b64url(offer));
            }
            ("friend_request", data)
        }
        Event::Presence {
            login,
            fingerprint,
            state,
            status_text,
        } => (
            "presence",
            crate::friends::presence_json(
                login,
                fingerprint.as_ref(),
                *state,
                status_text.as_deref(),
            ),
        ),
        Event::Im(m) => {
            let mut data = crate::friends::im_json(m);
            crate::replies::add(&mut data, m.re.as_ref(), replies);
            crate::emoji::add(&mut data, m.emoji.as_ref(), emoji);
            ("im", data)
        }
        Event::Receipt {
            login,
            fingerprint,
            guid,
            read,
        } => {
            let mut data = crate::friends::named(login, fingerprint.as_ref());
            data["guid"] = json!(guid.as_str());
            data["read"] = json!(read);
            ("receipt", data)
        }
        Event::Typing {
            login,
            fingerprint,
            typing,
        } => {
            let mut data = crate::friends::named(login, fingerprint.as_ref());
            data["typing"] = json!(typing);
            ("typing", data)
        }
        Event::RequestsChanged { count } => ("requests_changed", json!({ "count": count })),
        // Only ever to a session that declared `reactions` (§7.3).
        Event::ReactionsChanged(changes) => (
            "reactions_changed",
            json!({ "changes": changes.iter().map(crate::reactions::change_json).collect::<Vec<_>>() }),
        ),
        // Only ever to a session that declared `emoji`.
        Event::EmojiChanged { revision } => ("emoji_changed", json!({ "revision": revision })),
        // No ng mapping yet (private-chat family, and any future event this
        // build predates): emit a placeholder so seq accounting stays
        // gapless. Clients ignore unknown `ev` values per spec.
        _ => ("unsupported", json!({})),
    };
    json!({ "seq": se.seq, "ev": ev, "data": data }).to_string()
}

/// An event about a room, as the lobby's would be with `room` added, or
/// the placeholder for one this wire does not carry.
fn in_room_json(room: u32, event: &Event, replies: bool, emoji: bool) -> (&'static str, Value) {
    let (ev, mut data) = match event {
        Event::Chat {
            from,
            text,
            style,
            id,
            at,
            media,
            guid,
            signed,
            re,
            emoji: refs,
            ..
        } => {
            let data = ChatData {
                from: FromData {
                    uid: from.uid,
                    nick: &from.nick,
                    remote: None,
                },
                text,
                style: if *style == 1 { "action" } else { "normal" },
                at: unix(*at),
                id: *id,
                media: media.as_ref().map(crate::media::media_json),
                guid: guid.as_ref().map(|g| g.as_str()),
                signed: signed.as_deref().map(b64url),
                re: re
                    .as_deref()
                    .filter(|_| replies)
                    .and_then(crate::replies::json),
                emoji: refs.as_ref().filter(|_| emoji).map(crate::emoji::json),
            };
            (
                "chat",
                serde_json::to_value(data).expect("always serializes"),
            )
        }
        Event::Notice { text, .. } => ("notice", json!({ "text": text })),
        Event::ChatSubject { subject, .. } => ("subject", json!({ "subject": subject })),
        Event::ChatUserJoined { user, .. } => {
            ("room_member_joined", json!({ "user": user_json(user) }))
        }
        Event::ChatUserParted { uid, .. } => ("room_member_parted", json!({ "uid": uid })),
        Event::RoomParted { uid, reason } => (
            "room_member_parted",
            json!({ "uid": uid, "reason": reason.name() }),
        ),
        Event::ChatRedacted { id } => ("chat_redacted", json!({ "id": id })),
        Event::ChatPurged { ids } => ("chat_purged", json!({ "ids": ids })),
        _ => return ("unsupported", json!({})),
    };
    data["room"] = json!(room);
    (ev, data)
}

/// Unix seconds, the shape every JSON timestamp here takes. Floored at the
/// epoch: a clock set before 1970 should not produce a negative timestamp
/// for a client to puzzle over.
pub fn unix(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A durable history row. Deliberately no uid: it may have been recycled
/// since the line was written.
/// One logged line, as `history` pages it.
///
/// `fetchable` is what the media store says *now*: a line keeps the
/// metadata of the image it carried forever, and the handle only while
/// the bytes are still there. A client renders the placeholder either
/// way and fetches only when there is something to fetch
/// (`docs/inline-media.md` §5.4, §9).
pub fn history_line_json(line: &LogLine, fetchable: bool) -> Value {
    let deleted = line.flags.contains(LineFlags::DELETED);
    let mut value = json!({
        "id": line.id,
        "at": unix(line.at),
        "from": match (deleted, &line.home, line.home_key) {
            (true, _, _) => json!({ "icon": line.icon }),
            (false, None, None) => json!({ "nick": line.from_nick, "icon": line.icon }),
            // Logged as the classic wire shows it; the live event's nick
            // is the bare one, with the tag in `remote`.
            (false, Some(home), server_key) => json!({
                "nick": home
                    .tagged
                    .then(|| line.from_nick.strip_suffix(&format!("@{}", home.tag)))
                    .flatten()
                    .unwrap_or(&line.from_nick),
                "icon": line.icon,
                "remote": home_json(&home.name, &home.tag, home.tagged, server_key),
            }),
            // A signed line logged before its home server's name was
            // kept: the key its scope names is all there is
            // (`docs/e2e-messages.md` §5).
            (false, None, Some(key)) => json!({
                "nick": line.from_nick,
                "icon": line.icon,
                "remote": { "server_key": b64url(&key) },
            }),
        },
        "text": if deleted { "" } else { &line.text },
        "style": if line.flags.contains(LineFlags::ACTION) { "action" } else { "normal" },
    });
    if deleted {
        value["deleted"] = json!(true);
    }
    if let Some(signed) = &line.signed {
        value["signed"] = json!(b64url(signed));
    }
    if let Some(media) = &line.media {
        value["media"] = if deleted {
            json!({
                "type": media.mime,
                "width": media.width,
                "height": media.height,
                "bytes": media.bytes,
                "removed": true,
            })
        } else {
            let mut m = json!({
                "type": media.mime,
                "width": media.width,
                "height": media.height,
                "bytes": media.bytes,
            });
            // Absent rather than null when the bytes have gone — expired,
            // evicted, revoked — so a client can test for the key. The
            // metadata stands on its own: "[an image was here]" is worth
            // rendering and an empty line is not.
            if fetchable {
                m["id"] = json!(b64url(&media.id));
            }
            m
        };
    }
    value
}

/// Base64url without padding, as a handle or a signed form is written.
pub(crate) fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// One stored message, as `inbox` lists it.
///
/// No uid: a message in the list was sent by a session that may be long
/// gone, and a uid from then may belong to someone else now. A client that
/// wants to reply names `from.login`.
pub fn stored_msg_json(m: &hxd_core::StoredMessage, media: Option<&MediaRef>) -> serde_json::Value {
    let mut from = json!({ "nick": m.sender_nick });
    if let Some(login) = m.sender.as_ref().map(|s| &s.login) {
        from["login"] = json!(login);
    }
    let mut value = json!({
        "id": m.cursor,
        "ref": b64url(&m.reference),
        "from": from,
        "text": m.body,
        "at": unix(m.sent_at),
        "read": m.read_at.is_some(),
    });
    // The same shape the `msg` event carries, resolved the same way: the
    // handle while there is one, the metadata either way.
    if let Some(media) = media {
        value["media"] = crate::media::media_json(media);
    }
    if let Some(signed) = &m.signed {
        value["signed"] = json!(b64url(&signed.form));
    }
    if let (Some(SentOn::Relation(_)), Some(guid)) = (m.friendship, &m.guid) {
        value["im"] = json!(true);
        value["guid"] = json!(guid.as_str());
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxd_core::avatar::{AvatarId, AvatarRef};
    use hxd_core::media::MediaType;
    use hxd_core::{IdentityTag, Transport};

    fn user(full: bool) -> UserInfo {
        UserInfo {
            uid: 7,
            transport: Transport {
                encrypted: full,
                identity: full.then(|| IdentityTag {
                    fingerprint: [1; 32],
                    device: [2; 32],
                    handle: Some("ann@example.org".into()),
                    quiet_until: None,
                    signs: false,
                    can_sign: false,
                    device_expires: u64::MAX,
                    device_epoch: 0,
                    sealed: None,
                    device_cert: None,
                }),
                ..Default::default()
            },
            nick: "Ann \"the\" Admin".into(),
            icon: 128,
            admin: full,
            system: full,
            status: SessionStatus::Idle,
            avatar: full.then_some(AvatarRef {
                id: AvatarId([3; 32]),
                mime: MediaType::Png,
                width: 64,
                height: 32,
            }),
            color: full.then_some(0x00ff_8000),
            remote: None,
            roles: if full {
                vec!["staff".into()]
            } else {
                Vec::new()
            },
            // The ng wire works it out from `roles`, never sends it.
            role_color: full.then_some(0x0000_80ff),
            pronouns: full.then(|| "she/her".into()),
            bot: full,
        }
    }

    /// Written as it goes, a user object is the object the tree made:
    /// every field, the optional ones only where they apply.
    #[test]
    fn a_user_object_is_written_as_the_tree_would_have_built_it() {
        for full in [false, true] {
            let u = user(full);
            let mut want = json!({
                "uid": 7, "nick": u.nick, "icon": 128, "admin": full, "status": "idle",
                "transport": if full { "encrypted" } else { "cleartext" },
            });
            if full {
                want["system"] = json!(true);
                want["bot"] = json!(true);
                want["avatar"] = crate::avatar::avatar_json(u.avatar.as_ref().unwrap());
                want["color"] = json!(0x00ff_8000);
                want["roles"] = json!(["staff"]);
                want["pronouns"] = json!("she/her");
                want["identity"] = json!({
                    "fingerprint": hl_identity::Fingerprint([1; 32]).to_string(),
                    "handle": "ann@example.org",
                });
            }
            assert_eq!(user_json(&u), want);
            let joined: Value = serde_json::from_str(&event_json(
                &SeqEvent {
                    seq: 9,
                    event: Event::Joined(u.clone()),
                },
                false,
                false,
            ))
            .unwrap();
            assert_eq!(
                joined,
                json!({ "seq": 9, "ev": "user_joined", "data": { "user": want } })
            );
        }
        let parted: Value = serde_json::from_str(&event_json(
            &SeqEvent {
                seq: 10,
                event: Event::Parted(7),
            },
            false,
            false,
        ))
        .unwrap();
        assert_eq!(
            parted,
            json!({ "seq": 10, "ev": "user_parted", "data": { "uid": 7 } })
        );
    }

    /// On its `inbox` row and on the `msg` that hands it over as mail,
    /// an instant message says what it is and names the guid an `im`
    /// target takes; a private message does neither.
    #[test]
    fn an_instant_message_says_so_and_names_its_guid() {
        let guid = hxd_core::inbox::MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000001");
        for (case, friendship, want) in [
            ("a private message", None, None),
            (
                "an instant message",
                Some(SentOn::Relation(3)),
                guid.clone(),
            ),
        ] {
            let row = hxd_core::StoredMessage {
                sender_proved: None,
                id: 1,
                reference: [4; 16],
                cursor: 1,
                recipient: hxd_core::inbox::Mailbox::login("bob"),
                sender: Some(hxd_core::inbox::Mailbox::login("alice")),
                sender_nick: "alice".into(),
                body: "hi".into(),
                sent_at: std::time::UNIX_EPOCH,
                guid: guid.clone(),
                kind: hxd_core::inbox::MessageKind::Message,
                media: None,
                signed: None,
                friendship,
                re: None,
                emoji: None,
                delivered_at: None,
                read_at: None,
            };
            let msg: Value = serde_json::from_str(&event_json(
                &SeqEvent {
                    seq: 1,
                    event: Event::Msg {
                        from: 0,
                        from_nick: "alice".into(),
                        from_login: Some("alice".into()),
                        text: "hi".into(),
                        cursor: Some(1),
                        reference: Some([4; 16]),
                        sent_at: std::time::UNIX_EPOCH,
                        queued: true,
                        media: None,
                        signed: None,
                        re: None,
                        emoji: None,
                        im: want.clone(),
                        reactions: None,
                    },
                },
                false,
                false,
            ))
            .unwrap();
            for (shape, v) in [
                ("row", stored_msg_json(&row, None)),
                ("msg", msg["data"].clone()),
            ] {
                assert_eq!(
                    (v.get("im"), v.get("guid").and_then(Value::as_str)),
                    (
                        want.as_ref().map(|_| &json!(true)),
                        want.as_ref().map(|g| g.as_str())
                    ),
                    "{case}'s {shape}"
                );
            }
        }
    }

    #[test]
    fn a_reply_with_the_roster_carries_the_rest_beside_it() {
        let reply: Value =
            serde_json::from_str(&reply_ok_with_users(3, json!({ "seq": 0 }), &[user(false)]))
                .unwrap();
        assert_eq!(reply["reply"], 3);
        assert_eq!(reply["ok"]["seq"], 0);
        assert_eq!(reply["ok"]["users"][0], user_json(&user(false)));
    }
}
