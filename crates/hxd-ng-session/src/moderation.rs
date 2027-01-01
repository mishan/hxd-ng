//! Moderation on the ng wire (`docs/moderation.md` §5): the requests,
//! the objects they answer with, and the events a moderator and a
//! reporter receive.
//!
//! Everything here is a translation. Who may act on whom, and what an
//! act leaves behind, are the domain's decisions; this file parses a
//! request, calls the core off the reactor, and writes the answer down.

use std::time::Duration;

use hxd_core::access::bit;
use hxd_core::coalesce::{DeviceKick, DeviceRefusal};
use hxd_core::moderation::{Act, Closed, Report, ReportTarget, Subject};
use hxd_core::{Actor, ModError, Outcome, PersonRef, ReportFilter, ReportRequest};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::conn::{off_reactor, SessState};
use crate::proto::{reply_err, reply_ok, unix, ReqEnvelope};
use crate::NgCtx;

/// The longest ban a `kick` asks for is a year: past that is a mistake,
/// not a sentence.
const MAX_BAN: Duration = Duration::from_secs(365 * 24 * 3600);
/// What `purge` takes when `since` is not said (§3.3).
const DEFAULT_PURGE: Duration = Duration::from_secs(3600);

/// The error code and text for a refused moderation request: the closed
/// set §5 lists.
pub fn mod_err(e: &ModError) -> (&'static str, &'static str) {
    match e {
        ModError::Disabled => (
            "not_available",
            "Moderation of that is not available on this server.",
        ),
        ModError::AccessDenied => ("access_denied", "You are not allowed to do that."),
        ModError::BadRequest(text) => ("bad_request", text),
        ModError::NoSuchLine => ("no_such_line", "There is no such chat line."),
        ModError::NoSuchMedia => ("no_such_media", "No such media."),
        ModError::NoSuchUser => ("no_such_user", "There is nobody by that name."),
        ModError::NoSuchReport => ("no_such_report", "There is no such report."),
        ModError::NoSuchTarget => ("no_such_target", "There is nothing like that to report."),
        ModError::Protected => ("protected", "That user cannot be moderated by you."),
        ModError::NoIdentity => (
            "bad_request",
            "A guest has no identity to purge by. Kick them instead.",
        ),
        ModError::OwnReport => (
            "own_report",
            "That report is about you: another moderator closes it.",
        ),
        ModError::SignedByAnother => (
            "bad_signature",
            "That evidence is signed by someone other than who it reports.",
        ),
        ModError::RateLimited => ("rate_limited", "Slow down."),
        ModError::NoSuchBan => ("no_such_ban", "There is no such ban standing."),
        ModError::ConfigBan => (
            "config_ban",
            "That ban is in the server's configuration; the operator lifts it there.",
        ),
        ModError::NoSession | ModError::Store(_) => ("server_error", "Server error."),
    }
}

fn fingerprint_str(fp: &[u8; 32]) -> String {
    hl_identity::Fingerprint(*fp).to_string()
}

/// Whose a thing is, as far as a moderator is shown. Every field absent
/// that is not known, so a client can test for the key.
fn subject_json(s: &Subject) -> Value {
    let mut v = json!({});
    if let Some(login) = &s.login {
        v["login"] = json!(login);
    }
    if !s.nick.is_empty() {
        v["nick"] = json!(s.nick);
    }
    if let Some(fp) = &s.fingerprint {
        v["fingerprint"] = json!(fingerprint_str(fp));
    }
    v
}

fn closed_json(c: &Closed) -> Value {
    let mut v = json!({
        "at": unix(c.at),
        "by": c.by,
        "outcome": c.outcome.name(),
    });
    if let Some(note) = &c.note {
        v["note"] = json!(note);
    }
    if let Some(of) = c.duplicate_of {
        v["of"] = json!(of);
    }
    v
}

/// A report object (§5).
pub fn report_json(r: &Report) -> Value {
    let mut target = json!({ "kind": r.target.name(), "from": subject_json(&r.about) });
    match r.target {
        // The image a reported line carried, so a moderator's client can
        // show it beside the line: the report made it theirs to fetch.
        ReportTarget::Line(id) => {
            target["line"] = json!(id);
            if let Some(h) = &r.media {
                target["media"] = json!(hxd_core::media::handle_str(h));
            }
            // A signed line's text and signature, from its row when it
            // was reported, so a moderator's tool checks what was signed
            // (`docs/e2e-messages.md` §4.12).
            if let Some(signed) = &r.signed {
                target["text"] = json!(r.evidence.as_deref().unwrap_or_default());
                target["signed"] = json!(crate::proto::b64url(signed));
            }
        }
        ReportTarget::Media(h) => target["media"] = json!(hxd_core::media::handle_str(&h)),
        ReportTarget::Msg(Some(r)) => target["msg"] = json!(crate::proto::b64url(&r)),
        ReportTarget::Msg(None) => {}
        ReportTarget::Article(id) => target["article"] = json!(id),
        ReportTarget::User => {}
    }
    let mut v = json!({
        "id": r.id,
        "at": unix(r.at),
        "status": if r.closed.is_some() { "closed" } else { "open" },
        "target": target,
        "reason": r.reason,
        "verified": r.verified,
    });
    // Absent for a guest reporter, who has no name to give.
    if let Some(by) = &r.reporter {
        v["by"] = json!({ "login": by.login });
    }
    match (&r.target, &r.signed) {
        (ReportTarget::Line(_), Some(_)) => {}
        (_, signed) => {
            if let Some(evidence) = &r.evidence {
                v["evidence"] = json!(evidence);
            }
            if let Some(signed) = signed {
                v["signed"] = json!(crate::proto::b64url(signed));
            }
        }
    }
    if let Some(closed) = &r.closed {
        v["closed"] = closed_json(closed);
    }
    v
}

/// One `moderation_log` entry.
fn act_json(a: &Act) -> Value {
    let mut target = json!({});
    if let Some(line) = a.line {
        target["line"] = json!(line);
    }
    if let Some(media) = &a.media {
        target["media"] = json!(hxd_core::media::handle_str(media));
    }
    if let Some(article) = a.article {
        target["article"] = json!(article);
    }
    if let Some(report) = a.report {
        target["report"] = json!(report);
    }
    if let Some(room) = a.room {
        target["room"] = json!(room);
    }
    if let Some(login) = &a.login {
        target["login"] = json!(login);
    }
    if let Some(fp) = &a.fingerprint {
        target["fingerprint"] = json!(fingerprint_str(fp));
    }
    let mut v = json!({
        "id": a.id,
        "kind": a.kind.name(),
        "at": unix(a.at),
        "by": a.actor,
        "target": target,
        "reason": a.reason,
    });
    // Scrubbed evidence is an empty string, and says so by being absent:
    // "there was something here" is the audit row's own job.
    if let Some(evidence) = a.evidence.as_ref().filter(|e| !e.is_empty()) {
        v["evidence"] = json!(evidence);
    }
    if let Some(signed) = &a.signed {
        v["signed"] = json!(crate::proto::b64url(signed));
    }
    if let hxd_core::ActKind::Unknown(n) = a.kind {
        v["kind_number"] = json!(n);
    }
    v
}

/// The login reply's `moderation` block: present for a moderator on a
/// server that keeps reports, so a client can badge before any event.
pub fn login_json(core: &hxd_core::Core, uid: hxd_core::Uid) -> Option<Value> {
    core.moderation_open(uid)
        .map(|open| json!({ "open": open }))
}

#[derive(Debug, Default, Deserialize)]
struct UserParams {
    #[serde(default)]
    uid: Option<hxd_core::Uid>,
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    fingerprint: Option<String>,
}

impl UserParams {
    /// Exactly one of the three, or nothing.
    fn person(&self) -> Option<PersonRef> {
        match (self.uid, &self.login, &self.fingerprint) {
            (Some(uid), None, None) => Some(PersonRef::Uid(uid)),
            (None, Some(login), None) => Some(PersonRef::Login(login.clone())),
            (None, None, Some(fp)) => {
                hl_identity::Fingerprint::parse(fp).map(|f| PersonRef::Fingerprint(f.0))
            }
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
struct ReportParams {
    #[serde(default)]
    line: Option<u64>,
    #[serde(default)]
    media: Option<String>,
    #[serde(default)]
    msg: Option<u64>,
    #[serde(default)]
    user: Option<UserParams>,
    #[serde(default)]
    article: Option<hxd_core::ArticleId>,
    reason: String,
    #[serde(default)]
    evidence: Option<String>,
    /// What `evidence` pastes, signed (`docs/e2e-messages.md` §4.12).
    #[serde(default)]
    signed: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct PageParams {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    before: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct CloseParams {
    id: u64,
    outcome: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    of: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RedactParams {
    id: u64,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct RevokeParams {
    media: String,
    reason: String,
    #[serde(default)]
    block: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct PurgeParams {
    #[serde(flatten)]
    who: UserParams,
    #[serde(default)]
    since: Option<u64>,
    reason: String,
}

#[derive(Debug, Deserialize)]
struct KickParams {
    uid: hxd_core::Uid,
    /// One device of the person `uid` names, kicked alone.
    #[serde(default)]
    device: Option<u64>,
    #[serde(default)]
    ban: Option<u64>,
    #[serde(default)]
    purge: Option<u64>,
    #[serde(default)]
    reason: Option<String>,
}

/// Is this one of ours?
pub(crate) fn handles(req: &str) -> bool {
    matches!(
        req,
        "report"
            | "reports"
            | "report_close"
            | "redact"
            | "revoke"
            | "purge"
            | "kick"
            | "moderation_log"
    )
}

/// Handle one moderation request and return the frame that answers it.
pub(crate) async fn handle(ctx: &NgCtx, state: &SessState, req: &ReqEnvelope) -> String {
    let id = req.id;
    let uid = state.uid;
    let by = Actor::Session(uid);
    let refused = |e: ModError| {
        let (code, text) = mod_err(&e);
        reply_err(id, code, text)
    };
    let params = if req.params.is_null() {
        json!({})
    } else {
        req.params.clone()
    };
    fn parse<T: DeserializeOwned>(v: Value) -> Option<T> {
        serde_json::from_value(v).ok()
    }
    let malformed = || reply_err(id, "bad_request", "Malformed moderation request.");
    let answer = |r: Option<Result<Value, ModError>>| match r {
        Some(Ok(ok)) => reply_ok(id, ok),
        Some(Err(e)) => refused(e),
        None => reply_err(id, "server_error", "Server error."),
    };
    let core = &ctx.core;

    match req.req.as_str() {
        "report" => {
            let Some(p) = parse::<ReportParams>(params) else {
                return malformed();
            };
            let named = [
                p.line.is_some(),
                p.media.is_some(),
                p.msg.is_some(),
                p.user.is_some(),
                p.article.is_some(),
            ];
            // Pasted and signed, it may name nobody: the signature does.
            let pasted = match p.signed.as_deref() {
                None => None,
                Some(_) if p.user.is_none() && named.iter().any(|n| *n) => {
                    return reply_err(
                        id,
                        "bad_request",
                        "Signed evidence is pasted about a user, or about nobody named.",
                    )
                }
                Some(signed) => {
                    match crate::signed::pasted(ctx, state, p.evidence.as_deref(), signed) {
                        Ok(pasted) => {
                            // A linked server's line, under a key this
                            // server vouched for when it showed one.
                            if let Some(key) = pasted.elsewhere {
                                if off_reactor(core, move |c| c.knows_server_key(&key)).await
                                    != Some(true)
                                {
                                    let text = "Signed for a server this one does not know.";
                                    return reply_err(id, "bad_signature", text);
                                }
                            }
                            Some(pasted)
                        }
                        Err(refused) => return refused.reply(id),
                    }
                }
            };
            let count = named.iter().filter(|n| **n).count();
            if count != 1 && !(count == 0 && pasted.is_some()) {
                return reply_err(
                    id,
                    "bad_request",
                    "A report names exactly one of line, media, msg, user or article.",
                );
            }
            let what = if let Some(line) = p.line {
                ReportRequest::Line(line)
            } else if let Some(media) = &p.media {
                match hxd_core::media::handle_from_str(media) {
                    Some(h) => ReportRequest::Media(h),
                    // A handle that does not parse names nothing, and is
                    // answered as one that names nothing it was shown.
                    None => return refused(ModError::NoSuchTarget),
                }
            } else if let Some(msg) = p.msg {
                ReportRequest::Msg(msg)
            } else if let Some(article) = p.article {
                ReportRequest::Article(article)
            } else if let (None, Some(pasted)) = (&p.user, &pasted) {
                ReportRequest::User(PersonRef::Fingerprint(pasted.signer))
            } else {
                match p.user.as_ref().and_then(UserParams::person) {
                    Some(who) => ReportRequest::User(who),
                    None => {
                        return reply_err(
                            id,
                            "bad_request",
                            "A user is named by exactly one of uid, login or fingerprint.",
                        )
                    }
                }
            };
            answer(
                off_reactor(core, move |c| {
                    let (evidence, pasted) = match pasted {
                        Some(pasted) => (Some(pasted.text), Some((pasted.form, pasted.signer))),
                        None => (p.evidence, None),
                    };
                    c.report_signed(uid, what, &p.reason, evidence, pasted)
                        .map(|f| {
                            json!({
                                "id": f.id,
                                "outcome": f.outcome.map_or("open", Outcome::name),
                                "follow_up": f.follow_up,
                            })
                        })
                })
                .await,
            )
        }

        "reports" => {
            let Some(p) = parse::<PageParams>(params) else {
                return malformed();
            };
            let filter = match p.status.as_deref() {
                None | Some("open") => ReportFilter::Open,
                Some("closed") => ReportFilter::Closed,
                Some("all") => ReportFilter::All,
                Some(_) => return reply_err(id, "bad_request", "`status` is open, closed or all."),
            };
            if p.limit.is_some_and(|n| !(1..=100).contains(&n)) {
                return reply_err(id, "bad_request", "`limit` is between 1 and 100.");
            }
            let limit = p.limit.unwrap_or(50);
            answer(
                off_reactor(core, move |c| {
                    c.reports(by, filter, p.before, limit).map(|(page, more)| {
                        json!({
                            "reports": page.iter().map(report_json).collect::<Vec<_>>(),
                            "has_more": more,
                        })
                    })
                })
                .await,
            )
        }

        "report_close" => {
            let Some(p) = parse::<CloseParams>(params) else {
                return malformed();
            };
            let outcome = match Outcome::from_name(&p.outcome) {
                Some(o @ (Outcome::Dismissed | Outcome::Duplicate)) => o,
                _ => return reply_err(id, "bad_request", "`outcome` is dismissed or duplicate."),
            };
            answer(
                off_reactor(core, move |c| {
                    c.report_close(by, p.id, outcome, p.note, p.of)
                        .map(|()| json!({}))
                })
                .await,
            )
        }

        "redact" => {
            let Some(p) = parse::<RedactParams>(params) else {
                return malformed();
            };
            answer(
                off_reactor(core, move |c| {
                    c.redact_line(by, p.id, &p.reason).map(|()| json!({}))
                })
                .await,
            )
        }

        "revoke" => {
            let Some(p) = parse::<RevokeParams>(params) else {
                return malformed();
            };
            let Some(handle) = hxd_core::media::handle_from_str(&p.media) else {
                return refused(ModError::NoSuchMedia);
            };
            let block = p.block.unwrap_or(true);
            answer(
                off_reactor(core, move |c| {
                    c.revoke_media(by, &handle, &p.reason, block)
                        .map(|()| json!({}))
                })
                .await,
            )
        }

        "purge" => {
            let Some(p) = parse::<PurgeParams>(params) else {
                return malformed();
            };
            let Some(who) = p.who.person() else {
                return reply_err(
                    id,
                    "bad_request",
                    "A purge names exactly one of uid, login or fingerprint.",
                );
            };
            let within = p.since.map_or(DEFAULT_PURGE, Duration::from_secs);
            answer(
                off_reactor(core, move |c| {
                    c.purge_sender(by, &who, within, &p.reason).map(|purged| {
                        json!({
                            "lines": purged.lines.len(),
                            "media": purged.media.len(),
                            "articles": purged.articles.len(),
                        })
                    })
                })
                .await,
            )
        }

        // New to this wire, which has only ever *received* `kicked`. It
        // asks what a legacy kick asks, in the same order and with the
        // same public announcement; `purge` inside it asks for
        // `moderate` too, as the purge request does (§5).
        "kick" => {
            let Some(p) = parse::<KickParams>(params) else {
                return malformed();
            };
            if !state.access.has(bit::DISCONNECT_USERS) {
                return reply_err(
                    id,
                    "access_denied",
                    "You are not allowed to disconnect users.",
                );
            }
            // One device of a person, for a client that knows its devices.
            // From any other it is refused: read as a kick of the whole
            // row, it would be an escalation the client never asked for.
            if p.device.is_some() && !state.persons {
                return reply_err(
                    id,
                    "bad_request",
                    "`device` is for a client that declared `persons`.",
                );
            }
            if let Some(device) = p.device {
                // The person stays, so there is nothing a ban or a purge
                // of one device could mean.
                if p.ban.is_some() || p.purge.is_some() {
                    return reply_err(
                        id,
                        "bad_request",
                        "A device is kicked alone, with no ban or purge.",
                    );
                }
                if core.ghost_ref(p.uid).is_some() {
                    return reply_err(
                        id,
                        "bad_request",
                        "A user of another server has no devices here.",
                    );
                }
                if core.user_details(p.uid).is_none() {
                    return refused(ModError::NoSuchUser);
                }
                if core
                    .access_of(p.uid)
                    .is_some_and(|a| a.has(bit::CANT_BE_DISCONNECTED))
                {
                    return refused(ModError::Protected);
                }
                // A moderator's own stale device is `device_end`'s, a
                // session alone's own row among them.
                if p.uid == uid || core.kicks_own_row(uid, p.uid) {
                    return refused(ModError::BadRequest("You cannot kick yourself."));
                }
                match core.kick_device(p.uid, device) {
                    Ok(DeviceKick::Ended) => return reply_ok(id, json!({})),
                    // Its last device: the person goes, kicked as below.
                    Ok(DeviceKick::Last) => {}
                    Err(DeviceRefusal::NoSuchUser) => return refused(ModError::NoSuchUser),
                    Err(DeviceRefusal::NoSuchDevice) => {
                        return reply_err(id, "no_such_device", "No such device.")
                    }
                    Err(DeviceRefusal::Failed) => {
                        return reply_err(id, "server_error", "Server error.")
                    }
                }
            }
            // A user of another server: hidden here at once, and the kick
            // or ban asked of their server, whose answer is awaited in
            // place, as ng replies keep their requests' order.
            // A ban of no time is a kick, as a classic ban time of zero is.
            let ghost_ban = p
                .ban
                .filter(|s| *s != 0)
                .map(|s| hxd_core::server_link::GhostBan {
                    for_: Some(Duration::from_secs(s).min(MAX_BAN)),
                    reason: p.reason.clone().unwrap_or_default(),
                });
            let banning = ghost_ban.is_some();
            // Taken before the kick, as their server's answer may take the
            // ghost away before the purge looks for its lines.
            let ghost = core.ghost_ref(p.uid);
            if let Some(kick) = core.ghost_kick(uid, p.uid, ghost_ban) {
                // Hidden first, so lines of its still on their way are not
                // shown, then its lines here purged.
                if let (Some(secs), Some(ghost)) = (p.purge, ghost) {
                    let why = p.reason.clone().unwrap_or_default();
                    let within = Duration::from_secs(secs);
                    match off_reactor(core, move |c| c.purge_ghost(by, &ghost, within, &why)).await
                    {
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return refused(e),
                        None => return reply_err(id, "server_error", "Server error."),
                    }
                }
                let wait = hxd_core::server_link::PEER_WAIT;
                let done = matches!(
                    tokio::time::timeout(wait, kick.answer).await,
                    Ok(Ok(Ok(())))
                );
                return reply_ok(
                    id,
                    json!({ "hidden_here": true, "network": done, "banned": banning && done }),
                );
            }
            // A session no list shows is nobody to kick.
            if core.user_details(p.uid).is_none() {
                return refused(ModError::NoSuchUser);
            }
            if core
                .access_of(p.uid)
                .is_some_and(|a| a.has(bit::CANT_BE_DISCONNECTED))
            {
                return refused(ModError::Protected);
            }
            // Every device of a person is kicked together, this one too.
            if core.kicks_own_row(uid, p.uid) {
                return refused(ModError::BadRequest("You cannot kick yourself."));
            }
            let purge = p.purge.map(|secs| {
                (
                    PersonRef::Uid(p.uid),
                    Duration::from_secs(secs),
                    p.reason.clone().unwrap_or_default(),
                )
            });
            let ban = p.ban.map(|s| Duration::from_secs(s).min(MAX_BAN));
            let kick_ban = ban.map(|for_| hxd_core::KickBan {
                by,
                for_,
                reason: p
                    .reason
                    .clone()
                    .filter(|r| !r.trim().is_empty())
                    .unwrap_or_else(|| "banned by a moderator".into()),
            });
            let target = p.uid;
            // A purge and a ban are store writes: off the reactor. Whether
            // the purge may be made is asked before the kick, which it
            // refuses with nothing done; it is made after the kick's first
            // step, so a person's other devices say nothing between the two.
            let kicked = off_reactor(core, move |c| {
                let check = match purge {
                    Some((who, within, why)) => match c.purge_check(by, &who, &why) {
                        Ok(check) => Some((check, within)),
                        // A guest has nothing to purge by, and is exactly
                        // who this button is pressed on: the kick still
                        // happens, as the legacy `kick_purges` path does.
                        Err(ModError::NoIdentity) => None,
                        Err(e) => return Err(e),
                    },
                    None => None,
                };
                Ok(c.kick_purging(target, kick_ban, check))
            })
            .await;
            let (kicked, purged) = match kicked {
                Some(Ok(kicked)) => kicked,
                Some(Err(e)) => return refused(e),
                None => return reply_err(id, "server_error", "Server error."),
            };
            match kicked {
                Ok(hxd_core::Kicked { nick, banned }) => {
                    // The reference server's wording, which the legacy
                    // kick uses too: one room, one announcement, which
                    // says "banned" only when a ban was placed.
                    let by_nick = core.user(uid).map(|u| u.nick).unwrap_or_default();
                    let verb = if banned { "banned" } else { "kicked" };
                    core.chat_notice(0, uid, format!("{nick} has been {verb} by {by_nick}"));
                    // Made, whatever became of the purge: an error would
                    // invite a retry, of a uid someone else may hold next.
                    match purged {
                        Some(false) => reply_ok(id, json!({ "purged": false })),
                        _ => reply_ok(id, json!({})),
                    }
                }
                Err(_) => refused(ModError::NoSuchUser),
            }
        }

        "moderation_log" => {
            let Some(p) = parse::<PageParams>(params) else {
                return malformed();
            };
            if p.status.is_some() {
                return malformed();
            }
            if p.limit.is_some_and(|n| !(1..=100).contains(&n)) {
                return reply_err(id, "bad_request", "`limit` is between 1 and 100.");
            }
            let limit = p.limit.unwrap_or(50);
            answer(
                off_reactor(core, move |c| {
                    c.moderation_log(by, p.before, limit).map(|(page, more)| {
                        json!({
                            "entries": page.iter().map(act_json).collect::<Vec<_>>(),
                            "has_more": more,
                        })
                    })
                })
                .await,
            )
        }

        _ => reply_err(id, "unknown_method", "Unknown request."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hxd_core::ActKind;

    #[test]
    fn an_entry_says_its_kind_and_an_unknown_one_its_number() {
        for (kind, name, number) in [
            (ActKind::Redact, "redact", None),
            (ActKind::Unknown(9999), "unknown", Some(9999)),
        ] {
            let v = act_json(&Act {
                id: 1,
                kind,
                actor: "carol".into(),
                actor_fp: None,
                line: None,
                media: None,
                article: None,
                report: None,
                room: None,
                login: None,
                fingerprint: None,
                reason: String::new(),
                evidence: None,
                signed: None,
                media_hash: None,
                at: std::time::UNIX_EPOCH,
            });
            assert_eq!(v["kind"], name);
            assert_eq!(v.get("kind_number").and_then(Value::as_i64), number);
        }
    }
}
