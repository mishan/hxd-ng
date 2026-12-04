//! `[moderation]`, where the audit trail lives, its sweeper, and the
//! operator's commands (`docs/moderation.md` §7).
//!
//! The commands act as `cli` in the audit trail and run against the
//! store directly, so they work while the server is down: a `Core` is
//! built around the same files the server opens, with no roster, and the
//! acts run through it exactly as a moderator's would. A running server
//! sees the change on its next read. Images are the exception — they
//! live in the running server's memory — and `media revoke` says so.

use std::sync::Arc;
use std::time::Duration;

use hxd_core::moderation::{ActKind, Outcome, Report, ReportFilter, ReportTarget};
use hxd_core::{Actor, Core, PersonRef};
use serde::Deserialize;

use crate::Config;

/// `[moderation]` (§7). Every key optional, and the section too: a
/// server has moderation whenever it has something to moderate.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModerationSection {
    /// Days a redacted line's text stays readable to moderators in the
    /// audit trail. 0 keeps it forever.
    #[serde(default = "default_evidence_days")]
    pub evidence_days: u32,
    /// Days a closed report is kept, and a ban that has ended. 0 keeps
    /// them forever.
    #[serde(default = "default_report_days")]
    pub report_days: u32,
    /// Days a reported image may outlive its handle's TTL.
    #[serde(default = "default_pin_days")]
    pub pin_days: u32,
    /// Reports as private messages to moderators on the legacy wire.
    #[serde(default = "crate::default_true")]
    pub notify_legacy: bool,
    /// Seconds of a kicked user's output a legacy kick purges; 0 = none.
    #[serde(default)]
    pub kick_purges: u64,
    /// How wide a kick's ban is on an IPv6 address, in bits.
    #[serde(default = "default_ban_v6_prefix")]
    pub ban_v6_prefix: u8,
}

fn default_ban_v6_prefix() -> u8 {
    64
}

impl Default for ModerationSection {
    fn default() -> Self {
        ModerationSection {
            evidence_days: default_evidence_days(),
            report_days: default_report_days(),
            pin_days: default_pin_days(),
            notify_legacy: true,
            kick_purges: 0,
            ban_v6_prefix: default_ban_v6_prefix(),
        }
    }
}

fn default_evidence_days() -> u32 {
    30
}

fn default_report_days() -> u32 {
    90
}

fn default_pin_days() -> u32 {
    7
}

impl ModerationSection {
    pub fn to_policy(&self) -> hxd_core::ModerationPolicy {
        hxd_core::ModerationPolicy {
            evidence_days: self.evidence_days,
            report_days: self.report_days,
            pin_days: self.pin_days,
            notify_legacy: self.notify_legacy,
            kick_purges: Duration::from_secs(self.kick_purges),
            ban_v6_prefix: self.ban_v6_prefix,
        }
    }

    pub fn check(&self) -> Result<(), String> {
        if !(16..=128).contains(&self.ban_v6_prefix) {
            return Err("[moderation] ban_v6_prefix is a prefix length from 16 to 128 bits".into());
        }
        if self.pin_days == 0 {
            return Err(
                "[moderation] pin_days must be at least 1: a reported image has to outlive \
                 the moderator's first look at it"
                    .into(),
            );
        }
        Ok(())
    }
}

/// The policy the config asks for, the section's defaults without one.
pub(crate) fn policy(config: &Config) -> hxd_core::ModerationPolicy {
    config.moderation.as_ref().map_or_else(
        || ModerationSection::default().to_policy(),
        |m| m.to_policy(),
    )
}

/// Retention for the trail, the reports and the bans that have ended:
/// hourly, on the blocking pool, like every other sweeper.
pub async fn pruner(core: Arc<Core>) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let core = core.clone();
        let (scrubbed, pruned, bans) =
            crate::spawn_blocking("prune", move || core.prune_moderation())
                .await
                .unwrap_or((0, 0, 0));
        if scrubbed + pruned + bans > 0 {
            tracing::debug!(scrubbed, pruned, bans, "moderation retention");
        }
    }
}

/// A duration as an operator types one: `90s`, `30m`, `1h`, `7d`, bare
/// seconds, or `all`. `--since`'s: `all` reaches back past anything on
/// record.
pub fn parse_since(text: &str) -> Result<Duration, String> {
    if text.trim() == "all" {
        return Ok(Duration::from_secs(u64::MAX / 2));
    }
    parse_span("--since", text)
}

/// The longest `--for` a ban takes: past it the answer is a ban until
/// lifted, which is what leaving `--for` off (or `--for all`) says.
const BAN_FOR_MAX: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// `hxd ban add --for`: how long, or `None` (`all`) for until lifted.
pub fn parse_ban_for(text: &str) -> Result<Option<Duration>, String> {
    if text.trim() == "all" {
        return Ok(None);
    }
    let d = parse_span("--for", text)?;
    if d > BAN_FOR_MAX {
        return Err(format!(
            "--for {:?} is longer than a ban runs; `--for all`, or no --for, bans until lifted",
            text.trim()
        ));
    }
    if d.is_zero() {
        return Err(format!("--for {:?} would end before it began", text.trim()));
    }
    Ok(Some(d))
}

fn parse_span(flag: &str, text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(i) => text.split_at(i),
        None => (text, "s"),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("{flag} {text:?}: expected e.g. 90s, 30m, 1h, 7d or all"))?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 24 * 3600,
        _ => return Err(format!("{flag} {text:?}: the unit is s, m, h or d")),
    };
    n.checked_mul(scale)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("{flag} {text:?} is too long"))
}

fn refused(e: hxd_core::ModError) -> String {
    use hxd_core::ModError::*;
    match e {
        Disabled => "that is not kept on this server".into(),
        AccessDenied => "not allowed".into(),
        BadRequest(why) => why.to_string(),
        NoSuchLine => "no such chat line".into(),
        NoSuchMedia => "no such image".into(),
        NoSuchUser => "nobody by that name".into(),
        NoSuchReport => "no such report".into(),
        NoSuchTarget => "no such target".into(),
        Protected => "protected".into(),
        NoIdentity => "a guest has no identity to purge by".into(),
        OwnReport => "that report is about you".into(),
        SignedByAnother => "that evidence is signed by someone else".into(),
        RateLimited => "rate limited".into(),
        NoSession => "no session".into(),
        NoSuchBan => "no such ban standing".into(),
        ConfigBan => "that ban is in the config file: remove it there and reload".into(),
        Store(e) => e.to_string(),
    }
}

/// A `Core` around the server's own stores, for the operator to act
/// through. `read_only` opens nothing for writing and migrates nothing,
/// for `--dry-run`.
fn operator_core(config: &Config, read_only: bool) -> Result<Core, String> {
    use hxd_store_sqlite::SqliteStore;
    let layout = crate::store::Layout::resolve(config)?;
    let path = layout.core.clone();
    if !path.exists() {
        return Err(format!(
            "{}: no database yet, so nothing to moderate",
            path.display()
        ));
    }
    let store = if read_only {
        Arc::new(
            SqliteStore::open_read_only(&path).map_err(|e| format!("{}: {e}", path.display()))?,
        )
    } else {
        layout.open_core(false)?
    };
    crate::store::check_offline(&layout, config, &store)?;
    let accounts = Arc::new(
        hxd_auth_file::FileAuth::new(&config.paths.accounts).with_roles(&config.roles.file)?,
    );
    let core = Core::new().with_accounts(accounts.clone());
    // Each store where the server placed it, one store to a file, the
    // core's where it shares the core's file; a file with no schema yet
    // holds nothing.
    let opened = std::cell::RefCell::new(vec![(crate::database_path(&path)?, store.clone())]);
    let open = |s: crate::store::Store| -> Result<Option<Arc<SqliteStore>>, String> {
        let Some(p) = layout.path(s).filter(|p| p.exists()) else {
            return Ok(None);
        };
        let key = crate::database_path(p)?;
        if let Some((_, store)) = opened.borrow().iter().find(|(k, _)| *k == key) {
            return Ok(Some(store.clone()));
        }
        let schema = hxd_store_sqlite::peek(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !schema.schema {
            return Ok(None);
        }
        let store = if read_only {
            Arc::new(SqliteStore::open_read_only(p).map_err(|e| format!("{}: {e}", p.display()))?)
        } else {
            crate::open_sqlite(p, hxd_store_sqlite::Synchronous::Normal)?
        };
        opened.borrow_mut().push((key, store.clone()));
        Ok(Some(store))
    };
    let core = match (config.history.as_ref(), open(crate::store::Store::History)?) {
        (Some(h), Some(log)) => core.with_history(
            log,
            hxd_core::history::HistoryPolicy {
                max_lines: h.max_lines,
                max_days: h.max_days,
                max_page: h.max_page,
                replay: h.replay,
            },
        ),
        _ => core,
    };
    let core = match (config.news.as_ref(), open(crate::store::Store::News)?) {
        (Some(n), Some(news)) => core.with_news(news, n.to_policy()),
        _ => core,
    };
    // The trail's file is `[inbox]`'s wherever there is one.
    let core = match config.inbox.as_ref() {
        Some(i) => core.with_inbox(store.clone(), accounts, i.policy()),
        None => core,
    };
    Ok(core.with_moderation(store, policy(config)))
}

/// `hxd history redact <id> --reason R`.
pub fn redact(config: &Config, id: u64, reason: &str) -> Result<(), String> {
    operator_core(config, false)?
        .redact_line(Actor::Operator, id, reason)
        .map_err(refused)
}

/// The audit row for `hxd room delete`, once the core file it is kept
/// in exists. `false` before then.
pub fn room_delete(config: &Config, room: u32, name: &str, reason: &str) -> Result<bool, String> {
    if !crate::store::core_path(config).exists() {
        return Ok(false);
    }
    operator_core(config, false)?
        .room_delete_record(Actor::Operator, room, name, reason)
        .map_err(refused)?;
    Ok(true)
}

/// `hxd media revoke`: images live in the running server's memory, and
/// this process is not that server.
pub fn media_revoke() -> Result<(), String> {
    Err(
        "media revoke needs the running server: images live in its memory, not in the \
         database. Revoke from an ng client (the `revoke` request), which records it here \
         like any other act."
            .into(),
    )
}

/// What a purge took, or would.
pub struct PurgeReport {
    pub lines: usize,
    pub articles: usize,
}

/// `hxd purge <login> [--fingerprint FP] [--since 1h] --reason R
/// [--dry-run]`. Images live in the running server's memory and are not
/// reachable from here; lines and articles are.
pub fn purge(
    config: &Config,
    login: &str,
    fingerprint: Option<&str>,
    since: Duration,
    reason: &str,
    dry_run: bool,
) -> Result<PurgeReport, String> {
    let who = match fingerprint {
        Some(text) => PersonRef::Fingerprint(crate::parse_fingerprint(text)?),
        None => PersonRef::Login(login.to_string()),
    };
    let core = operator_core(config, dry_run)?;
    let purged = if dry_run {
        core.purge_preview(&who, since)
    } else {
        core.purge_sender(Actor::Operator, &who, since, reason)
    }
    .map_err(refused)?;
    Ok(PurgeReport {
        lines: purged.lines.len(),
        articles: purged.articles.len(),
    })
}

fn report_line(r: &Report) -> String {
    let status = match &r.closed {
        None => "open".to_string(),
        Some(c) => format!("{} by {}", c.outcome.name(), c.by),
    };
    let target = match r.target {
        ReportTarget::Line(id) => format!(" (line {id})"),
        ReportTarget::Media(h) => format!(" (image {})", hxd_core::media::handle_str(&h)),
        ReportTarget::Msg(Some(r)) => format!(" (message {})", hxd_core::inbox::ref_str(&r)),
        ReportTarget::Msg(None) => String::new(),
        ReportTarget::User | ReportTarget::Article(_) => String::new(),
    };
    let mut out = format!(
        "{}  {}  {}{target}",
        hxd_session::session::stamp(r.at),
        status,
        r.summary()
    );
    if let Some(evidence) = &r.evidence {
        let label = if r.verified {
            "evidence"
        } else {
            "pasted, unverified"
        };
        out.push_str(&format!(
            "\n    {label}: {}",
            evidence.replace('\n', "\n    ")
        ));
    }
    if let Some(note) = r.closed.as_ref().and_then(|c| c.note.as_ref()) {
        out.push_str(&format!("\n    note: {note}"));
    }
    out
}

/// `hxd reports [--all]`: the open reports, or every one, newest first.
pub fn reports(config: &Config, all: bool) -> Result<String, String> {
    let core = operator_core(config, true)?;
    let filter = if all {
        ReportFilter::All
    } else {
        ReportFilter::Open
    };
    let mut out = Vec::new();
    let mut before = None;
    loop {
        let (page, more) = core
            .reports(Actor::Operator, filter, before, 100)
            .map_err(refused)?;
        before = page.last().map(|r| r.id);
        out.extend(page.iter().map(report_line));
        if !more {
            break;
        }
    }
    if out.is_empty() {
        return Ok(if all { "no reports" } else { "no open reports" }.into());
    }
    Ok(out.join("\n"))
}

/// `hxd reports close <id> --outcome dismissed|duplicate [--note N]
/// [--of ID]`.
pub fn reports_close(
    config: &Config,
    id: u64,
    outcome: &str,
    note: Option<String>,
    of: Option<u64>,
) -> Result<(), String> {
    let outcome = match Outcome::from_name(outcome) {
        Some(o @ (Outcome::Dismissed | Outcome::Duplicate)) => o,
        _ => return Err("--outcome is dismissed or duplicate".into()),
    };
    operator_core(config, false)?
        .report_close(Actor::Operator, id, outcome, note, of)
        .map_err(refused)
}

/// `hxd moderation log [--limit N]`: the audit trail, newest first.
pub fn log(config: &Config, limit: usize) -> Result<String, String> {
    let core = operator_core(config, true)?;
    let (acts, _) = core
        .moderation_log(Actor::Operator, None, limit)
        .map_err(refused)?;
    if acts.is_empty() {
        return Ok("nothing has been moderated".into());
    }
    let lines: Vec<String> = acts
        .iter()
        .map(|a| {
            let mut target = Vec::new();
            if let Some(line) = a.line {
                target.push(format!("line {line}"));
            }
            if let Some(media) = &a.media {
                target.push(format!("image {}", hxd_core::media::handle_str(media)));
            }
            if let Some(article) = a.article {
                target.push(format!("article #{article}"));
            }
            if let Some(report) = a.report {
                target.push(format!("report #{report}"));
            }
            if let Some(room) = a.room {
                target.push(format!("room {room}"));
            }
            if let Some(login) = &a.login {
                target.push(format!("of {login}"));
            }
            let why = if a.reason.is_empty()
                && matches!(a.kind, ActKind::NewsDelete | ActKind::RoomDelete)
            {
                "(no reason given)"
            } else {
                a.reason.as_str()
            };
            let kind = match a.kind {
                ActKind::Unknown(n) => format!("unknown ({n})"),
                kind => kind.name().to_string(),
            };
            let mut out = format!(
                "#{}  {}  {kind} by {}: {}  — {why}",
                a.id,
                hxd_session::session::stamp(a.at),
                a.actor,
                target.join(", "),
            );
            if let Some(evidence) = a.evidence.as_ref().filter(|e| !e.is_empty()) {
                out.push_str(&format!("\n    {}", evidence.replace('\n', "\n    ")));
            }
            out
        })
        .collect();
    Ok(lines.join("\n"))
}

/// How a ban reads in `hxd ban list`.
fn ban_line(b: &hxd_core::ban::Ban) -> String {
    let target = b
        .target
        .describe(|fp| hl_identity::Fingerprint(*fp).to_string());
    let until = match (b.lifted_at, b.lifted_by.as_deref(), b.expires_at) {
        (Some(at), Some(by), _) => format!("lifted {} by {by}", unix(at)),
        // Closed by nobody: it ran out before its target was banned again.
        (Some(at), None, _) => format!("expired {}", unix(at)),
        (None, _, Some(at)) => format!("until {}", unix(at)),
        (None, _, None) => "until lifted".into(),
    };
    format!(
        "#{} {target}: {} ({}, {} by {}, {until})",
        b.id,
        b.reason,
        b.source.name(),
        unix(b.created_at),
        b.actor
    )
}

fn unix(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `hxd ban add`: a ban on the operator's word, against the store
/// directly. A running server applies it on SIGHUP.
pub fn ban_add(
    config: &Config,
    target: &str,
    reason: &str,
    note: Option<String>,
    for_: Option<Duration>,
) -> Result<String, String> {
    let target = hxd_core::ban::BanTarget::parse(target, |fp| crate::parse_fingerprint(fp).ok())?;
    let core = operator_core(config, false)?;
    let placed = core
        .place_ban(
            Actor::Operator,
            hxd_core::ban::NewBan {
                target,
                reason: reason.to_owned(),
                note,
                expires_at: for_
                    .map(|d| {
                        std::time::SystemTime::now()
                            .checked_add(d)
                            .ok_or("--for runs past what the clock can say")
                    })
                    .transpose()?,
                source: hxd_core::ban::BanSource::Cli,
            },
        )
        .map_err(refused)?;
    Ok(placed.iter().map(ban_line).collect::<Vec<_>>().join("\n"))
}

/// How a ban this server asked of a linked server reads in `hxd ban
/// list`: numbered `n#`, as `hxd ban lift` takes it.
fn network_ban_line(b: &hxd_core::server_link::NetworkBan) -> String {
    let until = match (b.lifted_at, b.lift_asked, b.expires_at) {
        (Some(at), _, _) => format!("lifted {}", unix(at)),
        (None, Some(at), _) => format!("lift asked {}, not yet answered", unix(at)),
        (None, None, Some(at)) => format!("until {}", unix(at)),
        (None, None, None) => "until lifted".into(),
    };
    format!(
        "n#{} {} on {}: {} (asked of {}, {} by {}, {until})",
        b.id,
        b.nick,
        b.home_tag,
        b.reason,
        b.home_tag,
        unix(b.created_at),
        b.actor
    )
}

/// `hxd ban list`: the standing bans, or with `all` every one on record,
/// and then the bans this server asked linked servers for.
pub fn ban_list(config: &Config, all: bool) -> Result<String, String> {
    let core = operator_core(config, true)?;
    let bans = core.list_bans(!all, None, usize::MAX).map_err(refused)?;
    let now = std::time::SystemTime::now();
    let network: Vec<_> = core
        .network_bans()
        .map_err(refused)?
        .into_iter()
        .filter(|b| all || b.standing(now))
        .collect();
    if bans.is_empty() && network.is_empty() {
        return Ok(if all {
            "nobody has been banned".into()
        } else {
            "nobody is banned".into()
        });
    }
    Ok(bans
        .iter()
        .map(ban_line)
        .chain(network.iter().map(network_ban_line))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Bans this server asked linked servers for that still stand: `hxd link
/// reset-id` leaves no way to lift them.
pub fn network_bans_standing(config: &Config) -> Result<usize, String> {
    if !crate::store::core_path(config).exists() {
        return Ok(0);
    }
    let now = std::time::SystemTime::now();
    let bans = operator_core(config, true)?
        .network_bans()
        .map_err(refused)?;
    Ok(bans.iter().filter(|b| b.standing(now)).count())
}

/// `hxd ban lift n<id>`: ask for a ban this server asked of a linked
/// server lifted. A running server sends the request on SIGHUP, and its
/// log says what came of it.
pub fn ban_lift_network(config: &Config, id: u64) -> Result<String, String> {
    let core = operator_core(config, false)?;
    let ban = core.ask_network_unban(id).map_err(refused)?;
    Ok(format!(
        "{}\nasked; a running server sends it on SIGHUP",
        network_ban_line(&ban)
    ))
}

/// `hxd ban lift`: lift a standing ban, and any placed with it (a login
/// ban's twin on the identity its account links), one line each. A
/// running server applies it on SIGHUP.
pub fn ban_lift(config: &Config, id: u64) -> Result<String, String> {
    let core = operator_core(config, false)?;
    let lifted = core.lift_ban(Actor::Operator, id).map_err(refused)?;
    Ok(lifted.iter().map(ban_line).collect::<Vec<_>>().join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ban_for_all_is_until_lifted_and_an_absurd_one_is_refused() {
        assert_eq!(parse_ban_for("all"), Ok(None));
        assert_eq!(
            parse_ban_for("7d"),
            Ok(Some(Duration::from_secs(7 * 24 * 3600)))
        );
        assert_eq!(parse_ban_for("90"), Ok(Some(Duration::from_secs(90))));
        for absurd in ["36600000d", "18446744073709551615s", "0"] {
            let e = parse_ban_for(absurd).unwrap_err();
            assert!(e.starts_with("--for "), "{e}");
        }
        for bad in ["soon", "3w", "-1d"] {
            let e = parse_ban_for(bad).unwrap_err();
            assert!(e.starts_with("--for "), "names its flag: {e}");
        }
        assert!(parse_since("soon").unwrap_err().starts_with("--since "));
        assert!(parse_since("all").is_ok());
    }

    /// `hxd purge` from a process of its own takes the reactions the
    /// person made on stored messages in `[inbox]`'s file, the trail's.
    #[test]
    fn an_operators_purge_reaches_the_inbox_on_its_file() {
        use hxd_core::inbox::{Mailbox, MessageKind, MessageStore, NewMessage, Pushed};
        use hxd_core::reaction::{MessageReactAct, ReactionKey};
        use std::time::SystemTime;

        let dir = tempfile::tempdir().unwrap();
        let mut cfg: Config = toml::from_str("[inbox]\ndb = \"placeholder\"\n").unwrap();
        cfg.inbox.as_mut().unwrap().db = dir.path().join("hx.db");
        cfg.paths.accounts = dir.path().join("accounts");
        let store = hxd_store_sqlite::SqliteStore::open(
            &cfg.inbox.as_ref().unwrap().db,
            hxd_store_sqlite::Synchronous::Normal,
        )
        .unwrap();
        let (alice, dave) = (Mailbox::login("alice"), Mailbox::login("dave"));
        let now = SystemTime::now();
        let sent = NewMessage {
            sender_proved: None,
            recipient: dave.clone(),
            sender: Some(alice.clone()),
            sender_nick: "alice".into(),
            body: "hi".into(),
            sent_at: now,
            guid: None,
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship: None,
            sender_address: None,
            re: None,
            emoji: None,
        };
        let Pushed::Stored { reference, .. } = store.push(&sent, usize::MAX).unwrap() else {
            panic!("stored");
        };
        for (who, emoji) in [(&alice, "👍"), (&dave, "🎉")] {
            store
                .react_message(&MessageReactAct {
                    reference,
                    who,
                    nick: &who.login,
                    key: &ReactionKey::emoji(emoji).unwrap(),
                    add: true,
                    at: now,
                    open_since: SystemTime::UNIX_EPOCH,
                    max_keys: 8,
                    max_per_user: 8,
                })
                .unwrap();
        }
        let hour = Duration::from_secs(3600);
        purge(&cfg, "alice", None, hour, "spam", false).unwrap();
        let states = store.message_reaction_states(&[reference]).unwrap();
        let left: Vec<_> = states[0].held.iter().map(|(who, _)| who.as_str()).collect();
        assert_eq!(left, ["l:dave"]);
    }

    /// On a new install, history and news are in files of their own
    /// beside the core, and the operator's acts reach them there.
    #[test]
    fn an_operator_reaches_stores_placed_beside_the_core() {
        use hxd_core::history::{ChatLog, NewLine};
        use hxd_core::news::{Author, BodyType, NewNode, NewPost, NewsStore, NodeKind};
        use hxd_store_sqlite::{SqliteStore, Synchronous};
        use std::time::SystemTime;

        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let cfg: Config = toml::from_str(&format!(
            "[paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n\
             [history]\n[news]\n"
        ))
        .unwrap();
        let layout = crate::store::Layout::resolve(&cfg).unwrap();
        layout.place(&layout.open_core(true).unwrap()).unwrap();
        let (history, news) = (
            dir.path().join("hx-history.db"),
            dir.path().join("hx-news.db"),
        );
        assert_eq!(layout.path(crate::store::Store::History), Some(&*history));
        let now = SystemTime::now();
        let log = SqliteStore::open(&history, Synchronous::Normal).unwrap();
        let line = |text: &str| {
            log.append(&NewLine {
                from_proved: None,
                home_key: None,
                home: None,
                re: None,
                emoji: None,
                channel: 0,
                ghost: None,
                from_nick: "alice".into(),
                from_login: Some("alice".into()),
                from_fingerprint: None,
                icon: 0,
                text: text.into(),
                flags: Default::default(),
                at: now,
                guid: None,
                signed: None,
            })
            .unwrap()
        };
        let first = line("one");
        line("two");
        let store = SqliteStore::open(&news, Synchronous::Normal).unwrap();
        let category = store
            .create_node(
                &NewNode {
                    parent: None,
                    kind: NodeKind::Category,
                    name: "General".into(),
                    guid: [1; 16],
                    at: now,
                },
                16,
            )
            .unwrap()
            .id;
        let post = NewPost {
            category,
            parent: None,
            author: Author {
                nick: "alice".into(),
                login: Some("alice".into()),
                fingerprint: None,
            },
            guest: None,
            subject: "hi".into(),
            body: "hi".into(),
            mime: BodyType::Plain,
            plain: None,
            refs: Vec::new(),
            at: now,
            follow: None,
            attachments: Vec::new(),
            attachment_owner: None,
            attachment_cutoff: now,
            feed: None,
            signed: None,
        };
        store.post(&post, 32, 32).unwrap();

        redact(&cfg, first, "spam").unwrap();
        let hour = Duration::from_secs(3600);
        let took = purge(&cfg, "alice", None, hour, "spam", false).unwrap();
        assert_eq!(
            (took.lines, took.articles),
            (1, 1),
            "the line left, and the article"
        );
    }

    /// A placed store's file with no schema is no store at all: a dry run
    /// refuses it as missing, as the server's start does, rather than
    /// report that it purged nothing.
    #[test]
    fn a_dry_run_refuses_a_placed_store_with_no_schema_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let cfg: Config = toml::from_str(&format!(
            "[paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n[history]\n"
        ))
        .unwrap();
        let layout = crate::store::Layout::resolve(&cfg).unwrap();
        layout.place(&layout.open_core(true).unwrap()).unwrap();
        std::fs::write(dir.path().join("hx-history.db"), b"").unwrap();
        let hour = Duration::from_secs(3600);
        let Err(refused) = purge(&cfg, "alice", None, hour, "spam", true) else {
            panic!("purged from a missing store");
        };
        assert!(refused.contains("hx-history.db is missing"), "{refused}");
    }
}
