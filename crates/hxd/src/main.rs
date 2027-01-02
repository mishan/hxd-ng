//! The hxd-ng binary.
//!
//! ```text
//! hxd [--config hxd-ng.toml]
//! ```
//!
//! Debug categories go through `HXD_DEBUG` (comma-separated; `proto` is the
//! wire trace, `all` is everything), mirroring gtkhx's `GTKHX_DEBUG` so a
//! client trace and a server trace of the same session line up. `RUST_LOG`
//! still works and wins when set.

use std::path::PathBuf;

use hxd::{build_ctx, Config};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = if let Ok(spec) = std::env::var("RUST_LOG") {
        EnvFilter::new(spec)
    } else if let Ok(cats) = std::env::var("HXD_DEBUG") {
        let mut spec = String::from("info");
        for cat in cats.split(',').map(str::trim).filter(|c| !c.is_empty()) {
            if cat == "all" {
                spec = String::from("debug");
                break;
            }
            // Each category is a tracing target: HXD_DEBUG=proto turns on
            // the wire trace, etc.
            spec.push_str(&format!(",{cat}=debug"));
        }
        EnvFilter::new(spec)
    } else {
        EnvFilter::new("info")
    };
    #[cfg(not(feature = "console"))]
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    // tokio-console's layer beside the usual one. The filter goes on the
    // log layer alone: the console needs the runtime's own spans, which
    // no `HXD_DEBUG` category would let through.
    #[cfg(feature = "console")]
    {
        use tracing_subscriber::prelude::*;
        tracing_subscriber::registry()
            .with(console_subscriber::spawn())
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_filter(filter),
            )
            .init();
    }
}

/// SIGHUP re-reads `[identity]`'s revocation lists and the server key's
/// commitment and handovers, and — on a
/// registrar — the names it reserves and its invites file, and nothing
/// else (`docs/identity-registrar.md`): an operator locking out a stolen
/// key should not have to restart the server and drop everyone else to
/// do it. `systemctl reload` sends exactly this. It also re-reads
/// `[tls]`'s certificate and key from the paths the server started with,
/// so a renewal reaches the next handshake without dropping a session,
/// `[banner]`'s file, which the next client to agree is shown, the rooms
/// file, and the emoji catalog.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn reload_on_hangup(
    hangup: std::io::Result<tokio::signal::unix::Signal>,
    core: std::sync::Arc<hxd_core::Core>,
    registrar: Option<std::sync::Arc<hxd_registrar::Registrar>>,
    tls: Option<std::sync::Arc<hxd_session::LegacyTls>>,
    banner: Option<std::sync::Arc<hxd_session::Banner>>,
    hub: Option<hxd_link::Hub>,
    identity: Option<std::sync::Arc<hxd_ng_session::IdentityState>>,
    path: PathBuf,
) {
    let mut hangup = match hangup {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("install SIGHUP handler: {e}; revocations need a restart");
            return;
        }
    };
    while hangup.recv().await.is_some() {
        // Off the reactor: a revoked device's presentations are dropped
        // from the store.
        let (c, p) = (core.clone(), path.clone());
        let reloaded = tokio::task::spawn_blocking(move || hxd::reload_revocations(&c, &p))
            .await
            .unwrap_or_else(|e| Err(format!("the reload task failed: {e}")));
        match reloaded {
            Ok((listed, ended)) => tracing::info!(
                "SIGHUP: {listed} revoked keys installed from {}; {} sessions ended",
                path.display(),
                ended.len()
            ),
            Err(e) => tracing::error!("SIGHUP: {e}; the revocation lists are unchanged"),
        }
        // What `hxd identity successor` committed to meanwhile.
        if let Some(id) = identity.as_deref() {
            match hxd::handover::reload(id, &path) {
                Ok((n, next)) => tracing::info!(
                    "SIGHUP: {n} server key handovers served, {} successor committed to",
                    if next { "a" } else { "no" }
                ),
                Err(e) => tracing::error!(
                    "SIGHUP: [identity] {e}; the commitment and handovers served are \
                     unchanged, and a new server key takes a restart"
                ),
            }
        }
        // What `hxd ban` placed or lifted meanwhile, and the sessions a
        // new ban now refuses.
        core.reload_bans();
        tracing::info!("SIGHUP: bans reloaded");
        // What `hxd room` or a hand edit changed meanwhile.
        if core.rooms_enabled() {
            let rooms = core.clone();
            match tokio::task::spawn_blocking(move || rooms.reload_rooms()).await {
                Ok(Ok(file)) => tracing::info!(
                    "SIGHUP: {} rooms",
                    file.rooms.iter().filter(|r| !r.deleted).count()
                ),
                Ok(Err(e)) => tracing::error!("SIGHUP: rooms: {e}; the rooms are unchanged"),
                Err(e) => tracing::error!("SIGHUP: room reload failed: {e}"),
            }
        }
        // What `hxd emoji` changed meanwhile.
        if core.emoji_policy().is_some() {
            let emoji = core.clone();
            match tokio::task::spawn_blocking(move || emoji.emoji_reload()).await {
                Ok(Ok(moved)) => tracing::info!(
                    "SIGHUP: emoji catalog {} revision {}",
                    if moved { "now at" } else { "unchanged at" },
                    core.emoji_revision().unwrap_or_default()
                ),
                Ok(Err(e)) => tracing::error!("SIGHUP: emoji: {e}; the catalog is unchanged"),
                Err(e) => tracing::error!("SIGHUP: emoji reload failed: {e}"),
            }
        }
        if let Some(reg) = registrar.as_deref() {
            match hxd::registrar::reload(reg, &path) {
                Ok((reserved, invites)) => tracing::info!(
                    "SIGHUP: registrar reserves {reserved} names; {invites} new invites"
                ),
                Err(e) => tracing::error!("SIGHUP: registrar: {e}"),
            }
        }
        if let Some(tls) = tls.as_deref() {
            match tls.reload() {
                Ok(()) => tracing::info!("SIGHUP: TLS certificate {}", tls.fingerprint()),
                Err(e) => {
                    tracing::error!("SIGHUP: [tls] {e}; the certificate in use is unchanged")
                }
            }
        }
        if let Some(hub) = hub.as_ref() {
            match hxd::link::reload(hub, &path) {
                Ok(n) => tracing::info!("SIGHUP: {n} link peers configured"),
                Err(e) => tracing::error!("SIGHUP: [link] {e}; the link peers are unchanged"),
            }
            // What `hxd ban lift` asked of other servers meanwhile.
            let sending = hub.clone();
            let _ = tokio::task::spawn_blocking(move || sending.send_unbans()).await;
        }
        if let Some(banner) = banner.as_ref().filter(|b| b.image_len().is_some()) {
            // A file read, so on the blocking pool rather than this task.
            let reloading = banner.clone();
            let reloaded = tokio::task::spawn_blocking(move || reloading.reload())
                .await
                .unwrap_or_else(|e| Err(format!("reload task: {e}")));
            match reloaded {
                Ok(()) => tracing::info!(
                    "SIGHUP: banner {} ({} bytes)",
                    String::from_utf8_lossy(&banner.kind()),
                    banner.image_len().unwrap_or_default()
                ),
                Err(e) => tracing::error!("SIGHUP: [banner] {e}; the banner in use is unchanged"),
            }
        }
    }
}

/// The shutdown signals, listened for from this call on, so one arriving
/// before they are waited for still takes the server down its own way.
fn shutdown_signal() -> Result<impl std::future::Future<Output = Result<(), String>>, String> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate =
            signal(SignalKind::terminate()).map_err(|e| format!("install SIGTERM handler: {e}"))?;
        let mut interrupt =
            signal(SignalKind::interrupt()).map_err(|e| format!("install Ctrl-C handler: {e}"))?;
        Ok(async move {
            tokio::select! {
                _ = terminate.recv() => Ok(()),
                _ = interrupt.recv() => Ok(()),
            }
        })
    }

    #[cfg(not(unix))]
    Ok(async {
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| format!("install Ctrl-C handler: {e}"))
    })
}

/// What the command line asked for.
enum Command {
    Serve,
    /// `inbox purge <login> [--fingerprint FP] [--dry-run]`.
    InboxPurge {
        login: String,
        fingerprint: Option<String>,
        dry_run: bool,
    },
    /// `news-reindex`.
    NewsReindex,
    /// `news feeds`.
    NewsFeeds,
    /// `push rekey`.
    PushRekey,
    /// `identity revoke <fingerprint> [--device] [--lift]`.
    IdentityRevoke {
        fingerprint: String,
        what: hxd::RevokeWhat,
        lift: bool,
    },
    /// `identity rotations`.
    IdentityRotations,
    /// `identity successor (<path> | --from <path>) [--replace]`.
    IdentitySuccessor {
        path: PathBuf,
        existing: bool,
        replace: bool,
    },
    /// `identity handover <successor> [--next <path>]`.
    IdentityHandover {
        successor: PathBuf,
        next: Option<PathBuf>,
    },
    /// `registrar freeze <fingerprint> [--lift]`.
    RegistrarFreeze {
        fingerprint: String,
        lift: bool,
    },
    /// `registrar publish <fingerprint> --to FP`.
    RegistrarPublish {
        fingerprint: String,
        to: String,
    },
    /// `registrar revoke <handle> --reason R`.
    RegistrarRevoke {
        handle: String,
        reason: String,
    },
    /// `registrar recover <handle> --identity FP [--keep-age]`.
    RegistrarRecover {
        handle: String,
        identity: String,
        keep_age: bool,
    },
    /// `registrar unlock <handle> [--kind K]`.
    RegistrarUnlock {
        handle: String,
        kind: Option<String>,
    },
    /// `registrar invites --add N`.
    RegistrarInvites {
        add: usize,
    },
    /// `registrar inspect <host>`.
    RegistrarInspect {
        target: String,
    },
    /// `history redact <id> --reason R`.
    HistoryRedact {
        id: u64,
        reason: String,
    },
    /// `media revoke <handle> --reason R [--no-block]`.
    MediaRevoke,
    /// `purge <login> [--fingerprint FP] [--since 1h] --reason R [--dry-run]`.
    Purge {
        login: String,
        fingerprint: Option<String>,
        since: std::time::Duration,
        reason: String,
        dry_run: bool,
    },
    /// `reports [--all]`.
    Reports {
        all: bool,
    },
    /// `reports close <id> --outcome O [--note N] [--of ID]`.
    ReportsClose {
        id: u64,
        outcome: String,
        note: Option<String>,
        of: Option<u64>,
    },
    /// `moderation log [--limit N]`.
    ModerationLog {
        limit: usize,
    },
    BanAdd {
        target: String,
        reason: String,
        note: Option<String>,
        for_: Option<std::time::Duration>,
    },
    BanList {
        all: bool,
    },
    BanLift {
        id: u64,
    },
    /// `hxd ban lift n<id>`: one this server asked of a linked server.
    BanLiftNetwork {
        id: u64,
    },
    AccountList,
    AccountShow {
        login: String,
    },
    AccountAdd {
        login: String,
        name: Option<String>,
        like: Option<String>,
        access: Option<String>,
        password: hxd::accounts::Password,
        bot: bool,
    },
    AccountBot {
        login: String,
        on: bool,
        password: hxd::accounts::Password,
    },
    AccountPasswd {
        login: String,
        password: hxd::accounts::Password,
    },
    AccountAccess {
        login: String,
        changes: Vec<String>,
    },
    AccountRm {
        login: String,
    },
    AccountLink {
        login: String,
        fingerprint: String,
    },
    AccountUnlink {
        login: String,
    },
    /// `account signout <login>|--all`.
    AccountSignout {
        login: Option<String>,
    },
    /// `account import <login>.toml [--if-absent]`.
    AccountImport {
        path: PathBuf,
        if_absent: bool,
    },
    AccountRoles {
        login: String,
        changes: Vec<String>,
    },
    RoleList,
    RoleShow {
        name: String,
    },
    RoleAdd {
        name: String,
        title: Option<String>,
        color: Option<String>,
        position: Option<i64>,
        access: Option<String>,
    },
    RoleAccess {
        name: String,
        changes: Vec<String>,
    },
    RoleExtra {
        name: String,
        changes: Vec<String>,
    },
    RoleRm {
        name: String,
    },
    /// `account extra <login> KEY=on|off…`.
    AccountExtra {
        login: String,
        changes: Vec<String>,
    },
    /// `account set <login> KEY=VALUE…`.
    AccountSet {
        login: String,
        changes: Vec<String>,
    },
    /// `role set <name> KEY=VALUE…`.
    RoleSet {
        name: String,
        changes: Vec<String>,
    },
    LinkStatus,
    LinkSuspend {
        peer: String,
        suspend: bool,
    },
    LinkResetId,
    FriendsRetire {
        days: u64,
        dry_run: bool,
    },
    /// `room …`: the words after `room`.
    Room(Vec<String>),
    /// `emoji …`: the words after `emoji`.
    Emoji(Vec<String>),
    /// `store …`: the words after `store`.
    Store(Vec<String>),
    Hope(Vec<String>),
}

const USAGE: &str = "usage:\n  \
hxd [--config hxd-ng.toml]\n  \
hxd [--config …] inbox purge <login> [--fingerprint FP] [--dry-run]\n  \
hxd [--config …] friends retire --unlinked-for <days> [--dry-run]\n  \
hxd [--config …] news-reindex\n  \
hxd [--config …] news feeds\n  \
hxd [--config …] push rekey\n  \
hxd [--config …] identity revoke <fingerprint> [--device] [--lift]\n  \
hxd [--config …] identity rotations\n  \
hxd [--config …] identity successor (<path> | --from <path>) [--replace]\n  \
hxd [--config …] identity handover <successor-key> [--next <path>]\n  \
hxd [--config …] registrar freeze <fingerprint> [--lift]\n  \
hxd [--config …] registrar publish <fingerprint> --to <successor-fingerprint>\n  \
hxd [--config …] registrar revoke <handle> --reason abuse|lapsed|unspecified\n  \
hxd [--config …] registrar recover <handle> --identity <fingerprint> [--keep-age]\n  \
hxd [--config …] registrar invites --add N\n  \
hxd [--config …] registrar unlock <handle> [--kind passphrase|recovery]\n  \
hxd registrar inspect <host>\n  \
hxd [--config …] history redact <line-id> --reason R\n  \
hxd [--config …] media revoke <handle> --reason R [--no-block]\n  \
hxd [--config …] purge <login> [--fingerprint FP] [--since 1h] --reason R [--dry-run]\n  \
hxd [--config …] reports [--all]\n  \
hxd [--config …] reports close <id> --outcome dismissed|duplicate [--note N] [--of ID]\n  \
hxd [--config …] moderation log [--limit N]\n  \
hxd [--config …] ban add <target> --reason R [--for 1d] [--note N]\n  \
hxd [--config …] ban list [--all]\n  \
hxd [--config …] ban lift <id>\n  \
hxd [--config …] account list\n  \
hxd [--config …] account show <login>\n  \
hxd [--config …] account add <login> [--name N] [--access KEY,… | --like LOGIN]\n    \
(--password-stdin | --password-file F | --no-password | --bot)\n  \
hxd [--config …] account passwd <login> (--password-stdin | --password-file F)\n  \
hxd [--config …] account bot <login> on\n  \
hxd [--config …] account bot <login> off (--password-stdin | --password-file F | --no-password)\n  \
hxd [--config …] account access <login> KEY=on|off…\n  \
hxd [--config …] account rm <login>\n  \
hxd [--config …] account link <login> <fingerprint>\n  \
hxd [--config …] account unlink <login>\n  \
hxd [--config …] account signout <login>|--all\n  \
hxd [--config …] account import <login>.toml [--if-absent]\n  \
hxd [--config …] account roles <login> [+ROLE|-ROLE…]\n  \
hxd [--config …] account set <login> name=N|pronouns=P…\n  \
hxd [--config …] account extra <login> KEY=on|off…\n  \
hxd [--config …] role list\n  \
hxd [--config …] role show <name>\n  \
hxd [--config …] role add <name> [--title T] [--color 0xRRGGBB] [--position N]\n    \
[--access KEY,…]\n  \
hxd [--config …] role access|extra <name> KEY=on|off…\n  \
hxd [--config …] role set <name> title=T|color=0xRRGGBB|position=N…\n  \
hxd [--config …] role rm <name>\n  \
hxd [--config …] link status\n  \
hxd [--config …] link suspend|resume <peer>\n  \
hxd [--config …] link reset-id\n  \
hxd [--config …] room list|create|edit|archive|unarchive|delete …\n  \
hxd [--config …] emoji list [--removed] | add <name> <file> | rename <name|'#id'> <new-name>\n    \
| remove <name|'#id'>\n  \
hxd [--config …] store recreate <history|news|avatars|push> [--keep] [--yes]\n  \
hxd [--config …] hope clear [--yes]\n\n\
`news-reindex` rebuilds the news search index from the articles: the\n\
repair for an index that has drifted.\n\n\
`news feeds` lists the feeds the news database remembers: their\n\
articles, when each last fetched, and why one is failing.\n\n\
`push rekey` replaces the server's VAPID key and drops every registered\n\
push device, which the old key's subscriptions were bound to; clients\n\
re-register at their next login. Stop the server first.\n\n\
`identity revoke` adds an identity's fingerprint to [identity]\n\
revoked_identities in the config file, or with --device a device's to\n\
revoked_devices; --lift takes it out again. Nothing changes in a running\n\
server until it is sent SIGHUP (`systemctl reload`), which ends every\n\
session the key holds.\n\n\
`identity rotations` lists each key rotation accepted here that has not\n\
moved its account and mail to the new key yet, and what it waits for.\n\n\
`identity successor` makes the key the server key will be handed over\n\
to, writes its private key to <path>, which must not be beside the\n\
config file or the server key, and the public key to [identity]\n\
next_key, which a running server commits to on SIGHUP; --from writes\n\
next_key again from the successor already at <path>, and --replace\n\
commits to another when the committed one is lost. `identity handover`,\n\
with the server stopped and as its user, signs the server key over to\n\
that successor, given by its private key, which becomes the server key;\n\
the old one is kept beside it. --next makes the successor's own\n\
successor at <path>. Cut short, it finishes when run again.\n\n\
`registrar freeze` publishes a signed freeze of an identity this\n\
registrar attests (--lift publishes the lift); `publish` publishes an\n\
identity's pending rotation without waiting out rotation_delay, once\n\
the holder is known to be the one rotating, and only if it is to the\n\
successor --to names; `revoke` withdraws the\n\
attestations of a handle, and with --reason abuse keeps its holder from\n\
reissuing it; `recover` gives a handle to a new key after the holder\n\
proved themselves out of band; `invites --add` prints new invite codes\n\
and appends them to the invites file; `unlock` forgets a handle's\n\
envelope fetch counts, so its owner can restore at once. All of them act on the running\n\
server's store directly. `inspect` fetches another registrar's log and\n\
stats, verifies them, and prints the shape of the last month.\n\n\
`inbox purge` takes an account's mail, news subscriptions and push\n\
devices with it when the account is deleted — otherwise the freed\n\
login's next holder inherits them.\n\
Pass --fingerprint (the value in the account's [identity] table, or\n\
its hex) when the account file is already gone. --dry-run says how\n\
much would go without taking it.\n\n\
`friends retire` does what [messaging] unlinked_retention_days does,\n\
once: each identity whose account gave up its link at least --unlinked-for\n\
days ago, and that no account links since, has its friendships ended,\n\
each friend told, and the rest of what it keeps goes, its blocks and\n\
withdrawals aside. The server does it at its next tick, running or once\n\
started. --dry-run lists them without asking for it.\n\n\
The moderation commands act as `cli` in the audit trail, against the\n\
database directly, so they work with the server down; a running server\n\
sees the change on its next read. `history redact` blanks a public\n\
line and keeps its words for moderators; `purge` redacts a person's\n\
lines and deletes their articles from the last --since (1h unless\n\
said; `all` for everything). Images live in the running server's\n\
memory, so `media revoke` — and a purge's images — are an ng\n\
moderator's to do. `reports` lists what is open (--all for\n\
everything) and `reports close` dismisses one or marks it a\n\
duplicate --of another; `moderation log` is the audit trail.\n\n\
`ban add` refuses a <target> until --for runs out (until lifted without\n\
it, or with --for all):\n\
an address or block (`192.0.2.7`, `10.0.0.0/8`, `2001:db8::/48`),\n\
`login:NAME`, which bans the identity the account links too,\n\
`identity:FINGERPRINT`, or `*@HOST` for every identity a registrar\n\
issued. `ban list` is what stands (--all for the record), `ban lift`\n\
ends one and every row the same act placed. A running server applies\n\
either on SIGHUP, ending the sessions a new ban refuses. Bans this\n\
server asked linked servers for are listed as `n#ID`; `ban lift nID`\n\
asks the user's home server to lift one, sent on SIGHUP.\n\n\
`account` edits the accounts in the core file ([store] path): through a\n\
running server's admin socket, which applies an edit to whoever is\n\
logged in as the account at once, or directly with none running. A\n\
server's first start imports an accounts directory; until then these\n\
commands refuse, exiting 75. With no core file they refuse too, unless\n\
--init asks for a new one. `set` changes an account's name or pronouns\n\
(empty takes them away), and `extra` its own [extra] keys. `add` takes its access from --access (the\n\
[access] keys of docs/access-bits.md), or from the account --like\n\
names; a password never goes on the command line. `rm` takes the\n\
account's mail with it. `roles` adds (+) or takes (-) the roles an\n\
account lists, and `access` sets the account's own keys, which win over\n\
its roles either way.\n\n\
`role` edits the roles the same way: a role grants its access and extra\n\
keys to every account listing it, and `everyone` to every account, the\n\
guest included. Off takes a key out of a role, which only grants. `rm`\n\
takes the role out of every account first. `set` changes a role's\n\
title, color (empty clears it) or position.\n\n\
`room` edits the rooms file ([rooms] file), keeping its comments:\n\
`create <name>` with --topic, --read and --post (logins, comma-separated;\n\
an empty list leaves it to the access bits), --position, --max-lines and\n\
--max-days; `edit <name>` takes the same and --name to rename it;\n\
`archive` hides a room and parts its members, keeping its lines;\n\
`delete <name> --purge` leaves only its id, taken for good, and the\n\
server deletes its lines. `room` alone lists every flag. A running\n\
server applies an edit on SIGHUP, and gives a new room its id then.\n\n\
`emoji` edits the server's emoji catalog in its database ([emoji]):\n\
`add` makes <file>, a PNG, GIF or JPEG, into the emoji <name> under a\n\
new id; `rename` gives one another name, and `remove` keeps only its id\n\
and last name. A running server applies an edit on SIGHUP.\n\n\
`store recreate`, with the server stopped, makes a separate store's file\n\
anew and empty, owing nothing and issuing ids above every one the core\n\
file names: for a store whose file is lost, or one a start refuses as\n\
not what it was. It asks before replacing a file, unless --yes. --keep\n\
keeps the file there instead, its ids raised and made this core's again.\n\n\
`hope clear`, with the server stopped, deletes every account's HOPE\n\
secret and replaces [hope] secret_key: each logs in over HOPE again once\n\
its password is next set. It asks first, unless --yes.\n\n\
`link status` says how each [[link.peer]] stands, as the running server\n\
last wrote it. `link suspend` pauses a peer's link: on SIGHUP it is\n\
closed, what it showed goes, and every attempt to link is refused until\n\
`link resume`; it outlasts a restart. `link reset-id` gives a stopped\n\
server a new key, and so a new server ID: every peer must then be given\n\
the new key, and bans this server asked of linked servers can no longer\n\
be lifted, so lift the ones that should be first.";

fn parse_args() -> Result<(PathBuf, Command, bool), String> {
    let mut config = PathBuf::from("hxd-ng.toml");
    let mut rest = Vec::new();
    let mut fingerprint = None;
    let mut dry_run = false;
    let mut device = false;
    let mut lift = false;
    let mut reason = None;
    let mut identity = None;
    let mut keep_age = false;
    let mut add = None;
    let mut since = None;
    let mut no_block = false;
    let mut if_absent = false;
    let mut init = false;
    let mut all = false;
    let mut kind = None;
    let mut to = None;
    let mut outcome = None;
    let mut note = None;
    let mut of = None;
    let mut limit = None;
    let mut ban_for = None;
    let mut name = None;
    let mut like = None;
    let mut access = None;
    let mut title = None;
    let mut color = None;
    let mut position = None;
    let mut password = hxd::accounts::Password::None;
    let mut no_password = false;
    let mut bot = false;
    let mut replace = false;
    let mut next = None;
    let mut from = None;
    let mut unlinked_for = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            // `-name` takes a role from an account, and is no flag.
            other
                if !matches!(other, "-c" | "-h")
                    && !other.starts_with("--")
                    && other
                        .strip_prefix('-')
                        .is_some_and(hxd_auth_file::roles::valid_name)
                    && matches!(
                        rest.iter().map(String::as_str).collect::<Vec<_>>()[..],
                        ["account", "roles", _, ..]
                    ) =>
            {
                rest.push(other.to_string())
            }
            "--config" | "-c" => {
                config = args
                    .next()
                    .map(PathBuf::from)
                    .ok_or_else(|| "--config needs a path".to_string())?;
            }
            "--fingerprint" => {
                fingerprint = Some(
                    args.next()
                        .ok_or_else(|| "--fingerprint needs a value".to_string())?,
                );
            }
            "--dry-run" => dry_run = true,
            "--device" => device = true,
            "--lift" => lift = true,
            "--keep-age" => keep_age = true,
            "--reason" => {
                reason = Some(
                    args.next()
                        .ok_or_else(|| "--reason needs a value".to_string())?,
                );
            }
            "--to" => {
                to = Some(
                    args.next()
                        .ok_or_else(|| "--to needs a fingerprint".to_string())?,
                );
            }
            "--identity" => {
                identity = Some(
                    args.next()
                        .ok_or_else(|| "--identity needs a fingerprint".to_string())?,
                );
            }
            "--add" => {
                add = Some(
                    args.next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| *n > 0)
                        .ok_or_else(|| "--add needs a positive number".to_string())?,
                );
            }
            "--since" => {
                since = Some(hxd::moderation::parse_since(
                    &args
                        .next()
                        .ok_or_else(|| "--since needs a duration".to_string())?,
                )?);
            }
            "--for" => {
                ban_for = Some(hxd::moderation::parse_ban_for(
                    &args
                        .next()
                        .ok_or_else(|| "--for needs a duration".to_string())?,
                )?);
            }
            "--name" => {
                name = Some(args.next().ok_or("--name needs a value")?);
            }
            "--like" => {
                like = Some(args.next().ok_or("--like needs a login")?);
            }
            "--access" => {
                access = Some(args.next().ok_or("--access needs KEY,KEY…")?);
            }
            "--title" => {
                title = Some(args.next().ok_or("--title needs a value")?);
            }
            "--color" => {
                color = Some(args.next().ok_or("--color needs 0xRRGGBB")?);
            }
            "--position" => {
                position = Some(
                    args.next()
                        .and_then(|n| n.parse::<i64>().ok())
                        .ok_or("--position needs a number")?,
                );
            }
            "--password-stdin" => password = hxd::accounts::Password::Stdin,
            "--password-file" => {
                password = hxd::accounts::Password::File(PathBuf::from(
                    args.next().ok_or("--password-file needs a path")?,
                ));
            }
            "--no-password" => no_password = true,
            "--bot" => bot = true,
            "--no-block" => no_block = true,
            "--if-absent" => if_absent = true,
            "--init" => init = true,
            "--replace" => replace = true,
            "--from" => from = Some(PathBuf::from(args.next().ok_or("--from needs a path")?)),
            "--next" => next = Some(PathBuf::from(args.next().ok_or("--next needs a path")?)),
            "--all" => all = true,
            "--unlinked-for" => {
                unlinked_for = Some(
                    args.next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .filter(|n| *n > 0)
                        .ok_or("--unlinked-for needs a number of days")?,
                );
            }
            "--kind" => kind = Some(args.next().ok_or("--kind needs passphrase or recovery")?),
            "--outcome" => {
                outcome = Some(
                    args.next()
                        .ok_or_else(|| "--outcome needs dismissed or duplicate".to_string())?,
                );
            }
            "--note" => {
                note = Some(
                    args.next()
                        .ok_or_else(|| "--note needs a value".to_string())?,
                );
            }
            "--of" => {
                of = Some(
                    args.next()
                        .and_then(|n| n.parse::<u64>().ok())
                        .ok_or_else(|| "--of needs a report id".to_string())?,
                );
            }
            "--limit" => {
                limit = Some(
                    args.next()
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| (1..=100).contains(n))
                        .ok_or_else(|| "--limit needs a number from 1 to 100".to_string())?,
                );
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other if other.starts_with('-') => return Err(format!("unknown argument {other:?}")),
            // Their flags are their own (`hxd::rooms::command`,
            // `hxd::emoji::command`).
            verb @ ("room" | "emoji" | "store" | "hope") if rest.is_empty() => {
                rest.push(verb.into());
                rest.extend(args.by_ref());
            }
            other => rest.push(other.to_string()),
        }
    }
    // A flag that belongs to one subcommand is refused on any other, as
    // `--fingerprint` always was: `hxd --lift identity revok …` should
    // not quietly start a server.
    let words = rest.iter().map(String::as_str).collect::<Vec<_>>();
    if device && !matches!(words[..], ["identity", "revoke", _]) {
        return Err("--device belongs to `identity revoke`".to_string());
    }
    if lift
        && !matches!(
            words[..],
            ["identity", "revoke", _] | ["registrar", "freeze", _]
        )
    {
        return Err("--lift belongs to `identity revoke` and `registrar freeze`".to_string());
    }
    if reason.is_some()
        && !matches!(
            words[..],
            ["registrar", "revoke", _]
                | ["history", "redact", _]
                | ["media", "revoke", _]
                | ["purge", _]
                | ["ban", "add", _]
        )
    {
        return Err(
            "--reason belongs to `registrar revoke`, `history redact`, `media revoke`, \
             `purge` and `ban add`"
                .to_string(),
        );
    }
    if since.is_some() && !matches!(words[..], ["purge", _]) {
        return Err("--since belongs to `purge`".to_string());
    }
    if no_block && !matches!(words[..], ["media", "revoke", _]) {
        return Err("--no-block belongs to `media revoke`".to_string());
    }
    if if_absent && !matches!(words[..], ["account", "import", _]) {
        return Err("--if-absent belongs to `account import`".to_string());
    }
    if init && !matches!(words.first(), Some(&"account" | &"role")) {
        return Err("--init belongs to `account` and `role`".to_string());
    }
    if all
        && !matches!(
            words[..],
            ["reports"] | ["ban", "list"] | ["account", "signout", ..]
        )
    {
        return Err("--all belongs to `reports`, `ban list` and `account signout`".to_string());
    }
    if (outcome.is_some() || of.is_some()) && !matches!(words[..], ["reports", "close", _]) {
        return Err("--outcome and --of belong to `reports close`".to_string());
    }
    if note.is_some() && !matches!(words[..], ["reports", "close", _] | ["ban", "add", _]) {
        return Err("--note belongs to `reports close` and `ban add`".to_string());
    }
    if ban_for.is_some() && !matches!(words[..], ["ban", "add", _]) {
        return Err("--for belongs to `ban add`".to_string());
    }
    if unlinked_for.is_some() && !matches!(words[..], ["friends", "retire"]) {
        return Err("--unlinked-for belongs to `friends retire`".to_string());
    }
    if limit.is_some() && !matches!(words[..], ["moderation", "log"]) {
        return Err("--limit belongs to `moderation log`".to_string());
    }
    if (fingerprint.is_some() || dry_run)
        && matches!(
            words.first(),
            Some(
                &"history"
                    | &"media"
                    | &"reports"
                    | &"moderation"
                    | &"ban"
                    | &"account"
                    | &"role"
                    | &"link"
                    | &"room"
                    | &"emoji"
                    | &"store"
                    | &"hope"
            )
        )
    {
        return Err("--fingerprint and --dry-run belong to `inbox purge` and `purge`".to_string());
    }
    let adding = matches!(words[..], ["account", "add", _]);
    let unbotting = matches!(words[..], ["account", "bot", _, "off"]);
    let adding_role = matches!(words[..], ["role", "add", _]);
    if (name.is_some() || like.is_some() || bot) && !adding {
        return Err("--name, --like and --bot belong to `account add`".into());
    }
    if no_password && !adding && !unbotting {
        return Err("--no-password belongs to `account add` and `account bot off`".into());
    }
    if access.is_some() && !adding && !adding_role {
        return Err("--access belongs to `account add` and `role add`".into());
    }
    if (title.is_some() || color.is_some() || position.is_some()) && !adding_role {
        return Err("--title, --color and --position belong to `role add`".into());
    }
    if !matches!(password, hxd::accounts::Password::None)
        && !adding
        && !unbotting
        && !matches!(words[..], ["account", "passwd", _])
    {
        return Err(
            "--password-stdin and --password-file belong to `account add`, \
                    `account bot off` and `account passwd`"
                .into(),
        );
    }
    if (identity.is_some() || keep_age) && !matches!(words[..], ["registrar", "recover", _]) {
        return Err("--identity and --keep-age belong to `registrar recover`".to_string());
    }
    if (replace || from.is_some()) && !matches!(words[..], ["identity", "successor", ..]) {
        return Err("--replace and --from belong to `identity successor`".into());
    }
    if next.is_some() && !matches!(words[..], ["identity", "handover", _]) {
        return Err("--next belongs to `identity handover`".into());
    }
    if to.is_some() && !matches!(words[..], ["registrar", "publish", _]) {
        return Err("--to belongs to `registrar publish`".to_string());
    }
    if kind.is_some() && !matches!(words[..], ["registrar", "unlock", _]) {
        return Err("--kind belongs to `registrar unlock`".to_string());
    }
    if add.is_some() && !matches!(words[..], ["registrar", "invites"]) {
        return Err("--add belongs to `registrar invites`".to_string());
    }
    if (fingerprint.is_some() || dry_run) && words.first() == Some(&"registrar") {
        return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string());
    }
    match rest.split_first().map(|(w, r)| (w.as_str(), r)) {
        Some(("room", words)) => return Ok((config, Command::Room(words.to_vec()), false)),
        Some(("emoji", words)) => return Ok((config, Command::Emoji(words.to_vec()), false)),
        Some(("store", words)) => return Ok((config, Command::Store(words.to_vec()), false)),
        Some(("hope", words)) => return Ok((config, Command::Hope(words.to_vec()), false)),
        _ => {}
    }
    // `purge` shares `--fingerprint` and `--dry-run` with `inbox purge`,
    // and is the only other command that does. After every other flag's
    // check, so a stray one is refused here as anywhere.
    if let ["purge", login] = words[..] {
        // A dry run changes nothing, so it has nothing to say why about.
        let reason = match (reason, dry_run) {
            (Some(reason), _) => reason,
            (None, true) => String::new(),
            (None, false) => return Err("`purge` needs --reason: every act says why".into()),
        };
        return Ok((
            config,
            Command::Purge {
                login: login.to_string(),
                fingerprint,
                since: since.unwrap_or(std::time::Duration::from_secs(3600)),
                reason,
                dry_run,
            },
            false,
        ));
    }
    let command = match words[..] {
        // A flag that belongs to a subcommand is an error on the way to
        // serving, not something to accept and ignore: an operator who
        // typed `hxd --fingerprint … inbox purge` with a typo in the
        // subcommand would otherwise get a running server.
        [] if fingerprint.is_some() || dry_run => {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        [] => Command::Serve,
        ["news-reindex"] if fingerprint.is_some() || dry_run => {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        ["news-reindex"] => Command::NewsReindex,
        ["news", "feeds"] if fingerprint.is_some() || dry_run => {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        ["news", "feeds"] => Command::NewsFeeds,
        ["push", "rekey"] if fingerprint.is_some() || dry_run => {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        ["push", "rekey"] => Command::PushRekey,
        ["identity", "revoke", _] if fingerprint.is_some() || dry_run => {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        ["identity", "revoke", fp] => Command::IdentityRevoke {
            fingerprint: fp.to_string(),
            what: if device {
                hxd::RevokeWhat::Device
            } else {
                hxd::RevokeWhat::Identity
            },
            lift,
        },
        ["identity", "successor" | "handover" | "rotations", ..]
            if fingerprint.is_some() || dry_run =>
        {
            return Err("--fingerprint and --dry-run belong to `inbox purge`".to_string())
        }
        ["identity", "rotations"] => Command::IdentityRotations,
        ["identity", "successor", out] if from.is_none() => Command::IdentitySuccessor {
            path: PathBuf::from(out),
            existing: false,
            replace,
        },
        ["identity", "successor"] if from.is_some() => Command::IdentitySuccessor {
            path: from.unwrap_or_default(),
            existing: true,
            replace,
        },
        ["identity", "handover", successor] => Command::IdentityHandover {
            successor: PathBuf::from(successor),
            next,
        },
        ["registrar", "freeze", fp] => Command::RegistrarFreeze {
            fingerprint: fp.to_string(),
            lift,
        },
        ["registrar", "publish", fp] => Command::RegistrarPublish {
            fingerprint: fp.to_string(),
            to: to.ok_or("`registrar publish` needs --to <the successor's fingerprint>")?,
        },
        ["registrar", "revoke", handle] => Command::RegistrarRevoke {
            handle: handle.to_string(),
            reason: reason
                .ok_or("`registrar revoke` needs --reason: abuse, lapsed or unspecified")?,
        },
        ["registrar", "recover", handle] => Command::RegistrarRecover {
            handle: handle.to_string(),
            identity: identity
                .ok_or("`registrar recover` needs --identity <the new key's fingerprint>")?,
            keep_age,
        },
        ["registrar", "unlock", handle] => Command::RegistrarUnlock {
            handle: handle.to_string(),
            kind,
        },
        ["registrar", "invites"] => Command::RegistrarInvites {
            add: add.ok_or("`registrar invites` needs --add N")?,
        },
        ["registrar", "inspect", target] => Command::RegistrarInspect {
            target: target.to_string(),
        },
        ["history", "redact", id] => Command::HistoryRedact {
            id: id
                .parse()
                .map_err(|_| format!("{id:?} is not a chat line id"))?,
            reason: reason.ok_or("`history redact` needs --reason: every act says why")?,
        },
        ["media", "revoke", _] => Command::MediaRevoke,
        ["reports"] => Command::Reports { all },
        ["reports", "close", id] => Command::ReportsClose {
            id: id
                .parse()
                .map_err(|_| format!("{id:?} is not a report id"))?,
            outcome: outcome.ok_or("`reports close` needs --outcome dismissed|duplicate")?,
            note,
            of,
        },
        ["moderation", "log"] => Command::ModerationLog {
            limit: limit.unwrap_or(50),
        },
        ["ban", "add", target] => Command::BanAdd {
            target: target.to_string(),
            reason: reason.ok_or("`ban add` needs --reason: every ban says why")?,
            note,
            for_: ban_for.flatten(),
        },
        ["ban", "list"] => Command::BanList { all },
        // `n#3` as `ban list` prints it, or `n3`.
        ["ban", "lift", id] => match id.strip_prefix('n').map(|n| n.trim_start_matches('#')) {
            Some(n) => Command::BanLiftNetwork {
                id: n.parse().map_err(|_| format!("{id:?} is not a ban id"))?,
            },
            None => Command::BanLift {
                id: id.parse().map_err(|_| format!("{id:?} is not a ban id"))?,
            },
        },
        ["account", "list"] => Command::AccountList,
        ["account", "show", login] => Command::AccountShow {
            login: login.to_string(),
        },
        ["account", "add", login] => {
            if like.is_some() && access.is_some() {
                return Err("`account add` takes --access or --like, not both".into());
            }
            let given = !matches!(password, hxd::accounts::Password::None);
            if [given, no_password, bot].iter().filter(|b| **b).count() != 1 {
                return Err("`account add` needs --password-stdin, --password-file, \
                     --no-password or --bot, and only one"
                    .into());
            }
            if bot && like.is_some() {
                return Err("`account add --bot` takes its roles from `bots`, not --like".into());
            }
            Command::AccountAdd {
                login: login.to_string(),
                name,
                like,
                access,
                password,
                bot,
            }
        }
        ["account", "bot", login, "on"] => Command::AccountBot {
            login: login.to_string(),
            on: true,
            password,
        },
        ["account", "bot", login, "off"] => {
            if matches!(password, hxd::accounts::Password::None) != no_password {
                return Err(
                    "`account bot off` needs --password-stdin, --password-file or \
                     --no-password, and only one: a bot has no password"
                        .into(),
                );
            }
            Command::AccountBot {
                login: login.to_string(),
                on: false,
                password,
            }
        }
        ["account", "passwd", login] => {
            if matches!(password, hxd::accounts::Password::None) {
                return Err("`account passwd` needs --password-stdin or --password-file".into());
            }
            Command::AccountPasswd {
                login: login.to_string(),
                password,
            }
        }
        ["account", "access", login, ref changes @ ..] if !changes.is_empty() => {
            Command::AccountAccess {
                login: login.to_string(),
                changes: changes.iter().map(|c| c.to_string()).collect(),
            }
        }
        ["account", "rm", login] => Command::AccountRm {
            login: login.to_string(),
        },
        ["account", "link", login, fingerprint] => Command::AccountLink {
            login: login.to_string(),
            fingerprint: fingerprint.to_string(),
        },
        ["account", "import", path] => Command::AccountImport {
            path: PathBuf::from(path),
            if_absent,
        },
        ["account", "unlink", login] => Command::AccountUnlink {
            login: login.to_string(),
        },
        ["account", "signout", ref login @ ..] if login.len() == usize::from(!all) => {
            Command::AccountSignout {
                login: login.first().map(|l| l.to_string()),
            }
        }
        ["account", "roles", login, ref changes @ ..] => Command::AccountRoles {
            login: login.to_string(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        },
        ["role", "list"] => Command::RoleList,
        ["role", "show", name] => Command::RoleShow {
            name: name.to_string(),
        },
        ["role", "add", name] => Command::RoleAdd {
            name: name.to_string(),
            title,
            color,
            position,
            access,
        },
        ["role", "access", name, ref changes @ ..] if !changes.is_empty() => Command::RoleAccess {
            name: name.to_string(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        },
        ["role", "extra", name, ref changes @ ..] if !changes.is_empty() => Command::RoleExtra {
            name: name.to_string(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        },
        ["role", "rm", name] => Command::RoleRm {
            name: name.to_string(),
        },
        ["account", "extra", login, ref changes @ ..] if !changes.is_empty() => {
            Command::AccountExtra {
                login: login.to_string(),
                changes: changes.iter().map(|c| c.to_string()).collect(),
            }
        }
        ["account", "set", login, ref changes @ ..] if !changes.is_empty() => Command::AccountSet {
            login: login.to_string(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        },
        ["role", "set", name, ref changes @ ..] if !changes.is_empty() => Command::RoleSet {
            name: name.to_string(),
            changes: changes.iter().map(|c| c.to_string()).collect(),
        },
        ["link", "status"] => Command::LinkStatus,
        ["link", verb @ ("suspend" | "resume"), peer] => Command::LinkSuspend {
            peer: peer.to_string(),
            suspend: verb == "suspend",
        },
        ["link", "reset-id"] => Command::LinkResetId,
        ["friends", "retire"] if fingerprint.is_some() => {
            return Err("--fingerprint belongs to `inbox purge` and `purge`".to_string())
        }
        ["friends", "retire"] => Command::FriendsRetire {
            days: unlinked_for.ok_or("`friends retire` needs --unlinked-for <days>")?,
            dry_run,
        },
        ["inbox", "purge", login] => Command::InboxPurge {
            login: login.to_string(),
            fingerprint,
            dry_run,
        },
        _ => return Err(USAGE.to_string()),
    };
    Ok((config, command, init))
}

#[tokio::main]
async fn main() {
    init_tracing();

    let result = async {
        let (config_path, command, init) = parse_args()?;
        // Another registrar's business, not this server's: no config.
        if let Command::RegistrarInspect { target } = &command {
            let target = target.clone();
            let report = tokio::task::spawn_blocking(move || hxd::registrar::inspect(&target))
                .await
                .map_err(|e| e.to_string())??;
            print!("{report}");
            return Ok(());
        }
        let config = Config::load(&config_path)?;
        hxd::check_config(&config)?;
        if init {
            hxd::admin::init(&config)?;
        }
        if let Command::FriendsRetire { days, dry_run } = &command {
            let found = hxd::friends_retire(&config, *days, *dry_run)?;
            for line in &found {
                println!("{line}");
            }
            match dry_run {
                true => println!("{} identities would be retired", found.len()),
                false => println!(
                    "{} identities to retire at the server's next tick",
                    found.len()
                ),
            }
            return Ok(());
        }
        if let Command::InboxPurge {
            login,
            fingerprint,
            dry_run,
        } = &command
        {
            let n = hxd::inbox_purge(&config, login, fingerprint.as_deref(), *dry_run)?;
            if *dry_run {
                println!("{n} rows belonging to {login} would be purged");
            } else {
                println!("purged {n} rows belonging to {login}");
            }
            return Ok(());
        }
        if let Command::IdentityRevoke {
            fingerprint,
            what,
            lift,
        } = &command
        {
            let (fp, outcome) = hxd::revoke_command(&config_path, fingerprint, *what, *lift)?;
            let kind = match what {
                hxd::RevokeWhat::Identity => "identity",
                hxd::RevokeWhat::Device => "device",
            };
            match (outcome, *lift) {
                (hxd::RevokeOutcome::Unchanged, false) => {
                    println!("{kind} {fp} is already revoked")
                }
                (hxd::RevokeOutcome::Unchanged, true) => println!("{kind} {fp} is not revoked"),
                (hxd::RevokeOutcome::Changed, false) => println!(
                    "revoked {kind} {fp} in {}\n\
                     a running server applies it on SIGHUP (`systemctl reload`), \
                     which ends every session it holds",
                    config_path.display()
                ),
                (hxd::RevokeOutcome::Changed, true) => println!(
                    "lifted the revocation of {kind} {fp} in {}\n\
                     a running server applies it on SIGHUP (`systemctl reload`)",
                    config_path.display()
                ),
            }
            return Ok(());
        }
        match &command {
            Command::IdentitySuccessor {
                path,
                existing,
                replace,
            } => {
                let said =
                    hxd::handover::successor(&config, &config_path, path, *existing, *replace)?;
                println!("{said}");
                return Ok(());
            }
            Command::IdentityRotations => {
                println!("{}", hxd::accounts::rotations(&config)?);
                return Ok(());
            }
            Command::IdentityHandover { successor, next } => {
                let said =
                    hxd::handover::hand_over(&config, &config_path, successor, next.as_deref())?;
                println!("{said}");
                return Ok(());
            }
            Command::RegistrarFreeze { fingerprint, lift } => {
                let seq = hxd::registrar::freeze(&config, fingerprint, *lift)?;
                println!(
                    "{} {fingerprint}: published as record {seq}",
                    if *lift {
                        "lifted the freeze of"
                    } else {
                        "froze"
                    }
                );
                return Ok(());
            }
            Command::RegistrarPublish { fingerprint, to } => {
                let seq = hxd::registrar::publish(&config, fingerprint, to)?;
                println!("published the rotation of {fingerprint} to {to} as record {seq}");
                return Ok(());
            }
            Command::RegistrarRevoke { handle, reason } => {
                let seq = hxd::registrar::revoke(&config, handle, reason)?;
                println!("revoked the attestations of {handle} ({reason}): record {seq}");
                return Ok(());
            }
            Command::RegistrarRecover {
                handle,
                identity,
                keep_age,
            } => {
                let seq = hxd::registrar::recover(&config, handle, identity, *keep_age)?;
                println!(
                    "{handle}'s attestations to the old key are revoked (record {seq}); its \
                     next registration from {identity} is a reissue{}",
                    if *keep_age {
                        ", keeping its age"
                    } else {
                        " with a fresh age"
                    }
                );
                return Ok(());
            }
            Command::RegistrarUnlock { handle, kind } => {
                hxd::registrar::unlock(&config, handle, kind.as_deref())?;
                println!("{handle}'s envelope fetch counts are forgotten");
                return Ok(());
            }
            Command::RegistrarInvites { add } => {
                for code in hxd::registrar::invites_add(&config, *add)? {
                    println!("{code}");
                }
                return Ok(());
            }
            _ => {}
        }
        match &command {
            Command::HistoryRedact { id, reason } => {
                hxd::moderation::redact(&config, *id, reason)?;
                println!("redacted line {id}");
                return Ok(());
            }
            Command::MediaRevoke => return hxd::moderation::media_revoke(),
            Command::Purge {
                login,
                fingerprint,
                since,
                reason,
                dry_run,
            } => {
                let took = hxd::moderation::purge(
                    &config,
                    login,
                    fingerprint.as_deref(),
                    *since,
                    reason,
                    *dry_run,
                )?;
                let verb = if *dry_run { "would purge" } else { "purged" };
                println!(
                    "{verb} {} chat lines and {} articles by {login}",
                    took.lines, took.articles
                );
                return Ok(());
            }
            Command::Reports { all } => {
                println!("{}", hxd::moderation::reports(&config, *all)?);
                return Ok(());
            }
            Command::ReportsClose {
                id,
                outcome,
                note,
                of,
            } => {
                hxd::moderation::reports_close(&config, *id, outcome, note.clone(), *of)?;
                println!("closed report #{id} as {outcome}");
                return Ok(());
            }
            Command::ModerationLog { limit } => {
                println!("{}", hxd::moderation::log(&config, *limit)?);
                return Ok(());
            }
            Command::BanAdd {
                target,
                reason,
                note,
                for_,
            } => {
                println!(
                    "{}",
                    hxd::moderation::ban_add(&config, target, reason, note.clone(), *for_)?
                );
                return Ok(());
            }
            Command::BanList { all } => {
                println!("{}", hxd::moderation::ban_list(&config, *all)?);
                return Ok(());
            }
            Command::BanLift { id } => {
                println!("{}", hxd::moderation::ban_lift(&config, *id)?);
                return Ok(());
            }
            Command::BanLiftNetwork { id } => {
                println!("{}", hxd::moderation::ban_lift_network(&config, *id)?);
                return Ok(());
            }
            Command::LinkStatus => {
                println!("{}", hxd::link::status(&config)?);
                return Ok(());
            }
            Command::LinkSuspend { peer, suspend } => {
                println!("{}", hxd::link::set_suspended(&config, peer, *suspend)?);
                return Ok(());
            }
            Command::LinkResetId => {
                println!("{}", hxd::link::reset_id(&config)?);
                return Ok(());
            }
            Command::AccountList => {
                println!("{}", hxd::accounts::list(&config)?);
                return Ok(());
            }
            Command::AccountShow { login } => {
                println!("{}", hxd::accounts::show(&config, login)?);
                return Ok(());
            }
            Command::AccountAdd {
                login,
                name,
                like,
                access,
                password,
                bot,
            } => {
                println!(
                    "{}",
                    hxd::accounts::add(
                        &config,
                        login,
                        name.clone(),
                        like.as_deref(),
                        access.as_deref(),
                        password,
                        *bot,
                    )?
                );
                return Ok(());
            }
            Command::AccountBot {
                login,
                on,
                password,
            } => {
                println!("{}", hxd::accounts::set_bot(&config, login, *on, password)?);
                return Ok(());
            }
            Command::AccountPasswd { login, password } => {
                println!("{}", hxd::accounts::passwd(&config, login, password)?);
                return Ok(());
            }
            Command::AccountAccess { login, changes } => {
                println!("{}", hxd::accounts::set_access(&config, login, changes)?);
                return Ok(());
            }
            Command::AccountRm { login } => {
                println!("{}", hxd::accounts::remove(&config, login)?);
                return Ok(());
            }
            Command::AccountLink { login, fingerprint } => {
                println!("{}", hxd::accounts::link(&config, login, fingerprint)?);
                return Ok(());
            }
            Command::AccountImport { path, if_absent } => {
                println!("{}", hxd::accounts::import(&config, path, *if_absent)?);
                return Ok(());
            }
            Command::AccountUnlink { login } => {
                println!("{}", hxd::accounts::unlink(&config, login)?);
                return Ok(());
            }
            Command::AccountSignout { login } => {
                println!("{}", hxd::accounts::sign_out(&config, login.as_deref())?);
                return Ok(());
            }
            Command::AccountRoles { login, changes } => {
                println!("{}", hxd::accounts::set_roles(&config, login, changes)?);
                return Ok(());
            }
            Command::RoleList => {
                println!("{}", hxd::roles::list(&config)?);
                return Ok(());
            }
            Command::RoleShow { name } => {
                println!("{}", hxd::roles::show(&config, name)?);
                return Ok(());
            }
            Command::RoleAdd {
                name,
                title,
                color,
                position,
                access,
            } => {
                println!(
                    "{}",
                    hxd::roles::add(
                        &config,
                        name,
                        title.as_deref(),
                        color.as_deref(),
                        *position,
                        access.as_deref(),
                    )?
                );
                return Ok(());
            }
            Command::RoleAccess { name, changes } => {
                println!("{}", hxd::roles::set_access(&config, name, changes)?);
                return Ok(());
            }
            Command::RoleExtra { name, changes } => {
                println!("{}", hxd::roles::set_extra(&config, name, changes)?);
                return Ok(());
            }
            Command::RoleRm { name } => {
                println!("{}", hxd::roles::remove(&config, name)?);
                return Ok(());
            }
            Command::AccountExtra { login, changes } => {
                println!("{}", hxd::accounts::set_extra(&config, login, changes)?);
                return Ok(());
            }
            Command::AccountSet { login, changes } => {
                println!("{}", hxd::accounts::set(&config, login, changes)?);
                return Ok(());
            }
            Command::RoleSet { name, changes } => {
                println!("{}", hxd::roles::set(&config, name, changes)?);
                return Ok(());
            }
            Command::Emoji(args) => {
                println!("{}", hxd::emoji::command(&config, args)?);
                return Ok(());
            }
            Command::Room(args) => {
                println!("{}", hxd::rooms::command(&config, args)?);
                return Ok(());
            }
            Command::Store(args) => {
                println!("{}", hxd::store::command(&config, args)?);
                return Ok(());
            }
            Command::Hope(args) => {
                println!("{}", hxd::hope::command(&config, args)?);
                return Ok(());
            }
            _ => {}
        }
        if let Command::PushRekey = command {
            let (dropped, public) = hxd::push::rekey(&config)?;
            println!("new VAPID key {public}; dropped {dropped} registered devices");
            return Ok(());
        }
        if let Command::NewsFeeds = command {
            println!("{}", hxd::news_feeds(&config)?);
            return Ok(());
        }
        if let Command::NewsReindex = command {
            let n = hxd::news_reindex(&config)?;
            println!("indexed {n} articles");
            return Ok(());
        }
        let voice = hxd::voice::build(&config)?;
        let files = hxd::files::build(&config)?;
        let htxf = hxd::files::htxf(&config, files.as_ref())?;
        let banner = hxd::banner::build(&config, htxf.as_ref().map(|h| &h.registry))?;
        let tls = hxd::tls::build(&config)?;
        // The push configuration is checked here; the VAPID key is read
        // in `build_ctx`, once the device registry is open to say whether
        // a missing key is a first start — and still before anything
        // binds, because every subscription is bound to that key.
        let push = hxd::push::build(&config)?;
        let classic = config.server.classic;
        // Before anything listens: a SIGHUP that arrived before the
        // handler would end the server, and a listening server is one an
        // operator may already be reloading.
        #[cfg(unix)]
        let hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup());
        // Bind HTXF before either frontend advertises Files. A configured
        // but unavailable transfer port is a startup failure, never a
        // capability promise that downloads cannot fulfill.
        let htxf_listener = match htxf.as_ref().filter(|_| classic) {
            Some(htxf) => Some(
                TcpListener::bind(&htxf.bind)
                    .await
                    .map_err(|e| format!("transfer (HTXF) bind {}: {e}", htxf.bind))?,
            ),
            None => None,
        };
        let tls_files_listener = match tls.as_ref().and_then(|t| t.files_bind.as_ref()) {
            Some(bind) => Some(
                TcpListener::bind(bind)
                    .await
                    .map_err(|e| format!("[tls] files bind {bind}: {e}"))?,
            ),
            None => None,
        };
        // Held while the server runs: an offline command that finds it
        // held knows a server has the store.
        // Before the admin socket is made, so a SIGTERM from then on goes
        // the way that takes its file away.
        let shutdown = shutdown_signal()?;
        let held = hxd::store::hold(&hxd::store::core_path(&config))?;
        let mut ctx = build_ctx(
            &config,
            voice.as_ref(),
            files.as_ref(),
            push.as_ref(),
            banner.clone(),
        )?;
        // On the store, the socket's handle holds the lock, so its file is
        // gone, and the acts it began are done, before the lock goes.
        let config = std::sync::Arc::new(config);
        let admin = hxd::admin::listen(config.clone(), ctx.core.clone(), held);
        // The reserved account takes its uid before any client can
        // connect: a period client needs a real uid on a private
        // message for a window to open, and needs it to still be there
        // when the user hits reply.
        if let Some(uid) = ctx.core.start_system_session() {
            let system = config.system.as_ref().expect("a session means a section");
            tracing::info!(
                uid,
                "{} is on the roster as {:?}{}",
                system.login,
                system.nick,
                if system.commands {
                    ""
                } else {
                    " (commands off)"
                }
            );
        }

        let listener = if classic {
            Some(
                TcpListener::bind(&config.server.bind)
                    .await
                    .map_err(|e| format!("bind {}: {e}", config.server.bind))?,
            )
        } else {
            None
        };
        let legacy_addr = listener
            .as_ref()
            .map(TcpListener::local_addr)
            .transpose()
            .map_err(|e| format!("legacy listener address: {e}"))?;
        let tls_listener = match tls.as_ref() {
            Some(tls) => {
                let listener = TcpListener::bind(&tls.bind)
                    .await
                    .map_err(|e| format!("[tls] bind {}: {e}", tls.bind))?;
                let port = listener
                    .local_addr()
                    .map_err(|e| format!("TLS listener address: {e}"))?
                    .port();
                tracing::info!(
                    "legacy TLS on {}{} — certificate {}",
                    tls.bind,
                    tls.files_bind
                        .as_ref()
                        .map(|b| format!(", HTXF over TLS on {b}"))
                        .unwrap_or_default(),
                    tls.tls.fingerprint()
                );
                Some((listener, port))
            }
            None => None,
        };
        if classic {
            tracing::info!(
                "hxd-ng listening on {} (server name {:?}, version {})",
                config.server.bind,
                config.server.name,
                config.server.version
            );
        } else {
            tracing::info!(
                "hxd-ng serving ng clients only (server name {:?}); [server] classic = false",
                config.server.name
            );
        }

        // The ng context is built before voice is consumed below, so its
        // capability list can see it.
        // Blocking: installing the revocation list drops, from the store,
        // what its devices presented.
        let ng_ctx = tokio::task::block_in_place(|| {
            hxd::build_ng_ctx(&config, &ctx, voice.as_ref(), files.as_ref(), push.as_ref())
        })?;
        ctx.device_proof = hxd::device::prover(ng_ctx.as_ref());

        if let Some(files) = files.as_ref() {
            let section = config.files.as_ref().expect("Files service has config");
            let source = section
                .root
                .as_ref()
                .map(|path| format!("local root {}", path.display()))
                .or_else(|| {
                    section
                        .origin
                        .as_ref()
                        .map(|origin| format!("HTTP origin {origin}"))
                })
                .expect("validated Files source");
            if classic {
                tracing::info!("Files from {} with HTXF on {}", source, files.bind);
            } else {
                tracing::info!("Files from {} for ng clients", source);
            }
        }
        if let Some(banner) = banner.as_deref() {
            match (banner.image_len(), htxf.as_ref().filter(|_| classic)) {
                (Some(len), Some(htxf)) => tracing::info!(
                    "banner {} ({len} bytes) with HTXF on {}",
                    String::from_utf8_lossy(&banner.kind()),
                    htxf.bind
                ),
                (Some(len), None) => tracing::info!(
                    "banner {} ({len} bytes) for ng clients",
                    String::from_utf8_lossy(&banner.kind())
                ),
                _ => tracing::info!("banner from its URL"),
            }
        }
        if let (Some(htxf), Some(listener)) = (htxf.as_ref(), htxf_listener) {
            // One pool of transfer connections, whichever port they came in on.
            let slots = hxd_files::HtxfSlots::default();
            let registry = htxf.registry.clone();
            let core = ctx.core.clone();
            registry.on_queue(std::sync::Arc::new(move |who, reference, position| {
                core.transfer_queued(who.uid, who.serial, reference, position)
            }));
            tokio::spawn(hxd::transfer_sweeper(registry.clone(), ctx.core.clone()));
            let timeouts = htxf.timeouts;
            tokio::spawn(hxd_files::serve_htxf_with(
                listener,
                slots.clone(),
                |stream| std::future::ready(Ok(stream)),
                registry.clone(),
                ctx.core.clone(),
                timeouts,
            ));
            if let (Some(tls), Some(listener)) = (tls.as_ref(), tls_files_listener) {
                let tls = tls.tls.clone();
                tokio::spawn(hxd_files::serve_htxf_with(
                    listener,
                    slots,
                    move |stream| tls.acceptor().accept(stream),
                    registry,
                    ctx.core.clone(),
                    timeouts,
                ));
            }
        }

        // Bind every configured listener before telling a tracker this
        // process is available. A bad ng bind must not leave a transient
        // listing for a server whose startup failed.
        let ng_listener = match &config.ng {
            Some(ng) => Some(
                TcpListener::bind(&ng.bind)
                    .await
                    .map_err(|e| format!("ng bind {}: {e}", ng.bind))?,
            ),
            None => None,
        };

        let hub = hxd::link::build(&config, ctx.core.clone())?;
        let tracker = match &config.tracker {
            Some(section) => {
                let advertised_port = section
                    .advertised_port
                    .or(legacy_addr.map(|a| a.port()))
                    .expect("check_config refuses [tracker] without the classic listener");
                tracing::info!(
                    "tracker registration to {} target(s), advertising TCP port {}",
                    section.targets.len(),
                    advertised_port
                );
                Some(hxd::tracker::start(
                    section,
                    hxd::tracker::Advertisement {
                        name: config.server.name.clone(),
                        description: section.description.clone(),
                        port: advertised_port,
                        tls_port: tls_listener
                            .as_ref()
                            .map(|(_, port)| section.advertised_tls_port.unwrap_or(*port)),
                        protocol_version: config.server.version,
                        inline_media: config.media.is_some() && cfg!(feature = "media"),
                        voice: voice.is_some(),
                        video: voice.is_some() && hxd::video_enabled(&config),
                        large_files: files.is_some(),
                    },
                    ctx.core.clone(),
                    hub.clone(),
                )?)
            }
            None => None,
        };

        // Voice: the UDP media socket and the pump that drives it. Both
        // wires advertise the capability only because building this
        // succeeded, so the bit is never a promise the server can't keep.
        if let Some(voice) = voice {
            tracing::info!(
                "voice media on {} (UDP) — clients need that port reachable",
                voice.bind()
            );
            let core = ctx.core.clone();
            tokio::spawn(async move {
                if let Err(e) = voice.serve(core).await {
                    tracing::error!("voice media socket: {e}");
                }
            });
            // The mute and pause debounce's timer.
            tokio::spawn(hxd::voice::debounce(ctx.core.clone()));
        }

        // Placed by the start that just opened them.
        let layout = hxd::store::Layout::resolve(&config)?;
        tracing::info!("core file {}", layout.core.display());
        // Inbox retention, when there is an inbox. Not the ng frontend's
        // business: a legacy-only server has inboxes too.
        if config.inbox.is_some() {
            tracing::info!(
                "private-message inbox at {} — it holds message bodies in the clear",
                layout.core.display()
            );
            tokio::spawn(hxd::inbox_pruner(ctx.core.clone()));
        }

        if let Some(history) = &config.history {
            let db = layout
                .path(hxd::store::Store::History)
                .expect("placed at start");
            tracing::info!(
                "public-chat history at {} — it holds chat bodies in the clear",
                db.display()
            );
            tokio::spawn(hxd::history_pruner(
                ctx.core.clone(),
                history.max_lines,
                history.max_days,
            ));
        }

        if let Some(news) = &config.news {
            let db = layout
                .path(hxd::store::Store::News)
                .expect("placed at start");
            tracing::info!("threaded news at {}", db.display());
            if news.retain_days > 0 || news.attach.is_some() || !news.feed.is_empty() {
                tokio::spawn(hxd::news_pruner(ctx.core.clone()));
            }
            #[cfg(feature = "feeds")]
            if !news.feed.is_empty() {
                hxd::feeds::start(news, ctx.core.clone())?;
            }
        }

        if let Some(media) = &config.media {
            tracing::info!(
                "inline media on: up to {} KiB per image, handles live {}h, {} MiB held at most",
                media.max_bytes / 1024,
                media.handle_ttl / 3600,
                media.max_total_bytes / (1024 * 1024),
            );
            tokio::spawn(hxd::media_sweeper(ctx.core.clone()));
        }
        if ctx.core.messaging_enabled() {
            tokio::spawn(hxd::presence_flusher(ctx.core.clone()));
        }
        // Also where the history store's jobs are posted to the desk.
        if ctx.core.reaction_policy().is_some() || ctx.core.job_outbox().is_some() {
            tokio::spawn(hxd::reactions_flusher(ctx.core.clone()));
        }
        if ctx.core.push_enabled() {
            tokio::spawn(hxd::device_sweeper(ctx.core.clone()));
        }
        if config
            .avatars
            .as_ref()
            .is_some_and(|a| a.identity_retain_days > 0)
        {
            tokio::spawn(hxd::avatar_pruner(ctx.core.clone()));
        }
        if ctx.core.rooms_enabled() {
            tokio::spawn(hxd::rooms::topic_flusher(ctx.core.clone()));
        }
        if ctx.core.accounts_enabled() {
            tokio::spawn(hxd::roles::roles_flusher(ctx.core.clone()));
        }
        // The audit trail's evidence window and closed reports' retention.
        tokio::spawn(hxd::moderation::pruner(ctx.core.clone()));
        // What was judged of friendships against the device epochs kept
        // here is not kept across a restart; judged before anyone logs in,
        // who would otherwise be shown what the pass then ends.
        let reconciling = ctx.core.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || reconciling.reconcile_kept()).await {
            tracing::error!("judging friendships at start failed: {e}");
        }
        // Not beside the records sweeper: a server without registrars owes
        // work too.
        tokio::spawn(hxd::owed_ticker(
            ctx.core.clone(),
            ng_ctx.as_ref().and_then(|n| n.identity.clone()),
            std::time::Duration::from_secs(60),
        ));
        let link_status = config.link.as_ref().map(hxd::link::status_path);
        let status_writer = match (&hub, &link_status) {
            (Some(hub), Some(path)) => {
                hub.start();
                Some(tokio::spawn(hxd::link::write_status(
                    hub.clone(),
                    path.clone(),
                )))
            }
            _ => None,
        };
        #[cfg(unix)]
        tokio::spawn(reload_on_hangup(
            hangup,
            ctx.core.clone(),
            ng_ctx.as_ref().and_then(|n| n.registrar.clone()),
            tls.as_ref().map(|t| t.tls.clone()),
            banner,
            hub.clone(),
            ng_ctx.as_ref().and_then(|n| n.identity.clone()),
            config_path.clone(),
        ));

        // The Hotline-ng WebSocket frontend, when configured: its accept
        // loop plus the detached-session sweeper.
        if let (Some(ng_ctx), Some(ng_listener)) = (ng_ctx, ng_listener) {
            let ng = config.ng.as_ref().unwrap();
            tracing::info!(
                "hotline-ng WebSocket on {} (grace {}s) — TLS is the reverse proxy's job",
                ng.bind,
                ng.grace
            );
            if let Some(id) = ng_ctx.identity.as_ref() {
                tracing::info!(
                    "identity enabled (server key {}, {} handovers, {} successor committed \
                     to, TRTP tunnel {})",
                    hl_identity::Fingerprint::of(&id.server_key()).short(),
                    id.handovers().chain.len(),
                    if id.handovers().next.is_some() {
                        "a"
                    } else {
                        "no"
                    },
                    if id.config().trtp && ng_ctx.tunnel.is_some() {
                        "on"
                    } else {
                        "off"
                    }
                );
            }
            if let Some(id) = ng_ctx
                .identity
                .as_ref()
                .filter(|id| id.registrars().is_some())
            {
                tokio::spawn(hxd_ng_session::records_sweeper(id.clone()));
            }
            let grace = ng_ctx.cfg.grace;
            tokio::spawn(hxd_ng_session::sweeper(
                ng_ctx.core.clone(),
                ng_ctx.registry.clone(),
                grace,
                ng_ctx.enroll.clone(),
            ));
            tokio::spawn(hxd_ng_session::serve(ng_listener, ng_ctx));
        }

        let link_hub = hub.clone();
        let rooms = ctx.core.clone();
        let watched = ctx.core.clone();
        if let (Some((listener, _)), Some(tls)) = (tls_listener, tls.as_ref()) {
            tokio::spawn(hxd_session::serve_tls_with_peers(
                listener,
                ctx.clone(),
                tls.tls.clone(),
                hub.map(|h| {
                    std::sync::Arc::new(h) as std::sync::Arc<dyn hxd_session::PeerAcceptor>
                }),
            ));
        }
        let classic_wire = async move {
            match listener {
                Some(listener) => hxd_session::serve(listener, ctx).await,
                None => std::future::pending().await,
            }
        };
        let outcome = tokio::select! {
            () = classic_wire => {
                unreachable!("the accept loop waits out its errors and never returns")
            }
            signal = shutdown => {
                signal?;
                tracing::info!("shutting down");
                Ok(())
            }
            // Every login and write is refused from the mark on; a start
            // builds the view whole again.
            () = hxd::view_stale(&watched) => Err(
                "stopping for a restart: the accounts' view is behind their store".to_string()
            ),
        };
        if let Some(tracker) = tracker {
            tracker.shutdown().await;
        }
        // The topics set since the last write (§4 of docs/chat-rooms.md).
        let _ = tokio::task::spawn_blocking(move || rooms.flush_room_topics(true)).await;
        // Peers told this server is stopping and coming back, so they keep
        // its users through the restart (their grace period).
        if let Some(hub) = link_hub {
            hub.shutdown().await;
        }
        // So `hxd link status` and `reset-id` know at once it stopped.
        if let (Some(writer), Some(path)) = (status_writer, link_status) {
            writer.abort();
            let _ = writer.await;
            let _ = std::fs::remove_file(path);
        }
        drop(admin);
        outcome
    }
    .await;

    if let Err(e) = result {
        tracing::error!("{e}");
        std::process::exit(match e.starts_with(hxd::admin::IMPORT_DUE_TEXT) {
            true => hxd::admin::IMPORT_DUE,
            false => 1,
        });
    }
}
