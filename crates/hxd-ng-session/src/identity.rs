//! Server-side identity state (`docs/hotline-ng-auth.md` §5–§6, `docs/hotline-ng-identity.md` §4–§7):
//! the server key, outstanding challenges, transport tokens, and the
//! per-device certificate and per-identity card caches.
//!
//! This module holds state and decides; it does not speak HTTP. `http.rs`
//! parses requests, calls in here, and encodes the answers. Everything
//! cryptographic is `hl-identity`'s; what's here is the bookkeeping a
//! server adds on top — and the policy knobs from the spec's §12.
//!
//! Account association (§8) lives here too: `/identity/auth` decides
//! what an identity will get at application login, and the link /
//! unlink / create paths write through the auth backend. Everything that
//! touches the backend is synchronous file I/O — `http.rs` calls in from
//! the blocking pool.
//!
//! Revocation is the operator's own list (`identity-registrar.md`),
//! held by the core so that installing it can end the sessions it
//! refuses, and then what the registrars that attested the identity
//! publish against it (§7.3 there), which `crate::registrars` fetches
//! and keeps.
//! Rate limiting is the HTTP layer's, in front of this: challenges per
//! address, and the core's count of failed logins, which a password
//! checked here shares with both wires' logins.

use std::collections::{HashMap, HashSet};

use futures_util::StreamExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hl_identity::{caps, Attestation, Fingerprint, LoginContext, PublicKey, Record, ServerKey};
use hxd_auth_file::successors::{self, Moves};
use hxd_core::accounts::rotations::MAX_ANCHORS;
use hxd_core::{
    AccessBits, Account, AuthBackend, AuthError, IdentityTag, LinkOutcome, Proof, StampedAccount,
    Uid, UnlinkOutcome,
};
use sha2::{Digest, Sha256};
use tracing::{debug, info};

/// Challenge and token lifetime (§5.1, §5.2).
const TTL: Duration = Duration::from_secs(60);

/// What to do with an identity that has no linked account (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewAccounts {
    Deny,
    Guest,
    /// Create and link an account named from the handle (or the
    /// fingerprint), with `IdentityConfig::default_access`.
    Create,
}

/// How to treat an identity with no acceptable attestation (§12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unattested {
    Deny,
    Guest,
    Allow,
}

/// What a freeze at a registrar does here (`identity-registrar.md` §7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frozen {
    Deny,
    /// Admit the identity as though it were unattested.
    Guest,
}

/// The `[identity]` section, already parsed. See the spec's §12 for the
/// meaning of each.
#[derive(Debug, Clone)]
pub struct IdentityConfig {
    pub new_accounts: NewAccounts,
    pub allow_list: Vec<String>,
    pub min_attestation_age: u64,
    pub unattested: Unattested,
    /// Registrar host → public key. A static table for now; the registrar
    /// spec's discovery fetch replaces it. Empty means no attestation can
    /// be accepted, which is a valid (if lonely) configuration.
    pub registrar_keys: HashMap<String, PublicKey>,
    pub clock_skew: u64,
    /// Serve the TRTP-over-WebSocket path.
    pub trtp: bool,
    /// Access bitmap for accounts made by `new_accounts = create`. `None`
    /// means "whatever the guest account has", resolved at creation.
    pub default_access: Option<AccessBits>,
    /// Ceiling on `new_accounts = create` account files per hour. `None`
    /// is unlimited, which on a public server is a disk-filling
    /// primitive; the config default is a number.
    pub max_new_accounts_per_hour: Option<usize>,
    /// Where successor commitments (§3.4) are persisted. `None` keeps
    /// them per-process, which the spec's §12 marks as the weaker mode.
    pub anchors: Option<AnchorsIn>,
    pub frozen: Frozen,
    /// Registrar hosts whose identities are refused outright
    /// (`identity-registrar.md` §7.3).
    pub banned_registrars: Vec<String>,
    /// Seconds a key nobody here answers for waits, from when it was
    /// first seen, before it may chat, message or post
    /// (`identity-registrar.md` §7.3). 0 is none.
    pub newcomer_delay: u64,
    /// The hosts this server answers as, in `canonical_host` form
    /// (`hotline-ng-auth.md` §6.2). Only these are vouched for and
    /// accepted in a `v = 2` proof: a `Host` is whatever the sender put
    /// there, so taking any would let another server name itself to
    /// this one and be vouched for under its own name. Empty, there are
    /// none, and no identity logs in unless `login_proof_v1` is on.
    pub hosts: Vec<String>,
    /// Accept a `v = 1` login proof, which names no host and so can be
    /// relayed (`hotline-ng-auth.md` §6.2).
    pub login_proof_v1: bool,
    /// The hosts the classic ports answer as, in `canonical_host` form,
    /// each with the port it names, which that form leaves off for 80 and
    /// 443: what Get Device Challenge signs for
    /// (`docs/proposals/portable-friends.md` §3). Apart from `hosts`,
    /// since these carry the classic ports.
    pub classic_hosts: Vec<(String, u16)>,
    /// Which classic sessions may prove a device.
    pub classic_proof: ClassicProof,
}

/// Where the successor commitments and the rotations are kept.
#[derive(Debug, Clone)]
pub enum AnchorsIn {
    /// The successors file, `[identity] successors`.
    File(std::path::PathBuf),
    /// The core file, through the accounts the core serves from it.
    Store,
}

/// `[identity] classic_proof`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicProof {
    Any,
    /// Only a session `hotline-ng-auth.md` §8 counts encrypted: TLS, or
    /// HOPE with a cipher.
    Encrypted,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        IdentityConfig {
            new_accounts: NewAccounts::Guest,
            allow_list: Vec::new(),
            min_attestation_age: 0,
            unattested: Unattested::Guest,
            registrar_keys: HashMap::new(),
            clock_skew: 300,
            trtp: true,
            default_access: None,
            max_new_accounts_per_hour: Some(60),
            anchors: None,
            frozen: Frozen::Deny,
            banned_registrars: Vec::new(),
            newcomer_delay: 0,
            hosts: Vec::new(),
            login_proof_v1: false,
            classic_hosts: Vec::new(),
            classic_proof: ClassicProof::Any,
        }
    }
}

/// What the server decided an identity will get at application login
/// (§5.2 `outcome`, §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// An account links this identity; login lands on it.
    Linked,
    /// `new_accounts = create`: the account was created at auth time.
    /// Reported as its own value so a client can say "welcome" rather
    /// than "welcome back".
    Created,
    Guest,
    UnattestedGuest,
    /// `login`/`password` named an account that couldn't be linked
    /// (someone else's identity, or self-linking off); the session will
    /// be a guest and the operator has to resolve it.
    ClassicPendingLink,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Linked => "linked",
            Outcome::Created => "created",
            Outcome::Guest => "guest",
            Outcome::UnattestedGuest => "unattested_guest",
            Outcome::ClassicPendingLink => "classic_pending_link",
        }
    }
}

/// A socket's transport identity: what an authenticated upgrade carries
/// into the application protocol (§5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportIdentity {
    pub identity: PublicKey,
    pub device: PublicKey,
    pub fingerprint: Fingerprint,
    pub handle: Option<String>,
    /// Seconds since the oldest accepted attestation's `registered`; 0
    /// when unattested.
    pub age: u64,
    pub outcome: Outcome,
    /// The device certificate's capability mask (`None` = all).
    pub device_caps: Option<u64>,
    /// When that certificate expires, as unix seconds. A device's push
    /// registration lives exactly this long: past it the gateway stops
    /// sending and the row is swept, which is how a lost identity device
    /// stops buzzing without anyone remembering to unregister it
    /// (push-notifications.md §5.1).
    pub device_expires: u64,
    /// The device epoch that certificate was issued in (§3.3).
    pub device_epoch: u64,
    /// The certificate as it was proved, and its `device_enc` key: what a
    /// sealed message to this device is sealed to
    /// (`docs/e2e-messages.md` §4.2).
    pub device_cert: Vec<u8>,
    pub device_enc: [u8; 32],
    /// The linked account's login when `outcome` is `Linked` or
    /// `Created`. The application login re-reads the account; this is
    /// which one.
    pub account: Option<String>,
    /// The client said at `/identity/auth` that what it forwards for
    /// arrives over a cleartext hop (a tunnel listening off loopback,
    /// §11.1). The session is marked `cleartext` on the roster so the PM
    /// warning fires; the server has no way to check this and takes the
    /// conservative claim at face value.
    pub downstream_cleartext: bool,
    /// Unix seconds before which a key new here may not chat, message or
    /// post (`identity-registrar.md` §7.3).
    pub quiet_until: Option<u64>,
}

impl TransportIdentity {
    pub fn allows(&self, cap: u64) -> bool {
        self.device_caps.is_none_or(|c| c & cap == cap)
    }

    pub fn may_message(&self) -> bool {
        self.allows(hl_identity::caps::MESSAGE)
    }

    /// The certificate the socket proved, as the lists judge it.
    pub fn cert(&self) -> hxd_core::CertRef {
        hxd_core::CertRef {
            identity: self.fingerprint.0,
            device: Fingerprint::of(&self.device).0,
            epoch: self.device_epoch,
        }
    }
}

impl TransportIdentity {
    /// The roster-visible part.
    pub fn tag(&self) -> IdentityTag {
        IdentityTag {
            fingerprint: self.fingerprint.0,
            device: Fingerprint::of(&self.device).0,
            handle: self.handle.clone(),
            quiet_until: self.quiet_until,
            signs: false,
            can_sign: false,
            device_expires: self.device_expires,
            device_epoch: self.device_epoch,
            sealed: None,
            device_cert: (self.may_message() && self.device_cert.len() <= 512)
                .then(|| std::sync::Arc::new(self.device_cert.clone())),
        }
    }
}

/// A login whose certificate, card and proof have verified, waiting to
/// be admitted (`IdentityState::admit_verified`).
pub struct Verified {
    card: hl_identity::Card,
    cert: hl_identity::DeviceCert,
    card_bytes: Vec<u8>,
    cert_bytes: Vec<u8>,
}

impl Verified {
    pub fn identity(&self) -> &PublicKey {
        &self.card.identity
    }

    pub fn attestations(&self) -> &[Attestation] {
        &self.card.attestations
    }
}

/// Why `/identity/auth` refused (§5.2 failure codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRefused {
    BadCard,
    BadCert,
    BadProof,
    Revoked,
    /// The device certificate was issued below its identity's device
    /// epoch floor, `floor` (`identity-registrar.md` §7.3): revoked by a
    /// reset, which the client is told so that it can say so.
    BelowFloor {
        floor: u64,
    },
    Denied,
    CardTooLarge,
    UnknownChallenge,
    /// A `v = 2` proof made for a host other than the one the request
    /// was sent to, or than any this server answers as: a relay, or a
    /// proxy that rewrites `Host`.
    WrongHost,
    /// A `v = 1` proof, with `[identity] login_proof_v1 = false`.
    UnsupportedProof,
    /// `login`/`password` didn't verify (§5.4).
    LoginFailed,
    /// `login`/`password` named the guest account, which links to no
    /// one. The client is told `login_failed`, exactly as for a wrong
    /// password, but the password was not wrong: it is not a guess, and
    /// the failed-login count does not hear of it.
    GuestLink,
    /// The device certificate lacks the manage bit (§8.2, §8.4).
    NoManage,
    /// This identity already links a different account here (§8.2).
    AlreadyLinked,
    /// Unlinking would leave a password-less account with no way in.
    WouldOrphan,
    /// The account isn't linked, or is linked to someone else.
    NotLinked,
    /// A ban on this identity, or on the registrar that issued its
    /// handle (`docs/moderation.md` §3.5).
    Banned,
    /// The identity has rotated to `successor` (`identity-registrar.md`
    /// §7.4); the client is told which key to use.
    Rotated {
        successor: Fingerprint,
    },
    /// The auth backend failed; logged, not shown.
    Backend,
    /// Every password check was taken: answered as busy, and not a guess.
    Busy,
    /// A device proof's `time` is outside `clock_skew`, which the classic
    /// wire tells apart so that the user can fix the clock.
    ClockSkew,
}

impl AuthRefused {
    pub fn code(self) -> &'static str {
        match self {
            AuthRefused::BadCard => "bad_card",
            AuthRefused::BadCert => "bad_cert",
            AuthRefused::BadProof | AuthRefused::ClockSkew => "bad_proof",
            AuthRefused::Revoked | AuthRefused::BelowFloor { .. } => "revoked",
            AuthRefused::Denied => "denied",
            AuthRefused::CardTooLarge => "card_too_large",
            AuthRefused::UnknownChallenge => "unknown_challenge",
            AuthRefused::WrongHost => "wrong_host",
            AuthRefused::UnsupportedProof => "unsupported_proof",
            AuthRefused::LoginFailed | AuthRefused::GuestLink => "login_failed",
            AuthRefused::NoManage => "no_manage",
            AuthRefused::AlreadyLinked => "already_linked",
            AuthRefused::WouldOrphan => "would_orphan",
            AuthRefused::NotLinked => "not_linked",
            AuthRefused::Banned => "banned",
            AuthRefused::Rotated { .. } => "rotated",
            AuthRefused::Backend => "server_error",
            AuthRefused::Busy => "rate_limited",
        }
    }

    /// 401 for "prove it again", 403 for "no", 409 for "that conflicts
    /// with the account's state", 421 for "not the server you meant",
    /// 500 for us.
    pub fn status(self) -> u16 {
        match self {
            AuthRefused::Denied
            | AuthRefused::Revoked
            | AuthRefused::BelowFloor { .. }
            | AuthRefused::NoManage
            | AuthRefused::Banned
            | AuthRefused::Rotated { .. } => 403,
            AuthRefused::AlreadyLinked | AuthRefused::WouldOrphan | AuthRefused::NotLinked => 409,
            AuthRefused::WrongHost => 421,
            AuthRefused::Backend => 500,
            AuthRefused::Busy => 429,
            _ => 401,
        }
    }
}

/// How many devices and cards an unauthenticated caller may make the
/// server remember. Both tables are filled by `/identity/auth`, which
/// with the default `unattested = guest` any fresh key can reach — so
/// they need a ceiling that doesn't depend on rate limiting existing.
/// A card is up to 16 KiB, so this bounds the card table at ~64 MiB.
const MAX_DEVICES: usize = 8192;
const MAX_CARDS: usize = 4096;
/// Outstanding challenges. Each is 32 bytes for at most `TTL`.
const MAX_CHALLENGES: usize = 65536;
/// Unredeemed transport tokens. Each lives at most `TTL`, but any fresh
/// key can mint one under the default guest policy, so a minute's worth
/// is still a table an unauthenticated caller grows.
const MAX_TOKENS: usize = 65536;
/// Sweep expiry every this many inserts, rather than walking the whole
/// map on every request — the sweep was O(n) per unauthenticated call.
const SWEEP_EVERY: usize = 256;

/// How often the records sweep refreshes the lists of an identity with
/// push registrations here and no session. They are fetched only once
/// due, as a live identity's are, so this bounds the reading and
/// verifying of what is held, and how long after its list falls due a
/// revocation of one of its devices reaches its registrations.
const OFFLINE_SWEEP: Duration = Duration::from_secs(600);

/// How far into the `OFFLINE_SWEEP` window `fp` is first refreshed, by
/// its first bytes, so the identities a restart finds away do not all
/// fall due on one tick.
fn stagger(fp: &Fingerprint) -> Duration {
    OFFLINE_SWEEP * u32::from(u16::from_be_bytes([fp.0[0], fp.0[1]])) / 65536
}

/// The records sweep's state for identities with push registrations here
/// and no session.
#[derive(Default)]
struct Offline {
    /// What was last found against each, and when it is next refreshed.
    found: HashMap<Fingerprint, (Instant, hxd_core::Published)>,
    /// The same of each identity with a session here, and of one that
    /// has left and is not yet seen away, for a read of its lists that is
    /// not whole.
    live: HashMap<Fingerprint, hxd_core::Published>,
    /// Every identity with push registrations, as the store last said.
    pushing: HashSet<Fingerprint>,
}

struct DeviceRecord {
    cert: Vec<u8>,
    identity: PublicKey,
    expires: u64,
    /// What the device last declared at `/identity/auth` about the hop
    /// behind it. The key-on-file upgrade makes no declaration of its
    /// own, so this is what it inherits: without it, a tunnel that said
    /// `cleartext` came back through its certificate marked encrypted.
    downstream: Downstream,
    /// When this record was last written, for eviction order.
    seen: Instant,
}

struct CardRecord {
    updated: u64,
    /// The pre-committed successor, once seen. Immutable for the life of
    /// the identity (threat model: it is the anchor an attacker holding
    /// the key can't move). Mirrored to `anchors` so it survives a
    /// restart — a commitment only this process remembers is exactly
    /// "make the caches forget".
    successor: Option<[u8; 32]>,
    bytes: Vec<u8>,
    seen: Instant,
}

struct Tables {
    /// Keyed by SHA-256 of the challenge, as tokens are: §13 says every
    /// nonce this layer holds is stored hashed, and a nonce is cheap to
    /// hash.
    challenges: HashMap<[u8; 32], Instant>,
    /// Keyed by SHA-256 of the token, as session tokens are.
    tokens: HashMap<[u8; 32], (TransportIdentity, Instant)>,
    devices: HashMap<PublicKey, DeviceRecord>,
    cards: HashMap<Fingerprint, CardRecord>,
    /// Inserts since the last expiry sweep of `challenges`, and when
    /// that sweep last ran.
    since_sweep: usize,
    swept: Instant,
    /// When accounts were created by `new_accounts = create`, newest
    /// last; trimmed to the last hour.
    created: Vec<Instant>,
    /// When a `v = 1` login was last warned about.
    v1_warned: Option<Instant>,
}

/// What [`IdentityState::standing`] found of an identity.
struct Standing {
    fingerprint: Fingerprint,
    /// The accepted attestation's handle, and its age.
    handle: Option<String>,
    age: u64,
    /// Attested, and long enough ago.
    attested: bool,
    now: u64,
}

/// What association work `admit` is allowed to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Assoc {
    /// A fresh `/identity/auth`: may link and may create.
    Write,
    /// Re-admitting a device already on file (§5.3, the "connection is
    /// the credential" path). Existing links are honoured; nothing is
    /// written, so an upgrade can't repeat the side effects of the auth
    /// that first recorded the device.
    ReadOnly,
}

/// See the module docs.
pub struct IdentityState {
    key: ServerKey,
    cfg: IdentityConfig,
    auth: Arc<dyn AuthBackend>,
    /// The domain, for the obligations a link carries with it —
    /// `docs/private-messages.md` §4. Every write of a link has to tell
    /// the inbox, or the account's mail is stranded the moment it gains
    /// an identity; going through `Core` rather than the store is what
    /// keeps that call on the right side of the locking discipline.
    core: Arc<hxd_core::Core>,
    /// The core's, read for every time this state keeps or checks.
    clock: hxd_core::clock::Clock,
    /// Where first sightings are kept: the core's record cache, durable
    /// with a store.
    seen: Arc<dyn hxd_core::identity_records::RecordCache>,
    tables: Mutex<Tables>,
    /// Persisted successor commitments (§3.4), by fingerprint. `None`
    /// when the operator configured no path, in which case anchoring is
    /// per-process and `docs/hotline-ng-identity.md` §12 says so.
    anchors: Option<AnchorBook>,
    /// This server's registrar, when it is one. The commitments it holds
    /// bind a card shown here as the anchors do (§3.4): its `PUT` path
    /// checks them, and admission must too, or `auth` with the card is a
    /// way around the check.
    registrar: Option<Arc<hxd_registrar::Registrar>>,
    /// The registrars this server trusts, their keys and their records.
    registrars: Option<Arc<crate::registrars::Registrars>>,
    handovers: Mutex<Arc<Handovers>>,
    /// What the records sweep found against identities away, installed
    /// with every sweep's list until it is refreshed.
    offline: Mutex<Offline>,
}

/// What the server commits to and has handed over
/// (`docs/server-key-handover.md` §2, §4).
#[derive(Debug, Clone, Default)]
pub struct Handovers {
    /// The commitment every challenge carries.
    pub next: Option<[u8; 32]>,
    /// The handovers served in discovery, oldest first, each as signed.
    pub chain: Vec<Vec<u8>>,
}

/// Whether `h` is what a server under `key` may serve at `now`: a chain a
/// first-pinning client takes whole (§5.1), which is only so when it ends
/// at `key` and at the commitment the challenges carry.
pub fn check_handovers(key: &PublicKey, h: &Handovers, now: u64) -> Result<(), String> {
    use hl_identity::handover::{self, Handover, MAX_CHAIN};
    if h.chain.len() > MAX_CHAIN {
        return Err(format!("more than {MAX_CHAIN} handovers"));
    }
    let Some(last) = h.chain.last() else {
        return Ok(());
    };
    let last = Handover::parse(last).map_err(|e| format!("the last handover: {e}"))?;
    if &last.new != key {
        return Err(format!(
            "the last handover is to {}, not to the server key {}",
            b64(&last.new),
            b64(key)
        ));
    }
    if last.next != h.next {
        return Err("the last handover commits to another successor than the server does".into());
    }
    // Of a challenge, a client's chain check reads the key and `next`.
    let challenge = hl_identity::ServerChallenge {
        challenge: [0; 32],
        server_key: *key,
        host: String::new(),
        expires: 0,
        next: h.next,
    };
    if handover::pin(&h.chain, &challenge, now).len() != h.chain.len() {
        return Err(
            "the handovers do not form a chain: each must verify, be from the \
             one before's new key to the key it committed to, later than it, and to \
             a key not seen before"
                .into(),
        );
    }
    Ok(())
}

/// What the lists held say of `card`'s identity, and whether one of the
/// registrars that attested it has none current. Reads the store: called
/// off the reactor.
fn records_of(
    registrars: &crate::registrars::Registrars,
    card: &hl_identity::Card,
    now: u64,
) -> crate::registrars::Lookup {
    // Only an attestation under a key its registrar publishes was
    // fetched for, so only its registrar can be stale.
    let hosts: Vec<String> = card
        .attestations
        .iter()
        .filter(|a| {
            registrars
                .keys(&a.registrar, &a.identity, now)
                .contains(&a.registrar_key)
        })
        .map(|a| a.registrar.clone())
        .collect();
    registrars.lookup(&card.identity, &hosts, now)
}

/// `cert` as the core's lists judge it.
fn cert_ref(cert: &hl_identity::DeviceCert) -> hxd_core::CertRef {
    hxd_core::CertRef {
        identity: Fingerprint::of(&cert.identity).0,
        device: Fingerprint::of(&cert.device).0,
        epoch: cert.epoch,
    }
}

/// What the lists say of a certificate besides its floor, which is said
/// in the floor's place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Nothing,
    /// A rotation away from its identity, which `apply_records` decides.
    Rotated,
    /// A revocation of its identity or its device.
    Revoked,
}

/// The highest device epoch in `found` (`identity-registrar.md` §7.3),
/// and what else in it names `cert` outright.
fn floor_of(found: &crate::registrars::Lookup, cert: &hl_identity::DeviceCert) -> (u64, Named) {
    found
        .records
        .iter()
        .fold((0, Named::Nothing), |(floor, named), r| match r {
            Record::DeviceEpoch(e) => (floor.max(e.epoch), named),
            Record::RevokeIdentity(_) => (floor, Named::Revoked),
            Record::RevokeDevice(d) if d.device == cert.device => (floor, Named::Revoked),
            Record::Rotate(r) if r.identity == cert.identity && named == Named::Nothing => {
                (floor, Named::Rotated)
            }
            _ => (floor, named),
        })
}

/// What `list` says of `fp` alone.
fn published_of(list: &hxd_core::Published, fp: &Fingerprint) -> hxd_core::Published {
    // Destructured, so a field added is one to say how to cut.
    let hxd_core::Published {
        identities,
        devices,
        covered,
        unrevoked,
        floors,
    } = list;
    let of = |i: &[u8; 32]| *i == fp.0;
    hxd_core::Published {
        identities: identities.iter().copied().filter(of).collect(),
        devices: devices.iter().copied().filter(|(i, _)| of(i)).collect(),
        covered: covered.iter().copied().filter(of).collect(),
        unrevoked: unrevoked.iter().copied().filter(of).collect(),
        floors: floors
            .iter()
            .map(|(i, f)| (*i, *f))
            .filter(|(i, _)| of(i))
            .collect(),
    }
}

/// What `list` says of `fp`, and if it did not read `fp`'s lists whole,
/// what `before` refused too: a list read in part says nothing of what
/// it left out, and lifts nothing either.
fn slice_of(
    list: &hxd_core::Published,
    fp: &Fingerprint,
    before: Option<&hxd_core::Published>,
) -> hxd_core::Published {
    let mut part = published_of(list, fp);
    if let Some(before) = before.filter(|_| !part.covered.contains(&fp.0)) {
        part.merge(before);
        part.covered.clear();
    }
    part
}

/// Credentials a client may add to `/identity/auth` (§5.4) to verify a
/// classic account and link it in the same step.
///
/// `Debug` is hand-written: this rides in `AuthRequest`, which is a
/// parameter of every admission path, so a derived one puts a
/// plaintext-equivalent password one `{:?}` away from a log line.
#[derive(Clone, Copy)]
pub struct ClassicLogin<'a> {
    pub login: &'a str,
    pub password: &'a [u8],
}

impl std::fmt::Debug for ClassicLogin<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassicLogin")
            .field("login", &self.login)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// What a client asks for at `/identity/auth` beyond proving its key.
#[derive(Debug, Clone, Copy)]
pub struct AuthRequest<'a> {
    /// §5.4: classic credentials, to verify and link in the same step.
    pub classic: Option<ClassicLogin<'a>>,
    /// §5.2: what the client says about the hop behind it.
    pub downstream: Downstream,
    /// §8.2: may the server create an account for a never-seen identity
    /// under `new_accounts = create`? A client that means to link an
    /// existing classic account sends `false` — otherwise the first auth
    /// creates one, and `/identity/link` then answers `already_linked`
    /// forever, which made linking an existing account impossible on
    /// such a server.
    pub create: bool,
    /// §5.1: a rotation record naming this identity as the successor.
    pub rotation: Option<&'a [u8]>,
}

impl Default for AuthRequest<'_> {
    fn default() -> Self {
        AuthRequest {
            classic: None,
            downstream: Downstream::Local,
            create: true,
            rotation: None,
        }
    }
}

/// What a client declares about the hop *behind* it (§5.2 `downstream`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Downstream {
    /// The client is the endpoint, or forwards only over loopback.
    #[default]
    Local,
    /// The client forwards over a cleartext network hop.
    Cleartext,
}

#[cfg(test)]
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("OS CSPRNG unavailable");
    b
}

fn hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

/// The port `host[:port]` names, before `canonical_host` drops 80 and
/// 443, or `None` where it names none.
pub fn host_port(host: &str) -> Option<u16> {
    host.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

impl IdentityState {
    pub fn new(
        key: ServerKey,
        cfg: IdentityConfig,
        auth: Arc<dyn AuthBackend>,
        core: Arc<hxd_core::Core>,
    ) -> Self {
        let anchors = cfg.anchors.clone().map(|at| match at {
            AnchorsIn::File(path) => AnchorBook::File(Anchors::load(path)),
            AnchorsIn::Store => {
                let accounts = core.accounts().expect("a core serving its accounts");
                AnchorBook::Store(accounts, core.clone())
            }
        });
        for from in anchors.iter().flat_map(AnchorBook::rotated_from) {
            core.refuse_rotated(from.0);
        }
        let clock = core.clock().clone();
        let seen = core
            .record_cache()
            .unwrap_or_else(|| Arc::new(hxd_core::identity_records::MemoryRecordCache::default()));
        let state = IdentityState {
            key,
            cfg,
            auth,
            core,
            clock: clock.clone(),
            seen,
            tables: Mutex::new(Tables {
                challenges: HashMap::new(),
                tokens: HashMap::new(),
                devices: HashMap::new(),
                cards: HashMap::new(),
                since_sweep: 0,
                swept: clock.now(),
                created: Vec::new(),
                v1_warned: None,
            }),
            anchors,
            registrar: None,
            registrars: None,
            handovers: Mutex::default(),
            offline: Mutex::default(),
        };
        state.finish_rotations(None, true);
        state
    }

    /// Hold cards to `registrar`'s commitments as well as the anchors'.
    pub fn with_registrar(mut self, registrar: Option<Arc<hxd_registrar::Registrar>>) -> Self {
        self.registrar = registrar;
        self
    }

    pub fn with_registrars(mut self, registrars: Arc<crate::registrars::Registrars>) -> Self {
        self.registrars = Some(registrars);
        self
    }

    pub fn clock(&self) -> &hxd_core::clock::Clock {
        &self.clock
    }

    pub fn registrars(&self) -> Option<&Arc<crate::registrars::Registrars>> {
        self.registrars.as_ref()
    }

    pub fn config(&self) -> &IdentityConfig {
        &self.cfg
    }

    pub fn server_key(&self) -> PublicKey {
        self.key.public()
    }

    pub fn handovers(&self) -> Arc<Handovers> {
        self.handovers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Serve `h` from now on, if [`check_handovers`] passes it; otherwise
    /// what was served stays.
    pub fn set_handovers(&self, h: Handovers) -> Result<(), String> {
        check_handovers(&self.key.public(), &h, self.clock.unix())?;
        *self.handovers.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(h);
        Ok(())
    }

    /// `POST /identity/challenge`. Expired challenges are swept here so a
    /// client that never follows up costs 32 bytes for a minute, not
    /// forever — but every `SWEEP_EVERY` calls, not every call: the whole
    /// map was being walked per request by anyone who could reach the
    /// endpoint, which needs no verification at all.
    pub fn issue_challenge(&self) -> Option<[u8; 32]> {
        let ch = random32();
        let now = self.clock.now();
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        t.since_sweep += 1;
        // Two triggers. The first is the ordinary one, every
        // `SWEEP_EVERY` inserts — including at a full table, so the walk
        // there is one request in 256, not every one, which is what it
        // used to be when the second trigger read "the table is full".
        // The second adds a sweep for a full table whose counter hasn't
        // come round yet, at most once a second: often enough to notice
        // the minute-long TTL expiring, and cheap enough that a caller
        // who found the table full can retry.
        let full = t.challenges.len() >= MAX_CHALLENGES;
        if t.since_sweep >= SWEEP_EVERY
            || (full && now.duration_since(t.swept) >= Duration::from_secs(1))
        {
            t.since_sweep = 0;
            t.swept = now;
            t.challenges
                .retain(|_, issued| now.duration_since(*issued) < TTL);
        }
        if t.challenges.len() >= MAX_CHALLENGES {
            // Every outstanding challenge is live and the table is full:
            // shed rather than grow. The client can retry in a minute.
            return None;
        }
        t.challenges.insert(hash(&ch), now);
        Some(ch)
    }

    /// Whether `host`, a request's `Host`, is one of the names this
    /// server was configured with.
    pub fn answers_as(&self, host: Option<&str>) -> bool {
        host.and_then(hl_identity::proof::canonical_host)
            .is_some_and(|h| self.cfg.hosts.contains(&h))
    }

    /// The server key's signature over a challenge issued to a request
    /// sent with `host` (§6.2), or `None` for a host this server does not
    /// answer as — which a `v = 2` client then refuses to sign for.
    pub fn sign_challenge(&self, challenge: &[u8; 32], host: Option<&str>) -> Option<Vec<u8>> {
        let host = host.filter(|h| self.answers_as(Some(h)))?;
        let expires = self.clock.unix() + TTL.as_secs();
        let next = self.handovers().next;
        hl_identity::ServerChallenge::sign(&self.key, challenge, host, expires, next.as_ref()).ok()
    }

    /// Get Device Challenge (`docs/proposals/portable-friends.md` §3):
    /// `challenge` signed for `host`, under the TRTP domain, when it is one
    /// of `classic_hosts` on `port`, the listener the request arrived on,
    /// so that a challenge for the TLS port is never signed on the plain
    /// one. The port is read from `host` as the client sent it
    /// ([`host_port`]), since `canonical_host` leaves off 80 and 443.
    pub fn sign_trtp_challenge(
        &self,
        challenge: &[u8; 32],
        host: &str,
        port: u16,
    ) -> Option<Vec<u8>> {
        let sent = host_port(host).filter(|p| *p == port)?;
        let host = hl_identity::proof::canonical_host(host)
            .filter(|h| self.cfg.classic_hosts.contains(&(h.clone(), sent)))?;
        let expires = self.clock.unix() + TTL.as_secs();
        let next = self.handovers().next;
        hl_identity::ServerChallenge::sign_trtp(&self.key, challenge, &host, expires, next.as_ref())
            .ok()
    }

    /// Prove Device's checks (`docs/proposals/portable-friends.md` §3):
    /// §6.2's on the proof, against the `challenge` the session holds and
    /// the `host` it was given for, on the connection whose exporter is
    /// `exporter`, and then the certificate's and the card's as the ng
    /// port checks them — `card`, or the one held here for the
    /// certificate's identity.
    pub fn verify_device_proof(
        &self,
        card: Option<&[u8]>,
        cert: &[u8],
        proof: &[u8],
        challenge: &[u8; 32],
        host: &str,
        exporter: Option<&[u8; 32]>,
    ) -> Result<Verified, AuthRefused> {
        if cert.len() > hl_identity::cert::MAX_BYTES {
            return Err(AuthRefused::BadCert);
        }
        let now = self.clock.unix();
        let skew = self.cfg.clock_skew;
        let p = hl_identity::DeviceProof::parse(proof).map_err(|_| AuthRefused::BadProof)?;
        p.check(challenge, &self.key.public(), host, exporter, now, skew)
            .map_err(|e| match e {
                hl_identity::Error::ClockSkew => AuthRefused::ClockSkew,
                e => classify(&e, 0),
            })?;
        let card = match card {
            Some(card) => card.to_vec(),
            None => {
                let cert =
                    hl_identity::DeviceCert::parse(cert).map_err(|_| AuthRefused::BadCert)?;
                self.card(&Fingerprint::of(&cert.identity))
                    .ok_or(AuthRefused::BadCard)?
                    .1
            }
        };
        let (c, dc) = hl_identity::verify_presented(&card, cert, &p.device, now, skew)
            .map_err(|e| classify(&e, card.len()))?;
        Ok(Verified {
            card: c,
            cert: dc,
            card_bytes: card,
            cert_bytes: cert.to_vec(),
        })
    }

    /// Admit a device [`Self::verify_device_proof`] verified to the
    /// classic session of the account `login`: steps 4 to 6 as for an ng
    /// login, and then the identity must be the one the account links
    /// now, on an account that allows identity login. One that links
    /// none is linked by a proof that showed its card (`card_shown`), as
    /// §8.2 "at auth" links one: from a certificate that may `manage`, on
    /// an `encrypted` session, to an identity linked to no other account.
    pub fn admit_device(
        &self,
        v: Verified,
        (uid, login): (Uid, &str),
        card_shown: bool,
        encrypted: bool,
    ) -> Result<TransportIdentity, AuthRefused> {
        let Standing {
            fingerprint,
            handle,
            age,
            ..
        } = self.standing(&v.card, &v.cert, None, Assoc::Write)?;
        let account = self.auth.lookup(login).map_err(|e| {
            tracing::warn!("account lookup failed: {e}");
            AuthRefused::Backend
        })?;
        let account = match account.identity.fingerprint {
            Some(f) if f == fingerprint.0 => account,
            Some(_) => return Err(AuthRefused::NotLinked),
            None if !card_shown => return Err(AuthRefused::NotLinked),
            // Logging in as guest names no account to link.
            None if account.login == "guest" => return Err(AuthRefused::GuestLink),
            None if !v.cert.allows(caps::MANAGE) => return Err(AuthRefused::NoManage),
            // Someone riding a plain session could link the account to an
            // identity of their own.
            None if !encrypted => return Err(AuthRefused::Denied),
            // Refused below once linked, so the link is never written.
            None if !account.identity.identity_login => return Err(AuthRefused::Denied),
            None => {
                if self
                    .core
                    .person_banned(Some(&account.login), None, None)
                    .is_some()
                {
                    return Err(AuthRefused::Banned);
                }
                match self.link_exclusive(
                    &account.login,
                    &fingerprint,
                    &cert_ref(&v.cert),
                    Some(uid),
                )? {
                    LinkOutcome::Linked(a) => {
                        info!(login = %a.login, fingerprint = %fingerprint.short(), "identity linked by device proof");
                        a
                    }
                    LinkOutcome::Already(a) => a,
                    LinkOutcome::Taken(_) => return Err(AuthRefused::AlreadyLinked),
                    LinkOutcome::Refused(_) => return Err(AuthRefused::Denied),
                }
            }
        };
        if !account.identity.identity_login {
            return Err(AuthRefused::Denied);
        }
        let ident = TransportIdentity {
            identity: v.card.identity,
            device: v.cert.device,
            fingerprint,
            handle,
            age,
            outcome: Outcome::Linked,
            device_caps: v.cert.caps,
            device_expires: v.cert.expires,
            device_epoch: v.cert.epoch,
            device_cert: v.cert_bytes,
            device_enc: v.cert.device_enc,
            account: Some(account.login),
            downstream_cleartext: false,
            quiet_until: None,
        };
        self.keep(&ident, None, &v.card, v.card_bytes, Downstream::Local);
        Ok(ident)
    }

    /// `POST /identity/auth`, challenge binding: the spec's step list
    /// (§5.2) with steps 4 and 6's revocation half stubbed. Consumes the
    /// challenge whether or not verification succeeds — a failed attempt
    /// doesn't get to retry against the same nonce. `host` is the
    /// request's `Host`, as for [`Self::verify_proof`].
    pub fn auth_with_proof(
        &self,
        card: &[u8],
        cert: &[u8],
        proof: &[u8],
        host: Option<&str>,
        req: AuthRequest<'_>,
    ) -> Result<(String, TransportIdentity), AuthRefused> {
        self.admit_verified(self.verify_proof(card, cert, proof, host)?, req)
    }

    /// Steps 1–3 of the proof binding (§5.2): the challenge spent, and the
    /// certificate, card and proof verified. `host` is the request's
    /// `Host`, which a `v = 2` proof must name.
    pub fn verify_proof(
        &self,
        card: &[u8],
        cert: &[u8],
        proof: &[u8],
        host: Option<&str>,
    ) -> Result<Verified, AuthRefused> {
        // Peek at the challenge inside the proof so we can consume it
        // before doing any signature work; a bad proof still burns it.
        let (challenge, v1) = match hl_identity::LoginProof::parse(proof) {
            Ok(p) => (p.challenge, p.host.is_none()),
            Err(_) => return Err(AuthRefused::BadProof),
        };
        {
            let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            match t.challenges.remove(&hash(&challenge)) {
                Some(issued) if self.clock.since(issued) < TTL => {}
                _ => return Err(AuthRefused::UnknownChallenge),
            }
        }
        if v1 && !self.cfg.login_proof_v1 {
            return Err(AuthRefused::UnsupportedProof);
        }
        if !v1 && !self.answers_as(host) {
            return Err(AuthRefused::WrongHost);
        }
        let ctx = LoginContext {
            challenge: &challenge,
            server_key: &self.key.public(),
            host,
            now: self.clock.unix(),
            skew: self.cfg.clock_skew,
        };
        // The certificate's own limit, checked before anything is
        // parsed: `TooLarge` from inside `verify_login` cannot say which
        // object it was about, and answering `card_too_large` for a
        // certificate sends a client to look at the wrong one.
        if cert.len() > hl_identity::cert::MAX_BYTES {
            return Err(AuthRefused::BadCert);
        }
        let v = hl_identity::verify_login(card, cert, proof, ctx).map_err(|e| {
            debug!("identity auth refused: {e}");
            classify(&e, card.len())
        })?;
        if v1 {
            self.warn_v1(&v.fingerprint());
        }
        Ok(Verified {
            card: v.card,
            cert: v.cert,
            card_bytes: card.to_vec(),
            cert_bytes: cert.to_vec(),
        })
    }

    /// A `v = 1` login is one a relaying server could have made, so the
    /// operator hears of them, once a minute at most, until clients have
    /// moved on and `login_proof_v1` can be turned off.
    fn warn_v1(&self, fingerprint: &Fingerprint) {
        let now = self.clock.now();
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        if t.v1_warned
            .is_some_and(|at| now.duration_since(at) < Duration::from_secs(60))
        {
            return;
        }
        t.v1_warned = Some(now);
        drop(t);
        tracing::warn!(
            fingerprint = %fingerprint.short(),
            "accepted a v1 login proof, which a relaying server can forward \
             (hotline-ng-auth.md §6.2); turning [identity] login_proof_v1 off refuses them"
        );
    }

    /// Admit a login [`Self::verify_proof`] or [`Self::verify_presented`]
    /// verified: steps 4 onward. Between the two, the caller fetches what
    /// the registrars publish against the identity, so that only a login
    /// that proved its key can send this server to a registrar.
    pub fn admit_verified(
        &self,
        v: Verified,
        req: AuthRequest<'_>,
    ) -> Result<(String, TransportIdentity), AuthRefused> {
        self.admit(
            v.card,
            v.cert,
            v.cert_bytes,
            v.card_bytes,
            req,
            Assoc::Write,
        )
    }

    /// `POST /identity/auth`, mTLS binding (§5.3): `device` is the key the
    /// reverse proxy vouched for.
    pub fn auth_presented(
        &self,
        card: &[u8],
        cert: &[u8],
        device: &PublicKey,
        req: AuthRequest<'_>,
    ) -> Result<(String, TransportIdentity), AuthRefused> {
        self.admit_verified(self.verify_presented(card, cert, device)?, req)
    }

    /// Steps 1–3 of the mTLS binding (§5.3).
    pub fn verify_presented(
        &self,
        card: &[u8],
        cert: &[u8],
        device: &PublicKey,
    ) -> Result<Verified, AuthRefused> {
        if cert.len() > hl_identity::cert::MAX_BYTES {
            return Err(AuthRefused::BadCert);
        }
        let (c, dc) = hl_identity::verify_presented(
            card,
            cert,
            device,
            self.clock.unix(),
            self.cfg.clock_skew,
        )
        .map_err(|e| classify(&e, card.len()))?;
        Ok(Verified {
            card: c,
            cert: dc,
            card_bytes: card.to_vec(),
            cert_bytes: cert.to_vec(),
        })
    }

    /// Steps 5–6, account association (§8.1–§8.2), and the token issue,
    /// shared by both bindings.
    fn admit(
        &self,
        card: hl_identity::Card,
        cert: hl_identity::DeviceCert,
        cert_bytes: Vec<u8>,
        card_bytes: Vec<u8>,
        req: AuthRequest<'_>,
        assoc: Assoc,
    ) -> Result<(String, TransportIdentity), AuthRefused> {
        let classic_offered = req.classic.is_some();
        let Standing {
            fingerprint,
            handle,
            age,
            attested,
            now,
        } = self.standing(&card, &cert, req.rotation, assoc)?;

        // §8.2 "at auth": classic credentials, verified as for a normal
        // login, then linked if the account allows it.
        let mut linked: Option<Account> = None;
        let mut pending = false;
        if let Some(c) = req.classic {
            let account = match self.auth.authenticate(c.login, Proof::Plain(c.password)) {
                Ok(a) => a,
                Err(AuthError::NoSuchAccount | AuthError::BadProof) => {
                    return Err(AuthRefused::LoginFailed)
                }
                Err(AuthError::Busy) => return Err(AuthRefused::Busy),
                Err(AuthError::Backend(e)) => {
                    tracing::warn!("auth backend failure: {e}");
                    return Err(AuthRefused::Backend);
                }
            };
            if account.login == "guest" {
                // Logging in as guest names no account to link.
            } else if assoc == Assoc::Write
                && self
                    .core
                    .person_banned(Some(&account.login), None, None)
                    .is_some()
            {
                // A banned account gains no identity: the link would
                // outlive the ban as a second way in. Its password
                // verified, so saying why tells nobody anything new.
                return Err(AuthRefused::Banned);
            } else if account.identity.fingerprint == Some(fingerprint.0) {
                linked = Some(account);
            } else if assoc == Assoc::ReadOnly {
                // Re-admitting a device on file never writes a link.
                pending = true;
            } else if !cert.allows(caps::MANAGE) {
                // §8.2: writing a link is account management, and this
                // is one of the three ways to write one. It used to be
                // the way around `no_manage` on `/identity/link`.
                debug!("link at auth refused: the device certificate lacks manage");
                return Err(AuthRefused::NoManage);
            } else {
                // A link its account refuses identity login by is refused
                // below once written, so where one would be written it is
                // refused first.
                let writes = account.identity.fingerprint.is_none()
                    && account.has_password
                    && account.identity.allow_self_link;
                if writes
                    && !account.identity.identity_login
                    && self.find_linked(&fingerprint)?.is_none()
                {
                    debug!(login = %account.login, "link at auth refused: identity_login is off");
                    return Err(AuthRefused::Denied);
                }
                // One call: the backend reads, decides and writes under
                // its own lock, so two concurrent auths by this identity
                // can't both conclude "not linked yet".
                match self.link_exclusive(&account.login, &fingerprint, &cert_ref(&cert), None)? {
                    LinkOutcome::Linked(a) => {
                        info!(login = %a.login, fingerprint = %fingerprint.short(), "identity linked at auth");
                        linked = Some(a);
                    }
                    LinkOutcome::Already(a) => linked = Some(a),
                    LinkOutcome::Taken(other) => {
                        debug!(login = %other.login, "identity already links another account");
                        return Err(AuthRefused::AlreadyLinked);
                    }
                    LinkOutcome::Refused(_) => pending = true,
                }
            }
        }

        // §8.1: an existing link, else the new_accounts policy.
        if linked.is_none() {
            linked = self.find_linked(&fingerprint)?;
        }
        let (outcome, account) = match linked {
            Some(a) if a.identity.identity_login => (Outcome::Linked, Some(a.login)),
            Some(a) => {
                debug!(login = %a.login, "identity_login is off for the linked account");
                return Err(AuthRefused::Denied);
            }
            // §8.1: `deny` is decided before any of the guest fallbacks,
            // because it has to hold on every path that admits — the
            // unattested one, the pending-link one, and re-admission of
            // a device already on file. A device cached while its
            // account was linked used to be let in as a guest on every
            // upgrade after the operator removed the link, for the life
            // of its certificate, which left `deny` no way to lock
            // anyone out. `classic_pending_link` was the same hole with
            // a password on it: a `manage` device that could verify an
            // account but not link it (no self-linking, or a
            // password-less file) got a token, upgraded, and landed as
            // an identity-tagged guest — which is the one thing §8.1
            // says `deny` never gives.
            None if self.cfg.new_accounts == NewAccounts::Deny => return Err(AuthRefused::Denied),
            // The classic credentials verified against a real account;
            // the link is the only thing that didn't happen, and the
            // operator is who resolves it (§8.2).
            None if pending => (Outcome::ClassicPendingLink, None),
            None if !attested && self.cfg.unattested == Unattested::Guest => {
                (Outcome::UnattestedGuest, None)
            }
            None if assoc == Assoc::ReadOnly => (Outcome::Guest, None),
            None => match self.cfg.new_accounts {
                // Refused above, ahead of the fallbacks.
                NewAccounts::Deny => return Err(AuthRefused::Denied),
                NewAccounts::Guest => (Outcome::Guest, None),
                // §8.2: `create` used to make `/identity/link`
                // unreachable — the first token-only auth created an
                // account, and `link` then answered `already_linked`
                // forever. A client that means to link an existing
                // account says so, and gets a guest session to do it from.
                NewAccounts::Create if classic_offered || !req.create => (Outcome::Guest, None),
                NewAccounts::Create => {
                    if !self.creation_allowed() {
                        tracing::warn!(
                            fingerprint = %fingerprint.short(),
                            "account-creation rate limit reached; admitting as a guest"
                        );
                        (Outcome::Guest, None)
                    } else {
                        let proposed = match &handle {
                            Some(h) => h.split('@').next().unwrap_or("").to_owned(),
                            None => format!("id-{}", fingerprint.short()),
                        };
                        let access = match self.cfg.default_access {
                            Some(a) => a,
                            None => self
                                .auth
                                .lookup("")
                                .map(|g| g.access)
                                .unwrap_or_else(|_| AccessBits::empty()),
                        };
                        let fp = &fingerprint.0;
                        let (created, is_new) = self
                            .core
                            .account_create_linked(&proposed, &card.name, fp, access)
                            .map_err(|e| {
                                tracing::warn!("account creation failed: {e}");
                                AuthRefused::Backend
                            })?;
                        if is_new {
                            // Charged here rather than before the call:
                            // an identity that already had an account
                            // isn't creating one, and a failed create
                            // shouldn't cost the next caller its slot.
                            self.charge_creation();
                            info!(login = %created.login, fingerprint = %fingerprint.short(), "account created for identity");
                        }
                        (
                            if is_new {
                                Outcome::Created
                            } else {
                                Outcome::Linked
                            },
                            Some(created.login),
                        )
                    }
                }
            },
        };

        // §7.3: a key nobody here answers for, with no accepted
        // attestation and no account, waits `newcomer_delay` from when it
        // was first seen before it may chat, message or post. Counted
        // from the first sighting, so reconnecting does not reset it.
        let quiet_until = (self.cfg.newcomer_delay > 0 && handle.is_none() && account.is_none())
            .then(|| {
                let first = self
                    .seen
                    .first_seen(&fingerprint.0, now)
                    .unwrap_or_else(|e| {
                        tracing::warn!("first sightings: {}", e.0);
                        now
                    });
                first.saturating_add(self.cfg.newcomer_delay)
            })
            .filter(|until| *until > now);

        let ident = TransportIdentity {
            identity: card.identity,
            device: cert.device,
            fingerprint,
            handle,
            age,
            outcome,
            device_caps: cert.caps,
            device_expires: cert.expires,
            device_epoch: cert.epoch,
            device_cert: cert_bytes,
            device_enc: cert.device_enc,
            account,
            downstream_cleartext: req.downstream == Downstream::Cleartext,
            quiet_until,
        };

        // A token only for a fresh `/identity/auth`. Re-admitting a device
        // on file hands its identity straight to the upgrade that asked,
        // and a token minted there would sit unread in the table for a
        // minute per upgrade.
        let token = (assoc == Assoc::Write).then(random32);
        self.keep(&ident, token.as_ref(), &card, card_bytes, req.downstream);
        Ok((token.as_ref().map(|t| b64(t)).unwrap_or_default(), ident))
    }

    /// What an admission leaves behind: the token, when there is one, the
    /// device and the card, and the card's commitment.
    fn keep(
        &self,
        ident: &TransportIdentity,
        token: Option<&[u8; 32]>,
        card: &hl_identity::Card,
        card_bytes: Vec<u8>,
        downstream: Downstream,
    ) {
        let inst = self.clock.now();
        {
            let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(token) = token {
                remember_token(&mut t.tokens, hash(token), ident.clone(), inst, MAX_TOKENS);
            }
            remember_device(
                &mut t.devices,
                ident.device,
                DeviceRecord {
                    cert: ident.device_cert.clone(),
                    identity: ident.identity,
                    expires: ident.device_expires,
                    downstream,
                    seen: inst,
                },
                self.clock.unix(),
            );
            remember_card(&mut t.cards, ident.fingerprint, card, card_bytes, inst);
        }
        // Anchor a first commitment outside the table lock — it writes a
        // file. A changed one was refused by `standing`.
        //
        // Only for an identity with standing here: an account (linked or
        // just created) or an attestation this server accepted. §13 says
        // every table an unauthenticated caller can grow is bounded, and
        // with `unattested = guest` a durable line per fresh key is not
        // that. What the commitment protects is an identity people on
        // this server have a relationship with; a key nobody knows has
        // nothing to protect yet, and anchors on its first login here.
        if let Some(s) = card.successor {
            self.anchor(ident, s);
        }
    }

    /// Steps 4 to 6 (§5.2), as far as they are about the identity rather
    /// than an account: revocation, the registrars' records, attestations,
    /// the card's commitments, bans and the admission policy. `assoc`
    /// says whether what follows writes, and so whether bans are read
    /// here.
    fn standing(
        &self,
        card: &hl_identity::Card,
        cert: &hl_identity::DeviceCert,
        rotation: Option<&[u8]>,
        assoc: Assoc,
    ) -> Result<Standing, AuthRefused> {
        let fingerprint = Fingerprint::of(&card.identity);

        // Step 4, revocation: the operator's own list, consulted first and
        // needing no registrar (`identity-registrar.md`). A revoked
        // device's cached certificate goes with it, so the mTLS
        // path cannot re-admit it from the cache. The registrar's
        // published records, when there is a registrar to fetch them
        // from, are consulted here too.
        // A key rotated away from is told where it went, which
        // `key_refusal` would not say.
        if let Some(successor) = self.rotated_to(&fingerprint) {
            debug!(fingerprint = %fingerprint.short(), successor = %successor.short(), "identity auth refused: rotated");
            return Err(AuthRefused::Rotated { successor });
        }
        if let Some(bytes) = rotation {
            self.rotation_shown(bytes, &fingerprint);
        }
        self.finish_rotations(Some(&fingerprint), false);
        let device = Fingerprint::of(&cert.device);
        // The floor, the higher of the one installed and the one the lists
        // just fetched publish, decided before any policy below. One the
        // lists raise is installed now, as the sweep would install it: the
        // sessions and tokens below it go before the sweep comes round,
        // whatever this device is told.
        let now = self.clock.unix();
        let found = self.registrars.as_ref().map(|r| records_of(r, card, now));
        let (listed, named) = found
            .as_ref()
            .map_or((0, Named::Nothing), |f| floor_of(f, cert));
        // With the floor kept here by fingerprint, which the lists held or
        // the card shown do not lower, a restart does not forget, and no
        // registrar need be trusted to read: one that cannot be read may
        // hold a floor, and refuses once the lists' floor is in force and
        // what else refuses has been told.
        let kept = self.kept_floor(&fingerprint);
        let listed = listed.max(*kept.as_ref().unwrap_or(&0));
        if let Some(ended) = self.core.raise_floor(fingerprint.0, listed) {
            for (uid, nick) in ended {
                info!(uid, nick = %nick, "session ended: below a floor fetched at auth");
            }
        }
        // Read after the raise, so a floor another admission raised
        // meanwhile counts too. A freeze, or a rotation with no anchors to
        // keep it, is refused too, but by the records below, which say
        // which it is.
        let installed = match self.core.key_refusal(&cert_ref(cert)) {
            Some(hxd_core::KeyRefusal::Revoked) => {
                debug!(
                    fingerprint = %fingerprint.short(),
                    device = %device.short(),
                    "identity auth refused: revoked here"
                );
                let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
                t.devices.remove(&cert.device);
                return Err(AuthRefused::Revoked);
            }
            Some(hxd_core::KeyRefusal::BelowFloor(floor)) => floor,
            Some(hxd_core::KeyRefusal::Unrevoked) | None => 0,
        };
        let floor = installed.max(listed);
        // A listed rotation is `apply_records`' to accept, which then
        // meets the floor; but the banned-registrar refusal below comes
        // first, and is told only after the floor.
        let banned = card
            .attestations
            .iter()
            .any(|a| self.cfg.banned_registrars.contains(&a.registrar));
        let refused = match named {
            Named::Revoked => Some(AuthRefused::Revoked),
            Named::Rotated if !banned => None,
            Named::Rotated | Named::Nothing => cert
                .check_floor(floor)
                .is_err()
                .then_some(AuthRefused::BelowFloor { floor }),
        };
        match refused {
            Some(AuthRefused::Revoked) => {
                info!(fingerprint = %fingerprint.short(), "identity auth refused: revoked at its registrar");
                let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
                t.devices.remove(&cert.device);
                return Err(AuthRefused::Revoked);
            }
            Some(refused) => {
                info!(fingerprint = %fingerprint.short(), floor, "identity auth refused: device certificate below its identity's floor");
                self.forget_below(cert, floor);
                return Err(refused);
            }
            None => {}
        }
        // Told after what is known refuses, so a revoked key is told so.
        if let Err(e) = kept {
            tracing::warn!(fingerprint = %fingerprint.short(), "identity auth refused: its device floor could not be read: {}", e.0);
            return Err(AuthRefused::Denied);
        }

        // A banned registrar refuses every identity that carries its
        // attestation, verified or not, and whatever else the card
        // carries: a card is its holder's own signature, so what is on it
        // its holder chose, and nobody can put it on another's. A
        // rotation listed for it, past the floor above, is answered
        // `denied` here too.
        if banned {
            info!(fingerprint = %fingerprint.short(), "identity auth refused: a banned registrar's attestation");
            return Err(AuthRefused::Denied);
        }

        // Step 4, continued: what the registrars that attested it publish.
        let attestations = self.apply_records(card, cert, found, floor)?;
        // A rotation landing on this key whose moves have not all landed
        // would leave it to be admitted without the predecessor's account,
        // and `new_accounts = create` to make it another one; it is
        // admitted once the moves land, which this admission has just
        // retried.
        if self.anchors.as_ref().is_some_and(|a| a.owes(&fingerprint)) {
            tracing::warn!(fingerprint = %fingerprint.short(), "identity auth refused: its rotation's moves have not all landed");
            return Err(AuthRefused::Backend);
        }

        // Step 5: attestations against the trusted registrars' keys.
        let (handle, age) = match &attestations {
            Some(atts) => self.accept_attestations(atts, now),
            None => (None, 0),
        };

        // A card that moves a committed successor is refused outright —
        // *first*, before any account is linked or created. Checking it
        // after the writes meant a refused auth could still leave a link
        // behind, which is the opposite of what the anchor is for.
        if successor_changed(self.committed_successor(&fingerprint), card) {
            debug!(fingerprint = %fingerprint.short(), "card changes a committed successor");
            return Err(AuthRefused::BadCard);
        }
        if let Some(reg) = &self.registrar {
            match reg.check_card(card) {
                Ok(()) => {}
                Err(
                    hxd_registrar::Refusal::SuccessorMismatch
                    | hxd_registrar::Refusal::RotationPending { .. },
                ) => {
                    debug!(
                        fingerprint = %fingerprint.short(),
                        "card changes the successor this server's registrar holds, or will"
                    );
                    return Err(AuthRefused::BadCard);
                }
                Err(e) => {
                    tracing::warn!("registrar could not check a card: {e}");
                    return Err(AuthRefused::Backend);
                }
            }
        }

        // A banned person is refused before anything below writes: an
        // account created for a banned identity, or a link to one, is a
        // way back in that the ban was meant to close. Re-admitting a
        // device on file writes nothing, and the login on the socket it
        // opens is refused with the ban's reason, so that is left to it.
        if assoc == Assoc::Write {
            // A ban's `*@host` is the registrar's, so it reads every
            // handle the card names, as `banned_registrars` does.
            let named = card.attestations.iter().map(|a| Some(a.full_handle()));
            let hit = std::iter::once(handle.clone()).chain(named).find_map(|h| {
                self.core
                    .person_banned(None, Some(&fingerprint.0), h.as_deref())
            });
            if let Some(hit) = hit {
                info!(fingerprint = %fingerprint.short(), ban = hit.id, "identity auth refused: banned");
                return Err(AuthRefused::Banned);
            }
        }

        // Step 6: policy.
        if !self.cfg.allow_list.is_empty() {
            let fp = fingerprint.to_string();
            let listed = self
                .cfg
                .allow_list
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&fp) || handle.as_deref() == Some(e.as_str()));
            if !listed {
                return Err(AuthRefused::Denied);
            }
        }
        let attested = handle.is_some() && age >= self.cfg.min_attestation_age;
        if !attested {
            match self.cfg.unattested {
                Unattested::Deny => return Err(AuthRefused::Denied),
                Unattested::Guest | Unattested::Allow => {}
            }
        }
        Ok(Standing {
            fingerprint,
            handle,
            age,
            attested,
            now,
        })
    }

    fn find_linked(&self, fp: &Fingerprint) -> Result<Option<Account>, AuthRefused> {
        Ok(self.find_linked_stamped(fp)?.map(|read| read.account))
    }

    fn find_linked_stamped(&self, fp: &Fingerprint) -> Result<Option<StampedAccount>, AuthRefused> {
        self.auth.find_by_fingerprint_stamped(&fp.0).map_err(|e| {
            tracing::warn!("fingerprint lookup failed: {e}");
            AuthRefused::Backend
        })
    }

    /// `login` linked to `fp`, its mail claimed with it, by the proof
    /// `proving` makes where a session's did.
    ///
    /// The key is asked again first, as close to the write as there is: a
    /// revocation or a floor installed since it was admitted links nothing.
    fn link_exclusive(
        &self,
        login: &str,
        fp: &Fingerprint,
        cert: &hxd_core::CertRef,
        proving: Option<Uid>,
    ) -> Result<LinkOutcome, AuthRefused> {
        match self.core.key_refusal(cert) {
            Some(hxd_core::KeyRefusal::Revoked) => return Err(AuthRefused::Revoked),
            Some(hxd_core::KeyRefusal::BelowFloor(floor)) => {
                return Err(AuthRefused::BelowFloor { floor })
            }
            Some(hxd_core::KeyRefusal::Unrevoked) => return Err(AuthRefused::Denied),
            None => {}
        }
        (self.core.account_link_proving(login, &fp.0, false, proving)).map_err(|e| {
            tracing::warn!("link write failed: {e}");
            AuthRefused::Backend
        })
    }

    /// §12 `max_new_accounts_per_hour`: `new_accounts = create` writes an
    /// account file per never-seen key, and with `unattested = guest`
    /// any fresh key qualifies. Past the ceiling, identities are still
    /// admitted — as guests — so a flood degrades the feature rather
    /// than the server.
    ///
    /// Check and charge are two calls with the account write between
    /// them, so concurrent creations can overshoot the ceiling by as
    /// many as are in flight — bounded by the blocking pool's width, and
    /// the alternative is holding the table lock across a file write.
    /// The knob is a flood ceiling, not a quota.
    fn creation_allowed(&self) -> bool {
        let Some(limit) = self.cfg.max_new_accounts_per_hour else {
            return true;
        };
        let now = self.clock.now();
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        t.created
            .retain(|at| now.duration_since(*at) < Duration::from_secs(3600));
        t.created.len() < limit
    }

    /// Count one account against the hour's ceiling.
    fn charge_creation(&self) {
        if self.cfg.max_new_accounts_per_hour.is_some() {
            self.tables
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .created
                .push(self.clock.now());
        }
    }

    /// `POST /identity/link` (§8.2 "after auth"): verify the password,
    /// then link if the account allows it and neither side is taken.
    pub fn link(
        &self,
        ident: &TransportIdentity,
        login: &str,
        password: &[u8],
    ) -> Result<Account, AuthRefused> {
        if !ident.allows(caps::MANAGE) {
            return Err(AuthRefused::NoManage);
        }
        let account = match self.auth.authenticate(login, Proof::Plain(password)) {
            Ok(a) if a.login != "guest" => a,
            Ok(_) => return Err(AuthRefused::GuestLink),
            Err(AuthError::NoSuchAccount | AuthError::BadProof) => {
                return Err(AuthRefused::LoginFailed)
            }
            Err(AuthError::Busy) => return Err(AuthRefused::Busy),
            Err(AuthError::Backend(e)) => {
                tracing::warn!("auth backend failure: {e}");
                return Err(AuthRefused::Backend);
            }
        };
        // Neither a banned identity nor a banned account is linked: the
        // link would carry the one past the other's ban.
        if self
            .core
            .person_banned(
                Some(&account.login),
                Some(&ident.fingerprint.0),
                ident.handle.as_deref(),
            )
            .is_some()
        {
            return Err(AuthRefused::Banned);
        }
        match self.link_exclusive(&account.login, &ident.fingerprint, &ident.cert(), None)? {
            LinkOutcome::Linked(a) => {
                info!(login = %a.login, fingerprint = %ident.fingerprint.short(), "identity linked");
                Ok(a)
            }
            LinkOutcome::Already(a) => Ok(a),
            LinkOutcome::Taken(_) => Err(AuthRefused::AlreadyLinked),
            LinkOutcome::Refused(_) => Err(AuthRefused::Denied),
        }
    }

    /// `POST /identity/unlink` (§8.4). The `usize` is how many stored
    /// messages stay with the identity rather than with the account.
    ///
    /// Mail is addressed to a person, and under the strict mailbox rule
    /// (`docs/private-messages.md` §4) the fingerprint *is* the person:
    /// an account that gives up its link gives up the mailbox that link
    /// addressed, and that mail travels with the identity to wherever it
    /// links next. That is deliberate — the alternative hands one
    /// person's correspondence to whoever links to the account
    /// afterwards — but it is also invisible from the account's side, so
    /// say the number out loud rather than letting a user discover their
    /// inbox has emptied.
    pub fn unlink(&self, ident: &TransportIdentity) -> Result<(Account, usize), AuthRefused> {
        if !ident.allows(caps::MANAGE) {
            return Err(AuthRefused::NoManage);
        }
        let fp = &ident.fingerprint.0;
        let outcome = self.core.account_unlink(fp, None).map_err(|e| {
            tracing::warn!("unlink write failed: {e}");
            AuthRefused::Backend
        })?;
        match outcome {
            UnlinkOutcome::Unlinked(a) => {
                let stays = self
                    .core
                    .inbox_counts_of(&hxd_core::inbox::Mailbox::identified(
                        a.login.clone(),
                        ident.fingerprint.0,
                    ))
                    .total;
                info!(login = %a.login, fingerprint = %ident.fingerprint.short(), stays, "identity unlinked");
                Ok((a, stays))
            }
            UnlinkOutcome::NotLinked => Err(AuthRefused::NotLinked),
            UnlinkOutcome::WouldOrphan(_) => Err(AuthRefused::WouldOrphan),
        }
    }

    /// The account an authenticated socket's application login lands on
    /// (§8.1), re-read from the backend so a link made between auth and
    /// upgrade is honoured. `None` = guest.
    ///
    /// The policy is re-read with it. A token lives 60 s and an upgrade
    /// can come at the end of that: `identity_login` turned off, or the
    /// link removed under `new_accounts = deny`, has to bite here too,
    /// or a token minted while the account existed carries a guest
    /// session past the refusal for the rest of its life.
    pub fn account_for(
        &self,
        ident: &TransportIdentity,
    ) -> Result<Option<StampedAccount>, AuthRefused> {
        match self.find_linked_stamped(&ident.fingerprint)? {
            Some(a) if a.account.identity.identity_login => Ok(Some(a)),
            Some(_) => Err(AuthRefused::Denied),
            None if self.cfg.new_accounts == NewAccounts::Deny => Err(AuthRefused::Denied),
            None => Ok(None),
        }
    }

    /// `identity-registrar.md` §7.3: the records the registrars that
    /// attested the identity publish against it, applied in time order.
    /// A revocation of it or of this device refuses; a freeze, or records
    /// past their lifetime, refuse or downgrade as configured, and past a
    /// rotation the anchors overrule, a certificate below `floor` is
    /// refused. Answers the
    /// attestations that survive, or `None` when the identity is to be
    /// taken as unattested.
    fn apply_records(
        &self,
        card: &hl_identity::Card,
        cert: &hl_identity::DeviceCert,
        found: Option<crate::registrars::Lookup>,
        floor: u64,
    ) -> Result<Option<Vec<Attestation>>, AuthRefused> {
        let (Some(registrars), Some(found)) = (&self.registrars, found) else {
            return Ok(Some(card.attestations.clone()));
        };
        let fingerprint = Fingerprint::of(&card.identity);
        // A list held damaged proves nothing either way, and so does a
        // store that could not be read for an identity a list could be
        // held for: refused once the lists that do say something have.
        let unproven = found.damaged
            || (!found.read
                && (registrars.attested(&fingerprint)
                    || card
                        .attestations
                        .iter()
                        .any(|a| registrars.trusts(&a.registrar))));
        let mut unattested = false;
        // Denied once what the records held say has been said.
        let mut stale_denies = false;
        if found.stale && !unproven {
            match registrars.config().stale {
                crate::registrars::Stale::Cached => {
                    info!(fingerprint = %fingerprint.short(), "registrar records past their lifetime; using what is held");
                }
                crate::registrars::Stale::Guest => unattested = true,
                crate::registrars::Stale::Deny => stale_denies = true,
            }
        }
        let mut attestations = card.attestations.clone();
        // A registrar's latest freeze record is its word; any registrar's
        // standing freeze holds.
        let mut frozen: HashMap<&str, bool> = HashMap::new();
        for record in &found.records {
            match record {
                Record::RevokeIdentity(_) => {
                    info!(fingerprint = %fingerprint.short(), "identity auth refused: revoked at its registrar");
                    return Err(AuthRefused::Revoked);
                }
                Record::RevokeDevice(r) if r.device == cert.device => {
                    info!(fingerprint = %fingerprint.short(), "identity auth refused: device revoked at its registrar");
                    let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
                    t.devices.remove(&cert.device);
                    return Err(AuthRefused::Revoked);
                }
                Record::Freeze(f) => {
                    frozen.insert(&f.registrar, f.frozen);
                }
                Record::RevokeAttestation(r) => attestations.retain(|a| !r.voids(a)),
                Record::Rotate(r) => {
                    let (from, to) = (Fingerprint::of(&r.identity), Fingerprint::of(&r.successor));
                    let record = found
                        .rotations
                        .iter()
                        .find(|(f, t, _)| *f == from && *t == to);
                    self.accept_rotation(
                        from,
                        to,
                        r.next,
                        "a registrar's records",
                        record.map(|(_, _, b)| b.as_slice()),
                        true,
                    );
                    // Refused only to a rotation accepted here, so one
                    // the anchor overrules names nobody; with no file to
                    // keep rotations in, the record is all there is.
                    let accepted = match &self.anchors {
                        Some(_) => self.rotated_to(&from),
                        None => Some(to),
                    };
                    if let Some(successor) = accepted.filter(|_| from == fingerprint) {
                        return Err(AuthRefused::Rotated { successor });
                    }
                }
                Record::RevokeDevice(_) | Record::DeviceEpoch(_) => {}
            }
        }
        if cert.check_floor(floor).is_err() {
            info!(fingerprint = %fingerprint.short(), floor, "identity auth refused: device certificate below its identity's floor");
            self.forget_below(cert, floor);
            return Err(AuthRefused::BelowFloor { floor });
        }
        if stale_denies {
            info!(fingerprint = %fingerprint.short(), "identity auth refused: registrar records past their lifetime");
            return Err(AuthRefused::Denied);
        }
        if unproven {
            info!(fingerprint = %fingerprint.short(), "identity auth refused: registrar records held here could not be read whole");
            return Err(AuthRefused::Denied);
        }
        if frozen.values().any(|f| *f) {
            match self.cfg.frozen {
                Frozen::Deny => {
                    info!(fingerprint = %fingerprint.short(), "identity auth refused: frozen at its registrar");
                    return Err(AuthRefused::Denied);
                }
                Frozen::Guest => unattested = true,
            }
        }
        Ok((!unattested).then_some(attestations))
    }

    /// Forget `cert`'s device on file if the certificate held for it is
    /// of the same identity and below `floor`: one renewed at the floor
    /// since, or another identity's for the same key, is kept.
    fn forget_below(&self, cert: &hl_identity::DeviceCert, floor: u64) {
        let device = &cert.device;
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let below = t.devices.get(device).is_some_and(|rec| {
            rec.identity == cert.identity
                && hl_identity::DeviceCert::parse(&rec.cert)
                    .ok()
                    .is_none_or(|c| c.check_floor(floor).is_err())
        });
        if below {
            t.devices.remove(device);
        }
    }

    /// The device epoch floor kept for `fp`, with registrars trusted or
    /// none: removing the last is no way under it. Reads the store:
    /// called off the reactor.
    fn kept_floor(&self, fp: &Fingerprint) -> Result<u64, hxd_core::StoreError> {
        match (&self.registrars, self.core.record_cache()) {
            (Some(registrars), _) => registrars.kept_floor(fp),
            (None, Some(cache)) => crate::registrars::kept_floor(&*cache, fp),
            (None, None) => Ok(0),
        }
    }

    fn accept_attestations(&self, atts: &[Attestation], now: u64) -> (Option<String>, u64) {
        let mut best: Option<(String, u64)> = None;
        for a in atts {
            let keys = match &self.registrars {
                Some(registrars) => registrars.keys(&a.registrar, &a.identity, now),
                None => self
                    .cfg
                    .registrar_keys
                    .get(&a.registrar)
                    .into_iter()
                    .copied()
                    .collect(),
            };
            if !keys
                .iter()
                .any(|k| a.verify_registrar(k, now, self.cfg.clock_skew).is_ok())
            {
                continue;
            }
            let age = now.saturating_sub(a.registered);
            match &best {
                Some((_, b)) if *b >= age => {}
                _ => best = Some((a.full_handle(), age)),
            }
        }
        match best {
            Some((h, age)) => (Some(h), age),
            None => (None, 0),
        }
    }

    /// Redeem a transport token (§6.1). `consume` spends it, which the
    /// upgrade does and the management endpoints don't — see `Consume`
    /// in `http.rs`. Either way it stops working after `TTL`.
    pub fn redeem(&self, token: &str, consume: bool) -> Option<TransportIdentity> {
        let raw = unb64(token)?;
        let key = hash(&raw);
        let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let expired = t
            .tokens
            .get(&key)
            .is_none_or(|(_, issued)| self.clock.since(*issued) >= TTL);
        if expired {
            t.tokens.remove(&key);
            return None;
        }
        // A token minted before its key was revoked is not a way round the
        // revocation: it dies here, whichever caller holds it.
        let revoked = t
            .tokens
            .get(&key)
            .is_some_and(|(ident, _)| self.core.refuses(&ident.cert()));
        if revoked {
            t.tokens.remove(&key);
            return None;
        }
        if consume {
            return t.tokens.remove(&key).map(|(ident, _)| ident);
        }
        t.tokens.get(&key).map(|(ident, _)| ident.clone())
    }

    /// `identity-records.md` §2: the lists of every identity with a
    /// session here refreshed where they are due, a few at a time, and
    /// what they now refuse installed in the core, which ends the
    /// sessions it refuses there and then. Answers those, for the log.
    /// An identity with push registrations and no session is swept too,
    /// so a device revoked at its registrar loses its registrations
    /// without coming back (push-notifications.md §5.1): what its held
    /// lists refuse is installed as soon as it is seen away, and they are
    /// refreshed every `OFFLINE_SWEEP`, after the live identities'.
    ///
    /// The lists asked for are the ones admission fetched, by the
    /// identity's fingerprint, never the card it shows now: a card can be
    /// replaced with one that names no registrar, and fall out of the
    /// cache, while the session it was admitted under goes on.
    pub async fn sweep_records(self: &Arc<Self>) -> Vec<(hxd_core::Uid, String)> {
        let Some(registrars) = self.registrars.clone() else {
            return Vec::new();
        };
        let live: Vec<Fingerprint> = self
            .core
            .session_identities()
            .into_iter()
            .map(Fingerprint)
            .collect();
        let core = self.core.clone();
        let answer = crate::spawn_blocking("identity", move || core.push_identities())
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| e.0));
        let (now, sweep) = (self.clock.unix(), self.clock.now());
        let (offline, new, due) = {
            let mut held = self.offline.lock().unwrap_or_else(|e| e.into_inner());
            let Offline {
                found,
                live: here,
                pushing,
            } = &mut *held;
            match answer {
                Ok(ids) => *pushing = ids.into_iter().map(Fingerprint).collect(),
                // The last answer stands until the store gives another.
                Err(e) => tracing::warn!("push identities: {e}"),
            }
            // An identity back on the roster is read every sweep, and seen
            // away afresh once it leaves it again, what was found of it
            // going with it each way.
            let on: HashSet<&Fingerprint> = live.iter().collect();
            for fp in &live {
                if let Some((_, part)) = found.remove(fp) {
                    here.entry(*fp).or_insert(part);
                }
            }
            // A refusal is kept, and its identity swept, until a whole read
            // clears it, push registrations or none: what refuses a device
            // here also refuses its login, which would register again.
            found.retain(|fp, (_, part)| pushing.contains(fp) || !part.is_empty());
            here.retain(|fp, part| {
                on.contains(fp)
                    || (!found.contains_key(fp) && (pushing.contains(fp) || !part.is_empty()))
            });
            let offline: Vec<Fingerprint> = pushing
                .iter()
                .chain(found.keys())
                .chain(here.keys())
                .filter(|fp| !on.contains(fp))
                .copied()
                .collect::<HashSet<_>>()
                .into_iter()
                .collect();
            let (mut new, mut due) = (Vec::new(), Vec::new());
            for fp in &offline {
                match found.get(fp) {
                    None => new.push(*fp),
                    Some((next, _)) if *next <= sweep => due.push(*fp),
                    Some(_) => {}
                }
            }
            (offline, new, due)
        };
        registrars.retain_attested(&[&live[..], &offline[..]].concat());
        let mut ended = Vec::new();
        // What the held lists already refuse of an identity newly away, as
        // after a restart, is installed before anything is fetched.
        if !new.is_empty() {
            let first = new.iter().map(|fp| (*fp, sweep + stagger(fp))).collect();
            ended.extend(self.install(&registrars, &live, first).await);
        }
        self.refresh(&registrars, &live, now, sweep).await;
        ended.extend(self.install(&registrars, &live, Vec::new()).await);
        // Last, so what is fetched for identities away holds up no
        // revocation of a live one.
        if !due.is_empty() {
            self.refresh(&registrars, &due, now, sweep).await;
            let next = due.iter().map(|fp| (*fp, sweep + OFFLINE_SWEEP)).collect();
            ended.extend(self.install(&registrars, &live, next).await);
        }
        ended
    }

    /// The lists of `ids` refreshed where they are due, a few at a time.
    async fn refresh(
        &self,
        registrars: &Arc<crate::registrars::Registrars>,
        ids: &[Fingerprint],
        now: u64,
        sweep: Instant,
    ) {
        futures_util::stream::iter(ids)
            .for_each_concurrent(8, |fp| {
                let registrars = registrars.clone();
                async move { registrars.refresh_held(*fp, now, sweep).await }
            })
            .await;
    }

    /// Install what the held lists of `live` and of `away` refuse, with
    /// what was last found against every other identity away, keeping
    /// each of `away`'s to be refreshed when it says. Answers the
    /// sessions ended.
    async fn install(
        self: &Arc<Self>,
        registrars: &Arc<crate::registrars::Registrars>,
        live: &[Fingerprint],
        away: Vec<(Fingerprint, Instant)>,
    ) -> Vec<(hxd_core::Uid, String)> {
        let frozen_refuses = self.cfg.frozen == Frozen::Deny;
        let (this, registrars) = (self.clone(), registrars.clone());
        let live_ids = live.to_vec();
        let asked: Vec<Fingerprint> = live
            .iter()
            .copied()
            .chain(away.iter().map(|(fp, _)| *fp))
            .collect();
        // A rotation found is accepted as at an admission, which refuses
        // its predecessor unless an anchor here overrules it; with no
        // file to keep rotations in, the record refuses it here.
        crate::spawn_blocking("identity", move || {
            let (mut refused, rotations, unread) = registrars.refused(&asked, frozen_refuses);
            for (from, to, record) in rotations {
                let next = hl_identity::Rotation::parse(&record)
                    .ok()
                    .and_then(|r| r.next);
                this.accept_rotation(from, to, next, "a registrar's records", Some(&record), true);
                if this.anchors.is_none() {
                    refused.unrevoked.insert(from.0);
                }
            }
            {
                let mut held = this.offline.lock().unwrap_or_else(|e| e.into_inner());
                let Offline {
                    found, live: here, ..
                } = &mut *held;
                // One whose lists could not be read keeps what was found
                // before, or stays newly away, and is read again next tick.
                for (fp, next) in away.into_iter().filter(|(fp, _)| !unread.contains(fp)) {
                    let before = found.get(&fp).map(|(_, p)| p).or(here.get(&fp));
                    let part = slice_of(&refused, &fp, before);
                    found.insert(fp, (next, part));
                    here.remove(&fp);
                }
                for fp in &live_ids {
                    let part = slice_of(&refused, fp, here.get(fp));
                    here.insert(*fp, part);
                }
                for part in here.values().chain(found.values().map(|(_, p)| p)) {
                    refused.merge(part);
                }
            }
            // Here too: installing it drops what newly revoked devices
            // presented, from the store.
            this.core.set_published_revocations(refused)
        })
        .await
        .unwrap_or_default()
    }

    /// The card a device on file is admitted under, as `identity_for_device`
    /// would read it: for the caller to fetch its records first. Verifies
    /// the card: called off the reactor.
    pub fn card_for_device(&self, device: &PublicKey) -> Option<hl_identity::Card> {
        let bytes = {
            let t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            let rec = t.devices.get(device)?;
            t.cards.get(&Fingerprint::of(&rec.identity))?.bytes.clone()
        };
        hl_identity::Card::parse(&bytes).ok()
    }

    /// The mTLS "connection is the credential" path (§5.3): a device on
    /// file with a still-valid certificate needs no token.
    ///
    /// Re-admits read-only. The upgrade that lands here is not a fresh
    /// `/identity/auth`, so it doesn't get to repeat that call's side
    /// effects — no link, no account creation, and no token. It does
    /// carry the `downstream` the device last declared there, since it
    /// has no way to declare one itself. A rotation learned here still
    /// moves what it moves, as at any admission. Signatures *are* re-checked
    /// rather than the cache's shape trusted; that's two verifications,
    /// which is why callers run this on the blocking pool.
    pub fn identity_for_device(&self, device: &PublicKey) -> Option<TransportIdentity> {
        let (card_bytes, cert_bytes, downstream) = {
            let t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            let rec = t.devices.get(device)?;
            if rec.expires + self.cfg.clock_skew < self.clock.unix() {
                return None;
            }
            let card = t.cards.get(&Fingerprint::of(&rec.identity))?.bytes.clone();
            (card, rec.cert.clone(), rec.downstream)
        };
        let (c, dc) = hl_identity::verify_presented(
            &card_bytes,
            &cert_bytes,
            device,
            self.clock.unix(),
            self.cfg.clock_skew,
        )
        .ok()?;
        self.admit(
            c,
            dc,
            cert_bytes,
            card_bytes,
            AuthRequest {
                downstream,
                ..AuthRequest::default()
            },
            Assoc::ReadOnly,
        )
        .ok()
        .map(|(_, ident)| ident)
    }

    /// `GET /identity/card/<fingerprint>`: the exact cached bytes.
    pub fn card(&self, fp: &Fingerprint) -> Option<(u64, Vec<u8>)> {
        let t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        t.cards.get(fp).map(|c| (c.updated, c.bytes.clone()))
    }

    /// The card `GET /identity/card` serves: the newer of the one cached
    /// here and the one this server's registrar keeps, which outlives a
    /// restart, and none of an identity the registrar has seen revoked or
    /// rotated away. Nor one the registrar would now refuse, such as a
    /// card cached before a rotation recorded the successor's commitment
    /// as another, or as one where the card names none. `Err` when the
    /// registrar could not say, which is its store failing: no card is
    /// served then rather than one it might refuse.
    pub fn served_card(
        &self,
        fp: &Fingerprint,
    ) -> Result<Option<(u64, Vec<u8>)>, hxd_registrar::Refusal> {
        let cached = self.card(fp);
        let Some(reg) = &self.registrar else {
            return Ok(cached);
        };
        let kept = match reg.kept_card(&fp.0, self.clock.unix()) {
            Ok(kept) => kept,
            Err(hxd_registrar::Refusal::Revoked { .. }) => return Ok(None),
            Err(e) => {
                tracing::warn!("registrar could not read the card it keeps: {e}");
                return Err(e);
            }
        };
        let mut cards: Vec<_> = cached.into_iter().chain(kept).collect();
        cards.sort_by_key(|c| std::cmp::Reverse(c.0));
        for (updated, bytes) in cards {
            // Bytes that do not verify as this identity's card, such as a
            // store's damaged copy, are not served.
            let Some(card) = hl_identity::Card::parse(&bytes)
                .ok()
                .filter(|c| Fingerprint::of(&c.identity) == *fp)
            else {
                continue;
            };
            match reg.check_card(&card) {
                Err(
                    hxd_registrar::Refusal::SuccessorMismatch
                    | hxd_registrar::Refusal::RotationPending { .. },
                ) => {}
                Err(e) => {
                    tracing::warn!("registrar could not check a cached card: {e}");
                    return Err(e);
                }
                Ok(()) => return Ok(Some((updated, bytes))),
            }
        }
        Ok(None)
    }

    /// `PUT /identity/card` for the identity a token or device proved.
    /// Returns the outcome so the caller can broadcast a change.
    pub fn update_card(
        &self,
        ident: &TransportIdentity,
        bytes: &[u8],
    ) -> Result<bool, AuthRefused> {
        let card = hl_identity::Card::parse(bytes).map_err(|e| classify(&e, bytes.len()))?;
        if card.identity != ident.identity {
            return Err(AuthRefused::BadCard);
        }
        let fp = ident.fingerprint;
        if successor_changed(self.committed_successor(&fp), &card) {
            return Err(AuthRefused::BadCard);
        }
        {
            let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            if t.cards.get(&fp).is_some_and(|e| card.updated <= e.updated) {
                return Ok(false);
            }
            remember_card(&mut t.cards, fp, &card, bytes.to_vec(), self.clock.now());
        }
        if let Some(s) = card.successor {
            self.anchor(ident, s);
        }
        Ok(true)
    }

    /// Persist a successor commitment for an identity with standing —
    /// see the call in `admit` for why standing is the rule.
    fn anchor(&self, ident: &TransportIdentity, successor: [u8; 32]) {
        let Some(anchors) = self.anchors.as_ref() else {
            return;
        };
        // "Standing" is an account here, or an attestation this server
        // *accepted* — which is the same `attested` the policy in
        // `admit` uses, `min_attestation_age` included. A bare handle is
        // not enough: on a server that trusts a registrar which
        // registers freely, throwaway registrations would each anchor a
        // line and fill `MAX_ANCHORS`, after which the people the
        // commitment is for stop being anchored.
        let attested = ident.handle.is_some() && ident.age >= self.cfg.min_attestation_age;
        if ident.account.is_some() || attested {
            anchors.commit(&ident.fingerprint, successor);
        }
    }

    /// The successor this server has anchored for an identity, if any.
    /// Rotation (registrar spec) consults it: with a commitment on file,
    /// only a rotation to that key is accepted here. The on-disk anchor
    /// outranks the cache, which a restart empties. A rotation's
    /// successor has only the commitment its rotation's `next` gave it:
    /// whoever holds that key alone could have shown the card.
    pub fn committed_successor(&self, fp: &Fingerprint) -> Option<[u8; 32]> {
        if let Some(a) = &self.anchors {
            if let Some(s) = a.get(fp) {
                return Some(s);
            }
            if a.is_successor(fp) {
                return None;
            }
        }
        self.tables
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cards
            .get(fp)
            .and_then(|c| c.successor)
    }

    /// The key `fp` rotated to, as accepted here.
    pub fn rotated_to(&self, fp: &Fingerprint) -> Option<Fingerprint> {
        self.anchors.as_ref().and_then(|a| a.rotated(fp))
    }

    /// A rotation an `auth` request carries for the identity it admits
    /// (§7.4): accepted only to the successor this server anchored for
    /// the predecessor. Without an anchor nobody here can say the old
    /// owner consented, so it is ignored, and the key is simply new.
    fn rotation_shown(&self, bytes: &[u8], successor: &Fingerprint) {
        let r = match hl_identity::Rotation::parse(bytes) {
            Ok(r) if Fingerprint::of(&r.successor) == *successor => r,
            Ok(_) => return debug!("rotation shown for another key; ignored"),
            Err(e) => return debug!("rotation shown did not verify: {e}"),
        };
        let from = Fingerprint::of(&r.identity);
        // The anchor on file, not the card cache behind
        // `committed_successor`: a card a thief showed after the cache
        // forgot the owner's would otherwise be the consent.
        if self.anchors.as_ref().and_then(|a| a.get(&from)) == Some(successor.0) {
            self.accept_rotation(
                from,
                *successor,
                r.next,
                "the successor's auth",
                Some(bytes),
                false,
            );
        } else {
            debug!(predecessor = %from.short(), "rotation shown for a key not anchored to it; ignored");
        }
    }

    /// Accept `from`'s rotation to `to`, verified by whoever calls: it is
    /// written beside the anchors, and `from`'s cached cards, devices and
    /// tokens are dropped. The first rotation accepted for a key is the
    /// one that stands, and one to a key other than the successor this
    /// server anchored for it is ignored: the commitment exists to beat a
    /// thief who signs a rotation with a stolen key, whoever publishes it.
    ///
    /// `next`, signed by both keys, becomes `to`'s commitment (§7.4).
    ///
    /// With `hold`, for a trusted registrar's rotation, one `rotate`
    /// refuses for its successor is held instead: `from` is refused as
    /// rotated to `to`, and nothing moves. Never for a rotation shown at
    /// `auth`, which whoever holds the successor key alone can replay.
    ///
    /// The rotation's `record`, where the caller has it, is kept with the
    /// core once the rotation stands here, for the friends of the identity
    /// to fetch and check it by (`docs/proposals/portable-friends.md` §10).
    /// It is written with the rotation, and its finish keeps it: one the
    /// store refuses is kept by a later finish, after a restart too. One
    /// shown later and refused is held in the successors file, or, with the
    /// rotations in the core file, for the run.
    fn accept_rotation(
        &self,
        from: Fingerprint,
        to: Fingerprint,
        next: Option<[u8; 32]>,
        source: &str,
        record: Option<&[u8]>,
        hold: bool,
    ) {
        let Some(anchors) = &self.anchors else {
            return;
        };
        let record = record.filter(|r| !r.is_empty());
        if let Some(stands) = anchors.rotated(&from) {
            if let Some(r) = record.filter(|_| stands == to && !anchors.held(&from)) {
                // Never beside a rotation a restart would forget, whose
                // key could then not be held.
                if !anchors.written(&from) {
                    return anchors.note_record(&from, &to, r);
                }
                // Kept on file until the store takes it, whatever became of
                // the rotation meanwhile; one held from before is let go.
                match self.core.keep_rotation_record(r) {
                    Ok(()) => anchors.kept(&from),
                    Err(e) => {
                        tracing::warn!(predecessor = %from.short(), "rotation: its record not kept: {e}");
                        anchors.note_record(&from, &to, r);
                    }
                }
            }
            return;
        }
        if self.committed_successor(&from).is_some_and(|c| c != to.0) {
            tracing::warn!(predecessor = %from.short(), successor = %to.short(), source, "rotation to a key other than the one anchored; ignored");
            return;
        }
        let held = !anchors.rotate(&from, &to, next, record);
        if held && !(hold && anchors.hold(&from, &to)) {
            return;
        }
        if held {
            tracing::warn!(predecessor = %from, successor = %to, source, "rotation held: the predecessor is refused and nothing moves");
        } else {
            info!(predecessor = %from, successor = %to, source, "identity rotated");
        }
        for (uid, nick) in self.core.refuse_rotated(from.0) {
            info!(uid, nick = %nick, "session ended: its key rotated away");
        }
        {
            let mut t = self.tables.lock().unwrap_or_else(|e| e.into_inner());
            t.cards.remove(&from);
            // A card the successor key showed before, committing to
            // another, would refuse the owner's older one in the cache.
            if !held
                && t.cards
                    .get(&to)
                    .is_some_and(|c| next.is_some_and(|n| c.successor != Some(n)))
            {
                t.cards.remove(&to);
            }
            t.devices
                .retain(|_, d| Fingerprint::of(&d.identity) != from);
            t.tokens.retain(|_, (ident, _)| ident.fingerprint != from);
        }
        // Written after the predecessor is refused and its sessions ended,
        // which wait on no write.
        if held {
            anchors.written(&from);
        } else {
            self.finish_rotation(from, to, false);
        }
    }

    /// Move what `from`'s rotation to `to` moves (`docs/identity-records.md`
    /// §4): its account link, then what the core keeps under its key, both
    /// to the one key the core moves to, past every rotation of the
    /// successor on ([`Anchors::lands`]), its record kept before anything
    /// moves. It is noted done only once all of it has moved; until then it
    /// is asked again at each start and at every admission of the key it
    /// lands on, which every step allows.
    /// `at_start` for a caller on the reactor as the server starts, whose
    /// start judges the friendships after it.
    fn finish_rotation(&self, from: Fingerprint, to: Fingerprint, at_start: bool) {
        let Some(anchors) = &self.anchors else {
            return;
        };
        if !anchors.written(&from) || !self.keep_record(anchors, &from) {
            return;
        }
        if let AnchorBook::Store(accounts, core) = anchors {
            match core.rotate_committed(accounts, &from.0, at_start) {
                // With any record a showing noted meanwhile.
                Ok(true) => drop(self.keep_record(anchors, &from)),
                Ok(false) if at_start => {
                    tracing::warn!(predecessor = %from.short(), "rotation: still waiting for the key it lands on")
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(predecessor = %from.short(), "rotation: nothing has moved: {e}")
                }
            }
            return;
        }
        let lands = |to: &[u8; 32]| anchors.lands(&Fingerprint(*to)).0;
        // Under the core's hold, so a rotation it lands through recorded
        // since the caller listed what to finish is seen too: until that
        // one is done, the key it lands on may be owed to its account.
        let link = |dest: &[u8; 32]| {
            if anchors.waits(&to) {
                let e = "it lands through a rotation that has not finished";
                return Err(hxd_core::StoreError(e.into()));
            }
            let account = self
                .auth
                .rotate_link(&from.0, dest)
                .map_err(|e| hxd_core::StoreError(format!("the account link did not move: {e}")))?;
            if let Some(account) = account {
                info!(account = %account.login, successor = %Fingerprint(*dest).short(), "rotation: the account now links the successor");
            }
            Ok(())
        };
        let moved = self
            .core
            .rotate_identity_linking(&from.0, &to.0, at_start, lands, link);
        if let Err(e) = moved {
            tracing::warn!(predecessor = %from.short(), "rotation: what it moves did not all move: {e}");
            return;
        }
        // A record a showing noted while the moves ran is kept before they
        // are noted done.
        while !anchors.moved(&from) {
            if !self.keep_record(anchors, &from) {
                return;
            }
        }
    }

    /// Keep the record `from`'s rotation holds, if it holds one: false
    /// where the store refuses it.
    fn keep_record(&self, anchors: &AnchorBook, from: &Fingerprint) -> bool {
        let Some(record) = anchors.record(from) else {
            return true;
        };
        if let Err(e) = self.core.keep_rotation_record(&record) {
            tracing::warn!(predecessor = %from.short(), "rotation: its record not kept: {e}");
            return false;
        }
        anchors.kept(from);
        true
    }

    /// The core's owed work ([`hxd_core::Core::owed_tick`]), then every
    /// rotation whose moves have not all landed, so that one an
    /// unfinished delete held up lands once the delete is finished. Store
    /// work, so called off the reactor.
    pub fn owed_tick(&self) {
        self.core.owed_tick();
        if let Some(anchors) = &self.anchors {
            anchors.write_unwritten();
        }
        self.finish_rotations(None, false);
    }

    /// [`Self::finish_rotation`] for each rotation, landing on `to` or
    /// anywhere, whose moves have not all landed.
    fn finish_rotations(&self, to: Option<&Fingerprint>, at_start: bool) {
        let Some(anchors) = &self.anchors else {
            return;
        };
        for (from, to) in anchors.unmoved(to) {
            self.finish_rotation(from, to, at_start);
        }
        // A record that came after its rotation moved is kept alone.
        for from in anchors.unkept(to) {
            self.keep_record(anchors, &from);
        }
    }
}

/// The keys a rotation to `to` passes on its way to where it lands
/// ([`Anchors::lands`]), over the rotations as they are held. `rotate` takes
/// no rotation into a key that has rotated away, so the walk ends; the
/// bound is for a file an older build left. `to` first, where it lands
/// last.
fn walk(
    rotated: &HashMap<Fingerprint, (Fingerprint, Moves)>,
    to: &Fingerprint,
) -> Vec<Fingerprint> {
    let mut keys = vec![*to];
    while keys.len() <= rotated.len() {
        match rotated.get(&keys[keys.len() - 1]) {
            Some((next, m)) if *m != Moves::Held => keys.push(*next),
            _ => break,
        }
    }
    keys
}

/// Insert a device record, evicting expired entries and then the
/// least-recently-seen if the table is at its ceiling.
/// Insert a transport token, dropping expired ones and then, if the
/// table is still at `cap`, the oldest. Evicting costs whoever held the
/// oldest token a 401 and a second `/identity/auth`; refusing would cost
/// every caller that, for as long as the flood lasts.
fn remember_token(
    tokens: &mut HashMap<[u8; 32], (TransportIdentity, Instant)>,
    key: [u8; 32],
    ident: TransportIdentity,
    now: Instant,
    cap: usize,
) {
    tokens.retain(|_, (_, issued)| now.duration_since(*issued) < TTL);
    if tokens.len() >= cap {
        if let Some(oldest) = tokens
            .iter()
            .min_by_key(|(_, (_, issued))| *issued)
            .map(|(k, _)| *k)
        {
            tokens.remove(&oldest);
        }
    }
    tokens.insert(key, (ident, now));
}

fn remember_device(
    devices: &mut HashMap<PublicKey, DeviceRecord>,
    key: PublicKey,
    rec: DeviceRecord,
    now: u64,
) {
    if devices.len() >= MAX_DEVICES && !devices.contains_key(&key) {
        devices.retain(|_, r| r.expires >= now);
        if devices.len() >= MAX_DEVICES {
            if let Some(oldest) = devices.iter().min_by_key(|(_, r)| r.seen).map(|(k, _)| *k) {
                devices.remove(&oldest);
            }
        }
    }
    devices.insert(key, rec);
}

/// Insert or refresh a card record, under the same ceiling. A card whose
/// `updated` isn't newer keeps the stored bytes; the successor, once
/// seen, is never dropped.
fn remember_card(
    cards: &mut HashMap<Fingerprint, CardRecord>,
    fp: Fingerprint,
    card: &hl_identity::Card,
    bytes: Vec<u8>,
    seen: Instant,
) {
    if cards.len() >= MAX_CARDS && !cards.contains_key(&fp) {
        if let Some(oldest) = cards.iter().min_by_key(|(_, r)| r.seen).map(|(k, _)| *k) {
            cards.remove(&oldest);
        }
    }
    let entry = cards.entry(fp).or_insert(CardRecord {
        updated: 0,
        successor: None,
        bytes: Vec::new(),
        seen,
    });
    entry.seen = seen;
    entry.successor = entry.successor.or(card.successor);
    // Strictly newer, matching what `update_card` accepts, so a card
    // signed in the same second does not replace the one served. The
    // empty check is the fresh entry above, whose `updated` is 0.
    if entry.bytes.is_empty() || card.updated > entry.updated {
        entry.updated = card.updated;
        entry.bytes = bytes;
    }
}

/// A card may set a successor commitment once, and never change or drop
/// it afterwards. Dropping is refused too: the attack this defends
/// against is precisely "make the caches forget".
fn successor_changed(committed: Option<[u8; 32]>, card: &hl_identity::Card) -> bool {
    match committed {
        Some(committed) => card.successor != Some(committed),
        None => false,
    }
}

/// The successor commitments and the rotations, wherever they are kept:
/// both answer alike, and the core file's are written with their records
/// ([`hxd_core::accounts::rotations`]).
enum AnchorBook {
    File(Anchors),
    Store(Arc<hxd_core::accounts::Accounts>, Arc<hxd_core::Core>),
}

impl AnchorBook {
    fn get(&self, fp: &Fingerprint) -> Option<[u8; 32]> {
        match self {
            AnchorBook::File(a) => a.get(fp),
            AnchorBook::Store(a, _) => a.anchor(&fp.0),
        }
    }

    fn rotated_from(&self) -> Vec<Fingerprint> {
        match self {
            AnchorBook::File(a) => a.rotated_from(),
            AnchorBook::Store(a, _) => a.rotated_from().into_iter().map(Fingerprint).collect(),
        }
    }

    fn is_successor(&self, fp: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => a.is_successor(fp),
            AnchorBook::Store(a, _) => a.is_successor(&fp.0),
        }
    }

    fn rotated(&self, fp: &Fingerprint) -> Option<Fingerprint> {
        match self {
            AnchorBook::File(a) => a.rotated(fp),
            AnchorBook::Store(a, _) => a.rotated_to(&fp.0).map(Fingerprint),
        }
    }

    fn held(&self, fp: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => a.held(fp),
            AnchorBook::Store(a, _) => a.rotation_held(&fp.0),
        }
    }

    /// Whether a rotation landing on `to` has yet to bring it something.
    fn owes(&self, to: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => !a.unmoved(Some(to)).is_empty(),
            AnchorBook::Store(a, _) => a.owed_a_rotation(&to.0),
        }
    }

    fn unmoved(&self, to: Option<&Fingerprint>) -> Vec<(Fingerprint, Fingerprint)> {
        match self {
            AnchorBook::File(a) => a.unmoved(to),
            AnchorBook::Store(a, _) => (a.unfinished(to.map(|fp| &fp.0)).into_iter())
                .map(|(from, to)| (Fingerprint(from), Fingerprint(to)))
                .collect(),
        }
    }

    fn lands(&self, to: &Fingerprint) -> Fingerprint {
        match self {
            AnchorBook::File(a) => a.lands(to),
            AnchorBook::Store(a, _) => Fingerprint(a.lands(&to.0)),
        }
    }

    fn waits(&self, to: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => a.waits(to),
            AnchorBook::Store(a, _) => a.waits(&to.0),
        }
    }

    fn record(&self, from: &Fingerprint) -> Option<Vec<u8>> {
        match self {
            AnchorBook::File(a) => a.record(from),
            AnchorBook::Store(a, _) => a.unkept_record(&from.0),
        }
    }

    fn unkept(&self, to: Option<&Fingerprint>) -> Vec<Fingerprint> {
        match self {
            AnchorBook::File(a) => a.unkept(to),
            AnchorBook::Store(a, _) => (a.unkept_records(to.map(|fp| &fp.0)).into_iter())
                .map(Fingerprint)
                .collect(),
        }
    }

    fn kept(&self, from: &Fingerprint) {
        match self {
            AnchorBook::File(a) => a.kept(from),
            AnchorBook::Store(a, _) => a.record_kept(&from.0),
        }
    }

    fn note_record(&self, from: &Fingerprint, to: &Fingerprint, record: &[u8]) {
        match self {
            AnchorBook::File(a) => a.note_record(from, to, record),
            AnchorBook::Store(a, _) => a.note_record(&from.0, &to.0, record),
        }
    }

    fn moved(&self, from: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => a.moved(from),
            AnchorBook::Store(a, _) => a.rotation_moved(&from.0),
        }
    }

    /// Whether `from`'s rotation is where a restart finds it, written now
    /// if it was only decided. The file says so of every one: what it
    /// refuses to take it never tries again.
    fn written(&self, from: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(_) => true,
            AnchorBook::Store(a, core) => core.rotation_written(a, &from.0),
        }
    }

    fn write_unwritten(&self) {
        if let AnchorBook::Store(a, core) = self {
            core.write_unwritten(a);
        }
    }

    fn rotate(
        &self,
        from: &Fingerprint,
        to: &Fingerprint,
        next: Option<[u8; 32]>,
        record: Option<&[u8]>,
    ) -> bool {
        match self {
            AnchorBook::File(a) => a.rotate(from, to, next, record),
            AnchorBook::Store(a, _) => a.accept_rotation(&from.0, &to.0, next, record),
        }
    }

    fn hold(&self, from: &Fingerprint, to: &Fingerprint) -> bool {
        match self {
            AnchorBook::File(a) => a.hold(from, to),
            AnchorBook::Store(a, _) => a.hold_rotation(&from.0, &to.0),
        }
    }

    fn commit(&self, fp: &Fingerprint, successor: [u8; 32]) {
        match self {
            AnchorBook::File(a) => a.commit(fp, successor),
            AnchorBook::Store(a, _) => a.commit_anchor(&fp.0, successor),
        }
    }
}

/// Successor commitments on disk (`docs/hotline-ng-identity.md` §3.4).
///
/// The threat model says every server that cached a card "holds the
/// commitment"; a table that only lives in the process holds it until the
/// next restart, and a restart is cheap for the attacker to arrange. One
/// line per identity, `fingerprint = successor`, both base64url —
/// readable enough for an operator to audit.
///
/// Append-only, and written only for identities with standing: rewriting
/// the whole file under the lock on every insert made one line from an
/// unauthenticated caller cost a rewrite of every line before it, and
/// §13's "the growth of every table an unauthenticated caller can touch
/// is bounded" was not true of this one. Duplicates and junk from an
/// older build or an interrupted write are compacted away once, at load.
struct Anchors {
    path: std::path::PathBuf,
    /// Fingerprint → committed successor, mirroring the file. Read on
    /// every auth and every card update, so no I/O happens under it.
    map: Mutex<HashMap<Fingerprint, [u8; 32]>>,
    /// Predecessor to successor, for each rotation accepted or held
    /// (§7.4), and what it has moved.
    rotated: Mutex<HashMap<Fingerprint, (Fingerprint, Moves)>>,
    /// The record of each rotation that came with one, or was shown one
    /// later, until the store holds it.
    records: Mutex<HashMap<Fingerprint, Vec<u8>>>,
    /// Serialises appends without holding `map`.
    io: Mutex<()>,
    /// False when the file exists and could not be read. Writing from
    /// the empty map we would otherwise start with is "make the caches
    /// forget", done durably, by a transient `EACCES`.
    writable: bool,
}

const ANCHORS_HEADER: &str = "\
# Successor commitments (docs/hotline-ng-identity.md §3.4).
# One line per identity: <fingerprint> = <successor, base64url>.
# Deleting a line un-anchors that identity; that is the attack.
# A rotation accepted: <predecessor fingerprint> => <successor fingerprint>,
# then again, ending in the word moved, once everything it moves has moved.
# Its record, until the store holds it: <predecessor> => record <successor>
# <base64url>, on one line, then again ending in kept in place of the record.
# A rotation held, refusing the predecessor and moving nothing, ends in held.
# A successor's commitment is its rotation's: <fingerprint> = next <successor>,
# beside the line above; any other line for a successor is not its anchor.
";

impl Anchors {
    /// Load, tolerating a missing file. A malformed line is skipped with
    /// a warning ([`successors::read`]). Any other read failure leaves the
    /// table read-only for the run.
    fn load(path: std::path::PathBuf) -> Anchors {
        let mut writable = true;
        let read = match std::fs::read(&path) {
            Ok(bytes) => successors::read(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => {
                tracing::error!(
                    "{}: {e}; successor anchors not loaded, and none will be written until \
                     this is fixed and the server restarted",
                    path.display()
                );
                writable = false;
                Default::default()
            }
        };
        let successors::Successors {
            anchors: map,
            successors,
            rotated,
            order,
            records,
            compact,
            lossy,
            warnings,
        } = read;
        for (line, what) in warnings {
            match line {
                Some(n) => tracing::warn!("{}:{n}: {what}", path.display()),
                None => tracing::warn!("{}: {what}", path.display()),
            }
        }
        info!(anchors = map.len(), path = %path.display(), "successor commitments loaded");
        // A file that is not UTF-8 is never compacted, which would drop
        // every line of one in another encoding.
        if lossy {
            tracing::warn!(
                "{}: not UTF-8 throughout; lines that are not are skipped, and it is not compacted",
                path.display()
            );
        }
        if writable && compact && !lossy {
            let mut text = String::from(ANCHORS_HEADER);
            let mut lines: Vec<_> = map.iter().collect();
            lines.sort_by_key(|(fp, _)| fp.to_string());
            for (fp, s) in lines {
                text.push_str(&format!("{fp} = {}\n", b64(s)));
                if successors.contains(fp) {
                    text.push_str(&format!("{fp} = next {}\n", b64(s)));
                }
            }
            // In file order: the import takes the first into a key.
            for (from, (to, moves)) in order.iter().map(|from| (from, &rotated[from])) {
                let moves = match moves {
                    Moves::Pending => "",
                    Moves::Done => " moved",
                    Moves::Held => " held",
                };
                if let Some(r) = records.get(from) {
                    text.push_str(&format!("{from} => record {to} {}\n", b64(r)));
                }
                text.push_str(&format!("{from} => {to}{moves}\n"));
            }
            if let Err(e) = hl_private_file::replace(&path, text.as_bytes()) {
                tracing::warn!("{}: {e}; successor anchors not compacted", path.display());
            }
        }
        Anchors {
            path,
            map: Mutex::new(map),
            rotated: Mutex::new(rotated),
            records: Mutex::new(records),
            io: Mutex::new(()),
            writable,
        }
    }

    fn get(&self, fp: &Fingerprint) -> Option<[u8; 32]> {
        self.map
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(fp)
            .copied()
    }

    fn rotated_from(&self) -> Vec<Fingerprint> {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        rotated.keys().copied().collect()
    }

    /// Whether `fp` is the successor of a rotation accepted or held here.
    fn is_successor(&self, fp: &Fingerprint) -> bool {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        rotated.values().any(|(to, _)| to == fp)
    }

    fn rotated(&self, fp: &Fingerprint) -> Option<Fingerprint> {
        self.rotated
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(fp)
            .map(|(to, _)| *to)
    }

    /// Whether `fp`'s rotation is held.
    fn held(&self, fp: &Fingerprint) -> bool {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        rotated.get(fp).is_some_and(|(_, m)| *m == Moves::Held)
    }

    /// The rotations whose moves have not all landed, landing on `to`
    /// ([`Anchors::lands`]) or, with `None`, anywhere: the nearest the key
    /// it lands on first, so one pass finishes a chain, a rotation landing
    /// through another waiting for it ([`Anchors::waits`]).
    fn unmoved(&self, to: Option<&Fingerprint>) -> Vec<(Fingerprint, Fingerprint)> {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        let mut pending: Vec<_> = rotated
            .iter()
            .filter(|(_, (_, m))| *m == Moves::Pending)
            .map(|(from, (t, _))| (walk(&rotated, t), (*from, *t)))
            .filter(|(keys, _)| to.is_none_or(|to| keys.last() == Some(to)))
            .collect();
        pending.sort_by_key(|(keys, _)| keys.len());
        pending.into_iter().map(|(_, p)| p).collect()
    }

    /// Where a rotation to `to` lands: `to`, or where `to` rotated on
    /// to, followed through every rotation that moves (a held one moves
    /// nothing), whether or not its moves have landed yet.
    fn lands(&self, to: &Fingerprint) -> Fingerprint {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        *walk(&rotated, to).last().expect("the walk starts at `to`")
    }

    /// Whether a rotation to `to` lands through one whose moves have not
    /// all landed.
    fn waits(&self, to: &Fingerprint) -> bool {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        let keys = walk(&rotated, to);
        keys[..keys.len() - 1]
            .iter()
            .any(|k| rotated.get(k).is_some_and(|(_, m)| *m == Moves::Pending))
    }

    /// The record `from`'s rotation came with, until it is kept.
    fn record(&self, from: &Fingerprint) -> Option<Vec<u8>> {
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        records.get(from).cloned()
    }

    /// The rotations that have moved, landing on `to` or anywhere, and
    /// hold a record not yet kept.
    fn unkept(&self, to: Option<&Fingerprint>) -> Vec<Fingerprint> {
        let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        (records.keys())
            .filter(|f| match rotated.get(f) {
                Some((t, Moves::Done)) => to.is_none_or(|to| walk(&rotated, t).last() == Some(to)),
                _ => false,
            })
            .copied()
            .collect()
    }

    /// Note that `from`'s record is kept, on file too, so that neither a
    /// retry nor a restart keeps it again and compaction drops it.
    fn kept(&self, from: &Fingerprint) {
        let to = {
            let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            match rotated.get(from) {
                Some((to, _)) if records.remove(from).is_some() => *to,
                _ => return,
            }
        };
        if !self.writable {
            return;
        }
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = append_private(&self.path, &format!("{from} => record {to} kept\n")) {
            tracing::error!(
                "{}: {e}; a rotation's record not noted kept",
                self.path.display()
            );
        }
    }

    /// Hold `record` for `from`'s rotation to `to`, moved or not, where
    /// it holds none, on file as [`Anchors::rotate`] writes one, until the
    /// store holds it.
    fn note_record(&self, from: &Fingerprint, to: &Fingerprint, record: &[u8]) {
        {
            let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            if !rotated
                .get(from)
                .is_some_and(|(t, m)| t == to && *m != Moves::Held)
            {
                return;
            }
            let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            if records.contains_key(from) {
                return;
            }
            records.insert(*from, record.to_vec());
        }
        if !self.writable {
            return;
        }
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        let line = format!("{from} => record {to} {}\n", b64(record));
        if let Err(e) = append_private(&self.path, &line) {
            tracing::error!(
                "{}: {e}; a rotation's record not persisted",
                self.path.display()
            );
        }
    }

    /// Note that `from`'s rotation has moved all it moves.
    /// False, noting nothing, while it holds a record not yet kept, which
    /// [`Anchors::note_record`] may have given it since its finish read it.
    fn moved(&self, from: &Fingerprint) -> bool {
        let to = {
            let mut rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
            match rotated.get_mut(from) {
                _ if records.contains_key(from) => return false,
                Some((to, m)) if *m == Moves::Pending => {
                    *m = Moves::Done;
                    *to
                }
                _ => return true,
            }
        };
        if !self.writable {
            return true;
        }
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = append_private(&self.path, &format!("{from} => {to} moved\n")) {
            tracing::error!("{}: {e}; a rotation's moves not noted", self.path.display());
        }
        true
    }

    /// Record `from`'s rotation to `to`, with `next` as `to`'s
    /// commitment and its `record` in the same write, unless one is on file
    /// for `from` already. False when nothing was recorded.
    /// Kept in memory whether or not the file can take it: refusing the
    /// predecessor is the safe direction, as an anchor kept only in
    /// memory is.
    ///
    /// Refused when `to` is anchored already, to anything but `next`:
    /// that anchor came from a card of `to`'s, which whoever holds that
    /// key alone could have shown, and the append-only file cannot take
    /// it back. Under the rotation lock, as `commit` checks it, so a card
    /// cannot be anchored between the check and the rotation.
    fn rotate(
        &self,
        from: &Fingerprint,
        to: &Fingerprint,
        next: Option<[u8; 32]>,
        record: Option<&[u8]>,
    ) -> bool {
        let (full, next) = {
            let mut rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            if rotated.contains_key(from) {
                return false;
            }
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            // One predecessor to a key: whoever holds the successor key
            // could make a second, to choose its `next` or, with two
            // rotations on file, have load drop the owner's.
            if rotated.values().any(|(t, _)| t == to) {
                tracing::warn!(predecessor = %from.short(), successor = %to.short(), "rotation into a key that is already a successor; ignored");
                return false;
            }
            // As `accept_rotation` checked them, but under the locks a
            // rotation recorded meanwhile takes: `from` anchored, by its
            // own rotation, to another key, or `to` already rotated
            // away, which would strand whatever moved to it.
            if map.get(from).is_some_and(|a| *a != to.0) || rotated.contains_key(to) {
                tracing::warn!(predecessor = %from.short(), successor = %to.short(), "rotation from a key anchored elsewhere, or into one rotated away; ignored");
                return false;
            }
            let next = match (map.get(to), next) {
                (None, Some(n)) => {
                    map.insert(*to, n);
                    Some(n)
                }
                (None, None) => None,
                (Some(a), Some(n)) if *a == n => Some(n),
                (Some(_), _) => {
                    tracing::warn!(predecessor = %from.short(), successor = %to.short(), "rotation to a key already anchored to another successor; ignored");
                    return false;
                }
            };
            rotated.insert(*from, (*to, Moves::Pending));
            if let Some(r) = record {
                let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
                records.insert(*from, r.to_vec());
            }
            (rotated.len() > MAX_ANCHORS, next)
        };
        if !self.writable || full {
            tracing::warn!(predecessor = %from.short(), "rotation kept for this run only: the successor file is unwritable or full");
            return true;
        }
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        // The plain line too, so a build that knows no `next` keeps it.
        let mut lines = next.map_or(String::new(), |n| {
            format!("{to} = {}\n{to} = next {}\n", b64(&n), b64(&n))
        });
        // The record first: a write cut short leaves no rotation line
        // without it.
        if let Some(r) = record {
            lines.push_str(&format!("{from} => record {to} {}\n", b64(r)));
        }
        lines.push_str(&format!("{from} => {to}\n"));
        if let Err(e) = append_private(&self.path, &lines) {
            tracing::error!("{}: {e}; rotation not persisted", self.path.display());
        }
        true
    }

    /// Record `from`'s rotation to `to` as held, which `rotate` refused
    /// for its successor, unless one is on file for `from` already,
    /// `from` is anchored to another key (that rotation is the thief's
    /// the anchor beats, and the owner's, to the anchored key, is still
    /// to be taken), or `to` rotated to `from`, which would leave each
    /// refused as rotated to the other. False when nothing was recorded. Kept in memory
    /// whether or not the file can take it, as `rotate`'s are.
    fn hold(&self, from: &Fingerprint, to: &Fingerprint) -> bool {
        let full = {
            let mut rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            if rotated.contains_key(from)
                || self.get(from).is_some_and(|a| a != to.0)
                || rotated.get(to).is_some_and(|(t, _)| t == from)
            {
                return false;
            }
            rotated.insert(*from, (*to, Moves::Held));
            rotated.len() > MAX_ANCHORS
        };
        if !self.writable || full {
            tracing::warn!(predecessor = %from.short(), "rotation held for this run only: the successor file is unwritable or full");
            return true;
        }
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = append_private(&self.path, &format!("{from} => {to} held\n")) {
            tracing::error!("{}: {e}; held rotation not persisted", self.path.display());
        }
        true
    }

    /// Record a first commitment. Never overwrites: a changed successor
    /// is refused before we get here, and a second value for an identity
    /// already on file is dropped rather than replacing the anchor in
    /// memory — memory outranks disk in `committed_successor`, so the
    /// key holder could otherwise make their own card unusable until the
    /// next restart. Never for a rotation's successor, whose commitment
    /// is its rotation's `next` or none (`rotate`), and never a card's; nor
    /// for a key rotated away, whose login may still be under way.
    fn commit(&self, fp: &Fingerprint, successor: [u8; 32]) {
        if !self.writable {
            return;
        }
        {
            use std::collections::hash_map::Entry;
            let rotated = self.rotated.lock().unwrap_or_else(|e| e.into_inner());
            if rotated.contains_key(fp) || rotated.values().any(|(to, _)| to == fp) {
                return;
            }
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= MAX_ANCHORS && !map.contains_key(fp) {
                tracing::warn!(
                    anchors = map.len(),
                    "successor anchor table is full; {} not anchored",
                    fp.short()
                );
                return;
            }
            match map.entry(*fp) {
                Entry::Occupied(_) => return,
                Entry::Vacant(v) => v.insert(successor),
            };
        }
        // The file, outside the map lock: `get` runs on every auth.
        let _io = self.io.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = append_private(&self.path, &format!("{fp} = {}\n", b64(&successor))) {
            // Memory keeps the commitment, which is the safe direction:
            // it is enforced for this run and lost at the next restart.
            tracing::error!(
                "{}: {e}; successor anchor not persisted",
                self.path.display()
            );
        }
    }
}

fn append_private(path: &std::path::Path, line: &str) -> std::io::Result<()> {
    hl_private_file::append(path, ANCHORS_HEADER.as_bytes(), line.as_bytes())
}

/// Map a verification error to the spec's refusal codes.
///
/// `card_len` is what makes `TooLarge` answerable: the error says an
/// object was over its limit and not which one, and the two objects a
/// request carries have different limits and different codes. The card's
/// own length decides, and a caller with no card in hand passes 0 — an
/// oversized certificate alongside an oversized card used to be reported
/// as `card_too_large` whichever of them the parser reached first.
fn classify(e: &hl_identity::Error, card_len: usize) -> AuthRefused {
    use hl_identity::Error as E;
    match e {
        E::TooLarge if card_len > hl_identity::card::MAX_BYTES => AuthRefused::CardTooLarge,
        // The public auth entry points pre-check certificate size so they
        // can name it precisely. Keep this as the defensive answer for any
        // future caller that reaches verification without that pre-check.
        E::TooLarge => AuthRefused::BadCert,
        E::ChallengeMismatch | E::ClockSkew => AuthRefused::BadProof,
        E::HostMismatch => AuthRefused::WrongHost,
        E::Expired | E::NotYetValid | E::CapabilityMissing => AuthRefused::BadCert,
        // KeyMismatch is "these objects aren't about the same keys";
        // the proof is the one the client is most likely to have gotten
        // wrong, and `bad_proof` is what a client should retry from.
        E::KeyMismatch => AuthRefused::BadProof,
        _ => AuthRefused::BadCard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hl_identity::{cert, Card, DeviceCert, DeviceKey, IdentityKey, LoginProof};
    use hxd_core::account::resolve::AccountRow;
    use hxd_core::account_store::{failing::Failing, link, password, MemoryDb, StoreTx, TxPart};
    use hxd_core::accounts::{row_granting, Accounts};
    use hxd_core::AccountAdmin;

    /// Accounts over a store whose commits a test can fail or hold:
    /// `guest` (no password) and `alice` (password `pw`).
    fn store_accounts() -> (Arc<Accounts>, Arc<Failing>) {
        store_accounts_on(Arc::new(MemoryDb::new()))
    }

    fn store_accounts_on(db: Arc<MemoryDb>) -> (Arc<Accounts>, Arc<Failing>) {
        let db = Arc::new(Failing::new(db));
        let accounts = Accounts::for_test(db.clone());
        let at = std::time::SystemTime::UNIX_EPOCH;
        let hasher = password::Hasher::cheap();
        accounts.put(vec![
            TxPart::CreateAccount(row_granting("guest", AccessBits::empty()), at),
            TxPart::CreateAccount(row_granting("alice", AccessBits::empty()), at),
            password::set("alice", "pw", &hasher, None).unwrap(),
        ]);
        (accounts, db)
    }

    fn accounts() -> Arc<Accounts> {
        store_accounts().0
    }

    /// `row`'s account made, with the password `pw` where `password`.
    fn add(auth: &Accounts, row: AccountRow, password: bool) {
        let login = row.login.clone();
        let mut parts = vec![TxPart::CreateAccount(
            row,
            std::time::SystemTime::UNIX_EPOCH,
        )];
        if password {
            let hasher = password::Hasher::cheap();
            parts.push(password::set(&login, "pw", &hasher, None).unwrap());
        }
        auth.put(parts);
    }

    fn link_to(auth: &Accounts, login: &str, fp: [u8; 32]) {
        auth.put(vec![link::link(login, fp)]);
    }

    /// Whether `tx` moves a link, of `login`'s account where one is given:
    /// a rotation's commit, and a link's or an unlink's too, so the tests
    /// set a hook on it only around rotations.
    fn moves_link(tx: &StoreTx, login: Option<&str>) -> bool {
        tx.parts.iter().any(|p| match p {
            TxPart::Link(l) => login.is_none_or(|x| l.login() == x),
            _ => false,
        })
    }

    /// What is left unfinished once `alice`'s rotation has found the key it
    /// lands on another account's: noted done on the file, and waiting on
    /// the store.
    fn waiting(at: &At, rotation: (Fingerprint, Fingerprint)) -> Vec<(Fingerprint, Fingerprint)> {
        match at {
            At::File(_) => Vec::new(),
            At::Store => vec![rotation],
        }
    }

    /// Every rotation's commit fails while `on`.
    fn fail_link(db: &Failing, on: bool) {
        db.before_commit(move |tx| on && moves_link(tx, None));
    }

    /// The next rotation's commit says it arrived and waits until the
    /// answer's sender is sent to or dropped.
    fn park_link(db: &Failing) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (arrive, arrived) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let held = Mutex::new(Some((arrive, wait)));
        db.before_commit(move |tx| {
            if moves_link(tx, None) {
                if let Some((arrive, wait)) = held.lock().unwrap().take() {
                    let _ = arrive.send(());
                    let _ = wait.recv();
                }
            }
            false
        });
        (arrived, go)
    }

    /// The name the tests' requests are addressed to.
    const TEST_HOST: &str = "hl.example";

    fn state(cfg: IdentityConfig) -> IdentityState {
        state_with(cfg, accounts())
    }

    fn state_with(mut cfg: IdentityConfig, auth: Arc<Accounts>) -> IdentityState {
        cfg.hosts.push(TEST_HOST.into());
        IdentityState::new(
            ServerKey::from_seed(&[5u8; 32]),
            cfg,
            auth.clone(),
            Arc::new(hxd_core::Core::new().with_admin(auth)),
        )
    }

    /// A list held damaged is refused only after what the whole lists
    /// say, so a revocation in another is still answered `revoked`; and a
    /// store that cannot be read refuses an identity a trusted registrar
    /// names, and only that.
    #[test]
    fn a_damaged_list_is_refused_after_what_the_whole_ones_say() {
        use crate::registrars::{Registrars, RegistrarsConfig, Stale};
        use hl_identity::{ListKind, SignedList};
        use hxd_core::identity_records::{CachedList, MemoryRecordCache, RecordCache};
        struct Unreadable;
        impl RecordCache for Unreadable {
            fn put(&self, _: &[u8; 32], _: &CachedList) -> Result<(), hxd_core::StoreError> {
                Ok(())
            }
            fn lists(&self, _: &[u8; 32]) -> Result<Vec<CachedList>, hxd_core::StoreError> {
                Err(hxd_core::StoreError("unreadable".into()))
            }
            fn hold_superseded(
                &self,
                _: &[u8; 32],
                _: &CachedList,
            ) -> Result<(), hxd_core::StoreError> {
                Ok(())
            }
            fn superseded(&self, _: &[u8; 32]) -> Result<Vec<CachedList>, hxd_core::StoreError> {
                Ok(Vec::new())
            }
            fn release_superseded(&self, _: &[u8; 32]) -> Result<(), hxd_core::StoreError> {
                Ok(())
            }
            fn first_seen(&self, _: &[u8; 32], now: u64) -> Result<u64, hxd_core::StoreError> {
                Ok(now)
            }
            fn keep_epoch(
                &self,
                _: &[u8; 32],
                _: &hxd_core::identity_records::KeptEpoch,
            ) -> Result<(), hxd_core::StoreError> {
                Ok(())
            }
            fn replace_epoch(
                &self,
                _: &[u8; 32],
                _: &hxd_core::identity_records::KeptEpoch,
            ) -> Result<(), hxd_core::StoreError> {
                Ok(())
            }
            fn epochs(
                &self,
                _: &[u8; 32],
            ) -> Result<Vec<hxd_core::identity_records::KeptEpoch>, hxd_core::StoreError>
            {
                Ok(Vec::new())
            }
            fn identities_with_epochs(&self) -> Result<Vec<[u8; 32]>, hxd_core::StoreError> {
                Ok(Vec::new())
            }
        }
        let (a, b) = (
            ServerKey::from_seed(&[3; 32]),
            ServerKey::from_seed(&[4; 32]),
        );
        let id = IdentityKey::from_seed(&[1; 32]);
        let (phone, laptop) = (
            DeviceKey::from_seed(&[101; 32]),
            DeviceKey::from_seed(&[102; 32]),
        );
        let fp = id.fingerprint();
        let now = hxd_core::clock::Clock::default().unix();
        let revoked = hl_identity::DeviceRevocation {
            identity: id.public(),
            device: phone.public(),
            time: now,
            until: now + 3600,
            reason: None,
            signer: None,
            signer_cert: None,
        }
        .sign(&id)
        .unwrap();
        let page = SignedList {
            registrar: "a.example".into(),
            issued: now,
            expires: u64::MAX,
            fingerprint: Some(fp.0),
            since: None,
            more: false,
            entries: vec![(1, revoked)],
        }
        .sign(ListKind::Records, &a);
        // B's list damaged two ways: cut short, and whole under B's key
        // with the key stored beside it flipped, which would otherwise
        // read as a key the operator has replaced.
        let whole_b = SignedList {
            registrar: "b.example".into(),
            issued: now,
            expires: u64::MAX,
            fingerprint: Some(fp.0),
            since: None,
            more: false,
            entries: vec![],
        }
        .sign(ListKind::Records, &b);
        let mut flipped = b.public();
        flipped[0] ^= 1;
        let held = |b_pages: Vec<Vec<u8>>, b_key: PublicKey| {
            let held = MemoryRecordCache::default();
            for (host, pages, key) in [
                ("a.example", vec![page.clone()], a.public()),
                ("b.example", b_pages, b_key),
            ] {
                let list = CachedList {
                    registrar: host.into(),
                    pages,
                    keys: vec![(key, None)],
                    fetched: now,
                };
                held.put(&fp.0, &list).unwrap();
            }
            Arc::new(held)
        };
        let st = |cache: Arc<dyn RecordCache>| {
            let cfg = RegistrarsConfig {
                keys: HashMap::from([
                    ("a.example".to_owned(), a.public()),
                    ("b.example".to_owned(), b.public()),
                ]),
                trusted: Vec::new(),
                urls: HashMap::new(),
                timeout: Duration::from_secs(1),
                max_age: Duration::from_secs(3600),
                stale: Stale::Cached,
                user_agent: String::new(),
            };
            let registrars = Registrars::new(cfg, cache, hxd_core::clock::Clock::default());
            state(IdentityConfig::default()).with_registrars(Arc::new(registrars))
        };
        let cert = |dev: &DeviceKey| {
            let signed = DeviceCert::for_device(&id, dev, now - 5, cert::RECOMMENDED_LIFETIME)
                .unwrap()
                .sign(&id);
            DeviceCert::parse(&signed).unwrap()
        };
        let bare = Card::parse(&Card::new(&id, "alice", now).sign(&id, vec![]).unwrap()).unwrap();

        let answer = |st: &IdentityState, card: &Card, dev| {
            let found = st.registrars.as_ref().map(|r| records_of(r, card, now));
            st.apply_records(card, &cert(dev), found, 0)
                .map(|_| ())
                .map_err(AuthRefused::code)
        };
        for (case, damaged) in [
            ("cut short", held(vec![], b.public())),
            ("its key flipped", held(vec![whole_b], flipped)),
        ] {
            let damaged = st(damaged);
            assert_eq!(answer(&damaged, &bare, &phone), Err("revoked"), "{case}");
            assert_eq!(answer(&damaged, &bare, &laptop), Err("denied"), "{case}");
        }

        let unreadable = st(Arc::new(Unreadable));
        assert_eq!(
            answer(&unreadable, &bare, &laptop),
            Ok(()),
            "named by no registrar"
        );
        let att = Attestation {
            identity: id.public(),
            registrar: "a.example".into(),
            registrar_key: a.public(),
            handle: "alice".into(),
            registered: now,
            issued: now,
            expires: now + 3600,
            level: None,
        };
        let attested = Card::new(&id, "alice", now)
            .sign(&id, vec![att.signed_value(&a)])
            .unwrap();
        let attested = Card::parse(&attested).unwrap();
        assert_eq!(answer(&unreadable, &attested, &laptop), Err("denied"));
    }

    /// A device floor that cannot be read refuses, with registrars trusted
    /// or none, while the lists beside it read: it may hold a floor.
    #[test]
    fn a_floor_that_cannot_be_read_refuses() {
        use crate::registrars::{Registrars, RegistrarsConfig, Stale};
        use hxd_core::identity_records::{CachedList, KeptEpoch, MemoryRecordCache, RecordCache};
        struct NoFloor(MemoryRecordCache, bool);
        impl RecordCache for NoFloor {
            fn put(&self, i: &[u8; 32], l: &CachedList) -> Result<(), hxd_core::StoreError> {
                self.0.put(i, l)
            }
            fn lists(&self, i: &[u8; 32]) -> Result<Vec<CachedList>, hxd_core::StoreError> {
                self.0.lists(i)
            }
            fn hold_superseded(
                &self,
                i: &[u8; 32],
                l: &CachedList,
            ) -> Result<(), hxd_core::StoreError> {
                self.0.hold_superseded(i, l)
            }
            fn superseded(&self, i: &[u8; 32]) -> Result<Vec<CachedList>, hxd_core::StoreError> {
                self.0.superseded(i)
            }
            fn release_superseded(&self, i: &[u8; 32]) -> Result<(), hxd_core::StoreError> {
                self.0.release_superseded(i)
            }
            fn first_seen(&self, i: &[u8; 32], now: u64) -> Result<u64, hxd_core::StoreError> {
                self.0.first_seen(i, now)
            }
            fn keep_epoch(&self, i: &[u8; 32], k: &KeptEpoch) -> Result<(), hxd_core::StoreError> {
                self.0.keep_epoch(i, k)
            }
            fn replace_epoch(
                &self,
                i: &[u8; 32],
                k: &KeptEpoch,
            ) -> Result<(), hxd_core::StoreError> {
                self.0.replace_epoch(i, k)
            }
            fn epochs(&self, i: &[u8; 32]) -> Result<Vec<KeptEpoch>, hxd_core::StoreError> {
                match self.1 {
                    true => self.0.epochs(i),
                    false => Err(hxd_core::StoreError("unreadable".into())),
                }
            }
            fn identities_with_epochs(&self) -> Result<Vec<[u8; 32]>, hxd_core::StoreError> {
                self.0.identities_with_epochs()
            }
        }
        let id = IdentityKey::from_seed(&[1; 32]);
        let now = hxd_core::clock::Clock::default().unix();
        let signed = DeviceCert::for_device(
            &id,
            &DeviceKey::from_seed(&[101; 32]),
            now - 5,
            cert::RECOMMENDED_LIFETIME,
        )
        .unwrap()
        .sign(&id);
        let cert = DeviceCert::parse(&signed).unwrap();
        let card = Card::parse(&Card::new(&id, "alice", now).sign(&id, vec![]).unwrap()).unwrap();
        for readable in [true, false] {
            let cache = Arc::new(NoFloor(MemoryRecordCache::default(), readable));
            let core = Arc::new(hxd_core::Core::new().with_record_cache(cache.clone()));
            let mut cfg = IdentityConfig::default();
            cfg.hosts.push(TEST_HOST.into());
            let bare = IdentityState::new(ServerKey::from_seed(&[5; 32]), cfg, accounts(), core);
            let registrars = Registrars::new(
                RegistrarsConfig {
                    keys: HashMap::new(),
                    trusted: vec!["a.example".into()],
                    urls: HashMap::new(),
                    timeout: Duration::from_secs(1),
                    max_age: Duration::from_secs(3600),
                    stale: Stale::Cached,
                    user_agent: String::new(),
                },
                cache,
                hxd_core::clock::Clock::default(),
            );
            let mut cfg = IdentityConfig::default();
            cfg.hosts.push(TEST_HOST.into());
            let trusting = IdentityState::new(
                ServerKey::from_seed(&[5; 32]),
                cfg,
                accounts(),
                Arc::new(hxd_core::Core::new()),
            )
            .with_registrars(Arc::new(registrars));
            for (case, st) in [("no registrar", bare), ("a registrar", trusting)] {
                let answer = st
                    .standing(&card, &cert, None, Assoc::ReadOnly)
                    .err()
                    .map(AuthRefused::code);
                assert_eq!(answer == Some("denied"), !readable, "{case}: {answer:?}");
            }
        }
    }

    /// Compacting rewrites the file owner-only beside a stray temporary
    /// file, which is another writer's to finish and is left alone.
    #[cfg(unix)]
    #[test]
    fn anchors_are_compacted_owner_only_beside_a_stray() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        std::fs::write(&path, "junk\n").unwrap();
        let stray = dir.path().join("successors.tmp");
        std::fs::write(&stray, "half").unwrap();
        std::fs::set_permissions(&stray, std::fs::Permissions::from_mode(0o644)).unwrap();
        Anchors::load(path.clone());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), ANCHORS_HEADER);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&stray).unwrap(), "half");
    }

    /// The import takes the first rotation on file into a key as the live
    /// one, so a compaction keeps them in the order they came.
    #[test]
    fn a_compaction_keeps_the_rotations_in_file_order() {
        let mut keys = [1u8, 2].map(|n| Fingerprint([n; 32]));
        keys.sort_by_key(|k| std::cmp::Reverse(k.to_string()));
        let to = Fingerprint([3; 32]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let text = format!("{} => {to}\n{} => {to}\njunk\n", keys[0], keys[1]);
        std::fs::write(&path, text).unwrap();
        Anchors::load(path.clone());
        let text = std::fs::read_to_string(&path).unwrap();
        let at = |k: &Fingerprint| text.find(&format!("{k} =>")).unwrap();
        assert!(at(&keys[0]) < at(&keys[1]), "{text}");
    }

    #[test]
    fn a_rotation_is_kept_beside_the_anchors_and_refused_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let (old, new, other) = (
            IdentityKey::from_seed(&[1; 32]),
            IdentityKey::from_seed(&[2; 32]),
            IdentityKey::from_seed(&[3; 32]),
        );
        let anchors = Anchors::load(path.clone());
        anchors.commit(&old.fingerprint(), new.fingerprint().0);
        assert!(anchors.rotate(&old.fingerprint(), &new.fingerprint(), None, None));
        assert!(!anchors.rotate(&old.fingerprint(), &other.fingerprint(), None, None));

        assert_eq!(anchors.unmoved(None).len(), 1);

        // A start finishes what the rotation moves, and the file says so.
        let st = state(IdentityConfig {
            anchors: Some(AnchorsIn::File(path.clone())),
            ..Default::default()
        });
        assert!(Anchors::load(path).unmoved(None).is_empty());
        assert_eq!(st.rotated_to(&old.fingerprint()), Some(new.fingerprint()));
        assert_eq!(
            st.committed_successor(&old.fingerprint()),
            Some(new.fingerprint().0)
        );
        let dev = DeviceKey::from_seed(&[9; 32]);
        let (card, cert) = objects(&old, &dev);
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default()
            )
            .map(|_| ()),
            Err(AuthRefused::Rotated {
                successor: new.fingerprint()
            })
        );
    }

    #[test]
    fn a_successor_is_anchored_by_its_rotations_next_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let fp = |s: u8| IdentityKey::from_seed(&[s; 32]).fingerprint();
        let (k0, k1, k2, thief, other) = (fp(1), fp(2), fp(3), fp(6), fp(7));
        let anchors = Anchors::load(path.clone());
        assert!(anchors.rotate(&k0, &k1, Some(k2.0), None));
        anchors.commit(&k1, thief.0);
        assert!(anchors.rotate(&other, &thief, None, None));
        anchors.commit(&thief, k2.0);
        for anchors in [anchors, Anchors::load(path.clone())] {
            assert_eq!(
                (anchors.get(&k1), anchors.get(&thief)),
                (Some(k2.0), None),
                "a card's commitment for a successor is not taken, nor after a restart"
            );
        }
        let anchors = Anchors::load(path.clone());

        // A key anchored already, to anything but the rotation's `next`,
        // is no successor.
        let to = fp(8);
        anchors.commit(&to, thief.0);
        for (from, next) in [(fp(9), None), (fp(10), Some(k2.0))] {
            assert!(!anchors.rotate(&from, &to, next, None), "{next:?}");
        }
        assert!(anchors.rotate(&fp(11), &to, Some(thief.0), None));
        assert_eq!(Anchors::load(path).get(&to), Some(thief.0));
    }

    #[test]
    fn a_successor_takes_no_next_from_a_second_predecessor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let fp = |s: u8| IdentityKey::from_seed(&[s; 32]).fingerprint();
        let (p, b, x, y, t) = (fp(1), fp(2), fp(4), fp(5), fp(6));
        let anchors = Anchors::load(path.clone());
        assert!(anchors.rotate(&p, &b, None, None));
        assert!(
            !anchors.rotate(&x, &b, Some(t.0), None),
            "a next for a successor with none"
        );
        assert!(!anchors.rotate(&y, &b, None, None), "one that brings none");
        let (q, c) = (fp(7), fp(8));
        assert!(anchors.rotate(&q, &c, Some(t.0), None));
        assert!(
            !anchors.rotate(&fp(9), &c, Some(t.0), None),
            "even the same next"
        );
        assert!(!anchors.rotate(&fp(10), &c, None, None), "or none");
        let file = std::fs::read_to_string(&path).unwrap();
        for to in [b, c] {
            assert_eq!(file.matches(&format!("=> {to}")).count(), 1, "{file}");
        }
        assert_eq!(Anchors::load(path.clone()).get(&c), Some(t.0));

        // A file in which a second predecessor brought one.
        std::fs::write(
            &path,
            format!(
                "{p} => {b}\n{b} = {}\n{b} = next {}\n{x} => {b}\n",
                b64(&t.0),
                b64(&t.0)
            ),
        )
        .unwrap();
        assert_eq!(Anchors::load(path).get(&b), None);
    }

    #[test]
    fn a_rotation_is_checked_against_its_predecessors_commitment_as_it_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let fp = |s: u8| IdentityKey::from_seed(&[s; 32]).fingerprint();
        let (p, b, d, t) = (fp(1), fp(2), fp(3), fp(6));
        let anchors = Anchors::load(dir.path().join("successors"));
        // B => T found unanchored by `accept_rotation`, recorded only
        // after the owner's P => B anchored B to D.
        assert!(anchors.rotate(&p, &b, Some(d.0), None));
        assert!(!anchors.rotate(&b, &t, None, None));
        assert!(
            anchors.rotate(&b, &d, None, None),
            "onward to the commitment"
        );
    }

    #[test]
    fn a_rotation_into_a_key_that_has_rotated_away_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let fp = |s: u8| IdentityKey::from_seed(&[s; 32]).fingerprint();
        let (p, b, d, t) = (fp(1), fp(2), fp(3), fp(6));
        let anchors = Anchors::load(dir.path().join("successors"));
        assert!(anchors.rotate(&b, &t, None, None));
        assert!(!anchors.rotate(&p, &b, Some(d.0), None));
        assert_eq!(anchors.rotated(&p), None);
    }

    #[test]
    fn a_registrars_rotation_refused_for_its_successor_is_held_across_a_restart() {
        use hxd_core::relationships::RelationshipStore as _;
        let [k0, k1, k2, m, x] = [1, 2, 3, 4, 5].map(|s| IdentityKey::from_seed(&[s; 32]));
        let [f0, f1, f2, fm, fx] = [&k0, &k1, &k2, &m, &x].map(|k| k.fingerprint());
        type Conflict<'a> = Box<dyn Fn(&AnchorBook) + 'a>;
        let cases: [(&str, Conflict, bool); 5] = [
            (
                "successor anchored elsewhere",
                Box::new(|a| a.commit(&f1, fm.0)),
                true,
            ),
            (
                "successor already a successor",
                Box::new(|a| assert!(a.rotate(&fx, &f1, Some(f2.0), None))),
                true,
            ),
            (
                "successor rotated away",
                Box::new(|a| assert!(a.rotate(&f1, &f2, None, None))),
                true,
            ),
            (
                "predecessor anchored elsewhere",
                Box::new(|a| a.commit(&f0, fm.0)),
                false,
            ),
            (
                "successor rotated to the predecessor",
                Box::new(|a| assert!(a.rotate(&f1, &f0, None, None))),
                false,
            ),
        ];
        let record = hl_identity::Rotation {
            identity: k0.public(),
            successor: k1.public(),
            time: now_unix(),
            next: Some(f2.0),
        }
        .sign(&k0, &k1)
        .unwrap();
        for (case, conflict, held) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("successors");
            let auth = accounts();
            link_to(&auth, "alice", f0.0);
            let cfg = || IdentityConfig {
                anchors: Some(AnchorsIn::File(path.clone())),
                unattested: Unattested::Guest,
                ..Default::default()
            };
            let friends = Arc::new(hxd_core::relationships::MemoryRelationships::new());
            let mut first = cfg();
            first.hosts.push(TEST_HOST.into());
            let st = IdentityState::new(
                ServerKey::from_seed(&[5u8; 32]),
                first,
                auth.clone(),
                Arc::new(hxd_core::Core::new().with_relationships(friends.clone())),
            );
            let anchors = st.anchors.as_ref().unwrap();
            conflict(anchors);
            let anchor = anchors.get(&f1);
            // A card the successor key showed, committing to another key
            // than the rotation's `next`.
            let mut shown = Card::new(&k1, "B", now_unix());
            shown.successor = Some(fm.0);
            let shown = shown.sign(&k1, vec![]).unwrap();
            remember_card(
                &mut st.tables.lock().unwrap().cards,
                f1,
                &Card::parse(&shown).unwrap(),
                shown,
                Instant::now(),
            );

            // Shown at `auth`, it is never held.
            st.accept_rotation(f0, f1, None, "test", None, false);
            assert_eq!(st.rotated_to(&f0), None, "{case}");
            for _ in 0..2 {
                st.accept_rotation(f0, f1, Some(f2.0), "test", Some(&record), true);
            }
            assert!(!anchors.hold(&f0, &f1), "{case}");
            assert!(
                st.card(&f1).is_some(),
                "{case}: the successor's card is kept"
            );
            assert!(
                friends.rotation_from(&f0.0).unwrap().is_none(),
                "{case}: no record for friends to follow"
            );

            for st in [st, state_with(cfg(), auth.clone())] {
                assert_eq!(st.rotated_to(&f0), held.then_some(f1), "{case}");
                assert_eq!(st.anchors.as_ref().unwrap().get(&f1), anchor, "{case}");
                let dev = DeviceKey::from_seed(&[9; 32]);
                let (card, cert) = objects(&k0, &dev);
                let ch = st.issue_challenge().unwrap();
                let proof =
                    LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
                let refused = st
                    .auth_with_proof(
                        &card,
                        &cert,
                        &proof,
                        Some(TEST_HOST),
                        AuthRequest::default(),
                    )
                    .err();
                assert_eq!(
                    refused == Some(AuthRefused::Rotated { successor: f1 }),
                    held,
                    "{case}: {refused:?}"
                );
                assert_eq!(
                    auth.lookup("alice").unwrap().identity.fingerprint,
                    Some(f0.0),
                    "{case}: the account link stays"
                );
            }
        }
    }

    use hxd_core::relationships::{MemoryRelationships, RelationshipStore};

    proptest::proptest! {
        /// The file and the store take, refuse and answer every act alike,
        /// and again after a restart.
        #[test]
        fn the_file_and_the_store_answer_every_act_alike(
            acts in proptest::collection::vec(
                (0u8..6, 0u8..6, 0u8..6, proptest::option::of(0u8..6)),
                1..16,
            ),
        ) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("successors");
            let db = Arc::new(MemoryDb::new());
            let books = || {
                let accounts = Accounts::for_test(db.clone());
                let core = hxd_core::Core::new()
                    .with_admin(accounts.clone())
                    .with_relationships(db.relationships.clone());
                [
                    AnchorBook::File(Anchors::load(path.clone())),
                    AnchorBook::Store(accounts, Arc::new(core)),
                ]
            };
            let fp = |n: u8| Fingerprint([n; 32]);
            let answers = |b: &AnchorBook| {
                let each: Vec<_> = (0..6)
                    .map(fp)
                    .map(|k| {
                        (
                            (b.get(&k), b.is_successor(&k), b.rotated(&k), b.held(&k)),
                            (b.lands(&k), b.waits(&k)),
                            b.unmoved(Some(&k)).into_iter().collect::<HashSet<_>>(),
                        )
                    })
                    .collect();
                (each, b.rotated_from().into_iter().collect::<HashSet<_>>())
            };
            let live = books();
            for (what, a, b, next) in acts {
                let [file, store] = live.each_ref().map(|book| match what {
                    0..3 if a != b => book.rotate(&fp(a), &fp(b), next.map(|n| [n; 32]), None),
                    3 if a != b => book.hold(&fp(a), &fp(b)),
                    4 => {
                        book.commit(&fp(a), [b; 32]);
                        true
                    }
                    5 => book.written(&fp(a)) && book.moved(&fp(a)),
                    _ => true,
                });
                proptest::prop_assert_eq!(file, store, "{} {} {}", what, a, b);
                proptest::prop_assert_eq!(answers(&live[0]), answers(&live[1]));
            }
            live[1].write_unwritten();
            let [file, store] = books();
            proptest::prop_assert_eq!(answers(&live[0]), answers(&file));
            proptest::prop_assert_eq!(answers(&file), answers(&store));
        }
    }

    /// Where a test's rotations are kept: each test of what they move is
    /// run on both.
    #[derive(Debug)]
    enum At {
        File(tempfile::TempDir),
        Store,
    }

    impl At {
        /// The like, with nothing in it.
        fn again(&self) -> At {
            match self {
                At::File(_) => At::File(tempfile::tempdir().unwrap()),
                At::Store => At::Store,
            }
        }
    }

    fn both() -> [At; 2] {
        [At::File(tempfile::tempdir().unwrap()), At::Store]
    }

    /// A state whose core keeps friendships, with alice's account linked
    /// to the first of `keys` and each rotation between them on file.
    fn rotating_state(
        keys: &[Fingerprint],
        stored: bool,
        mut cfg: IdentityConfig,
        at: &At,
    ) -> (
        IdentityState,
        Arc<Accounts>,
        Arc<Failing>,
        Arc<MemoryRelationships>,
    ) {
        let memory = Arc::new(MemoryDb::new());
        let (auth, db) = store_accounts_on(memory.clone());
        link_to(&auth, "alice", keys[0].0);
        cfg.anchors = Some(match at {
            At::File(dir) => AnchorsIn::File(dir.path().join("successors")),
            At::Store => AnchorsIn::Store,
        });
        cfg.hosts.push(TEST_HOST.into());
        let friends = memory.relationships.clone();
        let core = hxd_core::Core::new().with_admin(auth.clone());
        let core = match stored {
            true => core.with_relationships(friends.clone()),
            false => core,
        };
        let st = IdentityState::new(
            ServerKey::from_seed(&[5u8; 32]),
            cfg,
            auth.clone(),
            Arc::new(core),
        );
        for pair in keys.windows(2) {
            assert!(st
                .anchors
                .as_ref()
                .unwrap()
                .rotate(&pair[0], &pair[1], None, None));
        }
        (st, auth, db, friends)
    }

    fn linked(auth: &Accounts) -> Option<[u8; 32]> {
        auth.lookup("alice").unwrap().identity.fingerprint
    }

    #[test]
    fn a_record_held_while_its_rotation_moves_is_kept_before_it_is_noted_moved() {
        for at in both() {
            let (k0, k1) = (
                IdentityKey::from_seed(&[1; 32]),
                IdentityKey::from_seed(&[2; 32]),
            );
            let (f0, f1) = (k0.fingerprint(), k1.fingerprint());
            let record = hl_identity::Rotation {
                identity: k0.public(),
                successor: k1.public(),
                time: now_unix(),
                next: None,
            }
            .sign(&k0, &k1)
            .unwrap();
            let (st, auth, db, friends) =
                rotating_state(&[f0, f1], true, IdentityConfig::default(), &at);
            let anchors = st.anchors.as_ref().unwrap();
            let (arrived, go) = park_link(&db);
            std::thread::scope(|t| {
                let finishing = t.spawn(|| st.finish_rotation(f0, f1, false));
                arrived.recv_timeout(Duration::from_secs(10)).unwrap();
                // As a showing whose own keep the store refused holds it.
                anchors.note_record(&f0, &f1, &record);
                go.send(()).unwrap();
                finishing.join().unwrap();
            });
            assert_eq!(linked(&auth), Some(f1.0), "it moved");
            assert_eq!(friends.rotation_from(&f0.0).unwrap(), Some((f1.0, record)));
            assert!(anchors.unmoved(None).is_empty());
        }
    }

    #[test]
    fn a_successors_file_that_is_not_utf8_loads_what_it_can_and_is_left_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let (f0, f1) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
        assert!(Anchors::load(path.clone()).rotate(&f0, &f1, None, None));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.extend_from_slice(b"\xff\xfe not a line this build wrote\n");
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(Anchors::load(path.clone()).rotated(&f0), Some(f1));
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "rewritten");
    }

    #[test]
    fn a_write_cut_short_on_file_never_loads_a_rotation_without_its_whole_record() {
        let (k0, k1) = (
            IdentityKey::from_seed(&[1; 32]),
            IdentityKey::from_seed(&[2; 32]),
        );
        let (f0, f1) = (k0.fingerprint(), k1.fingerprint());
        let record = hl_identity::Rotation {
            identity: k0.public(),
            successor: k1.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k0, &k1)
        .unwrap();
        let k2 = IdentityKey::from_seed(&[3; 32]);
        let (g0, g1) = (k1.fingerprint(), k2.fingerprint());
        let next = hl_identity::Rotation {
            identity: k1.public(),
            successor: k2.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k1, &k2)
        .unwrap();
        for write in ["rotated with it", "noted after"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("successors");
            if write == "noted after" {
                assert!(Anchors::load(path.clone()).rotate(&f0, &f1, None, None));
            }
            let before = std::fs::read(&path).map_or(0, |b| b.len());
            let anchors = Anchors::load(path.clone());
            match write {
                "noted after" => anchors.note_record(&f0, &f1, &record),
                _ => assert!(anchors.rotate(&f0, &f1, Some([3; 32]), Some(&record))),
            }
            let whole = std::fs::read(&path).unwrap();
            for cut in before..=whole.len() {
                let cut_path = dir.path().join(format!("cut-{cut}"));
                std::fs::write(&cut_path, &whole[..cut]).unwrap();
                let anchors = Anchors::load(cut_path);
                let held = anchors.record(&f0);
                assert!(
                    held.as_ref().is_none_or(|r| *r == record),
                    "{write}, cut at {cut}: a record cut short"
                );
                if write == "rotated with it" && anchors.rotated(&f0).is_some() {
                    assert!(held.is_some(), "{write}, cut at {cut}: no record");
                }
                if cut == whole.len() {
                    assert!(held.is_some(), "{write}: the whole file holds it");
                }
                // And a whole write after it is read whole.
                let later_path = dir.path().join(format!("later-{cut}"));
                std::fs::write(&later_path, &whole[..cut]).unwrap();
                let mut later = Anchors::load(dir.path().join(format!("empty-{cut}")));
                later.path = later_path.clone();
                assert!(later.rotate(&g0, &g1, None, Some(&next)));
                assert_eq!(
                    Anchors::load(later_path).record(&g0),
                    Some(next.clone()),
                    "{write}, cut at {cut}: the write after it"
                );
            }
        }
    }

    #[test]
    fn a_held_record_kept_by_a_later_showing_is_kept_no_more() {
        let (k0, k1) = (
            IdentityKey::from_seed(&[1; 32]),
            IdentityKey::from_seed(&[2; 32]),
        );
        let (f0, f1) = (k0.fingerprint(), k1.fingerprint());
        let record = hl_identity::Rotation {
            identity: k0.public(),
            successor: k1.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k0, &k1)
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let auth = accounts();
        link_to(&auth, "alice", f0.0);
        let friends = Arc::new(MemoryRelationships::new());
        let failing = Arc::new(hxd_core::relationships::failing::Failing::new(
            friends.clone(),
        ));
        let start = || {
            let mut cfg = IdentityConfig {
                anchors: Some(AnchorsIn::File(path.clone())),
                ..Default::default()
            };
            cfg.hosts.push(TEST_HOST.into());
            let core = hxd_core::Core::new().with_relationships(failing.clone());
            IdentityState::new(
                ServerKey::from_seed(&[5; 32]),
                cfg,
                auth.clone(),
                Arc::new(core),
            )
        };
        let st = start();
        failing.fail_next("keep_rotation");
        st.accept_rotation(f0, f1, None, "test", Some(&record), false);
        assert_eq!(failing.failed(), Some("keep_rotation"));
        assert!(st.anchors.as_ref().unwrap().record(&f0).is_some(), "held");
        assert_eq!(linked(&auth), Some(f0.0), "not moved");

        st.accept_rotation(f0, f1, None, "test", Some(&record), false);
        assert_eq!(friends.rotation_from(&f0.0).unwrap(), Some((f1.0, record)));
        assert_eq!(st.anchors.as_ref().unwrap().record(&f0), None);
        assert_eq!(
            Anchors::load(path.clone()).record(&f0),
            None,
            "kept on file"
        );

        // A start that would fail a keep has none to make, and moves it.
        failing.fail_next("keep_rotation");
        start();
        assert_eq!(failing.failed(), None);
        assert_eq!(linked(&auth), Some(f1.0));
    }

    #[test]
    fn a_rotation_record_the_store_refused_is_kept_by_a_later_finish() {
        let (k0, k1) = (
            IdentityKey::from_seed(&[1; 32]),
            IdentityKey::from_seed(&[2; 32]),
        );
        let (f0, f1) = (k0.fingerprint(), k1.fingerprint());
        let record = hl_identity::Rotation {
            identity: k0.public(),
            successor: k1.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k0, &k1)
        .unwrap();
        let shown = ["with its rotation", "before it moved", "after it moved"];
        let retried = ["a tick", "a restart", "a restart that compacts"];
        for case in shown
            .iter()
            .flat_map(|s| retried.map(|r| format!("{r}, shown {s}")))
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("successors");
            let auth = accounts();
            link_to(&auth, "alice", f0.0);
            let friends = Arc::new(MemoryRelationships::new());
            let failing = Arc::new(hxd_core::relationships::failing::Failing::new(
                friends.clone(),
            ));
            let start = |store: Arc<dyn hxd_core::relationships::RelationshipStore>| {
                let mut cfg = IdentityConfig {
                    anchors: Some(AnchorsIn::File(path.clone())),
                    ..Default::default()
                };
                cfg.hosts.push(TEST_HOST.into());
                let core = hxd_core::Core::new().with_relationships(store);
                IdentityState::new(
                    ServerKey::from_seed(&[5; 32]),
                    cfg,
                    auth.clone(),
                    Arc::new(core),
                )
            };
            let st = start(failing.clone());
            if case.ends_with("before it moved") {
                failing.fail_from(1);
            }
            if !case.ends_with("with its rotation") {
                st.accept_rotation(f0, f1, None, "test", None, false);
            }
            failing.fail_next("keep_rotation");
            st.accept_rotation(f0, f1, None, "test", Some(&record), false);
            failing.fail_nth(0);
            assert_eq!(st.rotated_to(&f0), Some(f1), "{case}");
            assert_eq!(friends.rotation_from(&f0.0).unwrap(), None, "{case}");
            match case {
                _ if case.starts_with("a tick") => st.owed_tick(),
                _ => {
                    // Compacted by a start whose finish fails too.
                    if case.contains("compacts") {
                        let text = std::fs::read_to_string(&path).unwrap();
                        std::fs::write(&path, text + "junk\n").unwrap();
                        failing.fail_next("keep_rotation");
                        start(failing.clone());
                        failing.fail_nth(0);
                        let text = std::fs::read_to_string(&path).unwrap();
                        assert!(!text.contains("junk"), "{case}");
                    }
                    start(friends.clone());
                }
            }
            assert_eq!(
                friends.rotation_from(&f0.0).unwrap(),
                Some((f1.0, record.clone())),
                "{case}"
            );
            assert_eq!(linked(&auth), Some(f1.0), "{case}");
            assert_eq!(
                Anchors::load(path.clone()).record(&f0),
                None,
                "{case}: kept"
            );
        }
    }

    #[test]
    fn a_record_whose_rotation_never_landed_leaves_the_next_rotation_its_own() {
        let (ka, kb, kc) = (
            IdentityKey::from_seed(&[1; 32]),
            IdentityKey::from_seed(&[2; 32]),
            IdentityKey::from_seed(&[3; 32]),
        );
        let (fa, fb, fc) = (ka.fingerprint(), kb.fingerprint(), kc.fingerprint());
        let rotation = |to: &IdentityKey| {
            hl_identity::Rotation {
                identity: ka.public(),
                successor: to.public(),
                time: now_unix(),
                next: None,
            }
            .sign(&ka, to)
            .unwrap()
        };
        let (to_b, to_c) = (rotation(&kb), rotation(&kc));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        // A->B's record line, whose rotation line a cut write never wrote.
        std::fs::write(&path, format!("{fa} => record {fb} {}\n", b64(&to_b))).unwrap();
        let auth = accounts();
        link_to(&auth, "alice", fa.0);
        let friends = Arc::new(MemoryRelationships::new());
        let failing = Arc::new(hxd_core::relationships::failing::Failing::new(
            friends.clone(),
        ));
        let start = |store: Arc<dyn hxd_core::relationships::RelationshipStore>| {
            let mut cfg = IdentityConfig {
                anchors: Some(AnchorsIn::File(path.clone())),
                ..Default::default()
            };
            cfg.hosts.push(TEST_HOST.into());
            let core = hxd_core::Core::new().with_relationships(store);
            IdentityState::new(
                ServerKey::from_seed(&[5; 32]),
                cfg,
                auth.clone(),
                Arc::new(core),
            )
        };
        let st = start(failing.clone());
        failing.fail_next("keep_rotation");
        st.accept_rotation(fa, fc, None, "test", Some(&to_c), false);
        assert_eq!(failing.failed(), Some("keep_rotation"));
        assert_eq!(st.rotated_to(&fa), Some(fc));
        assert_eq!(linked(&auth), Some(fa.0), "not moved without its record");

        start(friends.clone());
        assert_eq!(friends.rotation_from(&fa.0).unwrap(), Some((fc.0, to_c)));
        assert_eq!(linked(&auth), Some(fc.0));
    }

    #[test]
    fn a_rotation_overtaken_by_its_successors_leaves_the_link_where_the_rest_went() {
        for at in both() {
            let (a, b, c) = (
                Fingerprint([1; 32]),
                Fingerprint([2; 32]),
                Fingerprint([3; 32]),
            );
            let (st, auth, db, _) = rotating_state(&[a, b], true, IdentityConfig::default(), &at);
            let (arrived, go) = park_link(&db);
            std::thread::scope(|t| {
                let first = t.spawn(|| st.finish_rotation(a, b, false));
                arrived.recv_timeout(Duration::from_secs(10)).unwrap();
                // B's rotation on, while A's link waits to move.
                let onward = t.spawn(|| {
                    assert!(st.anchors.as_ref().unwrap().rotate(&b, &c, None, None));
                    st.finish_rotation(b, c, false)
                });
                let until = Instant::now() + Duration::from_millis(300);
                while !onward.is_finished() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(5));
                }
                go.send(()).unwrap();
                first.join().unwrap();
                onward.join().unwrap();
            });
            assert_eq!(linked(&auth), Some(c.0), "the link at the end of the chain");
            assert!(st.anchors.as_ref().unwrap().unmoved(None).is_empty());
        }
    }

    #[test]
    fn a_rotation_recorded_after_a_pass_listed_its_own_holds_it_back() {
        for at in both() {
            let [a, b, c] = [1u8, 2, 3].map(|s| Fingerprint([s; 32]));
            let (st, auth, _, _) = rotating_state(&[a, b], true, IdentityConfig::default(), &at);
            add(&auth, row_granting("yan", AccessBits::empty()), false);
            link_to(&auth, "yan", b.0);
            let anchors = st.anchors.as_ref().unwrap();
            let listed = anchors.unmoved(None);
            assert_eq!(listed, [(a, b)]);
            // As `accept_rotation(B, C)` records it, before its own finish.
            assert!(anchors.rotate(&b, &c, None, None));
            for (from, to) in listed {
                st.finish_rotation(from, to, false);
            }
            let of = |login| auth.lookup(login).unwrap().identity.fingerprint;
            assert_eq!(
                of("alice"),
                Some(a.0),
                "alice's does not take C ahead of yan's"
            );
            st.finish_rotations(None, false);
            assert_eq!(anchors.unmoved(None), waiting(&at, (a, b)), "both done");
            assert_eq!(of("yan"), Some(c.0));
            assert_eq!(
                of("alice"),
                Some(a.0),
                "the key yan's account holds is not taken"
            );
        }
    }

    #[test]
    fn a_rotation_whose_link_cannot_move_moves_nothing_and_is_finished_later() {
        for at in both() {
            let (a, b) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
            let (st, auth, db, friends) =
                rotating_state(&[a, b], true, IdentityConfig::default(), &at);
            fail_link(&db, true);
            st.finish_rotation(a, b, false);
            let anchors = st.anchors.as_ref().unwrap();
            assert_eq!(anchors.unmoved(None), [(a, b)], "not done");
            assert_eq!(linked(&auth), Some(a.0), "the link stays");
            assert_eq!(friends.moved(&a.0).unwrap(), a.0, "nothing moved");
            fail_link(&db, false);
            st.finish_rotations(None, false);
            assert!(anchors.unmoved(None).is_empty(), "done");
            assert_eq!(linked(&auth), Some(b.0), "the link moved");
            assert_eq!(friends.moved(&a.0).unwrap(), b.0, "the rest moved");
        }
    }

    /// A rotation the store refuses is refused to its predecessor and
    /// moves nothing, which a restart would then have no reason for; the
    /// tick writes it, a held one and a commitment too.
    #[test]
    fn a_rotation_the_store_refuses_moves_nothing_until_the_tick_writes_it() {
        use hxd_core::account_store::AccountStore;
        use std::sync::atomic::Ordering;
        let [a, b, c, d, e] = [1u8, 2, 3, 4, 5].map(|s| Fingerprint([s; 32]));
        let (st, auth, db, _) = rotating_state(&[a], true, IdentityConfig::default(), &At::Store);
        db.fail.store(u32::MAX, Ordering::SeqCst);
        st.accept_rotation(a, b, None, "test", None, false);
        st.accept_rotation(c, b, None, "test", None, true);
        st.anchors.as_ref().unwrap().commit(&d, e.0);
        st.owed_tick();
        assert_eq!((st.rotated_to(&a), st.rotated_to(&c)), (Some(b), Some(b)));
        assert_eq!(st.committed_successor(&d), Some(e.0));
        // The link alone could be written now.
        db.fail.store(0, Ordering::SeqCst);
        db.before_commit(|tx| tx.parts.iter().any(|p| matches!(p, TxPart::Rotation(_))));
        st.finish_rotations(None, false);
        assert_eq!(linked(&auth), Some(a.0), "nothing moved");
        db.before_commit(|_| false);
        st.owed_tick();
        assert_eq!(linked(&auth), Some(b.0), "moved");
        let kept = db.load().unwrap();
        let states = [a, c].map(|k| kept.rotations[&k.0].state.code());
        assert_eq!(states, [1, 2], "one moved, one held");
        assert!(kept.anchors.contains_key(&d.0));
    }

    /// The predecessor is refused and what it left here is gone before the
    /// store is asked to write its rotation, held or not.
    #[test]
    fn a_predecessor_is_put_out_before_its_rotation_is_written() {
        let [k, to] = [1u8, 2].map(|s| IdentityKey::from_seed(&[s; 32]));
        let (from, to) = (k.fingerprint(), to.fingerprint());
        for held in [false, true] {
            let (st, _, db, _) =
                rotating_state(&[from], true, IdentityConfig::default(), &At::Store);
            if held {
                st.anchors.as_ref().unwrap().commit(&to, [9; 32]);
            }
            let (bytes, _) = objects(&k, &DeviceKey::from_seed(&[9; 32]));
            let card = Card::parse(&bytes).unwrap();
            remember_card(
                &mut st.tables.lock().unwrap().cards,
                from,
                &card,
                bytes,
                Instant::now(),
            );
            let st = Arc::new(st);
            let (seen, told) = std::sync::mpsc::channel();
            let at = Arc::downgrade(&st);
            db.before_commit(move |tx| {
                if tx.parts.iter().any(|p| matches!(p, TxPart::Rotation(_))) {
                    let st = at.upgrade().unwrap();
                    let refused = st.core.refuses(&hxd_core::CertRef {
                        identity: from.0,
                        device: [9; 32],
                        epoch: 0,
                    });
                    let _ = seen.send((refused, st.card(&from).is_none()));
                }
                false
            });
            st.accept_rotation(from, to, None, "test", None, true);
            assert_eq!(st.anchors.as_ref().unwrap().held(&from), held);
            assert_eq!(told.try_recv(), Ok((true, true)), "held {held}");
        }
    }

    /// A record shown for a rotation the store has not taken is kept with
    /// it and never before: one alone would keep the key from being held
    /// once a restart forgot the rotation.
    #[test]
    fn a_record_is_never_kept_before_its_rotation() {
        let [k0, k1] = [1u8, 2].map(|s| IdentityKey::from_seed(&[s; 32]));
        let (f0, f1) = (k0.fingerprint(), k1.fingerprint());
        let record = hl_identity::Rotation {
            identity: k0.public(),
            successor: k1.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k0, &k1)
        .unwrap();
        let (st, auth, db, friends) =
            rotating_state(&[f0], true, IdentityConfig::default(), &At::Store);
        db.before_commit(|tx| tx.parts.iter().any(|p| matches!(p, TxPart::Rotation(_))));
        st.accept_rotation(f0, f1, None, "test", None, false);
        st.accept_rotation(f0, f1, None, "test", Some(&record), false);
        assert_eq!(friends.rotation_from(&f0.0).unwrap(), None);
        db.before_commit(|_| false);
        st.owed_tick();
        assert_eq!(friends.rotation_from(&f0.0).unwrap(), Some((f1.0, record)));
        assert_eq!(linked(&auth), Some(f1.0));
    }

    #[test]
    fn a_rotation_an_unfinished_delete_held_up_is_finished_by_the_owed_tick() {
        use hxd_core::account_store::AccountStore;
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (Fingerprint([1; 32]), Fingerprint([2; 32]));
        let db = Arc::new(MemoryDb::new());
        let mut parts = hxd_core::accounts::account_parts("alice", AccessBits::empty(), Some(a.0));
        parts.extend(hxd_core::accounts::account_parts(
            "bob",
            AccessBits::empty(),
            Some(b.0),
        ));
        let expect = Vec::new();
        db.commit(&StoreTx { expect, parts }).unwrap();
        // Bob's delete, of an account linking the key alice's rotates
        // to, made by a server that stopped before any of its jobs ran.
        let deleting = Accounts::for_test(db.clone());
        let core = hxd_core::Core::new().with_admin(deleting);
        core.operator_account_delete("bob").unwrap();
        drop(core);
        // The server started again, its writers yet to be ticked.
        let accounts = Accounts::for_test(db.clone());
        let core = hxd_core::Core::new()
            .with_admin(accounts.clone())
            .with_job_writers(db.clone(), Default::default());
        accounts
            .install_through(core.job_outbox().unwrap())
            .unwrap();
        let cfg = IdentityConfig {
            anchors: Some(AnchorsIn::File(dir.path().join("successors"))),
            hosts: vec![TEST_HOST.into()],
            ..Default::default()
        };
        let st = IdentityState::new(
            ServerKey::from_seed(&[5u8; 32]),
            cfg,
            accounts.clone(),
            Arc::new(core),
        );
        assert!(st.anchors.as_ref().unwrap().rotate(&a, &b, None, None));
        st.finish_rotations(None, false);
        let linking = || accounts.find_by_fingerprint(&b.0).unwrap().map(|x| x.login);
        assert_eq!(linking(), None, "held by the delete");
        let purges = || accounts.undone_jobs(&hxd_core::outbox::StoreName::ALL);
        assert!(purges() > 0, "its purges owed");
        // Ticked until it lands: the writers finish the jobs a tick
        // hands them on threads of their own.
        let until = Instant::now() + Duration::from_secs(10);
        while linking().is_none() && Instant::now() < until {
            st.owed_tick();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(linking().as_deref(), Some("alice"), "landed by the tick");
        assert_eq!(purges(), 0, "its purges done");
    }

    /// Z->A and A->B pending behind B->C, which finished, each landing
    /// through a rotation not yet finished when it was asked: what both
    /// move lands on C, with a relationship store to say where B's rows
    /// went or without one.
    fn pending_behind_its_successor(
        stored: bool,
        cfg: IdentityConfig,
        at: &At,
    ) -> (IdentityState, Arc<Accounts>, Arc<Failing>, Fingerprint) {
        let keys = [1u8, 2, 3, 4].map(|s| IdentityKey::from_seed(&[s; 32]).fingerprint());
        let [z, a, b, c] = keys;
        let (st, auth, db, _) = rotating_state(&keys, stored, cfg, at);
        st.finish_rotation(z, a, false);
        st.finish_rotation(a, b, false);
        st.finish_rotation(b, c, false);
        let pending: HashSet<_> = st
            .anchors
            .as_ref()
            .unwrap()
            .unmoved(None)
            .into_iter()
            .collect();
        assert_eq!(pending, HashSet::from([(z, a), (a, b)]));
        (st, auth, db, c)
    }

    #[test]
    fn a_successor_further_on_waits_for_the_pending_rotations_that_land_on_it() {
        let each = both()
            .into_iter()
            .flat_map(|at| [true, false].map(|s| (s, at.again())));
        for (stored, at) in each {
            let cfg = IdentityConfig {
                new_accounts: NewAccounts::Create,
                unattested: Unattested::Allow,
                ..Default::default()
            };
            let (st, auth, db, c) = pending_behind_its_successor(stored, cfg, &at);
            let (id, dev) = (
                IdentityKey::from_seed(&[4; 32]),
                DeviceKey::from_seed(&[9; 32]),
            );
            let (card, cert) = objects(&id, &dev);
            let auth_c = || {
                let proof = proof_for(&st, &dev);
                st.auth_with_proof(
                    &card,
                    &cert,
                    &proof,
                    Some(TEST_HOST),
                    AuthRequest::default(),
                )
                .map(|(_, ident)| ident.account)
            };
            let accounts = || auth.list_accounts().unwrap().len();
            let before = accounts();
            fail_link(&db, true);
            assert_eq!(
                auth_c(),
                Err(AuthRefused::Backend),
                "{stored}: refused while they wait"
            );
            assert_eq!(accounts(), before, "{stored}: no second account");
            fail_link(&db, false);
            assert_eq!(auth_c(), Ok(Some("alice".into())), "{stored}");
            assert_eq!(accounts(), before, "{stored}: no second account");
            assert_eq!(linked(&auth), Some(c.0), "{stored}");
        }
    }

    #[test]
    fn finishing_the_rotations_to_a_key_finishes_those_that_land_on_it() {
        let each = both()
            .into_iter()
            .flat_map(|at| [true, false].map(|s| (s, at.again())));
        for (stored, at) in each {
            let (st, auth, _, c) =
                pending_behind_its_successor(stored, IdentityConfig::default(), &at);
            st.finish_rotations(Some(&c), false);
            let left = st.anchors.as_ref().unwrap().unmoved(None);
            assert!(left.is_empty(), "{stored}: {left:?}");
            assert_eq!(linked(&auth), Some(c.0), "{stored}");
        }
    }

    #[test]
    fn a_rotation_through_one_that_did_not_finish_waits_for_it() {
        for at in both() {
            let keys = [1u8, 2, 3].map(|s| Fingerprint([s; 32]));
            let [a, b, c] = keys;
            let (st, auth, db, _) = rotating_state(&keys, true, IdentityConfig::default(), &at);
            add(&auth, row_granting("yan", AccessBits::empty()), false);
            link_to(&auth, "yan", b.0);
            let anchors = st.anchors.as_ref().unwrap();
            let of = |login| auth.lookup(login).unwrap().identity.fingerprint;
            db.before_commit(|tx| moves_link(tx, Some("yan")));
            st.finish_rotations(None, false);
            assert_eq!(of("alice"), Some(a.0), "alice's waits for yan's");
            assert_eq!(anchors.unmoved(None).len(), 2, "neither done");
            db.before_commit(|_| false);
            st.finish_rotations(None, false);
            assert_eq!(anchors.unmoved(None), waiting(&at, (a, b)), "both done");
            assert_eq!(of("yan"), Some(c.0));
            assert_eq!(
                of("alice"),
                Some(a.0),
                "the key yan's account holds is not taken"
            );
        }
    }

    /// A rotation onto a key another account links brings that account
    /// nothing, and keeps nobody out of it; once the key is given up, the
    /// rotation's own account is there for it.
    #[test]
    fn an_account_whose_key_another_rotates_onto_still_logs_in() {
        for at in both() {
            let [k0, k1] = [1u8, 2].map(|s| IdentityKey::from_seed(&[s; 32]));
            let (a, b) = (k0.fingerprint(), k1.fingerprint());
            let (st, auth, _, _) = rotating_state(&[a, b], true, IdentityConfig::default(), &at);
            add(&auth, row_granting("yan", AccessBits::empty()), true);
            link_to(&auth, "yan", b.0);
            let dev = DeviceKey::from_seed(&[9; 32]);
            let (card, cert) = objects(&k1, &dev);
            let login = || {
                let proof = proof_for(&st, &dev);
                let req = AuthRequest::default();
                (st.auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), req))
                    .map(|(_, ident)| ident.account)
            };
            for _ in 0..2 {
                assert_eq!(login(), Ok(Some("yan".into())), "{at:?}");
                st.finish_rotations(None, false);
            }
            if let At::Store = at {
                (st.core.account_unlink(&b.0, None)).unwrap();
                assert_eq!(login(), Ok(Some("alice".into())));
            }
        }
    }

    #[test]
    fn a_rotation_drops_a_cached_successor_card_that_disagrees_with_its_next() {
        for (shown, kept) in [(6u8, false), (3, true)] {
            let dir = tempfile::tempdir().unwrap();
            let st = state(IdentityConfig {
                anchors: Some(AnchorsIn::File(dir.path().join("successors"))),
                unattested: Unattested::Guest,
                ..Default::default()
            });
            let [p, b, d, other] = [1, 2, 3, 6].map(|s| IdentityKey::from_seed(&[s; 32]));
            let committed = if shown == 3 { &d } else { &other };
            // The successor key signs in first, with no standing here.
            let dev = DeviceKey::from_seed(&[9; 32]);
            let (_, cert) = objects(&b, &dev);
            let mut card = Card::new(&b, "B", now_unix());
            card.successor = Some(committed.fingerprint().0);
            let card = card.sign(&b, vec![]).unwrap();
            let ch = st.issue_challenge().unwrap();
            let proof =
                LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
            assert!(st.card(&b.fingerprint()).is_some());

            st.accept_rotation(
                p.fingerprint(),
                b.fingerprint(),
                Some(d.fingerprint().0),
                "test",
                None,
                false,
            );
            assert_eq!(st.rotated_to(&p.fingerprint()), Some(b.fingerprint()));
            assert_eq!(st.card(&b.fingerprint()).is_some(), kept, "{shown}");
        }
    }

    #[test]
    fn a_successors_anchor_from_an_older_build_is_not_the_consent() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("successors");
        let [k0, k1, k2, thief] = [1, 2, 3, 6].map(|s| IdentityKey::from_seed(&[s; 32]));
        let (f0, f1, f2, ft) = (
            k0.fingerprint(),
            k1.fingerprint(),
            k2.fingerprint(),
            thief.fingerprint(),
        );
        // An older build anchored the first card the successor key showed.
        std::fs::write(
            &path,
            format!(
                "{ANCHORS_HEADER}{f0} => {f1}\n{f0} => {f1} moved\n{f1} = {}\n",
                b64(&ft.0)
            ),
        )
        .unwrap();
        let st = state(IdentityConfig {
            anchors: Some(AnchorsIn::File(path.clone())),
            unattested: Unattested::Guest,
            ..Default::default()
        });
        let dev = DeviceKey::from_seed(&[9; 32]);
        let (card, cert) = objects(&thief, &dev);
        let stolen = hl_identity::Rotation {
            identity: k1.public(),
            successor: thief.public(),
            time: now_unix(),
            next: None,
        }
        .sign(&k1, &thief)
        .unwrap();
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        let req = AuthRequest {
            rotation: Some(&stolen),
            ..AuthRequest::default()
        };
        let _ = st.auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), req);
        assert_eq!(st.rotated_to(&f1), None, "the thief's rotation was taken");
        assert_eq!(st.committed_successor(&f1), None);
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains(&b64(&ft.0)));

        // A rotation's `next` stands across a reload and a compaction.
        std::fs::write(&path, "junk\n").unwrap();
        let anchors = Anchors::load(path.clone());
        assert!(anchors.rotate(&f0, &f1, Some(f2.0), None));
        std::fs::write(&path, std::fs::read_to_string(&path).unwrap() + "junk\n").unwrap();
        for _ in 0..2 {
            assert_eq!(Anchors::load(path.clone()).get(&f1), Some(f2.0));
        }
        assert!(!std::fs::read_to_string(&path).unwrap().contains("junk"));
    }

    fn objects(id: &IdentityKey, dev: &DeviceKey) -> (Vec<u8>, Vec<u8>) {
        let now = now_unix();
        let card = Card::new(id, "Alice", now).sign(id, vec![]).unwrap();
        let cert = DeviceCert::for_device(id, dev, now - 10, cert::RECOMMENDED_LIFETIME)
            .unwrap()
            .sign(id);
        (card, cert)
    }

    #[test]
    fn challenge_auth_token_round_trip() {
        let st = state(IdentityConfig {
            unattested: Unattested::Guest,
            ..Default::default()
        });
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        let (token, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident.outcome, Outcome::UnattestedGuest);
        assert_eq!(ident.fingerprint, id.fingerprint());
        let redeemed = st.redeem(&token, true).unwrap();
        assert_eq!(redeemed.device, dev.public());
        assert!(st.redeem(&token, true).is_none(), "single use");
        // The challenge is consumed too.
        let proof2 = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof2,
                Some(TEST_HOST),
                AuthRequest::default()
            ),
            Err(AuthRefused::UnknownChallenge)
        );
        // And the card is cached byte-exactly.
        assert_eq!(st.card(&id.fingerprint()).unwrap().1, card);
    }

    #[test]
    fn a_device_on_file_keeps_the_downstream_it_declared() {
        // A tunnel that said `cleartext` at auth, then upgrades on its
        // certificate alone, must still be marked cleartext: the upgrade
        // has nowhere to say it again.
        let st = state(IdentityConfig {
            unattested: Unattested::Guest,
            ..Default::default()
        });
        let id = IdentityKey::from_seed(&[21u8; 32]);
        let dev = DeviceKey::from_seed(&[22u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let proof = proof_for(&st, &dev);
        let req = AuthRequest {
            downstream: Downstream::Cleartext,
            ..AuthRequest::default()
        };
        st.auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), req)
            .unwrap();

        let tokens = st.tables.lock().unwrap().tokens.len();
        let on_file = st.identity_for_device(&dev.public()).unwrap();
        assert!(on_file.downstream_cleartext);
        // And re-admitting mints no token nobody will redeem.
        assert_eq!(st.tables.lock().unwrap().tokens.len(), tokens);

        // A later auth that says `local` is what the device is now.
        let proof = proof_for(&st, &dev);
        st.auth_with_proof(
            &card,
            &cert,
            &proof,
            Some(TEST_HOST),
            AuthRequest::default(),
        )
        .unwrap();
        assert!(
            !st.identity_for_device(&dev.public())
                .unwrap()
                .downstream_cleartext
        );
    }

    #[test]
    fn the_token_table_is_bounded() {
        let st = state(IdentityConfig {
            unattested: Unattested::Guest,
            ..Default::default()
        });
        let id = IdentityKey::from_seed(&[23u8; 32]);
        let dev = DeviceKey::from_seed(&[24u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let proof = proof_for(&st, &dev);
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();

        let mut tokens = HashMap::new();
        let start = Instant::now();
        for i in 0..3u8 {
            let at = start + Duration::from_millis(u64::from(i));
            remember_token(&mut tokens, [i; 32], ident.clone(), at, 2);
        }
        assert_eq!(tokens.len(), 2);
        assert!(!tokens.contains_key(&[0u8; 32]), "the oldest goes first");
    }

    #[test]
    fn an_oversized_certificate_is_classified_as_a_bad_certificate() {
        let st = state(IdentityConfig::default());
        let id = IdentityKey::from_seed(&[11u8; 32]);
        let dev = DeviceKey::from_seed(&[12u8; 32]);
        let (card, mut cert) = objects(&id, &dev);
        cert.resize(cert::MAX_BYTES + 1, 0);
        let proof = proof_for(&st, &dev);
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default()
            ),
            Err(AuthRefused::BadCert)
        );
    }

    #[test]
    fn unattested_deny_and_allow_list() {
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let (card, cert) = objects(&id, &dev);

        let st = state(IdentityConfig {
            unattested: Unattested::Deny,
            ..Default::default()
        });
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default()
            )
            .unwrap_err(),
            AuthRefused::Denied
        );

        let st = state(IdentityConfig {
            allow_list: vec![id.fingerprint().to_string()],
            ..Default::default()
        });
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        assert!(st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default()
            )
            .is_ok());

        let st = state(IdentityConfig {
            allow_list: vec!["someone-else".into()],
            ..Default::default()
        });
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap();
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default()
            )
            .unwrap_err(),
            AuthRefused::Denied
        );
    }

    #[test]
    fn attestation_from_a_trusted_registrar_gives_a_handle() {
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let reg = ServerKey::from_seed(&[3u8; 32]);
        let now = now_unix();
        let att = Attestation {
            identity: id.public(),
            registrar: "hl.example".into(),
            registrar_key: reg.public(),
            handle: "alice".into(),
            registered: now - 1000,
            issued: now - 10,
            expires: now + 1000,
            level: None,
        };
        let card = Card::new(&id, "Alice", now)
            .sign(&id, vec![att.signed_value(&reg)])
            .unwrap();
        let cert = DeviceCert::for_device(&id, &dev, now - 10, 1000)
            .unwrap()
            .sign(&id);

        let mut cfg = IdentityConfig {
            new_accounts: NewAccounts::Guest,
            ..Default::default()
        };
        cfg.registrar_keys.insert("hl.example".into(), reg.public());
        let st = state(cfg);
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now).unwrap();
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident.handle.as_deref(), Some("alice@hl.example"));
        assert!(ident.age >= 1000);
        assert_eq!(ident.outcome, Outcome::Guest);

        // Trusted, but the registration is younger than the server
        // asks for: §12's `min_attestation_age`, which is the knob for
        // "a handle registered this morning is not standing".
        let mut cfg = IdentityConfig {
            min_attestation_age: 100_000_000,
            ..Default::default()
        };
        cfg.registrar_keys.insert("hl.example".into(), reg.public());
        let st = state(cfg);
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now).unwrap();
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        // The handle is still reported — it verified — but the identity
        // counts as unattested for policy.
        assert_eq!(ident.handle.as_deref(), Some("alice@hl.example"));
        assert_eq!(ident.outcome, Outcome::UnattestedGuest);

        // Same card, registrar not trusted: unattested.
        let st = state(IdentityConfig::default());
        let ch = st.issue_challenge().unwrap();
        let proof = LoginProof::sign(&dev, &ch, &st.server_key(), TEST_HOST, now).unwrap();
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident.handle, None);
        assert_eq!(ident.outcome, Outcome::UnattestedGuest);
    }

    /// The transport identity a token or a client certificate would
    /// have left behind, for the endpoints that take one.
    fn transport_of(id: &IdentityKey, dev: &DeviceKey, handle: Option<&str>) -> TransportIdentity {
        TransportIdentity {
            identity: id.public(),
            device: dev.public(),
            fingerprint: id.fingerprint(),
            handle: handle.map(str::to_owned),
            age: 0,
            outcome: Outcome::Guest,
            device_caps: None,
            device_expires: u64::MAX,
            device_epoch: 0,
            device_cert: Vec::new(),
            device_enc: [0; 32],
            account: None,
            downstream_cleartext: false,
            quiet_until: None,
        }
    }

    #[test]
    fn card_update_needs_a_newer_timestamp() {
        let st = state(IdentityConfig::default());
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let ident = transport_of(&id, &dev, None);
        let now = now_unix();
        let c1 = Card::new(&id, "One", now).sign(&id, vec![]).unwrap();
        let c2 = Card::new(&id, "Two", now + 1).sign(&id, vec![]).unwrap();
        let c3 = Card::new(&id, "Three", now + 1).sign(&id, vec![]).unwrap();
        assert!(st.update_card(&ident, &c2).unwrap());
        assert!(!st.update_card(&ident, &c1).unwrap());
        // Equal `updated` doesn't replace the bytes either.
        assert!(!st.update_card(&ident, &c3).unwrap());
        assert_eq!(st.card(&id.fingerprint()).unwrap().1, c2);
        let other = IdentityKey::from_seed(&[9u8; 32]);
        assert_eq!(
            st.update_card(&transport_of(&other, &dev, None), &c2)
                .unwrap_err(),
            AuthRefused::BadCard
        );
    }

    #[test]
    fn only_a_configured_host_is_vouched_for_or_logged_in_as() {
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let (card, cert) = objects(&id, &dev);
        for (hosts, host, signed, login) in [
            (vec![], "b.example", false, Err(AuthRefused::WrongHost)),
            (
                vec!["hl.example".to_owned()],
                "b.example",
                false,
                Err(AuthRefused::WrongHost),
            ),
            (
                vec!["hl.example".to_owned()],
                "HL.example:443",
                true,
                Ok(()),
            ),
        ] {
            let st = IdentityState::new(
                ServerKey::from_seed(&[5u8; 32]),
                IdentityConfig {
                    hosts: hosts.clone(),
                    ..Default::default()
                },
                accounts(),
                Arc::new(hxd_core::Core::new()),
            );
            let ch = st.issue_challenge().unwrap();
            assert_eq!(
                st.sign_challenge(&ch, Some(host)).is_some(),
                signed,
                "{hosts:?} {host}"
            );
            let proof = LoginProof::sign(&dev, &ch, &st.server_key(), host, now_unix()).unwrap();
            assert_eq!(
                st.verify_proof(&card, &cert, &proof, Some(host))
                    .map(|_| ()),
                login,
                "{hosts:?} {host}"
            );
        }
    }

    fn proof_for(st: &IdentityState, dev: &DeviceKey) -> Vec<u8> {
        let ch = st.issue_challenge().unwrap();
        LoginProof::sign(dev, &ch, &st.server_key(), TEST_HOST, now_unix()).unwrap()
    }

    #[test]
    fn a_key_nobody_answers_for_waits_from_when_it_was_first_seen() {
        let st = state(IdentityConfig {
            newcomer_delay: 120,
            ..Default::default()
        });
        let id = IdentityKey::from_seed(&[40u8; 32]);
        let dev = DeviceKey::from_seed(&[41u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let auth = || {
            let proof = proof_for(&st, &dev);
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap()
            .1
            .quiet_until
        };
        let first = auth().expect("a stranger waits");
        assert!(first > now_unix() && first <= now_unix() + 120);
        // Reconnecting does not start the clock again.
        st.clock().advance(Duration::from_secs(60));
        assert_eq!(auth(), Some(first));
        st.clock().advance(Duration::from_secs(61));
        assert_eq!(auth(), None);
    }

    #[test]
    fn deny_outranks_a_pending_classic_link() {
        // §8.1: `deny` is decided ahead of every fallback that admits an
        // identity with no linked account, and `classic_pending_link` is
        // one of those. A `manage` device that can verify an account but
        // not link it — self-linking off here — used to get a token, and
        // the ng `login` behind it landed as an identity-tagged guest,
        // which is what `deny` exists to refuse.
        let auth = accounts();
        auth.put(vec![TxPart::UpdateAccount(AccountRow {
            login: "alice".into(),
            allow_self_link: Some(false),
            ..AccountRow::default()
        })]);
        let st = state_with(
            IdentityConfig {
                new_accounts: NewAccounts::Deny,
                unattested: Unattested::Allow,
                ..Default::default()
            },
            auth.clone(),
        );
        let id = IdentityKey::from_seed(&[41u8; 32]);
        let dev = DeviceKey::from_seed(&[42u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let classic = || AuthRequest {
            classic: Some(ClassicLogin {
                login: "alice",
                password: b"pw",
            }),
            ..Default::default()
        };
        let proof = proof_for(&st, &dev);
        assert_eq!(
            st.auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), classic())
                .unwrap_err(),
            AuthRefused::Denied
        );
        // Nothing was linked on the way to the refusal.
        assert!(auth
            .find_by_fingerprint(&id.fingerprint().0)
            .unwrap()
            .is_none());

        // Under `guest` the same auth is the pending-link outcome, so
        // the assertion above is about `deny` and not about the arm.
        let st = state_with(
            IdentityConfig {
                new_accounts: NewAccounts::Guest,
                unattested: Unattested::Allow,
                ..Default::default()
            },
            auth,
        );
        let proof = proof_for(&st, &dev);
        let (_, ident) = st
            .auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), classic())
            .unwrap();
        assert_eq!(ident.outcome, Outcome::ClassicPendingLink);
    }

    #[test]
    fn a_trtp_challenge_is_signed_only_on_the_port_the_client_names() {
        let st = state(IdentityConfig {
            classic_hosts: vec![("hl.example".into(), 443), ("hl.example:5500".into(), 5500)],
            ..Default::default()
        });
        let ch = [9u8; 32];
        for (host, port, signed) in [
            ("hl.example:5500", 5500, true),
            ("hl.example:443", 443, true),
            ("HL.example:443", 443, true),
            ("hl.example:443", 80, false),
            ("hl.example:80", 80, false),
            ("hl.example:80", 443, false),
            ("hl.example", 443, false),
            ("hl.example:5500", 5600, false),
            ("other.example:5500", 5500, false),
        ] {
            let c = st.sign_trtp_challenge(&ch, host, port);
            assert_eq!(c.is_some(), signed, "{host} on {port}");
        }
    }

    #[test]
    fn credentials_of_an_account_that_refuses_the_link_leave_the_linked_one() {
        let auth = accounts();
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let kiosk = AccountRow {
            login: "kiosk".into(),
            identity_login: Some(false),
            allow_self_link: Some(false),
            ..AccountRow::default()
        };
        add(&auth, kiosk, true);
        link_to(&auth, "alice", id.fingerprint().0);
        let st = state_with(IdentityConfig::default(), auth.clone());
        let (card, cert) = objects(&id, &dev);
        let proof = proof_for(&st, &dev);
        let classic = ClassicLogin {
            login: "kiosk",
            password: b"pw",
        };
        let req = AuthRequest {
            classic: Some(classic),
            ..Default::default()
        };
        let (_, ident) = st
            .auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), req)
            .unwrap();
        assert_eq!(ident.outcome, Outcome::Linked);
        assert_eq!(ident.account.as_deref(), Some("alice"));
    }

    #[test]
    fn a_link_its_account_would_refuse_is_never_written() {
        let auth = accounts();
        let kiosk = AccountRow {
            login: "kiosk".into(),
            identity_login: Some(false),
            ..AccountRow::default()
        };
        add(&auth, kiosk, true);
        let st = state_with(IdentityConfig::default(), auth.clone());
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let (card, cert) = objects(&id, &dev);
        let proof = proof_for(&st, &dev);
        let classic = ClassicLogin {
            login: "kiosk",
            password: b"pw",
        };
        let req = AuthRequest {
            classic: Some(classic),
            ..Default::default()
        };
        assert_eq!(
            st.auth_with_proof(&card, &cert, &proof, Some(TEST_HOST), req)
                .unwrap_err(),
            AuthRefused::Denied
        );
        assert!(auth
            .find_by_fingerprint(&id.fingerprint().0)
            .unwrap()
            .is_none());
    }

    #[test]
    fn linking_at_auth_then_linked_outcome_then_unlink() {
        let auth = accounts();
        let st = state_with(IdentityConfig::default(), auth.clone());
        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let (card, cert) = objects(&id, &dev);

        // Wrong password: refused, nothing linked.
        let proof = proof_for(&st, &dev);
        let bad = ClassicLogin {
            login: "alice",
            password: b"nope",
        };
        assert_eq!(
            st.auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest {
                    classic: Some(bad),
                    ..Default::default()
                },
            )
            .unwrap_err(),
            AuthRefused::LoginFailed
        );
        assert!(auth
            .find_by_fingerprint(&id.fingerprint().0)
            .unwrap()
            .is_none());

        // Right password: linked in the same step.
        let proof = proof_for(&st, &dev);
        let ok = ClassicLogin {
            login: "alice",
            password: b"pw",
        };
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest {
                    classic: Some(ok),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(ident.outcome, Outcome::Linked);
        assert_eq!(ident.account.as_deref(), Some("alice"));
        assert_eq!(
            auth.find_by_fingerprint(&id.fingerprint().0)
                .unwrap()
                .unwrap()
                .login,
            "alice"
        );

        // Next auth with no credentials finds the link.
        let proof = proof_for(&st, &dev);
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident.outcome, Outcome::Linked);
        let found = st.account_for(&ident).unwrap().unwrap();
        assert_eq!(found.account.login, "alice");

        // A second identity can't take the same account.
        let id2 = IdentityKey::from_seed(&[11u8; 32]);
        let dev2 = DeviceKey::from_seed(&[12u8; 32]);
        let (card2, cert2) = objects(&id2, &dev2);
        let proof = proof_for(&st, &dev2);
        let (_, ident2) = st
            .auth_with_proof(
                &card2,
                &cert2,
                &proof,
                Some(TEST_HOST),
                AuthRequest {
                    classic: Some(ClassicLogin {
                        login: "alice",
                        password: b"pw",
                    }),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(ident2.outcome, Outcome::ClassicPendingLink);
        assert_eq!(
            st.link(&ident2, "alice", b"pw").unwrap_err(),
            AuthRefused::Denied
        );

        // Unlink needs the manage bit and a password on the account.
        let mut no_manage = ident.clone();
        no_manage.device_caps = Some(caps::WEB);
        assert_eq!(st.unlink(&no_manage).unwrap_err(), AuthRefused::NoManage);
        assert_eq!(st.unlink(&ident).unwrap().0.login, "alice");
        assert_eq!(st.unlink(&ident).unwrap_err(), AuthRefused::NotLinked);
        assert!(auth
            .find_by_fingerprint(&id.fingerprint().0)
            .unwrap()
            .is_none());

        // A wrong password and the guest account are both `login_failed`
        // to the client, but only the first is a guess the failed-login
        // count should hear of.
        assert_eq!(
            st.link(&ident, "alice", b"nope").unwrap_err(),
            AuthRefused::LoginFailed
        );
        let guest = st.link(&ident, "guest", b"").unwrap_err();
        assert_eq!(guest, AuthRefused::GuestLink);
        assert_eq!(guest.code(), AuthRefused::LoginFailed.code());
        assert_eq!(guest.status(), AuthRefused::LoginFailed.status());
        // A password check with no place free is the server's busy
        // answer, at link and at auth alike, never a server error.
        let held = auth.hold_verifies();
        let busy = st.link(&ident, "alice", b"pw").unwrap_err();
        assert_eq!(
            (busy, busy.code(), busy.status()),
            (AuthRefused::Busy, "rate_limited", 429)
        );
        let proof = proof_for(&st, &dev2);
        let busy = st.auth_with_proof(
            &card2,
            &cert2,
            &proof,
            Some(TEST_HOST),
            AuthRequest {
                classic: Some(ClassicLogin {
                    login: "alice",
                    password: b"pw",
                }),
                ..Default::default()
            },
        );
        assert_eq!(busy.unwrap_err(), AuthRefused::Busy);
        drop(held);

        // Link after auth, then a password-less account can't be unlinked.
        assert_eq!(st.link(&ident, "alice", b"pw").unwrap().login, "alice");
        auth.put(vec![password::clear("alice")]);
        assert_eq!(st.unlink(&ident).unwrap_err(), AuthRefused::WouldOrphan);
    }

    #[test]
    fn new_accounts_create_makes_a_linked_account() {
        let auth = accounts();
        let reg = ServerKey::from_seed(&[3u8; 32]);
        let mut cfg = IdentityConfig {
            new_accounts: NewAccounts::Create,
            ..Default::default()
        };
        cfg.registrar_keys.insert("hl.example".into(), reg.public());
        cfg.default_access = Some(AccessBits::empty().with(hxd_core::access::bit::SEND_CHAT));
        let st = state_with(cfg, auth.clone());

        let id = IdentityKey::from_seed(&[1u8; 32]);
        let dev = DeviceKey::from_seed(&[2u8; 32]);
        let now = now_unix();
        let att = Attestation {
            identity: id.public(),
            registrar: "hl.example".into(),
            registrar_key: reg.public(),
            handle: "alice".into(),
            registered: now - 1000,
            issued: now - 10,
            expires: now + 1000,
            level: None,
        };
        let card = Card::new(&id, "Alice N", now)
            .sign(&id, vec![att.signed_value(&reg)])
            .unwrap();
        let cert = DeviceCert::for_device(&id, &dev, now - 10, 1000)
            .unwrap()
            .sign(&id);
        let proof = proof_for(&st, &dev);
        let (_, ident) = st
            .auth_with_proof(
                &card,
                &cert,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident.outcome, Outcome::Created);
        // `alice` exists already, so the handle's local part got a suffix.
        assert_eq!(ident.account.as_deref(), Some("alice-2"));
        let a = auth
            .find_by_fingerprint(&id.fingerprint().0)
            .unwrap()
            .unwrap();
        assert_eq!(a.name, "Alice N");
        assert!(a.access.has(hxd_core::access::bit::SEND_CHAT));

        // Unattested identities don't get accounts; they're guests.
        let id3 = IdentityKey::from_seed(&[31u8; 32]);
        let dev3 = DeviceKey::from_seed(&[32u8; 32]);
        let (card3, cert3) = objects(&id3, &dev3);
        let proof = proof_for(&st, &dev3);
        let (_, ident3) = st
            .auth_with_proof(
                &card3,
                &cert3,
                &proof,
                Some(TEST_HOST),
                AuthRequest::default(),
            )
            .unwrap();
        assert_eq!(ident3.outcome, Outcome::UnattestedGuest);
    }
}
