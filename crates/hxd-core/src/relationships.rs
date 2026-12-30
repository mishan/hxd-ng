//! The relationship store (`docs/instant-messaging.md` §3): blocks,
//! friendships, approvals, pending friend requests, ignores, the holds
//! and the ledger of message requests (§4.4), and what each account keeps
//! about itself for messaging (its status text, its profile and whether
//! it may be found or written to by strangers).
//!
//! **A row is directed**: one per `(owner, other)` pair, each keyed as the
//! inbox keys a mailbox ([`Mailbox`]), by fingerprint where the account
//! has an identity and by login otherwise, matched strictly, so what an
//! identified account decided survives its rename and is inherited by
//! nobody who takes its old login. A row holds what its owner decided
//! about the other, each part on its own, and the store never infers one
//! part from another: a block does not end a friendship here, because the
//! domain must tell the parties what ended, and it is the domain that
//! knows who to tell.
//!
//! **A friendship is a fact about the pair**, an id both rows point to;
//! an approval is an id on its approver's row alone. The two share one
//! sequence and an id is never reused, so a message queued on a
//! friendship that has since ended and been made again does not belong
//! to the new one (§5).
//!
//! **Lapsing is the reader's.** What lapses is stored with when, and every
//! read takes the time and answers as if a lapsed part were gone; the
//! cleanup reclaims it later, and changes no answer by doing so (§3).
//! Every time is kept and compared to the second, as SQLite keeps it.
//!
//! Synchronous, for the reason [`crate::inbox`] gives.

use std::time::SystemTime;

use crate::inbox::{Mailbox, MessageGuid, Sent, StoreError};

pub mod conformance;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod failing;
pub mod memory;

pub use memory::MemoryRelationships;

/// Turns the address a request came from into the opaque key the ledger
/// and the holds keep (§4.4), under a secret of the server's own, kept
/// apart from news's so either may be off or rotated alone. A secret
/// lost or replaced starts every address's count again.
#[derive(Clone)]
pub struct RequestKeyer([u8; 32]);

impl RequestKeyer {
    pub fn new(secret: [u8; 32]) -> RequestKeyer {
        RequestKeyer(secret)
    }

    /// A secret of this process's own, forgotten when it stops.
    pub fn ephemeral() -> RequestKeyer {
        let mut secret = [0u8; 32];
        getrandom::getrandom(&mut secret).expect("the OS CSPRNG");
        RequestKeyer(secret)
    }

    /// The key of `addr`'s [`crate::limits::limit_key`], in hex.
    pub fn key(&self, addr: std::net::IpAddr) -> String {
        crate::limits::hmac_address(&self.0, b"hxd-ng request address\0", addr)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

impl Default for RequestKeyer {
    fn default() -> Self {
        RequestKeyer::ephemeral()
    }
}

impl std::fmt::Debug for RequestKeyer {
    /// Never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestKeyer(..)")
    }
}

/// A friendship's or an approval's id: never reused, so a queued message
/// that carries one belongs to that friendship and to no later one.
pub type RelationId = u64;

/// What an inbox row was sent on (the inbox's friendship column): a
/// friendship or an approval, by its id, or a message request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SentOn {
    Request,
    Relation(RelationId),
}

impl SentOn {
    pub fn as_i64(self) -> i64 {
        match self {
            SentOn::Request => 0,
            SentOn::Relation(id) => i64::try_from(id).unwrap_or(i64::MAX),
        }
    }

    pub fn from_i64(n: i64) -> Option<Self> {
        match n {
            0 => Some(SentOn::Request),
            n if n > 0 => Some(SentOn::Relation(n as RelationId)),
            _ => None,
        }
    }
}

/// What an ignore hides (§10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreMode {
    Messages,
    Presence,
    Chat,
    All,
}

impl IgnoreMode {
    pub fn as_i64(self) -> i64 {
        match self {
            IgnoreMode::Messages => 1,
            IgnoreMode::Presence => 2,
            IgnoreMode::Chat => 3,
            IgnoreMode::All => 4,
        }
    }

    pub fn from_i64(n: i64) -> Option<Self> {
        match n {
            1 => Some(IgnoreMode::Messages),
            2 => Some(IgnoreMode::Presence),
            3 => Some(IgnoreMode::Chat),
            4 => Some(IgnoreMode::All),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ignore {
    pub mode: IgnoreMode,
    /// When it lapses; `None` keeps it until it is lifted.
    pub until: Option<SystemTime>,
}

/// A friend request the owner sent and the other has not answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingOut {
    pub sent_at: SystemTime,
    pub lapses_at: SystemTime,
    /// Whether the other was told of it. A held or dropped sender's
    /// request is pending out all the same, and its target never sees it
    /// (§4.4).
    pub delivered: bool,
    /// `DATA_REQUEST_NOTE`, kept for a delivery at the target's next
    /// login.
    pub note: Option<String>,
    /// The offer the request carries (§4.1), read as gone from its own
    /// lapse, the request staying plain.
    pub offer: Option<StoredOffer>,
    /// Taken as an upgrade offer on an edge a reset left inactive (§4.1),
    /// whose offer waits among the upgrade offers: what the owner is
    /// shown, and the other never is.
    pub upgrade: bool,
}

/// What `owner` has decided about `other`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relationship {
    pub owner: Mailbox,
    pub other: Mailbox,
    /// `DATA_FRIEND_NICKNAME`: kept only beside a friendship or a block.
    pub alias: Option<String>,
    pub blocked_at: Option<SystemTime>,
    pub friendship: Option<RelationId>,
    /// The owner's approval of the other's messages (§4.6).
    pub approval: Option<RelationId>,
    pub pending_out: Option<PendingOut>,
    pub ignore: Option<Ignore>,
}

impl Relationship {
    /// A row about `other` with nothing decided yet.
    pub fn new(owner: &Mailbox, other: &Mailbox) -> Self {
        Relationship {
            owner: owner.clone(),
            other: other.clone(),
            alias: None,
            blocked_at: None,
            friendship: None,
            approval: None,
            pending_out: None,
            ignore: None,
        }
    }

    /// The row as it reads at `now`: a lapsed request or ignore gone, and
    /// `None` where nothing is left. The one lapsing rule, here so the
    /// two stores cannot disagree about it.
    pub fn as_of(mut self, now: SystemTime) -> Option<Self> {
        if self
            .pending_out
            .as_ref()
            .is_some_and(|p| p.lapses_at <= now)
        {
            self.pending_out = None;
        }
        if let Some(p) = self.pending_out.as_mut() {
            if p.offer.as_ref().is_some_and(|o| o.lapses_at <= now) {
                p.offer = None;
            }
        }
        if self
            .ignore
            .as_ref()
            .is_some_and(|i| i.until.is_some_and(|u| u <= now))
        {
            self.ignore = None;
        }
        self.settle();
        (!self.is_empty()).then_some(self)
    }

    /// An alias outlives neither the friendship nor the block it was
    /// kept for.
    pub fn settle(&mut self) {
        if self.friendship.is_none() && self.blocked_at.is_none() {
            self.alias = None;
        }
    }

    /// Nothing decided, so nothing to keep.
    pub fn is_empty(&self) -> bool {
        self.blocked_at.is_none()
            && self.friendship.is_none()
            && self.approval.is_none()
            && self.pending_out.is_none()
            && self.ignore.is_none()
    }

    /// Fold in a row a claim or a rotation has made a duplicate of this
    /// one: the same pair, reached under two keys. Each part is this
    /// row's where it has one, as the inbox keeps the row already at the
    /// destination, and the duplicate's otherwise; a block is the older
    /// of the two. Returns each id of the duplicate's that lost to this
    /// row's, beside the id that kept its place, so the messages sent on
    /// the lost one can be re-stamped.
    ///
    /// The parts are folded without judging them, so the result can hold
    /// what no single act makes: a block beside a live friendship, or a
    /// request or an approval beside one. Ending what that leaves, and
    /// telling the parties, is the domain's.
    pub fn absorb(&mut self, dup: Relationship) -> Vec<(RelationId, RelationId)> {
        let mut lost = Vec::new();
        for (mine, theirs) in [
            (&mut self.friendship, dup.friendship),
            (&mut self.approval, dup.approval),
        ] {
            match (*mine, theirs) {
                (None, t) => *mine = t,
                (Some(m), Some(t)) if m != t => lost.push((t, m)),
                _ => {}
            }
        }
        self.blocked_at = match (self.blocked_at, dup.blocked_at) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.alias = self.alias.take().or(dup.alias);
        self.pending_out = self.pending_out.take().or(dup.pending_out);
        self.ignore = self.ignore.take().or(dup.ignore);
        self.settle();
        lost
    }
}

/// What [`RelationshipStore::claim`] or [`RelationshipStore::rotate`]
/// did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rekeyed {
    /// Rows whose key changed, and rows folded into another's.
    pub moved: usize,
    /// `(lost, kept)`: a friendship or approval id that a merge ended,
    /// and the one of the same pair that stands in its place, once each,
    /// in order. A presentation's kept id follows it.
    pub merged: Vec<(RelationId, RelationId)>,
    /// A rotation's: the predecessor's presentations dropped for one the
    /// successor holds for the same pair, keyed as they would have moved.
    pub dropped: Vec<Presentation>,
    /// The edges those drops ended, by the drop rule
    /// [`RelationshipStore::drop_presentations`] keeps.
    pub ended: Vec<EndedEdge>,
    /// A rotation's: `(lost, kept)`, owed work re-stamped into the same
    /// work already owed, which stands in its place.
    pub owed_merged: Vec<(OwedId, OwedId)>,
    /// The ids of the work the step was asked to owe, in order.
    pub owed: Vec<OwedId>,
    /// A rotation's: the judging owed for what it dropped, by the rule of
    /// a judging [`Part::DropPresentations`].
    pub judging: Vec<OwedId>,
}

/// Who sent a request, as its bounds and holds count it: an account by
/// its mailbox, a guest by its address, since guests share one account
/// and reconnecting must earn a guest nothing (§4.1), or a guest that
/// proved an identity by that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Requester {
    Account(Mailbox),
    /// The opaque key the domain derives from the address, never the
    /// address itself.
    Address(String),
    /// An identity guest's fingerprint. Its ledger rows are its guest
    /// mailbox's, and its holds carry the fingerprint and no login, so
    /// that holding one holds no other guest.
    Identity([u8; 32]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestKind {
    /// A message request (§4).
    Message,
    /// A friend request (802).
    Friend,
}

impl RequestKind {
    pub fn as_i64(self) -> i64 {
        match self {
            RequestKind::Message => 1,
            RequestKind::Friend => 2,
        }
    }

    pub fn from_i64(n: i64) -> Option<Self> {
        match n {
            1 => Some(RequestKind::Message),
            2 => Some(RequestKind::Friend),
            _ => None,
        }
    }
}

/// What a sender sent, whatever became of it (§4.4): every bound counts
/// these, so what the recipient did never changes what the sender is
/// told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub kind: RequestKind,
    /// `None` for a guest, which is counted by `address`.
    pub sender: Option<Mailbox>,
    /// The opaque key of the address the request arrived from, where the
    /// per-address bound applies to it.
    pub address: Option<String>,
    pub recipient: Mailbox,
    pub guid: Option<MessageGuid>,
    pub bytes: u64,
    pub at: SystemTime,
}

/// What [`RelationshipStore::record_request`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    New,
    /// The sender already sent this recipient this guid: the original,
    /// which a retry is answered from and not counted again.
    Retry(Box<LedgerEntry>),
}

/// The pairs a step reports what it left of, read at `now` inside the
/// step, so that what their parties are told comes from what the step
/// left and never from a read after it.
#[derive(Debug, Clone)]
pub struct Report {
    pub pairs: Vec<(Mailbox, Mailbox)>,
    pub now: SystemTime,
}

impl Report {
    /// No pair: for a caller that tells nothing from the step.
    pub fn none() -> Report {
        Report {
            pairs: Vec::new(),
            now: SystemTime::UNIX_EPOCH,
        }
    }

    /// These pairs, then each of `ended`'s by its parties: what a
    /// rotation reports.
    pub fn and_ended(&self, ended: &[EndedEdge]) -> Report {
        let parties = ended.iter().map(|e| e.parties.clone().into());
        Report {
            pairs: self.pairs.iter().cloned().chain(parties).collect(),
            now: self.now,
        }
    }

    pub fn of(a: &Mailbox, b: &Mailbox, now: SystemTime) -> Report {
        Report {
            pairs: vec![(a.clone(), b.clone())],
            now,
        }
    }
}

/// What a step left of a pair, each field the pair's first party's
/// first: each party's row toward the other, its presentation for the
/// other, its upgrade offer to the other, and the text its account was
/// last shown with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub pair: [Mailbox; 2],
    pub rows: [Option<Relationship>; 2],
    pub presentations: [Option<Presentation>; 2],
    pub offers: [Option<StoredOffer>; 2],
    pub shown: [Option<String>; 2],
}

/// The presentations of a pair to drop, as
/// [`RelationshipStore::drop_presentations`] takes them.
pub type PairDrop = ([u8; 32], [u8; 32], Vec<[u8; 32]>);

/// One of the store's own writes, as a part of [`RelationshipStore::write`]:
/// each does what the method it is named for does.
#[derive(Debug, Clone)]
pub enum Part {
    /// With its last field, judging, set: each presentation dropped that
    /// was evidence, the other party's of the same hash still held, owes
    /// a [`Work::Judge`] of its pair in the same step, answered as
    /// [`Did::Judging`].
    DropPresentations([u8; 32], [u8; 32], Vec<[u8; 32]>, bool),
    EndFriendship(Mailbox, Mailbox, Ending),
    Present(Presentation),
    PresentBefriending {
        a: Mailbox,
        b: Mailbox,
        rows: Vec<Presentation>,
        befriend: Option<Option<RelationId>>,
        at: SystemTime,
    },
    AnswerReset {
        drops: Vec<PairDrop>,
        record: Option<Presentation>,
        upgrade: Option<(Mailbox, Mailbox)>,
    },
    SetOffer([u8; 32], [u8; 32], Option<StoredOffer>),
    DropOffers(Vec<FpPair>),
    DropOffersNaming([u8; 32]),
    BefriendDropping {
        a: Mailbox,
        b: Mailbox,
        at: SystemTime,
        id: Option<RelationId>,
        drop: Vec<[u8; 32]>,
    },
    KeepWithdrawal(HeldWithdrawal, usize),
    DropWithdrawal([u8; 32], [u8; 32], [u8; 32], Vec<u8>),
    SetAlias(Mailbox, Mailbox, Option<String>),
    SetBlocked(Mailbox, Mailbox, bool, SystemTime),
    SetPendingOut(Mailbox, Mailbox, Option<PendingOut>),
    Owe(Work, Cause),
    Settle(OwedId),
    /// A key no account links any more, orphaned at this time
    /// ([`RelationshipStore::orphaned`]): an unlink's, so a time kept from
    /// before a link since, which a link that failed to forget it leaves,
    /// gives way to it.
    Orphan([u8; 32], SystemTime),
    /// A key linked again: orphaned no more.
    Unorphan([u8; 32]),
    /// What an orphaned key keeps of its own, its blocks and withdrawals
    /// aside: its rows' approvals, requests, aliases and ignores, its
    /// offers, the holds it placed, its own record and its clock. The
    /// requests it sent stay in the ledger for its readers' window, which
    /// the cleanup reclaims them after. Its friendships are ended before,
    /// each by an ending of its own; one left is kept.
    Retire([u8; 32]),
    /// [`RelationshipStore::purge`] in the write's step.
    Purge(Mailbox),
    /// Fails the write where it stands, for a test of all or nothing.
    #[cfg(any(test, feature = "test-support"))]
    Fail,
}

impl Part {
    /// Whether this part fails its write: never outside a test.
    pub fn fails(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        return matches!(self, Part::Fail);
        #[cfg(not(any(test, feature = "test-support")))]
        false
    }
}

/// What a [`Part`] answered, as its method answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Did {
    Nothing,
    Ended(Ended),
    Replaced(Option<Presentation>),
    Befriended(Vec<Option<Presentation>>, Option<RelationId>),
    Reset(Vec<Ended>, Option<Presentation>),
    Named(Vec<FpPair>),
    Friends(RelationId),
    Owed(OwedId),
    /// A judging drop's: what it ended, and the judging it owed.
    Judging(Ended, Vec<OwedId>),
}

/// A request counted as [`RelationshipStore::ask`] records it: its ledger
/// entry, and whether its target's full requests dropped it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Charge {
    pub entry: LedgerEntry,
    pub dropped: bool,
}

/// A date of birth whose parts are each optional: 0 is "not given".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Birthdate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

/// The extension's profile (Set User Info, 826). Stored as given: what
/// is bounded, truncated or normalized is the domain's to decide.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Profile {
    pub nickname: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
    pub gender: u16,
    pub birthdate: Birthdate,
    pub country: Option<String>,
    pub postcode: Option<String>,
    /// At most [`MAX_LANGUAGES`]; a store keeps the first of a longer
    /// list.
    pub languages: Vec<String>,
}

pub const MAX_LANGUAGES: usize = 3;

/// What an account keeps about itself for messaging.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MessagingAccount {
    pub status_text: Option<String>,
    /// The text friends were last shown, which a friend reads while the
    /// account has no session: what was set while Invisible stays the
    /// account's own until it is next visible.
    pub shown_text: Option<String>,
    /// Found by User Search (823). Off until the account turns it on.
    pub discoverable: bool,
    /// The profile's switch for message requests (§4.1): off until a
    /// session of the account opts in, and off again once one opts out.
    pub takes_requests: bool,
    /// When a session last turned the switch on, kept once it is off.
    pub requests_opted_at: Option<SystemTime>,
    pub profile: Profile,
}

/// A change to a [`MessagingAccount`]: each `None` leaves its part as it
/// was, since the classic wire sets the status and `takes_requests` in
/// 808 and the profile in the whole-profile 826.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountUpdate {
    /// `Some(None)` clears the text.
    pub status_text: Option<Option<String>>,
    pub shown_text: Option<Option<String>>,
    pub discoverable: Option<bool>,
    /// `Some(Some(at))`: a session opted in to requests at `at`;
    /// `Some(None)`: one opted out, which keeps when it last opted in.
    /// The switch never turns on without the time it lapses from.
    pub takes_requests: Option<Option<SystemTime>>,
    pub profile: Option<Profile>,
}

/// A friendship one party presented here (`docs/proposals/
/// portable-friends.md` §4.3), one per presenter and other party:
/// presenting again replaces it. Both parties are keyed by fingerprint,
/// the keys their accounts link now, which a rotation re-stamps; `names`
/// and `pair` are the friendship's own, which it never changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presentation {
    pub presenter: [u8; 32],
    pub other: [u8; 32],
    /// The two fingerprints the friendship names, the presenter's first.
    pub names: [[u8; 32]; 2],
    /// The friendship's pair hash, which a withdrawal names it by.
    pub pair: [u8; 32],
    /// The friendship hash.
    pub hash: [u8; 32],
    /// The friendship's bytes, or `None` where only its hash is kept,
    /// toward the presenter's bound, for one refused before it could be
    /// recorded (§4.3, steps 2 and 3).
    pub friendship: Option<Vec<u8>>,
    /// A `Reset` record (§4.3): the friendship a presentation answered
    /// `Reset` kept, with `friendship` `None`, so that it is never
    /// evidence and the upgrade offer that remakes it can be checked
    /// against which half is below its floor.
    pub reset: Option<Vec<u8>>,
    /// The SHA-256 of the device key whose session made it, or for one
    /// made by Friend Response, that signed the presenter's half: what a
    /// device's revocation drops (§6).
    pub device: [u8; 32],
    /// The id of a friendship this pair had, kept while the edge is
    /// inactive so that the messages queued on it are released when it
    /// is active again.
    pub edge: Option<RelationId>,
    pub at: SystemTime,
    /// When this server first took this presenter's presentation of the
    /// friendship: kept when the same hash is presented again, so that
    /// presenting again never un-holds a friendship a device epoch floor
    /// rose under (§6).
    pub taken: SystemTime,
}

impl Presentation {
    /// Whether it counts toward an edge: a friendship's bytes, not a hash
    /// kept toward the bound alone.
    pub fn evidence(&self) -> bool {
        self.friendship.is_some()
    }
}

/// A friendship a portable store op ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedEdge {
    pub id: RelationId,
    /// The parties as their rows keep them, the op's `a` first: what the
    /// tells name, whether or not either account takes part now.
    pub parties: [Mailbox; 2],
}

/// What [`RelationshipStore::drop_presentations`] or
/// [`RelationshipStore::end_friendship`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ended {
    pub gone: Vec<Presentation>,
    pub ended: Option<EndedEdge>,
}

/// What [`RelationshipStore::end_friendship`] ends of a pair, as one
/// step: a withdrawal or a removal never leaves an edge active without
/// its evidence, nor a block written beside a friendship it did not end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ending {
    /// Kept as [`RelationshipStore::keep_withdrawal`] keeps them, under
    /// `cap` each, which must be set where there are any.
    pub withdrawals: Vec<HeldWithdrawal>,
    pub cap: usize,
    /// The parties, `a` or `b`, whose presentations of the pair go.
    pub presentations: Vec<[u8; 32]>,
    /// The parties whose offers to the other go.
    pub offers: Vec<[u8; 32]>,
    /// `a` blocks `b`, at this time unless it already had, and the
    /// requests, approvals and offers either way end with it, and the
    /// friendship each kept for a `Reset`, leaving its hash.
    pub block: Option<SystemTime>,
    /// End the friendship, where there is one: its id goes with it, off
    /// whatever presentations of the pair are left, since what makes the
    /// edge active again is a friendship made after this.
    pub friendship: bool,
    /// Where the friendship ends, `b` held from requests to `a` until
    /// then.
    pub hold: Option<SystemTime>,
    /// `b` held from requests to `a` until then, whatever else ends: a
    /// declined request or upgrade offer (§4.1).
    pub declined: Option<SystemTime>,
    /// `b`'s pending state toward `a` ends: its request, or the upgrade
    /// offer it was taken as, with its offer.
    pub pending: bool,
}

/// A withdrawal this server holds (§4.3): what it ends, and the signed
/// object where there is one, which is handed to those it ended things
/// for. A server's own, which ends things here alone, has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldWithdrawal {
    /// The account it counts toward: its signer's identity, or the
    /// remover's for a server's own.
    pub owner: [u8; 32],
    pub pair: [u8; 32],
    /// The effective party, whose halves `before` dates.
    pub party: [u8; 32],
    /// Unix seconds.
    pub before: u64,
    pub withdrawal: Option<Vec<u8>>,
    /// Checked whole against the pair. One for a pair the server held
    /// nothing of when it was given is kept unchecked, and ends nothing,
    /// until a friendship for that pair is presented.
    pub checked: bool,
    pub at: SystemTime,
}

/// An offer waiting for its answer: on a friend request, or on a
/// friendship already standing, an upgrade offer (§4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredOffer {
    pub offer: Vec<u8>,
    /// Its `expires`, when it lapses as everything here lapses: read as
    /// gone from then on.
    pub lapses_at: SystemTime,
}

/// A pair of fingerprints, owner first.
pub type FpPair = ([u8; 32], [u8; 32]);

/// A pair held both ways and not friends, by the later of its two
/// presentations' `taken`s ([`RelationshipStore::waiting_pairs`]).
pub type Waiting = (SystemTime, FpPair);

/// The other key of a rotation, and its record as it was published.
pub type RotationRecord = ([u8; 32], Vec<u8>);

/// A piece of owed friendship work's id: never reused, so work settled
/// and owed again is a new piece.
pub type OwedId = u64;

/// The rows a piece of owed friendship work acts on. A rotation re-stamps
/// every identity key here, never a device, in the step that moves the
/// rows ([`RelationshipStore::rotate`]), so the work is found where they
/// went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    /// The offers a device signed: under an identity, or under any.
    DropOffersBy {
        under: Option<[u8; 32]>,
        device: [u8; 32],
    },
    /// Every offer from or to a key.
    DropOffersNaming([u8; 32]),
    /// The presentations a device signed: its presenter under an
    /// identity, or any.
    DropPresentedBy {
        under: Option<[u8; 32]>,
        device: [u8; 32],
    },
    /// Every presentation a key made, and every request it has waiting.
    DropPresentationsOf([u8; 32]),
    /// What two keys hold of each other, judged again.
    Judge([u8; 32], [u8; 32]),
    /// A key's pairs settled as a merge would have left them.
    Settle([u8; 32]),
    /// What an identity no account links keeps retired, while it has been
    /// orphaned since `by` or before ([`RelationshipStore::orphaned`]):
    /// its friendships ended pair by pair, then its own rows but its
    /// blocks and withdrawals ([`Part::Retire`]). Owed, it stands whatever
    /// `unlinked_retention_days` says later, as one the operator's command
    /// owes must.
    Retire { key: [u8; 32], by: SystemTime },
}

/// What keeps a piece of work owed. Never re-stamped: a revocation names
/// the key it revoked, not where that key's rows went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause {
    OperatorDevice([u8; 32]),
    OperatorIdentity([u8; 32]),
    PublishedDevice {
        identity: [u8; 32],
        device: [u8; 32],
    },
    PublishedIdentity([u8; 32]),
    /// No account links the work's own key.
    Unlinked,
    /// Owed until done.
    Always,
}

/// A piece of work owed, as [`RelationshipStore::owed`] answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owed {
    pub id: OwedId,
    pub work: Work,
    pub cause: Cause,
}

/// Where a rotation from `from` to `to` moves the rows, `end` being where
/// `to`'s are ([`RelationshipStore::moved`]): nowhere for a rotation to
/// itself; to `to` where its moves lead back to `from`, a rotation back to
/// a key the rows left; else to `end`, so one into a key that has moved on
/// moves to where that key's rows went, and one made again finds its rows
/// there. Both stores and [`crate::Core::rotate_committed`] go by it, so
/// the moves always say where a key's rows are, and never loop.
pub fn destination(from: &[u8; 32], to: &[u8; 32], end: [u8; 32]) -> Option<[u8; 32]> {
    match (from == to, end == *from) {
        (true, _) => None,
        (false, true) => Some(*to),
        (false, false) => Some(end),
    }
}

/// The relationship store, behind a trait as the inbox is, so the
/// in-memory store can carry the domain's tests and SQLite's the server.
pub trait RelationshipStore: Send + Sync + 'static {
    // --- Rows --------------------------------------------------------------

    /// What `owner` has decided about `other`, as it reads at `now`.
    fn relationship(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        now: SystemTime,
    ) -> Result<Option<Relationship>, StoreError>;

    /// Every row `owner` has, oldest first.
    fn relationships(
        &self,
        owner: &Mailbox,
        now: SystemTime,
    ) -> Result<Vec<Relationship>, StoreError>;

    /// Every row others have about `other`, oldest first.
    fn naming(&self, other: &Mailbox, now: SystemTime) -> Result<Vec<Relationship>, StoreError>;

    /// Others' rows whose pending out is an upgrade offer to `owner`,
    /// which no listing of requests shows it: for telling their owners
    /// what a change to `owner` takes from them.
    fn upgrades_to(
        &self,
        owner: &Mailbox,
        now: SystemTime,
    ) -> Result<Vec<Relationship>, StoreError>;

    /// The friend requests waiting for `owner`: others' rows whose
    /// pending out names it and was delivered, oldest request first. The
    /// extension's `PendingIn`.
    fn pending_in(&self, owner: &Mailbox, now: SystemTime)
        -> Result<Vec<Relationship>, StoreError>;

    /// What counts toward `owner`'s `MaxRosterSize`: each of its rows that
    /// holds a friendship, an approval, a request it sent or an ignore,
    /// once. Requests others sent it do not count, nor does a block, which
    /// the blocked can add to ([`crate::Core::account_unlink`]).
    fn roster_size(&self, owner: &Mailbox, now: SystemTime) -> Result<usize, StoreError>;

    /// Set or clear the alias. One is kept only beside a friendship or a
    /// block, and setting one on a row with neither keeps nothing.
    fn set_alias(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        alias: Option<&str>,
    ) -> Result<(), StoreError>;

    /// Block or unblock. Idempotent both ways; blocking again keeps the
    /// first block's time.
    fn set_blocked(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        blocked: bool,
        at: SystemTime,
    ) -> Result<(), StoreError>;

    /// Has `owner` blocked `other`?
    fn is_blocked(&self, owner: &Mailbox, other: &Mailbox) -> Result<bool, StoreError>;

    /// Who `owner` has blocked, oldest block first.
    fn blocked(&self, owner: &Mailbox) -> Result<Vec<Mailbox>, StoreError>;

    /// Set or clear `owner`'s friend request to `other`.
    fn set_pending_out(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        pending: Option<&PendingOut>,
    ) -> Result<(), StoreError>;

    /// Set, replace or lift an ignore.
    fn set_ignore(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        ignore: Option<&Ignore>,
    ) -> Result<(), StoreError>;

    // --- Friendships and approvals ---------------------------------------

    /// Make `a` and `b` friends, answering each one's request and ending
    /// each one's approval of the other (§4.6), and return the
    /// friendship's id; one they already share is returned as it is.
    fn befriend(&self, a: &Mailbox, b: &Mailbox, at: SystemTime) -> Result<RelationId, StoreError>;

    /// End the friendship between `a` and `b`, returning its id if there
    /// was one. Its id is never given out again.
    fn unfriend(&self, a: &Mailbox, b: &Mailbox) -> Result<Option<RelationId>, StoreError>;

    /// `owner` approves `other`'s messages; an approval it already holds is
    /// returned as it is.
    fn approve(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        at: SystemTime,
    ) -> Result<RelationId, StoreError>;

    /// End `owner`'s approval of `other`, returning its id if there was
    /// one.
    fn end_approval(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
    ) -> Result<Option<RelationId>, StoreError>;

    // --- Requests (§4.4) ---------------------------------------------------

    /// Hold `held`'s requests to `owner` until `until`. Recorded under
    /// both keys of each mailbox, its login and its fingerprint, and
    /// matched by either, so linking or unlinking an identity on either
    /// side does not shed it. A purge of a bare login takes that login
    /// off the holds that carry a fingerprint too, so a rename's purge
    /// leaves them to the identity alone.
    fn hold(&self, owner: &Mailbox, held: &Requester, until: SystemTime) -> Result<(), StoreError>;

    /// Is `sender` held from `owner` at `now`?
    fn is_held(
        &self,
        owner: &Mailbox,
        sender: &Requester,
        now: SystemTime,
    ) -> Result<bool, StoreError>;

    /// Write a request into the ledger, unless its sender already sent
    /// its recipient its guid: then nothing is written, and the original
    /// is returned. The two are one step for the reason
    /// [`crate::inbox::MessageStore::push`] gives.
    fn record_request(&self, entry: &LedgerEntry) -> Result<Recorded, StoreError>;

    /// What `from` already sent `to` under `guid`, if it did: a retry,
    /// answered as its original was before any bound is asked. With `to`
    /// `None`, toward anyone, as a signed id is its signer's across
    /// recipients.
    fn find_request(
        &self,
        from: &Requester,
        to: Option<&Mailbox>,
        guid: &MessageGuid,
    ) -> Result<Option<LedgerEntry>, StoreError>;

    /// How many requests of `kind` `from` has sent `to` since `since`.
    fn requests_to(
        &self,
        from: &Requester,
        to: &Mailbox,
        kind: RequestKind,
        since: SystemTime,
    ) -> Result<usize, StoreError>;

    /// How many distinct recipients `from` has sent requests of either
    /// kind since `since`.
    fn recipients_since(&self, from: &Requester, since: SystemTime) -> Result<usize, StoreError>;

    /// The addresses guests have sent `to` requests from since `since`,
    /// and before `before` where given, each once, oldest first: what a
    /// delete or a clearing of the guests' group holds.
    fn request_addresses(
        &self,
        to: &Mailbox,
        since: SystemTime,
        before: Option<SystemTime>,
    ) -> Result<Vec<String>, StoreError>;

    /// How many message requests guests, plain or identity, have sent
    /// `to` from `address` since `since`: what all the guests behind one
    /// address share.
    fn guest_requests_to(
        &self,
        address: &str,
        to: &Mailbox,
        since: SystemTime,
    ) -> Result<usize, StoreError>;

    /// How many distinct recipients have been sent requests from
    /// `address` since `since`, whoever sent them.
    fn recipients_from_address(
        &self,
        address: &str,
        since: SystemTime,
    ) -> Result<usize, StoreError>;

    /// What `from` has sent as message requests since `since`, which the
    /// inbox's daily quota counts beside its stored mail.
    fn requested_since(&self, from: &Requester, since: SystemTime) -> Result<Sent, StoreError>;

    /// A request to `owner` was dropped (§4.4).
    fn request_dropped(&self, owner: &Mailbox) -> Result<(), StoreError>;

    /// A client of `owner` has listed its requests: how many were
    /// dropped since the listing before.
    fn requests_listed(&self, owner: &Mailbox) -> Result<u64, StoreError>;

    // --- Portable friendships (`docs/proposals/portable-friends.md`) -----

    /// Make `a` and `b` friends again under `id`, a friendship they had,
    /// as [`RelationshipStore::befriend`] makes one: what a portable edge
    /// active again after a dropped presentation takes, so that the
    /// messages queued on it are released. It counts as made at `at`.
    fn refriend(
        &self,
        a: &Mailbox,
        b: &Mailbox,
        id: RelationId,
        at: SystemTime,
    ) -> Result<(), StoreError>;

    /// Make `a` and `b` friends as [`RelationshipStore::befriend`] does,
    /// or again under `id` as [`RelationshipStore::refriend`] does, and
    /// drop in the same step the presentations of the pair, found by the
    /// mailboxes' fingerprints, that `drop` made: what a friendship by
    /// request makes over what the two presented that is not held (§6).
    /// A `Reset` record of the pair keeps its hash and nothing more.
    fn befriend_dropping(
        &self,
        a: &Mailbox,
        b: &Mailbox,
        at: SystemTime,
        id: Option<RelationId>,
        drop: &[[u8; 32]],
    ) -> Result<RelationId, StoreError>;

    /// When the friendship or approval `id` was made, while it is live: a
    /// withdrawal ends a friendship of this server alone that was made
    /// before its cutoff (`docs/proposals/portable-friends.md` §2).
    fn made_at(&self, id: RelationId) -> Result<Option<SystemTime>, StoreError>;

    /// Record a presentation, replacing the presenter's for that other
    /// party, which is returned.
    fn present(&self, p: &Presentation) -> Result<Option<Presentation>, StoreError>;

    /// Record `rows` as [`RelationshipStore::present`] does and drop the
    /// offers between `a` and `b` either way, and with `befriend` make the
    /// two friends as [`RelationshipStore::befriend_dropping`] does under
    /// the id it holds, as one step: a friendship made here by an
    /// acceptance (§4.1). The rows replaced, in order, and the id.
    fn present_befriending(
        &self,
        a: &Mailbox,
        b: &Mailbox,
        rows: &[Presentation],
        befriend: Option<Option<RelationId>>,
        at: SystemTime,
    ) -> Result<(Vec<Option<Presentation>>, Option<RelationId>), StoreError>;

    /// Clear the friendship of each `Reset` record last presented at or
    /// before `before`, unless the other party has an upgrade offer
    /// waiting for the presenter at `now`, or the pending out one shows it,
    /// which lapses as a request would (§4.3 step 4); the hash stays either
    /// way. How many were cleared.
    fn lapse_resets(&self, before: SystemTime, now: SystemTime) -> Result<usize, StoreError>;

    /// The presentation `presenter` made naming `other`.
    fn presentation(
        &self,
        presenter: &[u8; 32],
        other: &[u8; 32],
    ) -> Result<Option<Presentation>, StoreError>;

    /// Every presentation `of` made, and every one naming it, oldest
    /// first.
    fn presentations(&self, of: &[u8; 32]) -> Result<Vec<Presentation>, StoreError>;

    /// The pairs, lower fingerprint first, where each party has presented
    /// a friendship's bytes naming the other and no row of either holds a
    /// friendship toward the other: edges presentations would make active
    /// but for something an act or the clock can change, a full roster
    /// among them. Each with the later of its two `taken`s, ordered by it
    /// and then by the pair, those after `after` alone, at most `limit`.
    fn waiting_pairs(
        &self,
        after: Option<&Waiting>,
        limit: usize,
    ) -> Result<Vec<Waiting>, StoreError>;

    /// Drop the presentation `presenter` made naming `other`, returning
    /// it.
    fn unpresent(
        &self,
        presenter: &[u8; 32],
        other: &[u8; 32],
    ) -> Result<Option<Presentation>, StoreError>;

    /// Drop the presentations of the pair `a`, `b` that `presenters`
    /// made, as one step: where the pair had evidence both ways before and
    /// not after, and its rows, found by fingerprint, carry a friendship,
    /// that friendship ends, its id kept on the presentation left if
    /// there is one (§4.3, §6). An edge that never had evidence both ways
    /// is left as it is.
    fn drop_presentations(
        &self,
        a: &[u8; 32],
        b: &[u8; 32],
        presenters: &[[u8; 32]],
    ) -> Result<Ended, StoreError>;

    /// End what `end` names between `a` and `b`, as one step. The
    /// presentations and offers are by fingerprint and go only where
    /// both mailboxes have one.
    fn end_friendship(&self, a: &Mailbox, b: &Mailbox, end: &Ending) -> Result<Ended, StoreError>;

    /// The presentations a device made, oldest first.
    fn presented_by(&self, device: &[u8; 32]) -> Result<Vec<Presentation>, StoreError>;

    /// Keep a withdrawal, in place of one of the same kind, signed or the
    /// server's own, by the same owner for the same pair and party, whose
    /// `before` is no later: the two kinds stand side by side. Past `cap` of its
    /// owner's, the oldest are dropped, a server's own last.
    fn keep_withdrawal(&self, w: &HeldWithdrawal, cap: usize) -> Result<(), StoreError>;

    /// The withdrawals held for a pair hash.
    fn withdrawals(&self, pair: &[u8; 32]) -> Result<Vec<HeldWithdrawal>, StoreError>;

    /// The withdrawals counted toward `owner`, in the order kept.
    fn withdrawals_by(&self, owner: &[u8; 32]) -> Result<Vec<HeldWithdrawal>, StoreError>;

    /// Drop `owner`'s signed withdrawal for `pair` and `party` where it is
    /// still `withdrawal`, checked or not: one that failed its check
    /// against the pair it names, or that will never stand again.
    fn drop_withdrawal(
        &self,
        owner: &[u8; 32],
        pair: &[u8; 32],
        party: &[u8; 32],
        withdrawal: &[u8],
    ) -> Result<(), StoreError>;

    /// Set or clear `owner`'s upgrade offer to `other`, on a friendship
    /// standing.
    fn set_offer(
        &self,
        owner: &[u8; 32],
        other: &[u8; 32],
        offer: Option<&StoredOffer>,
    ) -> Result<(), StoreError>;

    /// Record `owner`'s pending state toward `other` as one step: a request
    /// with the offer it carries, or, with `upgrade` and `pending.upgrade`,
    /// an upgrade offer and the pending out it shows `owner`. Whatever
    /// upgrade offer waited from `owner` to `other` goes, or is replaced.
    /// With `charge`, the request is counted in the ledger in the same
    /// step, and one `other`'s full requests dropped counted for it.
    fn ask(
        &self,
        owner: &Mailbox,
        other: &Mailbox,
        pending: &PendingOut,
        upgrade: Option<&StoredOffer>,
        charge: Option<&Charge>,
        report: &Report,
    ) -> Result<Vec<Left>, StoreError>;

    /// `parts`, in order, as one step, and what `report` asks of as that
    /// step left it, read inside it: what each part answered, and the
    /// pairs. The way an act that reads everything first writes once and
    /// tells from what it wrote.
    fn write(&self, parts: &[Part], report: &Report) -> Result<(Vec<Did>, Vec<Left>), StoreError>;

    /// A presentation answered `Reset` (§4.3 step 4), as one step: what
    /// `drops` names dropped as [`RelationshipStore::drop_presentations`]
    /// drops each pair's, `record` recorded where there is one, and with
    /// `upgrade`, `upgrade.0`'s request to `upgrade.1` taken as an upgrade
    /// offer, its offer moved among those and its pending out kept for
    /// `upgrade.0` alone. What each drop ended, and the row `record`
    /// replaced.
    #[allow(clippy::type_complexity)]
    fn answer_reset(
        &self,
        drops: &[([u8; 32], [u8; 32], Vec<[u8; 32]>)],
        record: Option<&Presentation>,
        upgrade: Option<(&Mailbox, &Mailbox)>,
    ) -> Result<(Vec<Ended>, Option<Presentation>), StoreError>;

    /// Drop each offer `owner` has waiting for `other`, by fingerprint, as
    /// one step: a request's, the request staying plain, or an upgrade
    /// offer, with the pending out it showed its owner.
    fn drop_offers(&self, pairs: &[FpPair]) -> Result<(), StoreError>;

    /// [`RelationshipStore::drop_offers`] for every offer from or to `fp`:
    /// the pairs, by fingerprint, it dropped one for.
    fn drop_offers_naming(&self, fp: &[u8; 32]) -> Result<Vec<FpPair>, StoreError>;

    /// `owner`'s upgrade offer to `other`, as it reads at `now`.
    fn offer(
        &self,
        owner: &[u8; 32],
        other: &[u8; 32],
        now: SystemTime,
    ) -> Result<Option<StoredOffer>, StoreError>;

    /// The keys with any offer waiting, as they read at `now`: for a sweep
    /// that knows the device that signed what it drops but not the
    /// identity.
    fn offerers(&self, now: SystemTime) -> Result<Vec<[u8; 32]>, StoreError>;

    /// Every offer `owner` has waiting, its requests' and its upgrade
    /// offers, by the party it is to, as they read at `now`.
    fn offers_from(
        &self,
        owner: &[u8; 32],
        now: SystemTime,
    ) -> Result<Vec<([u8; 32], StoredOffer)>, StoreError>;

    /// Keep the record of `from`'s rotation to `to`, verified by the
    /// caller. The first kept for `from` stands, as the first rotation
    /// accepted does.
    fn keep_rotation(
        &self,
        from: &[u8; 32],
        to: &[u8; 32],
        record: &[u8],
    ) -> Result<(), StoreError>;

    /// The rotation away from `from`, as its successor and its record.
    fn rotation_from(&self, from: &[u8; 32]) -> Result<Option<RotationRecord>, StoreError>;

    /// The rotation to `to`, as its predecessor and its record.
    fn rotation_to(&self, to: &[u8; 32]) -> Result<Option<RotationRecord>, StoreError>;

    // --- Owed work ---------------------------------------------------------

    /// Record each piece of work, as one step, answering its id in order:
    /// work already owed for the same cause is kept, and its id answered.
    /// Each key of the work is written as [`RelationshipStore::moved`]
    /// answers it in the same step, so work owed under a key a rotation
    /// moved from is owed where the rows went; a cause's keys are kept as
    /// given. [`Part::Owe`] does the same.
    fn owe(&self, owed: &[(Work, Cause)]) -> Result<Vec<OwedId>, StoreError>;

    /// Every piece of work owed, oldest first.
    fn owed(&self) -> Result<Vec<Owed>, StoreError>;

    /// Done or moot: gone. An id already gone is not an error.
    fn settle(&self, ids: &[OwedId]) -> Result<(), StoreError>;

    /// When the key no account links any more was orphaned: by the unlink
    /// that left its rows ([`Part::Orphan`]), or by its predecessor's,
    /// which a rotation moves with the rows, keeping the earlier of two.
    fn orphaned(&self, key: &[u8; 32]) -> Result<Option<SystemTime>, StoreError>;

    /// Every key orphaned at `by` or before, with when, oldest first.
    fn orphans(&self, by: SystemTime) -> Result<Vec<([u8; 32], SystemTime)>, StoreError>;

    /// Where `key`'s rows are now: the end of the moves the rotations
    /// [`RelationshipStore::rotate`] made from it, each recorded in its
    /// own step whether or not its record was kept, or `key` itself; an
    /// error where the moves loop, which no rotation leaves.
    fn moved(&self, key: &[u8; 32]) -> Result<[u8; 32], StoreError>;

    // --- The account -------------------------------------------------------

    /// What `of` keeps about itself; the defaults where it has kept
    /// nothing.
    fn account(&self, of: &Mailbox) -> Result<MessagingAccount, StoreError>;

    fn update_account(&self, of: &Mailbox, update: &AccountUpdate) -> Result<(), StoreError>;

    // --- Lifecycle (§6) ----------------------------------------------------

    /// An account linked an identity: stamp everything keyed by its bare
    /// login with the fingerprint, its rows and the rows naming it, its
    /// holds and its ledger, so it follows the identity. Two rows for one
    /// pair become one ([`Relationship::absorb`]), and an account's own
    /// record already on the fingerprint is the one kept. Idempotent.
    /// `owe` is owed in the same step, its ids in [`Rekeyed::owed`].
    fn claim(
        &self,
        login: &str,
        fingerprint: &[u8; 32],
        owe: &[(Work, Cause)],
    ) -> Result<Rekeyed, StoreError>;

    /// Whether `claim` would find anything keyed by `login` alone.
    fn claimable(&self, login: &str) -> Result<bool, StoreError>;

    /// The identity rotated to a successor key: re-stamp everything keyed
    /// by `from` with the key [`destination`] names, merging as `claim` does, presentations,
    /// offers and the withdrawals it counts toward among it; a successor
    /// already holding one for the same other party keeps its own, and a
    /// pair that had evidence both ways and has it no more ends its edge.
    /// An offer to `from`, which names it, goes, as
    /// [`RelationshipStore::drop_offers`] drops one. Owed work moves with
    /// the rows, its causes left as they were: one piece that becomes the
    /// same as another already owed is folded into it, and each
    /// presentation dropped owes its judging as a judging
    /// [`Part::DropPresentations`] does, in [`Rekeyed::judging`]. The move is
    /// recorded for [`RelationshipStore::moved`], but for a key that moved
    /// on before, whose rows are where its own move says. The orphaned
    /// clock moves too, keeping the earlier time.
    fn rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<Rekeyed, StoreError> {
        self.rotate_reporting(from, to, &Report::none(), &[])
            .map(|(rekeyed, _)| rekeyed)
    }

    /// [`RelationshipStore::rotate`], and what it left of `report`'s pairs
    /// and then of each edge it ended, by the parties as their rows keep
    /// them, in order, read inside the same step; `owe` is owed in that
    /// step once the rows have moved, its ids in [`Rekeyed::owed`].
    fn rotate_reporting(
        &self,
        from: &[u8; 32],
        to: &[u8; 32],
        report: &Report,
        owe: &[(Work, Cause)],
    ) -> Result<(Rekeyed, Vec<Left>), StoreError>;

    /// An account was deleted: its rows and the rows naming it, the
    /// friendships and approvals on them, the holds it placed or is held
    /// by, its ledger either way and its own record; and where it has a
    /// fingerprint, the presentations it made, the offers either way and
    /// its orphaned clock, its withdrawals kept, so that what they end
    /// stays ended. Returns how many
    /// rows went. Holds are the purged mailbox's where they carry its
    /// fingerprint, or its login and no fingerprint; its login is taken
    /// off the rest ([`RelationshipStore::hold`]).
    fn purge(&self, of: &Mailbox) -> Result<usize, StoreError>;

    /// How many rows [`RelationshipStore::purge`] would delete.
    fn purge_count(&self, of: &Mailbox) -> Result<usize, StoreError>;

    /// Reclaim at most `batch` of each kind of row: what lapsed before
    /// `lapsed_before`, a lapsed request's offer with it, and ledger
    /// entries from before `ledger_before`.
    /// Changes no answer, since a lapsed part already reads as gone.
    /// Returns how many rows changed, so a caller can go on until none
    /// do.
    fn cleanup(
        &self,
        lapsed_before: SystemTime,
        ledger_before: SystemTime,
        batch: usize,
    ) -> Result<usize, StoreError>;
}
