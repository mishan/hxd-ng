//! Instant messaging's domain (`docs/instant-messaging.md`): friends made
//! by request and response, presence summed across a login's sessions,
//! and what a stranger may learn of an account, over the relationship
//! store ([`crate::relationships`]).
//!
//! **Who takes part.** An account holding `AccessMessaging`
//! ([`crate::access::bit::MESSAGING`]), on a server whose `[messaging]`
//! is on, and never `admin` or `guest`, whatever their bits: `guest` is a
//! door several people share and `admin` a published handle on a
//! privileged account, as the extension has it.
//!
//! **What is told, and to whom.** Every event here goes to a
//! *messenger* session alone: one whose wire speaks the friend family,
//! or that has asked something of it. A client that never has is sent
//! nothing it could not read, which is what keeps both wires' existing
//! clients as they were. Instant messages are `im`'s, and message
//! requests and approvals `requests`'.
//!
//! **Presence is found in memory.** Each mailbox with a session taking
//! part keeps an entry on the roster: its sessions and its friends,
//! loaded from the store at its first session's announce and kept in
//! step by every friendship made or ended here, so a presence change is
//! fanned out under the roster lock without a store read. A burst of
//! changes is announced once with its final state, as voice's mute
//! flips are ([`Core::presence_flush`]).
//!
//! Store calls are made with the roster lock released, under
//! `Core::friend_writes`, which is taken first, so a friendship made
//! while a mailbox's entry is being loaded is in the entry either way.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tracing::warn;

use crate::access::bit;
use crate::inbox::{Mailbox, StoreError};
use crate::relationships::{
    AccountUpdate, Charge, Did, Ended, Ending, LedgerEntry, Left, Part, PendingOut, Profile,
    RelationId, Relationship, RelationshipStore, Report, RequestKind, Requester,
};
use crate::roster::{Announced, Event, RosterInner, SessionStatus, Uid, UserSession};
use crate::Core;

mod im;
mod portable;
mod requests;
mod retention;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod sequence;
#[cfg(test)]
mod tests;

pub(crate) use im::understands_requests;
pub use im::{Im, ImSent};
pub use portable::{Fetched, PresentResult, Presented, MAX_OBJECTS};
pub(crate) use portable::{KeptFloors, OwedIndex, Reconciled, Watched};
pub use requests::{Cleared, RequestAction, RequestGroup, RequestsListing};

/// [`Core::friend_writes`] held: what a step that must share its caller's
/// hold takes.
pub(crate) type FriendWrites<'a> = crate::instrument::TimedGuard<'a, crate::roster::FriendWriting>;

/// What `[messaging]` says, as far as the domain is concerned.
#[derive(Debug, Clone, Copy)]
pub struct MessagingPolicy {
    /// Off unless an operator turns it on, as the extension has it.
    pub enabled: bool,
    /// `MaxRosterSize`: what an account's rows may hold, a block aside: a
    /// request it sent counted, a request it was sent not.
    pub max_roster: usize,
    /// How long a friend request waits before it lapses, and a hold
    /// lasts (`request_retention_days`).
    pub request_retention: Duration,
    /// Friend requests delivered and waiting for one recipient; past it
    /// a new one is dropped.
    pub max_friend_requests: usize,
    /// Distinct recipients one sender may send requests in a rolling day.
    pub requests_per_day: usize,
    /// Distinct recipients requested from one address in a rolling day,
    /// whoever sent them (`[limits] requests_per_address`).
    pub requests_per_address: usize,
    /// How long a burst of presence changes is held back to be told once.
    pub presence_debounce: Duration,
    /// `MaxMessageBytes`: an instant message's text, in UTF-8 bytes.
    pub max_message_bytes: usize,
    /// Message requests one sender may send one recipient within
    /// `request_retention`.
    pub request_messages: usize,
    /// Senders whose requests one recipient may have waiting; past it a
    /// new one is dropped.
    pub max_requests: usize,
    /// An approved identity guest's messages wait for a recipient with
    /// no session, as an account's do; off, they reach a session that is
    /// there or nobody, as a plain guest's do (§4.1).
    pub queue_identity_guests: bool,
    /// How long what an identity no account links keeps is kept after
    /// its unlink, before it is retired (`unlinked_retention_days`):
    /// never, unless an operator says.
    pub unlinked_retention: Option<Duration>,
}

impl Default for MessagingPolicy {
    fn default() -> Self {
        MessagingPolicy {
            enabled: false,
            max_roster: 500,
            request_retention: Duration::from_secs(30 * 24 * 3600),
            max_friend_requests: 50,
            requests_per_day: 20,
            requests_per_address: 100,
            presence_debounce: Duration::from_secs(1),
            max_message_bytes: 4096,
            request_messages: 5,
            max_requests: 50,
            queue_identity_guests: false,
            unlinked_retention: None,
        }
    }
}

/// A login's presence, as the extension's `DATA_PRESENCE_STATE` has it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Presence {
    /// Only ever told; a session never sets it.
    Offline,
    #[default]
    Online,
    Away,
    /// The account's, not a session's: it hides every session from the
    /// account's friends.
    Invisible,
    Busy,
}

impl Presence {
    /// The most available of a login's sessions is what is shown.
    fn rank(self) -> u8 {
        match self {
            Presence::Online => 3,
            Presence::Busy => 2,
            Presence::Away => 1,
            Presence::Offline | Presence::Invisible => 0,
        }
    }
}

/// A roster row's state, as the extension's `DATA_ROSTER_STATE` has it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterState {
    /// Only in a Roster Entry (801): the row is gone.
    Removed,
    PendingOut,
    PendingIn,
    Accepted,
    Blocked,
}

/// One roster row as its owner sees it: what Get Roster (800) lists and
/// a Roster Entry (801) carries, whole, since a client replaces its copy
/// rather than merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendEntry {
    pub login: String,
    pub fingerprint: Option<[u8; 32]>,
    pub state: RosterState,
    pub alias: Option<String>,
    /// [`Presence::Offline`] for anything but a friend.
    pub presence: Presence,
    /// A friend's, whenever it keeps one: the text is not presence.
    pub status_text: Option<String>,
    /// A waiting request's `DATA_REQUEST_NOTE`, for the 804 a roster
    /// read owes it.
    pub note: Option<String>,
    /// The hashes of the friendships each party presented, for a portable
    /// friend (`docs/proposals/portable-friends.md` §4.2).
    pub friendships: Vec<[u8; 32]>,
    /// The other's offer waiting for this owner's answer: on its request,
    /// or an upgrade offer on a friendship (§4.1).
    pub offer: Option<Vec<u8>>,
    /// The withdrawal that ended a friendship, on a `Removed` entry.
    pub withdraw: Option<Vec<u8>>,
}

impl FriendEntry {
    fn removed(of: &Mailbox) -> FriendEntry {
        FriendEntry {
            login: of.login.clone(),
            fingerprint: of.fingerprint,
            state: RosterState::Removed,
            alias: None,
            presence: Presence::Offline,
            status_text: None,
            note: None,
            friendships: Vec::new(),
            offer: None,
            withdraw: None,
        }
    }

    /// What a session that did not ask for portable friendships is told:
    /// the entry as the extension has it.
    pub(crate) fn plain(mut self) -> FriendEntry {
        self.friendships.clear();
        self.offer = None;
        self.withdraw = None;
        self
    }

    fn asking(of: &Mailbox, note: Option<String>) -> FriendEntry {
        FriendEntry {
            state: RosterState::PendingIn,
            note,
            ..FriendEntry::removed(of)
        }
    }
}

/// What Find User (822) and Get User Info (825) answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundUser {
    pub login: String,
    /// The display name: the profile's nickname, or the login.
    pub name: String,
    /// Shown to a friend and to the account itself, never to anyone
    /// else, and never read as presence by its absence.
    pub presence: Option<(Presence, Option<String>)>,
    /// The fingerprint its account links, for a friendships session
    /// alone: what an offer is made to (`docs/proposals/
    /// portable-friends.md` §4.1). hxd-ng shows every link, so there is no
    /// hidden one to keep out of it.
    pub fingerprint: Option<[u8; 32]>,
    /// The whole profile, likewise; `None` is the extension's
    /// `NotFriends` beside the name.
    pub profile: Option<Profile>,
}

/// What an account shows of itself, to itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnPresence {
    pub state: Presence,
    pub status_text: Option<String>,
    pub discoverable: bool,
    pub takes_requests: bool,
}

/// A Set Presence (808): each `None` leaves its part as it was.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PresenceUpdate {
    /// [`Presence::Offline`] is not a state a session sets, and changes
    /// nothing.
    pub state: Option<Presence>,
    /// `Some(None)` clears the text.
    pub status_text: Option<Option<String>>,
    pub discoverable: Option<bool>,
    pub takes_requests: Option<bool>,
}

/// Why a messaging request was refused, by the extension's reason codes
/// where it has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessagingError {
    /// The caller does not take part (`NotMessagingEnabled`).
    NotEnabled,
    /// No such account, one outside messaging, or one that has blocked
    /// the caller: one answer for all three.
    AccountNotFound,
    /// The caller has blocked them.
    Blocked,
    AlreadyFriends,
    RequestPending,
    NotFriends,
    RosterFull,
    /// A bound of `docs/instant-messaging.md` §4.4.
    RateLimited,
    /// Past `max_message_bytes`.
    MessageTooLong,
    /// A reply naming no message between the two
    /// ([`crate::Reply::between`]).
    ReplyScope,
    /// The recipient has as many messages waiting as it may.
    QueueFull,
    /// A signature that does not name the recipient's identity.
    SignedElsewhere,
    /// A signed id already used for other words or another recipient.
    Equivocation,
    /// As many requests to one recipient as a sender may send
    /// (`request_full`).
    RequestFull,
    /// No request or approval of that sender's to answer.
    NoSuchRequest,
    /// A friendship act from a session that may not make one: it did not
    /// prove a device of the account's identity, or that device's
    /// certificate has expired or been revoked since
    /// (`docs/proposals/portable-friends.md` §3).
    NotDeviceProved,
    /// A friendship object that fails its checks, or is not the
    /// session's own act (`BadSignature`).
    BadSignature,
    /// A withdrawal held here ends it (`Withdrawn`).
    Withdrawn,
    /// Its `time` is not within `S` of the server's clock (`Stale`).
    Stale,
    /// Past [`MAX_OBJECTS`] in one request, or two withdrawals for one
    /// pair (§4.3): a failure with no reason code.
    TooMany,
    ServerError,
}

/// A reaction [`Core::friend_act`] refused, as the reactor is told it: a
/// session that may act no more may not react, and an account that could
/// not be read is the server's failure.
pub(crate) fn react_refused(e: MessagingError) -> crate::reaction::ReactError {
    match e {
        MessagingError::ServerError => crate::reaction::ReactError::ServerError,
        _ => crate::reaction::ReactError::NotAllowed,
    }
}

fn store_failed(e: StoreError) -> MessagingError {
    warn!("relationships: {e}");
    MessagingError::ServerError
}

/// What an entry is keyed by: a mailbox's fingerprint where it has one,
/// so a row read with the login an identity once had still finds it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Key {
    Identity([u8; 32]),
    Login(String),
}

impl Key {
    pub(crate) fn of(m: &Mailbox) -> Key {
        match m.fingerprint {
            Some(fp) => Key::Identity(fp),
            None => Key::Login(m.login.clone()),
        }
    }
}

/// What a session taking part keeps.
#[derive(Debug, Clone, Default)]
pub(crate) struct SessionState {
    /// What its last Set Presence said: online, away or busy.
    pub(crate) state: Presence,
    /// Its wire speaks the friend family, or it has asked something of
    /// it, so it is told.
    pub(crate) messenger: bool,
    /// It understands message requests (§4.1), having said whether its
    /// account takes them or listed them this login, so it sends
    /// requests of its own, is told what becomes of them, and is shown
    /// what an approval carries and that requests changed.
    pub(crate) understands_requests: bool,
}

/// A guest session's part in message requests (§4.1): on the session,
/// since a guest has no account of its own to keep it on, and gone with
/// it.
#[derive(Debug, Clone, Default)]
pub(crate) struct GuestRequests {
    /// Every recipient it asked, whatever became of the request.
    pub(crate) asked: HashSet<Key>,
    /// The recipients that approved it, or wrote back.
    pub(crate) approved: HashSet<Key>,
}

/// What friends are told of a login: its state and its text.
type Shown = (Presence, Option<String>);

/// A mailbox with sessions taking part.
pub(crate) struct Entry {
    mailbox: Mailbox,
    uids: Vec<Uid>,
    friends: HashSet<Key>,
    invisible: bool,
    status_text: Option<String>,
    /// What its friends were last told.
    told: Shown,
    /// The status text they were last shown it with, kept through
    /// Invisible as an offline account keeps its stored text.
    told_text: Option<String>,
}

/// Every entry, and the announcements owed.
#[derive(Default)]
pub(crate) struct Presences {
    by: HashMap<Key, Entry>,
    owed: HashMap<Key, Instant>,
    debounce: Duration,
    wake: Arc<tokio::sync::Notify>,
}

fn session_presence(s: &UserSession) -> Presence {
    let state = s.messaging.as_ref().map_or(Presence::Online, |m| m.state);
    // A quiet or detached session is away, whatever it last said.
    if state == Presence::Online && s.info.status != SessionStatus::Active {
        Presence::Away
    } else {
        state
    }
}

impl RosterInner {
    fn shown(&self, e: &Entry) -> Shown {
        if e.invisible {
            return (Presence::Offline, None);
        }
        e.uids
            .iter()
            .filter_map(|u| self.users.get(u))
            .map(session_presence)
            .max_by_key(|p| p.rank())
            .map_or((Presence::Offline, None), |p| (p, e.status_text.clone()))
    }

    /// What a friend reading `of` is shown: what friends were last told,
    /// so that a read never runs ahead of an announcement still owed; a
    /// change undone within the debounce is never announced, so a read
    /// that showed it would stay wrong. An invisible account reads as
    /// one with no session: offline, with the text it last had to them;
    /// `stored` is that text, as the store keeps it, for an account with
    /// no session at all.
    fn friend_view(&self, of: &Mailbox, stored: Option<String>) -> Shown {
        match self.presences.by.get(&Key::of(of)) {
            Some(e) => (e.told.0, e.told_text.clone()),
            None => (Presence::Offline, stored),
        }
    }

    /// What `of` shows itself: invisible as it is, rather than offline.
    fn own_state(&self, of: &Mailbox) -> Presence {
        match self.presences.by.get(&Key::of(of)) {
            Some(e) if e.invisible => Presence::Invisible,
            Some(e) => self.shown(e).0,
            None => Presence::Offline,
        }
    }

    /// The sessions of a mailbox taking part.
    pub(crate) fn taking_part(&self, of: &Mailbox) -> Vec<Uid> {
        self.presences
            .by
            .get(&Key::of(of))
            .map_or_else(Vec::new, |e| e.uids.clone())
    }

    /// The messenger sessions of a mailbox.
    pub(crate) fn messengers(&self, of: &Key) -> Vec<Uid> {
        let Some(e) = self.presences.by.get(of) else {
            return Vec::new();
        };
        e.uids
            .iter()
            .copied()
            .filter(|u| self.users.get(u).is_some_and(is_messenger))
            .collect()
    }

    /// Tell `of`'s messenger sessions `ev`, each as it asked to be told:
    /// what only portable friendships carry reaches a friendships session
    /// alone, and the rest are told the extension's event.
    pub(crate) fn tell_mailbox(&mut self, of: &Mailbox, ev: Event) {
        for uid in self.messengers(&Key::of(of)) {
            let ev = if self.users.get(&uid).is_some_and(is_friendships) {
                ev.clone()
            } else {
                plain(ev.clone())
            };
            self.send_to(uid, ev);
        }
    }

    /// Tell `of`'s sessions that are not friendships sessions alone, as
    /// they are told anything: what they show of an upgrade offer, which
    /// they never see.
    pub(crate) fn tell_plain(&mut self, of: &Mailbox, ev: Event) {
        for uid in self.messengers(&Key::of(of)) {
            if !self.users.get(&uid).is_some_and(is_friendships) {
                self.send_to(uid, plain(ev.clone()));
            }
        }
    }

    /// Tell `of`'s friendships sessions alone: an upgrade offer, which any
    /// other would show as a request from someone already a friend.
    pub(crate) fn tell_friendships(&mut self, of: &Mailbox, ev: Event) {
        for uid in self.messengers(&Key::of(of)) {
            if self.users.get(&uid).is_some_and(is_friendships) {
                self.send_to(uid, ev.clone());
            }
        }
    }

    /// `of`'s presence has changed: told once its debounce window
    /// closes, or now with none.
    pub(crate) fn presence_soon(&mut self, of: &Key) {
        if self.presences.debounce.is_zero() {
            self.presence_tell(of);
            return;
        }
        if !self.presences.owed.contains_key(of) {
            let due = Instant::now() + self.presences.debounce;
            self.presences.owed.insert(of.clone(), due);
            self.presences.wake.notify_one();
        }
    }

    fn presence_tell(&mut self, of: &Key) {
        let Some(e) = self.presences.by.get(of) else {
            return;
        };
        let now = self.shown(e);
        if now != e.told {
            let (state, status_text) = now.clone();
            let ev = Event::Presence {
                login: e.mailbox.login.clone(),
                fingerprint: e.mailbox.fingerprint,
                state,
                status_text,
            };
            let to: Vec<Uid> = e.friends.iter().flat_map(|f| self.messengers(f)).collect();
            for uid in to {
                self.send_to(uid, ev.clone());
            }
        }
        let e = self.presences.by.get_mut(of).expect("read above");
        e.told = now;
        if !e.invisible {
            e.told_text = e.status_text.clone();
        }
        if e.uids.is_empty() {
            self.presences.by.remove(of);
        }
    }

    /// A session taking part has left the roster, or is about to.
    pub(crate) fn presence_leave(&mut self, uid: Uid, of: &Mailbox) {
        let key = Key::of(of);
        if let Some(e) = self.presences.by.get_mut(&key) {
            e.uids.retain(|u| *u != uid);
            self.presence_soon(&key);
        }
    }

    /// `uid` takes part no more, though it has yet to leave.
    pub(crate) fn presence_end(&mut self, uid: Uid) {
        let Some(sess) = self.users.get_mut(&uid) else {
            return;
        };
        if sess.messaging.take().is_some() {
            let mailbox = sess.mailbox();
            self.presence_leave(uid, &mailbox);
        }
    }

    /// `a` and `b` are friends now, or no longer are.
    fn friends_changed(&mut self, a: &Mailbox, b: &Mailbox, friends: bool) {
        for (x, y) in [(a, b), (b, a)] {
            if let Some(e) = self.presences.by.get_mut(&Key::of(x)) {
                if friends {
                    e.friends.insert(Key::of(y));
                } else {
                    e.friends.remove(&Key::of(y));
                }
            }
        }
    }

    /// The roster row `owner` has about `other`, as it would list it:
    /// `asked` is the other's request to the owner, where one waits, and
    /// `text` the stored text a friend was last shown with.
    fn entry_of(
        &self,
        row: &Relationship,
        asked: Option<&PendingOut>,
        text: Option<String>,
    ) -> Option<FriendEntry> {
        let state = if row.blocked_at.is_some() {
            RosterState::Blocked
        } else if row.friendship.is_some() {
            RosterState::Accepted
        } else if row.pending_out.is_some() {
            RosterState::PendingOut
        } else if asked.is_some() {
            RosterState::PendingIn
        } else {
            return None;
        };
        let (presence, status_text) = if state == RosterState::Accepted {
            self.friend_view(&row.other, text)
        } else {
            (Presence::Offline, None)
        };
        Some(FriendEntry {
            login: row.other.login.clone(),
            fingerprint: row.other.fingerprint,
            state,
            alias: row.alias.clone(),
            presence,
            status_text,
            note: asked
                .filter(|_| state == RosterState::PendingIn)
                .and_then(|p| p.note.clone()),
            friendships: Vec::new(),
            offer: None,
            withdraw: None,
        })
    }
}

/// Is this a session taking part that is told of the friend family?
pub(crate) fn is_messenger(s: &UserSession) -> bool {
    s.messaging.as_ref().is_some_and(|m| m.messenger)
}

/// Is this a session that asked for portable friendships, and was let?
pub(crate) fn is_friendships(s: &UserSession) -> bool {
    s.info.transport.friendships
}

/// An event as a session that did not ask for portable friendships is
/// told it.
fn plain(ev: Event) -> Event {
    match ev {
        Event::FriendEntry(e) => Event::FriendEntry(Box::new(e.plain())),
        Event::FriendRequest {
            login,
            fingerprint,
            note,
            ..
        } => Event::FriendRequest {
            login,
            fingerprint,
            note,
            offer: None,
        },
        ev => ev,
    }
}

/// May an account with these bits and this login take part?
fn takes_part(login: &str, access: crate::AccessBits) -> bool {
    access.has(bit::MESSAGING) && !matches!(login, "admin" | "guest")
}

/// May this session take part, on a server where messaging is on?
pub(crate) fn session_takes_part(s: &UserSession) -> bool {
    s.is_person && takes_part(&s.login, s.access)
}

/// The caller, as a friend operation sees it.
struct Me {
    mailbox: Mailbox,
    /// Its session understands requests.
    understands: bool,
    /// What it proved ([`crate::roster::UserSession::proved`]), taken with
    /// the rest so a session gone by the store call is still recorded.
    proved: Option<[u8; 32]>,
}

impl Core {
    /// Turn instant messaging on, under `policy`. It needs the
    /// relationship store and the accounts an inbox brings
    /// ([`Core::with_inbox`]).
    pub fn with_messaging(mut self, policy: MessagingPolicy) -> Self {
        self.messaging_policy = policy;
        self.roster.lock().unwrap().presences.debounce = policy.presence_debounce;
        self
    }

    /// Key requests' addresses under `keyer` rather than a secret this
    /// process made up, so the per-address bound outlasts a restart.
    pub fn with_request_keyer(mut self, keyer: crate::relationships::RequestKeyer) -> Self {
        self.request_keyer = keyer;
        self
    }

    pub fn messaging_enabled(&self) -> bool {
        self.messaging_policy.enabled && self.relationships.is_some() && self.directory.is_some()
    }

    pub fn messaging_policy(&self) -> MessagingPolicy {
        self.messaging_policy
    }

    /// Would a session of this account take part, on this server? What a
    /// frontend asks before the attach, where the classic wire confirms
    /// capability bit 6.
    pub fn account_takes_part(
        &self,
        login: &str,
        access: crate::AccessBits,
        is_person: bool,
    ) -> bool {
        self.messaging_enabled() && is_person && takes_part(login, access)
    }

    /// Does this session take part, on a server where messaging is on?
    /// Decided as it was announced, and kept for its life.
    pub fn takes_part(&self, uid: Uid) -> bool {
        self.messaging_enabled()
            && self
                .roster
                .lock()
                .unwrap()
                .users
                .get(&uid)
                .is_some_and(|s| s.messaging.is_some())
    }

    /// What the caller's account shows of itself, as it set it: its
    /// state, [`Presence::Invisible`] included, its text, and its two
    /// switches. Asking makes the session no messenger.
    pub fn own_presence(&self, uid: Uid) -> Result<OwnPresence, MessagingError> {
        let store = self.friends_store()?;
        let mailbox = {
            let r = self.roster.lock().unwrap();
            let sess = r
                .users
                .get(&uid)
                .filter(|s| s.messaging.is_some())
                .ok_or(MessagingError::NotEnabled)?;
            sess.mailbox()
        };
        let account = store.account(&mailbox).map_err(store_failed)?;
        Ok(OwnPresence {
            state: self.roster.lock().unwrap().own_state(&mailbox),
            status_text: account.status_text,
            discoverable: account.discoverable,
            takes_requests: account.takes_requests,
        })
    }

    fn friends_store(&self) -> Result<&Arc<dyn RelationshipStore>, MessagingError> {
        match self.relationships.as_ref() {
            Some(s) if self.messaging_enabled() => Ok(s),
            _ => Err(MessagingError::NotEnabled),
        }
    }

    /// The caller, marked a messenger session, if it takes part.
    fn messenger(&self, uid: Uid) -> Result<Me, MessagingError> {
        let me = self.caller(uid, true)?;
        self.staying(uid)?;
        Ok(me)
    }

    /// Refused for a session on its way out, which acts no more: what it
    /// wrote now could land under a key its account no longer has.
    pub(crate) fn staying(&self, uid: Uid) -> Result<(), MessagingError> {
        let r = self.roster.lock().unwrap();
        match r.leaving(uid) {
            false => Ok(()),
            true => Err(MessagingError::NotEnabled),
        }
    }

    /// The mailbox a session's write to a store apart from the core file
    /// goes under, asked as it is queued (`crate::outbox::StoreQueue`):
    /// the key its account links now, else its login. None for a session
    /// that is refused by [`Self::staying`], or that acts under a key its
    /// account links no more.
    pub(crate) fn mailbox_now(&self, uid: Uid) -> Option<Mailbox> {
        self.staying(uid).ok()?;
        let own = {
            let r = self.roster.lock().unwrap();
            r.users.get(&uid)?.mailbox()
        };
        let links = self.admin.as_ref().and_then(|a| a.key_of(&own.login));
        match (links, own.fingerprint) {
            // The guest's key is its transport's, which no account links.
            (Some(key), Some(acts)) if key != Some(acts) && own.login != "guest" => None,
            (Some(Some(key)), None) => Some(Mailbox::identified(own.login, key)),
            _ => Some(own),
        }
    }

    /// The caller, if it takes part, marked a messenger session only when
    /// `messenger`.
    fn caller(&self, uid: Uid, messenger: bool) -> Result<Me, MessagingError> {
        if !self.messaging_enabled() {
            return Err(MessagingError::NotEnabled);
        }
        let mut r = self.roster.lock().unwrap();
        let sess = r.users.get_mut(&uid).ok_or(MessagingError::NotEnabled)?;
        let state = sess.messaging.as_mut().ok_or(MessagingError::NotEnabled)?;
        state.messenger |= messenger;
        Ok(Me {
            understands: state.understands_requests,
            mailbox: sess.mailbox(),
            proved: sess.proved(),
        })
    }

    /// The account `login` names, if it takes part.
    fn messaging_account(&self, login: &str) -> Result<Mailbox, MessagingError> {
        let directory = self
            .directory
            .as_ref()
            .ok_or(MessagingError::AccountNotFound)?;
        match directory.account(login) {
            Some((mailbox, access)) if takes_part(&mailbox.login, access) => Ok(mailbox),
            _ => Err(MessagingError::AccountNotFound),
        }
    }

    /// The account `login` names, as the caller may name it: not itself,
    /// and not one that has blocked it, which reads as no account at all
    /// (`docs/instant-messaging.md` §4.1, step 1).
    fn other(&self, me: &Me, login: &str) -> Result<Mailbox, MessagingError> {
        let them = self.messaging_account(login)?;
        if Key::of(&them) == Key::of(&me.mailbox)
            || self
                .friends_store()?
                .is_blocked(&them, &me.mailbox)
                .map_err(store_failed)?
        {
            return Err(MessagingError::AccountNotFound);
        }
        Ok(them)
    }

    #[track_caller]
    pub(crate) fn friend_writes(&self) -> FriendWrites<'_> {
        self.friend_writes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`Self::friend_writes`] for an act of `uid`'s, refused once the
    /// session is on its way out, or acts for an account or under an
    /// identity its account no longer holds. Asked under the hold, so a
    /// rotation, an unlink or a delete, each of which moves the account
    /// under it, finds no act of one still to write.
    #[track_caller]
    pub(crate) fn friend_act(&self, uid: Uid) -> Result<FriendWrites<'_>, MessagingError> {
        let writing = self.friend_writes();
        // The key first: one a change of the link ended is told of that, not
        // of a kick.
        self.holds_its_key(&writing, uid)?;
        self.staying(uid)?;
        Ok(writing)
    }

    /// Whether `uid`'s account still stands, and links the identity its
    /// session writes under, or none where it has none: a request
    /// written under a key its account gave up, or by an account deleted
    /// since its login read it, is a row nobody can answer. Refused as an
    /// ending session is where the account is gone, and as an unproved one
    /// where its key is. A change of the link ends the session
    /// (`Core::end_relinked`), but for one proving a device that links.
    ///
    /// Read from the accounts as they are served, no store asked: every
    /// change of a link is installed under the hold `_writing` is.
    fn holds_its_key(&self, _writing: &FriendWrites<'_>, uid: Uid) -> Result<(), MessagingError> {
        let Some(accounts) = self.admin.as_deref() else {
            return Ok(());
        };
        let (login, identity) = {
            let r = self.roster.lock().unwrap();
            match r.users.get(&uid) {
                // A guest's key stands for no account, and the server's
                // own session is none.
                Some(s) if s.login == "guest" || s.info.system => return Ok(()),
                Some(s) => (s.login.clone(), s.identity),
                None => return Ok(()),
            }
        };
        match accounts.key_of(&login) {
            None => Err(MessagingError::NotEnabled),
            Some(key) if key != identity => Err(MessagingError::NotDeviceProved),
            Some(_) => Ok(()),
        }
    }

    /// What follows a claim of `claimed`'s login for its fingerprint, under
    /// the hold it was made in: the roster's friend sets, and the fold
    /// settled, which `owed` owes until it is.
    pub(crate) fn claimed(
        &self,
        writing: &FriendWrites<'_>,
        claimed: &Mailbox,
        owed: &[crate::relationships::OwedId],
    ) {
        let Some(store) = self.relationships.as_ref() else {
            return;
        };
        let login = claimed.login.as_str();
        self.rekey_friends(writing, &Mailbox::login(login), claimed);
        // Settled only once its settling is whole, though nothing moved:
        // the step may have answered a `Settle` owed before it.
        if self.after_merge(writing, claimed) {
            if let Err(e) = store.settle(owed) {
                warn!("relationships: settling {login}'s claim: {e}");
            }
        }
    }

    /// `parts` written as one step of the store, with what it left of each
    /// pair of `pairs`, read inside that step, for its tells.
    fn write_left(
        &self,
        store: &Arc<dyn RelationshipStore>,
        parts: &[Part],
        pairs: &[(&Mailbox, &Mailbox)],
        now: SystemTime,
    ) -> Result<(Vec<Did>, Vec<Left>), StoreError> {
        let report = Report {
            pairs: pairs
                .iter()
                .map(|(a, b)| ((*a).clone(), (*b).clone()))
                .collect(),
            now,
        };
        store.write(parts, &report)
    }

    /// What a step left told to the parties `to` names, `left.pair`'s
    /// first first: each its entry for the other, made from what the step
    /// left and never from a read after it.
    pub(crate) fn tell_left(&self, left: &Left, to: [bool; 2]) {
        self.tell_left_with(left, to, None);
    }

    /// [`Self::tell_left`], with the withdrawal that ended the row where
    /// one did.
    fn tell_left_with(&self, left: &Left, to: [bool; 2], withdraw: Option<&[u8]>) {
        for (i, _) in to.iter().enumerate().filter(|(_, t)| **t) {
            let (of, other) = (&left.pair[i], &left.pair[1 - i]);
            let (row, theirs) = (left.rows[i].clone(), left.rows[1 - i].as_ref());
            let asked = theirs
                .and_then(|t| t.pending_out.clone())
                .filter(|p| p.delivered && !p.upgrade);
            let text = row
                .as_ref()
                .filter(|r| r.friendship.is_some())
                .and_then(|_| left.shown[1 - i].clone());
            let mut entry = {
                let r = self.roster.lock().unwrap();
                row.and_then(|row| r.entry_of(&row, asked.as_ref(), text))
                    .or_else(|| asked.map(|p| FriendEntry::asking(other, p.note)))
                    .unwrap_or_else(|| FriendEntry::removed(other))
            };
            portable::fields_left(left, i, &mut entry);
            let removed = entry.state == RosterState::Removed;
            if removed {
                entry.withdraw = withdraw.map(<[u8]>::to_vec);
            }
            // A friendships session shown the other's upgrade offer keeps
            // showing it while it is stored: the removal alone would clear
            // it, and nothing but the next presentation answered `Reset`
            // would show it again. One the lists refuse is left as the
            // drop they owe will tell it, never shown again, as 805 would
            // refuse it.
            let waiting = (theirs.and_then(|t| t.pending_out.as_ref()))
                .filter(|p| removed && p.upgrade)
                .zip(left.offers[1 - i].as_ref());
            let refused = waiting.is_some_and(|(_, o)| {
                let store = self.relationships.as_ref();
                match (store, other.fingerprint, of.fingerprint) {
                    (Some(store), Some(a), Some(b)) => {
                        !matches!(self.offer_refused(store, &o.offer, [a, b]), Ok(false))
                    }
                    _ => true,
                }
            });
            let mut r = self.roster.lock().unwrap();
            let told = Event::FriendEntry(Box::new(entry));
            match (waiting, refused) {
                (Some(_), true) => r.tell_plain(of, told),
                (Some((p, o)), false) => {
                    r.tell_mailbox(of, told);
                    r.tell_friendships(
                        of,
                        Event::FriendRequest {
                            login: other.login.clone(),
                            fingerprint: other.fingerprint,
                            note: p.note.clone(),
                            offer: Some(o.offer.clone()),
                        },
                    );
                }
                (None, _) => r.tell_mailbox(of, told),
            }
        }
    }

    /// The stored text a friend was last shown with, for its roster row.
    fn shown_text(&self, row: Option<&Relationship>) -> Option<String> {
        let row = row.filter(|r| r.friendship.is_some())?;
        self.relationships
            .as_ref()?
            .account(&row.other)
            .ok()?
            .shown_text
    }

    // --- Presence ------------------------------------------------------

    /// A session taking part is being announced: its mailbox's entry,
    /// loaded from the store if it has none yet. Called by `announce`
    /// before it takes the roster lock, and held until the entry is in.
    pub(crate) fn presence_load(&self, uid: Uid) -> Option<PresenceLoad<'_>> {
        if !self.messaging_enabled() {
            return None;
        }
        let mailbox = {
            let r = self.roster.lock().unwrap();
            let sess = r
                .users
                .get(&uid)
                .filter(|s| s.announced == Announced::Pending && session_takes_part(s))?;
            sess.mailbox()
        };
        // Read whether or not the mailbox has an entry now: one in the
        // roster may be gone by the join, when its last session's
        // announcement is told, and the join would build it empty. One on
        // its way out loads nothing, and writes nothing under a key it
        // may no longer have.
        let guard = self.friend_act(uid).ok()?;
        let fresh = {
            let store = self.relationships.as_ref()?;
            let now = self.clock.wall();
            let friends = match store.relationships(&mailbox, now) {
                Ok(rows) => rows
                    .iter()
                    .filter(|r| r.friendship.is_some() && r.blocked_at.is_none())
                    .map(|r| Key::of(&r.other))
                    .collect(),
                Err(e) => {
                    warn!("relationships: loading {}'s friends: {e}", mailbox.login);
                    HashSet::new()
                }
            };
            let account = store.account(&mailbox).unwrap_or_default();
            (friends, account.shown_text, account.status_text)
        };
        Some(PresenceLoad {
            _guard: guard,
            mailbox,
            fresh,
            shown: None,
        })
    }

    /// A join made the account visible, so what it set while Invisible is
    /// shown from now on: written once the join is in, so a session gone
    /// before it shows nothing, and outside the roster lock, still under
    /// `friend_writes`. Should the write fail, friends with no session of
    /// the account read older text they have already been shown.
    pub(crate) fn presence_shown(&self, load: PresenceLoad<'_>) {
        let (Some(text), Some(store)) = (load.shown, self.relationships.as_ref()) else {
            return;
        };
        let shown = AccountUpdate {
            shown_text: Some(text),
            ..AccountUpdate::default()
        };
        if let Err(e) = store.update_account(&load.mailbox, &shown) {
            warn!("relationships: {}'s shown text: {e}", load.mailbox.login);
        }
    }

    /// Set what the caller's presence, status text and settings say
    /// (Set Presence, 808).
    pub fn set_presence(&self, uid: Uid, update: PresenceUpdate) -> Result<(), MessagingError> {
        let me = self.messenger(uid)?;
        let store = self.friends_store()?;
        // So two updates land in the store and in the entry in one order,
        // and an entry being loaded reads the text either before or after.
        let _writing = self.friend_act(uid)?;
        let key = Key::of(&me.mailbox);
        // What friends read once the account has no session follows only
        // what it shows them while visible. Going Invisible keeps what
        // they were told, which a text still inside the debounce is not.
        let shown_text = {
            let r = self.roster.lock().unwrap();
            let e = r.presences.by.get(&key);
            let invisible = e.is_some_and(|e| e.invisible);
            match update.state {
                Some(Presence::Invisible) => e.map(|e| e.told_text.clone()),
                Some(Presence::Online | Presence::Away | Presence::Busy) if invisible => Some(
                    update
                        .status_text
                        .clone()
                        .unwrap_or_else(|| e.and_then(|e| e.status_text.clone())),
                ),
                _ if invisible => None,
                _ => update.status_text.clone(),
            }
        };
        // Taking requests is an opt-in, by a session, that lapses
        // (`docs/instant-messaging.md` §4.1).
        let account = AccountUpdate {
            status_text: update.status_text.clone(),
            shown_text,
            discoverable: update.discoverable,
            takes_requests: update
                .takes_requests
                .map(|on| on.then(|| self.clock.wall())),
            profile: None,
        };
        if account != AccountUpdate::default() {
            store
                .update_account(&me.mailbox, &account)
                .map_err(store_failed)?;
        }
        let mut r = self.roster.lock().unwrap();
        // Either answer says the session understands requests; only the
        // account's switch is turned off by a 0.
        if let (Some(_), Some(m)) = (
            update.takes_requests,
            r.users.get_mut(&uid).and_then(|s| s.messaging.as_mut()),
        ) {
            m.understands_requests = true;
        }
        match update.state {
            Some(Presence::Invisible) => {
                if let Some(e) = r.presences.by.get_mut(&key) {
                    e.invisible = true;
                }
            }
            Some(state @ (Presence::Online | Presence::Away | Presence::Busy)) => {
                if let Some(m) = r.users.get_mut(&uid).and_then(|s| s.messaging.as_mut()) {
                    m.state = state;
                }
                if let Some(e) = r.presences.by.get_mut(&key) {
                    e.invisible = false;
                }
            }
            Some(Presence::Offline) | None => {}
        }
        if let (Some(text), Some(e)) = (update.status_text, r.presences.by.get_mut(&key)) {
            e.status_text = text;
        }
        r.presence_soon(&key);
        Ok(())
    }

    /// Tell each login whose debounce window has closed what its friends
    /// should now see of it, and answer when the next one is due. The
    /// domain schedules nothing, so the binary runs this from a task
    /// woken by [`Core::presence_wake`] and by the deadline it returns.
    pub fn presence_flush(&self, now: Instant) -> Option<Instant> {
        let mut r = self.roster.lock().unwrap();
        let due: Vec<Key> = r
            .presences
            .owed
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for key in due {
            r.presences.owed.remove(&key);
            r.presence_tell(&key);
        }
        r.presences.owed.values().min().copied()
    }

    /// Notified when a login first owes an announcement.
    pub fn presence_wake(&self) -> Arc<tokio::sync::Notify> {
        self.roster.lock().unwrap().presences.wake.clone()
    }

    // --- The roster ----------------------------------------------------

    /// The caller's roster (Get Roster, 800): its friends with their
    /// presence, its blocks, the requests it sent and those waiting for
    /// it. An approval is no roster entry and is not listed.
    pub fn friends_roster(&self, uid: Uid) -> Result<Vec<FriendEntry>, MessagingError> {
        let me = self.messenger(uid)?;
        let store = self.friends_store()?;
        let now = self.clock.wall();
        let rows = store
            .relationships(&me.mailbox, now)
            .map_err(store_failed)?;
        let waiting = store.pending_in(&me.mailbox, now).map_err(store_failed)?;
        let texts: Vec<Option<String>> = rows.iter().map(|r| self.shown_text(Some(r))).collect();
        let r = self.roster.lock().unwrap();
        let mut out: Vec<FriendEntry> = rows
            .iter()
            .zip(texts)
            .filter_map(|(row, text)| r.entry_of(row, None, text))
            .collect();
        let listed: HashSet<Key> = out
            .iter()
            .map(|e| {
                Key::of(&Mailbox {
                    login: e.login.clone(),
                    fingerprint: e.fingerprint,
                })
            })
            .collect();
        for theirs in waiting {
            if listed.contains(&Key::of(&theirs.owner)) {
                continue;
            }
            out.push(FriendEntry::asking(
                &theirs.owner,
                theirs.pending_out.and_then(|p| p.note),
            ));
        }
        let portable = r.users.get(&uid).is_some_and(is_friendships);
        drop(r);
        // Read only for a session that is shown them.
        if portable {
            for e in out.iter_mut() {
                self.portable_fields(store, &me.mailbox, e, now);
            }
        }
        self.im_drain(uid, &me.mailbox);
        Ok(out)
    }

    /// Add Friend (802): ask `login` for friendship, or accept the
    /// request it already sent the caller (`docs/instant-messaging.md`
    /// §3). Answers `PendingOut` for a request, whether it was
    /// delivered, held or dropped (§4.4), and `Accepted` for a
    /// friendship.
    pub fn friend_add(
        &self,
        uid: Uid,
        login: &str,
        note: Option<String>,
    ) -> Result<RosterState, MessagingError> {
        self.friend_ask(uid, login, note, None)
    }

    /// [`Self::friend_add`], carrying an offer where `offer` is one
    /// (`docs/proposals/portable-friends.md` §4.1): a device act, and on a
    /// friendship already standing an upgrade offer, answered `Accepted`.
    pub fn friend_ask(
        &self,
        uid: Uid,
        login: &str,
        note: Option<String>,
        offer: Option<Vec<u8>>,
    ) -> Result<RosterState, MessagingError> {
        // The gate is asked under the lock a revocation's or an unlink's
        // cleanup takes, so what it admits is recorded before that cleanup
        // runs, and dropped by it, or refused after.
        let writing = self.friend_act(uid)?;
        let mut tidy = Vec::new();
        let asked = self.friend_ask_tidying(&writing, uid, login, note, offer, &mut tidy);
        if asked.is_ok() {
            if let Ok(store) = self.friends_store() {
                self.tidy(store, tidy);
            }
        }
        asked
    }

    /// [`Self::friend_ask`], what judging an offer's withdrawals tidied
    /// left in `tidy` for once it is done.
    fn friend_ask_tidying(
        &self,
        writing: &FriendWrites<'_>,
        uid: Uid,
        login: &str,
        note: Option<String>,
        offer: Option<Vec<u8>>,
        tidy: &mut Vec<Part>,
    ) -> Result<RosterState, MessagingError> {
        let (me, device) = match offer {
            Some(_) => self.device_act(uid).map(|(me, d)| (me, Some(d)))?,
            None => (self.messenger(uid)?, None),
        };
        let them = self.other(&me, login)?;
        let store = self.friends_store()?;
        let p = self.messaging_policy;
        if note.as_ref().is_some_and(|n| n.len() > p.max_message_bytes) {
            return Err(MessagingError::MessageTooLong);
        }
        let now = self.clock.wall();
        // Again under the lock a block's cleanup takes, so a block made
        // since `other` looked is seen here or ends what this writes.
        if store.is_blocked(&them, &me.mailbox).map_err(store_failed)? {
            return Err(MessagingError::AccountNotFound);
        }
        let offer = match (offer, device.as_ref()) {
            (Some(bytes), Some(device)) => {
                Some(self.check_offer(store, &me.mailbox, device, &them, bytes, tidy)?)
            }
            _ => None,
        };
        // No offer to a revoked identity is kept, as its revocation's
        // sweep keeps none.
        let offer = offer.filter(|_| !them.fingerprint.is_some_and(|f| self.identity_revoked(&f)));
        if store.is_blocked(&me.mailbox, &them).map_err(store_failed)? {
            return Err(MessagingError::Blocked);
        }
        let mine = store
            .relationship(&me.mailbox, &them, now)
            .map_err(store_failed)?;
        if mine.as_ref().is_some_and(|m| m.friendship.is_some()) {
            return match offer {
                Some(offer) => {
                    self.upgrade_offer(store, uid, &me.mailbox, &them, note, offer, None)?;
                    Ok(RosterState::Accepted)
                }
                None => Err(MessagingError::AlreadyFriends),
            };
        }
        // An upgrade offer waiting is a pending request to its sender, and
        // answered as one, whatever it was taken as.
        if mine.and_then(|m| m.pending_out).is_some() {
            return Err(MessagingError::RequestPending);
        }
        let theirs = store
            .relationship(&them, &me.mailbox, now)
            .map_err(store_failed)?
            .and_then(|t| t.pending_out);
        // One that meets an upgrade offer is answered by the 805 that
        // accepts it, from a session shown the offer; a session never
        // shown one asks as it sees, beside it.
        let shown = self
            .roster
            .lock()
            .unwrap()
            .users
            .get(&uid)
            .is_some_and(is_friendships);
        let upgrading = theirs.as_ref().is_some_and(|t| t.upgrade);
        if upgrading && shown {
            return Err(MessagingError::RequestPending);
        }
        let crossing = theirs.is_some() && !upgrading;
        // Two offers make no friendship: one that meets a request is
        // answered as the extension answers a crossing, and the client
        // answers the earlier request with an 805 instead.
        if crossing && offer.is_some() {
            return Err(MessagingError::RequestPending);
        }
        // Two crossing requests accept each other only from a session
        // that understands requests; any other is answered as the extension
        // answers it. Either way, whether or not the first was
        // delivered, so the answer says nothing of whether it was held.
        if crossing && !me.understands {
            return Err(MessagingError::RequestPending);
        }
        if store.roster_size(&me.mailbox, now).map_err(store_failed)? >= p.max_roster {
            return Err(MessagingError::RosterFull);
        }
        if crossing {
            self.befriend(writing, store, &me.mailbox, &them, now)?;
            return Ok(RosterState::Accepted);
        }

        // Held to the request bounds and counted in the ledger whether or
        // not it is taken as an upgrade offer below, so that nothing the
        // caller is answered, then or later, says what `them` holds.
        let addr = self.request_address(uid);
        let sender = Requester::Account(me.mailbox.clone());
        self.request_bounds(store, &sender, addr.as_deref(), &them, now)?;
        let held = store.is_held(&them, &sender, now).map_err(store_failed)?;
        // One on an edge a reset left inactive asks nothing new of `them`,
        // who is not told it as a request; it is answered, and shown its
        // sender, as a request is. One from a sender `them` declined is a
        // request, held.
        let upgrade = match offer.as_ref().filter(|_| !held) {
            Some(_) => self.reset_edge(store, &me.mailbox, &them, now, false)?,
            None => false,
        };
        let full = !held
            && !upgrade
            && store.pending_in(&them, now).map_err(store_failed)?.len() >= p.max_friend_requests;
        let charge = Charge {
            entry: LedgerEntry {
                kind: RequestKind::Friend,
                sender: Some(me.mailbox.clone()),
                address: addr,
                recipient: them.clone(),
                guid: None,
                bytes: note.as_ref().map_or(0, |n| n.len() as u64),
                at: now,
            },
            dropped: full,
        };
        if let Some(o) = offer.as_ref().filter(|_| upgrade) {
            let o = o.clone();
            self.upgrade_offer(store, uid, &me.mailbox, &them, note, o, Some(&charge))?;
            return Ok(RosterState::PendingOut);
        }
        let delivered = !held && !full;
        let offer = offer.filter(|_| delivered);
        let asked = PendingOut {
            sent_at: now,
            lapses_at: now + p.request_retention,
            delivered,
            note: note.clone(),
            offer: offer.clone(),
            upgrade: false,
        };
        let left = store
            .ask(
                &me.mailbox,
                &them,
                &asked,
                None,
                Some(&charge),
                &Report::of(&me.mailbox, &them, now),
            )
            .map_err(store_failed)?;
        self.tell_left(&left[0], [true, false]);
        if delivered {
            let mut r = self.roster.lock().unwrap();
            r.tell_mailbox(
                &them,
                Event::FriendRequest {
                    login: me.mailbox.login.clone(),
                    fingerprint: me.mailbox.fingerprint,
                    note,
                    offer: offer.map(|o| o.offer),
                },
            );
        }
        Ok(RosterState::PendingOut)
    }

    /// Friend Response (805): accept or decline the request `login`
    /// sent the caller. A decline holds its sender (§4.4).
    pub fn friend_respond(
        &self,
        uid: Uid,
        login: &str,
        accept: bool,
    ) -> Result<RosterState, MessagingError> {
        self.friend_answer(uid, login, accept, None)
    }

    /// [`Self::friend_respond`], accepting with a friendship where
    /// `friendship` is one: a device act (`docs/proposals/portable-friends.md`
    /// §4.1). It answers an upgrade offer too, which a decline or a
    /// plain accept drops alone.
    pub fn friend_answer(
        &self,
        uid: Uid,
        login: &str,
        accept: bool,
        friendship: Option<Vec<u8>>,
    ) -> Result<RosterState, MessagingError> {
        // The gate is asked under the lock a revocation's or an unlink's
        // cleanup takes, so what it admits is recorded before that cleanup
        // runs, and dropped by it, or refused after.
        let writing = self.friend_act(uid)?;
        let (me, device) = match friendship {
            Some(_) if accept => self.device_act(uid).map(|(me, d)| (me, Some(d)))?,
            _ => (self.messenger(uid)?, None),
        };
        let them = self.other(&me, login)?;
        let store = self.friends_store()?;
        let now = self.clock.wall();
        let pending = store
            .relationship(&them, &me.mailbox, now)
            .map_err(store_failed)?
            .and_then(|t| t.pending_out);
        // A request shown to the caller, or an upgrade offer it never is
        // shown as one; each with the offer its own.
        let asked = pending.as_ref().is_some_and(|p| p.delivered && !p.upgrade);
        let upgraded = pending.as_ref().is_some_and(|p| p.upgrade);
        let friends = store
            .relationship(&me.mailbox, &them, now)
            .map_err(store_failed)?
            .is_some_and(|r| r.friendship.is_some());
        let upgrade = match (them.fingerprint, me.mailbox.fingerprint) {
            (Some(a), Some(b)) if friends || upgraded => {
                store.offer(&a, &b, now).map_err(store_failed)?
            }
            _ => None,
        };
        let reset = upgraded
            && upgrade.is_some()
            && self.reset_edge(store, &them, &me.mailbox, now, true)?;
        // A signed acceptance of an upgrade whose offer lapsed while its
        // pending out stands is answered as one of a lapsed request's is.
        if upgraded && upgrade.is_none() && accept {
            if let Some(bytes) = friendship.as_ref() {
                if portable::lapsed_offer(bytes, now) {
                    return Err(MessagingError::Stale);
                }
            }
        }
        if !asked && !(friends && upgrade.is_some()) && !reset {
            return Err(MessagingError::NotFriends);
        }
        if !asked {
            let made = match (friendship.filter(|_| accept), device) {
                (Some(bytes), Some(device)) => {
                    let offered = upgrade.expect("checked above");
                    self.made_here(
                        &writing,
                        store,
                        &me.mailbox,
                        &device,
                        &them,
                        &offered,
                        bytes,
                    )?;
                    true
                }
                _ if friends => {
                    let parts: Vec<Part> = match (them.fingerprint, me.mailbox.fingerprint) {
                        (Some(a), Some(b)) => vec![Part::SetOffer(a, b, None)],
                        _ => Vec::new(),
                    };
                    let (_, left) = self
                        .write_left(store, &parts, &[(&me.mailbox, &them)], now)
                        .map_err(store_failed)?;
                    self.tell_left(&left[0], [true, false]);
                    false
                }
                // On an edge a reset left inactive the offer goes with the
                // pending out its sender is shown, and a decline holds the
                // sender as a request's does, in the same step.
                _ => {
                    let end = Ending {
                        offers: them.fingerprint.into_iter().collect(),
                        pending: true,
                        declined: (!accept).then(|| now + self.messaging_policy.request_retention),
                        ..Ending::default()
                    };
                    let end = Part::EndFriendship(me.mailbox.clone(), them.clone(), end);
                    let (_, left) = self
                        .write_left(store, &[end], &[(&me.mailbox, &them)], now)
                        .map_err(store_failed)?;
                    self.tell_left(&left[0], [true, true]);
                    false
                }
            };
            return Ok(if friends || made {
                RosterState::Accepted
            } else {
                RosterState::Removed
            });
        }
        if !accept {
            self.decline(store, &me.mailbox, &them, now)?;
            return Ok(RosterState::Removed);
        }
        // A request waiting takes no place, so accepting one at the cap
        // is refused and leaves it as it was.
        if store.roster_size(&me.mailbox, now).map_err(store_failed)?
            >= self.messaging_policy.max_roster
        {
            return Err(MessagingError::RosterFull);
        }
        match (friendship, device) {
            (Some(bytes), Some(device)) => {
                let offered = match pending.and_then(|p| p.offer) {
                    Some(o) => o,
                    None if portable::lapsed_offer(&bytes, now) => {
                        return Err(MessagingError::Stale)
                    }
                    None => return Err(MessagingError::BadSignature),
                };
                self.made_here(
                    &writing,
                    store,
                    &me.mailbox,
                    &device,
                    &them,
                    &offered,
                    bytes,
                )?;
            }
            _ => {
                self.befriend(&writing, store, &me.mailbox, &them, now)?;
            }
        }
        Ok(RosterState::Accepted)
    }

    /// Remove Friend (803): end a friendship, which is mutual, withdraw
    /// a request the caller sent, or decline one it was sent. Removing a
    /// friend holds them, as declining does (§4.4).
    pub fn friend_remove(&self, uid: Uid, login: &str) -> Result<(), MessagingError> {
        self.friend_unfriend(uid, login, None)
    }

    /// [`Self::friend_remove`], withdrawing where `withdraw` is a
    /// withdrawal: a device act that ends the friendship wherever the
    /// withdrawal reaches (`docs/proposals/portable-friends.md` §4.3),
    /// and keeps one it leaves each party's presentation standing for.
    /// Without one, a portable friendship ends here alone, under a
    /// withdrawal of the server's own; and so it does where the one it
    /// carries is refused, the removal standing and the refusal answered,
    /// for the client to sign afresh for its other servers.
    pub fn friend_unfriend(
        &self,
        uid: Uid,
        login: &str,
        withdraw: Option<Vec<u8>>,
    ) -> Result<(), MessagingError> {
        // The gate is asked under the lock a revocation's or an unlink's
        // cleanup takes, so what it admits is recorded before that cleanup
        // runs, and dropped by it, or refused after.
        let _writing = self.friend_act(uid)?;
        let me = self.messenger(uid)?;
        let withdraw = withdraw.map(|w| (w, self.device_act(uid).map(|(_, d)| d)));
        let them = self.other(&me, login)?;
        let store = self.friends_store()?;
        let now = self.clock.wall();
        let mine = store
            .relationship(&me.mailbox, &them, now)
            .map_err(store_failed)?;
        if mine.as_ref().is_some_and(|m| m.friendship.is_some()) {
            return self.unfriend_here(store, &me.mailbox, &them, withdraw);
        }
        if let Some(sent) = mine.and_then(|m| m.pending_out) {
            let cancel = Ending {
                pending: true,
                ..Ending::default()
            };
            let cancel = Part::EndFriendship(them.clone(), me.mailbox.clone(), cancel);
            let (_, left) = self
                .write_left(store, &[cancel], &[(&me.mailbox, &them)], now)
                .map_err(store_failed)?;
            self.tell_left(&left[0], [true, sent.upgrade || sent.delivered]);
            return Ok(());
        }
        let asked = store
            .relationship(&them, &me.mailbox, now)
            .map_err(store_failed)?
            .and_then(|t| t.pending_out)
            .is_some_and(|p| p.delivered);
        if asked {
            return self.decline(store, &me.mailbox, &them, now);
        }
        Err(MessagingError::NotFriends)
    }

    /// `me` ending its friendship with `them` here, as Remove Friend (803)
    /// does, with the withdrawal it carries, if any, and the device-act
    /// gate's answer for it.
    fn unfriend_here(
        &self,
        store: &Arc<dyn RelationshipStore>,
        me: &Mailbox,
        them: &Mailbox,
        withdraw: Option<(Vec<u8>, Result<portable::Device, MessagingError>)>,
    ) -> Result<(), MessagingError> {
        // What it ends here alone, read first: written with a withdrawal
        // that does not end the friendship, in its step.
        let mut end = self.end_here(store, me, them, &[]).map_err(store_failed)?;
        end.friendship = true;
        end.hold = Some(self.clock.wall() + self.messaging_policy.request_retention);
        let taken = match withdraw {
            Some((bytes, Ok(device))) => self
                .take_withdrawal(store, me, &device, them, bytes, Some(end.clone()))
                .map(Some),
            Some((_, Err(e))) => Err(e),
            None => Ok(None),
        };
        // A refused withdrawal ends the friendship here alone; a store's
        // failure, nothing, so a retry finds it still there.
        match taken {
            Err(MessagingError::ServerError) => return Err(MessagingError::ServerError),
            Ok(Some(_)) => return Ok(()),
            _ => {}
        }
        let (ended, left) = self
            .end_friendship(store, me, them, &end)
            .map_err(store_failed)?;
        // By the rows' mailboxes: `them` may name the friend by its key
        // alone.
        if let Some(e) = ended.ended {
            self.edge_ended_left(
                &Left {
                    pair: e.parties,
                    ..left
                },
                None,
            );
        }
        taken.map(|_| ())
    }

    /// Set or clear the caller's alias for a friend.
    pub fn friend_alias(
        &self,
        uid: Uid,
        login: &str,
        alias: Option<&str>,
    ) -> Result<(), MessagingError> {
        let me = self.messenger(uid)?;
        let them = self.other(&me, login)?;
        let store = self.friends_store()?;
        let _writing = self.friend_act(uid)?;
        let now = self.clock.wall();
        let Some(row) = store
            .relationship(&me.mailbox, &them, now)
            .map_err(store_failed)?
            .filter(|r| r.friendship.is_some() && r.blocked_at.is_none())
        else {
            return Err(MessagingError::NotFriends);
        };
        // By the row's mailbox, whose fingerprint finds what the entry
        // shows of the friendship.
        let alias = Part::SetAlias(me.mailbox.clone(), them, alias.map(str::to_owned));
        let (_, left) = self
            .write_left(store, &[alias], &[(&me.mailbox, &row.other)], now)
            .map_err(store_failed)?;
        self.tell_left(&left[0], [true, false]);
        Ok(())
    }

    /// A friendship by request alone, over whatever the two presented of
    /// each other that is held, and under the id one of them kept.
    fn befriend(
        &self,
        writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        a: &Mailbox,
        b: &Mailbox,
        now: SystemTime,
    ) -> Result<RelationId, MessagingError> {
        let (gone, kept) = self.unheld_between(store, a, b).map_err(store_failed)?;
        self.befriend_as(writing, store, a, b, now, kept, &gone)
    }

    /// Make `a` and `b` friends, under `id` where the pair had a
    /// friendship that a dropped presentation left waiting (`docs/
    /// proposals/portable-friends.md` §4.3), dropping in the same step the
    /// presentations of the pair that `drop` made. Either way the offers
    /// between them go: the first acceptance answers them all.
    #[allow(clippy::too_many_arguments)]
    fn befriend_as(
        &self,
        writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        a: &Mailbox,
        b: &Mailbox,
        now: SystemTime,
        id: Option<RelationId>,
        drop: &[[u8; 32]],
    ) -> Result<RelationId, MessagingError> {
        let mut approvals = Vec::new();
        for (x, y) in [(a, b), (b, a)] {
            if let Some(id) = store
                .relationship(x, y, now)
                .map_err(store_failed)?
                .and_then(|r| r.approval)
            {
                approvals.push(id);
            }
        }
        let parts = portable::befriend_parts(a, b, now, id, drop);
        let (did, left) = self
            .write_left(store, &parts, &[(a, b)], now)
            .map_err(store_failed)?;
        let Some(Did::Friends(id)) = did.first().cloned() else {
            unreachable!("a befriending answers its id");
        };
        if !drop.is_empty() {
            self.unjudge(store, [a.fingerprint, b.fingerprint].into_iter().flatten());
        }
        self.befriended(writing, &left[0], id, &approvals);
        Ok(id)
    }

    /// An edge a step ended, told to both from what the step left, with
    /// the withdrawal that ended it where one did.
    fn edge_ended_left(&self, left: &Left, withdraw: Option<&[u8]>) {
        let [a, b] = &left.pair;
        self.roster.lock().unwrap().friends_changed(a, b, false);
        self.tell_left_with(left, [true, true], withdraw);
    }

    /// What follows `a` and `b` being made friends under `id`, in place of
    /// the `approvals` it ended: presence, their entries, and what waited.
    fn befriended(
        &self,
        writing: &FriendWrites<'_>,
        left: &Left,
        id: RelationId,
        approvals: &[RelationId],
    ) {
        let [a, b] = &left.pair;
        self.roster.lock().unwrap().friends_changed(a, b, true);
        self.tell_left(left, [true, true]);
        self.friendship_releases(writing, a, b, id, approvals);
    }

    /// `me` declines `them`'s friend request: both told it is gone, and
    /// `them` held.
    fn decline(
        &self,
        store: &Arc<dyn RelationshipStore>,
        me: &Mailbox,
        them: &Mailbox,
        now: SystemTime,
    ) -> Result<(), MessagingError> {
        let end = Ending {
            offers: them.fingerprint.into_iter().collect(),
            pending: true,
            declined: Some(now + self.messaging_policy.request_retention),
            ..Ending::default()
        };
        let end = Part::EndFriendship(me.clone(), them.clone(), end);
        let (_, left) = self
            .write_left(store, &[end], &[(me, them)], now)
            .map_err(store_failed)?;
        self.tell_left(&left[0], [true, true]);
        Ok(())
    }

    /// The opaque key of the address `uid` connected from, where the
    /// per-address bound applies to it.
    fn request_address(&self, uid: Uid) -> Option<String> {
        let addr = self.roster.lock().unwrap().users.get(&uid)?.addr?;
        if self.conn_gate.exempt(addr) {
            return None;
        }
        self.address_key(uid)
    }

    /// The opaque key of the address `uid` connected from, `[limits]
    /// exempt` or not: what a plain guest is bounded and held by.
    fn address_key(&self, uid: Uid) -> Option<String> {
        let addr = self.roster.lock().unwrap().users.get(&uid)?.addr?;
        Some(self.request_keyer.key(addr))
    }

    /// The per-sender and per-address bounds a new request is held to,
    /// counting what was sent whatever became of it (§4.4). A recipient
    /// already requested today is not a new one.
    fn request_bounds(
        &self,
        store: &Arc<dyn RelationshipStore>,
        sender: &Requester,
        addr: Option<&str>,
        to: &Mailbox,
        now: SystemTime,
    ) -> Result<(), MessagingError> {
        let p = self.messaging_policy;
        let day = now
            .checked_sub(Duration::from_secs(24 * 3600))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let again = [RequestKind::Message, RequestKind::Friend]
            .into_iter()
            .map(|kind| store.requests_to(sender, to, kind, day))
            .try_fold(0, |n, c| c.map(|c| n + c))
            .map_err(store_failed)?
            > 0;
        if again {
            return Ok(());
        }
        if store.recipients_since(sender, day).map_err(store_failed)? >= p.requests_per_day {
            return Err(MessagingError::RateLimited);
        }
        if let Some(addr) = addr {
            if store
                .recipients_from_address(addr, day)
                .map_err(store_failed)?
                >= p.requests_per_address
            {
                return Err(MessagingError::RateLimited);
            }
        }
        Ok(())
    }

    // --- Blocks --------------------------------------------------------

    /// `blocker` blocks `blocked`, or unblocks it: the block written, what
    /// it ends ended in the same step, and each party told as the
    /// extension tells it. The blocked party hears only that the row is
    /// gone, never of the block. Under the hold the blocker's act took.
    pub(crate) fn block_changed(
        &self,
        _writing: &FriendWrites<'_>,
        store: &Arc<dyn RelationshipStore>,
        blocker: &Mailbox,
        blocked: &Mailbox,
        now_blocked: bool,
    ) -> Result<(), StoreError> {
        let at = self.clock.wall();
        if self.friends_store().is_err() {
            return store.set_blocked(blocker, blocked, now_blocked, at);
        }
        if !now_blocked {
            let unblock = Part::SetBlocked(blocker.clone(), blocked.clone(), false, at);
            let (_, left) = self.write_left(store, &[unblock], &[(blocker, blocked)], at)?;
            self.tell_left(&left[0], [true, false]);
        } else {
            // Whether the blocked had a row to see go: only then is it
            // told, so a block on a stranger tells it nothing. Read before
            // anything is written, so that a read that fails writes nothing.
            let shown = store
                .relationship(blocker, blocked, at)?
                .and_then(|r| r.pending_out)
                .is_some_and(|p| p.delivered);
            // An upgrade the blocked had waiting goes with the block, and
            // is told as a decline is, which says nothing of the block.
            let upgraded = store
                .relationship(blocked, blocker, at)?
                .and_then(|r| r.pending_out)
                .is_some_and(|p| p.upgrade);
            let mut end = self.end_here(store, blocker, blocked, &[])?;
            // Its requests and approvals end with it, an approval silently:
            // one is never in 800 or 801 (§4.6).
            end.block = Some(at);
            end.friendship = true;
            let (ended, left) = self.end_friendship(store, blocker, blocked, &end)?;
            if let Some(e) = &ended.ended {
                let [a, b] = &e.parties;
                self.roster.lock().unwrap().friends_changed(a, b, false);
            }
            let unsaid = ended.ended.is_none() && !shown && !upgraded;
            self.tell_left(&left, [true, !unsaid]);
            self.block_deletes_requests(blocker, blocked);
        }
        Ok(())
    }

    /// Every block of any of `keys` as a block of `login` alone, at its time
    /// and under its alias, the first key's before the next's, which
    /// the commit of the account's unlink writes: else the account sheds
    /// each by giving the key up. Read under the hold that commit is made
    /// in, which every block is written under.
    pub(crate) fn blocks_kept(
        &self,
        login: &str,
        keys: &[[u8; 32]],
    ) -> Result<(Vec<Part>, Report), StoreError> {
        let mut report = Report {
            pairs: Vec::new(),
            now: self.clock.wall(),
        };
        let (mut parts, mut aliases) = (Vec::new(), Vec::new());
        let Some(store) = self.relationships.as_ref() else {
            return Ok((parts, report));
        };
        let mut naming = Vec::new();
        for key in keys {
            naming.extend(store.naming(&Mailbox::identified(login, *key), report.now)?);
        }
        let mut kept = std::collections::HashSet::new();
        for row in naming {
            let Some(at) = row.blocked_at else { continue };
            if !kept.insert(Key::of(&row.owner)) {
                continue;
            }
            let end = Ending {
                block: Some(at),
                friendship: true,
                ..Ending::default()
            };
            let bare = Mailbox::login(login);
            if row.alias.is_some() {
                aliases.push(Part::SetAlias(row.owner.clone(), bare.clone(), row.alias));
            }
            parts.push(Part::EndFriendship(row.owner.clone(), bare.clone(), end));
            report.pairs.push((row.owner, bare));
        }
        parts.append(&mut aliases);
        Ok((parts, report))
    }

    /// What [`Self::blocks_kept`] did told as [`Self::block_changed`] tells
    /// a block: `did` begins with its answers, one for each of `left`.
    pub(crate) fn tell_blocks_kept(&self, did: &[Did], left: &[Left]) {
        for (did, left) in did.iter().zip(left) {
            let Did::Ended(Ended { ended, .. }) = did else {
                unreachable!("an ending answers what it ended");
            };
            if let Some(e) = ended {
                let [a, b] = &e.parties;
                self.roster.lock().unwrap().friends_changed(a, b, false);
            }
            self.tell_left(left, [true, ended.is_some()]);
            self.block_deletes_requests(&left.pair[0], &left.pair[1]);
        }
    }

    /// The fold a claim or a rotation made can leave a block beside a
    /// live friendship or approval, or a request beside a friendship:
    /// end each, and tell both parties, as the act that would have ended
    /// it would have (`docs/instant-messaging.md` §6). Under the hold the
    /// fold was made in. Whether every read and write of it was made.
    pub(crate) fn after_merge(&self, _writing: &FriendWrites<'_>, me: &Mailbox) -> bool {
        let Some(store) = self.relationships.as_ref() else {
            return true;
        };
        let now = self.clock.wall();
        // Every pair a row of either party names `me` in, each once: a
        // fold can leave state in a row of the other's alone.
        let others = store.relationships(me, now).and_then(|mine| {
            let theirs = store.naming(me, now)?;
            let mut seen = HashSet::new();
            let others =
                (mine.into_iter().map(|r| r.other)).chain(theirs.into_iter().map(|r| r.owner));
            Ok(others
                .filter(|o| seen.insert(Key::of(o)))
                .collect::<Vec<_>>())
        });
        let others = match others {
            Ok(others) => others,
            Err(e) => {
                warn!("relationships: reading {}'s after a merge: {e}", me.login);
                return false;
            }
        };
        let mut whole = true;
        let mut told: Vec<(Left, [bool; 2])> = Vec::new();
        for other in others {
            let read = store.relationship(me, &other, now).and_then(|mine| {
                let theirs = store.relationship(&other, me, now)?;
                Ok((
                    mine.unwrap_or_else(|| Relationship::new(me, &other)),
                    theirs,
                ))
            });
            let (mine, theirs) = match read {
                Ok(read) => read,
                Err(e) => {
                    warn!(
                        "relationships: reading {}'s after a merge: {e}",
                        other.login
                    );
                    whole = false;
                    continue;
                }
            };
            // A rotation the directory has no account for names the
            // successor by its key alone; the friend's row has the login
            // it is known by.
            let me = &Mailbox {
                login: theirs
                    .as_ref()
                    .map_or_else(|| me.login.clone(), |t| t.other.login.clone()),
                fingerprint: me.fingerprint,
            };
            let blocked = mine.blocked_at.is_some()
                || theirs.as_ref().is_some_and(|t| t.blocked_at.is_some());
            // Both told, the friend only where `me` has a login: with no
            // row of the friend's to give the login a rotation's successor
            // is known by, there is no entry to name.
            let to = |left: &Left| {
                let mine = Key::of(&left.pair[0]) == Key::of(me);
                let named = !me.login.is_empty();
                if mine {
                    [true, named]
                } else {
                    [named, true]
                }
            };
            // A block ends what a block made now ends (`block_changed`),
            // written as the block it already is.
            let ends = mine.friendship.is_some()
                || mine.approval.is_some()
                || mine.pending_out.is_some()
                || theirs
                    .as_ref()
                    .is_some_and(|t| t.approval.is_some() || t.pending_out.is_some());
            let block = mine.blocked_at.map(|at| (me, &other, at)).or_else(|| {
                let at = theirs.as_ref().and_then(|t| t.blocked_at)?;
                Some((&other, me, at))
            });
            if let Some((x, y, at)) = block.filter(|_| ends) {
                // Told as `block_changed` tells it: the blocked party only
                // where it saw a request go, had an upgrade waiting or lost
                // a friendship.
                let (blockers, blockeds) = match Key::of(x) == Key::of(me) {
                    true => (Some(&mine), theirs.as_ref()),
                    false => (theirs.as_ref(), Some(&mine)),
                };
                let shown =
                    (blockers.and_then(|r| r.pending_out.as_ref())).is_some_and(|p| p.delivered);
                let upgraded =
                    (blockeds.and_then(|r| r.pending_out.as_ref())).is_some_and(|p| p.upgrade);
                let ending = self.end_here(store, x, y, &[]).map(|here| Ending {
                    block: Some(at),
                    friendship: true,
                    ..here
                });
                match ending.and_then(|end| self.end_friendship(store, x, y, &end)) {
                    Ok((ended, left)) => {
                        let unsaid = ended.ended.is_none() && !shown && !upgraded;
                        if let Some(e) = ended.ended {
                            let [a, b] = &e.parties;
                            self.roster.lock().unwrap().friends_changed(a, b, false);
                        }
                        let mut to = to(&left);
                        let theirs_at = usize::from(Key::of(&left.pair[1]) == Key::of(y));
                        to[theirs_at] &= !unsaid;
                        told.push((left, to));
                    }
                    Err(e) => {
                        warn!("relationships: settling a merge: {e}");
                        whole = false;
                    }
                }
            }
            let friends = mine.friendship.is_some() && !blocked;
            let mut clear = Vec::new();
            if friends && mine.pending_out.is_some() {
                clear.push(Part::SetPendingOut(me.clone(), other.clone(), None));
            }
            if friends && theirs.as_ref().is_some_and(|t| t.pending_out.is_some()) {
                clear.push(Part::SetPendingOut(other.clone(), me.clone(), None));
            }
            if !clear.is_empty() {
                match self.write_left(store, &clear, &[(me, &other)], now) {
                    Ok((_, mut left)) => {
                        let left = left.remove(0);
                        let to = to(&left);
                        told.push((left, to));
                    }
                    Err(e) => {
                        warn!("relationships: settling a merge: {e}");
                        whole = false;
                    }
                }
            }
        }
        for (left, to) in told {
            self.tell_left(&left, to);
        }
        whole
    }

    /// Everything a claim or a rotation re-keyed from `from` to `to` is
    /// known by `to` in the roster's friend sets too: under the hold the
    /// store moved in, or an act between the two would change a set the
    /// rekey then undoes.
    pub(crate) fn rekey_friends(&self, _writing: &FriendWrites<'_>, from: &Mailbox, to: &Mailbox) {
        let (from, to) = (Key::of(from), Key::of(to));
        let mut r = self.roster.lock().unwrap();
        for e in r.presences.by.values_mut() {
            if e.friends.remove(&from) {
                e.friends.insert(to.clone());
            }
        }
    }

    /// Purge the relationships of the account whose mailbox is `of`, its
    /// bare login's among them, which a claim not yet made leaves keyed by
    /// the login alone, as one step, telling everyone it had a friendship
    /// or a request with that its row is gone. One that cannot be read or
    /// written is an error, everything as it was.
    #[cfg(test)]
    pub(crate) fn purge_relationships(
        &self,
        writing: &FriendWrites<'_>,
        of: &Mailbox,
    ) -> Result<(), StoreError> {
        let Some(store) = self.relationships.as_ref() else {
            return Ok(());
        };
        let (purged, audience) = self.purge_plan(writing, of)?;
        let parts: Vec<Part> = purged.into_iter().map(Part::Purge).collect();
        store.write(&parts, &Report::none())?;
        self.tell_purged(&audience);
        Ok(())
    }

    /// The mailboxes a delete of `of` purges the relationships of, a key
    /// a rotation moved its rows to among them, and each party to tell,
    /// read before anything is written, so a purge whose audience cannot
    /// be read writes nothing.
    #[allow(clippy::type_complexity)]
    pub(crate) fn purge_plan(
        &self,
        _writing: &FriendWrites<'_>,
        of: &Mailbox,
    ) -> Result<(Vec<Mailbox>, Vec<(Mailbox, Mailbox)>), StoreError> {
        let mut purged = crate::accounts::purged_with(of);
        let Some(store) = self.relationships.as_ref() else {
            return Ok((purged, Vec::new()));
        };
        let now = self.clock.wall();
        if let Some(fp) = of.fingerprint {
            // And where a rotation moved them, its owed work with them, but
            // for a key another account links, whose rows are its own: a
            // directory that cannot say leaves the purge to be tried again.
            let moved = store.moved(&fp)?;
            let owned = match self.directory.as_ref() {
                Some(d) => d
                    .account_by_key(&moved)?
                    .is_none_or(|(m, _)| m.login == of.login),
                None => true,
            };
            if moved != fp && owned {
                purged.push(Mailbox::identified(of.login.clone(), moved));
            }
        }
        let mut audience = Vec::new();
        for m in &purged {
            let rows = store.relationships(m, now)?.into_iter().filter(|r| {
                r.friendship.is_some() || r.pending_out.as_ref().is_some_and(|p| p.delivered)
            });
            audience.extend(rows.map(|r| (m.clone(), r.other)));
            // A row naming it, a block among them, goes whatever it holds.
            let naming = store.naming(m, now)?.into_iter();
            let waiting = naming.chain(store.pending_in(m, now)?);
            let waiting = waiting.chain(store.upgrades_to(m, now)?);
            audience.extend(waiting.map(|r| (m.clone(), r.owner)));
        }
        Ok((purged, audience))
    }

    /// Everyone [`Self::purge_plan`] found told that its row with the
    /// deleted account is gone, once the purge is made.
    pub(crate) fn tell_purged(&self, audience: &[(Mailbox, Mailbox)]) {
        // Each party to a presentation it made is judged again.
        self.unjudge_all();
        let mut r = self.roster.lock().unwrap();
        // Each entry told once, whatever it had with them: an entry for
        // each of the account's mailboxes.
        let mut told = HashSet::new();
        for (of, other) in audience {
            r.friends_changed(of, other, false);
            if told.insert((Key::of(of), Key::of(other))) {
                let removed = FriendEntry::removed(of);
                r.tell_mailbox(other, Event::FriendEntry(Box::new(removed)));
            }
        }
    }

    /// Under the hold, whether `of`, which an act found before it took the
    /// hold, still names that account: by its key where it has one, else
    /// by its login. A delete holds it from its purge until the account
    /// is gone, so a write that passes lands before the purge, which takes
    /// it, or not at all. A guest names no account. One gone, or now
    /// another's, reads as no account.
    pub(crate) fn still_account(&self, _writing: &FriendWrites<'_>, of: &Mailbox) -> bool {
        let Some(directory) = self.directory.as_ref().filter(|_| of.login != "guest") else {
            return true;
        };
        let found = match of.fingerprint {
            Some(fp) => directory.account_by_key(&fp),
            None => directory.account_by_login(&of.login),
        };
        // A directory that cannot answer vouches for nobody.
        matches!(found, Ok(Some((m, _))) if Key::of(&m) == Key::of(of))
    }

    /// [`Self::still_account`] of `of` found by its login, or by a session
    /// of it: whether that login's account is still `of`, and not that
    /// another account links its key by now.
    pub(crate) fn still_named(&self, _writing: &FriendWrites<'_>, of: &Mailbox) -> bool {
        let Some(directory) = self.directory.as_ref().filter(|_| of.login != "guest") else {
            return true;
        };
        let found = directory.account_by_login(&of.login);
        matches!(found, Ok(Some((m, _))) if Key::of(&m) == Key::of(of))
    }

    // --- Discovery -----------------------------------------------------

    /// Find User (822): the account `login` names, as the caller may see
    /// it. Presence for a friend alone.
    pub fn find_user(&self, uid: Uid, login: &str) -> Result<FoundUser, MessagingError> {
        self.found(uid, login, false)
    }

    /// Get User Info (825): the same, with the whole profile for a
    /// friend or the account itself.
    pub fn messaging_user_info(&self, uid: Uid, login: &str) -> Result<FoundUser, MessagingError> {
        self.found(uid, login, true)
    }

    fn found(&self, uid: Uid, login: &str, profile: bool) -> Result<FoundUser, MessagingError> {
        let me = self.messenger(uid)?;
        let store = self.friends_store()?;
        let them = if Key::of(&self.messaging_account(login)?) == Key::of(&me.mailbox) {
            me.mailbox.clone()
        } else {
            self.other(&me, login)?
        };
        let now = self.clock.wall();
        let shown = Key::of(&them) == Key::of(&me.mailbox)
            || store
                .relationship(&me.mailbox, &them, now)
                .map_err(store_failed)?
                .is_some_and(|r| r.friendship.is_some() && r.blocked_at.is_none());
        let account = store.account(&them).map_err(store_failed)?;
        let name = account
            .profile
            .nickname
            .clone()
            .unwrap_or_else(|| them.login.clone());
        let mine = Key::of(&them) == Key::of(&me.mailbox);
        let presence = shown.then(|| {
            let r = self.roster.lock().unwrap();
            if mine {
                (r.own_state(&them), account.status_text.clone())
            } else {
                r.friend_view(&them, account.shown_text.clone())
            }
        });
        let portable = self
            .roster
            .lock()
            .unwrap()
            .users
            .get(&uid)
            .is_some_and(is_friendships);
        Ok(FoundUser {
            fingerprint: them.fingerprint.filter(|_| portable),
            login: them.login,
            name,
            presence,
            profile: (shown && profile).then_some(account.profile),
        })
    }
}

/// A mailbox's entry being loaded at its session's announce, holding
/// `Core::friend_writes` until it is in.
pub(crate) struct PresenceLoad<'a> {
    _guard: FriendWrites<'a>,
    mailbox: Mailbox,
    /// The friends, the text they were last shown and the account's own,
    /// read for an entry made by the join.
    fresh: (HashSet<Key>, Option<String>, Option<String>),
    /// The text to store as shown, once the join is in.
    shown: Option<Option<String>>,
}

impl RosterInner {
    /// `uid` is announced, taking part: in its mailbox's entry, and its
    /// friends told.
    pub(crate) fn presence_join(&mut self, uid: Uid, load: &mut PresenceLoad<'_>) {
        let key = Key::of(&load.mailbox);
        if let Some(sess) = self.users.get_mut(&uid) {
            sess.messaging = Some(SessionState {
                messenger: sess.info.transport.messaging,
                ..SessionState::default()
            });
        }
        let (friends, shown_text, status_text) = std::mem::take(&mut load.fresh);
        if shown_text != status_text {
            load.shown = Some(status_text.clone());
        }
        let e = match self.presences.by.entry(key.clone()) {
            // One whose last session's leaving is yet to be told keeps
            // only what was told, which the join is told against.
            std::collections::hash_map::Entry::Occupied(o) if o.get().uids.is_empty() => {
                let e = o.into_mut();
                (e.friends, e.told_text, e.status_text) = (friends, shown_text, status_text);
                e
            }
            std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
            std::collections::hash_map::Entry::Vacant(v) => v.insert(Entry {
                mailbox: load.mailbox.clone(),
                uids: Vec::new(),
                friends,
                invisible: false,
                told_text: shown_text,
                status_text,
                told: (Presence::Offline, None),
            }),
        };
        // A new session starts online, whatever another said before,
        // so signing on is announced.
        if !e.uids.contains(&uid) {
            e.uids.push(uid);
            e.invisible = false;
        }
        self.presence_soon(&key);
    }
}
