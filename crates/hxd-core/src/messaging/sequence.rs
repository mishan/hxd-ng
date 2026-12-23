//! Sequences of friendship acts by two linked accounts, run against a
//! real core on a given relationship store, conformance-style: each
//! store's tests call [`run`] with the steps a property test draws, and
//! every step is held to what a store transition must keep, whatever
//! failed in it:
//!
//! - an edge made active by presentations has evidence both ways while it
//!   is active;
//! - an edge that went inactive was told to both parties, and nothing is
//!   told as removed while the store still holds the friendship;
//! - each party's friend set in the roster is the store's;
//! - a request hold exists exactly where a removal or a withdrawal that
//!   ended both sides' evidence placed one;
//! - an edge is made active only over evidence held at the floors, and an
//!   accepted friendship takes the id a dropped presentation kept;
//! - a withdrawal kept stands at the floors, and one taken stays held, or
//!   one of its key cutting as far, that its signer's kept floor has not
//!   passed, until that floor rises: one that no longer stands never
//!   costs one that does;
//! - with nothing failing, a pair whose presentations both ways are held,
//!   between parties that take part and with room on both rosters, is
//!   friends once the ticks are quiet, whoever presented last and whatever
//!   made the room;
//! - with nothing failing, a pass over both parties leaves no evidence
//!   that a reset shows is not held, and a second, with nothing of the
//!   first remembered, changes and tells nothing;
//! - each direction's pending state is one the model allows: a request,
//!   with the offer it carries, or an upgrade offer, never both; none
//!   beside a friendship or a block; and an upgrade offer on an edge a
//!   reset left inactive only while the record it was taken on stands;
//! - every live session of each party, plain ones included, shows what a
//!   fresh read of its roster would, offers and listed friendships
//!   included; a session that did not ask for portable friendships is
//!   never told an offer;
//! - an act tells from what its writes left, never from a read after
//!   them;
//! - a pass drops an offer only where what is installed forbids it or a
//!   drop it ran that was owed names it, and ticks with nothing failing
//!   leave none such, nor a revoked device's presentation;
//! - only work an install names, which a start's installs name again, is
//!   ever owed in memory alone;
//! - an answer to a request or an upgrade waiting is never refused as if
//!   there were none;
//! - an ask with an offer that is answered, by a party with no friendship
//!   and nothing pending, is answered and told to it alike whatever the
//!   other party holds;
//! - every ask, plain or with an offer, from whatever the asker can see,
//!   is answered and told to the asker alike in a twin run where no
//!   `Reset` record ever makes an upgrade offer: what the other party
//!   holds never shows. The request ledger may differ, the answer may not.
//!
//! [`run_failing_each_call`] replays sequences with each store call a step
//! makes failing in turn: a step answered with an error leaves the store as
//! it was and tells nothing, but for a refusal it answers over its change,
//! as a removal of a friend whose withdrawal is refused does.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hl_identity::friendship::Pair;
use hl_identity::{
    Acceptance, DeviceCert, DeviceEpoch, DeviceKey, Fingerprint, Friendship, IdentityKey, Offer,
    Withdrawal,
};
use sha2::{Digest, Sha256};

use super::{Key, Presented, RosterState};
use crate::access::bit;
use crate::account::{AccountAdmin, AuthBackend, LinkOutcome, UnlinkOutcome};
use crate::account_store::failing::Failing as AccountsFailing;
use crate::account_store::{AccountStore, TxPart};
use crate::accounts::{account_parts, row_granting, Accounts};
use crate::identity_records::{KeptEpoch, MemoryRecordCache, RecordCache};
use crate::inbox::{Mailbox, MessageStore};
use crate::outbox::StoreName;
use crate::relationships::failing::Failing;
use crate::relationships::{
    Cause, Owed, PendingOut, Presentation, RelationId, RelationshipStore, Report, Requester,
    StoredOffer, Work,
};
use crate::roster::{AttachInfo, Event, InboxPolicy, Uid};
use crate::{
    AccessBits, AccountDirectory, Core, Events, IdentityTag, MessagingPolicy, Published,
    Revocations,
};

const LOGINS: [&str; 2] = ["alice", "bob"];
const DAY: u64 = 24 * 3600;
const RETENTION: u64 = 2 * DAY;
/// The roster cap of a run whose rosters may start full.
const CROWDED: usize = 8;

struct Person {
    id: IdentityKey,
    devices: Vec<(DeviceKey, Vec<u8>)>,
}

impl Person {
    /// Its first device certified in epoch 0, which a reset ends, and its
    /// second in epoch 1, which stays.
    fn new(seed: u8, now: u64) -> Self {
        let id = IdentityKey::from_seed(&[seed; 32]);
        let devices = (0..2u8)
            .map(|n| {
                let dev = DeviceKey::from_seed(&[seed * 16 + n + 1; 32]);
                let mut cert = DeviceCert::for_device(&id, &dev, now - 3600, 90 * 24 * 3600)
                    .expect("a certificate");
                cert.epoch = n.into();
                (dev, cert.sign(&id))
            })
            .collect();
        Person { id, devices }
    }

    fn fp(&self) -> [u8; 32] {
        self.id.fingerprint().0
    }

    fn device(&self, d: usize) -> [u8; 32] {
        Fingerprint::of(&self.devices[d].0.public()).0
    }

    fn offer(&self, d: usize, to: &Person, time: u64) -> Vec<u8> {
        let (key, cert) = &self.devices[d];
        Offer {
            from: self.id.public(),
            to: Fingerprint(to.fp()),
            time,
            expires: time + 24 * 3600,
            id: Sha256::digest(time.to_be_bytes()).as_slice()[..16]
                .try_into()
                .unwrap(),
            cert: cert.clone(),
        }
        .sign(key)
        .expect("an offer")
    }

    fn accept(&self, d: usize, offer: &[u8], time: u64) -> Vec<u8> {
        let (key, cert) = &self.devices[d];
        let acceptance = Acceptance {
            offer: Sha256::digest(offer).into(),
            from: self.id.public(),
            time,
            cert: cert.clone(),
        }
        .sign(key)
        .expect("an acceptance");
        Friendship::encode(offer, &acceptance)
    }

    fn withdraw(&self, d: usize, other: &Person, before: u64, time: u64) -> Vec<u8> {
        let (key, cert) = &self.devices[d];
        Withdrawal {
            from: self.id.public(),
            pair: Pair::new(Fingerprint(self.fp()), Fingerprint(other.fp())).hash(),
            party: None,
            before,
            time,
            cert: cert.clone(),
        }
        .sign(key)
        .expect("a withdrawal")
    }
}

/// The stores of a run, one file: its accounts, and the relationships
/// and the inbox a delete purges and a link claims in its commit.
pub struct Stores {
    pub accounts: Arc<dyn AccountStore>,
    pub relationships: Arc<dyn RelationshipStore>,
    pub inbox: Arc<dyn MessageStore>,
}

/// The accounts of a run on `store`: `root`, who deletes them, and each
/// party, linking its identity and taking part. Each may delete
/// accounts, its own among them.
fn accounts_on(store: &Arc<AccountsFailing>, people: &[Person; 2]) -> Arc<Accounts> {
    let deleter = messaging_bits().with(bit::DELETE_USERS);
    let mut parts = account_parts("root", deleter, None);
    for (login, who) in LOGINS.iter().zip(people) {
        parts.extend(account_parts(login, deleter, Some(who.fp())));
    }
    let tx = crate::account_store::StoreTx {
        expect: Vec::new(),
        parts,
    };
    store.commit(&tx).unwrap();
    Accounts::for_test(store.clone())
}

/// The session of `root`, who may delete accounts.
fn root_on(core: &Core) -> Uid {
    let access = messaging_bits().with(bit::DELETE_USERS);
    let (uid, _) = core
        .attach(crate::roster::test_attach_info("root", access))
        .expect("root's session");
    uid
}

fn messaging_bits() -> AccessBits {
    AccessBits::empty()
        .with(bit::SEND_MSGS)
        .with(bit::MESSAGING)
}

/// One step, read from a number so a property test can shrink a sequence
/// of them.
#[derive(Debug, Clone, Copy)]
enum Step {
    /// The caller's alias for the other set or cleared.
    Alias {
        set: bool,
    },
    /// A friend request, with an offer or without.
    Ask {
        offer: bool,
    },
    /// Accept the other's request, with a friendship where it offered one.
    Answer {
        friendship: bool,
    },
    /// Present a friendship this run has seen.
    Present {
        k: usize,
    },
    /// Remove Friend (803), plain or with a withdrawal. Each withdrawal
    /// cuts at its time, or `early`, before the friendships made in the
    /// run.
    Remove {
        withdraw: bool,
        early: bool,
    },
    /// Block User (806)'s withdrawal, which blocks with it.
    BlockWithdrawal,
    Block,
    Unblock,
    PresentWithdrawal {
        early: bool,
    },
    /// Unlink the identity and link it again.
    Link,
    /// Unlink the identity, and leave it unlinked: the party's sessions
    /// sign in again by password. Until it links again the run draws no
    /// step of either party but those that change what is installed, a
    /// rotation, a restart, the clock, the messaging bit, the link made
    /// again and a plain request by the other party.
    Unlink,
    /// Link the identity again, claiming what its login kept; for a party
    /// whose account was deleted, its account made again under its login,
    /// linking the same identity.
    Relink,
    /// The party's account deleted, by `root` or by its own session; until
    /// it is made again it acts no more, and the other's acts are drawn as
    /// while it links nothing.
    Delete {
        own: bool,
    },
    /// The party's account deleted by `root` while the other's block of
    /// it waits once it has looked the account up, or while its plain
    /// request, which looks it up under the hold a delete takes, does.
    RacingDelete {
        block: bool,
    },
    /// The server stopped and started again on its stores, in the binary's
    /// order: the operator's list installed, the friendships judged at the
    /// device epochs kept, then the owed-work tick, with no registrar's
    /// list read yet; that waits for the next step that publishes one, or
    /// for the end of the run.
    Restart,
    /// The separate stores' writers record every job undone done, as
    /// they do for a store a server does not keep: the run keeps none.
    /// Until then a deleted account's login and key are held.
    Tick,
    RemoveByKey,
    /// The messaging bit lost, or given back.
    Messaging,
    Revoke,
    /// The party reset its first device: a floor of 1 installed with no
    /// record, a record from before the run kept and installed, or a
    /// record dated now kept with nothing installed, which nothing judges
    /// by until an act does.
    Floor {
        how: u32,
    },
    /// Decline the other's request or upgrade offer.
    Decline,
    /// Remove Friend (803) carrying the caller's own offer: cancel it.
    Cancel,
    /// A registrar's list revokes the device; with `unread`, the lists are
    /// published again with this party's left unread, covering nothing of
    /// it.
    PublishDevice {
        unread: bool,
    },
    /// A registrar's list freezes the identity, refused but not revoked.
    Freeze,
    /// A registrar's list revokes the identity.
    RevokeIdentity,
    /// The identity rotates to its successor key, at most twice; with `into`, the
    /// other party has first presented a friendship it made with that
    /// successor elsewhere, so the rotation lands on a pair it holds; with
    /// `crowded`, the successor brings state of its own toward the other
    /// party, and the other party has upgrades to both keys.
    Rotate {
        into: bool,
        crowded: bool,
    },
    /// The clock moved on by this much: past a request's or an offer's
    /// lapse, or a `Reset` record's.
    Clock {
        secs: u64,
    },
    /// The party's roster filled to its cap with requests to accounts the
    /// run never names otherwise, which a clock move lapses, or with
    /// blocks of them; only where rosters hold [`CROWDED`] entries.
    Crowd {
        block: bool,
    },
}

/// What fails while a step runs.
#[derive(Debug, Clone, Copy)]
enum Failure {
    None,
    /// The `k`-th store call.
    Call(usize),
    /// The `k`-th write.
    Write(usize),
    /// The `k`-th store call and every one after it, in this step and in
    /// each after it until one clears it, counted afresh in each: the rest
    /// of each such step, past what the run itself must read, fails as a
    /// store that has gone away does.
    From(usize),
    /// Whatever failed from an earlier step, cleared.
    Clear,
}

impl Step {
    /// Whether the step can fold two rows of a pair into one, which the
    /// fold's settling may end as the act it stands for would.
    /// The party whose block the step makes, which drops the other's
    /// request unsaid.
    fn blocker(&self, p: usize) -> Option<usize> {
        match self {
            Step::Block | Step::BlockWithdrawal => Some(p),
            // The other party's, which may land beside the delete.
            Step::RacingDelete { block: true } => Some(1 - p),
            _ => None,
        }
    }

    fn folds(&self) -> bool {
        matches!(self, Step::Link | Step::Relink | Step::Rotate { .. })
    }

    fn of(n: u32) -> (Step, usize, usize, Failure) {
        let (p, d, arg) = ((n >> 5) as usize & 1, (n >> 6) as usize & 1, n >> 7);
        // Weighted toward the acts on pending state and the endings that
        // make room for it: Ask 4/32, Answer 3/32, Remove, Unblock,
        // Present, Decline, Cancel and Clock 2/32 each (each clock move
        // 1/48), every other kind 1/32 (each way of rotating, and Link,
        // Unlink, Relink and Restart, 1/128).
        let step = match n % 32 {
            0..=3 => Step::Ask {
                offer: arg & 1 == 1,
            },
            4..=6 => Step::Answer {
                friendship: arg & 1 == 1,
            },
            7 | 31 => Step::Present { k: arg as usize },
            8 | 9 => Step::Remove {
                withdraw: arg & 1 == 1,
                early: arg & 2 == 2,
            },
            10 | 12 => Step::Unblock,
            11 => Step::Revoke,
            // A field no sequence found before draws.
            13 if (arg >> 2) & 7 == 2 => Step::Tick,
            13 => Step::RemoveByKey,
            14 => Step::PresentWithdrawal {
                early: arg & 1 == 1,
            },
            15 | 21 => Step::Clock {
                secs: [120, DAY, 31 * DAY][arg as usize % 3],
            },
            16 => Step::Block,
            17 | 23 => Step::Decline,
            // A field no sequence found before draws.
            18 if (arg >> 2) & 7 == 6 => match arg % 4 {
                0 | 1 => Step::Delete { own: arg % 4 == 1 },
                _ => Step::RacingDelete {
                    block: arg % 4 == 3,
                },
            },
            18 => [Step::Link, Step::Unlink, Step::Relink, Step::Restart][arg as usize % 4],
            19 => Step::Floor { how: arg % 3 },
            20 => Step::Messaging,
            22 => Step::BlockWithdrawal,
            24 | 25 => Step::Cancel,
            26 => Step::PublishDevice {
                unread: arg & 1 == 1,
            },
            27 => Step::Freeze,
            28 => Step::RevokeIdentity,
            // A field no sequence found before draws.
            30 if (arg >> 2) & 7 == 6 => Step::Crowd {
                block: arg & 1 == 1,
            },
            30 => Step::Alias { set: arg & 1 == 1 },
            _ => Step::Rotate {
                into: arg & 1 == 1,
                crowded: arg & 2 == 2,
            },
        };
        // A quarter of the steps meet a failure somewhere in them; one in
        // 32 fails from a call on until one of three in 32 clears it.
        let failure = match n >> 27 {
            f @ 0..=3 => Failure::Write(1 + f as usize),
            4..=7 => Failure::Call(1 + (n >> 22) as usize % 24),
            14 => Failure::From(1 + (n >> 22) as usize % 24),
            18 | 28 | 29 => Failure::Clear,
            _ => Failure::None,
        };
        (step, p, d, failure)
    }
}

/// What the store holds of the pair.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pairing {
    friendship: Option<RelationId>,
    /// Whether each party holds a presentation of the other with
    /// evidence, alice's first.
    evidence: [bool; 2],
    /// Whether each holds the other's requests, alice's first.
    held: [bool; 2],
    /// Whether each has a request to the other waiting, delivered.
    asking: [bool; 2],
    /// The ids the pair's presentations keep.
    kept: Vec<RelationId>,
    /// Each presentation with evidence, as `(presenter, hash, taken)`.
    rows: Vec<Row>,
}

type Row = ([u8; 32], [u8; 32], u64);

/// A key's resets, as `(epoch, time)`.
type Resets = Vec<(u64, u64)>;

fn row_of(p: &Presentation) -> Row {
    (p.presenter, p.hash, secs(p.taken))
}

fn secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct Run {
    core: Arc<Core>,
    store: Arc<dyn RelationshipStore>,
    fail: Arc<Failing>,
    db: Arc<dyn AccountStore>,
    /// What the accounts commit through, to fail a commit of them.
    db_fail: Arc<AccountsFailing>,
    accounts: Arc<Accounts>,
    records: Arc<MemoryRecordCache>,
    inbox: Arc<dyn MessageStore>,
    policy: MessagingPolicy,
    /// Where a [`Failure::From`] fails from in each step, until cleared.
    failing_from: Option<usize>,
    /// What the registrars' lists hold, and the floors, while a restart
    /// has left none of it installed.
    unpublished: Option<(Published, HashMap<[u8; 32], u64>)>,
    people: [Person; 2],
    /// Each party's two device sessions.
    sessions: [[(Uid, Events); 2]; 2],
    /// Each party's session that did not ask for portable friendships.
    plain: [(Uid, Events); 2],
    /// What each of each party's sessions shows of the other, from what
    /// it was told: its two device sessions, then its plain one.
    views: [[View; 3]; 2],
    /// What the registrars' lists hold beside the floors.
    listed: Published,
    /// Each party's keys before its rotation, with the resets they kept.
    former: [Vec<(Person, Resets)>; 2],
    /// Sessions made this step, which read what is as they start rather
    /// than being told it.
    fresh: HashSet<Uid>,
    /// What an ask this step was answered.
    asked: Option<Result<RosterState, super::MessagingError>>,
    /// The last step as its actor saw it, for the twin to compare.
    seen: Option<Seen>,
    /// The store calls the last step's act made, each with whether it
    /// failed.
    calls: Vec<(&'static str, bool)>,
    /// The sessions a floor ended.
    ended: HashSet<Uid>,
    /// The floors installed, and each party's reset records kept, as
    /// `(epoch, time)`.
    floors: HashMap<[u8; 32], u64>,
    resets: [Vec<(u64, u64)>; 2],
    base: u64,
    friendships: Vec<Vec<u8>>,
    offers: [Option<Vec<u8>>; 2],
    revoked: HashSet<[u8; 32]>,
    /// Ids that were active with evidence both ways.
    portable: HashSet<RelationId>,
    /// The keys unlinked this step.
    unlinking: Vec<[u8; 32]>,
    /// What the pairs a rotation this step moved onto held before it.
    at_successor: Vec<Presentation>,
    /// The withdrawals answered as taken, with their signer, while one
    /// that stands holds as far.
    withdrawn: Vec<(usize, Vec<u8>)>,
    /// The withdrawal a removal or a block carried this step.
    carried: Option<(usize, Vec<u8>)>,
    /// The holds this run expects, alice's first.
    holds: [bool; 2],
    /// The requests told since this was last cleared.
    requested: usize,
    /// Whether a rotation has brought state written to the store by hand,
    /// as a successor's account here would have left it.
    crowded: bool,
    /// Whether each party's pending out was an upgrade before the step.
    upgrading: [bool; 2],
    /// Whether the last act answered a refusal over the change it made, as
    /// a removal of a friend whose withdrawal is refused does: an answer,
    /// not a failure.
    refused_over: bool,
    /// The keys the last list published covered.
    covered: HashSet<[u8; 32]>,
    /// Every piece of work owed in the run, as last read.
    ever_owed: Vec<Owed>,
    /// Sessions, as `(party, slot)`, that the run could not read afresh
    /// since it last judged them.
    unread: HashSet<(usize, usize)>,
    /// `root`'s session.
    root: Uid,
    /// Whether each party's account is deleted, and whether it was made
    /// again after a delete.
    deleted: [bool; 2],
    recreated: [bool; 2],
    /// The mailbox of each party whose delete's jobs are not yet done.
    finishing: [Option<Mailbox>; 2],
    /// Whether the step deleted an account that linked its identity,
    /// purging the pair's rows in its commit.
    purged_linked: bool,
    /// Whether rosters hold [`CROWDED`] entries, and how many accounts
    /// [`Step::Crowd`] has named.
    fills: bool,
    filled_with: usize,
}

/// `me`'s roster given `n` entries toward accounts the run never names
/// otherwise, numbered from `from`: requests sent `at`, which lapse with
/// `lapse`, or blocks.
fn crowd_out(
    store: &dyn RelationshipStore,
    me: &Mailbox,
    from: usize,
    n: usize,
    block: bool,
    at: std::time::SystemTime,
    lapse: Duration,
) {
    for k in from..from + n {
        let other = Mailbox::login(format!("crowd{k}"));
        if block {
            store.set_blocked(me, &other, true, at).unwrap();
        } else {
            let asked = PendingOut {
                sent_at: at,
                lapses_at: at + lapse,
                delivered: true,
                note: None,
                offer: None,
                upgrade: false,
            };
            store.set_pending_out(me, &other, Some(&asked)).unwrap();
        }
    }
}

/// An ask's answer, and what its actor's sessions were told.
type Outcome = (
    Option<Result<RosterState, super::MessagingError>>,
    Vec<Vec<RosterState>>,
);

/// A step as its actor saw it: whether it was an ask, what the actor
/// could see of the pair before it (a friendship, its own request, one
/// from the other shown it), and, where nothing failed, the answer and
/// what its sessions were told.
#[derive(Debug, PartialEq)]
struct Seen {
    ask: bool,
    visible: (bool, bool, bool),
    outcome: Option<Outcome>,
}

/// What a session shows of the other party, as a client keeps it from
/// what it is told: the entry's state (none once removed), the offer on
/// it, and the friendships it lists.
#[derive(Debug, Clone, Default, PartialEq)]
struct View {
    state: Option<RosterState>,
    alias: Option<String>,
    offer: Option<Vec<u8>>,
    friendships: Vec<[u8; 32]>,
}

impl View {
    fn of(e: &super::FriendEntry) -> View {
        View {
            state: (e.state != RosterState::Removed).then_some(e.state),
            alias: e.alias.clone(),
            offer: e.offer.clone(),
            friendships: e.friendships.clone(),
        }
    }
}

/// Unix seconds, real time: where a run's clock starts.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// Mail from `from` to an account that never reads it, for a delete of
/// `from` to purge.
fn mail_from(inbox: &dyn MessageStore, from: &Mailbox, at: std::time::SystemTime) {
    let m = crate::inbox::conformance::msg(&Mailbox::login("carol"), from, "hi", at);
    // carol never reads, and an unlinked delete leaves its mail, so the
    // cap is past anything a run can queue.
    let pushed = inbox.push(&m, 1 << 20).unwrap();
    assert!(
        matches!(pushed, crate::inbox::Pushed::Stored { .. }),
        "{pushed:?}"
    );
}

fn mailbox(login: &str, p: &Person) -> Mailbox {
    Mailbox::identified(login, p.fp())
}

/// `work` with each identity key mapped by `m`, never its device.
fn rekeyed(work: &Work, m: impl Fn(&[u8; 32]) -> [u8; 32]) -> Work {
    match work {
        Work::DropOffersBy { under, device } => Work::DropOffersBy {
            under: under.as_ref().map(&m),
            device: *device,
        },
        Work::DropPresentedBy { under, device } => Work::DropPresentedBy {
            under: under.as_ref().map(&m),
            device: *device,
        },
        Work::DropOffersNaming(k) => Work::DropOffersNaming(m(k)),
        Work::DropPresentationsOf(k) => Work::DropPresentationsOf(m(k)),
        Work::Judge(a, b) => Work::Judge(m(a), m(b)),
        Work::Settle(k) => Work::Settle(m(k)),
        Work::Retire { key, by } => Work::Retire {
            key: m(key),
            by: *by,
        },
    }
}

/// A core on the run's stores, its clock and its roster's one clock
/// standing still at `at` but for what the run advances, as its twin's
/// does from the same time: a lapse at a second's edge lands alike in
/// both.
fn core_on(
    inbox: &Arc<dyn MessageStore>,
    accounts: &Arc<Accounts>,
    fail: &Arc<Failing>,
    records: &Arc<MemoryRecordCache>,
    policy: MessagingPolicy,
    at: std::time::SystemTime,
) -> Core {
    let mut core = Core::new()
        .with_inbox(inbox.clone(), accounts.clone(), InboxPolicy::default())
        .with_relationships(fail.clone())
        .with_messaging(policy)
        .with_record_cache(records.clone())
        .with_admin(accounts.clone());
    core.clock = crate::clock::Clock::frozen(at);
    core.roster.lock().unwrap().clock = core.clock.clone();
    core
}

impl Run {
    /// With `crowd` other than 0, rosters hold [`CROWDED`] entries, and
    /// each party's may start with as many, or one fewer, beside its row
    /// for the other party: requests to accounts the run never names
    /// otherwise, which a clock move lapses, or blocks of them. Past the
    /// cap from the start, as no act leaves one, so that an edge ending
    /// leaves the roster full. The cap is no lower, since it bounds what a party keeps of the
    /// pair's withdrawals too, and dropping one would lose what the run
    /// holds kept.
    fn new(stores: Stores, start: u32, base: u64, crowd: u32) -> Self {
        let Stores {
            accounts: db,
            relationships: store,
            inbox,
        } = stores;
        let fail = Arc::new(Failing::new(store.clone()));
        let people = [Person::new(1, base), Person::new(2, base)];
        let records = Arc::new(MemoryRecordCache::default());
        let db_fail = Arc::new(AccountsFailing::new(db.clone()));
        let accounts = accounts_on(&db_fail, &people);
        let at = UNIX_EPOCH + Duration::from_secs(base);
        for (login, who) in LOGINS.iter().zip(&people) {
            mail_from(&*inbox, &mailbox(login, who), at);
        }
        let policy = MessagingPolicy {
            enabled: true,
            presence_debounce: Duration::ZERO,
            // Some runs, friends by presentations alone, at the
            // daily bound from the start.
            requests_per_day: if start % 6 == 0 { 0 } else { 20 },
            // Inside the clock's days, so that a run can pass it.
            unlinked_retention: Some(Duration::from_secs(RETENTION)),
            max_roster: match crowd {
                0 => MessagingPolicy::default().max_roster,
                _ => CROWDED,
            },
            ..MessagingPolicy::default()
        };
        let core = Arc::new(core_on(&inbox, &accounts, &fail, &records, policy, at));
        let root = root_on(&core);
        let sessions =
            [0, 1].map(|p| [0, 1].map(|d| attach(&core, LOGINS[p], &people[p], d, true)));
        let plain = [0, 1].map(|p| {
            let (uid, rx) = attach(&core, LOGINS[p], &people[p], 0, false);
            core.friends_roster(uid).expect("a roster");
            (uid, rx)
        });
        // Two friendships made elsewhere a minute before the run.
        let friendships: Vec<Vec<u8>> = (0..2)
            .map(|d| {
                let o = people[0].offer(d, &people[1], base - 60 - d as u64);
                people[1].accept(d, &o, base - 60)
            })
            .collect();
        // Friends from the start, so that every sequence has an edge to
        // end: by what each presented, or by a plain request with what
        // Alice alone presented, or with nothing presented.
        let (alice, bob) = (sessions[0][0].0, sessions[1][0].0);
        if start % 3 != 0 {
            assert!(core.friend_ask(alice, LOGINS[1], None, None).is_ok());
            assert!(core.friend_answer(bob, LOGINS[0], true, None).is_ok());
        }
        let presenting: &[Uid] = match start % 3 {
            0 => &[alice, bob],
            1 => &[alice],
            _ => &[],
        };
        for uid in presenting {
            let f = friendships[0].clone();
            assert!(core.friendships_present(*uid, vec![], vec![f]).is_ok());
        }
        let crowding = CROWDED - (crowd & 1) as usize;
        for (q, person) in people.iter().enumerate() {
            let mode = (crowd >> (1 + 2 * q)) & 3;
            if mode == 1 || mode == 2 {
                let me = mailbox(LOGINS[q], person);
                let lapse = policy.request_retention;
                crowd_out(&*store, &me, 0, crowding, mode == 2, at, lapse);
            }
        }
        Run {
            core,
            store,
            fail,
            db,
            db_fail,
            accounts,
            records,
            inbox,
            policy,
            failing_from: None,
            unpublished: None,
            people,
            sessions,
            plain,
            views: Default::default(),
            listed: Published::default(),
            former: Default::default(),
            fresh: HashSet::new(),
            asked: None,
            seen: None,
            calls: Vec::new(),
            ended: HashSet::new(),
            floors: HashMap::new(),
            resets: [Vec::new(), Vec::new()],
            base,
            friendships,
            offers: [None, None],
            revoked: HashSet::new(),
            portable: HashSet::new(),
            withdrawn: Vec::new(),
            carried: None,
            holds: [false, false],
            requested: 0,
            crowded: false,
            upgrading: [false, false],
            refused_over: false,
            covered: HashSet::new(),
            ever_owed: Vec::new(),
            unlinking: Vec::new(),
            at_successor: Vec::new(),
            unread: HashSet::new(),
            root,
            deleted: [false; 2],
            recreated: [false; 2],
            finishing: [None, None],
            purged_linked: false,
            fills: crowd != 0,
            filled_with: CROWDED,
        }
    }

    /// `p`'s mailbox under its identity, where its rows stay while its
    /// account links nothing.
    fn mailbox(&self, p: usize) -> Mailbox {
        mailbox(LOGINS[p], &self.people[p])
    }

    /// Whether `p`'s account links its identity.
    fn linked(&self, p: usize) -> bool {
        (self.accounts.read_account(LOGINS[p])).is_ok_and(|a| a.identity.fingerprint.is_some())
    }

    /// `p`'s account's mailbox, while it has one.
    fn account_mailbox(&self, p: usize) -> Option<Mailbox> {
        let account = self.accounts.read_account(LOGINS[p]).ok()?;
        Some(Mailbox {
            login: account.login,
            fingerprint: account.identity.fingerprint,
        })
    }

    /// What a failed unlink's commit must leave as it was, beside the
    /// rows it owed and its orphan: the accounts and their jobs, each
    /// party's mail, the pair's rows and pending state, and the friend
    /// state the core holds.
    fn rest(&self) -> String {
        let jobs = StoreName::ALL.map(|s| self.db.jobs(s, 0).unwrap());
        let mail: Vec<usize> = (0..2)
            .map(|q| self.mailbox(q))
            .chain([Mailbox::login("carol")])
            .map(|m| self.inbox.purge_count(&m).unwrap())
            .collect();
        format!(
            "{:?}\n{jobs:?}\n{mail:?}\n{:?}\n{:?}\n{}",
            self.db.load().unwrap(),
            self.pairing(),
            self.waiting(),
            self.core.friend_state()
        )
    }

    /// [`Step::Tick`]: whether any job was recorded done.
    fn settle_jobs(&self) -> bool {
        let jobs = StoreName::ALL.map(|s| self.db.jobs(s, 0).unwrap());
        let undone = jobs.iter().flatten().filter(|r| !r.done);
        let ids: Vec<i64> = undone.map(|r| r.job.id).collect();
        let tx = crate::account_store::StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Settle(ids.clone())],
        };
        !ids.is_empty() && self.accounts.commit(&tx).is_ok()
    }

    /// While the delete of the account whose mailbox was `m` has jobs
    /// undone, its login is refused to a new account and its key to a
    /// link, a new identity's account and a rotation, each as busy.
    fn held_from_reuse(&self, m: &Mailbox) {
        let busy = |what: &str, r: Result<(), String>| {
            assert!(
                r.as_ref().is_err_and(|e| e.contains("busy")),
                "{what} of {m:?} while its delete is unfinished: {r:?}"
            );
        };
        let edit = crate::AccountEdit {
            login: m.login.clone(),
            ..crate::AccountEdit::default()
        };
        let made = self.accounts.write_account(&edit, &|_, _| Ok(()));
        busy(
            "a new account",
            made.map(drop).map_err(|e| format!("{e:?}")),
        );
        let Some(fp) = m.fingerprint else {
            return;
        };
        let linked = self.accounts.link_identity("root", &fp, &|| Ok(()));
        busy("a link", linked.map(drop).map_err(|e| format!("{e:?}")));
        let none = AccessBits::empty();
        let made = (self.accounts).find_or_create_linked("x", "X", &fp, none, &|| Ok(()));
        busy(
            "an identity's account",
            made.map(drop).map_err(|e| format!("{e:?}")),
        );
        let mine = self.people.iter().map(|q| q.fp()).find(|k| *k != fp);
        if let Some(from) = mine {
            let rotated = self.accounts.rotate_link(&from, &fp);
            busy(
                "a rotation",
                rotated.map(drop).map_err(|e| format!("{e:?}")),
            );
        }
    }

    /// What the run starts from, as its sessions see it.
    fn start(&mut self) {
        let start = self.pairing();
        assert!(start.friendship.is_some(), "friends from the start");
        if start.evidence == [true, true] {
            self.portable.extend(start.friendship);
        }
        self.resync(0);
        self.resync(1);
    }

    /// Each party's request to the other, delivered or not, alice's first.
    fn waiting(&self) -> [Option<PendingOut>; 2] {
        let wall = self.core.clock.wall();
        [0, 1].map(|p| {
            let row = self
                .store
                .relationship(&self.mailbox(p), &self.mailbox(1 - p), wall);
            row.unwrap().and_then(|r| r.pending_out)
        })
    }

    fn pairing(&self) -> Pairing {
        let now = self.core.clock.wall();
        let (a, b) = (self.mailbox(0), self.mailbox(1));
        let (fa, fb) = (self.people[0].fp(), self.people[1].fp());
        let row = |x: &Mailbox, y: &Mailbox| self.store.relationship(x, y, now).unwrap();
        let (ab, ba) = (row(&a, &b), row(&b, &a));
        let friendship = ab.as_ref().and_then(|r| r.friendship);
        assert_eq!(
            friendship,
            ba.as_ref().and_then(|r| r.friendship),
            "one id for the pair"
        );
        let evidence = |p: &[u8; 32], q: &[u8; 32]| {
            let pres = self.store.presentation(p, q).unwrap();
            pres.is_some_and(|p| p.evidence())
        };
        let held = |x: &Mailbox, y: &Mailbox| {
            self.store
                .is_held(x, &Requester::Account(y.clone()), now)
                .unwrap()
        };
        let asking = |r: &Option<crate::relationships::Relationship>| {
            r.as_ref()
                .and_then(|r| r.pending_out.as_ref())
                .is_some_and(|p| p.delivered)
        };
        Pairing {
            friendship,
            evidence: [evidence(&fa, &fb), evidence(&fb, &fa)],
            held: [held(&a, &b), held(&b, &a)],
            asking: [asking(&ab), asking(&ba)],
            kept: self.presentations().iter().filter_map(|p| p.edge).collect(),
            rows: self
                .presentations()
                .iter()
                .filter(|p| p.evidence())
                .map(row_of)
                .collect(),
        }
    }

    /// The pair's presentations, alice's first.
    fn presentations(&self) -> Vec<Presentation> {
        let (fa, fb) = (self.people[0].fp(), self.people[1].fp());
        [(fa, fb), (fb, fa)]
            .iter()
            .filter_map(|(p, q)| self.store.presentation(p, q).unwrap())
            .collect()
    }

    /// Whether `p`'s friendship is held at the floors and records this run
    /// installed and kept, judged from first principles: each half stands
    /// at or above its signer's floor, or was reset by a record kept after
    /// the friendship was first taken here, by either party.
    fn held(&self, p: &Presentation, all: &[Presentation]) -> bool {
        self.judged(p, all) == Some(true)
    }

    /// [`Self::held`], or `None` where a half is below its floor and no
    /// record kept shows when it was reset.
    fn judged(&self, p: &Presentation, all: &[Presentation]) -> Option<bool> {
        let Some(Ok(f)) = p
            .friendship
            .as_deref()
            .map(|b| Friendship::check(b, u64::MAX, &[], |_| 0))
        else {
            return Some(false);
        };
        let taken = all
            .iter()
            .filter(|x| x.hash == p.hash && x.evidence())
            .map(|x| secs(x.taken))
            .min()
            .expect("p is evidence");
        let halves: Vec<Option<bool>> = [&f.offer.cert, &f.acceptance.cert]
            .iter()
            .map(|cert| {
                let cert = DeviceCert::parse(cert).expect("a certificate");
                let (who, kept) = self.signer(&cert.identity).expect("one of the pair");
                let installed = self.floors.get(&who).copied();
                let floor = kept.iter().map(|(e, _)| *e).chain(installed).max();
                if floor.is_none_or(|floor| cert.epoch >= floor) {
                    return Some(true);
                }
                let reset = kept
                    .iter()
                    .filter(|(e, _)| *e > cert.epoch)
                    .map(|(_, t)| *t)
                    .min();
                reset.map(|at| taken < at)
            })
            .collect();
        match () {
            _ if halves.contains(&Some(false)) => Some(false),
            _ if halves.contains(&None) => None,
            _ => Some(true),
        }
    }

    /// What a pass can change: the pair, its withdrawals, and the offers
    /// either way.
    fn reconcilable(&self) -> impl PartialEq + std::fmt::Debug {
        let wall = self.core.clock.wall();
        let (fa, fb) = (self.people[0].fp(), self.people[1].fp());
        let offers: Vec<_> = [(fa, fb), (fb, fa)]
            .iter()
            .map(|(p, q)| self.store.offer(p, q, wall).unwrap().map(|o| o.offer))
            .collect();
        (self.pairing(), self.signed(), offers)
    }

    /// With nothing failing, a sweep's tick over the floors installed:
    /// what it leaves, and what a tick after a restart makes of that.
    fn quiescent(&mut self, what: &str) {
        let listed: Vec<[u8; 32]> = self.floors.keys().copied().collect();
        // A tick of a store still failing writes nothing to hold it to,
        // but tells nothing it did not do.
        let reused = self.reused();
        if self.failing_from.is_some() {
            let before = self.pairing();
            let orphaned = self.orphaned();
            self.core.owed_tick();
            self.retired(orphaned);
            self.core.reconcile_due(listed);
            assert_eq!(self.reused(), reused, "{what}: a tick took a new account's");
            let after = self.pairing();
            let told = self.told();
            let ended = before.friendship.is_some() && after.friendship != before.friendship;
            self.told_once(&format!("{what}, then a pass"), &after, ended, &told);
            return;
        }
        let before = self.pairing();
        let offered = self.stored_offers();
        let mut owing = self.owing();
        let (orphaned, kept) = (self.orphaned(), self.kept());
        self.core.owed_tick();
        self.retired(orphaned);
        // A tick takes no block, and nothing of a linked party's own record.
        assert_eq!(self.kept(), kept, "{what}: a tick took a block or a record");
        self.core.reconcile_due(listed.iter().copied());
        assert_eq!(self.reused(), reused, "{what}: a tick took a new account's");
        let after = self.pairing();
        // A pass drops an offer only for what forbids it, or by a drop it
        // ran that was owed, or with the friendship it stood beside.
        let still = self.owed_work();
        owing.retain(|w| !still.contains(w));
        if after.friendship == before.friendship {
            let left = self.stored_offers();
            for o in offered.iter().filter(|o| !left.contains(o)) {
                assert!(
                    self.forbidden(o) || self.owed_drop(o, &owing),
                    "{what}: a pass dropped an offer nothing forbids"
                );
            }
        }
        let told = self.told();
        let ended = before.friendship.is_some() && after.friendship != before.friendship;
        self.told_once(&format!("{what}, then a pass"), &after, ended, &told);
        let wall = self.core.clock.wall();
        for (q, login) in LOGINS.iter().enumerate() {
            let (me, them) = (self.people[q].fp(), self.people[1 - q].fp());
            let offers = self.store.offers_from(&me, wall).unwrap();
            let Some((_, o)) = offers.into_iter().find(|(to, _)| *to == them) else {
                continue;
            };
            let o = Offer::check(&o.offer, u64::MAX, &[], |_| 0).expect("an offer kept");
            let cert = DeviceCert::parse(&o.cert).expect("a certificate");
            // An offer kept through a rotation is its signer's, the key
            // rotated away from.
            let (signer, kept) = self.signer(&cert.identity).expect("one of the pair");
            let floor = self.floors.get(&signer).copied().unwrap_or(0);
            let kept = kept.iter().map(|(e, _)| *e).max().unwrap_or(0);
            assert!(
                cert.epoch >= floor.max(kept),
                "{what}: a pass left {login}'s offer below the floor"
            );
        }
        let all = self.presentations();
        for p in all.iter().filter(|p| p.evidence()) {
            assert!(
                self.judged(p, &all) != Some(false),
                "{what}: a pass left {:?}, which is not held",
                row_of(p)
            );
        }
        let before = self.reconcilable();
        self.core.unjudge_all();
        self.core.reconcile_due(listed);
        assert_eq!(self.reconcilable(), before, "{what}: a pass judged again");
        let told = self.told();
        assert!(
            told.iter().flatten().all(Vec::is_empty),
            "{what}: a pass judged again told {told:?}"
        );
    }

    /// Each session told of a removal at most once and only where the
    /// store holds none, and, where an ending was `owed`, told of it once.
    fn told_once(
        &self,
        what: &str,
        after: &Pairing,
        owed: bool,
        told: &[[Vec<RosterState>; 3]; 2],
    ) {
        for (q, sessions) in told.iter().enumerate() {
            for (slot, told) in sessions.iter().enumerate() {
                let uid = self.uid(q, slot);
                if self.ended.contains(&uid) || self.fresh.contains(&uid) {
                    continue;
                }
                let removed = told.iter().filter(|s| **s == RosterState::Removed).count();
                assert!(
                    removed <= 1,
                    "{what}: {} told twice in session {slot}: {told:?}",
                    LOGINS[q]
                );
                if removed > 0 {
                    assert_eq!(
                        after.friendship, None,
                        "{what}: {} told of a removal the store does not hold",
                        LOGINS[q]
                    );
                }
                if owed && self.takes_part(q) {
                    let ending = told.iter().filter(|s| **s != RosterState::Accepted);
                    assert_eq!(
                        ending.count(),
                        1,
                        "{what}: {} told of the ending: {told:?}",
                        LOGINS[q]
                    );
                }
            }
        }
    }

    /// Whether `p`'s account takes part now, and so can be told anything.
    fn takes_part(&self, p: usize) -> bool {
        let fp = self.people[p].fp();
        self.accounts
            .account_by_key(&fp)
            .unwrap()
            .is_some_and(|(_, access)| access.has(bit::MESSAGING))
    }

    fn act(&mut self, step: Step, p: usize, d: usize) -> bool {
        let any = matches!(
            step,
            Step::Relink | Step::Clock { .. } | Step::Restart | Step::Tick
        );
        if self.deleted[p] && !any {
            return false;
        }
        let unlinked = !self.linked(0) || !self.linked(1);
        // A plain request to an account by its login alone, which a link
        // made again claims.
        let asking = matches!(step, Step::Ask { offer: false }) && self.linked(p);
        let allowed = asking
            || matches!(
                step,
                Step::Relink
                    | Step::Restart
                    | Step::Tick
                    | Step::Delete { .. }
                    | Step::Rotate { .. }
                    | Step::Clock { .. }
                    | Step::Messaging
                    | Step::Revoke
                    | Step::PublishDevice { .. }
                    | Step::Freeze
                    | Step::RevokeIdentity
                    | Step::Floor { .. }
            );
        if unlinked && !allowed {
            return false;
        }
        if matches!(
            step,
            Step::PublishDevice { .. }
                | Step::Freeze
                | Step::RevokeIdentity
                | Step::Floor { how: 0 | 1 }
        ) {
            self.republished();
        }
        let core = self.core.clone();
        let (uid, other) = (self.sessions[p][d].0, LOGINS[1 - p]);
        let (me, them) = (&self.people[p], &self.people[1 - p]);
        let now = core.clock.unix();
        let base = self.base;
        let cut = |early: bool| if early { base - 30 } else { now };
        match step {
            Step::Ask { offer } => {
                let o = offer.then(|| me.offer(d, them, now));
                let asked = core.friend_ask(uid, other, None, o.clone());
                if asked.is_ok() {
                    self.offers[p] = o;
                }
                let ok = asked.is_ok();
                self.asked = Some(asked);
                ok
            }
            Step::Answer { friendship } => {
                let f = self.offers[1 - p]
                    .as_ref()
                    .filter(|_| friendship)
                    .map(|o| me.accept(d, o, now));
                if let Some(f) = &f {
                    self.friendships.push(f.clone());
                }
                let answered = core.friend_answer(uid, other, true, f);
                let ok = answered.is_ok();
                self.asked = Some(answered);
                ok
            }
            Step::Decline => core.friend_answer(uid, other, false, None).is_ok(),
            Step::Alias { set } => core.friend_alias(uid, other, set.then_some("pal")).is_ok(),
            Step::Crowd { block } => {
                let (me, wall) = (self.mailbox(p), core.clock.wall());
                let held = self.store.roster_size(&me, wall).unwrap();
                let n = self.policy.max_roster.saturating_sub(held);
                if !self.fills || n == 0 {
                    return false;
                }
                let lapse = self.policy.request_retention;
                crowd_out(&*self.store, &me, self.filled_with, n, block, wall, lapse);
                self.filled_with += n;
                true
            }
            // Inside the certificates' days, so that a device can still
            // sign.
            Step::Clock { secs } => {
                if now + secs < base + 80 * DAY {
                    core.clock.advance(Duration::from_secs(secs));
                }
                let wall = core.clock.wall();
                let _ = self.store.cleanup(wall, core.ledger_read_from(wall), 1000);
                true
            }
            Step::Present { k } => {
                let f = self.friendships[k % self.friendships.len()].clone();
                core.friendships_present(uid, vec![], vec![f]).is_ok()
            }
            Step::Remove { withdraw, early } => {
                let w = withdraw.then(|| me.withdraw(d, them, cut(early), now));
                self.carried = w.clone().map(|w| (p, w));
                let friends = self.pairing().friendship.is_some();
                let removed = core.friend_unfriend(uid, other, w);
                // Only once the friendship ended here: a refusal before
                // that changed nothing.
                self.refused_over = withdraw
                    && friends
                    && removed.is_err_and(|e| e != super::MessagingError::ServerError)
                    && self.pairing().friendship.is_none();
                removed.is_ok()
            }
            Step::BlockWithdrawal => {
                let w = me.withdraw(d, them, now, now);
                self.carried = Some((p, w.clone()));
                let (taken, blocked) = core.block_withdrawing(uid, other, w);
                // A refused withdrawal is answered over the block.
                self.refused_over = taken.is_err() && blocked.is_ok();
                taken.is_ok() && blocked.is_ok()
            }
            Step::Block => core.inbox_block(uid, other, true).is_ok(),
            Step::Unblock => core.inbox_block(uid, other, false).is_ok(),
            Step::PresentWithdrawal { early } => {
                let w = me.withdraw(d, them, cut(early), now);
                let taken = core.friendships_present(uid, vec![w.clone()], vec![]);
                if taken
                    .as_ref()
                    .is_ok_and(|(t, _)| t[0].outcome == Presented::Ok)
                {
                    self.withdrawn.push((p, w));
                }
                taken.is_ok()
            }
            Step::Link => {
                // Linked again at once, so no row is ever keyed by the
                // bare login, which a link would have to claim; its
                // sessions, which make friendship acts no more, sign in
                // again.
                let fp = me.fp();
                if !self.unlink(p, &fp) {
                    return false;
                }
                // Unlinked whether or not the link is written again.
                self.relink(p, &fp);
                self.sign_in_again(p);
                true
            }
            Step::Unlink => {
                let fp = me.fp();
                if !self.unlink(p, &fp) {
                    return false;
                }
                self.sign_in_again(p);
                true
            }
            // Its login is held until its delete is finished.
            Step::Relink if self.deleted[p] => {
                if let Some(m) = self.finishing[p].clone() {
                    self.held_from_reuse(&m);
                    return false;
                }
                self.recreate(p)
            }
            Step::Delete { own } => {
                let by = if own { uid } else { self.root };
                self.delete(p, by)
            }
            Step::RacingDelete { block } => self.racing_delete(p, block),
            Step::Relink => {
                let fp = me.fp();
                if self.linked(p) || !self.relink(p, &fp) {
                    return false;
                }
                self.sign_in_again(p);
                true
            }
            Step::Restart => {
                self.restart();
                true
            }
            Step::Tick => self.settle_jobs(),
            Step::RemoveByKey => core.friend_remove_by_key(uid, &them.fp(), None).is_ok(),
            Step::Messaging => {
                let account = self.accounts.read_account(LOGINS[p]);
                let access = if account.expect("an account").access.has(bit::MESSAGING) {
                    AccessBits::empty().with(bit::SEND_MSGS)
                } else {
                    messaging_bits()
                };
                let row = row_granting(LOGINS[p], access.with(bit::DELETE_USERS));
                let tx = crate::account_store::StoreTx {
                    expect: Vec::new(),
                    parts: vec![TxPart::UpdateAccount(row)],
                };
                self.accounts.commit(&tx).is_ok()
            }
            // Each revocation lifts when made again.
            Step::Revoke => {
                let lifted = self.revoked.remove(&me.device(d));
                if !lifted {
                    self.revoked.insert(me.device(d));
                }
                let ended = core.set_revocations(Revocations {
                    devices: self.revoked.clone(),
                    ..Default::default()
                });
                self.ended.extend(ended.into_iter().map(|(uid, _)| uid));
                if lifted {
                    self.sign_in_again(p);
                }
                true
            }
            Step::Cancel => match self.offers[p].clone() {
                Some(o) => core.friend_cancel_offer(uid, other, &o).is_ok(),
                None => false,
            },
            Step::PublishDevice { unread: true } => {
                self.publish_unread(Some(p));
                true
            }
            Step::PublishDevice { unread: false } => {
                let listed = (me.fp(), me.device(d));
                let lifted = self.listed.devices.remove(&listed);
                if !lifted {
                    self.listed.devices.insert(listed);
                }
                self.publish();
                if lifted {
                    self.sign_in_again(p);
                }
                true
            }
            Step::Freeze => {
                self.listed.unrevoked.insert(me.fp());
                self.publish();
                true
            }
            Step::RevokeIdentity => {
                self.listed.identities.insert(me.fp());
                self.publish();
                true
            }
            Step::Rotate { into, crowded } => self.rotate(p, into, crowded),
            Step::Floor { how } => {
                let fp = me.fp();
                if how != 0 {
                    let time = if how == 1 { self.base - 120 } else { now };
                    let record = DeviceEpoch {
                        identity: me.id.public(),
                        epoch: 1,
                        time,
                    }
                    .sign(&me.id)
                    .expect("a record");
                    let kept = KeptEpoch {
                        epoch: 1,
                        time,
                        record,
                    };
                    self.records.keep_epoch(&fp, &kept).expect("kept");
                    self.resets[p].push((1, time));
                }
                if how != 2 {
                    self.floors.insert(fp, 1);
                    self.publish();
                }
                true
            }
        }
    }

    /// Install what the lists hold, the floors among it, and note the
    /// sessions it ended.
    fn publish(&mut self) {
        self.publish_unread(None);
    }

    /// [`Self::publish`], every key of both parties covered, but `unread`'s
    /// where its lists could not be read.
    fn publish_unread(&mut self, unread: Option<usize>) {
        let mut list = self.listed.clone();
        list.floors = self.floors.clone();
        let keys: Vec<[u8; 32]> = (0..2)
            .filter(|q| Some(*q) != unread)
            .flat_map(|q| {
                let former = self.former[q].iter().map(|(p, _)| p.fp());
                former.chain([self.people[q].fp()]).collect::<Vec<_>>()
            })
            .collect();
        // An unread party's entries are carried from before, as a sweep
        // carries what it found; its keys are covered by nothing read now.
        list.covered = keys.into_iter().collect();
        self.covered = list.covered.clone();
        let ended = self.core.set_published_revocations(list);
        self.ended.extend(ended.into_iter().map(|(uid, _)| uid));
    }

    /// `p` rotates to its successor key, its account linking it and its
    /// sessions made again under it; with `into`, after the other party
    /// presented a friendship it made with the successor elsewhere.
    fn rotate(&mut self, p: usize, into: bool, crowded: bool) -> bool {
        let n = self.former[p].len();
        // A registrar publishes no rotation of an identity it revoked,
        // whether its lists are installed or held over a restart.
        let fp = self.people[p].fp();
        let held = (self.unpublished.as_ref())
            .is_some_and(|(l, _)| self.chain(&fp).iter().any(|k| l.identities.contains(k)));
        if n == 2 || self.identity_revoked(&fp) || held {
            return false;
        }
        let now = self.core.clock.unix();
        let next = Person::new(3 + p as u8 + 2 * n as u8, self.base);
        if into {
            let (q, them) = (1 - p, &self.people[1 - p]);
            let o = next.offer(1, them, now - 30);
            let f = them.accept(1, &o, now - 30);
            let uid = self.sessions[q][1].0;
            let _ = self.core.friendships_present(uid, vec![], vec![f]);
        }
        let me = &self.people[p];
        let record = hl_identity::Rotation {
            identity: me.id.public(),
            successor: next.id.public(),
            time: now,
            next: None,
        }
        .sign(&me.id, &next.id)
        .expect("a rotation");
        let (from, to) = (me.fp(), next.fp());
        let linked = [self.linked(p), self.linked(1 - p)];
        if crowded && linked == [true, true] {
            self.crowd(p, &next);
            self.crowded = true;
        }
        let before = self.upgrades_of(p, &[from, to]);
        // As the account link moves, where there is one.
        if linked[0] {
            // One that fails is made again with nothing failing, as the
            // rotation itself is below.
            let moved = match self.accounts.rotate_link(&from, &to) {
                Err(_) => {
                    self.db_fail.stop();
                    self.accounts.rotate_link(&from, &to)
                }
                moved => moved,
            };
            assert!(matches!(moved, Ok(Some(_))), "the link moved: {moved:?}");
        }
        let other = self.people[1 - p].fp();
        for (x, y) in [(to, other), (other, to)] {
            self.at_successor
                .extend(self.store.presentation(&x, &y).unwrap());
        }
        // Its record kept first, as a rotation is finished. One that fails
        // is made again with nothing failing, as the successor's next login
        // would, so that what follows has one key to judge by; what follows
        // is that login.
        let made = (self.core.keep_rotation_record(&record))
            .and_then(|()| self.core.rotate_identity(&from, &to));
        self.fail.fail_nth(0);
        if made.is_err() {
            (self.core.keep_rotation_record(&record))
                .and_then(|()| self.core.rotate_identity(&from, &to))
                .expect("a rotation made again");
        }
        // A merge whose settling failed is owed it, done before what the
        // merge left is judged, as the next tick would do it.
        let owed = self.store.owed().unwrap();
        if owed.iter().any(|o| o.work == Work::Settle(to)) {
            let writing = self.core.friend_writes();
            // As the core settles it: under the account's login where one
            // links the successor.
            let login = if self.linked(p) { LOGINS[p] } else { "" };
            let successor = Mailbox::identified(login, to);
            assert!(self.core.after_merge(&writing, &successor), "settled");
        }
        self.settled(p, from, to, &before);
        let old = std::mem::replace(&mut self.people[p], next);
        let resets = std::mem::take(&mut self.resets[p]);
        self.former[p].push((old, resets));
        self.withdrawn.retain(|(q, _)| *q != p);
        self.offers[p] = None;
        self.sign_in_again(p);
        true
    }

    /// The successor `next` of `p` brought state of its own toward the
    /// other party, as an account it was linked to here left it: its
    /// upgrade to the other party on a record the other holds for it,
    /// the other's upgrade to it on a record it holds, and the other's
    /// upgrade to the key it retires, where nothing else stands between
    /// them. Written to the store as that account left it, and read by
    /// the parties' sessions afresh.
    fn crowd(&mut self, p: usize, next: &Person) {
        let (me, them) = (&self.people[p], &self.people[1 - p]);
        let (now, wall) = (self.core.clock.unix(), self.core.clock.wall());
        // Beside no friendship and no block, where such state could stand.
        let (mine, other) = (self.mailbox(p), self.mailbox(1 - p));
        let standing = |x: &Mailbox, y: &Mailbox| {
            self.store
                .relationship(x, y, wall)
                .unwrap()
                .is_some_and(|r| r.friendship.is_some() || r.blocked_at.is_some())
        };
        if standing(&mine, &other) || standing(&other, &mine) {
            return;
        }
        let record = |by: &Person, of: &Person, bytes: Vec<u8>| Presentation {
            presenter: by.fp(),
            other: of.fp(),
            names: [by.fp(), of.fp()],
            pair: Pair::new(Fingerprint(by.fp()), Fingerprint(of.fp())).hash(),
            hash: Sha256::digest(&bytes).into(),
            friendship: None,
            reset: Some(bytes),
            device: by.device(1),
            edge: None,
            at: wall,
            taken: wall,
        };
        let friendship = |a: &Person, b: &Person, t: u64| b.accept(1, &a.offer(1, b, t), t);
        let shown = PendingOut {
            sent_at: wall,
            lapses_at: wall + Duration::from_secs(30 * DAY),
            delivered: true,
            note: None,
            offer: None,
            upgrade: true,
        };
        let stored = |offer: Vec<u8>| StoredOffer {
            offer,
            lapses_at: wall + Duration::from_secs(DAY),
        };
        let (succ, other, mine) = (
            Mailbox::identified(LOGINS[p], next.fp()),
            self.mailbox(1 - p),
            self.mailbox(p),
        );
        let store = &self.store;
        let none = Report::none();
        // By no device what is installed refuses.
        let refused = |by: &Person| {
            let d = by.device(1);
            self.revoked.contains(&d) || self.listed.devices.contains(&(by.fp(), d))
        };
        if refused(them) || refused(next) || refused(me) {
            return;
        }
        store
            .present(&record(them, next, friendship(next, them, now - 40)))
            .unwrap();
        store
            .present(&record(next, them, friendship(them, next, now - 41)))
            .unwrap();
        // None that what is installed would have swept away.
        let ask = |a: &Mailbox, b: &Mailbox, o: Vec<u8>| {
            if self.forbidden(&o) {
                return;
            }
            store
                .ask(a, b, &shown, Some(&stored(o)), None, &none)
                .unwrap();
        };
        // Where the key that retires has something pending for the other
        // party, the successor has an upgrade of its own to it; otherwise
        // the other has upgrades to both keys, the one to the key that
        // retires where that key holds nothing toward it but the record it
        // is taken on. Never two upgrades crossing, which nothing makes.
        let pending = |x: &Mailbox, y: &Mailbox| {
            store
                .relationship(x, y, wall)
                .unwrap()
                .is_some_and(|r| r.pending_out.is_some())
        };
        if pending(&mine, &other) {
            ask(&succ, &other, next.offer(1, them, now));
        } else {
            ask(&other, &succ, them.offer(1, next, now));
            let free = store.relationship(&other, &mine, wall).unwrap().is_none()
                && store.relationship(&mine, &other, wall).unwrap().is_none()
                && store.presentation(&me.fp(), &them.fp()).unwrap().is_none();
            if free {
                store
                    .present(&record(me, them, friendship(them, me, now - 42)))
                    .unwrap();
                ask(&other, &mine, them.offer(1, me, now));
            }
        }
        self.resync(0);
        self.resync(1);
    }

    /// Each upgrade waiting between `p`'s keys `keys` and the other party,
    /// either way, as `(owner, other, offer)`, with the records each was
    /// taken on: those its pending out shows, with their offers.
    #[allow(clippy::type_complexity)]
    fn upgrades_of(
        &self,
        p: usize,
        keys: &[[u8; 32]],
    ) -> (
        Vec<([u8; 32], [u8; 32], Vec<u8>)>,
        HashMap<([u8; 32], [u8; 32]), Vec<u8>>,
    ) {
        let wall = self.core.clock.wall();
        let b = self.people[1 - p].fp();
        let mut upgrades = Vec::new();
        let mut records = HashMap::new();
        for k in keys {
            for (x, y) in [(*k, b), (b, *k)] {
                let (mx, my) = (Mailbox::identified("", x), Mailbox::identified("", y));
                let shown = self
                    .store
                    .relationship(&mx, &my, wall)
                    .unwrap()
                    .and_then(|r| r.pending_out)
                    .is_some_and(|p| p.upgrade);
                if let Some(o) = self.store.offer(&x, &y, wall).unwrap().filter(|_| shown) {
                    upgrades.push((x, y, o.offer));
                }
                if let Some(reset) = self
                    .store
                    .presentation(&y, &x)
                    .unwrap()
                    .and_then(|p| p.reset)
                {
                    records.insert((y, x), reset);
                }
            }
        }
        upgrades.sort();
        (upgrades, records)
    }

    /// What a rotation of `p` from `from` to `to` left of the upgrades
    /// between its keys and the other party, held to what should stand:
    /// the successor's own toward the other where it had one, else the
    /// retired key's, moved, while the record it was taken on is the one
    /// that survives; the other's to the successor, as it was; and none to
    /// or from the retired key.
    #[allow(clippy::type_complexity)]
    fn settled(
        &self,
        p: usize,
        from: [u8; 32],
        to: [u8; 32],
        before: &(
            Vec<([u8; 32], [u8; 32], Vec<u8>)>,
            HashMap<([u8; 32], [u8; 32]), Vec<u8>>,
        ),
    ) {
        let (pre, records) = before;
        let b = self.people[1 - p].fp();
        let had = |x: [u8; 32], y: [u8; 32]| {
            pre.iter()
                .find(|(o, t, _)| (*o, *t) == (x, y))
                .map(|(_, _, offer)| offer.clone())
        };
        let (after, kept) = self.upgrades_of(p, &[from, to]);
        let mut expected = Vec::new();
        // None stands as a pending out beside the friendship the merge
        // left.
        let wall = self.core.clock.wall();
        let (mine, theirs) = (Mailbox::identified("", to), Mailbox::identified("", b));
        let friends = self
            .store
            .relationship(&mine, &theirs, wall)
            .unwrap()
            .is_some_and(|r| r.friendship.is_some());
        let outgoing = had(to, b).filter(|_| !friends).or_else(|| {
            let moved = had(from, b).filter(|_| !friends)?;
            let qualified = records.get(&(b, from))?;
            (kept.get(&(b, to)) == Some(qualified)).then_some(moved)
        });
        if let Some(o) = outgoing {
            expected.push((to, b, o));
        }
        if let Some(o) = had(b, to).filter(|_| !friends) {
            expected.push((b, to, o));
        }
        expected.sort();
        assert_eq!(
            after, expected,
            "{}'s rotation settled the upgrades to and from its keys",
            LOGINS[p]
        );
    }

    /// `p`'s sessions ended and made again, each reading its roster.
    fn sign_in_again(&mut self, p: usize) {
        // The client's own reads, not the step's.
        self.fail.fail_nth(0);
        for (uid, _) in self.sessions[p].iter().chain([&self.plain[p]]) {
            self.ended.insert(*uid);
            self.core.end_session(*uid);
        }
        self.sign_in(p);
    }

    /// `p`'s sessions made, each reading its roster: its devices', or,
    /// where its account links nothing, sessions by password.
    fn sign_in(&mut self, p: usize) {
        self.fail.fail_nth(0);
        // An account deleted signs in no more.
        if self.deleted[p] {
            self.ended.insert(0);
            for s in self.sessions[p].iter_mut().chain([&mut self.plain[p]]) {
                s.0 = 0;
            }
            return;
        }
        // A device still refused stays signed out, its slot holding uid 0,
        // which no core hands out, so it reads as ended whatever core runs.
        let who = &self.people[p];
        // Each frontend claims a linked account's rows at every login, so
        // a claim a link left unfinished is finished there.
        if self.linked(p) {
            self.core.inbox_claim(LOGINS[p], &who.fp());
        }
        self.ended.insert(0);
        for d in 0..2 {
            match try_attach(&self.core, LOGINS[p], who, d, true) {
                Some(s) => self.sessions[p][d] = s,
                None => self.sessions[p][d].0 = 0,
            }
        }
        match try_attach(&self.core, LOGINS[p], who, 0, false) {
            Some(s) => self.plain[p] = s,
            None => self.plain[p].0 = 0,
        }
        for slot in 0..3 {
            let uid = self.uid(p, slot);
            if !self.ended.contains(&uid) {
                self.core.friends_roster(uid).expect("a roster");
                self.fresh.insert(uid);
            }
        }
        self.resync(p);
    }

    /// `p`'s account gives up its link to `fp`, as the identity layer
    /// unlinks: refused where its drops cannot be owed.
    fn unlink(&mut self, p: usize, fp: &[u8; 32]) -> bool {
        let unlinked = self.core.friendships_unlinking(fp, |owe| {
            let owe = || owe().map_err(|e| crate::AuthError::Backend(e.to_string()));
            self.accounts.unlink_identity(fp, &owe)
        });
        let unlinked = matches!(unlinked, Ok(UnlinkOutcome::Unlinked(_)));
        if unlinked {
            self.unlinking.push(*fp);
            self.acts_no_more(p);
        }
        unlinked
    }

    /// Every act `p`'s sessions can make, from each still on, refused once
    /// its account no longer holds the key they act under, and nothing
    /// written.
    fn acts_no_more(&mut self, p: usize) {
        self.fail.fail_nth(0);
        let core = self.core.clone();
        let (me, them, other) = (&self.people[p], &self.people[1 - p], LOGINS[1 - p]);
        let now = core.clock.unix();
        let stored = || {
            let wall = core.clock.wall();
            let mine = self.mailbox(p);
            let rows = (
                self.store.relationships(&mine, wall).unwrap(),
                self.store.naming(&mine, wall).unwrap(),
            );
            format!(
                "{:?} {rows:?} {:?}",
                self.reconcilable(),
                self.store.owed().unwrap()
            )
        };
        let before = stored();
        let uids = (self.sessions[p].iter().map(|s| s.0).enumerate())
            .chain([(0, self.plain[p].0)])
            .filter(|(_, uid)| !self.ended.contains(uid));
        for (d, uid) in uids.collect::<Vec<_>>() {
            let offer = me.offer(d, them, now);
            let withdrawal = me.withdraw(d, them, now, now);
            let friendships = self.friendships.clone();
            let acts = [
                ("ask", core.friend_ask(uid, other, None, None).is_ok()),
                (
                    "offer",
                    core.friend_ask(uid, other, None, Some(offer.clone()))
                        .is_ok(),
                ),
                ("answer", core.friend_answer(uid, other, true, None).is_ok()),
                (
                    "decline",
                    core.friend_answer(uid, other, false, None).is_ok(),
                ),
                ("alias", core.friend_alias(uid, other, Some("pal")).is_ok()),
                ("remove", core.friend_unfriend(uid, other, None).is_ok()),
                (
                    "withdraw",
                    core.friend_unfriend(uid, other, Some(withdrawal.clone()))
                        .is_ok(),
                ),
                (
                    "by key",
                    core.friend_remove_by_key(uid, &them.fp(), None).is_ok(),
                ),
                ("block", core.inbox_block(uid, other, true).is_ok()),
                ("unblock", core.inbox_block(uid, other, false).is_ok()),
                ("block withdrawal", {
                    let (taken, blocked) = core.block_withdrawing(uid, other, withdrawal.clone());
                    taken.is_ok() || blocked.is_ok()
                }),
                (
                    "present",
                    core.friendships_present(uid, vec![], friendships).is_ok(),
                ),
                (
                    "present withdrawal",
                    core.friendships_present(uid, vec![withdrawal], vec![])
                        .is_ok(),
                ),
                (
                    "cancel",
                    core.friend_cancel_offer(uid, other, &offer).is_ok(),
                ),
            ];
            let done: Vec<_> = (acts.into_iter())
                .filter_map(|(act, done)| done.then_some(act))
                .collect();
            assert_eq!(done, [""; 0], "a session of a key its account gave up acts");
        }
        assert_eq!(
            stored(),
            before,
            "a session of a key its account gave up wrote"
        );
    }

    /// `p`'s account links `fp` again, as the identity layer links, and
    /// claims what its login kept.
    /// Whether it was written: only a failing commit refuses it.
    fn relink(&self, p: usize, fp: &[u8; 32]) -> bool {
        let linked = (self.core).friendships_linking(fp, || {
            self.accounts.link_identity(LOGINS[p], fp, &|| Ok(()))
        });
        if linked.is_err() && self.db_fail.failed() {
            return false;
        }
        assert!(
            matches!(linked, Ok(LinkOutcome::Linked(_))),
            "the link is written: {linked:?}"
        );
        self.core.inbox_claim(LOGINS[p], fp);
        true
    }

    /// The server started again on the run's stores, in the binary's
    /// order, its sessions made anew; what a registrar's lists published
    /// not read yet, and so taken by the run as installed no more.
    fn restart(&mut self) {
        let at = self.core.clock.wall();
        let off = self
            .core
            .upgrades_off
            .load(std::sync::atomic::Ordering::Relaxed);
        // A start replays what the writers had not recorded.
        self.settle_jobs();
        self.accounts = Accounts::for_test(self.db_fail.clone());
        let core = core_on(
            &self.inbox,
            &self.accounts,
            &self.fail,
            &self.records,
            self.policy,
            at,
        );
        core.upgrades_off
            .store(off, std::sync::atomic::Ordering::Relaxed);
        // The operator's list; then the rotations under way, none here,
        // since the run finishes each at once; then the friendships judged
        // at the epochs kept; then the ticks.
        drop(core.set_revocations(Revocations {
            devices: self.revoked.clone(),
            ..Default::default()
        }));
        core.reconcile_kept();
        core.owed_tick();
        self.root = root_on(&core);
        self.core = Arc::new(core);
        if self.unpublished.is_none() {
            let listed = std::mem::take(&mut self.listed);
            self.unpublished = Some((listed, std::mem::take(&mut self.floors)));
        }
        self.covered.clear();
        self.ended.clear();
        self.sign_in(0);
        self.sign_in(1);
    }

    /// `p`'s account deleted by the session `by`: done, the account is
    /// gone with everything of it in either party's rows and its mail,
    /// all in its commit; refused, it stays.
    fn delete(&mut self, p: usize, by: Uid) -> bool {
        let Some(m) = self.account_mailbox(p) else {
            return false;
        };
        if by != 0 && by != self.root {
            let deleter = messaging_bits().with(bit::DELETE_USERS);
            let mut r = self.core.roster.lock().unwrap();
            r.users.get_mut(&by).expect("its session").access = deleter;
        }
        if m.fingerprint.is_some() {
            let mail = self.inbox.purge_count(&m).unwrap();
            assert!(mail > 0, "{} holds its mail before its delete", LOGINS[p]);
        }
        let deleted = self.core.account_delete(by, LOGINS[p]);
        let gone = self.account_mailbox(p).is_none();
        assert_eq!(deleted.is_ok(), gone, "a delete answered as it went");
        if deleted.is_err() {
            return false;
        }
        self.deleted[p] = true;
        self.recreated[p] = false;
        self.offers[p] = None;
        // Its rows go in its commit; its login and key are held until its
        // jobs are done.
        self.purged(p, &m);
        if m.fingerprint.is_some() {
            self.holds = [false; 2];
            self.purged_linked = true;
        }
        self.finishing[p] = Some(m);
        self.finished();
        // Its sessions' connections close, the deleter's after its reply.
        self.fail.fail_nth(0);
        for slot in 0..3 {
            let uid = self.uid(p, slot);
            self.ended.insert(uid);
            self.core.end_session(uid);
        }
        self.sign_in(p);
        true
    }

    /// Nothing of the deleted account whose mailbox was `m` left in either
    /// party's rows: its bare login's or its mailbox's, rows either way,
    /// requests and upgrades to it, holds either way and its own record,
    /// and under its key the presentations it made and the offers either
    /// way. Its withdrawals stay; so do the other party's presentations
    /// naming its key, and, for an account that linked nothing, the rows
    /// its identity kept, which are the identity's.
    fn purged(&self, p: usize, m: &Mailbox) {
        let wall = self.core.clock.wall();
        let them = self.mailbox(1 - p);
        let mut gone = vec![Mailbox::login(LOGINS[p])];
        gone.extend(m.fingerprint.map(|_| m.clone()));
        for m in &gone {
            let what = format!("{} deleted as {m:?}", LOGINS[p]);
            let rows = self.store.relationships(m, wall).unwrap();
            assert!(rows.is_empty(), "{what}: its rows");
            let rows = self.store.naming(m, wall).unwrap();
            assert!(rows.is_empty(), "{what}: rows naming it");
            assert!(self.store.pending_in(m, wall).unwrap().is_empty(), "{what}");
            assert!(
                self.store.upgrades_to(m, wall).unwrap().is_empty(),
                "{what}"
            );
            for (x, y) in [(m, &them), (&them, m)] {
                let held = self.store.is_held(x, &Requester::Account(y.clone()), wall);
                assert!(!held.unwrap(), "{what}: a hold");
            }
            let account = self.store.account(m).unwrap();
            assert_eq!(account, Default::default(), "{what}: its record");
            assert_eq!(self.inbox.purge_count(m).unwrap(), 0, "{what}: its mail");
        }
        if let Some(fp) = m.fingerprint {
            let what = format!("{} deleted", LOGINS[p]);
            assert!(
                self.store.offers_from(&fp, wall).unwrap().is_empty(),
                "{what}"
            );
            for k in self.keys(1 - p) {
                assert!(
                    self.store.presentation(&fp, &k).unwrap().is_none(),
                    "{what}"
                );
                assert!(self.store.offer(&k, &fp, wall).unwrap().is_none(), "{what}");
            }
        }
    }

    /// `p`'s account deleted while the other's block of it, or its plain
    /// request, waits once it has looked the account up: whichever lands
    /// first, nothing naming the account is left once both are done.
    /// Whether either changed anything.
    fn racing_delete(&mut self, p: usize, block: bool) -> bool {
        let Some(m) = self.account_mailbox(p) else {
            return false;
        };
        let uid = self.sessions[1 - p][0].0;
        let core = self.core.clone();
        let parked = self.accounts.park.arm("by login");
        std::thread::scope(|t| {
            let acting = t.spawn(|| match block {
                true => core.inbox_block(uid, LOGINS[p], true).is_ok(),
                false => core.friend_ask(uid, LOGINS[p], None, None).is_ok(),
            });
            let arrived = parked.arrived_while(|| !acting.is_finished());
            // One that waits holding what the delete takes goes first; one
            // that never arrived lets the delete's own lookups through.
            let parked = match arrived && !core.friend_writes.is_held() {
                true => Some(parked),
                false => {
                    parked.release();
                    None
                }
            };
            let deleted = self.delete(p, self.root);
            if let Some(parked) = parked {
                parked.release();
            }
            let acted = acting.join().expect("the act");
            if deleted {
                self.purged(p, &m);
            }
            acted || deleted
        })
    }

    /// Each delete finished since last asked held to the two-party check,
    /// its holds gone with it but an unlinked identity's, which are the
    /// identity's.
    fn finished(&mut self) {
        for (q, login) in LOGINS.iter().enumerate() {
            let Some(m) = self.finishing[q].clone() else {
                continue;
            };
            let jobs = StoreName::ALL.map(|s| self.db.jobs(s, 0).unwrap());
            let undone = jobs.iter().flatten().filter(|r| !r.done);
            if undone
                .into_iter()
                .any(|r| r.job.spec.login() == Some(*login))
            {
                continue;
            }
            self.purged(q, &m);
            self.finishing[q] = None;
        }
    }

    /// `p`'s account made again under its login after a delete, linking
    /// the same identity, as an operator would and its owner then.
    /// Whether it was made.
    fn recreate(&mut self, p: usize) -> bool {
        let fp = self.people[p].fp();
        let edit = crate::AccountEdit {
            login: LOGINS[p].into(),
            password: Some("pw".into()),
            access: Some(messaging_bits().with(bit::DELETE_USERS)),
            ..crate::AccountEdit::default()
        };
        let made = self.accounts.write_account(&edit, &|_, _| Ok(()));
        if made.is_err() && self.db_fail.failed() {
            return false;
        }
        made.expect("its login given again once its delete is finished");
        self.deleted[p] = false;
        self.recreated[p] = true;
        if self.relink(p, &fp) {
            mail_from(&*self.inbox, &self.mailbox(p), self.core.clock.wall());
        }
        self.sign_in(p);
        true
    }

    /// What a party whose account was made again holds that no tick may
    /// take: its own record, and its blocks either way unless the other
    /// party's delete of a linked account is unfinished, since that takes
    /// them with the rows naming it.
    fn reused(&self) -> Vec<String> {
        (0..2)
            .filter(|q| self.recreated[*q])
            .map(|q| {
                let (me, them) = (self.mailbox(q), self.mailbox(1 - q));
                let blocks = (!self.purging(1 - q)).then(|| {
                    [(&me, &them), (&them, &me)].map(|(x, y)| self.store.is_blocked(x, y).unwrap())
                });
                format!("{blocks:?} {:?}", self.store.account(&me).unwrap())
            })
            .collect()
    }

    /// What the registrars' lists hold taken as the run's again, as the
    /// first read after a restart reinstalls it.
    fn republished(&mut self) {
        if let Some((listed, floors)) = self.unpublished.take() {
            self.listed = listed;
            self.floors = floors;
        }
    }

    /// Where entries were told from a read after their step, since last
    /// asked.
    /// Whether each party's pending out is an upgrade, which a block that
    /// takes it tells: read before a step acts.
    fn upgrading_now(&self) -> [bool; 2] {
        let wall = self.core.clock.wall();
        [0, 1].map(|q| {
            let (x, y) = (self.mailbox(q), self.mailbox(1 - q));
            self.store
                .relationship(&x, &y, wall)
                .unwrap()
                .and_then(|r| r.pending_out)
                .is_some_and(|p| p.upgrade)
        })
    }

    fn uid(&self, q: usize, slot: usize) -> Uid {
        if slot < 2 {
            self.sessions[q][slot].0
        } else {
            self.plain[q].0
        }
    }

    /// What `q`'s sessions show taken from the store, for sessions made
    /// now or a step nothing could be judged by.
    fn resync(&mut self, q: usize) {
        for slot in 0..3 {
            if let Some(v) = self.derived(q, slot) {
                self.views[q][slot] = v;
                self.unread.remove(&(q, slot));
            }
        }
    }

    /// What `q`'s session in `slot` shows of the other party read afresh:
    /// its roster's entry, or the upgrade offer a `Reset` edge's pending
    /// out shows the other, which only a friendships session is told.
    /// None for a session that cannot read its roster.
    fn derived(&self, q: usize, slot: usize) -> Option<View> {
        let uid = self.uid(q, slot);
        if self.ended.contains(&uid) {
            return None;
        }
        let roster = self.core.friends_roster(uid).ok()?;
        let mut view = roster
            .iter()
            .find(|e| e.login == LOGINS[1 - q])
            .map(View::of)
            .unwrap_or_default();
        if view.state.is_none() && slot < 2 {
            let now = self.core.clock.wall();
            let (me, them) = (self.mailbox(q), self.mailbox(1 - q));
            let upgrade = self
                .store
                .relationship(&them, &me, now)
                .unwrap()
                .and_then(|r| r.pending_out)
                .is_some_and(|p| p.upgrade);
            let (x, y) = (self.people[1 - q].fp(), self.people[q].fp());
            if let Some(o) = self.store.offer(&x, &y, now).unwrap().filter(|_| upgrade) {
                view = View {
                    state: Some(RosterState::PendingIn),
                    offer: Some(o.offer),
                    ..View::default()
                };
            }
        }
        Some(view)
    }

    /// What each session of each party was told of the other this step,
    /// alice's first.
    fn told(&mut self) -> [[Vec<RosterState>; 3]; 2] {
        let mut out: [[Vec<RosterState>; 3]; 2] = Default::default();
        // While an account links nothing, the other's roster may name it
        // twice; what its bare login's entry is told is not the pair's.
        let bare = [!self.linked(0), !self.linked(1)];
        let mut offers = Vec::new();
        for (p, told) in out.iter_mut().enumerate() {
            for (slot, out) in told.iter_mut().enumerate() {
                let rx = if slot < 2 {
                    &mut self.sessions[p][slot].1
                } else {
                    &mut self.plain[p].1
                };
                while let Ok(se) = rx.try_recv() {
                    let view = &mut self.views[p][slot];
                    match se.event {
                        Event::FriendEntry(e) if e.login == LOGINS[1 - p] => {
                            if slot == 2 {
                                assert!(
                                    e.offer.is_none(),
                                    "{} told an offer on an entry",
                                    LOGINS[p]
                                );
                            }
                            if bare[1 - p] && e.fingerprint.is_none() {
                                continue;
                            }
                            out.push(e.state);
                            *view = View::of(&e);
                        }
                        Event::FriendRequest { login, offer, .. } if login == LOGINS[1 - p] => {
                            self.requested += 1;
                            offers.extend(offer.clone().map(|o| (p, o)));
                            if slot == 2 {
                                assert!(offer.is_none(), "{} told an offer", LOGINS[p]);
                            }
                            // An upgrade offer beside a friendship is shown
                            // on the friend's entry.
                            if view.state != Some(RosterState::Accepted) {
                                *view = View {
                                    state: Some(RosterState::PendingIn),
                                    ..View::default()
                                };
                            }
                            view.offer = offer;
                        }
                        _ => {}
                    }
                }
            }
        }
        // An 805 would refuse it: a client shown it could not accept it.
        for (p, o) in offers {
            assert!(
                !self.refused_offer(&o),
                "{} told an offer the lists refuse",
                LOGINS[p]
            );
        }
        out
    }

    fn step(&mut self, n: u32, p: usize) {
        self.fresh.clear();
        self.told();
        let (step, _, d, failure) = Step::of(n);
        let before = self.pairing();
        let signed_before = self.signed();
        // Whether a removal or a block would name the other party: one
        // that blocked it, or takes no part, is answered as no account.
        let (me, them) = (self.mailbox(p), self.mailbox(1 - p));
        let named = self.takes_part(1 - p) && !self.store.is_blocked(&them, &me).unwrap();
        // What failed after the last step's act, as a store still failing
        // fails the checks that follow it, is not this step's.
        self.fail.fail_nth(0);
        self.fail.failed();
        self.fail.take_log();
        match failure {
            Failure::None => {}
            Failure::Call(k) => self.fail.fail_nth(k),
            Failure::Write(k) => self.fail.fail_nth_write(k),
            Failure::From(k) => self.failing_from = Some(k),
            Failure::Clear => self.failing_from = None,
        }
        if let Some(k) = self.failing_from {
            self.fail.fail_from(k);
        }
        // Whether the party has nothing to the other that its own sessions
        // see: what an ask's answer may depend on.
        let wall = self.core.clock.wall();
        let mine = self
            .store
            .relationship(&me, &them, wall)
            .unwrap()
            .and_then(|r| r.pending_out)
            .is_some();
        let shown = self
            .store
            .pending_in(&me, wall)
            .unwrap()
            .iter()
            .any(|r| r.owner.login == LOGINS[1 - p]);
        let visible = (before.friendship.is_some(), mine, shown);
        // Whether the other has a request or an upgrade's pending out
        // waiting on this party.
        let asked_of = self
            .store
            .relationship(&them, &me, wall)
            .unwrap()
            .and_then(|r| r.pending_out)
            .filter(|p| p.delivered && !p.upgrade);
        let free = before.friendship.is_none() && !mine;
        let predecessor = self.names_a_predecessor();
        let owed = self.store.owed().unwrap();
        let presented = self.presentations();
        self.unlinking.clear();
        self.at_successor.clear();
        let upgrading = self.upgrading_now();
        let orphaned = self.orphaned();
        self.purged_linked = false;
        let ok = self.act(step, p, d);
        self.calls = self.fail.take_log();
        self.retired(orphaned);
        let retiring =
            (orphaned.iter().flatten()).any(|t| secs(*t) + RETENTION <= self.core.clock.unix());
        self.finished();
        // An account that linked nothing leaves the identity's rows, so
        // its purge ends nothing of the pair.
        let purging = self.purged_linked;
        self.fail.fail_nth(0);
        // Still failing for what the run asks of the core after the act.
        if self.failing_from.is_some() {
            self.fail.fail_from(1);
        }
        self.core.clock.advance(Duration::from_secs(1));
        let after = self.pairing();
        let told = self.told();
        let failed = self.fail.failed();
        let failure = match self.failing_from {
            Some(k) => Failure::From(k),
            _ => failure,
        };
        let what = format!("{step:?} by {} on device {d}, {failure:?}", LOGINS[p]);

        // An ask with an offer, from a party with nothing to the other,
        // answered and told alike whether or not it was taken as an
        // upgrade offer; the request ledger and bounds aside, which differ
        // by design.
        let asked = self.asked.take();
        // An answer to what waits is never told there is nothing to answer.
        if let (Step::Answer { .. }, Some(Err(super::MessagingError::NotFriends))) = (step, asked) {
            assert!(
                failed.is_some() || asked_of.is_none(),
                "{what}: an answer to {asked_of:?} refused NotFriends"
            );
        }
        self.seen = Some(Seen {
            ask: matches!(step, Step::Ask { .. }),
            visible,
            outcome: failed.is_none().then(|| (asked, told[p].to_vec())),
        });
        if let (Step::Ask { offer: true }, Some(Ok(answer))) = (step, asked) {
            if free && failed.is_none() {
                assert_eq!(answer, RosterState::PendingOut, "{what}: answered");
                for (q, told) in told[p].iter().enumerate() {
                    if !self.ended.contains(&self.uid(p, q)) {
                        assert_eq!(
                            told,
                            &[RosterState::PendingOut],
                            "{what}: told {}",
                            LOGINS[p]
                        );
                    }
                }
            }
        }

        // An edge is never made active by presentations the lists refuse,
        // whether or not their drop has run; one made with evidence one way
        // alone is a request's and stands on none. An answer still makes
        // one over a frozen identity's: no drop takes it.
        let accepting = matches!(step, Step::Answer { friendship: true });
        let made = before.friendship.is_none() && after.friendship.is_some();
        if made && after.evidence == [true, true] {
            for x in self.presentations() {
                assert!(
                    !x.evidence() || !self.refused(&x, !accepting),
                    "{what}: made friends on a presentation the lists refuse"
                );
            }
        }

        // An edge made active by presentations keeps its evidence both
        // ways while it is active; one a request made active again under
        // its id, beside one party's alone, is local.
        let accepted =
            matches!(step, Step::Answer { friendship: true }) && self.offers[1 - p].is_some();
        let requested = matches!(step, Step::Ask { .. } | Step::Answer { .. }) && !accepted;
        if let Some(id) = after.friendship {
            if requested && before.friendship.is_none() && after.evidence != [true, true] {
                self.portable.remove(&id);
            }
            if after.evidence == [true, true] {
                self.portable.insert(id);
            }
            assert!(
                !self.portable.contains(&id) || after.evidence == [true, true],
                "{what}: edge {id} active without its evidence: {before:?} -> {after:?}"
            );
        }

        // An ending is told to each session of both once, a removal only
        // once committed, and only what removes or withdraws, or a
        // presentation, which judges the other party's (§6), ends an edge
        // that was not its presentations' alone. Any step may end one that
        // was, once the evidence it stood on no longer stands, and no other
        // step while it does; and any step may end one whose party's
        // delete of a linked account, left unfinished by a store, it
        // finishes.
        let ended = before.friendship.is_some() && after.friendship != before.friendship;
        let lost = before.evidence == [true, true]
            && presented.iter().any(|x| !self.stands(x, &presented));
        let ends = lost
            || retiring
            || purging
            || matches!(
                step,
                Step::Remove { .. }
                    | Step::BlockWithdrawal
                    | Step::Block
                    | Step::PresentWithdrawal { .. }
                    | Step::RemoveByKey
                    | Step::Present { .. }
                    | Step::Delete { .. }
                    | Step::RacingDelete { .. }
            );
        assert!(
            !ended || ends,
            "{what}: ended what it may not: {before:?} -> {after:?}"
        );
        // An unlink takes what the unlinked identity presented, and of the
        // other's only a copy that, judged alone once that is gone, no
        // longer stands: the owed work its sweep runs drops a revoked
        // device's whoever presented it.
        if matches!(step, Step::Unlink) {
            let keys = self.keys(p);
            let left: Vec<Presentation> = (presented.iter())
                .filter(|x| !keys.contains(&x.presenter))
                .cloned()
                .collect();
            let gone = before.rows.iter().filter(|r| !after.rows.contains(r));
            for row in gone {
                let orphaned = (left.iter().find(|x| row_of(x) == *row))
                    .is_some_and(|x| !self.stands(x, &left));
                assert!(
                    keys.contains(&row.0) || orphaned,
                    "{what}: took the other's evidence"
                );
            }
        }
        self.told_once(&what, &after, ended, &told);

        // An active edge stands on held evidence wherever a step made it
        // active, made it portable or wrote evidence for it, and an
        // accepted friendship takes the id a dropped presentation kept.
        if let Some(id) = after.friendship {
            let granted = before.friendship.is_none()
                || (before.evidence != [true, true] && after.evidence == [true, true]);
            let all = self.presentations();
            // A rotation moves rows onto the successor's key: moved, not
            // written.
            let moving = matches!(step, Step::Rotate { .. });
            for pres in all.iter().filter(|p| p.evidence()) {
                let written = !moving && !before.rows.contains(&row_of(pres));
                assert!(
                    !(granted || written) || self.held(pres, &all),
                    "{what}: active over {pres:?}, which is not held"
                );
            }
            let reused = !accepted
                || before.friendship.is_some()
                || after.evidence != [true, true]
                || before.kept.is_empty()
                || before.kept.contains(&id);
            assert!(reused, "{what}: made {id} over kept {:?}", before.kept);
        }

        // The roster's friend sets are the store's.
        for (q, login) in LOGINS.iter().enumerate() {
            let m = self.mailbox(q);
            let stored: HashSet<Key> = self
                .store
                .relationships(&m, self.core.clock.wall())
                .unwrap()
                .into_iter()
                .filter(|r| r.friendship.is_some() && r.blocked_at.is_none())
                .map(|r| Key::of(&r.other))
                .collect();
            // A party with no session signed in has no entry.
            let roster = self.core.roster.lock().unwrap();
            if let Some(e) = roster.presences.by.get(&Key::of(&m)) {
                assert_eq!(e.friends, stored, "{what}: {login}'s friends in the roster");
            }
        }

        // A hold where a removal or a withdrawal that ended both sides'
        // evidence placed one, and nowhere else: a block whose withdrawal
        // is refused is a plain one.
        let holding = matches!(
            step,
            Step::Remove { .. } | Step::PresentWithdrawal { .. } | Step::RemoveByKey
        ) || (matches!(step, Step::BlockWithdrawal) && !self.refused_over);
        let left = (0..2).any(|q| before.evidence[q] && after.evidence[q]);
        if holding && ended && !left {
            self.holds[p] = true;
        }
        let declined = matches!(step, Step::Remove { .. })
            && before.friendship.is_none()
            && !before.asking[p]
            && before.asking[1 - p];
        if declined && ok {
            self.holds[p] = true;
        }
        // A decline of a request or an upgrade offer holds its sender, in
        // the one step that ends it, whatever failed after.
        if matches!(step, Step::Decline) && ok && before.asking[1 - p] {
            self.holds[p] = true;
        }
        // A hold lapses with time, and only with it.
        if let Step::Clock { .. } = step {
            for q in 0..2 {
                self.holds[q] &= after.held[q];
            }
        }
        // A withdrawal by a successor's key names the successor's pair, and
        // what it cuts of a friendship naming a predecessor's is not
        // modeled here (a follow-up of its own): that hold alone is taken
        // as the store has it.
        let withdrawing = matches!(
            step,
            Step::Remove { withdraw: true, .. }
                | Step::BlockWithdrawal
                | Step::PresentWithdrawal { .. }
        );
        if withdrawing && predecessor {
            self.holds[p] = after.held[p];
        }
        assert_eq!(
            after.held, self.holds,
            "{what}: holds, {before:?} -> {after:?}"
        );

        // A withdrawal kept stands, and one that stands by its signer's
        // kept floor is never lost to one that does not.
        let signed = self.signed();
        for (q, epoch, ..) in signed.iter().filter(|w| !signed_before.contains(w)) {
            let floor = self.floors.get(&self.people[*q].fp()).copied();
            assert!(
                *epoch >= floor.unwrap_or(0).max(self.kept_floor(*q)),
                "{what}: kept {}'s withdrawal below the floor",
                LOGINS[*q]
            );
        }
        // One a removal of a friend or a block took, whatever it ended.
        let took = match step {
            Step::Remove { .. } => before.friendship.is_some(),
            _ => named,
        };
        if let Some(w) = self.carried.take() {
            if ok && took && failed.is_none() {
                self.withdrawn.push(w);
            }
        }
        let mut withdrawn = std::mem::take(&mut self.withdrawn);
        let covered = |rows: &[(usize, u64, u64, Vec<u8>)], (q, w): &(usize, Vec<u8>)| {
            let (_, epoch, cutoff, _) = self.signed_of(*q, w);
            let kept = self.kept_floor(*q);
            epoch >= kept
                && rows
                    .iter()
                    .any(|(r, e, b, _)| r == q && *e >= kept && *b >= cutoff)
        };
        // A floor rising forgives only what no row it left standing held.
        if matches!(step, Step::Floor { how } if how != 0) {
            withdrawn.retain(|w| covered(&signed, w) || covered(&signed_before, w));
        }
        for w in &withdrawn {
            assert!(
                covered(&signed, w),
                "{what}: {}'s withdrawal lost: {signed:?}",
                LOGINS[w.0]
            );
        }
        self.withdrawn = withdrawn;
        self.quiescent(&what);
        self.finished();
        self.ended_owed(&what, &owed);
        self.legal(&what);
        // A blocker's own client knows what its block ended, and a request
        // lapses without a notice (instant-messaging 3): neither is told.
        let blocking = step.blocker(p);
        // Losing the messaging bit is read live, and a crowded rotation
        // merges state written by hand, which no act told.
        // While an account links nothing, the other's roster may name it
        // twice, by the rows its identity keeps and by those its login does.
        let lapsing = matches!(step, Step::Clock { .. } | Step::Messaging)
            || self.crowded
            || !self.linked(0)
            || !self.linked(1);
        let folds = step.folds();
        self.upgrading = upgrading;
        self.shown(&what, !lapsing, blocking, folds);
    }

    /// Whether a presentation taken before a step still stands as
    /// evidence after it, by the run's own account: its presenting device
    /// revoked by neither the operator nor a registrar's list, installed or
    /// held over a restart; its identity not unlinked, now or in the step;
    /// its friendship not shown below the floors; and not displaced by
    /// another that the pair a rotation this step moved it onto held,
    /// which the rotation keeps. A registrar's revocation of the identity
    /// drops offers alone, so it leaves the presentation standing.
    fn stands(&self, p: &Presentation, all: &[Presentation]) -> bool {
        let chain = self.chain(&p.presenter);
        let listed = self.unpublished.as_ref().map_or(&self.listed, |(l, _)| l);
        let current = |k: &[u8; 32]| *self.chain(k).last().expect("a key");
        let (by, to) = (current(&p.presenter), current(&p.other));
        let displaced = (self.at_successor.iter())
            .any(|x| (x.presenter, x.other) == (by, to) && x.hash != p.hash);
        !displaced
            && !self.device_revoked(listed, p)
            && self.chain_linked(&p.presenter)
            && !self.unlinking.iter().any(|k| chain.contains(k))
            && self.judged(p, all) != Some(false)
    }

    /// Whether the lists installed refuse `p`'s device or its presenter,
    /// counting a frozen presenter only with `frozen`.
    fn refused(&self, p: &Presentation, frozen: bool) -> bool {
        let l = &self.listed;
        self.device_revoked(l, p)
            || l.identities.contains(&p.presenter)
            || frozen && l.unrevoked.contains(&p.presenter)
    }

    /// Whether the operator revoked `p`'s presenting device, or `listed`
    /// revokes it under a key of its presenter's chain, which a rotation
    /// restamps.
    fn device_revoked(&self, listed: &Published, p: &Presentation) -> bool {
        let chain = self.chain(&p.presenter);
        self.revoked.contains(&p.device)
            || (listed.devices.iter()).any(|(i, d)| *d == p.device && chain.contains(i))
    }

    /// Each piece of work owed before a step, matched by its id, and gone
    /// after it ended on positive evidence, as the run reads it: its work
    /// done over every key its rows moved along, or what owed it lifted.
    /// One a rotation folded into work owed already, standing after the
    /// step, has not ended.
    fn ended_owed(&mut self, what: &str, before: &[Owed]) {
        // Only what an install names may be owed in memory alone: a
        // start's installs name it again, and nothing else would survive
        // a restart.
        for (work, cause) in self.core.owed_unwritten() {
            let installed = matches!(
                cause,
                Cause::OperatorDevice(_)
                    | Cause::OperatorIdentity(_)
                    | Cause::PublishedDevice { .. }
                    | Cause::PublishedIdentity(_)
            );
            assert!(installed, "{what}: {work:?} for {cause:?} in memory alone");
        }
        let now = self.store.owed().unwrap();
        for o in &now {
            self.ever_owed.retain(|e| e.id != o.id);
            self.ever_owed.push(o.clone());
        }
        let current = |k: &[u8; 32]| {
            let party = (0..2).find(|q| self.keys(*q).contains(k));
            party.map_or(*k, |q| self.people[q].fp())
        };
        for o in before.iter().filter(|o| !now.iter().any(|n| n.id == o.id)) {
            let folded = now
                .iter()
                .any(|n| n.cause == o.cause && n.work == rekeyed(&o.work, current));
            assert!(
                folded || self.done(&o.work) || self.lifted(&o.work, &o.cause),
                "{what}: {o:?} ended undone and not lifted"
            );
        }
    }

    /// Whether what `work` owes is done, read from the store over every key
    /// of the chains its keys are on.
    fn done(&self, work: &Work) -> bool {
        let offers: Vec<(DeviceCert, [u8; 32])> = self
            .stored_offers()
            .iter()
            .map(|o| {
                let o = Offer::check(o, u64::MAX, &[], |_| 0).expect("an offer kept");
                (DeviceCert::parse(&o.cert).expect("a certificate"), o.to.0)
            })
            .collect();
        let all = self.all_presentations();
        let wall = self.core.clock.wall();
        let under =
            |i: &Option<[u8; 32]>, k: &[u8; 32]| i.is_none_or(|i| self.chain(&i).contains(k));
        match work {
            Work::DropOffersBy { under: i, device } => !offers.iter().any(|(c, _)| {
                under(i, &Fingerprint::of(&c.identity).0) && Fingerprint::of(&c.device).0 == *device
            }),
            Work::DropOffersNaming(k) => {
                let chain = self.chain(k);
                !offers.iter().any(|(c, to)| {
                    chain.contains(&Fingerprint::of(&c.identity).0) || chain.contains(to)
                })
            }
            Work::DropPresentedBy { under: i, device } => !all
                .iter()
                .any(|p| p.device == *device && under(i, &p.presenter)),
            Work::DropPresentationsOf(k) => {
                let chain = self.chain(k);
                let asking = chain.iter().any(|k| {
                    let rows = self.store.relationships(&Mailbox::identified("", *k), wall);
                    (rows.unwrap().iter())
                        .any(|r| r.pending_out.as_ref().is_some_and(|p| !p.upgrade))
                });
                !asking && !all.iter().any(|p| chain.contains(&p.presenter))
            }
            // What it judged stands, or is gone.
            Work::Judge(a, b) => {
                let (xs, ys) = (self.chain(a), self.chain(b));
                let between = |p: &&Presentation| {
                    (xs.contains(&p.presenter) && ys.contains(&p.other))
                        || (ys.contains(&p.presenter) && xs.contains(&p.other))
                };
                all.iter()
                    .filter(between)
                    .filter(|p| p.evidence())
                    .all(|p| self.judged(p, &all) != Some(false))
            }
            Work::Settle(_) => self.illegal().is_none(),
            // Retired, its clock with it, or linked again; orphaned anew
            // since is another's.
            Work::Retire { key, by } => {
                let at = self.store.moved(key).unwrap();
                self.store.orphaned(&at).unwrap().is_none_or(|t| t > *by)
            }
        }
    }

    /// Whether what owed `work` was lifted, by the run's own account of
    /// what it installed and linked.
    fn lifted(&self, work: &Work, cause: &Cause) -> bool {
        match cause {
            Cause::OperatorDevice(device) => !self.revoked.contains(device),
            // The run revokes no identity by the operator's list.
            Cause::OperatorIdentity(_) => false,
            Cause::PublishedDevice { identity, device } => {
                self.covered.contains(identity)
                    && !self.listed.devices.contains(&(*identity, *device))
            }
            Cause::PublishedIdentity(identity) => {
                self.covered.contains(identity) && !self.listed.identities.contains(identity)
            }
            Cause::Unlinked => match work {
                Work::DropOffersNaming(k)
                | Work::DropPresentationsOf(k)
                | Work::Retire { key: k, .. } => self.chain_linked(k),
                _ => false,
            },
            Cause::Always => false,
        }
    }

    /// The work owed, in the store or in memory, that nothing read since
    /// has lifted: a revocation read once stands in it after a restart
    /// until a list covering its identity is read.
    fn owing(&self) -> Vec<Work> {
        (self.owed_causes().into_iter())
            .filter(|(work, cause)| !self.lifted(work, cause))
            .map(|(work, _)| work)
            .collect()
    }

    /// Every piece of work owed, lifted or not.
    fn owed_work(&self) -> Vec<Work> {
        self.owed_causes().into_iter().map(|(w, _)| w).collect()
    }

    fn owed_causes(&self) -> Vec<(Work, Cause)> {
        let stored = self.store.owed().unwrap().into_iter();
        let stored = stored.map(|o| (o.work, o.cause));
        stored.chain(self.core.owed_unwritten()).collect()
    }

    /// Whether a drop among `owing` names `offer`: by its signing device
    /// under a key of its offerer's chain, or by a key of either party's.
    fn owed_drop(&self, offer: &[u8], owing: &[Work]) -> bool {
        let o = Offer::check(offer, u64::MAX, &[], |_| 0).expect("an offer kept");
        let cert = DeviceCert::parse(&o.cert).expect("a certificate");
        let (from, device) = (
            Fingerprint::of(&cert.identity).0,
            Fingerprint::of(&cert.device).0,
        );
        owing.iter().any(|w| match w {
            Work::DropOffersBy { under, device: d } => {
                *d == device && under.is_none_or(|u| self.chain(&u).contains(&from))
            }
            Work::DropOffersNaming(k) => {
                let chain = self.chain(k);
                chain.contains(&from) || chain.contains(&o.to.0)
            }
            _ => false,
        })
    }

    /// Every offer the store holds between the pair, on a request or as
    /// an upgrade, under any key either party has had.
    fn stored_offers(&self) -> Vec<Vec<u8>> {
        let now = self.core.clock.wall();
        let keys: Vec<[u8; 32]> = (0..2)
            .flat_map(|q| {
                let former = self.former[q].iter().map(|(p, _)| p.fp());
                former.chain([self.people[q].fp()]).collect::<Vec<_>>()
            })
            .collect();
        let mut out = Vec::new();
        for x in &keys {
            for (_, o) in self.store.offers_from(x, now).unwrap() {
                out.push(o.offer);
            }
        }
        for q in 0..2 {
            let (me, them) = (self.mailbox(q), self.mailbox(1 - q));
            let row = self.store.relationship(&me, &them, now).unwrap();
            out.extend(
                row.and_then(|r| r.pending_out)
                    .and_then(|p| p.offer)
                    .map(|o| o.offer),
            );
        }
        out
    }

    /// Whether a registrar's list revokes a key of `fp`'s chain, which
    /// covers what a rotation has keyed under it since.
    fn identity_revoked(&self, fp: &[u8; 32]) -> bool {
        (self.chain(fp).iter()).any(|k| self.listed.identities.contains(k))
    }

    /// Whether the lists installed refuse an offer, as an 805 would before
    /// the drop they owe takes it: its device revoked by the operator, or
    /// by a registrar under a key of its offerer's chain, or a key of
    /// either party's chain revoked.
    fn refused_offer(&self, offer: &[u8]) -> bool {
        let o = Offer::check(offer, u64::MAX, &[], |_| 0).expect("an offer kept");
        let cert = DeviceCert::parse(&o.cert).expect("a certificate");
        let (from, device) = (
            Fingerprint::of(&cert.identity).0,
            Fingerprint::of(&cert.device).0,
        );
        let chain = self.chain(&from);
        self.revoked.contains(&device)
            || (self.listed.devices.iter()).any(|(i, d)| *d == device && chain.contains(i))
            || self.identity_revoked(&from)
            || self.identity_revoked(&o.to.0)
    }

    /// Whether what is installed now forbids an offer: its device revoked
    /// by the operator or a registrar, a key of the chain of the identity
    /// it is from or to revoked or linked by no account, or its
    /// certificate below its signer's floor.
    fn forbidden(&self, offer: &[u8]) -> bool {
        let o = Offer::check(offer, u64::MAX, &[], |_| 0).expect("an offer kept");
        let cert = DeviceCert::parse(&o.cert).expect("a certificate");
        let (identity, device) = (
            Fingerprint::of(&cert.identity).0,
            Fingerprint::of(&cert.device).0,
        );
        let floor = self.signer(&cert.identity).map_or(0, |(signer, kept)| {
            let kept = kept.iter().map(|(e, _)| *e).max().unwrap_or(0);
            self.floors.get(&signer).copied().unwrap_or(0).max(kept)
        });
        self.revoked.contains(&device)
            || self.listed.devices.contains(&(identity, device))
            || self.identity_revoked(&identity)
            || self.identity_revoked(&o.to.0)
            || cert.epoch < floor
            || !self.chain_linked(&identity)
            || !self.chain_linked(&o.to.0)
    }

    /// With nothing failing, ticks until the store is quiet, owed sweeps'
    /// backoffs past: then it holds no offer and no presentation that
    /// what is installed forbids.
    fn converged(&mut self) {
        self.failing_from = None;
        self.fail.fail_nth(0);
        // The registrars' lists read again, as a records sweep would.
        if self.unpublished.is_some() {
            self.republished();
            self.publish();
        }
        let listed: Vec<[u8; 32]> = self.floors.keys().copied().collect();
        self.db_fail.fail_nth(0);
        // What is undone is only the jobs of the deletes left unfinished.
        let jobs = StoreName::ALL.map(|s| self.db.jobs(s, 0).unwrap());
        for r in jobs.iter().flatten().filter(|r| !r.done) {
            let login = r.job.spec.login();
            let of = |q: usize| self.finishing[q].as_ref().map(|m| m.login.as_str());
            assert!(
                (0..2).any(|q| of(q).is_some() && of(q) == login),
                "converging with {:?} undone and no delete unfinished",
                r.job
            );
        }
        self.settle_jobs();
        for _ in 0..8 {
            let reused = self.reused();
            self.core.clock.advance(Duration::from_secs(3700));
            self.core.owed_tick();
            self.core.reconcile_due(listed.iter().copied());
            assert_eq!(self.reused(), reused, "converging took a new account's");
        }
        self.finished();
        assert_eq!(
            self.finishing,
            [None, None],
            "converged with a delete unfinished"
        );
        let (owed, unwritten) = (self.store.owed().unwrap(), self.core.owed_unwritten());
        assert!(
            owed.is_empty() && unwritten.is_empty(),
            "converged owing {owed:?}, and in memory {unwritten:?}"
        );
        // State a crowded rotation wrote by hand, which no act made, is not
        // held to work that ended before it was written.
        for o in self.ever_owed.iter().filter(|_| !self.crowded) {
            assert!(
                self.done(&o.work) || self.lifted(&o.work, &o.cause),
                "converged on {o:?} undone and not lifted"
            );
        }
        for o in self.stored_offers() {
            let detail = Offer::check(&o, u64::MAX, &[], |_| 0).map(|o| {
                let c = DeviceCert::parse(&o.cert).expect("a certificate");
                (Fingerprint::of(&c.identity).0[0], o.to.0[0], c.epoch)
            });
            assert!(
                !self.forbidden(&o),
                "converged on an offer that is forbidden: {detail:?}, {:?}",
                [self.people[0].fp()[0], self.people[1].fp()[0]]
            );
        }
        for p in self.all_presentations() {
            assert!(
                !self.device_revoked(&self.listed, &p),
                "converged on a revoked device's presentation: {:?} by {:?}, owing {:?}",
                (
                    p.presenter[0],
                    p.other[0],
                    p.friendship.is_some(),
                    p.reset.is_some()
                ),
                (p.device[0], self.revoked.contains(&p.device)),
                self.core.owed_unwritten()
            );
        }
        // Whatever was owed: nothing an identity no account links presented
        // stays (its offers are forbidden, above).
        for q in (0..2).filter(|q| !self.linked(*q)) {
            let keys = self.keys(q);
            for p in self.all_presentations() {
                assert!(
                    !keys.contains(&p.presenter),
                    "converged on a presentation by {}, whose account links nothing",
                    LOGINS[q]
                );
            }
        }
        // Every orphan past its window retired, keeping its blocks alone.
        let by = self.core.clock.wall() - Duration::from_secs(RETENTION);
        assert_eq!(
            self.store.orphans(by).unwrap(),
            [],
            "converged on an orphan unretired"
        );
        for q in (0..2).filter(|q| !self.linked(*q)) {
            if self.store.orphaned(&self.people[q].fp()).unwrap().is_some() {
                continue;
            }
            let wall = self.core.clock.wall();
            let mine = Mailbox::identified("", self.people[q].fp());
            for r in self.store.relationships(&mine, wall).unwrap() {
                let blocked = crate::relationships::Relationship {
                    blocked_at: r.blocked_at,
                    ..crate::relationships::Relationship::new(&r.owner, &r.other)
                };
                assert_eq!(r, blocked, "converged on a retired {}'s row", LOGINS[q]);
            }
            let record = self.store.account(&mine).unwrap();
            assert_eq!(record, Default::default(), "converged on a retired record");
        }
        if let Some(illegal) = self.illegal() {
            panic!("converged: {illegal}");
        }
        // Nothing waits on a party presenting again, nor on a roster
        // that has room, where the lists refuse neither presentation.
        let shown = self.presentations();
        let held = shown.len() == 2
            && (shown.iter()).all(|p| self.held(p, &shown) && !self.refused(p, true));
        let wall = self.core.clock.wall();
        let room = |q: usize| {
            let (me, other) = (self.mailbox(q), self.mailbox(1 - q));
            self.store
                .relationship(&me, &other, wall)
                .unwrap()
                .is_some()
                || self.store.roster_size(&me, wall).unwrap() < self.policy.max_roster
        };
        if held && (0..2).all(|q| self.linked(q) && self.takes_part(q) && room(q)) {
            assert!(
                self.pairing().friendship.is_some(),
                "converged on a pair held both ways and not friends"
            );
        }
    }

    /// When each party's key, where its rows are, was orphaned.
    fn orphaned(&self) -> [Option<std::time::SystemTime>; 2] {
        [0, 1].map(|q| {
            let at = self.store.moved(&self.people[q].fp()).unwrap();
            self.store.orphaned(&at).unwrap()
        })
    }

    /// A party orphaned `before` and orphaned no more while it links
    /// nothing was retired: its holds went with it.
    fn retired(&mut self, before: [Option<std::time::SystemTime>; 2]) {
        let now = self.orphaned();
        for q in 0..2 {
            if before[q].is_some() && now[q].is_none() && !self.linked(q) {
                self.holds[q] = false;
            }
        }
    }

    /// Each party's blocks, and a linked party's own record, but a party
    /// whose delete a tick may finish, and the blocks of the other, which
    /// that delete takes with the rows naming it if it linked its identity.
    fn kept(&self) -> Vec<String> {
        (0..2)
            .filter(|q| self.finishing[*q].is_none())
            .map(|q| {
                let m = self.mailbox(q);
                let record = self.linked(q).then(|| self.store.account(&m).unwrap());
                let blocks = (!self.purging(1 - q)).then(|| self.store.blocked(&m).unwrap());
                format!("{blocks:?} {record:?}")
            })
            .collect()
    }

    /// Whether `q` has a delete under way that takes its identity's rows:
    /// one that linked nothing leaves them.
    fn purging(&self, q: usize) -> bool {
        self.finishing[q]
            .as_ref()
            .is_some_and(|m| m.fingerprint.is_some())
    }

    /// Every presentation between any key of either party and any of the
    /// other's.
    fn all_presentations(&self) -> Vec<Presentation> {
        let (xs, ys) = (self.keys(0), self.keys(1));
        let mut out = Vec::new();
        for x in &xs {
            for y in &ys {
                for (p, q) in [(x, y), (y, x)] {
                    out.extend(self.store.presentation(p, q).unwrap());
                }
            }
        }
        out
    }

    /// Every key of the party `fp` is one of the keys of, or `fp` alone.
    fn chain(&self, fp: &[u8; 32]) -> Vec<[u8; 32]> {
        (0..2)
            .map(|q| self.keys(q))
            .find(|keys| keys.contains(fp))
            .unwrap_or_else(|| vec![*fp])
    }

    /// Whether an account links a key of `fp`'s chain.
    fn chain_linked(&self, fp: &[u8; 32]) -> bool {
        let chain = self.chain(fp);
        (chain.iter()).any(|k| self.accounts.find_by_fingerprint(k).unwrap().is_some())
    }

    /// Every rotation made has its record kept, which a friend follows it
    /// by; and each direction's pending state one the model allows, but
    /// while a [`Work::Settle`] owed names a key of either party: what is
    /// left to settle is what it owes.
    fn legal(&self, what: &str) {
        for (q, who) in LOGINS.iter().enumerate() {
            for w in self.keys(q).windows(2) {
                let kept = self.store.rotation_from(&w[0]).unwrap();
                assert!(
                    kept.is_some_and(|(to, _)| to == w[1]),
                    "{what}: {who}'s rotation made with no record kept"
                );
            }
        }
        let settling = |k: &[u8; 32]| (0..2).any(|q| self.keys(q).contains(k));
        let owed = self.store.owed().unwrap();
        if owed
            .iter()
            .any(|o| matches!(&o.work, Work::Settle(k) if settling(k)))
        {
            return;
        }
        if let Some(illegal) = self.illegal() {
            panic!("{what}: {illegal}");
        }
    }

    /// The first state of a direction's that the model does not allow.
    fn illegal(&self) -> Option<String> {
        let now = self.core.clock.wall();
        let blocked = (0..2).any(|q| {
            self.store
                .is_blocked(&self.mailbox(q), &self.mailbox(1 - q))
                .unwrap()
        });
        for (q, who) in LOGINS.iter().enumerate() {
            let (me, them) = (self.mailbox(q), self.mailbox(1 - q));
            let (x, y) = (self.people[q].fp(), self.people[1 - q].fp());
            let row = self.store.relationship(&me, &them, now).unwrap();
            let friends = row.as_ref().is_some_and(|r| r.friendship.is_some());
            let pending = row.and_then(|r| r.pending_out);
            let upgrade = self.store.offer(&x, &y, now).unwrap();
            let record = |a, b| {
                self.store
                    .presentation(a, b)
                    .unwrap()
                    .and_then(|p: Presentation| p.reset)
            };
            if (friends || blocked) && pending.is_some() {
                return Some(format!("{who}'s request beside a friendship or a block"));
            }
            // A request the other party made of the account by its login
            // alone while it linked nothing.
            if !self.linked(1 - q) {
                let login = Mailbox::login(LOGINS[1 - q]);
                let row = self.store.relationship(&me, &login, now).unwrap();
                if row.is_some_and(|r| {
                    (r.friendship.is_some() || r.blocked_at.is_some()) && r.pending_out.is_some()
                }) {
                    return Some(format!("{who}'s request by login beside a friendship"));
                }
            }
            if blocked && upgrade.is_some() {
                return Some(format!("{who}'s upgrade offer beside a block"));
            }
            if blocked && record(&y, &x).is_some() {
                return Some("a record beside a block".into());
            }
            match &pending {
                // Its offer may lapse before its pending out, which lapses
                // as a request would; the record stays while either does.
                Some(p) if p.upgrade && p.offer.is_some() => {
                    return Some(format!("{who}'s upgrade with a request's offer"));
                }
                Some(p) if p.upgrade && record(&y, &x).is_none() => {
                    return Some(format!(
                        "{who}'s upgrade without the record it was taken on"
                    ));
                }
                Some(p) if !p.upgrade && upgrade.is_some() => {
                    return Some(format!("{who}'s request beside an upgrade"));
                }
                None if !friends && upgrade.is_some() => {
                    return Some(format!("{who}'s upgrade offer with no pending out"));
                }
                _ => {}
            }
        }
        None
    }

    /// Every live session of each party shows what a fresh read of its
    /// roster would: checked where nothing could cost a tell, and taken
    /// as the store has it where something could.
    fn shown(&mut self, what: &str, whole: bool, blocking: Option<usize>, folds: bool) {
        self.told();
        for q in 0..2 {
            let judged = whole && blocking != Some(q) && self.takes_part(q);
            for slot in 0..3 {
                // What may change untold (a lapse, a block's drop of a
                // request, a blocker's own entry) in a step whose reads
                // failed is read once they can be, and judged after that.
                let Some(derived) = self.derived(q, slot) else {
                    self.unread.insert((q, slot));
                    continue;
                };
                let read_since = !self.unread.remove(&(q, slot));
                // A block drops the blocked party's request unsaid, as a
                // missing account's would be, and so does the settling of
                // a fold that left one standing.
                let (me, them) = (self.mailbox(q), self.mailbox(1 - q));
                let blocked =
                    blocking == Some(1 - q) || folds && self.store.is_blocked(&them, &me).unwrap();
                let unsaid = blocked
                    && !self.upgrading[q]
                    && self.views[q][slot].state == Some(RosterState::PendingOut)
                    && derived.state.is_none();
                // What is shown of a party that takes no part is read live,
                // its state aside: an edge it ends is told.
                let (shows, read) = match self.takes_part(1 - q) {
                    true => (self.views[q][slot].clone(), derived.clone()),
                    false => (
                        View {
                            state: self.views[q][slot].state,
                            ..View::default()
                        },
                        View {
                            state: derived.state,
                            ..View::default()
                        },
                    ),
                };
                if judged && !unsaid && read_since {
                    assert_eq!(
                        shows,
                        read,
                        "{what}: {}'s session {slot} shows of {}",
                        LOGINS[q],
                        LOGINS[1 - q]
                    );
                }
                self.views[q][slot] = derived;
            }
        }
    }

    /// The floor `q`'s kept records show.
    fn kept_floor(&self, q: usize) -> u64 {
        self.resets[q].iter().map(|(e, _)| *e).max().unwrap_or(0)
    }

    /// The fingerprint and the resets of the key `identity` is among the
    /// pair's, now or before a rotation.
    fn signer(&self, identity: &hl_identity::PublicKey) -> Option<([u8; 32], &Resets)> {
        (0..2).find_map(|q| {
            if self.people[q].id.public() == *identity {
                return Some((self.people[q].fp(), &self.resets[q]));
            }
            self.former[q]
                .iter()
                .find(|(p, _)| p.id.public() == *identity)
                .map(|(p, r)| (p.fp(), r))
        })
    }

    /// A cancel or a decline is drawn for a party with something to cancel
    /// or decline, where either has.
    fn actor(&self, n: u32) -> usize {
        let (step, p, ..) = Step::of(n);
        let wall = self.core.clock.wall();
        let has = |q: usize| match step {
            Step::Cancel => self.offers[q].is_some(),
            Step::Decline => {
                self.offers[1 - q].is_some()
                    || self
                        .store
                        .pending_in(&self.mailbox(q), wall)
                        .unwrap()
                        .iter()
                        .any(|r| r.owner.login == LOGINS[1 - q])
            }
            _ => true,
        };
        if has(p) || !has(1 - p) {
            p
        } else {
            1 - p
        }
    }

    /// Whether a presentation of the pair names a key either party has
    /// rotated away from.
    fn names_a_predecessor(&self) -> bool {
        let former: Vec<[u8; 32]> = self.former.iter().flatten().map(|(p, _)| p.fp()).collect();
        self.presentations()
            .iter()
            .any(|p| p.names.iter().any(|n| former.contains(n)))
    }

    /// Every key of `q`'s, its current last.
    fn keys(&self, q: usize) -> Vec<[u8; 32]> {
        self.former[q]
            .iter()
            .map(|(p, _)| p.fp())
            .chain([self.people[q].fp()])
            .collect()
    }

    /// A signed withdrawal by `q`, as `(q, its certificate's epoch, its
    /// cutoff, its bytes)`.
    fn signed_of(&self, q: usize, bytes: &[u8]) -> (usize, u64, u64, Vec<u8>) {
        let k = Withdrawal::parse(bytes, u64::MAX, |_| 0).expect("a withdrawal kept");
        let w = k.withdrawal();
        let own = self.keys(q).contains(&Fingerprint::of(&w.from).0);
        assert!(own, "signed by its owner");
        let epoch = DeviceCert::parse(&w.cert).expect("a certificate").epoch;
        (q, epoch, w.before, bytes.to_vec())
    }

    /// The signed withdrawals held for the pair, each party's own.
    fn signed(&self) -> Vec<(usize, u64, u64, Vec<u8>)> {
        let mut out = Vec::new();
        let (xs, ys) = (self.keys(0), self.keys(1));
        let pairs = xs.iter().flat_map(|x| {
            ys.iter()
                .map(move |y| Pair::new(Fingerprint(*x), Fingerprint(*y)))
        });
        for w in pairs.flat_map(|pair| self.store.withdrawals(&pair.hash()).unwrap()) {
            let Some(bytes) = w.withdrawal else {
                continue;
            };
            let q = (0..2)
                .find(|&q| self.keys(q).contains(&w.owner))
                .expect("one of the pair's");
            assert!(self.keys(q).contains(&w.party), "its signer's own cutoff");
            // By the cutoff the row keeps, which is what it ends.
            let (q, epoch, _, bytes) = self.signed_of(q, &bytes);
            out.push((q, epoch, w.before, bytes));
        }
        out
    }
}

fn attach(core: &Core, login: &str, who: &Person, d: usize, friendships: bool) -> (Uid, Events) {
    try_attach(core, login, who, d, friendships).expect("a session")
}

/// A session of `who`'s device `d`, asking for portable friendships where
/// `friendships` says so: the device proved only where the account links
/// the identity, a session by password where it does not.
fn try_attach(
    core: &Core,
    login: &str,
    who: &Person,
    d: usize,
    friendships: bool,
) -> Option<(Uid, Events)> {
    let linked = core
        .directory
        .as_ref()
        .and_then(|dir| dir.account_by_key(&who.fp()).unwrap())
        .is_some();
    let cert = &who.devices[d].1;
    let (uid, mut rx) = core.attach(AttachInfo {
        account: None,
        nick: login.into(),
        icon: 1,
        admin: false,
        access: messaging_bits(),
        login: login.into(),
        addr: Some("10.0.0.1".parse().unwrap()),
        can_detach: true,
        transport: crate::Transport {
            messaging: true,
            friendships: friendships && linked,
            identity: linked.then(|| IdentityTag {
                fingerprint: who.fp(),
                device: who.device(d),
                handle: None,
                quiet_until: None,
                signs: false,
                can_sign: false,
                device_expires: u64::MAX,
                device_epoch: DeviceCert::parse(cert).unwrap().epoch,
                sealed: None,
                device_cert: Some(Arc::new(cert.clone())),
            }),
            ..Default::default()
        },
        has_inbox: true,
        attach_news: false,
        set_avatar: false,
        moderate: false,
        can_spam: false,
        manage_rooms: false,
        set_subject: false,
        is_person: true,
        reads_on_delivery: false,
        identity: linked.then(|| who.fp()),
        system: false,
    })?;
    // As a login has its last word before it acts.
    assert!(core.account_settled(uid, core.account_epoch()), "settled");
    core.announce(uid);
    while rx.try_recv().is_ok() {}
    Some((uid, rx))
}

/// Sequences run on every store: ones a property test once found
/// failing, and ones that reach what it rarely draws: an edge made active
/// beside a presentation no record shows held, a friendship accepted
/// where a dropped presentation kept the id, an upgrade offer a reset
/// device signed, accepted, a withdrawal cutting earlier than one a
/// reset device signed, one below a floor installed alone, an ask taken as
/// an upgrade offer on a friendship answered `Reset` and accepted, a
/// request with an offer taken as one, declined, then asked again, the
/// record an upgrade offer was taken on dropped under it, a request taken
/// as one then asked again with an offer, an ask that would be one at
/// the daily bound, a rotation failing past its store and one failing in
/// it, an upgrade offer kept through a rotation, then a floor, a record
/// replaced by the presentation that makes the friendship active again,
/// an upgrade beside a friendship canceled, an unlink, the offer a
/// device the operator revoked signed, one to an identity whose
/// revocation's sweep was owed, one asked of a revoked identity, and a
/// rotation whose successor's own upgrade wins the merge, and an unlink's
/// sweep owed for an account that lost messaging and was linked again,
/// an ask its twin answered across a second's edge the run did not, a
/// revoked device's presentations owed through a rotation, a link made
/// again that was refused, a crowded rotation after a revocation's drop,
/// an offer a rotation moved under an identity a registrar then revoked,
/// its drop owed, a revoked identity drawn to rotate, one whose offers'
/// drop a write failure left owed,
/// an unlink's drop of presentations owed across a restart, and through a
/// rotation, a claim's settling of a request beside a friendship that
/// could not be written, an unlink ending an edge its presentations were evidence for,
/// a request lapsing while the store fails, and one a block drops, read
/// once it does not, a restart with a device the operator revoked, and
/// one doing the drop its revocation owed, and a tick doing an unlink's,
/// and a freeze doing a revocation's drop kept unwritten, and a floor's
/// judging, and a restart after a revocation owing its drop was lifted,
/// and a floor and a rotation while the store fails, and an offer a
/// rotation moved under an identity revoked while it fails, and an unlink
/// leaving the other's copy of a friendship, taken after a reset, judged
/// alone, and a device a registrar revoked presenting across a restart,
/// its presentation moved by a rotation before the list is read again,
/// and a revocation's drop whose orphan's judging could not be written,
/// and a delete whose purge could not be written, its login then given
/// again, a block made and a tick, and the same past a delete that is
/// done, a delete beside a block and beside a request, one by the
/// account's own session, one of an account that had unlinked its
/// identity, and one whose other party asked its bare login; and an
/// identity unlinked past its window and retired, its friend by request
/// told, then linked again, plain and beside its block; an offer
/// accepted while the drop a registrar's revocation of its device owed is
/// still owed; a signed block of a friend that left messaging, and one
/// whose withdrawal a floor refuses; a restart finishing a delete whose
/// purge could not be written, of a friend by request, of one whose
/// presentation stood one way, and of an account that had unlinked its
/// identity; an account made again whose block of the other party goes
/// with that party's delete, finished by a tick; and the other party's
/// block of an account that then unlinked its identity, kept by the tick
/// finishing its delete; and an identity revocation whose drop was owed
/// over a restart, beside an offer made after it before any list was read
/// again; and a request its sender's unlink drops, its offer with it.
pub const FOUND: &[&[u32]] = &[
    &[1519627266, 1929379840, 3054421803],
    &[438445040, 1676041906, 1998886976, 2415919104, 2986571058],
    &[1073741952, 1073741843, 1073741988],
    &[1073742219, 1073741971, 1073742023],
    &[1073742123, 1073742016, 1073742052],
    &[3653138221, 1083754464, 736438800, 2139438084],
    &[
        3489662961, 4651, 535972, 1755425298, 1160182336, 1648425267, 1769223588,
    ],
    &[1088533518, 3701201427, 2985964750],
    &[2586569774, 334638451, 3275716072],
    &[1073745039, 1073742099, 1073741863, 1073742016, 1073741988],
    &[
        1073745039, 1073742099, 1073742016, 1073741863, 1073742129, 1073741888,
    ],
    &[1073745039, 1073742099, 1073741863, 1073742016, 1073741869],
    &[1073745039, 1073742099, 1073742016, 1073741863, 1073742016],
    &[1073741964, 1073742099, 1073741863, 1073742016],
    &[1484404, 2287251147, 881412125],
    &[2817259648, 3125557727, 1520565341, 1356973523],
    &[
        69354185, 3394129704, 169593288, 949713781, 1869947303, 1134085939, 3446946862, 2183693831,
        4199419015,
    ],
    &[1369815304, 3160564558, 32, 142700573, 2788673504],
    &[1268098574, 1865338562, 2686804959, 2851487448],
    &[2728864225, 3673177714, 783180557, 773610635],
    &[877930787, 259041713, 422970530, 2957443115],
    &[
        1162221802, 137516573, 362072657, 498996160, 115384252, 3433446927,
    ],
    &[199610076, 2956155360],
    &[35977725],
    &[
        299946571, 4253775924, 118200370, 1634629088, 36862, 2276450037,
    ],
    &[
        968273619, 3005749070, 3110229216, 2592843849, 3169815897, 2983732227, 4079285387,
        1781202850, 2551120605, 160697240, 1692976527, 992581572, 2048177643, 2784003648,
        785053516, 3582407074, 1096161089, 3001502511, 3351752313, 1353097061, 3296373531,
        857864333, 642791484, 3113031500, 3247857250, 1760733790, 1121327242, 716363323,
        1144741207, 3717504557, 1248828497, 1455716137,
    ],
    &[1702465536, 609691418, 2400948381, 958047247],
    &[2980784683, 839393330, 136405568],
    &[1784966391, 69004476, 3951691538, 3192174383, 1465714621],
    &[1122325728, 1196365437, 61623996, 1083994415, 1073751060],
    &[
        212844157, 622128604, 792503153, 4265061469, 1058415471, 1378804416,
    ],
    &[3088234, 2679763584, 59294812, 2164156381],
    &[1073741839, 134217874, 1073742226],
    &[1073741839, 134217874, 1073741853, 1073741967],
    &[1073741839, 1073741970, 1073741856, 134218002],
    &[34133493, 4164061426],
    &[
        1187788168, 1669222220, 2688408827, 4273528256, 1997139577, 1313364021, 3787951305,
    ],
    &[2880806443, 2084961170],
    &[3402283533, 1598910336, 1881993130, 2685432368, 3758100126],
    &[287656251, 122038571, 3969193906],
    &[15777745, 2791398592, 610125010],
    &[3863809839, 1926845451, 1494381365, 3876424443],
    &[1948674675, 3865136571],
    &[608174091, 1073741835, 1073742226],
    &[1912602624, 3199040019, 3438240477, 2415919262],
    &[
        1793414368, 3343849085, 1912602624, 3282849468, 3097260335, 3758105620,
    ],
    &[423699607, 2813569491, 1392968753, 1265456743, 746386130],
    &[1073741914, 1073742226, 1073741895, 1073741853],
    &[3090, 1073742098, 1073741840, 1073741839],
    &[1073744914, 1073742098, 1073741840, 1073741839],
    &[1073745298, 1073742098],
    &[1073745170, 1073742098],
    &[1073745042, 1073742098, 1073741824],
    &[3874687208, 261891762, 2002406514],
    &[765703288, 307821876, 491316946, 2180873760, 411720786],
    &[
        1073742482, 1073742095, 1073742095, 1073742095, 1073741856, 1073742098,
    ],
    &[
        1073741840, 1073742482, 1073742095, 1073742095, 1073742095, 1073742098, 1073741856,
    ],
    &[1274711264, 640088186, 342570948],
    &[371705310, 1274711264, 640088186, 342570948, 0, 0],
    &[3475205844, 2849859574],
    &[458627018, 380653011, 2949718422],
    &[
        1073742003, 1073742002, 1073742130, 1073742055, 1073741967, 1073741875,
    ],
    &[2214653258, 1912607678, 2161286258, 3949815794],
    &[1913269522, 1879048192, 2257506194],
    &[1073741970, 1912605714, 2415919506],
    &[1595661810, 2412247858, 3331209008, 1912602624, 1149357522],
    &[1073741872, 1073741970, 1912605714, 2415919119],
    &[755081541, 1454575227, 625189259, 2432646855],
    &[166362467, 3403699816, 2543088743, 2493859771, 3998193951],
    &[1748537685, 4009944602, 3009119840, 1480764924, 1116430020],
    &[
        1264283763, 1916917301, 2844350876, 1614912634, 1807140754, 3822349536,
    ],
    &[222720221, 206374765, 3990115183, 2843651776, 3470215250],
    // An unlink whose sweep runs a revoked device's owed drop of the other
    // party's presentation, by the operator's list, then a registrar's.
    &[711258027, 1935909716, 3311449743, 1603447506],
    &[1912665237, 56656922, 3635575957, 3955197682],
    // A relink whose claim fails, finished at the sign-in after it, then a
    // request from the relinked party to one waiting on its bare login.
    &[2637249543, 3768409810, 1814410080, 217185106, 2312210560],
    // A revoked device's drop taking a Reset record, and the upgrade Bob's
    // request had become, while Alice takes no part.
    &[4243242867, 2328028384, 180068692, 2351030791, 160973195],
    // An upgrade offer whose device is revoked with its drop owed, then an
    // unblock by its target, which is not shown the offer again.
    &[
        3230090158, 1138278131, 3200605736, 1098332164, 2640957959, 3232776672, 107, 4263737356,
    ],
];

/// Sequences each reaching an act that tells from what its step left, in
/// order: an unblock, an alias, a floor's pass, an offer below a floor, a
/// removal by key, a revoked device's presentation and an unlinked
/// identity's. For [`run_failing_each_call`], so that a read failing after
/// each act's write is drawn whatever proptest draws; then a step after a
/// crowded rotation, and a removal whose withdrawal is refused, a read
/// after its write failing, a delete beside a block that lands, one of an
/// account its friend had blocked, and a rotation whose record's keep
/// fails.
pub const FOUND_TELLING: &[&[u32]] = &[
    &[4190456556, 4269538169],
    &[4275179230],
    &[4168862311, 4199760947],
    &[4184385920, 4181072083],
    &[4282268916, 4210818445],
    &[4228555290, 4200952286],
    &[4163459622, 4184817682],
    &[3553310280, 1266791837, 1805439339, 0],
    &[5078164, 4015546323, 300212360],
    &[169852370],
    &[3427213168, 691584338],
    &[904259485],
    // An unlink failing while a drop an earlier step could not write is
    // kept in memory.
    &[1912599456, 1454629146, 1442498770],
];

/// Sequences [`run_crowded`] found, each with its `crowd`.
pub const FOUND_CROWDED: &[(u32, &[u32])] = &[
    // Alice unlinks and links again, fills her roster, and presents what
    // Bob still holds; a request lapsing makes the room.
    (
        1,
        &[1073741970, 1073742098, 1073744926, 1073741831, 1073741839],
    ),
    // A presentation by a device revoked while its drop was owed.
    (21, &[1093690429, 1851447835, 2830665326, 1468163519]),
    (5, &[816715995, 110443947, 1747582415, 1503044863]),
    // Bob presents beside a frozen Alice's copy after a reset record was
    // kept: dropping her copy would leave his not held.
    (1, &[3461937691, 145952915, 1114862911]),
    // A store failing from a call on strikes Bob's offer in the run, which
    // reads for an upgrade, and not in its twin, so the two hold different
    // requests when he asks again.
    (
        21,
        &[
            286316734, 1981560941, 1303501024, 316890368, 3465367592, 2995535840,
        ],
    ),
    // An unblock by the target of an upgrade offer waiting, told the
    // removal of an entry it never had and shown the offer still.
    (
        1,
        &[
            3230090158, 1138278131, 3200605736, 1098332164, 2640957959, 3232776672, 4263737356,
        ],
    ),
    // The same, Bob unblocking, reached through a floor and a rotation.
    (
        16,
        &[
            3895362944, 3436364649, 2804427412, 276863891, 3664564253, 3464189268, 2237964655,
            1194918527, 484759426, 425661548,
        ],
    ),
    // A relink whose claim fails: Bob's request to Alice's bare login is
    // shown beside her identity's entry until a sign-in claims it.
    (
        29,
        &[3062178951, 3768409810, 1814410080, 217185106, 2466760682],
    ),
];

/// Run `steps` against a store from `new_store`, each step held to the
/// invariants above.
pub fn run(new_store: &dyn Fn() -> Stores, steps: &[u32]) {
    run_crowded(new_store, steps, 0);
}

/// [`run`] with rosters that `crowd` fills ([`Run::new`]).
pub fn run_crowded(new_store: &dyn Fn() -> Stores, steps: &[u32], crowd: u32) {
    let first = steps.first().copied().unwrap_or(0);
    let base = now();
    let (mut run, mut twin) = (
        Run::new(new_store(), first, base, crowd),
        Run::new(new_store(), first, base, crowd),
    );
    twin.core
        .upgrades_off
        .store(true, std::sync::atomic::Ordering::Relaxed);
    run.start();
    twin.start();
    // A failure strikes a step's k-th store call, and the twin, taking no
    // upgrades, makes fewer calls than its run: once one struck the two
    // at different calls, what each holds may differ by where it struck,
    // not by what the other party holds, and their asks are compared no
    // more until the two hold the pair alike again.
    let mut apart = false;
    for &n in steps {
        // Both runs act as the same party, whatever the twin holds.
        let p = run.actor(n);
        apart &= (run.pairing(), run.waiting()) != (twin.pairing(), twin.waiting());
        run.step(n, p);
        twin.step(n, p);
        // The state a crowded rotation wrote by hand ends the run: what
        // follows would judge acts on state no act made.
        if run.crowded {
            break;
        }
        // What the other party holds never shows to an asker: where it saw
        // the same before, it is answered and told the same.
        if let (Some(a), Some(b)) = (&run.seen, &twin.seen) {
            let struck = a.outcome.is_none() || b.outcome.is_none();
            if !apart && a.ask && a.visible == b.visible && !struck {
                assert_eq!(
                    a,
                    b,
                    "{:?}: an ask told what the other party holds",
                    Step::of(n)
                );
            }
            apart |= struck && run.calls != twin.calls;
        }
    }
    run.converged();
}

/// Each step of `steps` with each store call it makes failing in turn,
/// the steps before it replayed on a fresh store from `new_store`, whose
/// second half dumps all it holds: a step answered with an error leaves
/// the store as it was and tells nothing, but for a refusal it answers
/// over its change. For each step, how many of its account commits
/// failed and were checked.
pub fn run_failing_each_call(new_store: &dyn Fn() -> (Stores, Dump), steps: &[u32]) -> Vec<usize> {
    let mut checked = vec![0; steps.len()];
    let first = steps.first().copied().unwrap_or(0);
    for (i, &n) in steps.iter().enumerate() {
        // Each call failing in turn, then each `write` failing after each
        // of its parts, then each commit of the accounts.
        for (how, from) in [(0, 1), (1, 0), (2, 1)] {
            for k in from.. {
                let (store, dump) = new_store();
                let mut run = Run::new(store, first, now(), 0);
                run.start();
                for &m in &steps[..i] {
                    let p = run.actor(m);
                    run.step(m, p);
                    // As in `run`, nothing after a crowded rotation is judged.
                    if run.crowded {
                        return checked;
                    }
                }
                let p = run.actor(n);
                let (step, _, d, _) = Step::of(n);
                // This step's one failure alone, whatever the steps before
                // it left failing.
                run.failing_from = None;
                run.fail.fail_nth(0);
                run.fail.failed();
                run.db_fail.fail_nth(0);
                if how == 2 {
                    // What the steps before left due, or could only keep in
                    // memory, done before the tick after a failed commit is
                    // held to what that commit left.
                    run.core.owed_tick();
                }
                run.resync(0);
                run.resync(1);
                run.told();
                run.requested = 0;
                run.upgrading = run.upgrading_now();
                let held = |run: &Run| format!("{}\n{}", dump(), run.core.friend_state());
                let before = held(&run);
                let wall = run.core.clock.wall() + Duration::from_secs(365 * DAY);
                let owed_before = run.store.owed().unwrap();
                let orphans_before = run.store.orphans(wall).unwrap();
                let rest_before = run.rest();
                match how {
                    0 => run.fail.fail_nth(k),
                    1 => run.fail.fail_write_part(k),
                    _ => run.db_fail.fail_nth(k as u32),
                }
                run.refused_over = false;
                let ok = run.act(step, p, d);
                let writes = run.fail.writes();
                run.fail.fail_nth(0);
                let failed = match how {
                    2 => run.db_fail.failed().then_some("commit"),
                    _ => run.fail.failed(),
                };
                run.db_fail.fail_nth(0);
                let Some(failed) = failed else {
                    break;
                };
                let by = LOGINS[p];
                let what = match how {
                    0 => format!("{step:?} by {by}, call {k} ({failed}) failing"),
                    1 => format!("{step:?} by {by}, a write failing after part {k}"),
                    _ => format!("{step:?} by {by}, accounts commit {k} failing"),
                };
                let what = format!("{what} after {writes:?}");
                if how == 2 {
                    checked[i] += 1;
                }
                // An unlink writes what it owes, and its orphan, before its
                // account commit: one whose commit fails leaves those alone,
                // the owed rows drained by the next tick and the orphan
                // retiring nothing while the link stands.
                if how == 2 && !ok && matches!(step, Step::Link | Step::Unlink) {
                    let fp = run.people[p].fp();
                    let new = |owed: Vec<Owed>| -> Vec<(Work, Cause)> {
                        (owed.into_iter())
                            .filter(|o| !owed_before.iter().any(|b| b.id == o.id))
                            .map(|o| (o.work, o.cause))
                            .collect()
                    };
                    let owes = new(run.store.owed().unwrap());
                    let want = vec![
                        (Work::DropOffersNaming(fp), Cause::Unlinked),
                        (Work::DropPresentationsOf(fp), Cause::Unlinked),
                    ];
                    assert_eq!(owes, want, "{what}: owed");
                    let orphans = run.store.orphans(wall).unwrap();
                    let orphaned: Vec<[u8; 32]> = (orphans.iter())
                        .filter(|(k, _)| !orphans_before.iter().any(|(b, _)| b == k))
                        .map(|(k, _)| *k)
                        .collect();
                    let again = orphans_before.iter().any(|(k, _)| *k == fp);
                    let want: Vec<[u8; 32]> = if again { vec![] } else { vec![fp] };
                    assert_eq!(orphaned, want, "{what}: orphaned");
                    assert!(run.linked(p), "{what}: the link stands");
                    run.core.owed_tick();
                    assert_eq!(
                        run.store.owed().unwrap(),
                        owed_before,
                        "{what}: after a tick"
                    );
                    // The orphan's clock retires nothing while the link
                    // stands: the tick past its window unorphans it.
                    assert!(!run.core.retire_owed(&fp, wall).unwrap(), "{what}");
                    let others = |o: Vec<([u8; 32], SystemTime)>| {
                        o.into_iter().filter(|(k, _)| *k != fp).collect::<Vec<_>>()
                    };
                    let orphans = others(run.store.orphans(wall).unwrap());
                    assert_eq!(orphans, others(orphans_before.clone()), "{what}");
                    assert_eq!(run.rest(), rest_before, "{what}: an error left a change");
                    let told = run.told();
                    assert!(
                        told.iter().flatten().all(Vec::is_empty) && run.requested == 0,
                        "{what}: an error told {told:?}, and {} requests",
                        run.requested
                    );
                    continue;
                }
                if !ok && !run.refused_over {
                    assert_eq!(held(&run), before, "{what}: an error left a change");
                    let told = run.told();
                    assert!(
                        told.iter().flatten().all(Vec::is_empty) && run.requested == 0,
                        "{what}: an error told {told:?}, and {} requests",
                        run.requested
                    );
                    continue;
                }
                // One answered as done past the failure leaves a state the
                // model allows, each session told what it changed.
                run.legal(&what);
                let blocking = step.blocker(p);
                let lapsing = matches!(step, Step::Clock { .. } | Step::Messaging) || run.crowded;
                run.shown(&what, !lapsing, blocking, step.folds());
            }
        }
    }
    checked
}

/// Each act that commits to the accounts, by step number with nothing
/// failing of its own, with every commit of its last step failing in
/// turn, held to having failed one: a delete, a delete by its own
/// account, a link, an unlink, a rotation, a tick and a restart after a
/// delete, and its login given again once free. Its login given again
/// while held, which commits nothing, is run once whole.
pub fn run_account_acts(new_store: &dyn Fn() -> (Stores, Dump)) {
    let quiet = 8 << 27;
    let delete = quiet | 24 << 7 | 18;
    let own = quiet | 25 << 7 | 18;
    let (link, unlink, relink) = (quiet | 18, quiet | 1 << 7 | 18, quiet | 2 << 7 | 18);
    let restart = quiet | 3 << 7 | 18;
    let tick = quiet | 8 << 7 | 13;
    let rotate = quiet | 29;
    for (name, steps) in [
        ("delete", &[delete][..]),
        ("own delete", &[own]),
        ("link", &[link]),
        ("unlink", &[unlink]),
        ("rotate", &[rotate]),
        ("tick", &[delete, tick]),
        ("restart", &[delete, restart]),
        ("relink once free", &[delete, tick, relink]),
        ("delete after a recreate", &[delete, tick, relink, delete]),
    ] {
        let checked = run_failing_each_call(new_store, steps);
        assert!(
            checked.last().is_some_and(|n| *n > 0),
            "{name}: no failed account commit was checked ({checked:?})"
        );
    }
    run(&|| new_store().0, &[delete, relink]);
}

/// Everything a store holds, as text.
pub type Dump = Box<dyn Fn() -> String>;

/// One memory store: its accounts and their jobs, the relationships and
/// the inbox.
pub fn memory_dumped() -> (Stores, Dump) {
    use crate::account_store::{AccountStore, MemoryDb};
    let db = Arc::new(MemoryDb::new());
    let stores = Stores {
        accounts: db.clone(),
        relationships: db.relationships.clone(),
        inbox: db.inbox.clone(),
    };
    let dump = move || {
        let jobs = StoreName::ALL.map(|s| db.jobs(s, 0).unwrap());
        let accounts = db.load().unwrap();
        let rows = db.relationships.dump();
        format!("{rows}\n{accounts:?}\n{jobs:?}\n{:?}", db.inbox.all())
    };
    (stores, Box::new(dump))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::memory_dumped;

    fn memory() -> super::Stores {
        memory_dumped().0
    }

    #[test]
    fn the_memory_store_is_left_as_it_was_by_an_account_act_that_fails() {
        super::run_account_acts(&memory_dumped);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn the_memory_store_keeps_every_step_whole(
            steps in proptest::collection::vec(any::<u32>(), 1..40)
        ) {
            super::run(&memory, &steps);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]
        #[test]
        fn the_memory_store_is_left_as_it_was_by_a_step_that_fails(
            steps in proptest::collection::vec(any::<u32>(), 1..7)
        ) {
            super::run_failing_each_call(&memory_dumped, &steps);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]
        #[test]
        fn the_memory_store_keeps_every_step_whole_on_full_rosters(
            steps in proptest::collection::vec(any::<u32>(), 1..40),
            crowd in 1u32..32,
        ) {
            super::run_crowded(&memory, &steps, crowd);
        }
    }

    #[test]
    fn the_memory_store_keeps_the_crowded_sequences_found_before() {
        for (crowd, steps) in super::FOUND_CROWDED {
            super::run_crowded(&memory, steps, *crowd);
        }
    }

    #[test]
    fn a_restart_struck_where_it_reconciles_shows_in_the_calls_its_step_made() {
        // A restart by Alice, with nothing failing and with its first store
        // call failing, its sign-ins after it re-arming the failures.
        let restart = 3 << 7 | 18;
        let (quiet, first_call) = (8 << 27 | restart, 4 << 27 | 16 << 22 | restart);
        assert!(matches!(
            super::Step::of(first_call),
            (super::Step::Restart, 0, 0, super::Failure::Call(1))
        ));
        let stepped = |n: u32| {
            let mut run = super::Run::new(memory(), quiet, super::now(), 0);
            run.start();
            run.step(n, 0);
            run
        };
        let (quiet, struck) = (stepped(quiet), stepped(first_call));
        assert!(struck.seen.as_ref().unwrap().outcome.is_none(), "struck");
        let first = quiet.calls.first().map(|(m, _)| (*m, true));
        assert_eq!(struck.calls.first().copied(), first, "its failure kept");
        assert_eq!(struck.calls.last(), quiet.calls.last(), "past the re-arm");
    }

    #[test]
    fn a_runs_roster_judges_by_the_time_its_core_keeps() {
        let run = super::Run::new(memory(), 1, super::now(), 0);
        let (uid, _rx) = super::attach(&run.core, super::LOGINS[0], &run.people[0], 0, true);
        let mut r = run.core.roster.lock().unwrap();
        let sess = r.users.get_mut(&uid).unwrap();
        let tag = sess.info.transport.identity.as_mut().unwrap();
        tag.sealed = Some(std::sync::Arc::new(crate::sealed::SealedDevice {
            cert: Vec::new(),
            enc: [0; 32],
            expires: run.core.clock.unix() + super::DAY,
        }));
        assert!(
            r.sealable(&r.users[&uid]).is_some(),
            "sealable until it expires"
        );
        run.core
            .clock
            .advance(std::time::Duration::from_secs(2 * super::DAY));
        assert!(
            r.sealable(&r.users[&uid]).is_none(),
            "expired by the core's clock"
        );
    }

    #[test]
    fn the_memory_store_tells_what_each_act_left_whatever_fails_in_it() {
        for steps in super::FOUND_TELLING {
            super::run_failing_each_call(&memory_dumped, steps);
        }
    }

    #[test]
    fn the_memory_store_keeps_the_sequences_found_before() {
        for steps in super::FOUND {
            super::run(&memory, steps);
        }
    }
}
