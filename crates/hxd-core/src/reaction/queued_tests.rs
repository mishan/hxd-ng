//! What a session does to the log's reactions and reads of its own there,
//! beside the jobs its account's link, rotation and delete owe the log.

use std::sync::atomic::Ordering::SeqCst;
use std::sync::Arc;

use super::tests::{party, said, thumbs};
use super::*;
use crate::account_store::MemoryDb;
use crate::accounts::{account_parts, Accounts};
use crate::history::{ChatLog, HistoryPolicy, MemoryLog};
use crate::outbox::{JobStores, Marked};
use crate::roster::{test_attach_info, AttachInfo};
use crate::rotation::testing::{serving, settle, Down};
use crate::{AccessBits, Actor, InboxPolicy, LinkOutcome, MemoryModeration, ModError, PersonRef};

const K: [u8; 32] = [7; 32];
const K2: [u8; 32] = [8; 32];

struct Server {
    core: Core,
    log: Arc<MemoryLog>,
    /// The log's jobs, failing while told to.
    down: Arc<Down>,
}

fn chats() -> AccessBits {
    (AccessBits::empty().with(bit::READ_CHAT)).with(bit::SEND_CHAT)
}

/// Alice, bob and carol, each with a password and no key, and root.
fn server() -> Server {
    let log = Arc::new(MemoryLog::default());
    let db = Arc::new(MemoryDb::new());
    let accounts = Accounts::for_test(db.clone());
    for login in ["alice", "bob", "carol"] {
        accounts.put(account_parts(login, chats(), None));
    }
    let deletes = chats().with(bit::DELETE_USERS);
    accounts.put(account_parts("root", deletes, None));
    let down = Arc::new(Down(
        Arc::new(Marked::new(log.clone() as Arc<dyn ChatLog>)),
        false.into(),
    ));
    let core = (Core::new())
        .with_inbox(db.inbox.clone(), accounts, InboxPolicy::default())
        .with_relationships(db.relationships.clone())
        .with_history(log.clone(), HistoryPolicy::default())
        .with_moderation(Arc::new(MemoryModeration::default()), Default::default())
        .with_reactions(ReactionPolicy {
            burst: 1_000_000,
            ..ReactionPolicy::default()
        });
    let stores = JobStores {
        history: Some(down.clone()),
        ..JobStores::default()
    };
    let core = serving(core, &db, stores);
    let served = core.accounts().unwrap();
    Server {
        core: core.with_accounts(served),
        log,
        down,
    }
}

impl Server {
    fn login(&self, login: &str) -> Uid {
        let read = self.core.accounts().unwrap().stamped(login);
        let info = AttachInfo {
            identity: read.account.identity.fingerprint,
            is_person: true,
            access: read.account.access,
            account: Some(Box::new(read)),
            ..test_attach_info(login, chats())
        };
        let (uid, _) = self.core.attach(info).unwrap();
        self.core.announce(uid);
        uid
    }

    fn link(&self, login: &str, key: [u8; 32]) {
        let linked = self.core.account_link(login, &key, false).unwrap();
        assert!(matches!(linked, LinkOutcome::Linked(_)));
    }

    /// Whether `of` holds a reaction on `line`, as the log keeps it.
    fn holds(&self, of: &Mailbox, line: LineId) -> bool {
        let shown = self.log.reactions(&[line], Some(of)).unwrap();
        shown.get(&line).is_some_and(|r| !r.mine.is_empty())
    }

    /// Bob's reaction to a message of `to`'s, kept until it reads it.
    fn waits_for(&self, to: &Mailbox) {
        let bob = Mailbox::login("bob");
        self.core.im_reaction(&bob, to, false, im());
        assert!(self.waiting(to));
    }

    fn waiting(&self, to: &Mailbox) -> bool {
        self.core.desk.live().waiting.contains_key(&Key::of(to))
    }
}

fn im() -> (Reply, ReactionKey, bool) {
    let guid = "5f5e1000-1234-4abc-89ab-000000000001";
    let guid = crate::inbox::MessageGuid::parse(guid).unwrap();
    (Reply::im("alice".into(), guid).unwrap(), thumbs(), true)
}

/// A session whose account linked a key since it logged in reacts as the
/// key, and is shown the reaction as its own.
#[test]
fn a_reaction_is_the_mailboxs_its_account_has_now() {
    let s = server();
    let alice = s.login("alice");
    let line = said(&s.core, alice, "one");
    let link = crate::account_store::link::link("alice", K);
    s.core.accounts().unwrap().put(vec![link]);
    s.core.react(alice, 0, line, &thumbs(), true).unwrap();
    assert!(s.holds(&Mailbox::identified("alice", K), line));
    assert!(!s.holds(&Mailbox::login("alice"), line));
    let shown = s.core.line_reactions(alice, &[line]).unwrap();
    assert_eq!(shown[&line].mine, [0], "its own");
}

/// A link moves what the login reacted, on lines and waiting in memory, at
/// once: a login under the key straight after is shown its own.
#[test]
fn a_link_brings_the_key_what_the_login_reacted() {
    let s = server();
    let (bare, keyed) = (Mailbox::login("alice"), Mailbox::identified("alice", K));
    let line = said(&s.core, s.login("bob"), "one");
    (s.core.react(s.login("alice"), 0, line, &thumbs(), true)).unwrap();
    s.waits_for(&bare);
    s.link("alice", K);
    let alice = s.login("alice");
    let shown = s.core.line_reactions(alice, &[line]).unwrap();
    assert_eq!(shown[&line].mine, [0], "its own");
    let asked = [Reply::Line { room: 0, id: line }];
    let asked = s.core.reactions_asked(alice, &asked, None).unwrap();
    assert_eq!(asked[0].shown.mine, [0], "its own, asked");
    assert!(s.holds(&keyed, line) && !s.holds(&bare, line));
    assert!(s.waiting(&keyed) && !s.waiting(&bare));
}

/// While the log fails a job, the account it names reacts to nothing and
/// reads nothing of its own there, and everyone else goes on; nothing
/// refused is kept.
#[test]
fn a_failing_job_holds_back_the_account_it_names_alone() {
    let s = server();
    let (bare, keyed) = (Mailbox::login("alice"), Mailbox::identified("alice", K));
    let bob = s.login("bob");
    let line = said(&s.core, bob, "one");
    (s.core.react(s.login("alice"), 0, line, &thumbs(), true)).unwrap();
    s.down.1.store(true, SeqCst);
    s.link("alice", K);
    let alice = s.login("alice");
    let refused = s.core.react(alice, 0, line, &party(), true);
    assert_eq!(refused, Err(ReactError::ServerError));
    assert!(s.core.line_reactions(alice, &[line]).is_err());
    let asked = [Reply::Line { room: 0, id: line }];
    assert!(s.core.reactions_asked(alice, &asked, None).is_err());
    assert_eq!(s.core.react(bob, 0, line, &thumbs(), true), Ok(2));
    let who = PersonRef::Login("alice".into());
    let purge = || (s.core).purge_sender(Actor::Operator, &who, Duration::MAX, "spam");
    assert!(
        matches!(purge(), Err(ModError::Store(_))),
        "left its reactions"
    );
    assert_eq!(
        s.core.line_reactions(bob, &[line]).unwrap()[&line].mine,
        [0]
    );
    let mail = [Reply::Pm([1; 16])];
    let asked = s.core.reactions_asked(alice, &mail, None);
    assert!(asked.is_ok(), "a stored message's, no log's");

    s.down.1.store(false, SeqCst);
    // Past the failed job's wait.
    s.core.clock.advance(Duration::from_secs(60));
    settle(&s.core);
    assert!(s.holds(&keyed, line) && !s.holds(&bare, line));
    let shown = s.core.line_reactions(alice, &[line]).unwrap();
    assert_eq!(
        shown[&line].keys.to_vec(),
        [(thumbs(), 2)],
        "not the refused"
    );
    assert_eq!(s.core.react(alice, 0, line, &party(), true), Ok(1));
    purge().unwrap();
    assert!(!s.holds(&keyed, line) && s.holds(&Mailbox::login("bob"), line));
}

/// What waits in memory follows a link and a rotation, and goes with a
/// delete, at once and once each, though the log fails their jobs: a new
/// key's friends are asked about by that key.
#[test]
fn what_waits_in_memory_waits_for_no_log() {
    let s = server();
    let root = s.login("root");
    let bare = Mailbox::login("alice");
    let [first, last] = [K, K2].map(|k| Mailbox::identified("alice", k));
    s.waits_for(&bare);
    s.down.1.store(true, SeqCst);
    s.link("alice", K);
    s.core.owed_tick();
    assert!(s.waiting(&first) && !s.waiting(&bare));
    let accounts = s.core.accounts().unwrap();
    accounts.accept_rotation(&K, &K2, None, None);
    assert!(s.core.rotation_written(&accounts, &K), "written");
    s.core.rotate_committed(&accounts, &K, false).unwrap();
    s.core.owed_tick();
    assert!(s.waiting(&last) && !s.waiting(&first));
    // Since the jobs were queued, so none of theirs.
    s.waits_for(&bare);
    s.down.1.store(false, SeqCst);
    // Past the failed job's wait.
    s.core.clock.advance(Duration::from_secs(60));
    settle(&s.core);
    assert!(s.waiting(&bare));
    s.down.1.store(true, SeqCst);
    s.core.account_delete(root, "alice").unwrap();
    s.core.owed_tick();
    assert!(!s.waiting(&last) && !s.waiting(&bare));
}

/// A reaction that has read its account's mailbox is queued before a link
/// of the account is in place: the link moves it.
#[test]
fn a_link_waits_for_a_reaction_being_queued() {
    let s = server();
    let line = said(&s.core, s.login("bob"), "one");
    let alice = s.login("alice");
    let accounts = s.core.accounts().unwrap();
    let parked = accounts.park.arm("reacting");
    std::thread::scope(|t| {
        let reacting = t.spawn(|| s.core.react(alice, 0, line, &thumbs(), true));
        parked.arrived();
        let linking = t.spawn(|| s.link("alice", K));
        // Long enough for one that did not wait to be done.
        let until = std::time::Instant::now() + Duration::from_millis(300);
        while !linking.is_finished() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        parked.release();
        reacting.join().unwrap().unwrap();
        linking.join().unwrap();
    });
    settle(&s.core);
    assert!(s.holds(&Mailbox::identified("alice", K), line));
}

/// A purge by login names the account's mailbox now, though a session its
/// link ended is still closing.
#[test]
fn a_purge_by_login_takes_what_a_link_moved() {
    let s = server();
    let line = said(&s.core, s.login("bob"), "one");
    (s.core.react(s.login("alice"), 0, line, &thumbs(), true)).unwrap();
    s.link("alice", K);
    let who = PersonRef::Login("alice".into());
    (s.core
        .purge_sender(Actor::Operator, &who, Duration::MAX, "spam"))
    .unwrap();
    assert!(!s.holds(&Mailbox::identified("alice", K), line));
}

/// An account made again while the history store fails the old one's purge
/// is not told that the old one's reactions are its own.
#[test]
fn an_account_made_again_is_not_told_the_old_ones_reaction_is_its_own() {
    use super::tests::{batches, ng};
    let s = server();
    let (root, bob) = (s.login("root"), s.login("bob"));
    let line = said(&s.core, bob, "one");
    (s.core.react(s.login("alice"), 0, line, &thumbs(), true)).unwrap();
    let flushed = || {
        s.core.clock.advance(Duration::from_secs(5));
        s.core.reactions_flush(s.core.clock.now());
    };
    flushed();
    s.down.1.store(true, SeqCst);
    s.core.account_delete(root, "alice").unwrap();
    s.core.owed_tick();
    let accounts = s.core.accounts().unwrap();
    let access = chats().with(bit::CHAT_HISTORY);
    accounts.put(account_parts("alice", access, None));
    let info = AttachInfo {
        is_person: true,
        transport: ng(),
        account: Some(Box::new(accounts.stamped("alice"))),
        ..test_attach_info("alice", access)
    };
    let (alice, mut rx) = s.core.attach(info).unwrap();
    s.core.announce(alice);
    s.core.react(bob, 0, line, &party(), true).unwrap();
    flushed();
    let told = batches(&mut rx).concat();
    let (keys, mine) = told[0].1.as_ref().unwrap();
    assert_eq!(keys.len(), 2, "the old one's stands until its purge");
    assert_eq!(*mine, Vec::<u8>::new(), "{told:?}");
}
