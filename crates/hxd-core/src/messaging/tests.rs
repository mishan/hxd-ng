//! Friends, presence and discovery against the in-memory stores
//! (`docs/instant-messaging.md` §3, §4.4, §6).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::account_store::{AccountStore, MemoryDb, TxPart};
use crate::accounts::{account_parts, Accounts};
use crate::inbox::{MemoryStore, MessageGuid, MessageKind, MessageStore, NewMessage};
use crate::outbox::{JobStores, StoreName};
use crate::relationships::failing::{Park, Parked};
use crate::relationships::{MemoryRelationships, SentOn};
use crate::roster::{drain, AttachInfo, InboxPolicy};
use crate::{AccessBits, AccountDirectory, Events};

/// Accounts by login, each with its bits.
pub(super) struct Directory(pub(super) Vec<(Mailbox, AccessBits)>);

impl AccountDirectory for Directory {
    fn inbox_account(&self, login: &str) -> Option<Mailbox> {
        self.0
            .iter()
            // As the accounts directory resolves one, whatever its case.
            .find(|(m, _)| m.login.eq_ignore_ascii_case(login))
            .map(|(m, _)| m.clone())
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        self.0
            .iter()
            .find(|(m, _)| who.matches(&m.login, m.fingerprint.as_ref()))
            .map(|(_, a)| *a)
    }

    fn account_by_key(
        &self,
        fp: &[u8; 32],
    ) -> Result<Option<(Mailbox, AccessBits)>, crate::inbox::StoreError> {
        Ok(self
            .0
            .iter()
            .find(|(m, _)| m.fingerprint == Some(*fp))
            .cloned())
    }
}

pub(super) fn messaging_bits() -> AccessBits {
    AccessBits::empty()
        .with(bit::SEND_MSGS)
        .with(bit::MESSAGING)
}

pub(super) struct Server {
    pub(super) core: Arc<Core>,
    pub(super) rel: Arc<MemoryRelationships>,
    /// What the core reaches `rel` through, to fail a call of it.
    pub(super) fail: Arc<crate::relationships::failing::Failing>,
    pub(super) inbox: Arc<MemoryStore>,
    /// What `rel` and `inbox` are of.
    pub(super) db: Arc<MemoryDb>,
}

impl Server {
    /// `from`'s rotation to `to` accepted, unless it was, and moved.
    pub(super) fn rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<(), StoreError> {
        self.rotate_as(from, to, false)
    }

    /// [`Self::rotate`], `at_start` as [`Core::rotate_committed`] has it. A
    /// core whose directory is no accounts' has the account it names under
    /// `to` as the one whose link moves. Its commit is held at
    /// `rotated`'s "commit" and counts as a write "rotate" of `fail`'s.
    pub(super) fn rotate_as(
        &self,
        from: &[u8; 32],
        to: &[u8; 32],
        at_start: bool,
    ) -> Result<(), StoreError> {
        let accounts = (self.core.accounts()).unwrap_or_else(|| self.accounts_with(from, to));
        self.rotate_by(&accounts, from, to, at_start)
    }

    fn rotate_by(
        &self,
        accounts: &Accounts,
        from: &[u8; 32],
        to: &[u8; 32],
        at_start: bool,
    ) -> Result<(), StoreError> {
        accounts.accept_rotation(from, to, None, None);
        assert!(self.core.rotation_written(accounts, from), "written");
        let moved = self.core.rotate_committed(accounts, from, at_start)?;
        assert!(moved, "it waits");
        Ok(())
    }

    fn accounts_with(&self, from: &[u8; 32], to: &[u8; 32]) -> Arc<Accounts> {
        let db = crate::account_store::failing::Failing::new(self.db.clone());
        let (core, fail) = (self.core.clone(), self.fail.clone());
        db.before_commit(move |tx| {
            let moves = |p: &TxPart| matches!(p, TxPart::RotateRows { .. });
            tx.parts.iter().any(moves) && {
                core.rotated.at("commit");
                fail.beside("rotate").is_err()
            }
        });
        let accounts = Accounts::for_test(Arc::new(db));
        let named = self.core.directory.as_ref().unwrap().account_by_key(to);
        if let Ok(Some((m, access))) = named {
            if accounts.key_of(&m.login).is_none() {
                accounts.put(account_parts(&m.login, access, Some(*from)));
            }
        }
        accounts
    }
}

pub(super) fn server_with(policy: MessagingPolicy, accounts: &[(&str, AccessBits)]) -> Server {
    server_notifying(policy, accounts, None)
}

fn server_notifying(
    policy: MessagingPolicy,
    accounts: &[(&str, AccessBits)],
    gateway: Option<Arc<dyn crate::NotificationGateway>>,
) -> Server {
    let dir = Directory(
        accounts
            .iter()
            .map(|(l, a)| (Mailbox::login(*l), *a))
            .collect(),
    );
    server_of(dir, policy, InboxPolicy::default(), gateway)
}

pub(super) fn server_of(
    dir: impl AccountDirectory + 'static,
    policy: MessagingPolicy,
    inbox_policy: InboxPolicy,
    gateway: Option<Arc<dyn crate::NotificationGateway>>,
) -> Server {
    let db = Arc::new(MemoryDb::new());
    let (rel, inbox) = (db.relationships.clone(), db.inbox.clone());
    let fail = Arc::new(crate::relationships::failing::Failing::new(rel.clone()));
    let mut core = Core::new()
        .with_inbox(inbox.clone(), Arc::new(dir), inbox_policy)
        .with_relationships(fail.clone())
        .with_messaging(policy)
        .with_record_cache(Arc::new(
            crate::identity_records::MemoryRecordCache::default(),
        ));
    if let Some(gateway) = gateway {
        core = core.with_notifications(gateway);
    }
    Server {
        core: Arc::new(core),
        rel,
        fail,
        inbox,
        db,
    }
}

pub(super) fn policy() -> MessagingPolicy {
    MessagingPolicy {
        enabled: true,
        presence_debounce: Duration::ZERO,
        ..MessagingPolicy::default()
    }
}

pub(super) fn server(logins: &[&str]) -> Server {
    let accounts: Vec<(&str, AccessBits)> = logins.iter().map(|l| (*l, messaging_bits())).collect();
    server_with(policy(), &accounts)
}

pub(super) fn attach_as(core: &Core, login: &str, access: AccessBits, addr: &str) -> (Uid, Events) {
    attach_on(
        core,
        login,
        access,
        addr,
        crate::Transport::default(),
        false,
    )
}

fn attach_on(
    core: &Core,
    login: &str,
    access: AccessBits,
    addr: &str,
    transport: crate::Transport,
    classic: bool,
) -> (Uid, Events) {
    let (uid, rx) = unannounced(core, login, access, addr, transport, classic);
    core.announce(uid);
    (uid, rx)
}

fn unannounced(
    core: &Core,
    login: &str,
    access: AccessBits,
    addr: &str,
    transport: crate::Transport,
    classic: bool,
) -> (Uid, Events) {
    core.attach(AttachInfo {
        account: None,
        nick: login.to_string(),
        icon: 1,
        admin: false,
        access,
        login: login.to_string(),
        addr: Some(addr.parse().unwrap()),
        can_detach: true,
        transport,
        has_inbox: true,
        attach_news: false,
        set_avatar: false,
        moderate: false,
        can_spam: false,
        manage_rooms: false,
        set_subject: false,
        is_person: true,
        reads_on_delivery: classic,
        identity: None,
        system: false,
    })
    .unwrap()
}

/// A session taking part that has read its roster, so it is told.
pub(super) fn messenger(core: &Core, login: &str) -> (Uid, Events) {
    let (uid, mut rx) = attach_as(core, login, messaging_bits(), "10.0.0.1");
    core.friends_roster(uid).unwrap();
    drain(&mut rx);
    (uid, rx)
}

pub(super) fn friends(s: &Server, a: Uid, a_rx: &mut Events, b: Uid, b_rx: &mut Events) {
    let login = |uid| s.core.roster.lock().unwrap().users[&uid].login.clone();
    assert_eq!(
        s.core.friend_add(a, &login(b), None),
        Ok(RosterState::PendingOut)
    );
    assert_eq!(
        s.core.friend_respond(b, &login(a), true),
        Ok(RosterState::Accepted)
    );
    drain(a_rx);
    drain(b_rx);
}

fn entries(evs: &[Event]) -> Vec<(String, RosterState)> {
    evs.iter()
        .filter_map(|e| match e {
            Event::FriendEntry(e) => Some((e.login.clone(), e.state)),
            _ => None,
        })
        .collect()
}

fn presences(evs: &[Event]) -> Vec<(String, Presence)> {
    evs.iter()
        .filter_map(|e| match e {
            Event::Presence { login, state, .. } => Some((login.clone(), *state)),
            _ => None,
        })
        .collect()
}

fn requests(evs: &[Event]) -> Vec<String> {
    evs.iter()
        .filter_map(|e| match e {
            Event::FriendRequest { login, .. } => Some(login.clone()),
            _ => None,
        })
        .collect()
}

pub(super) fn state_of(core: &Core, uid: Uid, login: &str) -> Option<(RosterState, Presence)> {
    core.friends_roster(uid)
        .unwrap()
        .into_iter()
        .find(|e| e.login == login)
        .map(|e| (e.state, e.presence))
}

#[test]
fn a_request_accepted_makes_friends_and_tells_both() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");

    assert_eq!(
        s.core.friend_add(a, "bob", Some("hi".into())),
        Ok(RosterState::PendingOut)
    );
    assert_eq!(
        entries(&drain(&mut ra)),
        [("bob".into(), RosterState::PendingOut)]
    );
    assert_eq!(requests(&drain(&mut rb)), ["alice"]);
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::PendingIn, Presence::Offline))
    );
    assert_eq!(
        s.core.friend_add(a, "bob", None),
        Err(MessagingError::RequestPending)
    );

    assert_eq!(
        s.core.friend_respond(b, "alice", true),
        Ok(RosterState::Accepted)
    );
    assert_eq!(
        entries(&drain(&mut ra)),
        [("bob".into(), RosterState::Accepted)]
    );
    assert_eq!(
        entries(&drain(&mut rb)),
        [("alice".into(), RosterState::Accepted)]
    );
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::Accepted, Presence::Online)),
        "a friend's presence comes with the entry"
    );
    assert_eq!(
        s.core.friend_add(b, "alice", None),
        Err(MessagingError::AlreadyFriends)
    );
}

#[test]
fn crossing_requests_accept_each_other_only_from_a_session_that_understands() {
    for (held, understands) in [(false, true), (true, true), (false, false), (true, false)] {
        let case = format!("held: {held}, understands: {understands}");
        let s = server(&["alice", "bob"]);
        let (a, _ra) = if understands {
            taker(&s.core, "alice")
        } else {
            messenger(&s.core, "alice")
        };
        let (b, mut rb) = messenger(&s.core, "bob");
        if held {
            s.rel
                .hold(
                    &Mailbox::login("alice"),
                    &Requester::Account(Mailbox::login("bob")),
                    s.core.clock.wall() + Duration::from_secs(3600),
                )
                .unwrap();
        }
        assert_eq!(
            s.core.friend_add(b, "alice", None),
            Ok(RosterState::PendingOut),
            "{case}"
        );
        drain(&mut rb);
        if understands {
            assert_eq!(
                s.core.friend_add(a, "bob", None),
                Ok(RosterState::Accepted),
                "{case}: the same friendship asked for twice"
            );
            assert_eq!(
                entries(&drain(&mut rb)),
                [("alice".into(), RosterState::Accepted)],
                "{case}"
            );
        } else {
            assert_eq!(
                s.core.friend_add(a, "bob", None),
                Err(MessagingError::RequestPending),
                "{case}: as the extension answers it, shown or not"
            );
            assert!(drain(&mut rb).is_empty(), "{case}");
        }
    }
}

#[test]
fn ending_a_request_or_a_friendship_tells_both_and_holds_where_it_should() {
    // How it ends, and whether alice is held from asking bob again.
    type End = fn(&Core, Uid, Uid) -> Result<(), MessagingError>;
    let cases: [(&str, bool, End, bool); 4] = [
        (
            "a declined request",
            false,
            |c, _, b| c.friend_respond(b, "alice", false).map(|_| ()),
            true,
        ),
        (
            "a request rejected by removal",
            false,
            |c, _, b| c.friend_remove(b, "alice"),
            true,
        ),
        (
            "a withdrawn request",
            false,
            |c, a, _| c.friend_remove(a, "bob"),
            false,
        ),
        (
            "a removed friend",
            true,
            |c, _, b| c.friend_remove(b, "alice"),
            true,
        ),
    ];
    for (case, accepted, end, held) in cases {
        let s = server(&["alice", "bob"]);
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        if accepted {
            friends(&s, a, &mut ra, b, &mut rb);
        } else {
            s.core.friend_add(a, "bob", None).unwrap();
            drain(&mut ra);
            drain(&mut rb);
        }
        end(&s.core, a, b).unwrap();
        assert_eq!(
            entries(&drain(&mut ra)),
            [("bob".into(), RosterState::Removed)],
            "{case}"
        );
        assert_eq!(
            entries(&drain(&mut rb)),
            [("alice".into(), RosterState::Removed)],
            "{case}"
        );
        assert_eq!(state_of(&s.core, a, "bob"), None, "{case}");

        // Asking again is answered as asking always is; a held request
        // reaches nobody.
        assert_eq!(
            s.core.friend_add(a, "bob", None),
            Ok(RosterState::PendingOut),
            "{case}"
        );
        assert_eq!(
            requests(&drain(&mut rb)).is_empty(),
            held,
            "{case}: shown to bob again"
        );
        assert_eq!(
            state_of(&s.core, b, "alice").is_none(),
            held,
            "{case}: listed as pending in"
        );
    }
}

#[test]
fn a_block_ends_the_friendship_and_reads_to_the_blocked_as_no_account() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.friend_alias(b, "alice", Some("al")).unwrap();
    drain(&mut rb);

    s.core.inbox_block(b, "alice", true).unwrap();
    assert_eq!(
        entries(&drain(&mut ra)),
        [("bob".into(), RosterState::Removed)],
        "the blocked hears only that the row is gone"
    );
    match &drain(&mut rb)[..] {
        [Event::FriendEntry(e)] => {
            assert_eq!(e.state, RosterState::Blocked);
            assert_eq!(e.alias.as_deref(), Some("al"), "a block keeps the alias");
        }
        other => panic!("expected bob's blocked row, got {other:?}"),
    }
    for refused in [
        s.core.friend_add(a, "bob", None).map(|_| ()),
        s.core.find_user(a, "bob").map(|_| ()),
        s.core.messaging_user_info(a, "bob").map(|_| ()),
    ] {
        assert_eq!(refused, Err(MessagingError::AccountNotFound));
    }
    assert_eq!(
        s.core.friend_add(b, "alice", None),
        Err(MessagingError::Blocked),
        "the blocker is told of its own block"
    );

    s.core.inbox_block(b, "alice", false).unwrap();
    assert_eq!(
        entries(&drain(&mut rb)),
        [("alice".into(), RosterState::Removed)]
    );
    assert!(
        drain(&mut ra).is_empty(),
        "an unblock tells the other nothing"
    );
    assert_eq!(
        s.rel
            .relationship(
                &Mailbox::login("bob"),
                &Mailbox::login("alice"),
                s.core.clock.wall()
            )
            .unwrap(),
        None,
        "nor keeps the alias"
    );
}

#[test]
fn a_block_tells_the_blocked_only_of_a_row_it_could_see() {
    // What bob had with alice before he blocked her, and whether she
    // hears her row about him is gone.
    type Before = fn(&Server, Uid, &mut Events, Uid, &mut Events);
    let cases: [(&str, Before, bool); 4] = [
        ("nothing", |_, _, _, _, _| {}, false),
        (
            "a friendship",
            |s, a, ra, b, rb| friends(s, a, ra, b, rb),
            true,
        ),
        (
            "bob's request, shown to her",
            |s, _, _, b, _| {
                s.core.friend_add(b, "alice", None).unwrap();
            },
            true,
        ),
        (
            "her own request",
            |s, a, _, _, _| {
                s.core.friend_add(a, "bob", None).unwrap();
            },
            false,
        ),
    ];
    for (case, before, told) in cases {
        let s = server(&["alice", "bob"]);
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        before(&s, a, &mut ra, b, &mut rb);
        drain(&mut ra);
        s.core.inbox_block(b, "alice", true).unwrap();
        let heard = entries(&drain(&mut ra));
        let want: Vec<(String, RosterState)> = told
            .then(|| ("bob".into(), RosterState::Removed))
            .into_iter()
            .collect();
        assert_eq!(heard, want, "{case}");
        assert_eq!(
            state_of(&s.core, b, "alice"),
            Some((RosterState::Blocked, Presence::Offline)),
            "{case}"
        );
        assert_eq!(state_of(&s.core, a, "bob"), None, "{case}: nothing left");
        s.core.inbox_block(b, "alice", false).unwrap();
        assert_eq!(state_of(&s.core, b, "alice"), None, "{case}");
    }
}

#[test]
fn a_blocker_reads_as_no_account_to_every_act_that_names_it() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.inbox_block(b, "alice", true).unwrap();
    for (act, got) in [
        ("respond", s.core.friend_respond(a, "bob", true).map(|_| ())),
        ("remove", s.core.friend_remove(a, "bob")),
        ("alias", s.core.friend_alias(a, "bob", Some("b"))),
    ] {
        assert_eq!(got, Err(MessagingError::AccountNotFound), "{act}");
    }
}

#[test]
fn an_alias_is_a_friends_alone() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    messenger(&s.core, "bob");
    assert_eq!(
        s.core.friend_alias(a, "bob", Some("b")),
        Err(MessagingError::NotFriends)
    );
    assert!(entries(&drain(&mut ra)).is_empty());
}

#[test]
fn presence_is_the_most_available_session_and_invisible_hides_them_all() {
    let s = server(&["alice", "bob"]);
    let (a1, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a1, &mut ra, b, &mut rb);
    let (a2, _ra2) = messenger(&s.core, "alice");
    assert!(presences(&drain(&mut rb)).is_empty(), "still just online");

    // Each step, and what bob is told of alice after it.
    let steps: [(Uid, Presence, Option<Presence>); 6] = [
        (a1, Presence::Away, None),
        (a2, Presence::Away, Some(Presence::Away)),
        (a2, Presence::Busy, Some(Presence::Busy)),
        (a1, Presence::Invisible, Some(Presence::Offline)),
        (a1, Presence::Away, Some(Presence::Busy)),
        (a2, Presence::Online, Some(Presence::Online)),
    ];
    for (i, (uid, state, told)) in steps.into_iter().enumerate() {
        s.core
            .set_presence(
                uid,
                PresenceUpdate {
                    state: Some(state),
                    ..Default::default()
                },
            )
            .unwrap();
        let want: Vec<(String, Presence)> = told.map(|p| ("alice".into(), p)).into_iter().collect();
        assert_eq!(presences(&drain(&mut rb)), want, "step {i}: {state:?}");
    }

    s.core.end_session(a2);
    assert_eq!(
        presences(&drain(&mut rb)),
        [("alice".into(), Presence::Away)]
    );
    s.core.end_session(a1);
    assert_eq!(
        presences(&drain(&mut rb)),
        [("alice".into(), Presence::Offline)]
    );
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::Accepted, Presence::Offline))
    );
}

#[test]
fn signing_on_is_told_to_friends_and_to_nobody_else() {
    let s = server(&["alice", "bob", "carol"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let (_c, mut rc) = messenger(&s.core, "carol");
    // A friend's session that never asked anything of the family.
    let (_b2, mut rb2) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.2");

    s.core.end_session(a);
    attach_as(&s.core, "alice", messaging_bits(), "10.0.0.1");
    assert_eq!(
        presences(&drain(&mut rb)),
        [
            ("alice".into(), Presence::Offline),
            ("alice".into(), Presence::Online)
        ]
    );
    for rx in [&mut rc, &mut rb2] {
        assert!(presences(&drain(rx)).is_empty());
    }
}

#[test]
fn a_burst_of_changes_is_told_once_with_where_it_ended() {
    let s = server_with(
        MessagingPolicy {
            presence_debounce: Duration::from_secs(5),
            ..policy()
        },
        &[("alice", messaging_bits()), ("bob", messaging_bits())],
    );
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let later = Instant::now() + Duration::from_secs(60);
    s.core.presence_flush(later);
    drain(&mut rb);

    for state in [
        Presence::Away,
        Presence::Busy,
        Presence::Away,
        Presence::Busy,
    ] {
        s.core
            .set_presence(
                a,
                PresenceUpdate {
                    state: Some(state),
                    status_text: Some(Some(format!("{state:?}"))),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    assert!(presences(&drain(&mut rb)).is_empty(), "held back");
    assert_eq!(s.core.presence_flush(later), None, "and nothing more owed");
    match &drain(&mut rb)[..] {
        [Event::Presence {
            state, status_text, ..
        }] => {
            assert_eq!(*state, Presence::Busy);
            assert_eq!(status_text.as_deref(), Some("Busy"));
        }
        other => panic!("expected one presence, got {other:?}"),
    }
}

#[test]
fn a_stranger_finds_the_account_and_nothing_of_where_it_is() {
    let s = server(&["alice", "bob", "carol"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    let (c, _rc) = messenger(&s.core, "carol");
    friends(&s, a, &mut ra, b, &mut rb);
    s.rel
        .update_account(
            &Mailbox::login("alice"),
            &AccountUpdate {
                profile: Some(Profile {
                    nickname: Some("Alice A.".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();

    let stranger = s.core.messaging_user_info(c, "alice").unwrap();
    assert_eq!(
        (stranger.name.as_str(), stranger.presence, stranger.profile),
        ("Alice A.", None, None)
    );
    let friend = s.core.messaging_user_info(b, "alice").unwrap();
    assert_eq!(friend.presence, Some((Presence::Online, None)));
    assert!(friend.profile.is_some());
    assert!(s.core.find_user(b, "alice").unwrap().profile.is_none());
    assert!(s
        .core
        .messaging_user_info(a, "alice")
        .unwrap()
        .profile
        .is_some());
    assert_eq!(
        s.core.find_user(c, "nobody").map(|_| ()),
        Err(MessagingError::AccountNotFound)
    );
}

#[test]
fn who_takes_part() {
    let without = AccessBits::empty().with(bit::SEND_MSGS);
    let s = server_with(
        policy(),
        &[
            ("alice", messaging_bits()),
            ("plain", without),
            ("admin", messaging_bits()),
            ("guest", messaging_bits()),
        ],
    );
    let (a, _ra) = messenger(&s.core, "alice");
    for login in ["plain", "admin", "guest", "nobody"] {
        assert_eq!(
            s.core.friend_add(a, login, None),
            Err(MessagingError::AccountNotFound),
            "{login}"
        );
    }
    for (login, access) in [("plain", without), ("admin", messaging_bits())] {
        let (uid, _rx) = attach_as(&s.core, login, access, "10.0.0.3");
        assert_eq!(
            s.core.friends_roster(uid),
            Err(MessagingError::NotEnabled),
            "{login}"
        );
    }
    let off = server_with(
        MessagingPolicy::default(),
        &[("alice", messaging_bits()), ("bob", messaging_bits())],
    );
    let (a, _ra) = attach_as(&off.core, "alice", messaging_bits(), "10.0.0.1");
    assert_eq!(
        off.core.friends_roster(a),
        Err(MessagingError::NotEnabled),
        "off unless turned on"
    );
}

#[test]
fn friend_requests_are_bounded_by_what_was_sent() {
    let p = MessagingPolicy {
        max_friend_requests: 1,
        requests_per_day: 2,
        max_roster: 3,
        ..policy()
    };
    let logins = ["alice", "bob", "carol", "dave", "erin"];
    let accounts: Vec<(&str, AccessBits)> = logins.iter().map(|l| (*l, messaging_bits())).collect();
    let s = server_with(p, &accounts);
    let (a, _ra) = messenger(&s.core, "alice");
    let (b, _rb) = messenger(&s.core, "bob");
    let (c, mut rc) = messenger(&s.core, "carol");
    let (d, _rd) = messenger(&s.core, "dave");

    // Carol's box takes one; bob's is dropped, answered the same.
    s.core.friend_add(a, "carol", None).unwrap();
    drain(&mut rc);
    assert_eq!(
        s.core.friend_add(b, "carol", None),
        Ok(RosterState::PendingOut)
    );
    assert!(
        requests(&drain(&mut rc)).is_empty(),
        "dropped, not delivered"
    );
    assert_eq!(state_of(&s.core, c, "bob"), None);

    // Carol and dave are alice's two recipients for the day.
    s.core.friend_add(a, "dave", None).unwrap();
    assert_eq!(
        s.core.friend_add(a, "erin", None),
        Err(MessagingError::RateLimited)
    );

    let now = std::time::SystemTime::now();
    // A waiting request takes no place in the recipient's roster, so
    // accepting it at the cap is refused and leaves it waiting.
    s.core.friend_add(d, "bob", None).unwrap();
    s.core.friend_add(d, "carol", None).unwrap();
    (s.rel
        .approve(&Mailbox::login("dave"), &Mailbox::login("erin"), now))
    .unwrap();
    assert_eq!(
        s.core.friend_respond(d, "alice", true),
        Err(MessagingError::RosterFull)
    );
    assert_eq!(
        state_of(&s.core, d, "alice"),
        Some((RosterState::PendingIn, Presence::Offline))
    );
}

#[test]
fn an_unanswered_request_lapses_without_a_word() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, _rb) = messenger(&s.core, "bob");
    s.core.friend_add(a, "bob", None).unwrap();
    drain(&mut ra);
    s.core
        .clock
        .advance(policy().request_retention + Duration::from_secs(1));
    assert_eq!(
        s.core.friend_respond(b, "alice", true),
        Err(MessagingError::NotFriends)
    );
    assert_eq!(state_of(&s.core, a, "bob"), None);
    assert!(drain(&mut ra).is_empty());
}

/// What an account's deletion purges of `of`.
fn deleted(core: &Core, of: &Mailbox) {
    core.purge_relationships(&core.friend_writes(), of).unwrap();
    core.inbox_purge(of);
}

#[test]
fn a_purged_account_is_gone_from_its_friends_rosters() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(a);
    drain(&mut rb);
    deleted(&s.core, &Mailbox::login("alice"));
    assert_eq!(
        entries(&drain(&mut rb)),
        [("alice".into(), RosterState::Removed)]
    );
    assert_eq!(state_of(&s.core, b, "alice"), None);
}

#[test]
fn a_claim_that_folds_a_block_beside_a_friendship_ends_it() {
    let s = server(&["alice", "bob"]);
    let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
    let alice_fp = Mailbox::identified("alice", [7u8; 32]);
    let now = s.core.clock.wall();
    // Alice befriended bob as a login, and her identity had blocked him:
    // linking makes the two one row.
    s.rel.befriend(&alice, &bob, now).unwrap();
    s.rel.set_blocked(&alice_fp, &bob, true, now).unwrap();
    let (b, mut rb) = messenger(&s.core, "bob");

    s.core.claim_on(&s.db, "alice", &[7u8; 32]);
    assert_eq!(
        entries(&drain(&mut rb)),
        [("alice".into(), RosterState::Removed)]
    );
    assert_eq!(state_of(&s.core, b, "alice"), None);
    let row = s.rel.relationship(&alice_fp, &bob, now).unwrap().unwrap();
    assert!(row.blocked_at.is_some() && row.friendship.is_none());
}

#[test]
fn a_claim_settles_a_fold_in_a_row_that_names_it_alone() {
    // Told as a block is: a request alice was never shown goes unsaid,
    // and an upgrade she had waiting for bob is said.
    for (upgrade, delivered, told) in [
        (false, true, vec![("bob".into(), RosterState::Removed)]),
        (false, false, vec![]),
        (true, false, vec![("bob".into(), RosterState::Removed)]),
    ] {
        let alice_fp = Mailbox::identified("alice", [7u8; 32]);
        let dir = Directory(vec![
            (alice_fp.clone(), messaging_bits()),
            (Mailbox::login("bob"), messaging_bits()),
        ]);
        let s = server_of(dir, policy(), InboxPolicy::default(), None);
        let bob = Mailbox::login("bob");
        let now = s.core.clock.wall();
        // Bob blocked alice's identity, and he asked her login or her
        // login had an upgrade waiting for him: linking folds the login's
        // rows into the identity's.
        s.rel.set_blocked(&bob, &alice_fp, true, now).unwrap();
        let asked = PendingOut {
            sent_at: now,
            lapses_at: now + Duration::from_secs(3600),
            delivered,
            note: None,
            offer: None,
            upgrade,
        };
        let alice = Mailbox::login("alice");
        let (from, to) = if upgrade {
            (&alice, &bob)
        } else {
            (&bob, &alice)
        };
        s.rel.set_pending_out(from, to, Some(&asked)).unwrap();
        let (a, mut ra) = attach_identified(&s.core, "alice", [7u8; 32]);
        s.core.friends_roster(a).unwrap();
        drain(&mut ra);
        let (_b, mut rb) = messenger(&s.core, "bob");

        s.core.claim_on(&s.db, "alice", &[7u8; 32]);
        let row = s.rel.relationship(&bob, &alice_fp, now).unwrap().unwrap();
        assert!(row.blocked_at.is_some(), "the block");
        assert_eq!(row.pending_out, None, "the request beside it");
        let hers = s.rel.relationship(&alice_fp, &bob, now).unwrap();
        assert_eq!(hers.and_then(|r| r.pending_out), None, "and hers");
        assert_eq!(s.rel.owed().unwrap(), [], "the settling");
        assert_eq!(
            entries(&drain(&mut ra)),
            told,
            "upgrade: {upgrade}, delivered: {delivered}"
        );
        let blocker: Vec<_> = entries(&drain(&mut rb))
            .into_iter()
            .map(|(l, _)| l)
            .collect();
        assert_eq!(blocker, ["alice"], "the blocker told either way");
    }
}

#[test]
fn a_claim_restamps_what_was_sent_on_a_friendship_it_merged() {
    let s = server(&["alice", "bob"]);
    let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
    let alice_fp = Mailbox::identified("alice", [7u8; 32]);
    let now = s.core.clock.wall();
    let lost = s.rel.befriend(&alice, &bob, now).unwrap();
    let kept = s.rel.befriend(&alice_fp, &bob, now).unwrap();
    s.inbox
        .push(
            &NewMessage {
                sender_proved: None,
                recipient: bob.clone(),
                sender: Some(alice.clone()),
                sender_nick: "alice".into(),
                body: "on the old one".into(),
                sent_at: now,
                guid: None,
                kind: MessageKind::Message,
                media: None,
                signed: None,
                friendship: Some(SentOn::Relation(lost)),
                sender_address: None,
                re: None,
                emoji: None,
            },
            10,
        )
        .unwrap();
    s.core.claim_on(&s.db, "alice", &[7u8; 32]);
    assert_eq!(s.inbox.all()[0].friendship, Some(SentOn::Relation(kept)));
}

// --- Instant messages --------------------------------------------------

fn ims(evs: &[Event]) -> Vec<(String, bool)> {
    evs.iter()
        .filter_map(|e| match e {
            Event::Im(im) => Some((im.text.clone(), im.queued)),
            _ => None,
        })
        .collect()
}

fn msgs(evs: &[Event]) -> Vec<String> {
    evs.iter()
        .filter_map(|e| match e {
            Event::Msg { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

fn receipts(evs: &[Event]) -> Vec<(String, bool)> {
    evs.iter()
        .filter_map(|e| match e {
            Event::Receipt { login, read, .. } => Some((login.clone(), *read)),
            _ => None,
        })
        .collect()
}

/// A session whose wire speaks the friend family from login on.
fn family(core: &Core, login: &str) -> (Uid, Events) {
    let (uid, mut rx) = attach_on(
        core,
        login,
        messaging_bits(),
        "10.0.0.1",
        crate::Transport {
            messaging: true,
            ..Default::default()
        },
        false,
    );
    drain(&mut rx);
    (uid, rx)
}

#[test]
fn a_send_by_login_from_a_session_without_an_inbox_is_refused() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&a)
        .unwrap()
        .has_inbox = false;
    assert_eq!(
        s.core.im_send_login(a, "bob", "hi".into(), None, None, &[]),
        Err(MessagingError::NotEnabled)
    );
    assert!(s.inbox.all().is_empty());
}

/// Whichever frontend sends it, as an ng `msg` is.
#[test]
fn a_send_by_login_answers_only_its_own_conversation() {
    use crate::reply::Reply;
    let s = server(&["alice", "bob", "carol"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let guid = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000001").unwrap();
    let im = |login: &str| Reply::im(login.into(), guid.clone()).unwrap();
    let send =
        |re: &Reply| (s.core).im_send_login(a, "bob", "yes".into(), None, Some(re.clone()), &[]);
    for (re, kept) in [
        (im("alice"), true),
        (im("BOB"), true),
        (Reply::Pm([3; 16]), true),
        (im("carol"), false),
        (Reply::Line { room: 0, id: 1 }, false),
        (Reply::Ephemeral { chat: 0, id: 1 }, false),
    ] {
        let sent = send(&re);
        let heard: Vec<_> = (drain(&mut rb).into_iter())
            .filter_map(|e| match e {
                Event::Im(im) => Some(im.re),
                _ => None,
            })
            .collect();
        if kept {
            assert!(sent.is_ok(), "{re:?}: {sent:?}");
            assert_eq!(heard, [Some(re)]);
        } else {
            assert_eq!(sent, Err(MessagingError::ReplyScope), "{re:?}");
            assert!(heard.is_empty(), "{re:?}: {heard:?}");
        }
    }
}

#[test]
fn an_im_is_handed_to_a_friend_and_again_until_it_is_acknowledged() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);

    let sent = s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
    assert!(sent.delivered, "a messenger session took it");
    assert_eq!(ims(&drain(&mut rb)), [("hi".into(), false)]);
    assert!(
        s.inbox.all()[0].delivered_at.is_none(),
        "delivered is the acknowledgment's to say"
    );
    s.core.friends_roster(b).unwrap();
    assert_eq!(
        ims(&drain(&mut rb)),
        [("hi".into(), true)],
        "handed over again at the next roster read"
    );

    s.core.im_ack(b, "alice", &sent.guid, false).unwrap();
    assert_eq!(receipts(&drain(&mut ra)), [("bob".into(), false)]);
    assert!(s.inbox.all()[0].delivered_at.is_some());
    s.core.friends_roster(b).unwrap();
    assert!(ims(&drain(&mut rb)).is_empty());
}

#[test]
fn an_im_written_as_the_recipients_roster_read_runs_is_handed_over_live() {
    let rel = Arc::new(MemoryRelationships::new());
    let store = Arc::new(crate::chat::inbox_tests::RacyStore::over(
        MemoryStore::gated(rel.clone()),
    ));
    let dir = Directory(
        ["alice", "bob"]
            .iter()
            .map(|l| (Mailbox::login(*l), messaging_bits()))
            .collect(),
    );
    let core = Arc::new(
        Core::new()
            .with_inbox(store.clone(), Arc::new(dir), InboxPolicy::default())
            .with_relationships(rel)
            .with_messaging(policy()),
    );
    let (a, mut ra) = messenger(&core, "alice");
    let (b, mut rb) = messenger(&core, "bob");
    core.friend_add(a, "bob", None).unwrap();
    core.friend_respond(b, "alice", true).unwrap();
    drain(&mut ra);
    drain(&mut rb);

    // Bob's client reads its roster once its login reply is out, which is
    // when it can be sent to. Given the chance, that read runs between the
    // write and the sender's own hand-over.
    let weak = Arc::downgrade(&core);
    let roster_read: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::default();
    let slot = roster_read.clone();
    *store.during_push.lock().unwrap() = Some(Box::new(move || {
        let (done, ran) = std::sync::mpsc::channel();
        let core = weak.upgrade().expect("core outlives the store call");
        *slot.lock().unwrap() = Some(std::thread::spawn(move || {
            core.friends_roster(b).unwrap();
            let _ = done.send(());
        }));
        let _ = ran.recv_timeout(Duration::from_millis(200));
    }));

    let sent = core
        .im_send(a, "bob", "right here".into(), None, None)
        .unwrap();
    let read = roster_read.lock().unwrap().take().expect("pushed");
    read.join().unwrap();
    assert!(sent.delivered, "bob was attached the whole time");
    assert_eq!(
        ims(&drain(&mut rb)).first(),
        Some(&("right here".into(), false)),
        "and was handed it as it was sent"
    );
}

#[test]
fn an_im_is_refused_to_anyone_but_a_friend() {
    let p = MessagingPolicy {
        max_message_bytes: 8,
        ..policy()
    };
    let accounts: Vec<(&str, AccessBits)> = ["alice", "bob", "carol"]
        .iter()
        .map(|l| (*l, messaging_bits()))
        .collect();
    let s = server_with(p, &accounts);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    let (c, _rc) = messenger(&s.core, "carol");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.inbox_block(c, "alice", true).unwrap();
    for (case, to, text, want) in [
        ("a stranger", "carol", "hi", MessagingError::NotFriends),
        ("a blocker", "carol", "hi", MessagingError::AccountNotFound),
        (
            "too long",
            "bob",
            "nine byte",
            MessagingError::MessageTooLong,
        ),
    ] {
        let from = if case == "a stranger" { b } else { a };
        assert_eq!(
            s.core.im_send(from, to, text.into(), None, None),
            Err(want),
            "{case}"
        );
    }
    assert!(s.inbox.all().is_empty(), "nothing stored");
}

#[test]
fn a_family_session_waits_for_its_roster_read_and_any_other_is_handed_a_message() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    let sent = s
        .core
        .im_send(a, "bob", "later".into(), None, None)
        .unwrap();
    assert!(!sent.delivered, "queued for a login with nobody there");

    let (b, mut rb) = family(&s.core, "bob");
    assert_eq!(s.core.flush_inbox(b), 0, "not at the login flush");
    assert!(drain(&mut rb).is_empty());
    s.core.friends_roster(b).unwrap();
    assert_eq!(ims(&drain(&mut rb)), [("later".into(), true)]);
    s.core.end_session(b);
    s.core
        .im_send(a, "bob", "for a plain one".into(), None, None)
        .unwrap();

    let (b, mut rb) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.2");
    s.core.flush_inbox(b);
    assert_eq!(
        msgs(&drain(&mut rb)),
        ["for a plain one"],
        "a session that speaks no friend family reads it as a private message"
    );
    assert!(s.inbox.all()[1].delivered_at.is_some());
    let (_b2, mut rb2) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.3");
    s.core.im_send(a, "bob", "live".into(), None, None).unwrap();
    assert_eq!(msgs(&drain(&mut rb)), ["live"]);
    assert_eq!(msgs(&drain(&mut rb2)), ["live"], "and every other one");
}

/// Handed over as mail, out of the inbox or live past the sender's
/// quota, an instant message names its guid, so a client that is not
/// handed instant messages can still react to it as one.
#[test]
fn an_instant_message_handed_over_as_mail_names_its_guid() {
    let quota = InboxPolicy {
        max_sent_per_day: 1,
        ..InboxPolicy::default()
    };
    let dir = Directory(
        ["alice", "bob"]
            .iter()
            .map(|l| (Mailbox::login(*l), messaging_bits()))
            .collect(),
    );
    let s = server_of(dir, policy(), quota, None);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    let (_plain, mut rp) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.2");
    for (case, n, stored) in [("stored", 1, true), ("past the quota", 2, false)] {
        let guid = MessageGuid::parse(&format!("5f5e1000-1234-4abc-89ab-00000000002{n}")).unwrap();
        s.core
            .im_send(a, "bob", case.into(), Some(guid.clone()), None)
            .unwrap();
        let mail: Vec<_> = drain(&mut rp)
            .into_iter()
            .filter_map(|e| match e {
                Event::Msg { im, reference, .. } => Some((im, reference.is_some())),
                _ => None,
            })
            .collect();
        assert_eq!(mail, [(Some(guid), stored)], "{case}");
    }
}

#[test]
fn what_was_queued_on_a_friendship_is_held_once_it_ends() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    s.core
        .im_send(a, "bob", "before".into(), None, None)
        .unwrap();
    s.core.friend_remove(a, "bob").unwrap();
    // Made again, it is another friendship.
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.friends_roster(b).unwrap();
    assert!(ims(&drain(&mut rb)).is_empty());
    assert_eq!(
        s.core.inbox_counts(b).unwrap().total,
        0,
        "nor listed or counted"
    );
}

#[test]
fn a_read_waits_for_a_sender_that_was_not_there() {
    for gone in ["ended", "detached", "resumed"] {
        let s = server(&["alice", "bob"]);
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        friends(&s, a, &mut ra, b, &mut rb);
        let sent = s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
        s.core.im_typing(b, "alice", true).unwrap();
        let last_seq = std::iter::from_fn(|| ra.try_recv().ok())
            .last()
            .map_or(0, |se| se.seq);
        if gone == "ended" {
            s.core.end_session(a);
        } else {
            s.core.connection_lost(a, 4);
        }
        s.core.im_ack(b, "alice", &sent.guid, true).unwrap();
        s.core.im_ack(b, "alice", &sent.guid, true).unwrap();
        assert!(s.inbox.all()[0].read_at.is_some());

        let (a, mut ra, replayed) = if gone == "resumed" {
            let crate::Resume::Replayed(rx, replay) = s.core.resume(a, last_seq) else {
                panic!("{gone}: resume should replay");
            };
            (a, rx, replay.into_iter().map(|se| se.event).collect())
        } else {
            let (a, ra) = family(&s.core, "alice");
            (a, ra, Vec::new())
        };
        s.core.friends_roster(a).unwrap();
        let mut heard = receipts(&replayed);
        heard.extend(receipts(&drain(&mut ra)));
        assert_eq!(
            heard,
            [("bob".into(), true)],
            "{gone}: kept once, however often it was read"
        );
        s.core.friends_roster(a).unwrap();
        assert!(receipts(&drain(&mut ra)).is_empty(), "{gone}: once");
    }
}

#[test]
fn a_read_after_a_period_clients_delivery_is_still_told() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    let (_p, _rp) = classic(&s.core, "bob", messaging_bits());
    let sent = s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
    assert!(
        s.inbox.all()[0].read_at.is_some(),
        "a period client's delivery is its read"
    );
    let (b, _rb) = messenger(&s.core, "bob");
    s.core.im_ack(b, "alice", &sent.guid, true).unwrap();
    assert_eq!(receipts(&drain(&mut ra)), [("bob".into(), true)]);
}

#[test]
fn a_signed_id_and_the_daily_quota_hold_an_im_as_they_hold_mail() {
    let key = |n: u8| [n; 32];
    let dir = Directory(
        [("alice", 1), ("bob", 2), ("carol", 3), ("dave", 4)]
            .iter()
            .map(|(l, n)| (Mailbox::identified(*l, key(*n)), messaging_bits()))
            .collect(),
    );
    let quota = InboxPolicy {
        max_sent_per_day: 3,
        ..InboxPolicy::default()
    };
    let s = server_of(dir, policy(), quota, None);
    let (a, mut ra) = attach_identified(&s.core, "alice", key(1));
    let (b, mut rb) = attach_identified(&s.core, "bob", key(2));
    let (c, mut rc) = attach_identified(&s.core, "carol", key(3));
    friends(&s, a, &mut ra, b, &mut rb);
    friends(&s, a, &mut ra, c, &mut rc);
    let signed = |to: u8, says: u8| {
        Some(crate::chat::SignedMsg {
            signature: crate::history::Signature {
                form: vec![says],
                content: [says; 32],
            },
            to: key(to),
        })
    };
    let (g1, g2, g4) = (
        MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000011").unwrap(),
        MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000012").unwrap(),
        MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000014").unwrap(),
    );
    // A signed request to a stranger, who deletes it.
    let (d, _rd) = attach_identified(&s.core, "dave", key(4));
    for uid in [a, d] {
        s.core
            .set_presence(
                uid,
                PresenceUpdate {
                    takes_requests: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    assert_eq!(
        s.core.msg_login_signed(
            a,
            s.core.session_serial(a).unwrap(),
            "dave",
            "hello?".into(),
            Some(g4.clone()),
            None,
            signed(4, 4),
            None,
            &[]
        ),
        Ok(crate::MsgOutcome::Requested)
    );
    s.core
        .request_answer(d, "alice", RequestAction::Delete)
        .unwrap();
    let im = |to: &str, text: &str, guid: &MessageGuid, signed| {
        s.core
            .im_send(a, to, text.into(), Some(guid.clone()), signed)
            .map(|_| ())
    };
    for (case, to, guid, signed, want) in [
        (
            "a request's id, whatever became of it",
            "bob",
            &g4,
            signed(2, 4),
            Err(MessagingError::Equivocation),
        ),
        ("signed", "bob", &g1, signed(2, 1), Ok(())),
        (
            "other words",
            "bob",
            &g1,
            signed(2, 9),
            Err(MessagingError::Equivocation),
        ),
        (
            "another recipient",
            "carol",
            &g1,
            signed(3, 1),
            Err(MessagingError::Equivocation),
        ),
        ("the day's last", "bob", &g2, None, Ok(())),
        ("a retry past it", "bob", &g2, None, Ok(())),
        (
            "past the quota, to a friend there",
            "bob",
            &MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000013").unwrap(),
            None,
            Ok(()),
        ),
    ] {
        assert_eq!(im(to, case, guid, signed), want, "{case}");
    }
    assert_eq!(
        s.inbox.all().len(),
        2,
        "nothing refused, or past the quota, was stored"
    );
    assert!(
        drain(&mut rb)
            .iter()
            .any(|e| matches!(e, Event::Im(im) if im.cursor.is_none() && !im.queued)),
        "handed over live, with no row"
    );
    // A plain session beside the messenger is kept nothing to be handed
    // later, so it hears it now, as mail.
    let (beside, mut rbeside) = attach_identified(&s.core, "bob", key(2));
    assert_eq!(
        im(
            "bob",
            "to both kinds",
            &MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000017").unwrap(),
            None
        ),
        Ok(())
    );
    assert_eq!(ims(&drain(&mut rb)), [("to both kinds".into(), false)]);
    assert_eq!(msgs(&drain(&mut rbeside)), ["to both kinds"]);
    s.core.end_session(beside);
    s.core.end_session(b);
    // With no messenger there, as a private message to every session.
    let plain: Vec<(Uid, Events)> = (0..2)
        .map(|_| attach_identified(&s.core, "bob", key(2)))
        .collect();
    assert_eq!(
        im(
            "bob",
            "to the plain ones",
            &MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000016").unwrap(),
            None
        ),
        Ok(())
    );
    for (uid, mut rx) in plain {
        assert_eq!(msgs(&drain(&mut rx)), ["to the plain ones"]);
        s.core.end_session(uid);
    }
    assert_eq!(
        im(
            "bob",
            "with nobody there",
            &MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000015").unwrap(),
            None
        ),
        Err(MessagingError::RateLimited)
    );
}

#[test]
fn typing_and_receipts_reach_friends_alone() {
    let s = server(&["alice", "bob", "carol"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    let (c, mut rc) = messenger(&s.core, "carol");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.im_typing(a, "bob", true).unwrap();
    s.core.im_typing(c, "bob", true).unwrap();
    let typing: Vec<String> = drain(&mut rb)
        .iter()
        .filter_map(|e| match e {
            Event::Typing { login, .. } => Some(login.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(typing, ["alice"]);

    // A message alice sent bob before carol could ask for anything.
    let sent = s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
    s.core.im_ack(c, "alice", &sent.guid, true).unwrap();
    assert!(receipts(&drain(&mut ra)).is_empty());
    assert!(drain(&mut rc).is_empty());
}

#[test]
fn a_message_by_login_to_a_friend_is_an_instant_message() {
    let without = AccessBits::empty().with(bit::SEND_MSGS);
    let s = server_with(
        policy(),
        &[
            ("alice", messaging_bits()),
            ("bob", messaging_bits()),
            ("carol", without),
        ],
    );
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    let (_c, mut rc) = attach_as(&s.core, "carol", without, "10.0.0.3");
    friends(&s, a, &mut ra, b, &mut rb);
    let (plain, _rp) = attach_as(&s.core, "alice", messaging_bits(), "10.0.0.2");

    assert!(matches!(
        s.core
            .msg_login(plain, "bob", "by login".into(), None, None),
        Ok(crate::MsgOutcome::Im { queued: false, .. })
    ));
    assert_eq!(ims(&drain(&mut rb)), [("by login".into(), false)]);
    s.core
        .msg_login(plain, "carol", "outside messaging".into(), None, None)
        .unwrap();
    assert_eq!(
        msgs(&drain(&mut rc)),
        ["outside messaging"],
        "an account outside messaging is sent a private message as before"
    );

    // A guid that already named a private message names that message.
    let g = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000031").unwrap();
    let (bob_plain, _rbp) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.4");
    let pm = s
        .core
        .msg(plain, bob_plain, "as mail".into(), Some(g.clone()), None);
    assert!(matches!(pm, Ok(crate::MsgOutcome::Delivered(Some(_)))));
    assert_eq!(
        s.core
            .msg_login(plain, "bob", "as mail".into(), Some(g), None),
        pm
    );

    // And one that waited is handed over by its retry.
    s.core.end_session(b);
    s.core.end_session(bob_plain);
    let g = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000032").unwrap();
    let long = "x".repeat(policy().max_message_bytes + 1);
    let Ok(crate::MsgOutcome::Queued(r)) =
        s.core.msg_login(plain, "bob", long, Some(g.clone()), None)
    else {
        panic!("too long for an instant message, it waits as mail");
    };
    let (bp, mut rbp) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.4");
    assert_eq!(
        s.core
            .msg_login(plain, "bob", "again".into(), Some(g.clone()), None),
        Ok(crate::MsgOutcome::Delivered(Some(r)))
    );
    let handed = drain(&mut rbp);
    assert_eq!(msgs(&handed).len(), 1);

    // Read and pruned to its stub, it is still a private message.
    let cursor = handed.iter().find_map(|e| match e {
        Event::Msg { cursor, .. } => *cursor,
        _ => None,
    });
    s.core.inbox_mark_read(bp, cursor.unwrap()).unwrap();
    s.core
        .clock
        .advance(InboxPolicy::default().retain_read + Duration::from_secs(1));
    assert!(s.core.prune_inbox() > 0);
    assert_eq!(
        s.core
            .msg_login(plain, "bob", "again".into(), Some(g), None),
        Ok(crate::MsgOutcome::Delivered(Some(r)))
    );
}

#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<String>>);

impl crate::NotificationGateway for Recorder {
    fn notify(&self, n: &crate::Notification<'_>) {
        if let crate::Notification::Message(m) = n {
            self.0.lock().unwrap().push(m.text.to_string());
        }
    }
}

#[test]
fn an_im_pushes_unless_its_recipient_is_there_or_busy() {
    let gw = Arc::new(Recorder::default());
    let accounts = [("alice", messaging_bits()), ("bob", messaging_bits())];
    let s = server_notifying(policy(), &accounts, Some(gw.clone()));
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);

    s.core
        .im_send(a, "bob", "attentive".into(), None, None)
        .unwrap();
    s.core.connection_lost(b, 4);
    s.core
        .im_send(a, "bob", "detached".into(), None, None)
        .unwrap();
    let (b, _rb) = family(&s.core, "bob");
    s.core.connection_lost(b, 4);
    for (state, text) in [(Presence::Invisible, "invisible"), (Presence::Busy, "busy")] {
        s.core.resume(b, 0);
        s.core
            .set_presence(
                b,
                PresenceUpdate {
                    state: Some(state),
                    ..Default::default()
                },
            )
            .unwrap();
        s.core.connection_lost(b, 4);
        s.core.im_send(a, "bob", text.into(), None, None).unwrap();
    }
    assert_eq!(*gw.0.lock().unwrap(), ["detached", "invisible"]);
}

// --- Message requests and approvals ------------------------------------

/// A messenger session that has opted in to requests, so its account
/// takes them and it is shown them.
fn taker(core: &Core, login: &str) -> (Uid, Events) {
    let (uid, mut rx) = messenger(core, login);
    core.set_presence(
        uid,
        PresenceUpdate {
            takes_requests: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    drain(&mut rx);
    (uid, rx)
}

/// A period client's session: it can never list requests.
fn classic(core: &Core, login: &str, access: AccessBits) -> (Uid, Events) {
    let (uid, mut rx) = attach_on(
        core,
        login,
        access,
        "10.0.0.9",
        crate::Transport::default(),
        true,
    );
    drain(&mut rx);
    (uid, rx)
}

fn waiting(core: &Core, uid: Uid) -> Vec<(String, Vec<String>)> {
    core.requests_list(uid)
        .unwrap()
        .requests
        .into_iter()
        .map(|g| {
            (
                g.from.login,
                g.messages.into_iter().map(|m| m.body).collect(),
            )
        })
        .collect()
}

fn changed(evs: &[Event]) -> Vec<usize> {
    evs.iter()
        .filter_map(|e| match e {
            Event::RequestsChanged { count } => Some(*count),
            _ => None,
        })
        .collect()
}

fn send(
    core: &Core,
    uid: Uid,
    to: &str,
    text: &str,
) -> Result<crate::MsgOutcome, crate::ChatError> {
    core.msg_login(uid, to, text.into(), None, None)
}

#[test]
fn a_message_to_a_stranger_is_a_request_answered_alike_however_it_ends() {
    let p = MessagingPolicy {
        max_requests: 1,
        ..policy()
    };
    let accounts: Vec<(&str, AccessBits)> = ["alice", "bob", "carol"]
        .iter()
        .map(|l| (*l, messaging_bits()))
        .collect();
    let s = server_with(p, &accounts);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    let (c, _rc) = taker(&s.core, "carol");

    assert_eq!(
        send(&s.core, a, "bob", "hello?"),
        Ok(crate::MsgOutcome::Requested)
    );
    let to_bob = drain(&mut rb);
    assert_eq!(changed(&to_bob), [1]);
    assert!(
        ims(&to_bob).is_empty() && msgs(&to_bob).is_empty(),
        "a request is not delivered"
    );
    assert_eq!(
        waiting(&s.core, b),
        [("alice".into(), vec!["hello?".into()])]
    );

    // Past bob's box, carol's is dropped and answered the same.
    assert_eq!(
        send(&s.core, c, "bob", "me too"),
        Ok(crate::MsgOutcome::Requested)
    );
    assert_eq!(s.core.requests_list(b).unwrap().dropped, 1);

    // Deleted, alice is held: answered the same, stored nowhere.
    s.core
        .request_answer(b, "alice", RequestAction::Delete)
        .unwrap();
    assert_eq!(
        send(&s.core, a, "bob", "again"),
        Ok(crate::MsgOutcome::Requested)
    );
    assert!(waiting(&s.core, b).is_empty());
    assert_eq!(
        s.core.request_answer(b, "alice", RequestAction::Approve),
        Err(MessagingError::NoSuchRequest)
    );
}

#[test]
fn who_may_ask_and_who_is_answered_otherwise() {
    use crate::{ChatError, MsgOutcome};
    let without = AccessBits::empty().with(bit::SEND_MSGS);
    type Setup = fn(&Server) -> Uid;
    let cases: [(&str, Setup, Result<MsgOutcome, ChatError>); 10] = [
        (
            "both opted in",
            |s| taker(&s.core, "alice").0,
            Ok(MsgOutcome::Requested),
        ),
        (
            "a sender that only listed, which is understanding",
            |s| {
                let (alice, _) = messenger(&s.core, "alice");
                s.core.requests_list(alice).unwrap();
                alice
            },
            Ok(MsgOutcome::Requested),
        ),
        (
            "a sender that never understood",
            |s| messenger(&s.core, "alice").0,
            Err(ChatError::NotFriends),
        ),
        (
            "a classic sender, without the bit",
            |s| classic(&s.core, "plain", AccessBits::empty().with(bit::SEND_MSGS)).0,
            Ok(MsgOutcome::Requested),
        ),
        (
            "an ng sender without the bit",
            |s| {
                attach_as(
                    &s.core,
                    "plain",
                    AccessBits::empty().with(bit::SEND_MSGS),
                    "10.0.0.4",
                )
                .0
            },
            Err(ChatError::NotFriends),
        ),
        (
            "a guest",
            |s| guest_at(&s.core, "10.0.1.1").0,
            Ok(MsgOutcome::Requested),
        ),
        (
            "a guest, to a recipient that turned requests off",
            |s| {
                let (bob, _) = taker(&s.core, "bob");
                s.core
                    .set_presence(
                        bob,
                        PresenceUpdate {
                            takes_requests: Some(false),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                guest_at(&s.core, "10.0.1.1").0
            },
            Err(ChatError::NotFriends),
        ),
        (
            "a recipient that turned requests off",
            |s| {
                let (bob, _) = taker(&s.core, "bob");
                s.core
                    .set_presence(
                        bob,
                        PresenceUpdate {
                            takes_requests: Some(false),
                            ..Default::default()
                        },
                    )
                    .unwrap();
                taker(&s.core, "alice").0
            },
            Err(ChatError::NotFriends),
        ),
        (
            "a recipient that blocked the sender",
            |s| {
                let (bob, _) = taker(&s.core, "bob");
                s.core.inbox_block(bob, "alice", true).unwrap();
                taker(&s.core, "alice").0
            },
            Err(ChatError::NoSuchUser),
        ),
        (
            "a sender that blocked the recipient",
            |s| {
                let (alice, _) = taker(&s.core, "alice");
                s.core.inbox_block(alice, "bob", true).unwrap();
                alice
            },
            Err(ChatError::NotFriends),
        ),
    ];
    for (case, setup, want) in cases {
        let s = server_with(
            policy(),
            &[
                ("alice", messaging_bits()),
                ("bob", messaging_bits()),
                ("plain", without),
            ],
        );
        // Bob takes requests unless a case says otherwise.
        let (bob, _rb) = taker(&s.core, "bob");
        let from = setup(&s);
        assert_eq!(send(&s.core, from, "bob", "hi"), want, "{case}");
        let stored = !waiting(&s.core, bob).is_empty();
        assert_eq!(stored, want.is_ok(), "{case}");
    }

    // A recipient none of whose sessions has opted in takes none, though
    // it lists them.
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = messenger(&s.core, "bob");
    s.core.requests_list(b).unwrap();
    assert_eq!(send(&s.core, a, "bob", "hi"), Err(ChatError::NotFriends));
}

#[test]
fn requests_are_bounded_by_what_was_sent_and_a_retry_is_not_counted() {
    use crate::{ChatError, MsgOutcome};
    let p = MessagingPolicy {
        request_messages: 2,
        requests_per_day: 1,
        ..policy()
    };
    let accounts: Vec<(&str, AccessBits)> = ["alice", "bob", "carol"]
        .iter()
        .map(|l| (*l, messaging_bits()))
        .collect();
    let s = server_with(p, &accounts);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    taker(&s.core, "carol");
    let g = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000001").unwrap();
    for text in ["one", "two"] {
        let guid = (text == "two").then(|| g.clone());
        assert_eq!(
            s.core.msg_login(a, "bob", text.into(), guid, None),
            Ok(MsgOutcome::Requested)
        );
    }
    assert_eq!(
        s.core.msg_login(a, "bob", "two".into(), Some(g), None),
        Ok(MsgOutcome::Requested),
        "a retry is answered as its original was"
    );
    assert_eq!(
        send(&s.core, a, "bob", "three"),
        Err(ChatError::RequestFull)
    );
    assert_eq!(
        waiting(&s.core, b),
        [("alice".into(), vec!["one".into(), "two".into()])]
    );
    assert_eq!(
        send(&s.core, a, "carol", "hi"),
        Err(ChatError::SendQuota),
        "past the day's recipients"
    );
}

#[test]
fn an_approved_conversation_shows_less_than_a_friendship() {
    use crate::MsgOutcome;
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    // Bob's other session shows no requests, so it is shown none of this.
    let (_b2, mut rb2) = messenger(&s.core, "bob");
    send(&s.core, a, "bob", "may I?").unwrap();
    drain(&mut rb);

    s.core
        .request_answer(b, "alice", RequestAction::Approve)
        .unwrap();
    let to_bob = drain(&mut rb);
    assert_eq!(ims(&to_bob), [("may I?".into(), true)]);
    assert!(matches!(&to_bob[..], [.., Event::Im(im)] if im.approval));
    assert_eq!(changed(&to_bob), [0]);
    assert_eq!(
        s.core.requests_list(b).unwrap().approvals,
        [Mailbox::login("alice")]
    );

    // Every send is answered as queued, both ways.
    assert!(matches!(
        send(&s.core, a, "bob", "thanks"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    assert_eq!(ims(&drain(&mut rb)), [("thanks".into(), false)]);
    assert!(matches!(
        send(&s.core, b, "alice", "sure"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    let sure = drain(&mut ra)
        .into_iter()
        .find_map(|e| match e {
            Event::Im(im) => Some(im.guid),
            _ => None,
        })
        .expect("bob's reply");
    assert!(ims(&drain(&mut rb2)).is_empty());

    // A delivery receipt says when someone is around; a read is an act.
    s.core.im_ack(a, "bob", &sure, false).unwrap();
    assert!(receipts(&drain(&mut rb)).is_empty());
    s.core.im_ack(a, "bob", &sure, true).unwrap();
    assert_eq!(receipts(&drain(&mut rb)), [("alice".into(), true)]);
    s.core.im_typing(a, "bob", true).unwrap();
    assert!(drain(&mut rb).is_empty(), "nor typing");

    // Ended, it holds alice, and what she sends is a request again.
    s.core
        .request_answer(b, "alice", RequestAction::End)
        .unwrap();
    assert_eq!(send(&s.core, a, "bob", "hm"), Ok(MsgOutcome::Requested));
    assert!(waiting(&s.core, b).is_empty());
}

#[test]
fn writing_back_approves_and_a_friendship_takes_what_waited() {
    use crate::MsgOutcome;
    let s = server(&["alice", "bob", "carol"]);
    let (a, mut ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    let (c, _rc) = taker(&s.core, "carol");
    send(&s.core, a, "bob", "hi bob").unwrap();
    drain(&mut rb);
    assert!(matches!(
        send(&s.core, b, "alice", "hi alice"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    assert_eq!(ims(&drain(&mut rb)), [("hi bob".into(), true)]);
    assert_eq!(ims(&drain(&mut ra)), [("hi alice".into(), false)]);

    // A request answered with a friendship is delivered when the sender
    // accepts it.
    send(&s.core, c, "bob", "hello from carol").unwrap();
    s.core.friend_add(b, "carol", None).unwrap();
    drain(&mut rb);
    assert_eq!(
        waiting(&s.core, b),
        [("carol".into(), vec!["hello from carol".into()])]
    );
    s.core.friend_respond(c, "bob", true).unwrap();
    assert_eq!(ims(&drain(&mut rb)), [("hello from carol".into(), true)]);
    assert!(waiting(&s.core, b).is_empty());
}

#[test]
fn clearing_takes_what_came_in_the_span_and_keeps_what_came_before() {
    let s = server(&["alice", "bob", "carol", "dave"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    let (c, _rc) = taker(&s.core, "carol");
    let (d, mut rd) = taker(&s.core, "dave");
    send(&s.core, a, "bob", "before the flood").unwrap();
    s.core.clock.advance(Duration::from_secs(60));
    // A second back, since what is stored is kept to the second.
    let flood = s.core.clock.wall() - Duration::from_secs(1);
    send(&s.core, c, "bob", "flood").unwrap();
    s.core.friend_add(d, "bob", None).unwrap();
    drain(&mut rb);
    drain(&mut rd);

    assert_eq!(
        s.core.requests_clear(b, Some(flood), None),
        Ok(Cleared {
            declined: 1,
            deleted: 1
        })
    );
    let to_bob = drain(&mut rb);
    assert_eq!(changed(&to_bob), [1], "told once");
    assert_eq!(entries(&to_bob), [("dave".into(), RosterState::Removed)]);
    assert_eq!(
        entries(&drain(&mut rd)),
        [("bob".into(), RosterState::Removed)]
    );
    assert_eq!(
        waiting(&s.core, b),
        [("alice".into(), vec!["before the flood".into()])]
    );
    // Each sender is held.
    send(&s.core, c, "bob", "again").unwrap();
    assert_eq!(waiting(&s.core, b).len(), 1);
}

#[test]
fn a_block_deletes_the_requests_it_meets() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    send(&s.core, a, "bob", "hi").unwrap();
    s.core.inbox_block(b, "alice", true).unwrap();
    s.core.inbox_block(b, "alice", false).unwrap();
    assert!(waiting(&s.core, b).is_empty());
}

#[test]
fn a_classic_party_is_sent_an_approval_as_private_messages() {
    // Live to whatever of the party is attached, or at the flush of a
    // session that speaks the friend family but does not understand
    // requests.
    for case in [
        "classic",
        "classic beside family",
        "attached family",
        "later family",
    ] {
        let s = server_with(
            policy(),
            &[
                ("plain", AccessBits::empty().with(bit::SEND_MSGS)),
                ("bob", messaging_bits()),
            ],
        );
        let (p, mut rp) = classic(&s.core, "plain", AccessBits::empty().with(bit::SEND_MSGS));
        let (b, _rb) = taker(&s.core, "bob");
        send(&s.core, p, "bob", "from a period client").unwrap();
        if case != "classic" && case != "classic beside family" {
            s.core.end_session(p);
        }
        let mut family_rx = (case.ends_with("family") && case != "later family")
            .then(|| family(&s.core, "plain").1);
        // Every such session, not the first.
        let mut second_rx = (case == "attached family").then(|| family(&s.core, "plain").1);
        assert!(matches!(
            send(&s.core, b, "plain", "welcome"),
            Ok(crate::MsgOutcome::Im { queued: true, .. })
        ));
        let mut heard = drain(&mut rp);
        if let Some(rx) = family_rx.as_mut() {
            heard.extend(drain(rx));
        }
        if let Some(rx) = second_rx.as_mut() {
            assert_eq!(msgs(&drain(rx)), ["welcome"], "{case}: the second session");
        }
        if case == "later family" {
            let (f, mut rf) = family(&s.core, "plain");
            s.core.flush_inbox(f);
            heard.extend(drain(&mut rf));
        }
        assert_eq!(msgs(&heard), ["welcome"], "{case}");
    }
}

// --- Blocks, flushes and presence races ----------------------------------

fn attach_identified(core: &Core, login: &str, fp: [u8; 32]) -> (Uid, Events) {
    attach_identified_on(core, login, fp, crate::Transport::default())
}

fn attach_identified_on(
    core: &Core,
    login: &str,
    fp: [u8; 32],
    transport: crate::Transport,
) -> (Uid, Events) {
    let (uid, rx) = core
        .attach(AttachInfo {
            account: None,
            nick: login.to_string(),
            icon: 1,
            admin: false,
            access: messaging_bits(),
            login: login.to_string(),
            addr: Some("10.0.0.7".parse().unwrap()),
            can_detach: true,
            transport,
            has_inbox: true,
            attach_news: false,
            set_avatar: false,
            moderate: false,
            can_spam: false,
            manage_rooms: false,
            set_subject: false,
            is_person: true,
            reads_on_delivery: false,
            identity: Some(fp),
            system: false,
        })
        .unwrap();
    core.announce(uid);
    (uid, rx)
}

#[test]
fn a_blocker_reads_as_no_account_whatever_is_sent_by_login() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    s.core.inbox_block(b, "alice", true).unwrap();
    let long = "x".repeat(policy().max_message_bytes + 1);
    for (case, text, media) in [
        ("text", "hi", None),
        ("an image", "hi", Some([0u8; crate::media::HANDLE_LEN])),
        ("too long", long.as_str(), None),
    ] {
        assert_eq!(
            s.core.msg_login(a, "bob", text.into(), None, media),
            Err(crate::ChatError::NoSuchUser),
            "{case}"
        );
    }
}

#[test]
fn a_retry_under_an_approval_is_answered_queued() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    send(&s.core, a, "bob", "may I?").unwrap();
    s.core
        .request_answer(b, "alice", RequestAction::Approve)
        .unwrap();
    drain(&mut rb);
    let g = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000002").unwrap();
    let send_g = || {
        s.core
            .msg_login(a, "bob", "again".into(), Some(g.clone()), None)
    };
    assert!(matches!(
        send_g(),
        Ok(crate::MsgOutcome::Im { queued: true, .. })
    ));
    s.core.im_ack(b, "alice", &g, true).unwrap();
    assert!(
        matches!(send_g(), Ok(crate::MsgOutcome::Im { queued: true, .. })),
        "a retry of one read is answered as queued too"
    );
}

#[test]
fn a_backlog_the_flush_must_skip_never_starves_private_mail() {
    // Whose session, and what it may not be handed at the login flush.
    for (case, speaks_family, on_approval) in [
        ("a family session's friend messages", true, false),
        ("a plain session's approved messages", false, true),
    ] {
        let s = server(&["alice", "bob"]);
        let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
        let now = s.core.clock.wall();
        let on = if on_approval {
            // Bob's account takes requests, so an approval's traffic
            // waits for a session that understands them.
            let (b, _rb) = taker(&s.core, "bob");
            s.core.end_session(b);
            s.rel.approve(&bob, &alice, now).unwrap()
        } else {
            s.rel.befriend(&alice, &bob, now).unwrap()
        };
        let row = |body: String, n: usize, friendship| NewMessage {
            sender_proved: None,
            recipient: bob.clone(),
            sender: Some(alice.clone()),
            sender_nick: "alice".into(),
            body,
            sent_at: now,
            guid: MessageGuid::parse(&format!("{n:032x}")),
            kind: MessageKind::Message,
            media: None,
            signed: None,
            friendship,
            sender_address: None,
            re: None,
            emoji: None,
        };
        let backlog = InboxPolicy::default().deliver_at_flush + 5;
        for i in 0..backlog {
            s.inbox
                .push(&row(format!("im {i}"), i, Some(SentOn::Relation(on))), 1000)
                .unwrap();
        }
        s.inbox
            .push(&row("private".into(), backlog, None), 1000)
            .unwrap();
        let (b, mut rb) = if speaks_family {
            family(&s.core, "bob")
        } else {
            attach_as(&s.core, "bob", messaging_bits(), "10.0.0.2")
        };
        s.core.flush_inbox(b);
        let evs = drain(&mut rb);
        assert_eq!(msgs(&evs), ["private"], "{case}");
        assert!(
            !evs.iter().any(|e| matches!(e, Event::Notice { .. })),
            "{case}: nothing it may be handed is left"
        );
    }
}

#[test]
fn a_sign_on_racing_the_last_session_out_keeps_its_friends() {
    let s = server(&["alice", "bob"]);
    let (a1, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a1, &mut ra, b, &mut rb);
    // The new session's entry is read while the old one still has it,
    // and joined once the old one's leaving has dropped it.
    let (a2, mut ra2) = s
        .core
        .attach(AttachInfo {
            account: None,
            nick: "alice".into(),
            icon: 1,
            admin: false,
            access: messaging_bits(),
            login: "alice".into(),
            addr: None,
            can_detach: false,
            transport: crate::Transport::default(),
            has_inbox: true,
            attach_news: false,
            set_avatar: false,
            moderate: false,
            can_spam: false,
            manage_rooms: false,
            set_subject: false,
            is_person: true,
            reads_on_delivery: false,
            identity: None,
            system: false,
        })
        .unwrap();
    let mut load = s.core.presence_load(a2).unwrap();
    s.core.end_session(a1);
    s.core.roster.lock().unwrap().presence_join(a2, &mut load);
    s.core.presence_shown(load);
    assert_eq!(
        presences(&drain(&mut rb)),
        [
            ("alice".into(), Presence::Offline),
            ("alice".into(), Presence::Online)
        ]
    );
    s.core.friends_roster(a2).unwrap();
    drain(&mut ra2);
    s.core
        .set_presence(
            b,
            PresenceUpdate {
                state: Some(Presence::Away),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        presences(&drain(&mut ra2)),
        [("bob".into(), Presence::Away)]
    );
}

#[test]
fn signing_on_ends_invisible() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core
        .set_presence(
            a,
            PresenceUpdate {
                state: Some(Presence::Invisible),
                ..Default::default()
            },
        )
        .unwrap();
    drain(&mut rb);
    messenger(&s.core, "alice");
    assert_eq!(
        presences(&drain(&mut rb)),
        [("alice".into(), Presence::Online)]
    );
}

#[test]
fn a_friends_status_text_is_listed_whether_or_not_it_is_there() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core
        .set_presence(
            a,
            PresenceUpdate {
                status_text: Some(Some("at lunch".into())),
                ..Default::default()
            },
        )
        .unwrap();
    s.core.end_session(a);
    let alice = s
        .core
        .friends_roster(b)
        .unwrap()
        .into_iter()
        .find(|e| e.login == "alice")
        .unwrap();
    assert_eq!(
        (alice.presence, alice.status_text.as_deref()),
        (Presence::Offline, Some("at lunch"))
    );
}

#[test]
fn a_friend_requests_note_is_bounded_and_listed_with_it() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = messenger(&s.core, "alice");
    let (b, _rb) = messenger(&s.core, "bob");
    assert_eq!(
        s.core
            .friend_add(a, "bob", Some("x".repeat(policy().max_message_bytes + 1))),
        Err(MessagingError::MessageTooLong)
    );
    s.core.friend_add(a, "bob", Some("hi".into())).unwrap();
    let asking = s
        .core
        .friends_roster(b)
        .unwrap()
        .into_iter()
        .find(|e| e.login == "alice")
        .unwrap();
    assert_eq!(
        (asking.state, asking.note.as_deref()),
        (RosterState::PendingIn, Some("hi"))
    );
}

#[test]
fn a_request_left_alone_lapses_and_frees_its_place() {
    let p = MessagingPolicy {
        max_requests: 1,
        ..policy()
    };
    let accounts: Vec<(&str, AccessBits)> = ["alice", "bob", "carol"]
        .iter()
        .map(|l| (*l, messaging_bits()))
        .collect();
    let s = server_with(p, &accounts);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    let (c, _rc) = taker(&s.core, "carol");
    send(&s.core, a, "bob", "hello?").unwrap();
    s.core.end_session(b);
    s.core
        .clock
        .advance(p.request_retention + Duration::from_secs(1));
    // Bob's opt-in has lapsed, with no session of his opted in: carol is
    // answered as ever, and dropped.
    assert_eq!(
        send(&s.core, c, "bob", "anyone?"),
        Ok(crate::MsgOutcome::Requested)
    );
    // Bob opts in again, so he is not a recipient whose opt-in lapsed.
    let (b, _rb) = taker(&s.core, "bob");
    assert!(waiting(&s.core, b).is_empty(), "lapsed, and dropped");
    send(&s.core, c, "bob", "me?").unwrap();
    assert_eq!(waiting(&s.core, b), [("carol".into(), vec!["me?".into()])]);
}

#[test]
fn a_request_to_a_full_mailbox_is_dropped_and_counted() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    s.core.end_session(b);
    for i in 0..InboxPolicy::default().max_queued {
        s.inbox
            .push(
                &NewMessage {
                    sender_proved: None,
                    recipient: Mailbox::login("bob"),
                    sender: None,
                    sender_nick: "someone".into(),
                    body: format!("{i}"),
                    sent_at: s.core.clock.wall(),
                    guid: None,
                    kind: MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: None,
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                usize::MAX,
            )
            .unwrap();
    }
    assert_eq!(
        send(&s.core, a, "bob", "hi"),
        Ok(crate::MsgOutcome::Requested)
    );
    let (b, _rb) = messenger(&s.core, "bob");
    let listed = s.core.requests_list(b).unwrap();
    assert!(listed.requests.is_empty());
    assert_eq!(listed.dropped, 1);
}

#[test]
fn a_claim_rekeys_its_friends_presence() {
    let s = server(&["alice", "bob"]);
    let fp = [9u8; 32];
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(a);
    s.core.claim_on(&s.db, "alice", &fp);
    let (a, mut ra) = attach_identified(&s.core, "alice", fp);
    s.core.friends_roster(a).unwrap();
    drain(&mut ra);
    s.core
        .set_presence(
            b,
            PresenceUpdate {
                state: Some(Presence::Busy),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(presences(&drain(&mut ra)), [("bob".into(), Presence::Busy)]);
}

#[test]
fn a_rotation_tells_a_friend_with_no_row_naming_the_successor() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let dir = Directory(vec![
        (Mailbox::identified("alice", new), messaging_bits()),
        (Mailbox::login("bob"), messaging_bits()),
    ]);
    let s = server_of(dir, policy(), InboxPolicy::default(), None);
    let bob = Mailbox::login("bob");
    let now = s.core.clock.wall();
    // Bob was shown a request from alice's old key, and her new one had
    // blocked him: the rotation folds the two, and the block ends it.
    s.rel
        .set_pending_out(
            &Mailbox::identified("alice", old),
            &bob,
            Some(&PendingOut {
                sent_at: now,
                lapses_at: now + Duration::from_secs(3600),
                delivered: true,
                note: None,
                offer: None,
                upgrade: false,
            }),
        )
        .unwrap();
    s.rel
        .set_blocked(&Mailbox::identified("alice", new), &bob, true, now)
        .unwrap();
    let (_b, mut rb) = messenger(&s.core, "bob");
    s.rotate(&old, &new).unwrap();
    assert_eq!(
        entries(&drain(&mut rb)),
        [("alice".into(), RosterState::Removed)]
    );
}

/// The same of one made as one commit, which alone moves the link.
#[test]
fn a_committed_rotation_tells_a_friend_the_merge_leaves_nothing_with() {
    let (old, new) = ([7u8; 32], [8u8; 32]);
    let (s, accounts, _) = deleting(Mailbox::identified("bob", old));
    let alice = Mailbox::login("alice");
    let now = s.core.clock.wall();
    let asked = PendingOut {
        sent_at: now,
        lapses_at: now + Duration::from_secs(3600),
        delivered: true,
        note: None,
        offer: None,
        upgrade: false,
    };
    let of = |key| Mailbox::identified("bob", key);
    (s.rel.set_pending_out(&of(old), &alice, Some(&asked))).unwrap();
    s.rel.set_blocked(&of(new), &alice, true, now).unwrap();
    let (_a, mut ra) = messenger(&s.core, "alice");
    assert!(accounts.accept_rotation(&old, &new, None, None));
    assert!(s.core.rotation_written(&accounts, &old));
    assert_eq!(s.core.rotate_committed(&accounts, &old, false), Ok(true));
    assert_eq!(accounts.key_of("bob"), Some(Some(new)));
    assert_eq!(
        entries(&drain(&mut ra)),
        [("bob".into(), RosterState::Removed)]
    );
}

/// A rotation into a key that rotated on before it finishes moves the
/// mail where the relationship store moves the rows: to where that key's
/// went, not to the key it retired.
#[test]
fn a_rotation_into_a_key_rotated_on_moves_everything_where_the_rows_went() {
    let (first, middle, last) = ([4u8; 32], [5u8; 32], [6u8; 32]);
    let s = server(&["alice", "bob"]);
    let bob = Mailbox::login("bob");
    let now = s.core.clock.wall();
    s.rel
        .set_blocked(&Mailbox::identified("alice", first), &bob, true, now)
        .unwrap();
    s.inbox
        .push(
            &NewMessage {
                sender_proved: None,
                recipient: Mailbox::identified("alice", first),
                sender: Some(bob.clone()),
                sender_nick: "bob".into(),
                body: "to the first key".into(),
                sent_at: now,
                guid: None,
                kind: MessageKind::Message,
                media: None,
                signed: None,
                friendship: None,
                sender_address: None,
                re: None,
                emoji: None,
            },
            10,
        )
        .unwrap();
    let accounts = Accounts::for_test(s.db.clone());
    for (from, to) in [(first, middle), (middle, last)] {
        assert!(accounts.accept_rotation(&from, &to, None, None));
        assert!(s.core.rotation_written(&accounts, &from));
    }
    s.rotate(&middle, &last).unwrap();
    s.rotate(&first, &middle).unwrap();
    assert_eq!(s.rel.moved(&first).unwrap(), last);
    let at_last = Mailbox::identified("alice", last);
    assert!(s.rel.is_blocked(&at_last, &bob).unwrap(), "the block");
    assert_eq!(s.inbox.pending_count(&at_last).unwrap(), 1, "the mail");
}

/// A rotation that read where it moves before a rotation of that key on
/// committed moves its mail, rows, owed work and the roster's friend
/// sets all to where the rows went.
#[test]
fn a_rotation_overtaken_by_its_successors_moves_everything_to_one_key() {
    let (first, middle, last) = ([4u8; 32], [5u8; 32], [6u8; 32]);
    let park = Arc::new(Park::default());
    let (s, _b, _rb) = rotating(first, last, &park);
    let (bob, now) = (Mailbox::login("bob"), s.core.clock.wall());
    s.inbox
        .push(
            &NewMessage {
                sender_proved: None,
                recipient: Mailbox::identified("alice", first),
                sender: Some(bob.clone()),
                sender_nick: "bob".into(),
                body: "to the first key".into(),
                sent_at: now,
                guid: None,
                kind: MessageKind::Message,
                media: None,
                signed: None,
                friendship: None,
                sender_address: None,
                re: None,
                emoji: None,
            },
            10,
        )
        .unwrap();
    use crate::relationships::{Cause, Work};
    let owed = Work::DropOffersNaming(first);
    s.rel.owe(&[(owed, Cause::Always)]).unwrap();
    let accounts = s.accounts_with(&first, &last);
    let rotate = |from, to| s.rotate_by(&accounts, from, to, false).unwrap();
    beside(
        || rotate(&first, &middle),
        s.fail.park.arm("moved"),
        || rotate(&middle, &last),
    );
    let at_last = Mailbox::identified("alice", last);
    assert_eq!(s.inbox.pending_count(&at_last).unwrap(), 1, "the mail");
    let row = s.rel.relationship(&bob, &at_last, now).unwrap();
    assert!(row.is_some_and(|r| r.friendship.is_some()), "the row");
    let owed: Vec<_> = (s.rel.owed().unwrap().into_iter())
        .map(|o| (o.work, o.cause))
        .collect();
    let went = (Work::DropOffersNaming(last), Cause::Always);
    assert_eq!(owed, [went], "the owed work");
    let (shown, stored) = friend_sets(&s, &bob);
    assert_eq!(stored, HashSet::from([Key::of(&at_last)]), "stored");
    assert_eq!(shown, stored, "the roster's friend set");
}

/// A directory whose lookups by login can be held, as an act names another.
struct Holding(Directory, Arc<Park>);

impl AccountDirectory for Holding {
    fn inbox_account(&self, login: &str) -> Option<Mailbox> {
        self.1.at("inbox_account");
        self.0.inbox_account(login)
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        self.0.mailbox_access(who)
    }

    fn account_by_key(
        &self,
        fp: &[u8; 32],
    ) -> Result<Option<(Mailbox, AccessBits)>, crate::inbox::StoreError> {
        self.0.account_by_key(fp)
    }
}

/// `act`, run while `held`'s call waits where `parked` holds it, given a
/// moment to finish should it wait on nothing that call holds; then the
/// call is let go and both finish. What `act` answered.
fn beside<T: Send>(
    held: impl FnOnce() + Send,
    parked: Parked,
    act: impl FnOnce() -> T + Send,
) -> T {
    std::thread::scope(|t| {
        let held = t.spawn(held);
        parked.arrived();
        let act = t.spawn(act);
        let until = std::time::Instant::now() + Duration::from_millis(300);
        while !act.is_finished() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        parked.release();
        held.join().unwrap();
        act.join().unwrap()
    })
}

/// `of`'s friends as the roster holds them, beside the store's.
fn friend_sets(s: &Server, of: &Mailbox) -> (HashSet<Key>, HashSet<Key>) {
    let stored = s
        .rel
        .relationships(of, s.core.clock.wall())
        .unwrap()
        .into_iter()
        .filter(|r| r.friendship.is_some() && r.blocked_at.is_none())
        .map(|r| Key::of(&r.other))
        .collect();
    let roster = s.core.roster.lock().unwrap();
    let shown = roster
        .presences
        .by
        .get(&Key::of(of))
        .map(|e| e.friends.clone());
    (shown.unwrap_or_default(), stored)
}

/// A server where Alice's account links `new`, and Bob, her friend
/// under `old`, is on with a roster loaded.
fn rotating(old: [u8; 32], new: [u8; 32], park: &Arc<Park>) -> (Server, Uid, Events) {
    let dir = Directory(vec![
        (Mailbox::identified("alice", new), messaging_bits()),
        (Mailbox::login("bob"), messaging_bits()),
    ]);
    let s = server_of(
        Holding(dir, park.clone()),
        policy(),
        InboxPolicy::default(),
        None,
    );
    let alice = Mailbox::identified("alice", old);
    s.rel
        .befriend(&alice, &Mailbox::login("bob"), s.core.clock.wall())
        .unwrap();
    let (b, rb) = messenger(&s.core, "bob");
    (s, b, rb)
}

#[test]
fn an_unfriend_beside_a_rotation_leaves_the_roster_as_the_store() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let park = Arc::new(Park::default());
    let (s, b, _rb) = rotating(old, new, &park);
    let unfriended = beside(
        || s.rotate(&old, &new).unwrap(),
        s.core.rotated.arm("committed"),
        || s.core.friend_unfriend(b, "alice", None),
    );
    assert_eq!(unfriended, Ok(()));
    let (shown, stored) = friend_sets(&s, &Mailbox::login("bob"));
    assert!(stored.is_empty(), "unfriended: {stored:?}");
    assert_eq!(shown, stored, "no friend in the roster the store lacks");
}

#[test]
fn an_unfriend_beside_a_claim_leaves_the_roster_as_the_store() {
    let fp = [7u8; 32];
    let dir = Directory(vec![
        (Mailbox::identified("alice", fp), messaging_bits()),
        (Mailbox::login("bob"), messaging_bits()),
    ]);
    let s = server_of(dir, policy(), InboxPolicy::default(), None);
    let bob = Mailbox::login("bob");
    // Friends while Alice's account linked no identity.
    s.rel
        .befriend(&Mailbox::login("alice"), &bob, s.core.clock.wall())
        .unwrap();
    let (b, _rb) = messenger(&s.core, "bob");
    let unfriended = beside(
        || {
            s.core.claim_on(&s.db, "alice", &fp);
        },
        s.fail.park.arm("relationships"),
        || s.core.friend_unfriend(b, "alice", None),
    );
    assert_eq!(unfriended, Ok(()));
    let (shown, stored) = friend_sets(&s, &bob);
    assert!(stored.is_empty(), "unfriended: {stored:?}");
    assert_eq!(shown, stored, "no friend in the roster the store lacks");
}

#[test]
fn a_device_of_a_person_being_kicked_acts_no_more() {
    let fp = [7u8; 32];
    let dir = Directory(vec![
        (Mailbox::identified("alice", fp), messaging_bits()),
        (Mailbox::login("bob"), messaging_bits()),
    ]);
    let s = server_of(dir, policy(), InboxPolicy::default(), None);
    s.core.roster.lock().unwrap().persons.on = true;
    let device = |addr: &str| {
        let mut info =
            crate::coalesce::tests::session("alice", Some(fp), Some(fp), Default::default());
        info.access = messaging_bits();
        info.addr = Some(addr.parse().unwrap());
        let (uid, _rx) = s.core.attach(info).unwrap();
        s.core.announce(uid);
        uid
    };
    let (first, second) = (device("192.0.2.1"), device("198.51.100.1"));
    assert_eq!(
        s.core.friend_add(second, "bob", None),
        Ok(RosterState::PendingOut)
    );
    s.core.friend_unfriend(second, "bob", None).unwrap();
    // A kick's first step: the person is ending, its members not yet
    // marked.
    s.core.roster.lock().unwrap().person_ending(first);
    assert_eq!(
        s.core.friend_add(second, "bob", None),
        Err(MessagingError::NotEnabled)
    );
}

#[test]
fn a_sender_on_its_way_out_hands_nothing_over_live() {
    let quota = InboxPolicy {
        max_sent_per_day: 1,
        ..InboxPolicy::default()
    };
    let dir = Directory(
        ["alice", "bob", "carol"]
            .iter()
            .map(|l| (Mailbox::login(*l), messaging_bits()))
            .collect(),
    );
    let s = server_of(dir, policy(), quota, None);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    // A session with no mailbox, which a message reaches live alone.
    let (c, mut rc) = attach_as(&s.core, "carol", messaging_bits(), "10.0.0.3");
    s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&c)
        .unwrap()
        .has_inbox = false;
    s.core
        .im_send(a, "bob", "stored".into(), None, None)
        .unwrap();
    drain(&mut rb);
    drain(&mut rc);
    let kick = || {
        s.core
            .roster
            .lock()
            .unwrap()
            .users
            .get_mut(&a)
            .unwrap()
            .kicked = true
    };
    // Kicked once its friendship is read, past the quota.
    let parked = s.fail.park.arm("relationship");
    let im = std::thread::scope(|t| {
        let im = t.spawn(|| s.core.im_send(a, "bob", "live".into(), None, None));
        parked.arrived();
        kick();
        parked.release();
        im.join().unwrap()
    });
    assert!(im.is_err(), "an instant message past the quota: {im:?}");
    for (case, to) in [("past the quota", b), ("to no mailbox", c)] {
        let sent = s.core.msg(a, to, "live".into(), None, None);
        assert!(sent.is_err(), "a private message {case}: {sent:?}");
    }
    let heard = |rx: &mut Events| {
        drain(rx)
            .into_iter()
            .filter(|e| matches!(e, Event::Msg { .. } | Event::Im(_)))
            .count()
    };
    assert_eq!((heard(&mut rb), heard(&mut rc)), (0, 0), "heard nothing");
}

#[test]
fn an_act_a_rotation_overtakes_writes_nothing_under_the_old_key() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let (alice, bob) = (Mailbox::identified("alice", old), Mailbox::login("bob"));
    // Each held after the last read it makes before writing: a request
    // to Bob, who blocked the old key and whose block the rotation
    // moves; an instant message to a friend; a block; and a private
    // message.
    for act in ["request", "instant message", "block", "private message"] {
        let park = Arc::new(Park::default());
        let (s, b, _rb) = rotating(old, new, &park);
        let now = s.core.clock.wall();
        let (a, mut ra) = attach_identified(&s.core, "alice", old);
        if act == "request" {
            s.rel.unfriend(&alice, &bob).unwrap();
            s.rel.set_blocked(&bob, &alice, true, now).unwrap();
            let takes = AccountUpdate {
                takes_requests: Some(Some(now)),
                ..AccountUpdate::default()
            };
            s.rel.update_account(&bob, &takes).unwrap();
            s.core.requests_list(a).unwrap();
        } else {
            s.core.friends_roster(a).unwrap();
        }
        drain(&mut ra);
        let parked = match act {
            "instant message" => s.fail.park.arm("relationship"),
            "private message" => s.fail.park.arm("is_blocked"),
            _ => park.arm("inbox_account"),
        };
        let done = std::thread::scope(|t| {
            let act = t.spawn(|| match act {
                "request" => s
                    .core
                    .im_send_login(a, "bob", "hi".into(), None, None, &[])
                    .is_ok(),
                "instant message" => s.core.im_send(a, "bob", "hi".into(), None, None).is_ok(),
                "block" => s.core.inbox_block(a, "bob", true).is_ok(),
                _ => s.core.msg(a, b, "hi".into(), None, None).is_ok(),
            });
            parked.arrived();
            s.rotate(&old, &new).unwrap();
            parked.release();
            act.join().unwrap()
        });
        assert!(!done, "{act}: refused");
        assert!(
            s.inbox
                .all()
                .iter()
                .all(|m| m.sender.as_ref().and_then(|m| m.fingerprint) != Some(old)),
            "{act}: no message from the old key"
        );
        assert_eq!(
            s.rel
                .recipients_since(&Requester::Account(alice.clone()), std::time::UNIX_EPOCH)
                .unwrap(),
            0,
            "{act}: no request counted to it"
        );
        assert_eq!(
            s.rel.relationships(&alice, now).unwrap(),
            [],
            "{act}: no row"
        );
    }
}

/// A password login of alice's while her account linked `key`, attached
/// and not yet announced.
fn keyed_by(core: &Core, key: [u8; 32]) -> (Uid, Events) {
    let (uid, rx) = unannounced(
        core,
        "alice",
        messaging_bits(),
        "10.0.0.7",
        crate::Transport::default(),
        false,
    );
    core.roster
        .lock()
        .unwrap()
        .users
        .get_mut(&uid)
        .unwrap()
        .identity = Some(key);
    (uid, rx)
}

#[test]
fn a_session_of_the_old_key_admitted_during_a_rotation_is_ended_too() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let park = Arc::new(Park::default());
    let (s, _b, _rb) = rotating(old, new, &park);
    // Attached while the rotation is under way.
    let parked = s.core.rotated.arm("commit");
    let late = std::thread::scope(|t| {
        let rotation = t.spawn(|| s.rotate(&old, &new).unwrap());
        parked.arrived();
        // Announced once the rotation lets go, as its presence load waits
        // on the hold the commit is under.
        let (late, _rx) = keyed_by(&s.core, old);
        parked.release();
        rotation.join().unwrap();
        s.core.announce(late);
        late
    });
    let r = s.core.roster.lock().unwrap();
    assert!(r.users.get(&late).is_none_or(|u| u.kicked), "ended");
}

#[test]
fn a_login_of_the_old_key_while_a_rotation_waits_is_ended_by_its_commit() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let park = Arc::new(Park::default());
    let (s, _b, _rb) = rotating(old, new, &park);
    let parked = s.core.rotated.arm("committed");
    let writing = s.core.friend_writes();
    std::thread::scope(|t| {
        let rotation = t.spawn(|| s.rotate(&old, &new).unwrap());
        // Let the rotation reach the hold.
        std::thread::sleep(Duration::from_millis(100));
        let (late, _rx) = keyed_by(&s.core, old);
        drop(writing);
        parked.arrived();
        let kicked = s
            .core
            .roster
            .lock()
            .unwrap()
            .users
            .get(&late)
            .map(|u| u.kicked);
        parked.release();
        rotation.join().unwrap();
        assert_eq!(kicked, Some(true), "ended as the rows moved");
    });
}

#[test]
fn a_session_of_the_old_key_is_ended_once_and_takes_no_place_in_presence() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let park = Arc::new(Park::default());
    let (s, _b, _rb) = rotating(old, new, &park);
    let (live, mut rx) = attach_identified(&s.core, "alice", old);
    // Attached, and announced only once the rotation has ended it.
    let (pending, _) = unannounced(
        &s.core,
        "alice",
        messaging_bits(),
        "10.0.0.7",
        crate::Transport::default(),
        false,
    );
    s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&pending)
        .unwrap()
        .identity = Some(old);
    drain(&mut rx);
    s.rotate(&old, &new).unwrap();
    s.core.announce(pending);
    let kicks = drain(&mut rx)
        .iter()
        .filter(|e| matches!(e, Event::Kicked))
        .count();
    assert_eq!(kicks, 1, "{live} told once");
    let r = s.core.roster.lock().unwrap();
    let key = Key::of(&Mailbox::identified("alice", old));
    assert!(
        r.presences
            .by
            .get(&key)
            .is_none_or(|e| !e.uids.contains(&pending)),
        "no place under the old key"
    );
}

#[test]
fn a_session_of_a_rotated_key_writes_nothing_under_it_while_the_rest_moves() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let park = Arc::new(Park::default());
    let (s, _b, _rb) = rotating(old, new, &park);
    // Logged in before the account's link moved.
    let (a, mut ra) = attach_identified(&s.core, "alice", old);
    s.core.friends_roster(a).unwrap();
    drain(&mut ra);
    let asked = beside(
        || s.rotate(&old, &new).unwrap(),
        s.core.rotated.arm("commit"),
        || s.core.friend_add(a, "bob", None),
    );
    assert_eq!(asked, Err(MessagingError::NotEnabled));
    assert_eq!(
        s.rel
            .relationships(&Mailbox::identified("alice", old), s.core.clock.wall())
            .unwrap(),
        [],
        "nothing left under the old key"
    );
}

#[test]
fn an_approvals_backlog_never_starves_a_friends_im() {
    let s = server(&["alice", "bob", "carol"]);
    let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
    let now = s.core.clock.wall();
    // Bob's account takes requests, so an approval's traffic waits for a
    // session that understands them.
    let (b, _rb) = taker(&s.core, "bob");
    s.core.end_session(b);
    let on = s.rel.approve(&bob, &alice, now).unwrap();
    for i in 0..InboxPolicy::default().deliver_at_flush + 5 {
        s.inbox
            .push(
                &NewMessage {
                    sender_proved: None,
                    recipient: bob.clone(),
                    sender: Some(alice.clone()),
                    sender_nick: "alice".into(),
                    body: format!("approved {i}"),
                    sent_at: now,
                    guid: MessageGuid::parse(&format!("{i:032x}")),
                    kind: MessageKind::Message,
                    media: None,
                    signed: None,
                    friendship: Some(SentOn::Relation(on)),
                    sender_address: None,
                    re: None,
                    emoji: None,
                },
                1000,
            )
            .unwrap();
    }
    let (c, mut rc) = messenger(&s.core, "carol");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, c, &mut rc, b, &mut rb);

    s.core.im_send(c, "bob", "live".into(), None, None).unwrap();
    assert_eq!(ims(&drain(&mut rb)), [("live".into(), false)]);
    s.core.friends_roster(b).unwrap();
    assert_eq!(
        ims(&drain(&mut rb)),
        [("live".into(), true)],
        "and again at the roster read"
    );
}

#[test]
fn a_retry_of_a_request_is_answered_as_one_whatever_came_after() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    let g = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000003").unwrap();
    let send_g = || {
        s.core
            .msg_login(a, "bob", "hi".into(), Some(g.clone()), None)
    };
    assert_eq!(send_g(), Ok(crate::MsgOutcome::Requested));
    s.core
        .request_answer(b, "alice", RequestAction::Delete)
        .unwrap();
    friends(&s, b, &mut rb, a, &mut ra);
    assert_eq!(send_g(), Ok(crate::MsgOutcome::Requested));
    assert!(
        ims(&drain(&mut rb)).is_empty(),
        "what was deleted is not sent again"
    );
}

#[test]
fn listing_renews_an_opt_in_and_never_makes_one() {
    let s = server(&["alice", "bob", "carol"]);
    let retention = policy().request_retention;
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    let (c, _rc) = messenger(&s.core, "carol");
    s.core.clock.advance(retention - Duration::from_secs(3600));
    waiting(&s.core, b);
    waiting(&s.core, c);
    s.core.end_session(b);
    s.core.end_session(c);
    s.core.clock.advance(Duration::from_secs(7200));
    send(&s.core, a, "bob", "still taking?").unwrap();
    assert_eq!(
        send(&s.core, a, "carol", "and you?"),
        Err(crate::ChatError::NotFriends),
        "carol never opted in"
    );
    let (b, _rb) = messenger(&s.core, "bob");
    assert_eq!(
        waiting(&s.core, b),
        [("alice".into(), vec!["still taking?".into()])]
    );
}

#[test]
fn an_opt_in_held_by_a_session_still_there_never_lapses() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    s.core
        .clock
        .advance(policy().request_retention + Duration::from_secs(1));
    assert_eq!(
        send(&s.core, a, "bob", "still there?"),
        Ok(crate::MsgOutcome::Requested)
    );
    assert_eq!(
        waiting(&s.core, b),
        [("alice".into(), vec!["still there?".into()])]
    );
}

#[test]
fn an_opt_out_switches_the_account_off_and_the_session_still_understands() {
    use crate::MsgOutcome;
    let s = server(&["alice", "bob", "carol", "dave"]);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, mut rb) = taker(&s.core, "bob");
    let (_c, _rc) = taker(&s.core, "carol");
    let (d, mut rd) = taker(&s.core, "dave");
    send(&s.core, d, "bob", "may I?").unwrap();
    s.core
        .request_answer(b, "dave", RequestAction::Approve)
        .unwrap();
    s.core
        .set_presence(
            b,
            PresenceUpdate {
                takes_requests: Some(false),
                ..Default::default()
            },
        )
        .unwrap();
    drain(&mut rb);
    assert_eq!(
        send(&s.core, a, "bob", "hi"),
        Err(crate::ChatError::NotFriends),
        "the account takes no new requests"
    );
    assert_eq!(
        send(&s.core, b, "carol", "hello"),
        Ok(MsgOutcome::Requested),
        "but its session still writes to a stranger"
    );
    assert!(matches!(
        send(&s.core, d, "bob", "thanks"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    assert_eq!(
        ims(&drain(&mut rb)),
        [("thanks".into(), false)],
        "and is still handed what comes under an approval it gave"
    );
    assert!(matches!(
        send(&s.core, b, "dave", "welcome"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    let welcome = drain(&mut rd)
        .into_iter()
        .find_map(|e| match e {
            Event::Im(im) => Some(im.guid),
            _ => None,
        })
        .expect("bob's message");
    s.core.im_ack(d, "bob", &welcome, true).unwrap();
    assert_eq!(
        receipts(&drain(&mut rb)),
        [("dave".into(), true)],
        "and told when what it sent under it is read"
    );
}

#[test]
fn a_roster_read_within_the_debounce_never_runs_ahead_of_what_is_told() {
    let s = server_with(
        MessagingPolicy {
            presence_debounce: Duration::from_secs(5),
            ..policy()
        },
        &[("alice", messaging_bits()), ("bob", messaging_bits())],
    );
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let later = Instant::now() + Duration::from_secs(60);
    s.core.end_session(a);
    s.core.presence_flush(later);
    drain(&mut rb);

    // Alice signs on and goes invisible within the debounce.
    let (a, _ra) = messenger(&s.core, "alice");
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::Accepted, Presence::Offline)),
        "not shown before it is told"
    );
    let set = |state| {
        s.core
            .set_presence(
                a,
                PresenceUpdate {
                    state: Some(state),
                    ..Default::default()
                },
            )
            .unwrap()
    };
    set(Presence::Invisible);
    s.core.presence_flush(later);
    assert!(presences(&drain(&mut rb)).is_empty(), "nothing to correct");
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::Accepted, Presence::Offline))
    );

    set(Presence::Online);
    s.core.presence_flush(later + Duration::from_secs(60));
    assert_eq!(
        presences(&drain(&mut rb)),
        [("alice".into(), Presence::Online)]
    );
    assert_eq!(
        state_of(&s.core, b, "alice"),
        Some((RosterState::Accepted, Presence::Online))
    );
}

#[test]
fn a_friends_status_text_is_read_as_it_was_told() {
    let s = server_with(
        MessagingPolicy {
            presence_debounce: Duration::from_secs(5),
            ..policy()
        },
        &[("alice", messaging_bits()), ("bob", messaging_bits())],
    );
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let mut later = Instant::now() + Duration::from_secs(60);
    let mut flush = || {
        s.core.presence_flush(later);
        later += Duration::from_secs(60);
    };
    let say = |state, text: &str| {
        s.core
            .set_presence(
                a,
                PresenceUpdate {
                    state,
                    status_text: Some(Some(text.into())),
                    ..Default::default()
                },
            )
            .unwrap()
    };
    let read = || {
        s.core
            .friends_roster(b)
            .unwrap()
            .into_iter()
            .find(|e| e.login == "alice")
            .map(|e| (e.presence, e.status_text))
            .unwrap()
    };
    say(None, "here");
    flush();
    assert_eq!(read(), (Presence::Online, Some("here".into())));

    say(None, "lunch");
    assert_eq!(
        read(),
        (Presence::Online, Some("here".into())),
        "not before it is told"
    );
    flush();
    assert_eq!(read(), (Presence::Online, Some("lunch".into())));

    say(Some(Presence::Invisible), "hiding");
    flush();
    say(None, "still hiding");
    flush();
    assert_eq!(
        read(),
        (Presence::Offline, Some("lunch".into())),
        "invisible reads as offline, with what it last showed"
    );
}

fn set(core: &Core, uid: Uid, state: Option<Presence>, text: Option<&str>) {
    core.set_presence(
        uid,
        PresenceUpdate {
            state,
            status_text: text.map(|t| Some(t.into())),
            ..Default::default()
        },
    )
    .unwrap();
}

fn alice_as_read(core: &Core, uid: Uid) -> Shown {
    core.friends_roster(uid)
        .unwrap()
        .into_iter()
        .find(|e| e.login == "alice")
        .map(|e| (e.presence, e.status_text))
        .unwrap()
}

#[test]
fn a_text_set_while_invisible_is_not_read_once_the_last_session_leaves() {
    type Read = fn(&Core, Uid, &mut Events) -> Shown;
    let readers: [(&str, Read); 4] = [
        ("the roster", |core, b, _| alice_as_read(core, b)),
        ("Find User", |core, b, _| {
            core.find_user(b, "alice").unwrap().presence.unwrap()
        }),
        ("Get User Info", |core, b, _| {
            core.messaging_user_info(b, "alice")
                .unwrap()
                .presence
                .unwrap()
        }),
        ("an entry told", |core, b, rb| {
            core.friend_alias(b, "alice", Some("al")).unwrap();
            drain(rb)
                .into_iter()
                .find_map(|e| match e {
                    Event::FriendEntry(e) => Some((e.presence, e.status_text)),
                    _ => None,
                })
                .unwrap()
        }),
    ];
    for (case, read) in readers {
        let s = server(&["alice", "bob"]);
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        friends(&s, a, &mut ra, b, &mut rb);
        set(&s.core, a, None, Some("here"));
        set(&s.core, a, Some(Presence::Invisible), Some("secret"));
        assert_eq!(
            s.core.find_user(a, "alice").unwrap().presence,
            Some((Presence::Invisible, Some("secret".into()))),
            "{case}: the account reads what it set"
        );
        s.core.end_session(a);
        drain(&mut rb);
        assert_eq!(
            read(&s.core, b, &mut rb),
            (Presence::Offline, Some("here".into())),
            "{case}"
        );
    }
}

#[test]
fn signing_on_shows_the_text_set_while_invisible() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    set(&s.core, a, Some(Presence::Invisible), Some("secret"));
    s.core.end_session(a);
    drain(&mut rb);

    let (a, _ra) = messenger(&s.core, "alice");
    let told: Vec<Shown> = drain(&mut rb)
        .into_iter()
        .filter_map(|e| match e {
            Event::Presence {
                state, status_text, ..
            } => Some((state, status_text)),
            _ => None,
        })
        .collect();
    assert_eq!(told, [(Presence::Online, Some("secret".into()))]);
    s.core.end_session(a);
    assert_eq!(
        alice_as_read(&s.core, b),
        (Presence::Offline, Some("secret".into())),
        "shown once, and read so after"
    );
}

#[test]
fn a_text_never_told_before_going_invisible_is_not_read_after() {
    let s = server_with(
        MessagingPolicy {
            presence_debounce: Duration::from_secs(5),
            ..policy()
        },
        &[("alice", messaging_bits()), ("bob", messaging_bits())],
    );
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    let mut later = Instant::now() + Duration::from_secs(60);
    let mut flush = || {
        s.core.presence_flush(later);
        later += Duration::from_secs(60);
    };
    set(&s.core, a, None, Some("here"));
    flush();
    // Within the debounce, so friends are never told it.
    set(&s.core, a, None, Some("lunch"));
    set(&s.core, a, Some(Presence::Invisible), None);
    flush();
    s.core.end_session(a);
    flush();
    assert_eq!(
        alice_as_read(&s.core, b),
        (Presence::Offline, Some("here".into()))
    );
}

#[test]
fn a_released_request_counts_once_toward_the_daily_quota() {
    use crate::{ChatError, MsgOutcome};
    let dir = Directory(
        ["alice", "bob"]
            .iter()
            .map(|l| (Mailbox::login(*l), messaging_bits()))
            .collect(),
    );
    let quota = InboxPolicy {
        max_sent_per_day: 2,
        ..InboxPolicy::default()
    };
    let s = server_of(dir, policy(), quota, None);
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    assert_eq!(send(&s.core, a, "bob", "may I?"), Ok(MsgOutcome::Requested));
    s.core
        .request_answer(b, "alice", RequestAction::Approve)
        .unwrap();
    assert!(matches!(
        send(&s.core, a, "bob", "thanks"),
        Ok(MsgOutcome::Im { queued: true, .. })
    ));
    assert_eq!(
        send(&s.core, a, "bob", "and another"),
        Err(ChatError::SendQuota)
    );
}

// --- A guest's requests (§4.1) ------------------------------------------

/// A classic guest session from `addr`.
fn guest_at(core: &Core, addr: &str) -> (Uid, Events) {
    guest_as(core, addr, None)
}

/// [`guest_at`], proving `identity` where given.
/// The shared guest account's session, as a login without a password
/// makes one.
fn guest_info(access: AccessBits, transport: crate::Transport) -> AttachInfo {
    AttachInfo {
        account: None,
        nick: "visitor".into(),
        icon: 1,
        admin: false,
        access,
        login: "guest".into(),
        addr: Some("10.0.9.9".parse().unwrap()),
        can_detach: false,
        transport,
        has_inbox: false,
        attach_news: false,
        set_avatar: false,
        moderate: false,
        can_spam: false,
        manage_rooms: false,
        set_subject: false,
        is_person: false,
        reads_on_delivery: true,
        identity: None,
        system: false,
    }
}

fn guest_as(core: &Core, addr: &str, identity: Option<[u8; 32]>) -> (Uid, Events) {
    let (uid, mut rx) = core
        .attach(AttachInfo {
            addr: Some(addr.parse().unwrap()),
            identity,
            ..guest_info(
                AccessBits::empty().with(bit::SEND_MSGS),
                crate::Transport::default(),
            )
        })
        .unwrap();
    core.announce(uid);
    drain(&mut rx);
    (uid, rx)
}

/// [`taker`] on a wire that can name an identity guest.
fn namer(core: &Core, login: &str) -> (Uid, Events) {
    let transport = crate::Transport {
        guest_identities: true,
        ..Default::default()
    };
    let (uid, mut rx) = attach_on(core, login, messaging_bits(), "10.0.0.1", transport, false);
    core.friends_roster(uid).unwrap();
    core.set_presence(
        uid,
        PresenceUpdate {
            takes_requests: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    drain(&mut rx);
    (uid, rx)
}

/// Each waiting group by its login and fingerprint.
fn groups(core: &Core, uid: Uid) -> Vec<(String, Option<[u8; 32]>, Vec<String>)> {
    core.requests_list(uid)
        .unwrap()
        .requests
        .into_iter()
        .map(|g| {
            (
                g.from.login,
                g.from.fingerprint,
                g.messages.into_iter().map(|m| m.body).collect(),
            )
        })
        .collect()
}

fn guests(texts: &[&str]) -> Vec<(String, Vec<String>)> {
    vec![(
        "guest".into(),
        texts.iter().map(|t| t.to_string()).collect(),
    )]
}

#[test]
fn a_guests_message_by_login_is_a_request_bounded_by_its_address() {
    use crate::{ChatError, MsgOutcome};
    let p = MessagingPolicy {
        request_messages: 2,
        ..policy()
    };
    let s = server_with(p, &[("bob", messaging_bits())]);
    let (b, mut rb) = taker(&s.core, "bob");
    let (one, _r1) = guest_at(&s.core, "10.0.1.1");
    let (two, _r2) = guest_at(&s.core, "10.0.1.1");
    let (elsewhere, _r3) = guest_at(&s.core, "10.0.1.2");
    assert_eq!(send(&s.core, one, "bob", "one"), Ok(MsgOutcome::Requested));
    assert_eq!(send(&s.core, two, "bob", "two"), Ok(MsgOutcome::Requested));
    assert_eq!(
        send(&s.core, two, "bob", "three"),
        Err(ChatError::RequestFull),
        "two guests from one address share its count"
    );
    assert_eq!(
        send(&s.core, elsewhere, "bob", "other"),
        Ok(MsgOutcome::Requested)
    );
    assert!(msgs(&drain(&mut rb)).is_empty(), "nothing went live");
    assert_eq!(waiting(&s.core, b), guests(&["one", "two", "other"]));
}

#[test]
fn a_guest_that_reconnects_earns_no_new_requests_and_stays_held() {
    use crate::{ChatError, MsgOutcome};
    let p = MessagingPolicy {
        request_messages: 3,
        ..policy()
    };
    let s = server_with(p, &[("bob", messaging_bits())]);
    let (b, _rb) = taker(&s.core, "bob");
    let again = |text: &str| {
        let (g, _rx) = guest_at(&s.core, "10.0.1.1");
        let sent = send(&s.core, g, "bob", text);
        s.core.end_session(g);
        sent
    };
    assert_eq!(again("one"), Ok(MsgOutcome::Requested));
    assert_eq!(again("two"), Ok(MsgOutcome::Requested));
    s.core
        .request_answer(b, "guest", RequestAction::Delete)
        .unwrap();
    assert_eq!(again("three"), Ok(MsgOutcome::Requested));
    assert!(waiting(&s.core, b).is_empty(), "held");
    assert_eq!(again("four"), Err(ChatError::RequestFull), "and counted");
}

#[test]
fn an_approval_of_guest_lets_in_the_session_that_asked_and_no_other_guest() {
    use crate::{ChatError, MsgOutcome};
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = taker(&s.core, "bob");
    let (asked, _ra) = guest_at(&s.core, "10.0.1.1");
    let (other, _ro) = guest_at(&s.core, "10.0.1.2");
    let (gone, _rg) = guest_at(&s.core, "10.0.1.3");
    assert_eq!(
        send(&s.core, gone, "bob", "gone"),
        Ok(MsgOutcome::Requested)
    );
    s.core.end_session(gone);
    assert_eq!(send(&s.core, asked, "bob", "hi"), Ok(MsgOutcome::Requested));
    drain(&mut rb);
    s.core
        .request_answer(b, "guest", RequestAction::Approve)
        .unwrap();
    assert_eq!(
        msgs(&drain(&mut rb)),
        ["hi"],
        "what waited is handed over at once, as mail"
    );
    assert_eq!(
        waiting(&s.core, b),
        guests(&["gone"]),
        "a guest that left is let in by nobody"
    );
    assert_eq!(
        s.core.requests_list(b).unwrap().approvals,
        [Mailbox::login("guest")]
    );
    assert!(matches!(
        send(&s.core, asked, "bob", "thanks"),
        Ok(MsgOutcome::Delivered(_))
    ));
    assert_eq!(msgs(&drain(&mut rb)), ["thanks"]);
    assert_eq!(
        send(&s.core, other, "bob", "me too"),
        Ok(MsgOutcome::Requested),
        "another guest is not let in"
    );
    s.core.end_session(b);
    assert_eq!(
        send(&s.core, asked, "bob", "anyone?"),
        Err(ChatError::NoSuchUser),
        "an approved guest reaches a session that is there or nobody"
    );
}

#[test]
fn writing_back_by_uid_approves_the_guest_that_asked() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = taker(&s.core, "bob");
    let (g, mut rg) = guest_at(&s.core, "10.0.1.1");
    let (other, _ro) = guest_at(&s.core, "10.0.1.2");
    assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
    assert_eq!(
        send(&s.core, other, "bob", "other"),
        Ok(MsgOutcome::Requested)
    );
    drain(&mut rb);
    s.core.msg(b, g, "hello".into(), None, None).unwrap();
    assert_eq!(msgs(&drain(&mut rg)), ["hello"]);
    assert_eq!(
        msgs(&drain(&mut rb)),
        ["hi"],
        "what it asked is handed over, and no other address's"
    );
    assert_eq!(waiting(&s.core, b), guests(&["other"]));
    assert!(matches!(
        send(&s.core, g, "bob", "thanks"),
        Ok(MsgOutcome::Delivered(_))
    ));
    assert_eq!(msgs(&drain(&mut rb)), ["thanks"]);
}

#[test]
fn writing_back_lets_in_no_held_guest() {
    use crate::MsgOutcome;
    for (what, identity) in [
        ("by its address", None),
        ("by its fingerprint", Some([7; 32])),
    ] {
        let s = server_with(policy(), &[("bob", messaging_bits())]);
        let (b, _rb) = namer(&s.core, "bob");
        let (g, _rg) = guest_as(&s.core, "10.0.1.1", identity);
        assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
        match identity {
            Some(fp) => s.core.request_answer_by_key(b, &fp, RequestAction::Delete),
            None => s.core.request_answer(b, "guest", RequestAction::Delete),
        }
        .unwrap();
        s.core.msg(b, g, "go away".into(), None, None).unwrap();
        assert_eq!(
            send(&s.core, g, "bob", "again"),
            Ok(MsgOutcome::Requested),
            "{what}"
        );
        assert!(waiting(&s.core, b).is_empty(), "still held {what}");
    }
}

#[test]
fn naming_guest_in_any_case_never_writes_an_approval() {
    use crate::MsgOutcome;
    type Act = fn(&Core, Uid, &str);
    let acts: [(&str, Act); 2] = [
        ("a send to it", |core, b, guest| {
            let _ = send(core, b, guest, "who is this?");
        }),
        ("an approval of it", |core, b, guest| {
            core.request_answer(b, guest, RequestAction::Approve)
                .unwrap();
        }),
    ];
    for (what, act) in acts {
        for guest in ["guest", "Guest", "GUEST"] {
            let s = server_with(
                policy(),
                &[("bob", messaging_bits()), ("guest", messaging_bits())],
            );
            let (b, _rb) = taker(&s.core, "bob");
            let (g, _rg) = guest_at(&s.core, "10.0.1.1");
            assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
            act(&s.core, b, guest);
            let row = s
                .rel
                .relationship(
                    &Mailbox::login("bob"),
                    &Mailbox::login("guest"),
                    s.core.clock.wall(),
                )
                .unwrap();
            assert!(
                row.is_none_or(|r| r.approval.is_none()),
                "{what}, as {guest}"
            );
        }
    }
}

#[test]
fn what_an_approval_hands_over_from_a_guest_names_no_session() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = taker(&s.core, "bob");
    let (other, _ro) = guest_at(&s.core, "10.0.1.2");
    let (asked, _ra) = guest_at(&s.core, "10.0.1.1");
    assert!(other < asked);
    assert_eq!(send(&s.core, asked, "bob", "hi"), Ok(MsgOutcome::Requested));
    drain(&mut rb);
    s.core
        .request_answer(b, "guest", RequestAction::Approve)
        .unwrap();
    let from: Vec<Uid> = drain(&mut rb)
        .iter()
        .filter_map(|e| match e {
            Event::Msg { from, .. } => Some(*from),
            _ => None,
        })
        .collect();
    assert_eq!(from, [0], "the guests' shared mailbox is nobody's uid");
}

#[test]
fn clearing_a_span_takes_and_holds_the_guests_that_asked_within_it() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, _rb) = taker(&s.core, "bob");
    let mut at = Vec::new();
    let mut sessions = Vec::new();
    for (addr, text) in [("10.0.1.1", "a"), ("10.0.1.2", "b"), ("10.0.1.3", "c")] {
        at.push(s.core.clock.wall());
        let (g, rx) = guest_at(&s.core, addr);
        assert_eq!(send(&s.core, g, "bob", text), Ok(MsgOutcome::Requested));
        sessions.push((g, rx));
        s.core.clock.advance(Duration::from_secs(60));
    }
    let cleared = s.core.requests_clear(b, Some(at[1]), Some(at[2])).unwrap();
    assert_eq!(cleared.deleted, 1);
    assert_eq!(
        waiting(&s.core, b),
        guests(&["a", "c"]),
        "the guests before and after the span keep theirs"
    );
    for ((g, _), text) in sessions.iter().zip(["a again", "b again", "c again"]) {
        assert_eq!(send(&s.core, *g, "bob", text), Ok(MsgOutcome::Requested));
    }
    assert_eq!(
        waiting(&s.core, b),
        guests(&["a", "c", "a again", "c again"]),
        "only the address that asked within the span is held"
    );
}

#[test]
fn deleting_guest_holds_each_address_that_asked_and_ending_holds_who_it_let_in() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, _rb) = taker(&s.core, "bob");
    for addr in ["10.0.1.1", "10.0.1.2"] {
        let (g, _rx) = guest_at(&s.core, addr);
        assert_eq!(send(&s.core, g, "bob", addr), Ok(MsgOutcome::Requested));
    }
    s.core
        .request_answer(b, "guest", RequestAction::Delete)
        .unwrap();
    for addr in ["10.0.1.1", "10.0.1.2"] {
        let (g, _rx) = guest_at(&s.core, addr);
        assert_eq!(send(&s.core, g, "bob", "again"), Ok(MsgOutcome::Requested));
    }
    assert!(waiting(&s.core, b).is_empty(), "both held");

    let (g, _rx) = guest_at(&s.core, "10.0.1.3");
    assert_eq!(send(&s.core, g, "bob", "new"), Ok(MsgOutcome::Requested));
    s.core
        .request_answer(b, "guest", RequestAction::Approve)
        .unwrap();
    s.core
        .request_answer(b, "guest", RequestAction::End)
        .unwrap();
    assert_eq!(send(&s.core, g, "bob", "still?"), Ok(MsgOutcome::Requested));
    assert!(waiting(&s.core, b).is_empty(), "let out and held");
    assert_eq!(
        s.core.request_answer(b, "guest", RequestAction::End),
        Err(MessagingError::NoSuchRequest)
    );
}

#[test]
fn the_guests_hold_two_senders_worth_and_count_as_one() {
    use crate::MsgOutcome;
    let p = MessagingPolicy {
        request_messages: 1,
        max_requests: 2,
        ..policy()
    };
    let s = server_with(p, &[("alice", messaging_bits()), ("bob", messaging_bits())]);
    let (b, _rb) = taker(&s.core, "bob");
    for n in 1..=3 {
        let (g, _rx) = guest_at(&s.core, &format!("10.0.1.{n}"));
        let text = n.to_string();
        assert_eq!(send(&s.core, g, "bob", &text), Ok(MsgOutcome::Requested));
    }
    let (a, _ra) = taker(&s.core, "alice");
    assert_eq!(send(&s.core, a, "bob", "a"), Ok(MsgOutcome::Requested));
    assert_eq!(s.core.requests_list(b).unwrap().dropped, 1);
    assert_eq!(
        waiting(&s.core, b),
        [
            ("guest".into(), vec!["1".into(), "2".into()]),
            ("alice".into(), vec!["a".into()]),
        ]
    );
}

#[test]
fn an_identity_guest_is_a_requester_of_its_own() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = namer(&s.core, "bob");
    let (plain, _rp) = guest_at(&s.core, "10.0.1.1");
    let (seven, _r7) = guest_as(&s.core, "10.0.1.2", Some([7; 32]));
    let (eight, _r8) = guest_as(&s.core, "10.0.1.3", Some([8; 32]));
    for (g, text) in [(plain, "plain"), (seven, "seven")] {
        assert_eq!(send(&s.core, g, "bob", text), Ok(MsgOutcome::Requested));
    }
    assert_eq!(
        groups(&s.core, b),
        [
            ("guest".into(), None, vec!["plain".into()]),
            ("guest".into(), Some([7; 32]), vec!["seven".into()]),
        ]
    );
    s.core
        .request_answer_by_key(b, &[7; 32], RequestAction::Delete)
        .unwrap();
    for (g, text) in [(seven, "again"), (eight, "eight")] {
        assert_eq!(send(&s.core, g, "bob", text), Ok(MsgOutcome::Requested));
    }
    assert_eq!(
        groups(&s.core, b),
        [
            ("guest".into(), None, vec!["plain".into()]),
            ("guest".into(), Some([8; 32]), vec!["eight".into()]),
        ],
        "held by its fingerprint alone"
    );
    s.core
        .request_answer(b, "guest", RequestAction::Approve)
        .unwrap();
    assert_eq!(
        groups(&s.core, b),
        [("guest".into(), Some([8; 32]), vec!["eight".into()])],
        "`guest` names the plain guests alone"
    );
    s.core
        .request_answer_by_key(b, &[8; 32], RequestAction::Approve)
        .unwrap();
    assert_eq!(
        s.core.requests_list(b).unwrap().approvals,
        [
            Mailbox::login("guest"),
            Mailbox::identified("guest", [8; 32])
        ]
    );
    drain(&mut rb);
    assert!(matches!(
        send(&s.core, eight, "bob", "let in"),
        Ok(MsgOutcome::Delivered(_))
    ));
    assert_eq!(msgs(&drain(&mut rb)), ["let in"]);
}

#[test]
fn an_approved_identity_guest_waits_for_an_absent_recipient_only_where_configured() {
    use crate::{ChatError, MsgOutcome};
    for queue in [false, true] {
        let p = MessagingPolicy {
            queue_identity_guests: queue,
            ..policy()
        };
        let s = server_with(p, &[("bob", messaging_bits())]);
        let (b, _rb) = namer(&s.core, "bob");
        let (g, _rg) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
        assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
        s.core
            .request_answer_by_key(b, &[7; 32], RequestAction::Approve)
            .unwrap();
        s.core.end_session(b);
        let sent = send(&s.core, g, "bob", "later");
        if queue {
            assert!(matches!(sent, Ok(MsgOutcome::Queued(_))), "{sent:?}");
        } else {
            assert_eq!(sent, Err(ChatError::NoSuchUser));
        }
    }
}

#[test]
fn an_identity_guests_retry_by_login_is_a_request_whatever_its_guid_names() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = namer(&s.core, "bob");
    let (g, _rg) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    let guid = MessageGuid::parse("5f5e1000-1234-4abc-89ab-000000000041").unwrap();
    assert!(matches!(
        s.core.msg(g, b, "by uid".into(), Some(guid.clone()), None),
        Ok(MsgOutcome::Delivered(Some(_)))
    ));
    let handed = drain(&mut rb);
    let cursor = handed.iter().find_map(|e| match e {
        Event::Msg { cursor, .. } => *cursor,
        _ => None,
    });
    for kept in ["a row", "a stub"] {
        if kept == "a stub" {
            s.core.inbox_mark_read(b, cursor.unwrap()).unwrap();
            s.core
                .clock
                .advance(InboxPolicy::default().retain_read + Duration::from_secs(1));
            assert!(s.core.prune_inbox() > 0);
        }
        assert_eq!(
            s.core
                .msg_login(g, "bob", "other words".into(), Some(guid.clone()), None),
            Ok(MsgOutcome::Requested),
            "{kept}"
        );
        assert!(msgs(&drain(&mut rb)).is_empty(), "{kept}");
    }
}

#[test]
fn an_approved_identity_guest_is_still_refused_by_a_block() {
    use crate::{ChatError, MsgOutcome};
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, _rb) = namer(&s.core, "bob");
    let (g, _rg) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
    s.core
        .request_answer_by_key(b, &[7; 32], RequestAction::Approve)
        .unwrap();
    assert!(matches!(
        send(&s.core, g, "bob", "let in"),
        Ok(MsgOutcome::Delivered(_))
    ));
    s.core.inbox_block_uid(b, g, true).unwrap();
    assert_eq!(
        send(&s.core, g, "bob", "still?"),
        Err(ChatError::NoSuchUser),
        "answered as a block always is"
    );
}

#[test]
fn identity_guests_are_shown_and_answered_only_where_they_can_be_named() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (period, mut rp) = taker(&s.core, "bob");
    let (naming, mut rn) = namer(&s.core, "bob");
    let (plain, _rg) = guest_at(&s.core, "10.0.1.1");
    let (seven, _r7) = guest_as(&s.core, "10.0.1.2", Some([7; 32]));
    let (eight, _r8) = guest_as(&s.core, "10.0.1.3", Some([8; 32]));
    for (g, text) in [(plain, "plain"), (seven, "seven"), (eight, "eight")] {
        assert_eq!(send(&s.core, g, "bob", text), Ok(MsgOutcome::Requested));
    }
    assert_eq!(
        changed(&drain(&mut rp)),
        [1],
        "told only when what it can count changes"
    );
    assert_eq!(changed(&drain(&mut rn)), [1, 2, 3]);
    assert_eq!(waiting(&s.core, period), guests(&["plain"]));
    assert_eq!(
        s.core
            .request_answer_by_key(period, &[7; 32], RequestAction::Approve),
        Err(MessagingError::NoSuchRequest),
        "nothing it can be shown"
    );
    s.core
        .request_answer_by_key(naming, &[7; 32], RequestAction::Approve)
        .unwrap();
    assert!(s.core.requests_list(period).unwrap().approvals.is_empty());
    let cleared = s.core.requests_clear(period, None, None).unwrap();
    assert_eq!(cleared.deleted, 1, "what it can be shown, and no more");
    assert_eq!(
        groups(&s.core, naming),
        [("guest".into(), Some([8; 32]), vec!["eight".into()])]
    );
    assert_eq!(
        s.core.requests_list(naming).unwrap().approvals,
        [Mailbox::identified("guest", [7; 32])]
    );
}

#[test]
fn a_reply_from_a_session_that_cannot_name_an_identity_guest_approves_nothing() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (period, _rp) = taker(&s.core, "bob");
    let (naming, _rn) = namer(&s.core, "bob");
    let (g, _rg) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
    s.core.msg(period, g, "who?".into(), None, None).unwrap();
    assert_eq!(
        send(&s.core, g, "bob", "again"),
        Ok(MsgOutcome::Requested),
        "still asking"
    );
    assert_eq!(
        groups(&s.core, naming),
        [(
            "guest".into(),
            Some([7; 32]),
            vec!["hi".into(), "again".into()]
        )]
    );
}

#[test]
fn an_identity_guest_mails_an_account_outside_messaging_as_before() {
    use crate::MsgOutcome;
    let s = server_with(
        policy(),
        &[
            ("bob", messaging_bits()),
            ("carol", AccessBits::empty().with(bit::SEND_MSGS)),
        ],
    );
    let (g, _rg) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    let sent = send(&s.core, g, "carol", "hi");
    assert!(matches!(sent, Ok(MsgOutcome::Queued(_))), "{sent:?}");
}

#[test]
fn all_guests_together_are_one_sender_and_crowd_no_account() {
    use crate::MsgOutcome;
    let p = MessagingPolicy {
        request_messages: 2,
        max_requests: 2,
        ..policy()
    };
    let s = server_with(p, &[("alice", messaging_bits()), ("bob", messaging_bits())]);
    let (b, _rb) = namer(&s.core, "bob");
    let mut held = Vec::new();
    let mut guest = |addr: &str, identity: Option<[u8; 32]>| {
        let (g, rx) = guest_as(&s.core, addr, identity);
        held.push(rx);
        assert_eq!(send(&s.core, g, "bob", "hi"), Ok(MsgOutcome::Requested));
    };
    for (n, addr) in ["10.0.1.1", "10.0.1.2", "10.0.1.3"].iter().enumerate() {
        for k in 0..2 {
            guest(addr, Some([(n * 2 + k + 1) as u8; 32]));
        }
    }
    guest("10.0.2.1", None);
    let (a, _ra) = taker(&s.core, "alice");
    assert_eq!(send(&s.core, a, "bob", "a"), Ok(MsgOutcome::Requested));
    let listed = s.core.requests_list(b).unwrap();
    assert!(
        listed.requests.iter().any(|g| g.from.login == "alice"),
        "an account is never crowded out by guests"
    );
    let guest_rows: usize = listed
        .requests
        .iter()
        .filter(|g| g.from.login == "guest")
        .map(|g| g.messages.len())
        .sum();
    assert_eq!(guest_rows, 4, "two senders' worth between every guest");
    assert_eq!(listed.dropped, 3);
}

#[test]
fn the_guests_behind_one_address_share_one_senders_allowance() {
    use crate::{ChatError, MsgOutcome};
    let p = MessagingPolicy {
        request_messages: 2,
        ..policy()
    };
    let s = server_with(p, &[("bob", messaging_bits())]);
    let (b, _rb) = namer(&s.core, "bob");
    let mut held = Vec::new();
    for (n, sent) in [
        (0, Ok(MsgOutcome::Requested)),
        (1, Ok(MsgOutcome::Requested)),
        (2, Err(ChatError::RequestFull)),
        (0, Err(ChatError::RequestFull)),
    ] {
        let (g, rx) = guest_as(&s.core, "10.0.1.1", (n > 0).then_some([n; 32]));
        held.push(rx);
        assert_eq!(send(&s.core, g, "bob", "hi"), sent, "guest {n}");
    }
    let (elsewhere, _rx) = guest_as(&s.core, "10.0.1.2", Some([3; 32]));
    assert_eq!(
        send(&s.core, elsewhere, "bob", "hi"),
        Ok(MsgOutcome::Requested)
    );
    assert_eq!(groups(&s.core, b).len(), 3);
}

#[test]
fn writing_back_to_an_identity_guest_hands_over_only_its_own() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, mut rb) = namer(&s.core, "bob");
    let (seven, mut r7) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    let (eight, _r8) = guest_as(&s.core, "10.0.1.1", Some([8; 32]));
    for (g, text) in [(seven, "seven"), (eight, "eight")] {
        assert_eq!(send(&s.core, g, "bob", text), Ok(MsgOutcome::Requested));
    }
    drain(&mut rb);
    s.core.msg(b, seven, "hello".into(), None, None).unwrap();
    assert_eq!(msgs(&drain(&mut r7)), ["hello"]);
    assert_eq!(msgs(&drain(&mut rb)), ["seven"]);
    assert_eq!(
        groups(&s.core, b),
        [("guest".into(), Some([8; 32]), vec!["eight".into()])]
    );
    assert!(matches!(
        send(&s.core, seven, "bob", "thanks"),
        Ok(MsgOutcome::Delivered(_))
    ));
}

#[test]
fn clearing_a_span_takes_each_identity_guest_by_its_own_first_message() {
    use crate::MsgOutcome;
    let s = server_with(policy(), &[("bob", messaging_bits())]);
    let (b, _rb) = namer(&s.core, "bob");
    let (seven, _r7) = guest_as(&s.core, "10.0.1.1", Some([7; 32]));
    let (eight, _r8) = guest_as(&s.core, "10.0.1.2", Some([8; 32]));
    assert_eq!(send(&s.core, seven, "bob", "7"), Ok(MsgOutcome::Requested));
    s.core.clock.advance(Duration::from_secs(60));
    let from = s.core.clock.wall();
    assert_eq!(send(&s.core, eight, "bob", "8"), Ok(MsgOutcome::Requested));
    assert_eq!(
        send(&s.core, seven, "bob", "7 again"),
        Ok(MsgOutcome::Requested)
    );
    let cleared = s.core.requests_clear(b, Some(from), None).unwrap();
    assert_eq!(cleared.deleted, 1);
    assert_eq!(
        send(&s.core, eight, "bob", "8 again"),
        Ok(MsgOutcome::Requested)
    );
    assert_eq!(
        groups(&s.core, b),
        [(
            "guest".into(),
            Some([7; 32]),
            vec!["7".into(), "7 again".into()]
        )],
        "the one that began within the span went, and is held"
    );
}

#[test]
fn a_session_gone_before_its_join_shows_nothing_set_while_invisible() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    set(&s.core, a, None, Some("here"));
    set(&s.core, a, Some(Presence::Invisible), Some("secret"));
    s.core.end_session(a);
    // Loaded for an announce that finds the session gone.
    let (a, _ra) = unannounced(
        &s.core,
        "alice",
        messaging_bits(),
        "10.0.0.1",
        crate::Transport::default(),
        false,
    );
    let load = s.core.presence_load(a);
    s.core.end_session(a);
    drop(load);
    assert_eq!(
        alice_as_read(&s.core, b),
        (Presence::Offline, Some("here".into()))
    );
}

#[test]
fn coming_back_from_invisible_shows_the_text_set_there() {
    let s = server(&["alice", "bob"]);
    let (a, mut ra) = messenger(&s.core, "alice");
    let (b, mut rb) = messenger(&s.core, "bob");
    friends(&s, a, &mut ra, b, &mut rb);
    set(&s.core, a, None, Some("here"));
    set(&s.core, a, Some(Presence::Invisible), Some("secret"));
    set(&s.core, a, Some(Presence::Online), None);
    s.core.end_session(a);
    assert_eq!(
        alice_as_read(&s.core, b),
        (Presence::Offline, Some("secret".into()))
    );
}

#[test]
fn a_request_address_key_is_not_the_news_key_of_the_same_address_and_secret() {
    let core = Core::new()
        .with_request_keyer(crate::relationships::RequestKeyer::new([9; 32]))
        .with_news_guest_keyer(crate::news::GuestKeyer::new([9; 32]));
    let (ann, _rx) = attach_as(&core, "ann", messaging_bits(), "10.0.0.1");
    let news = core.news_guest_keyer.key("10.0.0.1".parse().unwrap());
    let request = core.request_address(ann).expect("not exempt");
    assert_ne!(request, news.to_hex());
}

/// A request is an inbox row like any other, listed with its cursor, and
/// its recipient reports it by that, past the gate that keeps it out of
/// the inbox (`docs/instant-messaging.md` §4.5).
#[test]
fn a_request_is_reported_by_its_recipient_by_its_cursor() {
    use crate::moderation::{
        MemoryModeration, ModerationPolicy, ModerationStore, ReportRequest, ReportTarget,
    };
    let dir = Directory(
        ["alice", "bob"]
            .iter()
            .map(|l| (Mailbox::login(*l), messaging_bits()))
            .collect(),
    );
    let rel = Arc::new(MemoryRelationships::new());
    let reports = Arc::new(MemoryModeration::default());
    let core = Core::new()
        .with_inbox(
            Arc::new(MemoryStore::gated(rel.clone())),
            Arc::new(dir),
            InboxPolicy::default(),
        )
        .with_relationships(rel)
        .with_messaging(policy())
        .with_moderation(reports.clone(), ModerationPolicy::default());
    let (a, _ra) = taker(&core, "alice");
    let (b, _rb) = taker(&core, "bob");
    assert_eq!(
        send(&core, a, "bob", "buy now"),
        Ok(crate::MsgOutcome::Requested)
    );
    let listed = core.requests_list(b).unwrap();
    let asked = &listed.requests[0].messages[0];
    let filed = core
        .report(b, ReportRequest::Msg(asked.cursor), "spam", None)
        .unwrap();
    let report = reports.report(filed.id).unwrap().unwrap();
    assert_eq!(report.target, ReportTarget::Msg(Some(asked.reference)));
    assert_eq!(report.evidence.as_deref(), Some("buy now"));
}

/// A server taking reactions, its accounts allowed to chat as well as
/// message, the gate a reaction needs.
fn reacting(logins: &[&str], reactions: crate::ReactionPolicy) -> Server {
    let history = crate::history::MemoryLog::default();
    reacting_on(logins, reactions, Some(Arc::new(history)))
}

fn reacting_on(
    logins: &[&str],
    reactions: crate::ReactionPolicy,
    history: Option<Arc<crate::history::MemoryLog>>,
) -> Server {
    let bits = messaging_bits().with(bit::SEND_CHAT);
    let dir = Directory(logins.iter().map(|l| (Mailbox::login(*l), bits)).collect());
    let db = Arc::new(MemoryDb::new());
    let (rel, inbox) = (db.relationships.clone(), db.inbox.clone());
    let fail = Arc::new(crate::relationships::failing::Failing::new(rel.clone()));
    let mut core = Core::new()
        .with_inbox(inbox.clone(), Arc::new(dir), InboxPolicy::default())
        .with_relationships(fail.clone())
        .with_messaging(policy());
    if let Some(log) = history {
        core = core.with_history(log, crate::history::HistoryPolicy::default());
    }
    let core = core.with_reactions(reactions);
    Server {
        core: Arc::new(core),
        rel,
        fail,
        inbox,
        db,
    }
}

/// A messenger session that declared reactions, `hears` or not, and has
/// read its roster.
fn reactor(core: &Core, login: &str, hears: bool) -> (Uid, Events) {
    let transport = crate::Transport {
        reactions: hears,
        ..Default::default()
    };
    let bits = messaging_bits().with(bit::SEND_CHAT);
    let (uid, mut rx) = attach_on(core, login, bits, "10.0.0.1", transport, false);
    core.friends_roster(uid).unwrap();
    drain(&mut rx);
    (uid, rx)
}

fn im_on(login: &str, n: u64) -> crate::reply::ImTarget {
    let guid = MessageGuid::parse(&format!("5f5e1000-1234-4abc-89ab-{n:012x}")).unwrap();
    match crate::reply::Reply::im(login.into(), guid) {
        Some(crate::reply::Reply::Im(t)) => t,
        _ => unreachable!("a login and a guid are a target"),
    }
}

/// Instant-message reactions as a session was sent them, batch by batch.
type ImHeard = Vec<Vec<(String, String, bool, String)>>;

/// Each instant-message reaction a session was sent, as (message, key,
/// added, reactor), batch by batch.
fn im_reactions(evs: &[Event]) -> Vec<Vec<(String, String, bool, String)>> {
    evs.iter()
        .filter_map(|e| match e {
            Event::ReactionsChanged(changes) => Some(
                changes
                    .iter()
                    .map(|c| match c {
                        crate::ReactionChange::Changed {
                            target: crate::reply::Reply::Im(t),
                            key: crate::ReactionKey::Emoji(k),
                            add,
                            from,
                        } => (t.guid().to_string(), k.clone(), *add, from.clone()),
                        other => panic!("not an instant message's: {other:?}"),
                    })
                    .collect(),
            ),
            _ => None,
        })
        .collect()
}

/// Checked as IM Acknowledge is: to a friend, neither blocking the
/// other, on a message one of the two sent, relayed to that friend
/// alone; anyone else is no such target, and a message of neither's out
/// of scope.
#[test]
fn an_im_reaction_reaches_its_party_and_nobody_else() {
    use crate::ReactError::{NoSuchTarget, OutOfScope};
    let s = reacting(
        &["alice", "bob", "carol", "dave", "erin"],
        crate::ReactionPolicy::default(),
    );
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    let (c, mut rc) = reactor(&s.core, "carol", true);
    let (e, mut re) = reactor(&s.core, "erin", true);
    let (_, mut rd) = reactor(&s.core, "dave", true);
    friends(&s, a, &mut ra, b, &mut rb);
    friends(&s, a, &mut ra, c, &mut rc);
    friends(&s, a, &mut ra, e, &mut re);
    let msg = im_on("bob", 1);
    assert_eq!(s.core.react_im(a, &msg, "bob", &thumbs, true), Ok(()));
    let guid = msg.guid().to_string();
    assert_eq!(
        im_reactions(&drain(&mut rb)),
        [vec![(guid, "\u{1F44D}".into(), true, "alice".into())]]
    );
    for rx in [&mut ra, &mut rc, &mut rd] {
        assert!(im_reactions(&drain(rx)).is_empty());
    }

    s.core.inbox_block(c, "alice", true).unwrap();
    s.core.inbox_block(a, "erin", true).unwrap();
    for (case, target, with, want) in [
        ("neither's", im_on("bob", 2), "carol", OutOfScope),
        ("a stranger", im_on("alice", 3), "dave", NoSuchTarget),
        (
            "blocked by the party",
            im_on("carol", 4),
            "carol",
            NoSuchTarget,
        ),
        ("blocking the party", im_on("erin", 5), "erin", NoSuchTarget),
        ("nobody", im_on("alice", 6), "zed", NoSuchTarget),
    ] {
        assert_eq!(
            s.core.react_im(a, &target, with, &thumbs, true),
            Err(want),
            "{case}"
        );
    }
    for rx in [&mut rc, &mut rd, &mut re] {
        assert!(im_reactions(&drain(rx)).is_empty());
    }
}

/// A party with no session that hears reactions is kept the latest of
/// each of them, within the bound and the inbox's age, and handed them at
/// its next roster read as one batch a conversation.
#[test]
fn an_im_reaction_waits_for_a_party_away_the_latest_within_the_bound() {
    use crate::reaction::IM_WAITING;
    let s = reacting(
        &["alice", "bob", "carol"],
        crate::ReactionPolicy {
            burst: 1000,
            im_keep: Duration::from_secs(3600),
            ..crate::ReactionPolicy::default()
        },
    );
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    let (c, mut rc) = reactor(&s.core, "carol", true);
    friends(&s, a, &mut ra, b, &mut rb);
    friends(&s, c, &mut rc, b, &mut rb);
    s.core.end_session(b);
    s.core
        .react_im(c, &im_on("carol", 0), "bob", &thumbs, true)
        .unwrap();
    let sent = IM_WAITING as u64 + 5;
    for n in 0..sent {
        s.core
            .react_im(a, &im_on("bob", n), "bob", &thumbs, true)
            .unwrap();
    }
    s.core
        .react_im(a, &im_on("bob", sent - 1), "bob", &thumbs, false)
        .unwrap();

    // A session that does not hear reactions leaves them waiting.
    let back = |hears| {
        let transport = crate::Transport {
            reactions: hears,
            ..Default::default()
        };
        let (b, mut rb) = attach_on(
            &s.core,
            "bob",
            messaging_bits(),
            "10.0.0.1",
            transport,
            false,
        );
        s.core.friends_roster(b).unwrap();
        let told = im_reactions(&drain(&mut rb));
        (b, rb, told)
    };
    let (plain, _, told) = back(false);
    assert!(told.is_empty());
    s.core.end_session(plain);
    let (b, mut rb, batches) = back(true);
    // Carol's came first and stays: alice, who holds the most, gives up
    // her own oldest instead.
    assert_eq!(batches.len(), 2, "one a conversation");
    assert_eq!(batches[0].len(), 1);
    assert_eq!(batches[0][0].3, "carol");
    let from_alice: Vec<u64> = batches[1]
        .iter()
        .map(|(g, ..)| u64::from_str_radix(&g.replace('-', "")[20..], 16).unwrap())
        .collect();
    let want: Vec<u64> = (sent + 1 - IM_WAITING as u64..sent).collect();
    assert_eq!(from_alice, want);
    assert!(batches[1].iter().all(|(.., from)| from == "alice"));
    assert_eq!(batches[1].last().map(|r| r.2), Some(false), "the latest");
    s.core.friends_roster(b).unwrap();
    assert!(im_reactions(&drain(&mut rb)).is_empty(), "handed over once");

    // And none older than the inbox would keep the message.
    s.core.end_session(b);
    s.core
        .react_im(a, &im_on("bob", 0), "bob", &thumbs, false)
        .unwrap();
    s.core.clock.advance(Duration::from_secs(3601));
    assert!(back(true).2.is_empty());
}

/// What waits is handed over by how the two may message when it is:
/// nothing once they are not friends, an approval's only to a session
/// that understands requests, and a friendship's to any session that
/// hears reactions, though it waited under an approval.
#[test]
fn a_waiting_im_reaction_goes_by_how_the_two_may_message_now() {
    let s = reacting(&["alice", "bob", "carol"], crate::ReactionPolicy::default());
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    s.core
        .react_im(a, &im_on("bob", 1), "bob", &thumbs, true)
        .unwrap();
    s.core.friend_remove(a, "bob").unwrap();
    let (_, mut rb) = reactor_reading(&s.core, "bob");
    assert!(
        im_reactions(&drain(&mut rb)).is_empty(),
        "no longer friends"
    );

    // Carol writes to bob, who approves; she reacts while he is away.
    let (c, _) = taker(&s.core, "carol");
    let (b, _) = taker(&s.core, "bob");
    send(&s.core, c, "bob", "hello?").unwrap();
    s.core
        .request_answer(b, "carol", RequestAction::Approve)
        .unwrap();
    let bobs: Vec<Uid> = (s.core.roster.lock().unwrap().users.iter())
        .filter(|(_, sess)| sess.login == "bob")
        .map(|(uid, _)| *uid)
        .collect();
    for uid in bobs {
        s.core.end_session(uid);
    }
    let (c, _) = reactor(&s.core, "carol", true);
    s.core
        .react_im(c, &im_on("carol", 2), "bob", &thumbs, true)
        .unwrap();
    let (plain, mut rb) = reactor_reading(&s.core, "bob");
    assert!(
        im_reactions(&drain(&mut rb)).is_empty(),
        "an approval's waits for a session that understands requests"
    );
    s.core.end_session(plain);
    // Friends now, it is the friendship's.
    let (bob, mut rbob) = reactor(&s.core, "bob", false);
    let (carol, mut rcarol) = reactor(&s.core, "carol", false);
    friends(&s, carol, &mut rcarol, bob, &mut rbob);
    let (_, mut rb) = reactor_reading(&s.core, "bob");
    assert_eq!(im_reactions(&drain(&mut rb)).len(), 1);
}

/// A session of `login` that hears reactions and does not understand
/// requests, its roster read and nothing of it drained.
fn reactor_reading(core: &Core, login: &str) -> (Uid, Events) {
    let transport = crate::Transport {
        reactions: true,
        ..Default::default()
    };
    let bits = messaging_bits().with(bit::SEND_CHAT);
    let (uid, rx) = attach_on(core, login, bits, "10.0.0.1", transport, false);
    core.friends_roster(uid).unwrap();
    (uid, rx)
}

/// An account's deletion takes what waits for it: a later holder of its
/// login, made a friend again before the wait is up, is handed nothing
/// of the one before.
#[test]
fn a_deleted_accounts_waiting_im_reactions_go_with_it() {
    let s = reacting(&["alice", "bob"], crate::ReactionPolicy::default());
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    friends(&s, a, &mut ra, b, &mut rb);
    s.core.end_session(b);
    s.core
        .react_im(a, &im_on("bob", 1), "bob", &thumbs, true)
        .unwrap();
    deleted(&s.core, &Mailbox::login("bob"));

    // The next bob, quiet until he is alice's friend.
    let bits = messaging_bits().with(bit::SEND_CHAT);
    let quiet = crate::Transport::default();
    let (b, _) = attach_on(&s.core, "bob", bits, "10.0.0.1", quiet, false);
    assert_eq!(
        s.core.friend_add(a, "bob", None),
        Ok(RosterState::PendingOut)
    );
    assert_eq!(
        s.core.friend_respond(b, "alice", true),
        Ok(RosterState::Accepted)
    );
    let (_, mut rb) = reactor_reading(&s.core, "bob");
    assert!(im_reactions(&drain(&mut rb)).is_empty());
}

/// A session of `login` under the identity `fp` that hears reactions,
/// its roster read, and the reactions it was handed there.
fn identified_reading(core: &Core, login: &str, fp: [u8; 32]) -> (Uid, ImHeard) {
    let (uid, mut rx) = attach_identified(core, login, fp);
    {
        let mut r = core.roster.lock().unwrap();
        let sess = r.users.get_mut(&uid).unwrap();
        sess.info.transport.reactions = true;
        sess.access = sess.access.with(bit::SEND_CHAT);
    }
    core.friends_roster(uid).unwrap();
    (uid, im_reactions(&drain(&mut rx)))
}

/// Reactions need the chat log on every target: a server without one
/// takes no reaction to an instant message either.
#[test]
fn without_history_an_im_reaction_is_not_available() {
    let s = reacting_on(&["alice", "bob"], crate::ReactionPolicy::default(), None);
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    friends(&s, a, &mut ra, b, &mut rb);
    assert_eq!(
        s.core.react_im(a, &im_on("bob", 1), "bob", &thumbs, true),
        Err(crate::ReactError::NotAvailable)
    );
    assert!(im_reactions(&drain(&mut rb)).is_empty());
}

/// A login is matched as the accounts directory matches it, a removal
/// is told as one, a guest may not react, and an approval's reaction
/// reaches only a session that understands requests.
#[test]
fn an_im_reaction_is_spelled_relayed_and_gated_as_an_acknowledgement_is() {
    let s = reacting(&["alice", "bob", "carol"], crate::ReactionPolicy::default());
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    friends(&s, a, &mut ra, b, &mut rb);
    let told = |rb: &mut Events| {
        im_reactions(&drain(rb))
            .concat()
            .into_iter()
            .map(|(_, _, add, from)| (add, from))
            .collect::<Vec<_>>()
    };
    for (case, target, with, add) in [
        ("another case", im_on("BOB", 1), "Bob", true),
        ("a removal", im_on("bob", 1), "bob", false),
    ] {
        assert_eq!(
            s.core.react_im(a, &target, with, &thumbs, add),
            Ok(()),
            "{case}"
        );
        assert_eq!(told(&mut rb), [(add, "alice".to_string())], "{case}");
    }
    // A real guest, that may chat and hears reactions: refused as one,
    // not as a server without the feature.
    let (g, _rg) = {
        let transport = crate::Transport {
            reactions: true,
            ..Default::default()
        };
        let bits = messaging_bits().with(bit::SEND_CHAT);
        let (uid, rx) = s.core.attach(guest_info(bits, transport)).unwrap();
        s.core.announce(uid);
        (uid, rx)
    };
    assert_eq!(
        s.core.react_im(g, &im_on("bob", 2), "bob", &thumbs, true),
        Err(crate::ReactError::NotAllowed),
        "a guest"
    );

    // Under an approval, bob's session that understands requests hears it
    // and his other does not.
    let (c, _) = taker(&s.core, "carol");
    let (b2, mut rb2) = taker(&s.core, "bob");
    send(&s.core, c, "bob", "hello?").unwrap();
    s.core
        .request_answer(b2, "carol", RequestAction::Approve)
        .unwrap();
    s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&b2)
        .unwrap()
        .info
        .transport
        .reactions = true;
    (s.core.roster.lock().unwrap().users.get_mut(&c).unwrap()).access =
        messaging_bits().with(bit::SEND_CHAT);
    drain(&mut rb);
    drain(&mut rb2);
    s.core
        .react_im(c, &im_on("carol", 3), "bob", &thumbs, true)
        .unwrap();
    assert_eq!(told(&mut rb2), [(true, "carol".to_string())]);
    assert!(told(&mut rb).is_empty());
}

/// An approval left beside a block, as a merge can leave one until it
/// is settled, carries no reaction, whichever of the two blocked.
#[test]
fn an_approval_beside_a_block_carries_no_reaction() {
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    for bob_blocks in [true, false] {
        let s = reacting(&["bob", "carol"], crate::ReactionPolicy::default());
        let (c, _) = taker(&s.core, "carol");
        let (b, mut rb) = taker(&s.core, "bob");
        send(&s.core, c, "bob", "hello?").unwrap();
        s.core
            .request_answer(b, "carol", RequestAction::Approve)
            .unwrap();
        {
            let mut r = s.core.roster.lock().unwrap();
            r.users.get_mut(&b).unwrap().info.transport.reactions = true;
            r.users.get_mut(&c).unwrap().access = messaging_bits().with(bit::SEND_CHAT);
        }
        let (bob, carol) = (Mailbox::login("bob"), Mailbox::login("carol"));
        let (owner, other) = if bob_blocks {
            (&bob, &carol)
        } else {
            (&carol, &bob)
        };
        s.rel
            .set_blocked(owner, other, true, std::time::SystemTime::now())
            .unwrap();
        drain(&mut rb);
        assert_eq!(
            s.core.react_im(c, &im_on("carol", 1), "bob", &thumbs, true),
            Err(crate::ReactError::NoSuchTarget),
            "bob blocks: {bob_blocks}"
        );
        assert!(im_reactions(&drain(&mut rb)).is_empty());
    }
}

/// An instant message queued under an approval stays the approval's
/// once a block stands beside it: handed over live, it never reaches a
/// session that does not understand requests as a friend's would.
#[test]
fn a_queued_approval_message_beside_a_block_stays_the_approvals() {
    let s = reacting(&["bob", "carol"], crate::ReactionPolicy::default());
    let (c, _) = taker(&s.core, "carol");
    let (b, _) = taker(&s.core, "bob");
    send(&s.core, c, "bob", "hello?").unwrap();
    s.core
        .request_answer(b, "carol", RequestAction::Approve)
        .unwrap();
    s.core.end_session(b);
    send(&s.core, c, "bob", "under approval").unwrap();
    let (bob, carol) = (Mailbox::login("bob"), Mailbox::login("carol"));
    s.rel
        .set_blocked(&bob, &carol, true, std::time::SystemTime::now())
        .unwrap();
    let (_plain, mut rplain) = messenger(&s.core, "bob");
    let (_aware, _raware) = taker(&s.core, "bob");
    s.core
        .im_deliver(&s.core.friend_writes(), &bob, None, 0, true);
    assert!(ims(&drain(&mut rplain)).is_empty());
}

/// What waits follows its recipient through a link, and is handed to
/// the account under its new key.
#[test]
fn waiting_im_reactions_follow_a_link() {
    let s = reacting(&["alice", "bob"], crate::ReactionPolicy::default());
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", true);
    friends(&s, a, &mut ra, b, &mut rb);
    let away = |login: &str| {
        let gone: Vec<Uid> = (s.core.roster.lock().unwrap().users.iter())
            .filter(|(_, sess)| sess.login == login)
            .map(|(uid, _)| *uid)
            .collect();
        for uid in gone {
            s.core.end_session(uid);
        }
    };
    let guid = |n: u64| im_on("bob", n).guid().to_string();
    let heard = |batches: Vec<Vec<(String, String, bool, String)>>| -> Vec<String> {
        batches.concat().into_iter().map(|(g, ..)| g).collect()
    };

    // Waiting for bob as he links an identity.
    away("bob");
    s.core
        .react_im(a, &im_on("bob", 1), "bob", &thumbs, true)
        .unwrap();
    s.core.claim_on(&s.db, "bob", &[1; 32]);
    let (_, got) = identified_reading(&s.core, "bob", [1; 32]);
    assert_eq!(heard(got), [guid(1)], "the link");
}

/// Alice and bob friends, bob's one session a messenger that does not
/// hear reactions yet, and alice's thumbs-up on bob's message 1 waiting
/// for him; bob's session and its events.
fn waiting_for_bob() -> (Server, Uid, Uid, Events) {
    let s = reacting(&["alice", "bob"], crate::ReactionPolicy::default());
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let (a, mut ra) = reactor(&s.core, "alice", true);
    let (b, mut rb) = reactor(&s.core, "bob", false);
    friends(&s, a, &mut ra, b, &mut rb);
    s.core
        .react_im(a, &im_on("bob", 1), "bob", &thumbs, true)
        .unwrap();
    s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&b)
        .unwrap()
        .info
        .transport
        .reactions = true;
    drain(&mut rb);
    (s, a, b, rb)
}

/// A drain whose relationship could not be read keeps what it took for
/// the next, and hands it over once it can.
#[test]
fn a_drain_that_cannot_read_a_relationship_keeps_what_it_took() {
    let (s, _, b, mut rb) = waiting_for_bob();
    let bob = Mailbox::login("bob");
    s.core.im_reactions_drain(b, &bob, |_| Err(()));
    assert!(im_reactions(&drain(&mut rb)).is_empty());
    s.core.im_reactions_drain(b, &bob, |_| Ok(Some(false)));
    assert_eq!(im_reactions(&drain(&mut rb)).concat().len(), 1);
}

/// A change told live stands in place of what waited of the same key,
/// whether it waited still or a drain had taken it: an older add is
/// never handed over after the remove that followed it.
#[test]
fn a_live_change_stands_in_place_of_what_waited() {
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    let bob = Mailbox::login("bob");
    for in_flight in [false, true] {
        let (s, a, b, mut rb) = waiting_for_bob();
        let remove = || {
            s.core
                .react_im(a, &im_on("bob", 1), "bob", &thumbs, false)
                .unwrap()
        };
        if in_flight {
            // The relay alone: an act's own checks wait on the hold the
            // drain judges under.
            let alice = Mailbox::login("alice");
            let change = (
                crate::reply::Reply::Im(im_on("bob", 1)),
                thumbs.clone(),
                false,
            );
            s.core.im_reactions_drain(b, &bob, |_| {
                s.core.im_reaction(&alice, &bob, false, change.clone());
                Ok(Some(false))
            });
        } else {
            remove();
            s.core.im_reactions_drain(b, &bob, |_| Ok(Some(false)));
        }
        let told: Vec<bool> = (im_reactions(&drain(&mut rb)).concat().into_iter())
            .map(|(_, _, add, _)| add)
            .collect();
        assert_eq!(told, [false], "in flight: {in_flight}");
    }
}

/// An account deleted while a drain of its own checks relationships is
/// kept nothing of what the drain took.
#[test]
fn a_purge_during_a_drain_keeps_nothing_for_the_account() {
    let (s, _, b, mut rb) = waiting_for_bob();
    let bob = Mailbox::login("bob");
    // Under an approval to a session that does not understand requests,
    // what was taken would be kept again.
    s.core.im_reactions_drain(b, &bob, |_| {
        s.core.inbox_purge(&bob);
        Ok(Some(true))
    });
    s.core.im_reactions_drain(b, &bob, |_| Ok(Some(false)));
    assert!(im_reactions(&drain(&mut rb)).is_empty());
}

/// A drain hands over only to the session it took for: one that ended
/// meanwhile leaves what it took waiting for the account's next.
#[test]
fn a_drain_for_a_session_gone_meanwhile_keeps_what_it_took() {
    let (s, _, b, _) = waiting_for_bob();
    let bob = Mailbox::login("bob");
    s.core.im_reactions_drain(b, &bob, |_| {
        s.core.end_session(b);
        Ok(Some(false))
    });
    let (_, mut rb) = reactor_reading(&s.core, "bob");
    assert_eq!(im_reactions(&drain(&mut rb)).concat().len(), 1);
}

/// The history store's claim job for `linked`.
fn claim(linked: &Mailbox) -> crate::outbox::JobSpec {
    let fp = linked.fingerprint.unwrap();
    crate::outbox::JobSpec::claim(StoreName::History, &linked.login, fp)
}

/// A reactor given a new key while its drain judged the relationship
/// under the old one is not known to be gone: what it reacted waits for
/// the next drain rather than being given up.
#[test]
fn a_drain_keeps_what_a_rekeyed_reactor_reacted() {
    let (s, _, b, mut rb) = waiting_for_bob();
    let bob = Mailbox::login("bob");
    let linked = Mailbox::identified("alice", [5; 32]);
    s.core.im_reactions_drain(b, &bob, |_| {
        s.core.follow_job(claim(&linked));
        Ok(None)
    });
    assert!(im_reactions(&drain(&mut rb)).is_empty());
    s.core.im_reactions_drain(b, &bob, |_| Ok(Some(false)));
    assert_eq!(im_reactions(&drain(&mut rb)).concat().len(), 1);
}

/// A recipient given a new key while its drain judged a relationship
/// under the old one is not known to have lost it: what waited is kept
/// for the next drain.
#[test]
fn a_drain_keeps_what_waited_for_a_rekeyed_recipient() {
    let (s, _, b, mut rb) = waiting_for_bob();
    let (bare, linked) = (Mailbox::login("bob"), Mailbox::identified("bob", [6; 32]));
    s.core.im_reactions_drain(b, &bare, |_| {
        s.core.follow_job(claim(&linked));
        Ok(None)
    });
    assert!(im_reactions(&drain(&mut rb)).is_empty());
    s.core.im_reactions_drain(b, &linked, |_| Ok(Some(false)));
    assert_eq!(im_reactions(&drain(&mut rb)).concat().len(), 1);
}

/// What happens during a drain is played over what it took in order: a
/// reactor's new key, then that key's deletion, leaves nothing of it.
#[test]
fn a_drain_replays_a_rekey_then_a_deletion_in_order() {
    let (s, _, b, mut rb) = waiting_for_bob();
    let bob = Mailbox::login("bob");
    let linked = Mailbox::identified("alice", [5; 32]);
    s.core.im_reactions_drain(b, &bob, |_| {
        s.core.follow_job(claim(&linked));
        s.core.forget_waiting_reactions(&linked);
        Ok(Some(false))
    });
    assert!(im_reactions(&drain(&mut rb)).is_empty());
}

#[test]
fn a_tick_reclaims_a_lapsed_request() {
    let s = server(&["alice", "bob"]);
    let (a, _ra) = messenger(&s.core, "alice");
    let (_b, _rb) = messenger(&s.core, "bob");
    s.core.friend_add(a, "bob", None).unwrap();
    let asked = s.core.clock.wall();
    let pending = || {
        let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
        let row = s.rel.relationship(&alice, &bob, asked).unwrap();
        row.is_some_and(|r| r.pending_out.is_some())
    };
    assert!(pending());
    s.core
        .clock
        .advance(policy().request_retention + Duration::from_secs(1));
    s.core.owed_tick();
    assert!(pending(), "not reclaimed within an hour of its lapse");
    s.core.clock.advance(Duration::from_secs(3600));
    s.core.owed_tick();
    assert!(!pending(), "reclaimed: gone even as of when it was asked");
}

#[test]
fn a_tick_keeps_the_ledger_a_senders_allowance_is_counted_over() {
    use crate::{ChatError, MsgOutcome};
    let p = MessagingPolicy {
        request_messages: 1,
        ..policy()
    };
    let s = server_with(p, &[("bob", messaging_bits())]);
    let (_b, _rb) = taker(&s.core, "bob");
    let (g, _rg) = guest_at(&s.core, "10.0.1.1");
    assert_eq!(send(&s.core, g, "bob", "one"), Ok(MsgOutcome::Requested));
    assert_eq!(send(&s.core, g, "bob", "two"), Err(ChatError::RequestFull));
    s.core.clock.advance(Duration::from_secs(2 * 24 * 3600));
    s.core.owed_tick();
    assert_eq!(
        send(&s.core, g, "bob", "three"),
        Err(ChatError::RequestFull),
        "still counted inside `request_retention`"
    );
    let ledger = || {
        let all = s
            .rel
            .request_addresses(&Mailbox::login("bob"), std::time::UNIX_EPOCH, None);
        all.unwrap().len()
    };
    assert_eq!(ledger(), 1);
    s.core.clock.advance(p.request_retention);
    s.core.owed_tick();
    assert_eq!(ledger(), 0, "reclaimed once no limit counts it");
}

#[test]
fn a_tick_keeps_the_ledger_an_act_that_read_its_clock_a_moment_before_counts() {
    use crate::MsgOutcome;
    let p = MessagingPolicy {
        request_messages: 1,
        ..policy()
    };
    let s = server_with(p, &[("bob", messaging_bits())]);
    let (_b, _rb) = taker(&s.core, "bob");
    let (g, _rg) = guest_at(&s.core, "10.0.1.1");
    assert_eq!(send(&s.core, g, "bob", "one"), Ok(MsgOutcome::Requested));
    s.core
        .clock
        .advance(p.request_retention - Duration::from_secs(1));
    // A request reads its clock here, then waits for the hold while a
    // tick a moment later takes it first.
    let read = s.core.clock.wall();
    let counted = || {
        let since = read - p.request_retention;
        let sent = s.rel.request_addresses(&Mailbox::login("bob"), since, None);
        sent.unwrap().len()
    };
    assert_eq!(counted(), 1);
    s.core.clock.advance(Duration::from_secs(2));
    s.core.owed_tick();
    assert_eq!(counted(), 1, "still there for the request to count");
}

/// A server on the account store whose `root` may delete accounts, with
/// `alice` and `bob`, bob by `bob` as its mailbox, and `root`'s session.
fn deleting(bob: Mailbox) -> (Server, Arc<Accounts>, Uid) {
    deleting_with(bob, JobStores::default(), |core| core)
}

/// [`deleting`], the jobs of its deletes applied to `stores`, its core
/// built on by `with`.
fn deleting_with(
    bob: Mailbox,
    stores: JobStores,
    with: impl FnOnce(Core) -> Core,
) -> (Server, Arc<Accounts>, Uid) {
    let root = messaging_bits().with(bit::DELETE_USERS);
    let db = Arc::new(MemoryDb::new());
    let mut parts = account_parts("root", root, None);
    parts.extend(account_parts("alice", messaging_bits(), None));
    let deleter = messaging_bits().with(bit::DELETE_USERS);
    parts.extend(account_parts("bob", deleter, bob.fingerprint));
    let tx = crate::account_store::StoreTx {
        expect: Vec::new(),
        parts,
    };
    db.commit(&tx).unwrap();
    let accounts = Accounts::for_test(db.clone());
    let (rel, inbox) = (db.relationships.clone(), db.inbox.clone());
    let fail = Arc::new(crate::relationships::failing::Failing::new(rel.clone()));
    let core = Core::new()
        .with_inbox(inbox.clone(), accounts.clone(), InboxPolicy::default())
        .with_relationships(fail.clone())
        .with_messaging(policy())
        .with_admin(accounts.clone());
    let core = with(core).with_job_writers(db.clone(), stores);
    accounts
        .install_through(core.job_outbox().unwrap())
        .unwrap();
    let s = Server {
        core: Arc::new(core),
        rel,
        fail,
        inbox,
        db,
    };
    let (r, _) = attach_as(&s.core, "root", root, "10.0.0.9");
    (s, accounts, r)
}

/// The owed tick run until the jobs of every delete are done.
fn finish_deletes(s: &Server, accounts: &Accounts) {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while accounts.undone_jobs(&StoreName::ALL) > 0 {
        assert!(std::time::Instant::now() < until, "never finished");
        s.core.owed_tick();
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A session of `m`'s account, by its identity where it links one.
fn session_of(core: &Core, m: &Mailbox) -> (Uid, Events) {
    let (uid, mut rx) = match m.fingerprint {
        Some(fp) => attach_identified(core, &m.login, fp),
        None => attach_as(core, &m.login, messaging_bits(), "10.0.0.2"),
    };
    core.friends_roster(uid).unwrap();
    drain(&mut rx);
    (uid, rx)
}

/// A session keyed by `m` whatever its account is now, given no account
/// for its attach to check: what an act must refuse even so.
fn attach_stale(core: &Core, m: &Mailbox) -> (Uid, Events) {
    match m.fingerprint {
        Some(fp) => attach_identified(core, &m.login, fp),
        None => attach_as(core, &m.login, messaging_bits(), "10.0.0.2"),
    }
}

/// Every row the store holds naming `of`, either way.
fn rows_naming(s: &Server, of: &Mailbox) -> Vec<crate::relationships::Relationship> {
    let now = s.core.clock.wall();
    let mut rows = s.rel.relationships(of, now).unwrap();
    rows.extend(s.rel.naming(of, now).unwrap());
    rows
}

#[test]
fn a_delete_whose_reactions_cannot_be_forgotten_is_finished_by_a_later_tick() {
    use crate::account::AccountAdmin;
    use crate::history::{conformance, ChatLog};
    let log = Arc::new(crate::history::faulty::FaultyLog::default());
    let stores = JobStores {
        history: Some(Arc::new(crate::outbox::Marked::new(
            log.clone() as Arc<dyn ChatLog>
        ))),
        ..JobStores::default()
    };
    let (s, accounts, root) = deleting_with(Mailbox::login("bob"), stores, |core| {
        core.with_history(log.clone(), Default::default())
    });
    let line = log.append(&conformance::line(1)).unwrap();
    conformance::react(&*log, &Mailbox::login("bob"), line, "\u{1F44D}", true, 1);
    let held = || log.reactors_on(&[line]).unwrap().len();
    // Its history job undone is what is left of the delete.
    let unfinished = || accounts.undone_jobs(&[StoreName::History]);
    log.fail("forget_reactions", true);
    s.core.account_delete(root, "bob").unwrap();
    assert!(accounts.read_account("bob").is_err(), "gone");
    // Tried at a tick while its store fails: kept, and left undone.
    s.core.owed_tick();
    assert_eq!(unfinished(), 1, "unfinished");
    assert_eq!(held(), 1, "its reaction kept");
    log.fail("forget_reactions", false);
    // Past the writer's wait before it tries a failed job again.
    s.core.clock.advance(Duration::from_secs(61));
    s.core.owed_tick();
    assert_eq!(unfinished(), 0, "finished by the tick");
    assert_eq!(held(), 0, "with its reaction");
}

#[test]
fn a_login_given_again_keeps_what_its_new_account_makes_across_every_tick() {
    for bob in [Mailbox::login("bob"), Mailbox::identified("bob", [7; 32])] {
        let (s, accounts, root) = deleting(bob.clone());
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = session_of(&s.core, &bob);
        friends(&s, a, &mut ra, b, &mut rb);
        // Whatever a delete over a failing store leaves, the account is
        // gone once one is answered done.
        s.fail.fail_from(1);
        let refused = s.core.account_delete(root, "bob").is_err();
        s.fail.fail_nth(0);
        if refused {
            s.core.account_delete(root, "bob").unwrap();
        }
        // Its login is given again once the delete is finished.
        finish_deletes(&s, &accounts);
        accounts.put(account_parts("bob", messaging_bits(), bob.fingerprint));
        let (b, _rb) = session_of(&s.core, &bob);
        s.core.inbox_block(b, "alice", true).unwrap();
        for _ in 0..3 {
            s.core.owed_tick();
            s.core.clock.advance(Duration::from_secs(3600));
        }
        assert!(
            s.rel.is_blocked(&bob, &Mailbox::login("alice")).unwrap(),
            "{bob:?}: the new account's block stands"
        );
    }
}

#[test]
fn a_session_that_deletes_its_own_account_is_ended_and_has_no_part_in_the_next_one() {
    for bob in [Mailbox::login("bob"), Mailbox::identified("bob", [7; 32])] {
        let (s, accounts, _) = deleting(bob.clone());
        let (a, _ra) = messenger(&s.core, "alice");
        let (b, mut rb) = session_of(&s.core, &bob);
        let deleter = messaging_bits().with(bit::DELETE_USERS);
        s.core
            .roster
            .lock()
            .unwrap()
            .users
            .get_mut(&b)
            .unwrap()
            .access = deleter;
        s.core.account_delete(b, "bob").unwrap();
        assert!(drain(&mut rb).contains(&Event::Kicked), "{bob:?}");
        assert!(s.core.friend_add(b, "alice", None).is_err(), "{bob:?}: ask");
        assert!(
            s.core.inbox_block(b, "alice", true).is_err(),
            "{bob:?}: block"
        );
        assert_eq!(rows_naming(&s, &bob), [], "{bob:?}: no row");
        assert_eq!(state_of(&s.core, a, "bob"), None, "{bob:?}");
        // Its connection not closed yet when the login is given again.
        finish_deletes(&s, &accounts);
        let sends = AccessBits::empty().with(bit::SEND_MSGS);
        accounts.put(account_parts("bob", sends, bob.fingerprint));
        let sent = (s.core).msg_login(a, "bob", "for the next".into(), None, None);
        assert!(
            matches!(sent, Ok(crate::MsgOutcome::Queued(_))),
            "{bob:?}: {sent:?}"
        );
        assert_eq!(drain(&mut rb), [], "{bob:?}: what is the next one's");
    }
}

#[test]
fn a_session_on_the_roster_after_its_accounts_delete_writes_nothing_under_it() {
    for bob in [Mailbox::login("bob"), Mailbox::identified("bob", [7; 32])] {
        let (s, _, root) = deleting(bob.clone());
        let (_a, _ra) = messenger(&s.core, "alice");
        s.core.account_delete(root, "bob").unwrap();
        let (b, _rb) = attach_stale(&s.core, &bob);
        let before = stored_under(&s, &bob);
        assert_eq!(stale_acts(&s, b), [""; 0], "{bob:?}: every act refused");
        assert_eq!(stored_under(&s, &bob), before, "{bob:?}: nothing written");
    }
}

/// What each act a session writes under its key did: refused once its
/// account no longer holds the key, or no longer stands.
fn stale_acts(s: &Server, b: Uid) -> Vec<&'static str> {
    let away = PresenceUpdate {
        status_text: Some(Some("away".into())),
        ..PresenceUpdate::default()
    };
    let acts = [
        ("request", s.core.friend_add(b, "alice", None).is_ok()),
        ("block", s.core.inbox_block(b, "alice", true).is_ok()),
        (
            "pm",
            (s.core)
                .msg_login(b, "alice", "hi".into(), None, None)
                .is_ok(),
        ),
        ("presence", s.core.set_presence(b, away).is_ok()),
    ];
    (acts.into_iter())
        .filter_map(|(act, done)| done.then_some(act))
        .collect()
}

/// Everything stored under `of`'s key, and the mail waiting for alice.
fn stored_under(s: &Server, of: &Mailbox) -> String {
    let account = s.rel.account(of).unwrap();
    let mail = s.core.inbox_counts_of(&Mailbox::login("alice"));
    format!("{:?} {account:?} {mail:?}", rows_naming(s, of))
}

#[test]
fn a_message_to_a_friend_says_the_senders_identity_was_given_up() {
    let bob = Mailbox::identified("bob", [7; 32]);
    let (s, _, _) = deleting(bob.clone());
    let (_a, _ra) = messenger(&s.core, "alice");
    let (b, _rb) = session_of(&s.core, &bob);
    let now = std::time::SystemTime::now();
    s.rel.befriend(&bob, &Mailbox::login("alice"), now).unwrap();
    let send = || s.core.msg_login(b, "alice", "hi".into(), None, None);
    assert!(send().is_ok());
    unlink(&s, &[7; 32]);
    assert_eq!(send().err(), Some(crate::ChatError::IdentityGivenUp));
}

#[test]
fn an_unlinked_identitys_session_writes_nothing_more_under_it() {
    let bob = Mailbox::identified("bob", [7; 32]);
    let (s, _, _) = deleting(bob.clone());
    let (_a, _ra) = messenger(&s.core, "alice");
    let (b, _rb) = session_of(&s.core, &bob);
    let before = stored_under(&s, &bob);
    unlink(&s, &[7; 32]);
    assert_eq!(stale_acts(&s, b), [""; 0], "every act refused");
    assert_eq!(
        stored_under(&s, &bob),
        before,
        "nothing written under the key"
    );
    assert_eq!(
        s.core.friend_add(b, "alice", None),
        Err(MessagingError::NotDeviceProved),
        "refused as an unproved session is"
    );
}

/// An unlink's copy of a block ends what its account's login alone had with
/// the blocker, as a block does, and shows the blocker the new entry.
#[test]
fn an_unlinks_copy_of_a_block_ends_what_the_login_had_and_is_told() {
    let bob = Mailbox::identified("bob", [7; 32]);
    let (s, _, _) = deleting(bob.clone());
    let (a, mut ra) = messenger(&s.core, "alice");
    let (alice, bare) = (Mailbox::login("alice"), Mailbox::login("bob"));
    let now = std::time::SystemTime::now();
    s.core.inbox_block(a, "bob", true).unwrap();
    s.rel.befriend(&alice, &bare, now).unwrap();
    drain(&mut ra);
    unlink(&s, &[7; 32]);
    let told = [("bob".to_string(), RosterState::Blocked)];
    assert_eq!(entries(&drain(&mut ra)), told);
    let row = |x, y| s.rel.relationship(x, y, now).unwrap();
    let kept = row(&alice, &bare).unwrap();
    assert!(kept.blocked_at.is_some() && kept.friendship.is_none());
    assert_eq!(row(&bare, &alice), None);
    assert!(s.rel.is_blocked(&alice, &bob).unwrap(), "the key's stands");
}

/// The key `fp` unlinked from its account, as the identity layer unlinks.
fn unlink(s: &Server, fp: &[u8; 32]) {
    let unlinked = s.core.account_unlink(fp, None);
    assert!(matches!(unlinked, Ok(crate::UnlinkOutcome::Unlinked(_))));
}

#[test]
fn a_session_acts_under_its_key_only_while_its_account_links_it() {
    const KEY: [u8; 32] = [7; 32];
    for proves in [false, true] {
        let as_read = match proves {
            true => Mailbox::login("bob"),
            false => Mailbox::identified("bob", KEY),
        };
        let (s, accounts, _) = deleting(as_read.clone());
        let b = if proves {
            // A device proved before the session joins gives it a key its
            // login did not read, linked since.
            let (b, _rb) = unannounced(
                &s.core,
                "bob",
                messaging_bits(),
                "10.0.0.2",
                crate::Transport::default(),
                false,
            );
            let tag = crate::roster::IdentityTag {
                fingerprint: KEY,
                device: [9; 32],
                handle: None,
                quiet_until: None,
                signs: false,
                can_sign: true,
                device_expires: 0,
                device_epoch: 0,
                sealed: None,
                device_cert: None,
            };
            assert!(!s.core.device_proved(b, tag.clone()), "never linked");
            let linked = s.core.account_link_proving("bob", &KEY, true, Some(b));
            assert!(matches!(linked, Ok(crate::LinkOutcome::Linked(_))));
            assert_eq!(
                s.core.friend_act(b).map(drop),
                Err(MessagingError::NotDeviceProved),
                "linked, and not yet proved"
            );
            assert!(s.core.device_proved(b, tag));
            s.core.announce(b);
            s.core.friends_roster(b).unwrap();
            b
        } else {
            session_of(&s.core, &as_read).0
        };
        let act = || {
            let away = PresenceUpdate {
                status_text: Some(Some("away".into())),
                ..PresenceUpdate::default()
            };
            s.core.set_presence(b, away)
        };
        assert_eq!(act(), Ok(()), "its account's key, proved {proves}");
        // Whoever changed the link, and whether or not they told anyone.
        accounts.put(vec![crate::account_store::link::unlink("bob")]);
        assert_eq!(act(), Err(MessagingError::NotDeviceProved), "untold");
        accounts.put(vec![TxPart::DeleteAccount("bob".into())]);
        assert_eq!(act(), Err(MessagingError::NotEnabled), "deleted untold");
    }
}

#[test]
fn a_session_that_gave_up_its_key_sends_nothing_live_either() {
    let bob = Mailbox::identified("bob", [7; 32]);
    let (s, _, _) = deleting_with(bob.clone(), JobStores::default(), |mut core| {
        core.inbox_policy.max_sent_per_day = 1;
        core
    });
    let (a, _ra) = messenger(&s.core, "alice");
    let (g, _rg) = guest_at(&s.core, "10.0.1.1");
    let (b, _rb) = session_of(&s.core, &bob);
    let stored = s.core.msg(b, a, "stored".into(), None, None);
    assert!(stored.is_ok(), "{stored:?}");
    unlink(&s, &[7; 32]);
    for (to, path) in [(a, "past its quota"), (g, "to a guest")] {
        let sent = s.core.msg(b, to, "hi".into(), None, None);
        assert_eq!(
            sent.map(|_| ()),
            Err(crate::ChatError::IdentityGivenUp),
            "{path}"
        );
    }
}

#[test]
fn a_session_admitted_under_a_key_being_rotated_away_writes_nothing_under_it() {
    let old = Mailbox::identified("bob", [7; 32]);
    let (s, _, _) = deleting(old.clone());
    let (_a, _ra) = messenger(&s.core, "alice");
    let parked = s.core.rotated.arm("done");
    std::thread::scope(|t| {
        let rotating = t.spawn(|| s.rotate(&[7; 32], &[8; 32]).unwrap());
        parked.arrived();
        // On the roster once everything has moved.
        let (b, _rb) = attach_stale(&s.core, &old);
        let before = stored_under(&s, &old);
        let done = stale_acts(&s, b);
        let after = stored_under(&s, &old);
        parked.release();
        rotating.join().unwrap();
        assert_eq!(done, [""; 0], "every act refused");
        assert_eq!(after, before, "nothing written under the old key");
    });
}

#[test]
fn a_login_that_read_its_account_before_its_key_rotated_away_is_refused() {
    let (s, accounts, _) = deleting(Mailbox::identified("bob", [7; 32]));
    let read = accounts.stamped("bob");
    s.rotate(&[7; 32], &[8; 32]).unwrap();
    let attach = |key| {
        s.core.attach(AttachInfo {
            account: Some(Box::new(read.clone())),
            identity: Some(key),
            ..crate::roster::test_attach_info("bob", messaging_bits())
        })
    };
    let refused = attach([7; 32]).map(|(uid, _)| uid);
    assert!(
        matches!(refused, Err(crate::AttachRefused::Relinked)),
        "under the old key: {refused:?}"
    );
    assert!(attach([8; 32]).is_ok(), "under the new");
}

#[test]
fn an_act_that_found_an_account_before_its_delete_writes_nothing_naming_it() {
    for act in ["block", "request"] {
        let bob = Mailbox::login("bob");
        let (s, accounts, root) = deleting(bob.clone());
        let (a, _ra) = taker(&s.core, "alice");
        let (b, _rb) = taker(&s.core, "bob");
        if act == "request" {
            s.core.requests_list(a).unwrap();
            s.core.requests_list(b).unwrap();
        }
        // Waiting once it has found the account, before it holds anything.
        let parked = accounts.park.arm("by login");
        let done = std::thread::scope(|t| {
            let acting = t.spawn(|| match act {
                "block" => s.core.inbox_block(a, "bob", true).is_ok(),
                _ => s
                    .core
                    .im_send_login(a, "bob", "hi".into(), None, None, &[])
                    .is_ok(),
            });
            parked.arrived();
            s.core.account_delete(root, "bob").unwrap();
            parked.release();
            acting.join().unwrap()
        });
        assert!(!done, "{act}: refused");
        assert_eq!(rows_naming(&s, &bob), [], "{act}: no row");
        let alice = Requester::Account(Mailbox::login("alice"));
        assert_eq!(
            s.rel
                .recipients_since(&alice, std::time::UNIX_EPOCH)
                .unwrap(),
            0,
            "{act}: no request counted to it"
        );
    }
}

#[test]
fn a_clear_of_what_a_deleted_account_left_waiting_holds_nothing_naming_it() {
    let bob = Mailbox::login("bob");
    let (s, accounts, _) = deleting(bob.clone());
    let (a, _ra) = taker(&s.core, "alice");
    let (b, _rb) = taker(&s.core, "bob");
    s.core.requests_list(a).unwrap();
    s.core
        .im_send_login(b, "alice", "hi".into(), None, None, &[])
        .unwrap();
    // Its relationships purged and its row gone, its mail not yet: built
    // from the store's parts, as no delete leaves it.
    s.core.end_session(b);
    accounts.put(vec![TxPart::DeleteAccount("bob".into())]);
    s.core
        .purge_relationships(&s.core.friend_writes(), &bob)
        .unwrap();
    s.core.requests_clear(a, None, None).unwrap();
    let held = s.rel.is_held(
        &Mailbox::login("alice"),
        &Requester::Account(bob),
        s.core.clock.wall(),
    );
    assert!(!held.unwrap(), "no hold for a later bob to meet");
}

#[test]
fn a_purge_tells_each_entry_it_takes_by_both_of_the_accounts_mailboxes() {
    let s = server(&["bob"]);
    let (b, mut rb) = messenger(&s.core, "bob");
    let (keyed, bare) = (Mailbox::identified("dave", [9; 32]), Mailbox::login("dave"));
    let now = s.core.clock.wall();
    s.rel.befriend(&Mailbox::login("bob"), &keyed, now).unwrap();
    s.rel
        .set_blocked(&Mailbox::login("bob"), &bare, true, now)
        .unwrap();
    let shown = |core: &Core| {
        let roster = core.friends_roster(b).unwrap();
        let dave = roster.iter().filter(|e| e.login == "dave");
        dave.map(|e| e.fingerprint).collect::<Vec<_>>()
    };
    let before = shown(&s.core);
    drain(&mut rb);
    s.core
        .purge_relationships(&s.core.friend_writes(), &keyed)
        .unwrap();
    let mut told: Vec<_> = drain(&mut rb)
        .into_iter()
        .filter_map(|e| match e {
            Event::FriendEntry(e) if e.state == RosterState::Removed => Some(e.fingerprint),
            _ => None,
        })
        .collect();
    let mut want = before;
    told.sort();
    want.sort();
    assert_eq!(want.len(), 2, "both shown before");
    assert_eq!(told, want, "each told gone");
}

#[test]
fn a_purge_finds_the_rows_a_rotation_moved() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let s = server(&["alice"]);
    let now = s.core.clock.wall();
    let alice = Mailbox::login("alice");
    s.rel
        .befriend(&Mailbox::identified("bob", old), &alice, now)
        .unwrap();
    s.rel.rotate(&old, &new).unwrap();
    let bob = Mailbox::identified("bob", old);
    s.core
        .purge_relationships(&s.core.friend_writes(), &bob)
        .unwrap();
    assert_eq!(s.rel.relationships(&alice, now).unwrap(), [], "none left");
}

#[test]
fn a_rotation_waiting_on_a_delete_finds_nothing_left_to_move() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    let bob = Mailbox::identified("bob", old);
    let (s, accounts, root) = deleting(bob.clone());
    let now = s.core.clock.wall();
    let alice = Mailbox::login("alice");
    s.rel.befriend(&bob, &alice, now).unwrap();
    // The delete waits before its commit, under its hold.
    let parked = accounts.park.arm("delete");
    std::thread::scope(|t| {
        let deleting = t.spawn(|| s.core.account_delete(root, "bob"));
        parked.arrived();
        let rotating = t.spawn(|| s.rotate(&old, &new));
        std::thread::sleep(Duration::from_millis(100));
        parked.release();
        deleting.join().unwrap().unwrap();
        // Refused while the delete's purge is owed, or made after it.
        let _ = rotating.join().unwrap();
    });
    finish_deletes(&s, &accounts);
    s.rotate(&old, &new).unwrap();
    assert_eq!(s.rel.relationships(&alice, now).unwrap(), [], "none left");
    for key in [old, new] {
        let m = Mailbox::identified("bob", key);
        assert_eq!(s.rel.relationships(&m, now).unwrap(), [], "{key:?}");
    }
}

#[test]
fn a_purge_leaves_the_rows_of_an_account_linking_the_key_its_own_moved_to() {
    let (a_key, b_key) = ([4u8; 32], [5u8; 32]);
    let bob = Mailbox::identified("bob", a_key);
    let (s, accounts, root) = deleting(bob.clone());
    let xena = Mailbox::identified("xena", b_key);
    accounts.put(account_parts("xena", messaging_bits(), Some(b_key)));
    let (a, mut ra) = messenger(&s.core, "alice");
    let alice = Mailbox::login("alice");
    let now = s.core.clock.wall();
    s.rel.befriend(&bob, &alice, now).unwrap();
    // Bob's key rotated into xena's, his link left where it was.
    s.rel.rotate(&a_key, &b_key).unwrap();
    s.rel
        .set_blocked(&xena, &Mailbox::login("carol"), true, now)
        .unwrap();
    let held = |s: &Server| s.rel.relationships(&xena, now).unwrap();
    let before = held(&s);
    assert!(!before.is_empty());
    s.core.friends_roster(a).unwrap();
    drain(&mut ra);

    s.core.account_delete(root, "bob").unwrap();
    assert_eq!(held(&s), before, "xena's rows are her own");
    assert_eq!(
        entries(&drain(&mut ra)),
        [],
        "and alice told nothing of them"
    );
}

/// `send` from `a` to bob, by bob's session `b` for a private message by
/// uid: whether it was refused as a recipient no longer there.
fn send_to_bob(s: &Server, send: &str, a: Uid, b: Uid) -> bool {
    let (im, pm) = (
        MessagingError::AccountNotFound,
        crate::ChatError::NoSuchUser,
    );
    match send {
        "im" => s.core.im_send(a, "bob", "hi".into(), None, None) == Err(im),
        "pm by uid" => s.core.msg(a, b, "hi".into(), None, None) == Err(pm),
        _ => s.core.msg_login(a, "bob", "hi".into(), None, None) == Err(pm),
    }
}

/// A server where bob, under `old`, is on and alice may send him `send`:
/// an instant message as his friend, or mail where he is outside
/// messaging. And root's session, which may delete him.
fn sending_to_bob(old: [u8; 32], send: &str) -> (Server, Arc<Accounts>, [Uid; 3], Events) {
    let bob = Mailbox::identified("bob", old);
    let (s, accounts, root) = deleting(bob.clone());
    let (a, _) = messenger(&s.core, "alice");
    let (b, rb) = session_of(&s.core, &bob);
    match send {
        "im" => {
            let now = s.core.clock.wall();
            s.rel.befriend(&bob, &Mailbox::login("alice"), now).unwrap();
        }
        _ => {
            let only = AccessBits::empty().with(bit::SEND_MSGS);
            let row = crate::accounts::row_granting("bob", only);
            accounts.put(vec![TxPart::UpdateAccount(row)]);
        }
    }
    (s, accounts, [a, b, root], rb)
}

#[test]
fn a_send_that_found_its_recipient_before_a_rotation_or_a_delete_strands_nothing() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    for act in ["rotate", "delete"] {
        for send in ["im", "pm by uid", "pm by login"] {
            let (s, _, [a, b, root], _rb) = sending_to_bob(old, send);
            // Waiting once it has found bob's account, as the last thing
            // it asks before it writes.
            let parked = s.fail.park.arm(match send {
                "im" => "relationship",
                _ => "is_blocked",
            });
            let refused = std::thread::scope(|t| {
                let sending = t.spawn(|| send_to_bob(&s, send, a, b));
                parked.arrived();
                match act {
                    "rotate" => s.rotate(&old, &new).unwrap(),
                    _ => s.core.account_delete(root, "bob").unwrap(),
                }
                parked.release();
                sending.join().unwrap()
            });
            // Mail to an account by its login is stored for the key it
            // links now; any other names who is there no more.
            let follows = (act, send) == ("rotate", "pm by login");
            assert_eq!(refused, !follows, "{act}, {send}");
            let to: Vec<_> = (s.inbox.all().into_iter())
                .map(|m| m.recipient.fingerprint)
                .collect();
            let want = if follows { vec![Some(new)] } else { vec![] };
            assert_eq!(to, want, "{act}, {send}");
        }
    }
}

/// Every line and message a session makes keeps the identity the session
/// proved when it was made: none for a password session of a linked
/// account, whose link is not a proof, and the key for one that logged
/// in with it or has since proved a device, and keeps it across a
/// resume.
#[test]
fn what_a_session_makes_keeps_the_identity_it_proved_and_no_other() {
    use crate::history::ChatLog;
    let key = |n: u8| [n; 32];
    let tag = crate::roster::IdentityTag {
        fingerprint: key(1),
        device: [9; 32],
        handle: None,
        quiet_until: None,
        signs: false,
        can_sign: true,
        device_expires: 0,
        device_epoch: 0,
        sealed: None,
        device_cert: None,
    };
    let proved = crate::Transport {
        identity: Some(tag.clone()),
        ..Default::default()
    };
    for (case, transport, proves_later, kept) in [
        (
            "a password session",
            crate::Transport::default(),
            false,
            None,
        ),
        ("an identity login", proved, false, Some(key(1))),
        (
            "a device proved",
            crate::Transport::default(),
            true,
            Some(key(1)),
        ),
    ] {
        let mail_only = AccessBits::empty().with(bit::SEND_MSGS);
        let dir = Directory(vec![
            (Mailbox::identified("alice", key(1)), messaging_bits()),
            (Mailbox::identified("bob", key(2)), messaging_bits()),
            (Mailbox::identified("carol", key(3)), messaging_bits()),
            (Mailbox::identified("dave", key(4)), mail_only),
        ]);
        let db = Arc::new(MemoryDb::new());
        let (rel, inbox) = (db.relationships.clone(), db.inbox.clone());
        let fail = Arc::new(crate::relationships::failing::Failing::new(rel.clone()));
        let log = Arc::new(crate::history::MemoryLog::default());
        let core = Core::new()
            .with_inbox(inbox.clone(), Arc::new(dir), InboxPolicy::default())
            .with_relationships(fail.clone())
            .with_messaging(policy())
            .with_history(log.clone(), crate::history::HistoryPolicy::default());
        let s = Server {
            core: Arc::new(core),
            rel,
            fail,
            inbox,
            db,
        };
        let (a, mut ra) = attach_identified_on(&s.core, "alice", key(1), transport);
        s.core.friends_roster(a).unwrap();
        if proves_later {
            assert!(s.core.device_proved(a, tag.clone()), "{case}");
        }
        let (b, mut rb) = attach_identified(&s.core, "bob", key(2));
        s.core.friends_roster(b).unwrap();
        let (c, _rc) = attach_identified(&s.core, "carol", key(3));
        friends(&s, a, &mut ra, b, &mut rb);
        for uid in [a, c] {
            s.core
                .set_presence(
                    uid,
                    PresenceUpdate {
                        takes_requests: Some(true),
                        ..Default::default()
                    },
                )
                .unwrap();
        }
        let heard = s.core.im_send(b, "alice", "hi".into(), None, None).unwrap();
        s.core.end_session(b);
        assert!(s.core.connection_lost(a, 4), "{case}: detached");
        assert!(
            !matches!(s.core.resume(a, 0), crate::Resume::Gone),
            "{case}: resumed"
        );

        s.core.chat_public(a, "a line".into(), 0, None).unwrap();
        s.core.im_ack(a, "bob", &heard.guid, true).unwrap();
        s.core
            .im_send(a, "bob", "an im".into(), None, None)
            .unwrap();
        send(&s.core, a, "carol", "a request").unwrap();
        send(&s.core, a, "dave", "mail").unwrap();

        let page = log
            .query(&crate::history::HistoryQuery {
                channel: 0,
                before: None,
                after: None,
                limit: 50,
            })
            .unwrap();
        let mut made: Vec<(String, Option<[u8; 32]>)> = page
            .lines
            .into_iter()
            .map(|l| (l.text, l.from_proved))
            .collect();
        made.extend(
            s.inbox
                .all()
                .into_iter()
                .filter(|m| m.sender.as_ref().is_some_and(|m| m.login == "alice"))
                .map(|m| match m.kind {
                    MessageKind::Message => (m.body, m.sender_proved),
                    _ => ("a receipt".into(), m.sender_proved),
                }),
        );
        made.sort();
        let want: Vec<(String, Option<[u8; 32]>)> =
            ["a line", "a receipt", "a request", "an im", "mail"]
                .into_iter()
                .map(|t| (t.into(), kept))
                .collect();
        assert_eq!(made, want, "{case}");
    }
}

#[test]
fn a_receipt_or_typing_that_found_a_friendship_before_it_ended_reaches_nobody() {
    for end in ["none", "block", "unfriend"] {
        for what in ["read", "delivered", "typing"] {
            let s = server(&["alice", "bob"]);
            let (a, mut ra) = messenger(&s.core, "alice");
            let (b, mut rb) = messenger(&s.core, "bob");
            friends(&s, a, &mut ra, b, &mut rb);
            let sent = s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
            drain(&mut ra);
            // Waiting once it has found the two friends.
            let parked = s.fail.park.arm("relationship");
            std::thread::scope(|t| {
                let telling = t.spawn(|| match what {
                    "typing" => s.core.im_typing(b, "alice", true),
                    _ => s.core.im_ack(b, "alice", &sent.guid, what == "read"),
                });
                parked.arrived();
                match end {
                    "none" => {}
                    "block" => s.core.inbox_block(b, "alice", true).unwrap(),
                    _ => s.core.friend_remove(a, "bob").unwrap(),
                }
                parked.release();
                telling.join().unwrap().unwrap();
            });
            let heard = drain(&mut ra)
                .into_iter()
                .filter(|e| matches!(e, Event::Receipt { .. } | Event::Typing { .. }))
                .count();
            let told = usize::from(end == "none");
            assert_eq!(heard, told, "{end}, {what}: heard by friends alone");
        }
    }
}

#[test]
fn a_read_that_found_its_sender_before_a_rotation_or_a_delete_keeps_nothing() {
    let (old, new) = ([4u8; 32], [5u8; 32]);
    for act in ["none", "rotate", "delete"] {
        let (s, _, [a, b, root], _rb) = sending_to_bob(old, "im");
        let sent = s.core.im_send(b, "alice", "hi".into(), None, None).unwrap();
        // Away, so the read is kept for him.
        s.core.end_session(b);
        let parked = s.fail.park.arm("relationship");
        std::thread::scope(|t| {
            let acking = t.spawn(|| s.core.im_ack(a, "bob", &sent.guid, true));
            parked.arrived();
            match act {
                "none" => {}
                "rotate" => s.rotate(&old, &new).unwrap(),
                _ => s.core.account_delete(root, "bob").unwrap(),
            }
            parked.release();
            acking.join().unwrap().unwrap();
        });
        let kept: Vec<_> = (s.inbox.all().into_iter())
            .filter(|m| m.kind == MessageKind::ReadReceipt)
            .map(|m| m.recipient)
            .collect();
        let kept_for = match act {
            "none" => vec![Mailbox::identified("bob", old)],
            _ => vec![],
        };
        assert_eq!(kept, kept_for, "{act}: kept for bob as long as he is there");
    }
}

#[test]
fn an_instant_message_past_the_quota_that_found_a_friendship_before_it_ended_reaches_nobody() {
    for end in ["none", "unfriend"] {
        let quota = InboxPolicy {
            max_sent_per_day: 1,
            ..InboxPolicy::default()
        };
        let dir = Directory(
            ["alice", "bob"]
                .iter()
                .map(|l| (Mailbox::login(*l), messaging_bits()))
                .collect(),
        );
        let s = server_of(dir, policy(), quota, None);
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        friends(&s, a, &mut ra, b, &mut rb);
        s.core
            .im_send(a, "bob", "stored".into(), None, None)
            .unwrap();
        drain(&mut rb);
        let parked = s.fail.park.arm("relationship");
        let im = std::thread::scope(|t| {
            let im = t.spawn(|| s.core.im_send(a, "bob", "live".into(), None, None));
            parked.arrived();
            if end == "unfriend" {
                s.core.friend_remove(b, "alice").unwrap();
            }
            parked.release();
            im.join().unwrap()
        });
        let heard = drain(&mut rb)
            .into_iter()
            .filter(|e| matches!(e, Event::Msg { .. } | Event::Im(_)))
            .count();
        match end {
            "none" => assert_eq!((im.is_ok(), heard), (true, 1), "sent live"),
            _ => assert_eq!(
                (im, heard),
                (Err(MessagingError::AccountNotFound), 0),
                "refused, and bob hears nothing"
            ),
        }
    }
}

#[test]
fn what_found_a_friendship_is_told_before_it_ends_or_not_at_all() {
    let thumbs = crate::ReactionKey::emoji("\u{1F44D}").unwrap();
    for site in ["send", "roster read", "react", "reactions at a roster read"] {
        for end in ["none", "block", "unfriend"] {
            let s = reacting(&["alice", "bob"], crate::ReactionPolicy::default());
            let (a, mut ra) = reactor(&s.core, "alice", true);
            let (b, mut rb) = reactor(&s.core, "bob", true);
            friends(&s, a, &mut ra, b, &mut rb);
            let hears = |on: bool| {
                let mut r = s.core.roster.lock().unwrap();
                r.users.get_mut(&b).unwrap().info.transport.reactions = on;
            };
            match site {
                // Handed over and not acknowledged, so handed over again.
                "roster read" => drop(s.core.im_send(a, "bob", "hi".into(), None, None).unwrap()),
                "reactions at a roster read" => {
                    hears(false);
                    let react = s.core.react_im(a, &im_on("bob", 1), "bob", &thumbs, true);
                    react.unwrap();
                    hears(true);
                }
                _ => {}
            }
            drain(&mut rb);
            // The last relation read before the tell, the `nth` call of
            // `point`: a send's after its own check of the friendship, and
            // a reaction's after the block check of its caller's.
            let (point, nth) = match site {
                "send" => ("relationship", 2),
                "roster read" => ("relationship", 1),
                "react" => ("is_blocked", 2),
                _ => ("is_blocked", 1),
            };
            let mut parked = s.fail.park.arm(point);
            std::thread::scope(|t| {
                let telling = t.spawn(|| match site {
                    "send" => drop(s.core.im_send(a, "bob", "hi".into(), None, None).unwrap()),
                    "react" => (s.core)
                        .react_im(a, &im_on("bob", 1), "bob", &thumbs, true)
                        .unwrap(),
                    _ => drop(s.core.friends_roster(b).unwrap()),
                });
                parked.arrived();
                for _ in 1..nth {
                    let next = s.fail.park.arm(point);
                    parked.release();
                    parked = next;
                    parked.arrived();
                }
                let ending = || match end {
                    "block" => s.core.inbox_block(b, "alice", true).unwrap(),
                    "unfriend" => s.core.friend_remove(a, "bob").unwrap(),
                    _ => {}
                };
                // The relation is read and bob not yet told: the ending
                // lands now unless what it is written under is held, and
                // then it waits for the tell.
                let free = !s.core.friend_writes.is_held();
                let waiting = match free {
                    true => {
                        ending();
                        None
                    }
                    false => Some(t.spawn(ending)),
                };
                parked.release();
                telling.join().unwrap();
                if let Some(w) = waiting {
                    w.join().unwrap();
                }
            });
            let heard = drain(&mut rb);
            let told = |evs: &[Event]| {
                let told = |e: &&Event| match site {
                    "send" | "roster read" => matches!(e, Event::Im(_)),
                    _ => matches!(e, Event::ReactionsChanged(_)),
                };
                evs.iter().filter(told).count()
            };
            let ended = (heard.iter())
                .position(|e| matches!(e, Event::FriendEntry(_)))
                .unwrap_or(heard.len());
            assert_eq!(ended < heard.len(), end != "none", "{site}, {end}: ended");
            let (before, after) = heard.split_at(ended);
            assert_eq!(
                (told(before), told(after)),
                (1, 0),
                "{site}, {end}: told while the two are friends alone"
            );
        }
    }
}

#[test]
fn an_instant_message_flushed_as_mail_is_told_before_its_friendship_ends_or_not_at_all() {
    for site in ["login flush", "private message"] {
        for end in ["none", "block", "unfriend"] {
            let park = Arc::new(Park::default());
            let dir = Directory(
                ["alice", "bob", "carol"]
                    .iter()
                    .map(|l| (Mailbox::login(*l), messaging_bits()))
                    .collect(),
            );
            let s = server_of(
                Holding(dir, park.clone()),
                policy(),
                InboxPolicy::default(),
                None,
            );
            let (alice, bob) = (Mailbox::login("alice"), Mailbox::login("bob"));
            s.rel.befriend(&alice, &bob, s.core.clock.wall()).unwrap();
            let (a, _ra) = messenger(&s.core, "alice");
            let (c, _rc) = attach_as(&s.core, "carol", messaging_bits(), "10.0.0.3");
            s.core.im_send(a, "bob", "hi".into(), None, None).unwrap();
            // A session that does not speak the friend family, handed
            // what waited as mail.
            let (b, mut rb) = attach_as(&s.core, "bob", messaging_bits(), "10.0.0.2");
            drain(&mut rb);
            // The sender's reply address, read after the gate's read and
            // before the tell: a private message's second, after its check
            // that its recipient is still the account it found.
            let nth = if site == "login flush" { 1 } else { 2 };
            let mut parked = park.arm("inbox_account");
            let ended_first = std::thread::scope(|t| {
                let telling = t.spawn(|| match site {
                    "login flush" => drop(s.core.flush_inbox(b)),
                    _ => drop(s.core.msg(c, b, "also".into(), None, None).unwrap()),
                });
                parked.arrived();
                for _ in 1..nth {
                    let next = park.arm("inbox_account");
                    parked.release();
                    parked = next;
                    parked.arrived();
                }
                let ending = || match end {
                    "block" => s.core.inbox_block(b, "alice", true).unwrap(),
                    "unfriend" => s.core.friend_remove(a, "bob").unwrap(),
                    _ => {}
                };
                // As in the instant-message hand-overs: the ending lands
                // now unless the flush holds what it is written under.
                let free = !s.core.friend_writes.is_held();
                let waiting = match free {
                    true => {
                        ending();
                        None
                    }
                    false => Some(t.spawn(ending)),
                };
                parked.release();
                telling.join().unwrap();
                if let Some(w) = waiting {
                    w.join().unwrap();
                }
                free && end != "none"
            });
            let heard = drain(&mut rb)
                .into_iter()
                .filter(|e| {
                    matches!(e, Event::Msg { from_login: Some(l), .. } if l.as_str() == "alice")
                })
                .count();
            assert_eq!(
                heard,
                usize::from(!ended_first),
                "{site}, {end}: told while the two are friends alone"
            );
        }
    }
}

#[test]
fn a_stored_instant_message_that_found_a_friendship_before_it_ended_is_refused() {
    for end in ["none", "unfriend", "block"] {
        let gw = Arc::new(Recorder::default());
        let accounts = [("alice", messaging_bits()), ("bob", messaging_bits())];
        let s = server_notifying(policy(), &accounts, Some(gw.clone()));
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, mut rb) = messenger(&s.core, "bob");
        friends(&s, a, &mut ra, b, &mut rb);
        // Away, so the message is stored and pushed.
        s.core.connection_lost(b, 4);
        // Waiting once it has found the two friends: past the block read
        // that finds bob, then the friendship's own.
        let found_bob = s.fail.park.arm("is_blocked");
        let sent = std::thread::scope(|t| {
            let im = t.spawn(|| s.core.im_send(a, "bob", "hi".into(), None, None));
            found_bob.arrived();
            let parked = s.fail.park.arm("is_blocked");
            found_bob.release();
            parked.arrived();
            match end {
                "none" => {}
                "unfriend" => s.core.friend_remove(b, "alice").unwrap(),
                _ => s.core.inbox_block(b, "alice", true).unwrap(),
            }
            parked.release();
            im.join().unwrap()
        });
        let stored = (s.inbox.all().into_iter())
            .filter(|m| m.body == "hi")
            .count();
        let pushed = gw.0.lock().unwrap().len();
        match end {
            "none" => assert_eq!((sent.is_ok(), stored, pushed), (true, 1, 1), "stored"),
            _ => assert_eq!(
                (sent.map(|_| ()), stored, pushed),
                (Err(MessagingError::AccountNotFound), 0, 0),
                "{end}: refused, kept nowhere and pushed to nobody"
            ),
        }
    }
}

/// The next account under a deleted one's login shows none of what the
/// old one's sessions said, whether they are still closing or their
/// leaving is yet to be told.
#[test]
fn an_account_made_again_shows_none_of_the_old_ones_status() {
    for (own, closed) in [(true, false), (false, false), (false, true)] {
        let bob = Mailbox::login("bob");
        let (s, accounts, root) = deleting(bob.clone());
        let (a, mut ra) = messenger(&s.core, "alice");
        let (b, _rb) = session_of(&s.core, &bob);
        let theirs = PresenceUpdate {
            status_text: Some(Some("theirs".into())),
            ..PresenceUpdate::default()
        };
        s.core.set_presence(b, theirs).unwrap();
        {
            let mut r = s.core.roster.lock().unwrap();
            r.users.get_mut(&b).unwrap().access = messaging_bits().with(bit::DELETE_USERS);
            r.presences.debounce = Duration::from_secs(60);
        }
        (s.core.account_delete(if own { b } else { root }, "bob")).unwrap();
        if closed {
            s.core.end_session(b);
        }
        finish_deletes(&s, &accounts);
        accounts.put(account_parts("bob", messaging_bits(), None));
        let (new, mut rn) = session_of(&s.core, &bob);
        s.core.end_session(b);
        friends(&s, a, &mut ra, new, &mut rn);
        s.core
            .presence_flush(std::time::Instant::now() + Duration::from_secs(61));
        let seen = s.core.friends_roster(a).unwrap();
        let seen: Vec<_> = (seen.into_iter())
            .map(|e| (e.presence, e.status_text))
            .collect();
        let what = format!("own: {own}, closed: {closed}");
        assert_eq!(seen, [(Presence::Online, None)], "{what}");
    }
}
