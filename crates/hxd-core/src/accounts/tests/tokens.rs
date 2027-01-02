//! What the token steps of the run's sequences do not draw: who may have
//! a token, the windows, the limit, failures, and what a session ended is
//! told.

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::*;
use crate::account_store::token;
use crate::accounts::tokens::MOST;
use crate::roster::{drain, test_attach_info, AttachInfo};
use crate::{Event, Events, Uid};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn attach(s: &Served, read: StampedAccount) -> (Uid, Events) {
    let account = read.account.clone();
    let on = s.core.attach(AttachInfo {
        identity: account.identity.fingerprint,
        account: Some(Box::new(read)),
        can_detach: true,
        is_person: account.is_person(),
        transport: crate::Transport {
            persons: true,
            ..Default::default()
        },
        ..test_attach_info(&account.login, account.access)
    });
    let (uid, rx) = on.unwrap();
    s.core.announce(uid);
    (uid, rx)
}

/// A device of `login`'s remembered: what it keeps, and its session.
fn remembered(s: &Served, login: &str) -> (String, Uid, Events) {
    let mut read = s.accounts.stamped(login);
    let secret = (s.core.issue_token(&mut read, Some("Pixel".into()), None)).unwrap();
    let (uid, rx) = attach(s, read);
    assert!(s.core.session_token(uid).is_some());
    (secret.expect("a token"), uid, rx)
}

fn admits(s: &Served, login: &str, secret: &str) -> bool {
    match s.core.token_login(login, secret) {
        Ok(_) => true,
        Err(AuthError::BadProof | AuthError::NoSuchAccount) => false,
        Err(e) => panic!("{e:?}"),
    }
}

fn detached(s: &Served, uid: Uid) -> u64 {
    let serial = s.core.session_serial(uid).unwrap();
    assert!(s.core.connection_lost(uid, 8), "detached");
    serial
}

fn why(s: &Served, uid: Uid, serial: u64) -> Option<crate::EndedBy> {
    s.core.ended_by(uid, serial, Duration::from_secs(3600))
}

fn failing(s: &Served) {
    s.failing.fail.store(1, Ordering::SeqCst);
}

#[test]
fn a_token_logs_in_without_a_verify_or_a_commit() {
    let s = served();
    let (secret, _, _rx) = remembered(&s, "alice");
    let before = (s.accounts.hasher.runs(), s.accounts.outbox().places_taken());
    let (uid, _rx) = attach(&s, s.core.token_login("ALICE", &secret).unwrap());
    assert!(s.core.session_token(uid).is_some());
    let after = (s.accounts.hasher.runs(), s.accounts.outbox().places_taken());
    assert_eq!(before, after);
}

#[test]
fn only_the_token_itself_logs_in() {
    let s = served();
    let (secret, _, _rx) = remembered(&s, "alice");
    let last = secret.chars().last().unwrap();
    let other = if last == '0' { '1' } else { '0' };
    let near = format!("{}{other}", &secret[..secret.len() - 1]);
    let (head, tail) = secret.rsplit_once('.').unwrap();
    for given in [
        near,
        String::new(),
        "hxt1.".into(),
        "hxt1..".into(),
        head.into(),
        format!("{head}."),
        format!("{secret}0"),
        format!("{head}.{}", "\u{e9}".repeat(32)),
        format!("hxt2.{tail}"),
        secret[5..].into(),
    ] {
        assert!(!admits(&s, "alice", &given), "{given}");
    }
    for login in ["bob", "root", "nobody", "guest", ""] {
        assert!(!admits(&s, login, &secret), "as {login:?}");
    }
    assert!(admits(&s, "alice", &secret));
}

/// Nobody but one person with a password whose sessions may outlast a
/// connection is issued one; and one issued is refused, and not taken,
/// while its account may have none.
#[test]
fn a_token_is_for_an_account_that_may_be_remembered() {
    use crate::{admin::WriteMode, AccountEdit};
    let s = served();
    // (login, bot, a password, a key)
    for (login, bot, has_password, key) in [
        ("guest", false, true, None),
        ("kiosk", false, false, None),
        ("keyed", false, false, Some([7; 32])),
        ("robot", true, false, None),
    ] {
        let account = AccountRow { bot, ..row(login) };
        let mut parts = vec![TxPart::CreateAccount(account, UNIX_EPOCH)];
        if has_password {
            parts.push(password::set(login, PW, &Hasher::cheap(), None).unwrap());
        }
        parts.extend(key.map(|k| link::link(login, k)));
        s.accounts.put(parts);
        let mut read = s.accounts.stamped(login);
        let issued = s.core.issue_token(&mut read, None, None).unwrap();
        assert_eq!((issued, read.token), (None, None), "{login}");
    }
    let may = |on: bool| {
        let edit = AccountEdit {
            login: "alice".into(),
            extra: vec![("can_detach".into(), on)],
            ..AccountEdit::default()
        };
        (s.core.operator_account_write(&edit, WriteMode::Modify)).unwrap();
    };
    let (secret, uid, _rx) = remembered(&s, "alice");
    may(false);
    assert!(!admits(&s, "alice", &secret));
    assert!(s.core.friend_act(uid).is_ok(), "its session goes on");
    may(true);
    assert!(admits(&s, "alice", &secret));
}

/// Good for 30 days since a session last held it, and for 90 in all.
#[test]
fn a_token_lasts_while_it_is_used_and_ninety_days_at_most() {
    let s = served();
    let clock = &s.core.clock;
    let (left, uid, _rx) = remembered(&s, "alice");
    s.core.end_session(uid);
    let (kept, uid, _rx) = remembered(&s, "alice");
    for day in 1..30 {
        clock.advance(DAY);
        s.core.tokens_tick(None);
        let good = [&left, &kept].map(|t| admits(&s, "alice", t));
        assert_eq!(good, [true, true], "day {day}");
    }
    clock.advance(DAY);
    assert!(!admits(&s, "alice", &left), "refused before it is swept");
    s.core.tokens_tick(None);
    assert!(admits(&s, "alice", &kept));
    for _ in 30..90 {
        assert!(admits(&s, "alice", &kept));
        clock.advance(DAY);
        s.core.tokens_tick(None);
    }
    assert!(!admits(&s, "alice", &kept), "however much it is used");
    assert!(s.core.friend_act(uid).is_ok(), "its session goes on");
    assert_eq!(s.accounts.token_count("alice"), 1, "the held one alone");
    s.core.end_session(uid);
    s.core.tokens_tick(None);
    assert_eq!(s.accounts.token_count("alice"), 0);
}

/// A token's use is written once a day however often it is ticked, and at
/// its login for a session no tick will find.
#[test]
fn a_tokens_use_is_noted_once_a_day() {
    let s = served();
    let commits = || s.accounts.outbox().places_taken();
    let (secret, uid, _rx) = remembered(&s, "alice");
    let (_, bob, _rb) = remembered(&s, "bob");
    let before = commits();
    s.core.tokens_tick(None);
    assert_eq!(commits(), before);
    s.core.clock.advance(DAY);
    s.core.tokens_tick(Some(bob));
    assert_eq!(commits(), before + 1, "its own alone");
    for _ in 0..3 {
        s.core.tokens_tick(None);
    }
    assert_eq!(commits(), before + 2);
    s.core.end_session(uid);
    s.core.clock.advance(DAY * 29);
    assert!(admits(&s, "alice", &secret), "counted from that use");
}

/// Past the limit the one longest unused goes, a token a session holds
/// last of all.
#[test]
fn an_account_holds_so_many_tokens_the_longest_unused_going_first() {
    let s = served();
    let (held, holder, mut rx) = remembered(&s, "alice");
    let mut left = Vec::new();
    for _ in 1..MOST {
        s.core.clock.advance(Duration::from_secs(60));
        let (secret, uid, _rx) = remembered(&s, "alice");
        s.core.end_session(uid);
        left.push(secret);
    }
    assert!(left.iter().all(|t| admits(&s, "alice", t)));
    for n in 0..3 {
        s.core.clock.advance(Duration::from_secs(60));
        let (new, uid, _rx) = remembered(&s, "alice");
        s.core.end_session(uid);
        left.push(new);
        let stand: Vec<bool> = left.iter().map(|t| admits(&s, "alice", t)).collect();
        assert!(stand[..=n].iter().all(|t| !t) && stand[n + 1..].iter().all(|t| *t));
        assert!(admits(&s, "alice", &held) && s.accounts.token_count("alice") == MOST);
    }
    assert!(!drain(&mut rx).contains(&Event::SignedOut));
    // Every one held: the longest unused still goes, its session with it.
    let on: Vec<_> = (left[3..].iter())
        .map(|t| attach(&s, s.core.token_login("alice", t).unwrap()))
        .collect();
    assert_eq!(on.len(), MOST - 1);
    remembered(&s, "alice");
    assert!(!admits(&s, "alice", &held));
    assert!(drain(&mut rx).contains(&Event::SignedOut));
    assert!(s.core.friend_act(holder).is_err());
}

/// Each way a token goes ends every session that stands on it, attached
/// or detached, and no other's; refused, none is.
#[test]
fn a_token_taken_ends_its_sessions_and_no_others() {
    use crate::{admin::WriteMode, AccountEdit};
    type Take = fn(&Served, Uid) -> bool;
    let signed_out = [Event::SignedOut];
    let takes: [(&str, Take, &[Event], bool); 4] = [
        (
            "a password change",
            |s, _| {
                let edit = AccountEdit {
                    login: "alice".into(),
                    password: Some("new".into()),
                    ..AccountEdit::default()
                };
                (s.core.operator_account_write(&edit, WriteMode::Modify)).is_ok()
            },
            &signed_out,
            true,
        ),
        ("a logout", |s, uid| s.core.log_out(uid).is_ok(), &[], false),
        (
            "ended by its person",
            |s, uid| {
                let device = s.core.roster.lock().unwrap().users[&uid].device;
                s.core.device_end(uid, device).is_ok()
            },
            &[Event::Ended],
            false,
        ),
        (
            "a sign-out",
            |s, _| s.core.sign_out_accounts(Some("ALICE")).is_ok(),
            &signed_out,
            true,
        ),
    ];
    for (what, take, told, every) in takes {
        let mut s = served();
        let (secret, uid, mut rx) = remembered(&s, "alice");
        let (away, _ra) = attach(&s, s.core.token_login("alice", &secret).unwrap());
        let serial = detached(&s, away);
        let (other, beside, mut rb) = remembered(&s, "alice");
        let (theirs, _, mut rt) = remembered(&s, "bob");
        let ends = |rx: &mut Events| -> Vec<Event> {
            let ends = |e: &Event| matches!(e, Event::SignedOut | Event::Ended | Event::Kicked);
            drain(rx).into_iter().filter(ends).collect()
        };

        failing(&s);
        assert!(!take(&s, uid), "{what}: its commit failing");
        assert!(admits(&s, "alice", &secret), "{what}: failed");
        assert!(s.core.friend_act(uid).is_ok() && ends(&mut rx).is_empty());

        assert!(take(&s, uid), "{what}");
        assert!(!admits(&s, "alice", &secret), "{what}");
        assert_eq!(ends(&mut rx), told, "{what}");
        assert!(s.core.friend_act(uid).is_err(), "{what}");
        assert!(matches!(s.core.resume(away, 0), crate::Resume::Gone));
        assert_eq!(why(&s, away, serial), Some(crate::EndedBy::SignedOut));

        assert_eq!(admits(&s, "alice", &other), !every, "{what}");
        assert_eq!(s.core.friend_act(beside).is_err(), every, "{what}");
        assert_eq!(ends(&mut rb).len(), usize::from(every), "{what}");
        // A session the password let in is a sign-out's alone to end.
        let password = s.sessions[1].0;
        let gone = s.core.friend_act(password).is_err();
        assert_eq!(gone, what == "a sign-out", "{what}");
        let kicked = gone.then_some(Event::Kicked);
        assert!(ends(&mut s.sessions[1].1).into_iter().eq(kicked), "{what}");
        assert!(admits(&s, "bob", &theirs) && ends(&mut rt).is_empty());
        assert!(ends(&mut s.sessions[0].1).is_empty(), "{what}");
    }
}

/// An operator is shown the devices an account is still remembered on,
/// the last used first.
#[test]
fn the_devices_remembered_are_listed_until_they_expire() {
    let s = served();
    let named = |s: &Served, name: &str| {
        let mut read = s.accounts.stamped("alice");
        (s.core.issue_token(&mut read, Some(name.into()), None)).unwrap();
    };
    named(&s, "old");
    s.core.clock.advance(DAY);
    named(&s, "new");
    let listed = |days: u32| -> Vec<String> {
        let at = s.core.clock.unix() + u64::from(days) * DAY.as_secs();
        let devices = s.accounts.remembered("ALICE", at).into_iter();
        devices.map(|t| t.device.unwrap()).collect()
    };
    assert_eq!(listed(0), ["new", "old"]);
    assert_eq!(listed(29), ["new"]);
    assert!(listed(30).is_empty());
}

/// Everyone signed out: no token of any account is left, and no session
/// but the system's, whether or not there was a token to take.
#[test]
fn everyone_signed_out_keeps_no_token_and_no_session() {
    let s = served();
    let here = |s: &Served| {
        let r = s.core.roster.lock().unwrap();
        r.users.values().filter(|u| !u.kicked).count()
    };
    let (hers, _, _ra) = remembered(&s, "alice");
    let (his, _, _rb) = remembered(&s, "bob");
    let (system, _rs) = attach(&s, s.accounts.stamped("bob"));
    (s.core
        .roster
        .lock()
        .unwrap()
        .users
        .get_mut(&system)
        .unwrap())
    .system = true;
    let before = here(&s);
    assert!(before > 2, "password sessions too");
    failing(&s);
    assert!(s.core.sign_out_accounts(None).is_err());
    assert!(admits(&s, "alice", &hers) && admits(&s, "bob", &his));
    assert_eq!(here(&s), before, "its commit failing");

    assert_eq!(s.core.sign_out_accounts(None), Ok(before - 1));
    assert!(!admits(&s, "alice", &hers) && !admits(&s, "bob", &his));
    assert_eq!(here(&s), 1, "the system's");
    assert!(s.core.session_serial(system).is_some());

    let (uid, _rx) = attach(&s, s.accounts.stamped("alice"));
    assert_eq!(s.core.sign_out_accounts(None), Ok(1), "with no token");
    assert!(s.core.friend_act(uid).is_err());
}

/// A view behind its store is the server's failure: told as one, so that
/// no device forgets a token that is good.
#[test]
fn a_token_is_not_refused_as_bad_by_a_server_that_cannot_tell() {
    let s = served();
    let (secret, _, _rx) = remembered(&s, "alice");
    let store = s.accounts.store.clone();
    let parts = vec![token::revoke("alice", [0; 16])];
    let expect = Vec::new();
    let dropped = (s.accounts.outbox()).commit(&*store, &StoreTx { expect, parts });
    drop(dropped.unwrap());
    let answer = s.core.token_login("alice", &secret);
    assert!(matches!(answer, Err(AuthError::Backend(_))), "{answer:?}");
}

/// A login by a token is never handed another: it would outlive the end of
/// the one it came by.
#[test]
fn a_token_buys_no_other() {
    let s = served();
    let (secret, _, _rx) = remembered(&s, "alice");
    let mut read = s.core.token_login("alice", &secret).unwrap();
    s.core.sign_out_accounts(Some("alice")).unwrap();
    assert_eq!(s.core.issue_token(&mut read, None, None).unwrap(), None);
    let info = test_attach_info("alice", read.account.access);
    let account = Some(Box::new(read));
    let on = s.core.attach(AttachInfo { account, ..info });
    assert!(on.is_err(), "signed out");
}

/// A token is issued for the credential and the link its login read, or
/// not at all.
#[test]
fn no_token_is_issued_to_a_login_behind_its_account() {
    type Change = fn(&Served);
    let changes: [(&str, Change); 2] = [
        ("a password", |s| {
            let pw = password::set("alice", "new", &Hasher::cheap(), None);
            s.accounts.put(vec![pw.unwrap()]);
        }),
        ("a link", |s| {
            s.accounts.put(vec![link::link("alice", [2; 32])]);
        }),
    ];
    for (what, change) in changes {
        let s = served();
        let mut read = s.accounts.stamped("alice");
        change(&s);
        assert!(s.core.issue_token(&mut read, None, None).is_err(), "{what}");
        assert_eq!((read.token, s.accounts.token_count("alice")), (None, 0));
    }
}

/// A device reset learned either way ends the sessions of the tokens it
/// takes, and the tick deletes them.
#[test]
fn a_reset_of_the_key_linked_takes_the_tokens_below_it() {
    const K: [u8; 32] = [1; 32];
    type Learn = fn(&Served);
    let learned: [(&str, Learn); 2] = [
        ("raised", |s| drop(s.core.raise_floor(K, 1))),
        ("published", |s| {
            drop(s.core.set_published_revocations(crate::Published {
                covered: [K].into(),
                floors: [(K, 1)].into(),
                ..Default::default()
            }))
        }),
    ];
    for (what, learn) in learned {
        let s = served();
        let (secret, uid, mut rx) = remembered(&s, "bob");
        let (theirs, other, _ra) = remembered(&s, "alice");
        learn(&s);
        assert!(!admits(&s, "bob", &secret), "{what}");
        assert!(drain(&mut rx).contains(&Event::SignedOut), "{what}");
        assert!(s.core.friend_act(uid).is_err(), "{what}");
        assert!(admits(&s, "alice", &theirs) && s.core.friend_act(other).is_ok());
        s.core.end_session(uid);
        s.core.owed_tick();
        assert_eq!(s.accounts.token_count("bob"), 0, "{what}");
        let (again, _, _rx) = remembered(&s, "bob");
        assert!(admits(&s, "bob", &again), "{what}: one issued since");
    }
}

fn coalescing() -> Served {
    let mut s = served();
    let core = std::mem::take(&mut s.core);
    s.core = core.with_coalesce(true);
    s
}

fn row_of(s: &Served, uid: Uid) -> Uid {
    s.core.roster.lock().unwrap().row_uid(uid)
}

#[test]
fn a_device_ended_by_another_of_its_person_is_signed_out_alone() {
    let s = coalescing();
    let (mine, actor, _rx) = remembered(&s, "bob");
    let (secret, target, mut rx) = remembered(&s, "bob");
    assert_eq!(row_of(&s, target), row_of(&s, actor), "one person");
    let device = s.core.roster.lock().unwrap().users[&target].device;
    drain(&mut rx);

    failing(&s);
    let refused = s.core.device_end(actor, device);
    assert_eq!(refused, Err(crate::coalesce::DeviceRefusal::Failed));
    assert!(admits(&s, "bob", &secret) && s.core.friend_act(target).is_ok());
    assert!(!drain(&mut rx).contains(&Event::Ended));

    assert_eq!(s.core.device_end(actor, device), Ok(()));
    assert!(drain(&mut rx).contains(&Event::Ended));
    assert!(!admits(&s, "bob", &secret) && s.core.friend_act(target).is_err());
    assert!(admits(&s, "bob", &mine) && s.core.friend_act(actor).is_ok());
}

/// A login that follows a sign-out is a person of its own, not a device of
/// the one on its way out.
#[test]
fn a_login_after_a_sign_out_does_not_join_the_person_it_ended() {
    let s = coalescing();
    let (_, first, _r1) = remembered(&s, "bob");
    let (_, second, _r2) = remembered(&s, "bob");
    assert_eq!(row_of(&s, first), row_of(&s, second), "one person");
    s.core.sign_out_accounts(Some("bob")).unwrap();
    let (_, next, _r3) = remembered(&s, "bob");
    assert_eq!(row_of(&s, next), next);
}
