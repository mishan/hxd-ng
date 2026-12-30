use std::sync::atomic::Ordering;

use proptest::prelude::*;

use super::*;
use crate::account_store::{failing::Failing, AccountStore, AnchorRow, MemoryDb};
use crate::accounts::account_parts;
use crate::inbox::MessageStore;
use crate::relationships::RelationshipStore;

fn key(n: u8) -> Key {
    [n; 32]
}

struct World {
    db: Arc<MemoryDb>,
    failing: Arc<Failing>,
    accounts: Arc<Accounts>,
    core: Core,
}

fn world() -> World {
    on(Arc::new(MemoryDb::new()))
}

/// A server started on `db`.
fn on(db: Arc<MemoryDb>) -> World {
    let failing = Arc::new(Failing::new(db.clone()));
    let core = Core::new().with_relationships(db.relationships.clone());
    World {
        accounts: Accounts::for_test(failing.clone()),
        failing,
        db,
        core,
    }
}

impl World {
    fn accept(&self, from: u8, to: u8, next: Option<u8>) -> bool {
        let (from, to) = (key(from), key(to));
        let next = next.map(key);
        let taken = (self.accounts).accept_rotation(&from, &to, next, Some(b"record"));
        if taken {
            self.core.rotation_written(&self.accounts, &from);
        }
        taken
    }

    fn hold(&self, from: u8, to: u8) -> bool {
        let taken = self.accounts.hold_rotation(&key(from), &key(to));
        if taken {
            self.core.rotation_written(&self.accounts, &key(from));
        }
        taken
    }

    /// The rows the store holds, less when each was made.
    fn rows(
        &self,
    ) -> (
        BTreeMap<Key, AnchorRow>,
        BTreeMap<Key, (Key, RotationState)>,
    ) {
        let snap = self.db.load().unwrap();
        let rotations = snap.rotations.into_iter();
        let rotations = rotations.map(|(from, r)| (from, (r.successor, r.state)));
        (snap.anchors, rotations.collect())
    }

    /// Everything a reader is answered of the keys the acts draw from.
    fn answers(&self) -> Vec<impl PartialEq + std::fmt::Debug> {
        let a = &self.accounts;
        (0..KEYS)
            .map(|n| {
                let k = key(n);
                (
                    (a.anchor(&k), a.is_successor(&k)),
                    (a.rotated_to(&k), a.rotation_held(&k)),
                    (a.lands(&k), a.waits(&k)),
                    a.unfinished(Some(&k)),
                )
            })
            .collect()
    }
}

const KEYS: u8 = 6;

#[derive(Debug, Clone)]
enum Act {
    Accept(u8, u8, Option<u8>),
    Hold(u8, u8),
    Anchor(u8, u8),
    /// The nearest unfinished rotation's moves have all landed.
    Move,
}

fn act() -> impl Strategy<Value = Act> {
    let k = 0..KEYS;
    prop_oneof![
        4 => (k.clone(), k.clone(), proptest::option::of(k.clone()))
            .prop_filter("another key", |(a, b, _)| a != b)
            .prop_map(|(a, b, n)| Act::Accept(a, b, n)),
        1 => (k.clone(), k.clone())
            .prop_filter("another key", |(a, b)| a != b)
            .prop_map(|(a, b)| Act::Hold(a, b)),
        2 => (k.clone(), k).prop_map(|(a, b)| Act::Anchor(a, b)),
        2 => Just(Act::Move),
    ]
}

/// Make `act`, a move only of a rotation on file, as the caller does.
fn make(w: &World, act: &Act) -> bool {
    match act {
        Act::Accept(from, to, next) => w.accept(*from, *to, *next),
        Act::Hold(from, to) => w.hold(*from, *to),
        Act::Anchor(id, s) => {
            w.accounts.commit_anchor(&key(*id), key(*s));
            true
        }
        Act::Move => match w.accounts.unfinished(None).first() {
            Some((from, _)) if w.core.rotation_written(&w.accounts, from) => {
                w.core.rotate_committed(&w.accounts, from, false).is_ok()
            }
            _ => false,
        },
    }
}

proptest! {
    /// A store that refuses commits changes no answer but a move's: each
    /// refused commit writes nothing, what was decided stands meanwhile,
    /// and once the store takes writes again it holds what a store that
    /// never failed does, which a restart then answers from.
    #[test]
    fn a_failing_store_changes_no_answer_and_catches_up(
        acts in proptest::collection::vec((act(), any::<bool>()), 1..14),
    ) {
        let (w, twin) = (world(), world());
        for (act, fails) in &acts {
            let fails = *fails && !matches!(act, Act::Move);
            let before = w.rows();
            if fails {
                w.failing.fail.store(u32::MAX, Ordering::SeqCst);
            }
            let did = make(&w, act);
            w.failing.fail.store(0, Ordering::SeqCst);
            prop_assert_eq!(did, make(&twin, act), "{:?}", act);
            if fails {
                prop_assert_eq!(w.rows(), before, "{:?} failed and wrote", act);
            }
            prop_assert_eq!(w.answers(), twin.answers(), "{:?}", act);
            // Whenever the server stops, a successor's commitment is not
            // left behind by its rotation.
            let restarted = on(w.db.clone()).accounts;
            for (to, state) in w.rows().1.into_values() {
                if state != RotationState::Held {
                    prop_assert_eq!(restarted.anchor(&to), w.accounts.anchor(&to), "{:?}", act);
                }
            }
            // Nor is a rotation it forgot kept from being taken again.
            let mut lost: Vec<_> = {
                let un = w.accounts.book().unwritten;
                un.rotations.iter().map(|(k, t)| (*k, t.clone())).collect()
            };
            lost.sort_by_key(|(_, t)| t.nth);
            for (from, t) in lost {
                let next = w.accounts.anchor(&t.to);
                let again = match t.held {
                    true => restarted.hold_rotation(&from, &t.to),
                    false => restarted.accept_rotation(&from, &t.to, next, None),
                };
                prop_assert!(again, "{:?}: {:?} to {:?} refused", act, from, t.to);
            }
        }
        w.core.write_unwritten(&w.accounts);
        prop_assert_eq!(w.rows(), twin.rows());
        prop_assert!(w.accounts.view_is_loaded());
        prop_assert_eq!(on(w.db.clone()).answers(), twin.answers());
    }
}

/// The commit may wait on a busy disk; the predecessor is refused before
/// it is asked, and the commitment `next` brings stands with it.
#[test]
fn a_predecessor_is_refused_before_its_rotation_is_written() {
    let w = world();
    let (accounts, seen) = (w.accounts.clone(), Arc::new(std::sync::Mutex::new(None)));
    let told = seen.clone();
    w.failing.before_commit(move |_| {
        *told.lock().unwrap() = Some((accounts.rotated_to(&key(1)), accounts.anchor(&key(2))));
        false
    });
    assert!(w.accept(1, 2, Some(3)));
    assert_eq!(*seen.lock().unwrap(), Some((Some(key(2)), Some(key(3)))));
}

/// The record goes in the rotation's own commit: no failure leaves one
/// without the other.
#[test]
fn a_rotation_and_its_record_are_written_together() {
    let w = world();
    let record = || w.db.relationships.rotation_from(&key(1)).unwrap();
    w.failing.fail.store(1, Ordering::SeqCst);
    assert!(w.accept(1, 2, None));
    assert_eq!((record(), w.rows().1.len()), (None, 0));
    assert!(w.core.rotation_written(&w.accounts, &key(1)));
    assert_eq!(record(), Some((key(2), b"record".to_vec())));
    assert_eq!(w.rows().1[&key(1)], (key(2), RotationState::Pending));
}

/// A rotation waiting, or left half done, is unfinished as a pending one
/// is, and one landing through it waits.
#[test]
fn every_unfinished_state_is_listed_and_waited_for() {
    use RotationChange as C;
    for (step, unfinished) in [
        (None, true),
        (Some(C::Wait(key(2))), true),
        (Some(C::Finishing(key(2), None)), true),
        (Some(C::Moved(key(2))), false),
    ] {
        let w = world();
        assert!(w.accept(1, 2, None));
        assert!(w.accept(2, 3, None));
        w.accounts
            .put(step.clone().into_iter().map(TxPart::Rotation).collect());
        let mut want = vec![(key(1), key(2))];
        if unfinished {
            want.insert(0, (key(2), key(3)));
        }
        assert_eq!(w.accounts.unfinished(None), want, "{step:?}");
        assert_eq!(w.accounts.unfinished(Some(&key(3))), want, "{step:?}");
        assert_eq!(w.accounts.waits(&key(2)), unfinished, "{step:?}");
        assert_eq!(w.accounts.lands(&key(2)), key(3), "{step:?}");
    }
}

/// A read under way as a rotation is written finds it in one place or
/// the other: missed in both, its predecessor would be let in.
#[test]
fn a_read_beside_a_write_misses_nothing() {
    let w = world();
    w.failing.fail.store(1, Ordering::SeqCst);
    assert!(w.accept(1, 2, None));
    let parked = w.accounts.park.arm("between a book's reads");
    std::thread::scope(|t| {
        let read = t.spawn(|| w.accounts.rotated_to(&key(1)));
        parked.arrived();
        let write = t.spawn(|| w.core.write_unwritten(&w.accounts));
        // Done by then only if nothing held it off.
        let until = std::time::Instant::now() + std::time::Duration::from_millis(200);
        while !write.is_finished() && std::time::Instant::now() < until {
            std::thread::yield_now();
        }
        drop(parked);
        assert_eq!(read.join().unwrap(), Some(key(2)));
        write.join().unwrap();
    });
    assert_eq!(w.rows().1.len(), 1, "written");
}

/// A record is a new link in a chain, so it is written between the acts
/// that judge by one.
#[test]
fn a_rotation_is_written_under_the_friendships_hold() {
    let w = Arc::new(world());
    let (seen, told) = std::sync::mpsc::channel();
    let at = Arc::downgrade(&w);
    w.failing.before_commit(move |_| {
        let held = at.upgrade().unwrap().core.friend_writes.is_held();
        seen.send(held).unwrap();
        false
    });
    assert!(w.accept(1, 2, None));
    assert_eq!(told.recv(), Ok(true));
}

/// A card's commitment is taken and written while a rotation waits for
/// the friendships' hold, which a move can keep for long.
#[test]
fn a_commitment_waits_behind_no_rotation() {
    let w = Arc::new(world());
    let (done, told) = std::sync::mpsc::channel();
    let held = w.core.friend_writes();
    assert!(w.accounts.accept_rotation(&key(1), &key(2), None, None));
    let of = w.clone();
    let rotating = std::thread::spawn(move || of.core.rotation_written(&of.accounts, &key(1)));
    let of = w.clone();
    std::thread::spawn(move || {
        of.accounts.commit_anchor(&key(3), key(4));
        done.send(()).unwrap();
    });
    let came = told.recv_timeout(std::time::Duration::from_secs(10));
    assert!(came.is_ok(), "the commitment waited");
    assert_eq!(w.rows().0.len(), 1);
    assert_eq!(
        w.accounts.rotated_to(&key(1)),
        Some(key(2)),
        "refused already"
    );
    assert!(w.rows().1.is_empty(), "and not yet written");
    drop(held);
    assert!(rotating.join().unwrap());
}

/// A rotation into a key whose own commitment the store refused waits for
/// it: on file alone, a restart would leave the key with none, and a
/// rotation's successor is given no other.
#[test]
fn a_rotation_is_not_written_before_its_successors_commitment() {
    let w = world();
    (w.failing).before_commit(|tx| tx.parts.iter().any(|p| matches!(p, TxPart::Anchor { .. })));
    w.accounts.commit_anchor(&key(2), key(3));
    assert!(w.accept(1, 2, Some(3)));
    assert!(w.rows().1.is_empty(), "written without it");
    w.failing.before_commit(|_| false);
    assert!(w.core.rotation_written(&w.accounts, &key(1)));
    let restarted = on(w.db.clone()).accounts;
    assert_eq!(restarted.rotated_to(&key(1)), Some(key(2)));
    assert_eq!(restarted.anchor(&key(2)), Some(key(3)));
}

/// A rotation the store refused is written before one on from its
/// successor, or into it: forgotten by a restart with either on file, it
/// would be refused, and its key let in.
#[test]
fn a_rotation_is_not_written_before_the_one_it_follows() {
    for hold in [false, true] {
        let w = world();
        w.failing.before_commit(|tx| {
            tx.parts
                .iter()
                .any(|p| matches!(p, TxPart::Rotation(c) if c.from() == key(1)))
        });
        assert!(w.accept(1, 2, None));
        assert!(if hold {
            w.hold(4, 2)
        } else {
            w.accept(2, 3, None)
        });
        // One that follows none is not held up, nor written with others.
        assert!(w.accounts.accept_rotation(&key(6), &key(7), None, None));
        assert!(w.accept(5, 0, None));
        assert_eq!(w.rows().1.into_keys().collect::<Vec<_>>(), [key(5)]);
        w.failing.before_commit(|_| false);
        let last = if hold { key(4) } else { key(2) };
        assert!(w.core.rotation_written(&w.accounts, &last));
        assert_eq!(w.rows().1.len(), 3);
    }
}

/// A login under way as its key rotates away commits it to nothing: on
/// file alone, that would refuse the rotation after a restart.
#[test]
fn a_key_rotated_away_takes_no_commitment() {
    let w = world();
    (w.failing).before_commit(|tx| tx.parts.iter().any(|p| matches!(p, TxPart::Rotation(_))));
    assert!(w.accept(1, 2, None));
    w.accounts.commit_anchor(&key(1), key(5));
    assert_eq!(w.accounts.anchor(&key(1)), None);
    let restarted = on(w.db.clone()).accounts;
    assert!(restarted.accept_rotation(&key(1), &key(2), None, None));
}

/// A rotation's successor is anchored by that rotation's `next` or not at
/// all: a card's commitment for it is taken neither before a restart nor
/// after, and a key anchored already is a successor only to the same key.
#[test]
fn a_successor_is_anchored_by_its_rotations_next_alone() {
    let w = world();
    assert!(w.accept(1, 2, Some(3)) && w.accept(7, 6, None));
    w.accounts.commit_anchor(&key(2), key(6));
    w.accounts.commit_anchor(&key(6), key(3));
    w.accounts.commit_anchor(&key(8), key(6));
    let db = w.db.clone();
    for w in [on(db.clone()), w] {
        let anchors = [2, 6].map(|n| w.accounts.anchor(&key(n)));
        assert_eq!(anchors, [Some(key(3)), None]);
        assert!(!w.accept(9, 8, None) && !w.accept(10, 8, Some(3)));
    }
    assert!(on(db).accept(11, 8, Some(6)));
}

/// One predecessor to a key, whatever `next` a second brings; none into a
/// key rotated away; and one from an anchored key to its anchor alone.
#[test]
fn a_rotation_is_refused_for_what_its_keys_are_already() {
    let w = world();
    assert!(w.accept(1, 2, None) && w.accept(3, 4, Some(5)));
    for next in [None, Some(5)] {
        assert!(!w.accept(9, 2, next) && !w.accept(9, 4, next), "{next:?}");
        assert!(!w.accept(9, 1, next) && !w.accept(4, 9, next), "{next:?}");
    }
    assert_eq!(w.accounts.rotated_to(&key(9)), None);
    assert!(w.accept(4, 5, None), "onward to the commitment");
}

/// Commitments stop at the ceiling, rotations do not: one not saved would
/// lock its person out under both keys at the next restart.
#[test]
fn a_full_table_of_commitments_still_saves_a_rotation() {
    let w = world();
    let full = (0..MAX_ANCHORS as u32).map(|n| {
        let mut identity = [0xff; 32];
        identity[..4].copy_from_slice(&n.to_be_bytes());
        TxPart::Anchor {
            identity,
            successor: key(9),
            via_next: false,
        }
    });
    w.accounts.put(full.collect());
    w.accounts.commit_anchor(&key(5), key(6));
    assert_eq!(w.accounts.anchor(&key(5)), None, "full");
    assert!(w.accept(1, 2, Some(3)));
    let restarted = on(w.db).accounts;
    assert_eq!(restarted.rotated_to(&key(1)), Some(key(2)));
    assert_eq!(restarted.anchor(&key(2)), Some(key(3)));
}

/// What an operator is told an unfinished rotation waits for.
#[test]
fn an_unfinished_rotation_says_what_it_waits_for() {
    let w = moving(1);
    let yan = account_parts("yan", crate::AccessBits::empty(), Some(key(4)));
    w.accounts.put(yan);
    let told = |w: &World| -> Vec<_> {
        (w.accounts.unfinished_rotations().into_iter())
            .map(|r| (r.from[0], r.to[0], r.login, r.taken_by, r.behind))
            .collect()
    };
    let (alice, yans) = (Some("alice".to_owned()), Some("yan".to_owned()));
    assert!(w.accept(1, 2, None));
    assert_eq!(told(&w), [(1, 2, alice.clone(), None, false)]);
    assert!(w.accept(2, 3, None));
    let behind = (1, 3, alice.clone(), None, true);
    assert_eq!(told(&w), [(2, 3, None, None, false), behind]);
    assert!(w.accept(3, 4, None));
    assert_eq!(told(&w)[2], (1, 4, alice, yans, true));

    let w = moving(2).half_done(Some("alice"));
    let own = told(&w).remove(0);
    assert_eq!(own.3, None, "its own account is not in its way");
}

/// `alice` linking `links`, on a core keeping mail, friendships and bans,
/// with mail and a ban under key 1.
fn moving(links: u8) -> World {
    let db = Arc::new(MemoryDb::new());
    let failing = Arc::new(Failing::new(db.clone()));
    let accounts = Accounts::for_test(failing.clone());
    accounts.put(account_parts(
        "alice",
        crate::AccessBits::empty(),
        Some(key(links)),
    ));
    let core = Core::new()
        .with_inbox(db.inbox.clone(), accounts.clone(), Default::default())
        .with_relationships(db.relationships.clone())
        .with_moderation(db.moderation.clone(), Default::default())
        .with_admin(accounts.clone());
    let (to, from) = (Mailbox::identified("", key(1)), Mailbox::login("root"));
    let mail = crate::inbox::conformance::msg(&to, &from, "hello", SystemTime::now());
    core.inbox.as_ref().unwrap().push(&mail, 10).unwrap();
    let ban = crate::ban::NewBan {
        target: crate::ban::BanTarget::Identity(key(1)),
        reason: "spam".into(),
        note: None,
        expires_at: None,
        source: crate::ban::BanSource::Cli,
    };
    core.place_ban(crate::moderation::Actor::Operator, ban)
        .unwrap();
    World {
        db,
        failing,
        accounts,
        core,
    }
}

impl World {
    /// Key 1's rotation to 2 as an import finds one the file left half
    /// done, its link gone to `login`.
    fn half_done(self, login: Option<&str>) -> World {
        let accept = RotationChange::Accept {
            from: key(1),
            to: key(2),
            at: SystemTime::now(),
            record: None,
        };
        let finishing = RotationChange::Finishing(key(1), login.map(str::to_owned));
        (self.accounts).put([accept, finishing].map(TxPart::Rotation).into());
        self
    }

    fn moved(&self) -> Result<bool, StoreError> {
        (self.core).rotate_committed(&self.accounts, &key(1), false)
    }

    fn state(&self) -> RotationState {
        self.rows().1[&key(1)].1.clone()
    }

    /// How much mail waits under key `n`.
    fn mail(&self, n: u8) -> usize {
        let of = Mailbox::identified("", key(n));
        self.db.inbox.list(&of, None, 10).unwrap().len()
    }

    fn banned(&self, n: u8) -> bool {
        (self.core.person_banned(None, Some(&key(n)), None)).is_some()
    }

    fn links(&self) -> Option<Key> {
        self.accounts.key_of("alice").unwrap()
    }

    /// The separate stores' jobs of `kind` owed for key 1.
    fn jobs(&self, kind: crate::outbox::JobKind) -> usize {
        (crate::outbox::StoreName::ALL.iter())
            .flat_map(|s| self.db.jobs(*s, 0).unwrap())
            .filter(|r| r.job.spec.kind() == kind && r.job.spec.fp() == Some(key(1)))
            .count()
    }
}

/// One commit moves the link, the mail and the bans, notes it and owes the
/// other stores their jobs; refused, it moves nothing, and made again it
/// moves nothing twice.
#[test]
fn a_rotation_moves_whole_or_not_at_all() {
    use crate::outbox::JobKind;
    let w = moving(1);
    assert!(w.accept(1, 2, None));
    w.failing.fail.store(1, Ordering::SeqCst);
    w.moved().unwrap_err();
    assert!(w.accounts.owed_a_rotation(&key(2)), "a login waits for it");
    assert_eq!((w.links(), w.mail(1), w.mail(2)), (Some(key(1)), 1, 0));
    assert_eq!((w.state(), w.banned(2)), (RotationState::Pending, false));
    assert_eq!(w.jobs(JobKind::Rotate), 0);
    for _ in 0..2 {
        assert_eq!(w.moved(), Ok(true));
        assert_eq!((w.links(), w.mail(1), w.mail(2)), (Some(key(2)), 0, 1));
        assert_eq!((w.state(), w.banned(2)), (RotationState::Moved, true));
        assert_eq!(w.jobs(JobKind::Rotate), 4);
    }
}

/// A rotation not on file moves nothing: a restart would have no reason
/// for it. Nor does one held.
#[test]
fn a_rotation_not_on_file_or_held_moves_nothing() {
    let w = moving(1);
    w.failing.fail.store(1, Ordering::SeqCst);
    assert!(w.accept(1, 2, None));
    w.moved().unwrap_err();
    assert_eq!((w.links(), w.mail(1)), (Some(key(1)), 1));
    let w = moving(1);
    assert!(w.hold(1, 2));
    assert_eq!(w.moved(), Ok(true), "nothing left to do");
    assert_eq!((w.links(), w.mail(1)), (Some(key(1)), 1));
    assert_eq!(w.state(), RotationState::Held);
}

/// One a build that kept the file left half done is finished where its link
/// went; where the link has moved on since, or an account links what nobody
/// did, it waits, and nothing of it is given to whoever is there now. It is
/// then as any waiting one: the successor's, once nobody else links it.
#[test]
fn a_rotation_left_half_done_is_finished_where_its_link_went_or_waits() {
    for (links, login, finished) in [
        (2, Some("alice"), true),
        (5, None, true),
        (5, Some("alice"), false),
        (2, None, false),
        (2, Some("bob"), false),
    ] {
        let w = moving(links).half_done(login);
        let what = format!("alice links {links}, imported with {login:?}");
        assert_eq!(w.moved(), Ok(finished), "{what}");
        assert_eq!(w.links(), Some(key(links)), "{what}: the link stays");
        let (left, state) = match finished {
            true => (0, RotationState::Moved),
            false => (1, RotationState::Waiting),
        };
        assert_eq!((w.mail(1), w.state()), (left, state), "{what}");
        // Whoever logs in under the successor meanwhile is let in only to
        // an account that is there already.
        let owed = w.accounts.owed_a_rotation(&key(2));
        assert_eq!(owed, !finished && links != 2, "{what}");
        let again = w.moved();
        assert_eq!(again, Ok(finished || links != 2), "{what}, again");
        assert_eq!(w.links(), Some(key(links)), "{what}: the link stays");
    }
}

/// A delete of the account a half-done rotation's link went to takes what is
/// left under the predecessor, which a later finish would move under a key
/// nobody links; that of another leaves it be.
#[test]
fn a_delete_takes_what_a_half_done_rotation_left() {
    use crate::outbox::JobKind;
    for (links, taken) in [(2, true), (5, false)] {
        let w = moving(links).half_done(Some("alice"));
        let (left, bob) = (Mailbox::identified("alice", key(1)), Mailbox::login("bob"));
        let (rel, now) = (&w.db.relationships, SystemTime::now());
        rel.set_blocked(&left, &bob, true, now).unwrap();
        w.core.operator_account_delete("alice").unwrap();
        assert_eq!(w.mail(1), usize::from(!taken));
        assert_eq!(rel.is_blocked(&left, &bob), Ok(!taken));
        assert_eq!(w.jobs(JobKind::Purge), if taken { 4 } else { 0 });
        assert_eq!(w.state() == RotationState::Moved, taken);
    }
}

/// A ban moved onto the successor ends the sessions it refuses, one that
/// logged in under the successor before it moved among them.
#[test]
fn a_ban_that_moves_ends_the_successors_sessions() {
    let w = moving(5);
    let mut guest = crate::roster::test_attach_info("guest", crate::AccessBits::empty());
    guest.identity = Some(key(2));
    // On a core that serves no accounts, whose guests need none.
    let core = Core::new().with_moderation(w.db.moderation.clone(), Default::default());
    let (_, mut rx) = core.attach(guest).unwrap();
    assert!(w.accept(1, 2, None));
    crate::roster::drain(&mut rx);
    assert_eq!(core.rotate_committed(&w.accounts, &key(1), false), Ok(true));
    let told = crate::roster::drain(&mut rx);
    assert!(
        told.iter().any(|e| matches!(e, crate::Event::Kicked)),
        "{told:?}"
    );
}

/// Who blocked an account still blocks it whatever became of its key's
/// rotation: one that waits for another account of the same person, one
/// that failed before its account was unlinked, and one unlinked after it
/// moved.
#[test]
fn a_block_of_an_account_outlasts_its_keys_rotation() {
    use crate::account_store::{link, password};
    let carol = Mailbox::login("carol");
    let world = || {
        let w = moving(1);
        let hasher = password::Hasher::cheap();
        (w.accounts).put(vec![password::set("alice", "pw", &hasher, None).unwrap()]);
        let alice = Mailbox::identified("alice", key(1));
        let rel = &w.db.relationships;
        rel.set_blocked(&carol, &alice, true, SystemTime::now())
            .unwrap();
        assert!(w.accept(1, 2, None));
        w
    };
    let blocks = |w: &World| {
        let alice = Mailbox {
            login: "alice".into(),
            fingerprint: w.links(),
        };
        w.db.relationships.is_blocked(&carol, &alice).unwrap()
    };

    let w = world();
    (w.accounts).put(account_parts("other", crate::AccessBits::empty(), None));
    w.accounts.put(vec![link::link("other", key(2))]);
    assert_eq!(w.moved(), Ok(false));
    assert_eq!((w.links(), blocks(&w)), (Some(key(1)), true), "waiting");

    for unlinked_first in [true, false] {
        let w = world();
        w.failing.fail.store(1, Ordering::SeqCst);
        w.moved().unwrap_err();
        assert!(blocks(&w), "nothing moved");
        let unlink = || drop(w.core.account_unlink(&w.links().unwrap(), None).unwrap());
        if unlinked_first {
            unlink();
        }
        assert_eq!(w.moved(), Ok(true));
        if !unlinked_first {
            assert!(blocks(&w), "moved with the link");
            unlink();
        }
        let what = format!("unlinked first: {unlinked_first}");
        assert_eq!((w.links(), blocks(&w)), (None, true), "{what}");
    }
}

/// A rotation moves nothing while a deleted account's purge still names a
/// key of it, which would take what it moved in.
#[test]
fn a_rotation_waits_for_a_purge_that_names_its_keys() {
    let w = moving(1);
    w.core.operator_account_delete("alice").unwrap();
    assert!(w.accept(1, 2, None));
    w.moved().unwrap_err();
    assert_eq!(w.state(), RotationState::Pending);
    let owed: Vec<_> = (crate::outbox::StoreName::ALL.iter())
        .flat_map(|s| w.db.jobs(*s, 0).unwrap())
        .map(|r| TxPart::JobDone(r.job.id))
        .collect();
    assert!(!owed.is_empty());
    w.accounts.put(owed);
    assert_eq!(w.moved(), Ok(true));
}

/// What was owed because nobody linked either key is moot once the commit
/// links the successor, and neither key is orphaned after it.
#[test]
fn a_rotation_that_moves_a_link_settles_what_its_keys_owed_unlinked() {
    use crate::relationships::{Cause, Part, Report, Work};
    let w = moving(1);
    let rel = &w.db.relationships;
    let mut parts = vec![Part::Orphan(key(2), SystemTime::now())];
    parts.extend([1, 2].map(|n| Part::Owe(Work::DropOffersNaming(key(n)), Cause::Unlinked)));
    rel.write(&parts, &Report::none()).unwrap();
    assert!(w.accept(1, 2, None));
    assert_eq!(w.moved(), Ok(true));
    let owed = rel.owed().unwrap();
    assert!(owed.iter().all(|o| o.cause != Cause::Unlinked), "{owed:?}");
    assert_eq!(rel.orphaned(&key(2)), Ok(None));
}

/// One left half done whose account is part of the way along a chain that
/// goes no further, its end another account's: that account still logs in,
/// what was left joins its own account where that is, and a delete of its
/// account takes it, whichever comes first.
#[test]
fn a_rotation_left_half_done_part_way_along_a_chain_goes_where_its_account_is() {
    let chain = || {
        let w = moving(2);
        (w.accounts).put(account_parts(
            "yan",
            crate::AccessBits::empty(),
            Some(key(3)),
        ));
        let onward = RotationChange::Accept {
            from: key(2),
            to: key(3),
            at: SystemTime::now(),
            record: None,
        };
        w.accounts.put(vec![TxPart::Rotation(onward)]);
        w.half_done(Some("alice"))
    };
    let onward = |w: &World| w.core.rotate_committed(&w.accounts, &key(2), false);
    for onward_first in [true, false] {
        let w = chain();
        if onward_first {
            assert_eq!(onward(&w), Ok(false), "yan links where it lands");
        }
        assert!(!w.accounts.owed_a_rotation(&key(3)), "yan is let in");
        assert_eq!(w.moved(), Ok(true));
        assert_eq!((w.links(), w.mail(1), w.mail(2)), (Some(key(2)), 0, 1));
        assert_eq!(onward(&w), Ok(false));
        assert_eq!(w.mail(3), 0, "none of it is yan's");
    }
    let w = chain();
    w.core.operator_account_delete("alice").unwrap();
    assert_eq!((w.mail(1), w.state()), (0, RotationState::Moved));
}

/// No account comes to link the key an unfinished rotation lands on, by any
/// way of linking one, or the rotation would wait for as long as it did.
#[test]
fn a_key_an_unfinished_rotation_lands_on_is_linked_only_once_it_has_moved() {
    let w = moving(5);
    let hasher = crate::account_store::password::Hasher::cheap();
    let password = crate::account_store::password::set("bob", "pw", &hasher, None);
    let mut bob = account_parts("bob", crate::AccessBits::empty(), None);
    bob.push(password.unwrap());
    w.accounts.put(bob);
    assert!(w.accept(1, 2, None));
    let link = || w.core.account_link("bob", &key(2), true);
    let create = || (w.core).account_create_linked("new", "new", &key(2), Default::default());
    let import = || {
        let row = crate::accounts::row_granting("carol", Default::default());
        let prepared =
            crate::AccountAdmin::prepare_import(&*w.accounts, row, Some("pw"), Some(key(2)));
        w.core.operator_account_import(prepared.unwrap(), false)
    };
    link().unwrap_err();
    create().unwrap_err();
    import().unwrap_err();
    assert_eq!(w.moved(), Ok(true));
    assert!(matches!(link(), Ok(crate::LinkOutcome::Linked(_))));
}

/// A banned identity whose rotation waits is banned under the key it lands
/// on all the same, and a lift of that ban stands while it waits.
#[test]
fn a_ban_follows_a_rotation_that_waits() {
    let w = moving(1);
    let other = account_parts("other", crate::AccessBits::empty(), Some(key(2)));
    w.accounts.put(other);
    assert!(w.accept(1, 2, None));
    assert!(!w.banned(2));
    assert_eq!(w.moved(), Ok(false));
    assert!(w.banned(2));
    let placed = (w.core.list_bans(true, None, 10).unwrap().into_iter())
        .find(|b| b.target == crate::ban::BanTarget::Identity(key(2)));
    let operator = crate::moderation::Actor::Operator;
    w.core.lift_ban(operator, placed.unwrap().id).unwrap();
    assert_eq!(w.moved(), Ok(false));
    assert!(!w.banned(2), "lifted, and not placed again");
}

/// An account unlinked before what a half-done rotation left has joined it
/// is still blocked by whoever blocked it under the predecessor.
#[test]
fn an_unlink_keeps_the_blocks_a_half_done_rotation_left() {
    let w = moving(2).half_done(Some("alice"));
    let hasher = crate::account_store::password::Hasher::cheap();
    let password = crate::account_store::password::set("alice", "pw", &hasher, None);
    w.accounts.put(vec![password.unwrap()]);
    let (rel, carol) = (&w.db.relationships, Mailbox::login("carol"));
    for n in [1, 2] {
        let alice = Mailbox::identified("alice", key(n));
        rel.set_blocked(&carol, &alice, true, SystemTime::now())
            .unwrap();
        if n == 1 {
            rel.set_blocked(&Mailbox::login("dave"), &alice, true, SystemTime::now())
                .unwrap();
        }
    }
    w.core.account_unlink(&key(2), None).unwrap();
    for owner in ["carol", "dave"] {
        let blocked = rel.is_blocked(&Mailbox::login(owner), &Mailbox::login("alice"));
        assert_eq!(blocked, Ok(true), "{owner}");
    }
}

/// One that lands through a rotation that waits, waits for the same
/// account, its ban placed where it lands: whichever is tried first.
#[test]
fn a_ban_follows_a_rotation_behind_one_that_waits() {
    for onward_first in [true, false] {
        let w = moving(1);
        let yan = account_parts("yan", crate::AccessBits::empty(), Some(key(3)));
        w.accounts.put(yan);
        assert!(w.accept(1, 2, None) && w.accept(2, 3, None));
        let onward = || w.core.rotate_committed(&w.accounts, &key(2), false);
        if onward_first {
            assert_eq!(onward(), Ok(false));
        }
        assert_eq!(w.moved(), Ok(false));
        assert_eq!(onward(), Ok(false));
        assert!(w.banned(3), "onward first: {onward_first}");
        assert_eq!((w.links(), w.mail(1)), (Some(key(1)), 1), "nothing moved");
    }
}
