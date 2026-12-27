use std::sync::atomic::Ordering;

use proptest::prelude::*;

use super::*;
use crate::account_store::{failing::Failing, AccountStore, AnchorRow, MemoryDb};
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
                w.accounts.rotation_moved(from)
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

/// A rotation whose moves could not be noted is still to finish.
#[test]
fn a_move_the_store_refuses_to_note_is_made_again() {
    let w = world();
    assert!(w.accept(1, 2, None));
    w.failing.fail.store(1, Ordering::SeqCst);
    assert!(w.accounts.rotation_moved(&key(1)));
    assert_eq!(w.accounts.unfinished(None), [(key(1), key(2))]);
    assert!(w.accounts.rotation_moved(&key(1)));
    assert!(w.accounts.unfinished(None).is_empty());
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
