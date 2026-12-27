//! The account parts (§4.2, §5.1): what each writes, the expectations a
//! commit is held to, the constraints that refuse it whole, and the
//! store's order of the parts.

use std::collections::BTreeMap;

use super::{state, t, CoreFile};
use crate::access::AccessBits;
use crate::account::resolve::{AccountRow, Role};
use crate::account_store::password::{self, HopeKey, SealedSecret};
use crate::account_store::rows::HOPE_KEY_ID;
use crate::account_store::{
    link, AnchorRow, Expect, RotationChange, RotationRow, RotationState, Rows, Snapshot, StoreTx,
    TxPart,
};
use crate::Extras;

const K: [u8; 32] = [9; 32];
const L: [u8; 32] = [10; 32];
const P: [u8; 32] = [20; 32];
const Q: [u8; 32] = [21; 32];
const R: [u8; 32] = [22; 32];
const M: [u8; 32] = [11; 32];
const S: [u8; 32] = [23; 32];
const T: [u8; 32] = [24; 32];

pub(super) fn run(new: &dyn Fn() -> CoreFile) {
    each_account_part_writes_its_rows_and_answers_them(new);
    a_rotation_takes_only_its_states_steps(new);
    every_expectation_is_checked_and_one_unmet_changes_nothing(new);
    a_constraint_refuses_the_whole_commit(new);
    account_parts_apply_in_the_stores_order(new);
    every_secret_is_sealed_under_the_recorded_key(new);
    a_rehash_of_a_hash_since_replaced_changes_nothing(new);
}

/// `login`'s hash `from` made again, at the cheapest parameters.
fn rehash(login: &str, from: &str) -> TxPart {
    let from = password::PasswordHash::from_stored(from.into());
    password::rehash(login, b"pw", &from, &password::Hasher::cheap()).unwrap()
}

/// A rehash is of the hash a login verified: one the account no longer
/// holds, by a password change or another rehash meanwhile, or of an
/// account that is gone, is refused whole.
fn a_rehash_of_a_hash_since_replaced_changes_nothing(new: &dyn Fn() -> CoreFile) {
    let c = seeded(new);
    commit(&c, vec![], vec![rehash("alice", "$argon2id$alice")]).unwrap();
    for part in [
        rehash("alice", "$argon2id$alice"),
        rehash("bob", "$argon2id$alice"),
        rehash("nobody", "$argon2id$alice"),
    ] {
        let before = state(&c);
        assert!(commit(&c, vec![], vec![part]).is_err());
        assert_eq!(state(&c), before);
    }
}

pub(super) fn row(login: &str) -> AccountRow {
    AccountRow {
        login: login.into(),
        ..AccountRow::default()
    }
}

pub(super) fn role(name: &str) -> Role {
    Role {
        access: AccessBits::empty().with(9),
        extra: Extras {
            moderate: true,
            ..Extras::default()
        },
        color: Some(0x2e8b57),
        position: 20,
        ..Role::empty(name)
    }
}

/// The key the seed's secrets are sealed under.
fn key() -> HopeKey {
    HopeKey::from_bytes([1; 32])
}

fn sealed() -> SealedSecret {
    sealed_under(&key())
}

fn sealed_under(key: &HopeKey) -> SealedSecret {
    SealedSecret::from_stored(key.id().to_vec(), vec![2; 12], vec![3; 40])
}

fn commit(c: &CoreFile, expect: Vec<Expect>, parts: Vec<TxPart>) -> Result<Rows, String> {
    let before = c.store.load().unwrap();
    let rows = (c.store.commit(&StoreTx { expect, parts }))
        .map_err(|e| e.0)?
        .rows;
    // Every row that changed is answered, as a load then reads it.
    let load = c.store.load().unwrap();
    fn told<K: Ord + Clone + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
        before: &BTreeMap<K, V>,
        after: &BTreeMap<K, V>,
        answered: &BTreeMap<K, Option<V>>,
    ) {
        let keys = before.keys().chain(after.keys());
        for k in keys.filter(|k| before.get(k) != after.get(k)) {
            assert!(answered.contains_key(k), "{k:?} changed untold");
        }
        for (k, v) in answered {
            assert_eq!(v.as_ref(), after.get(k), "{k:?}");
        }
    }
    told(&before.accounts, &load.accounts, &rows.accounts);
    told(&before.roles, &load.roles, &rows.roles);
    told(&before.anchors, &load.anchors, &rows.anchors);
    told(&before.rotations, &load.rotations, &rows.rotations);
    Ok(rows)
}

/// Alice holds `mods` and a password with its secret, bob is linked to
/// `K`, `P` has an anchor and a pending rotation to `Q`, and `R` a held
/// one to `Q`.
pub(super) fn seed(c: &CoreFile) {
    let alice = AccountRow {
        name: Some("Alice".into()),
        roles: vec!["mods".into()],
        access: BTreeMap::from([(9, true), (40, false)]),
        extra: BTreeMap::from([("inbox".into(), false), ("personal".into(), true)]),
        pronouns: Some("she/her".into()),
        identity_login: Some(false),
        ..row("alice")
    };
    let parts = vec![
        TxPart::PutRole(role("mods")),
        TxPart::CreateAccount(alice, t(100)),
        password::set_for_test("alice", "$argon2id$alice", Some(sealed())),
        TxPart::CreateAccount(row("bob"), t(101)),
        link::link("bob", K),
        TxPart::Anchor {
            identity: P,
            successor: Q,
            via_next: false,
        },
        TxPart::Rotation(RotationChange::Accept {
            from: P,
            to: Q,
            at: t(102),
            record: None,
        }),
        TxPart::Rotation(RotationChange::Hold {
            from: R,
            to: Q,
            at: t(103),
        }),
    ];
    commit(c, vec![], parts).unwrap();
    // Records kept by the server before the rotations moved here: one with
    // no rotation on file, and one naming another successor than its
    // rotation's, as a degraded install can leave.
    c.relationships.keep_rotation(&M, &P, b"older").unwrap();
    let accept = TxPart::Rotation(RotationChange::Accept {
        from: S,
        to: T,
        at: t(104),
        record: None,
    });
    commit(c, vec![], vec![accept]).unwrap();
    c.relationships.keep_rotation(&S, &M, b"astray").unwrap();
}

/// One of each account part, all of which a seeded file takes in one
/// commit.
pub(super) fn parts() -> Vec<TxPart> {
    vec![
        TxPart::CreateAccount(row("carol"), t(200)),
        TxPart::UpdateAccount(AccountRow {
            name: Some("A".into()),
            ..row("alice")
        }),
        TxPart::DeleteAccount("bob".into()),
        password::set_for_test("carol", "$argon2id$carol", Some(sealed())),
        link::link("carol", K),
        TxPart::PutRole(role("ops")),
        TxPart::DeleteRole("mods".into()),
        password::clear_all(&key()),
        TxPart::Anchor {
            identity: K,
            successor: L,
            via_next: true,
        },
        TxPart::Rotation(RotationChange::Accept {
            from: K,
            to: L,
            at: t(300),
            record: Some(b"record".to_vec()),
        }),
        TxPart::Rotation(RotationChange::Moved(P)),
    ]
}

fn seeded(new: &dyn Fn() -> CoreFile) -> CoreFile {
    let c = new();
    seed(&c);
    c
}

/// A check of what a part did, given the load before and after.
type Did = fn(&Snapshot, &Snapshot);

fn each_account_part_writes_its_rows_and_answers_them(new: &dyn Fn() -> CoreFile) {
    let carol = AccountRow {
        name: Some("Carol".into()),
        roles: vec!["mods".into()],
        access: BTreeMap::from([(63, true)]),
        extra: BTreeMap::from([("moderate".into(), false)]),
        reserve_name: Some(true),
        ..row("carol")
    };
    let cases: Vec<(&str, TxPart, Did)> = vec![
        (
            "create",
            TxPart::CreateAccount(carol.clone(), t(200)),
            |_, after| {
                let a = &after.accounts["carol"];
                assert_eq!(a.row.name.as_deref(), Some("Carol"));
                assert_eq!((a.row.roles.len(), a.created_at), (1, 200));
                assert_eq!(a.generation, a.cred_gen);
                assert!(a.password.is_none() && a.fingerprint.is_none());
            },
        ),
        (
            "update keeping how it authenticates",
            TxPart::UpdateAccount(AccountRow {
                name: None,
                roles: vec![],
                identity_login: Some(false),
                ..row("alice")
            }),
            |before, after| {
                let (was, now) = (&before.accounts["alice"], &after.accounts["alice"]);
                assert_eq!(
                    now.row,
                    AccountRow {
                        identity_login: Some(false),
                        ..row("alice")
                    }
                );
                assert!(now.generation > was.generation);
                assert_eq!(now.cred_gen, was.cred_gen);
                assert!(now.password.is_some() && now.hope.is_some());
            },
        ),
        (
            "update letting the identity log in",
            TxPart::UpdateAccount(AccountRow {
                identity_login: Some(true),
                ..row("alice")
            }),
            |before, after| {
                let (was, now) = (&before.accounts["alice"], &after.accounts["alice"]);
                assert!(now.cred_gen > was.cred_gen);
            },
        ),
        (
            "update spelling out a default",
            TxPart::UpdateAccount(AccountRow {
                identity_login: Some(true),
                ..row("bob")
            }),
            |before, after| {
                let (was, now) = (&before.accounts["bob"], &after.accounts["bob"]);
                assert_eq!(now.row.identity_login, Some(true));
                assert!(now.generation > was.generation);
                assert_eq!(now.cred_gen, was.cred_gen);
            },
        ),
        (
            "update of a flag that a password-less account reads as true",
            TxPart::UpdateAccount(AccountRow {
                identity_login: Some(false),
                ..row("bob")
            }),
            |before, after| {
                let (was, now) = (&before.accounts["bob"], &after.accounts["bob"]);
                assert_eq!(now.row.identity_login, Some(false));
                assert_eq!(now.cred_gen, was.cred_gen);
            },
        ),
        (
            "delete",
            TxPart::DeleteAccount("alice".into()),
            |_, after| {
                assert!(!after.accounts.contains_key("alice"));
            },
        ),
        (
            "set a password",
            password::set_for_test("bob", "$argon2id$bob", None),
            |before, after| {
                let (was, now) = (&before.accounts["bob"], &after.accounts["bob"]);
                assert_eq!(
                    now.password.as_ref().map(|p| p.phc()),
                    Some("$argon2id$bob")
                );
                assert!(now.cred_gen > was.cred_gen);
            },
        ),
        (
            "rehash a password",
            rehash("alice", "$argon2id$alice"),
            |before, after| {
                let (was, now) = (&before.accounts["alice"], &after.accounts["alice"]);
                assert_ne!(now.password, was.password);
                assert_eq!((&now.hope, now.cred_gen), (&was.hope, was.cred_gen));
                assert_eq!((&now.row, now.fingerprint), (&was.row, was.fingerprint));
                assert!(now.generation > was.generation);
            },
        ),
        ("clear a password", password::clear("alice"), |_, after| {
            let a = &after.accounts["alice"];
            assert!(a.password.is_none() && a.hope.is_none());
        }),
        ("link", link::link("alice", L), |_, after| {
            assert_eq!(after.accounts["alice"].fingerprint, Some(L));
        }),
        ("unlink", link::unlink("bob"), |before, after| {
            let (was, now) = (&before.accounts["bob"], &after.accounts["bob"]);
            assert_eq!(now.fingerprint, None);
            assert!(now.generation > was.generation);
            assert_eq!(now.cred_gen, was.cred_gen);
        }),
        (
            "put a role",
            TxPart::PutRole(Role {
                title: "Moderators".into(),
                color: None,
                ..role("mods")
            }),
            |_, after| {
                let r = &after.roles["mods"];
                assert_eq!((r.title.as_str(), r.color), ("Moderators", None));
                assert!(r.extra.moderate && r.access.has(9));
            },
        ),
        (
            "delete a role",
            TxPart::DeleteRole("mods".into()),
            |before, after| {
                assert!(!after.roles.contains_key("mods"));
                let (was, now) = (&before.accounts["alice"], &after.accounts["alice"]);
                assert!(now.row.roles.is_empty() && now.generation > was.generation);
            },
        ),
        (
            "clear every HOPE secret",
            password::clear_all(&key()),
            |_, after| {
                let a = &after.accounts["alice"];
                assert!(a.hope.is_none() && a.password.is_some());
            },
        ),
        (
            "anchor",
            TxPart::Anchor {
                identity: K,
                successor: L,
                via_next: true,
            },
            |_, after| {
                let a = AnchorRow {
                    successor: L,
                    via_next: true,
                };
                assert_eq!(after.anchors.get(&K), Some(&a));
            },
        ),
        (
            "accept a rotation",
            TxPart::Rotation(RotationChange::Accept {
                from: K,
                to: L,
                at: t(300),
                record: Some(b"record".to_vec()),
            }),
            |_, after| {
                let r = RotationRow {
                    successor: L,
                    state: RotationState::Pending,
                    accepted_at: 300,
                };
                assert_eq!(after.rotations.get(&K), Some(&r));
            },
        ),
        (
            "hold a rotation",
            TxPart::Rotation(RotationChange::Hold {
                from: K,
                to: Q,
                at: t(300),
            }),
            |_, after| assert_eq!(after.rotations[&K].state, RotationState::Held),
        ),
        (
            "a pending rotation moved",
            TxPart::Rotation(RotationChange::Moved(P)),
            |_, after| assert_eq!(after.rotations[&P].state, RotationState::Moved),
        ),
    ];
    for (name, part, did) in cases {
        let c = seeded(new);
        let before = c.store.load().unwrap();
        let rows = commit(&c, vec![], vec![part]).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_ne!(rows, Rows::default(), "{name}");
        did(&before, &c.store.load().unwrap());
    }

    // A rotation's record, with it or shown later, is the store's record
    // of it, and the first one stands.
    let c = seeded(new);
    let record = |from, to, r: &[u8]| {
        TxPart::Rotation(RotationChange::Record {
            from,
            to,
            record: r.to_vec(),
        })
    };
    commit(&c, vec![], vec![record(P, Q, b"first")]).unwrap();
    commit(&c, vec![], vec![record(P, Q, b"second")]).unwrap();
    let kept = c.relationships.rotation_from(&P).unwrap();
    assert_eq!(kept, Some((Q, b"first".to_vec())));
    let accept = TxPart::Rotation(RotationChange::Accept {
        from: K,
        to: L,
        at: t(300),
        record: Some(b"record".to_vec()),
    });
    commit(&c, vec![], vec![accept]).unwrap();
    let kept = c.relationships.rotation_from(&K).unwrap();
    assert_eq!(kept, Some((L, b"record".to_vec())));
}

/// Every step from every state a rotation can be in: the ones that are
/// steps, where they lead, and the rest refused and changing nothing.
fn a_rotation_takes_only_its_states_steps(new: &dyn Fn() -> CoreFile) {
    use RotationState as State;
    let finishing = || State::Finishing(Some("alice".into()));
    let accept = TxPart::Rotation(RotationChange::Accept {
        from: K,
        to: L,
        at: t(300),
        record: None,
    });
    let hold = TxPart::Rotation(RotationChange::Hold {
        from: K,
        to: L,
        at: t(300),
    });
    let step = |c| TxPart::Rotation(c);
    let states = [
        (State::Pending, vec![accept.clone()]),
        (State::Held, vec![hold]),
        (
            State::Moved,
            vec![accept.clone(), step(RotationChange::Moved(K))],
        ),
        (
            State::Waiting,
            vec![accept.clone(), step(RotationChange::Wait(K))],
        ),
        (
            finishing(),
            vec![
                accept.clone(),
                step(RotationChange::Finishing(K, Some("alice".into()))),
            ],
        ),
        (
            State::Finishing(None),
            vec![accept, step(RotationChange::Finishing(K, None))],
        ),
    ];
    for (was, made) in states {
        let steps = [
            (RotationChange::Moved(K), was.unfinished(), State::Moved),
            (RotationChange::Wait(K), was.unfinished(), State::Waiting),
            (
                RotationChange::Finishing(K, Some("alice".into())),
                was == State::Pending,
                finishing(),
            ),
        ];
        for (change, taken, then) in steps {
            let c = seeded(new);
            commit(&c, vec![], made.clone()).unwrap();
            let before = c.store.load().unwrap().rotations[&K].clone();
            assert_eq!(before.state, was);
            let did = commit(&c, vec![], vec![step(change.clone())]);
            assert_eq!(did.is_ok(), taken, "{change:?} from {was:?}");
            let after = c.store.load().unwrap().rotations[&K].clone();
            let state = if taken { then } else { was.clone() };
            assert_eq!(after, RotationRow { state, ..before }, "{change:?}");
        }
        // One live rotation into a key, whatever is left of it to move.
        let c = seeded(new);
        commit(&c, vec![], made).unwrap();
        let second = step(RotationChange::Accept {
            from: [30; 32],
            to: L,
            at: t(301),
            record: None,
        });
        let did = commit(&c, vec![], vec![second]);
        assert_eq!(did.is_ok(), was == State::Held, "a second beside {was:?}");
    }
}

fn every_expectation_is_checked_and_one_unmet_changes_nothing(new: &dyn Fn() -> CoreFile) {
    let alice_gen = |c: &CoreFile| c.store.load().unwrap().accounts["alice"].generation;
    // An expectation given alice's generation, and whether it holds.
    type Case<'a> = (&'a str, fn(u64) -> Expect, bool);
    let cases: Vec<Case> = vec![
        (
            "generation",
            |g| Expect::Generation("alice".into(), g),
            true,
        ),
        (
            "another generation",
            |g| Expect::Generation("alice".into(), g + 1),
            false,
        ),
        (
            "generation of nobody",
            |g| Expect::Generation("zed".into(), g),
            false,
        ),
        ("absent", |_| Expect::Absent("zed".into()), true),
        (
            "absent, but there",
            |_| Expect::Absent("alice".into()),
            false,
        ),
        ("unlinked", |_| Expect::Unlinked(L), true),
        ("unlinked, but linked", |_| Expect::Unlinked(K), false),
        ("the link", |_| Expect::Links("bob".into(), K), true),
        ("another link", |_| Expect::Links("bob".into(), L), false),
        ("no link", |_| Expect::Links("alice".into(), K), false),
        ("nobody's link", |_| Expect::Links("zed".into(), K), false),
        (
            "the role",
            |_| Expect::RoleIs("mods".into(), Some(role("mods"))),
            true,
        ),
        ("no role", |_| Expect::RoleIs("ops".into(), None), true),
        (
            "another role",
            |_| Expect::RoleIs("mods".into(), Some(Role::empty("mods"))),
            false,
        ),
        (
            "a role, but none",
            |_| Expect::RoleIs("ops".into(), Some(role("ops"))),
            false,
        ),
        ("no rotation", |_| Expect::NoRotationFrom(K), true),
        ("no rotation, but one", |_| Expect::NoRotationFrom(P), false),
        ("the anchor", |_| Expect::AnchorIs(P, Some(Q)), true),
        ("no anchor", |_| Expect::AnchorIs(K, None), true),
        ("another anchor", |_| Expect::AnchorIs(P, Some(R)), false),
        (
            "an anchor, but none",
            |_| Expect::AnchorIs(K, Some(Q)),
            false,
        ),
    ];
    for (name, expect, met) in cases {
        let c = seeded(new);
        let expect = expect(alice_gen(&c));
        let before = state(&c);
        let got = commit(
            &c,
            vec![expect],
            vec![TxPart::CreateAccount(row("zed"), t(1))],
        );
        if met {
            got.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_ne!(state(&c), before, "{name}: nothing was made");
        } else {
            let e = got.expect_err(name);
            assert!(e.starts_with("expectation unmet"), "{name}: {e}");
            assert_eq!(state(&c), before, "{name}");
        }
    }
}

fn a_constraint_refuses_the_whole_commit(new: &dyn Fn() -> CoreFile) {
    let bot = |login: &str| AccountRow {
        bot: true,
        ..row(login)
    };
    let cases: Vec<(&str, Vec<TxPart>)> = vec![
        (
            "a login made twice",
            vec![TxPart::CreateAccount(row("alice"), t(1))],
        ),
        (
            "an uppercase login",
            vec![TxPart::CreateAccount(row("Zed"), t(1))],
        ),
        (
            "a long login",
            vec![TxPart::CreateAccount(row(&"z".repeat(32)), t(1))],
        ),
        ("an empty login", vec![TxPart::CreateAccount(row(""), t(1))]),
        (
            "a role that does not exist",
            vec![TxPart::CreateAccount(
                AccountRow {
                    roles: vec!["ops".into()],
                    ..row("zed")
                },
                t(1),
            )],
        ),
        (
            "a role listed twice",
            vec![TxPart::UpdateAccount(AccountRow {
                roles: vec!["mods".into(), "mods".into()],
                ..row("bob")
            })],
        ),
        (
            "a bit out of range",
            vec![TxPart::UpdateAccount(AccountRow {
                access: BTreeMap::from([(64, true)]),
                ..row("bob")
            })],
        ),
        (
            "an extra key there is none of",
            vec![TxPart::UpdateAccount(AccountRow {
                extra: BTreeMap::from([("vouch".into(), true)]),
                ..row("bob")
            })],
        ),
        (
            "an account that is not there",
            vec![TxPart::UpdateAccount(row("zed"))],
        ),
        (
            "a delete of nobody",
            vec![TxPart::DeleteAccount("zed".into())],
        ),
        ("a password for nobody", vec![password::clear("zed")]),
        ("a link for nobody", vec![link::unlink("zed")]),
        ("a key linked twice", vec![link::link("alice", K)]),
        (
            "a bot with a password",
            vec![TxPart::UpdateAccount(bot("alice"))],
        ),
        ("a bot with a link", vec![TxPart::UpdateAccount(bot("bob"))]),
        (
            "the guest as a bot",
            vec![TxPart::CreateAccount(bot("guest"), t(1))],
        ),
        (
            "a password for a bot",
            vec![
                TxPart::CreateAccount(bot("zed"), t(1)),
                password::set_for_test("zed", "$x", None),
            ],
        ),
        (
            "a link to a bot",
            vec![
                TxPart::CreateAccount(bot("zed"), t(1)),
                link::link("zed", L),
            ],
        ),
        (
            "a role that is not there",
            vec![TxPart::DeleteRole("ops".into())],
        ),
        (
            "a color out of range",
            vec![TxPart::PutRole(Role {
                color: Some(0x100_0000),
                ..role("ops")
            })],
        ),
        (
            "a second anchor",
            vec![TxPart::Anchor {
                identity: P,
                successor: Q,
                via_next: false,
            }],
        ),
        (
            "a key rotated twice",
            vec![TxPart::Rotation(RotationChange::Hold {
                from: P,
                to: L,
                at: t(1),
            })],
        ),
        (
            "a second live rotation into a key",
            vec![TxPart::Rotation(RotationChange::Accept {
                from: K,
                to: Q,
                at: t(1),
                record: None,
            })],
        ),
        (
            "a login with a NUL",
            vec![TxPart::CreateAccount(row("a\0b"), t(1))],
        ),
        (
            "a role granting what says one person",
            vec![TxPart::PutRole(Role {
                extra: Extras {
                    inbox: true,
                    ..Extras::default()
                },
                ..role("ops")
            })],
        ),
        (
            "a record before its rotation",
            vec![
                TxPart::Rotation(RotationChange::Record {
                    from: K,
                    to: L,
                    record: b"r".to_vec(),
                }),
                TxPart::Rotation(RotationChange::Accept {
                    from: K,
                    to: L,
                    at: t(1),
                    record: None,
                }),
            ],
        ),
        (
            "a record naming another successor",
            vec![TxPart::Rotation(RotationChange::Record {
                from: P,
                to: R,
                record: b"r".to_vec(),
            })],
        ),
        (
            "a record of a held rotation",
            vec![TxPart::Rotation(RotationChange::Record {
                from: R,
                to: Q,
                record: b"r".to_vec(),
            })],
        ),
        (
            "an acceptance a kept record names another successor of",
            vec![TxPart::Rotation(RotationChange::Accept {
                from: M,
                to: L,
                at: t(1),
                record: None,
            })],
        ),
        (
            "a record beside a kept one naming another successor",
            vec![TxPart::Rotation(RotationChange::Record {
                from: S,
                to: T,
                record: b"r".to_vec(),
            })],
        ),
        (
            "a hold beside a kept record",
            vec![TxPart::Rotation(RotationChange::Hold {
                from: M,
                to: L,
                at: t(1),
            })],
        ),
        (
            "a hold beside a kept record of the same successor",
            vec![TxPart::Rotation(RotationChange::Hold {
                from: M,
                to: P,
                at: t(1),
            })],
        ),
        (
            "a held rotation moved",
            vec![TxPart::Rotation(RotationChange::Moved(R))],
        ),
        (
            "no rotation moved",
            vec![TxPart::Rotation(RotationChange::Moved(K))],
        ),
    ];
    for (name, refused) in cases {
        let c = seeded(new);
        commit(&c, vec![], vec![TxPart::CreateAccount(row("dan"), t(1))]).unwrap();
        let before = state(&c);
        // A delete, first in the store's order, so it is applied before
        // every refused part and the refusal takes it back.
        let mut parts = vec![TxPart::DeleteAccount("dan".into())];
        parts.extend(refused);
        assert!(commit(&c, vec![], parts).is_err(), "{name}");
        assert_eq!(state(&c), before, "{name}");
    }
}

fn account_parts_apply_in_the_stores_order(new: &dyn Fn() -> CoreFile) {
    // Each would be refused applied as listed: a key linked before the
    // account holding it is deleted, an account listing a role before it
    // is made, a login made again before it is deleted; and a bot made
    // before its password goes.
    let scenarios = [
        vec![
            link::link("alice", K),
            TxPart::CreateAccount(
                AccountRow {
                    roles: vec!["ops".into()],
                    ..row("carol")
                },
                t(1),
            ),
            TxPart::PutRole(role("ops")),
            TxPart::CreateAccount(row("bob"), t(2)),
            TxPart::DeleteAccount("bob".into()),
        ],
        vec![
            TxPart::UpdateAccount(AccountRow {
                bot: true,
                ..row("alice")
            }),
            password::clear("alice"),
        ],
    ];
    for parts in scenarios {
        let mut first = None;
        for turn in 0..parts.len() {
            let mut order = parts.clone();
            order.rotate_left(turn);
            order.reverse();
            let c = seeded(new);
            commit(&c, vec![], order).unwrap_or_else(|e| panic!("turn {turn}: {e}"));
            let load = c.store.load().unwrap();
            match &first {
                None => first = Some(load),
                Some(first) => assert_eq!(&load, first, "turn {turn}"),
            }
        }
    }
}

/// The first seal records its key, a clear records the next, and a secret
/// under any other is refused whole: no secret is kept that the key in
/// use cannot open.
fn every_secret_is_sealed_under_the_recorded_key(new: &dyn Fn() -> CoreFile) {
    let c = new();
    let (a, b) = (key(), HopeKey::from_bytes([2; 32]));
    let recorded = |c: &CoreFile| c.store.load().unwrap().meta.get(HOPE_KEY_ID).cloned();
    let seal =
        |login: &str, key: &HopeKey| password::set_for_test(login, "$x", Some(sealed_under(key)));
    let accounts = ["alice", "bob"].map(|l| TxPart::CreateAccount(row(l), t(1)));
    commit(&c, vec![], accounts.to_vec()).unwrap();
    assert_eq!(recorded(&c), None);
    commit(&c, vec![], vec![seal("alice", &a)]).unwrap();
    assert_eq!(recorded(&c).as_deref(), Some(a.id()));
    let refused: Vec<(&str, Vec<TxPart>)> = vec![
        ("a seal under another key", vec![seal("bob", &b)]),
        (
            "a seal under the old key beside a clear",
            vec![password::clear_all(&b), seal("bob", &a)],
        ),
    ];
    for (what, parts) in refused {
        let before = c.store.load().unwrap();
        assert!(commit(&c, vec![], parts).is_err(), "{what}");
        assert_eq!(c.store.load().unwrap(), before, "{what}");
    }
    let rows = commit(&c, vec![], vec![password::clear_all(&b), seal("bob", &b)]).unwrap();
    assert_eq!(recorded(&c).as_deref(), Some(b.id()));
    let after = c.store.load().unwrap();
    assert!(after.accounts["alice"].hope.is_none() && after.accounts["alice"].password.is_some());
    assert_eq!(after.accounts["bob"].hope, Some(sealed_under(&b)));
    assert!(
        rows.accounts.contains_key("alice"),
        "the cleared account is answered"
    );
    assert!(commit(&c, vec![], vec![seal("alice", &a)]).is_err());
}
