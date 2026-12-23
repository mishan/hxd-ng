//! What every [`AccountStore`] must answer, run against the in-memory one
//! here and the SQLite one in `hxd-store-sqlite`: each part committed alone
//! does what the store methods it stands for do, a commit failing at any
//! part leaves nothing of it, and the store, not the list, orders the parts.
//!
//! Public, like [`crate::relationships::conformance`], because the
//! implementation it holds to the same answers lives in another crate.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{AccountStore, Answer, MetaKey, Moved, StoreTx, TxPart};
use crate::ban::{Ban, BanSource, BanTarget};
use crate::inbox::{
    Mailbox, MessageKind, MessageRef, MessageStore, NewMessage, Pushed, StoreError,
};
use crate::moderation::ModerationStore;
use crate::outbox::{Job, JobRow, JobSpec, StoreName};
use crate::reaction::{MessageReactAct, MessageReacted, ReactionKey};
use crate::relationships::{Cause, Part, RelationshipStore, Report, SentOn, Work};

/// One core file, under the store traits it is also read and seeded
/// through: for SQLite one store under all of them.
pub struct CoreFile {
    pub store: Arc<dyn AccountStore>,
    pub inbox: Arc<dyn MessageStore>,
    pub relationships: Arc<dyn RelationshipStore>,
    pub moderation: Arc<dyn ModerationStore>,
    /// `store_meta` as it reads.
    pub meta: Box<dyn Fn() -> BTreeMap<String, String>>,
}

mod accounts;

pub fn run(new: &dyn Fn() -> CoreFile) {
    accounts::run(new);
    each_part_alone_answers_as_its_methods_do(new);
    a_commit_failing_at_any_part_changes_nothing(new);
    a_rotation_no_store_can_place_is_refused(new);
    the_store_orders_the_parts_whatever_their_listed_order(new);
    owed_jobs_are_listed_by_store_and_marked_done(new);
}

const A: [u8; 32] = [1; 32];
const B: [u8; 32] = [2; 32];
const C: [u8; 32] = [3; 32];

fn t(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn alice() -> Mailbox {
    Mailbox::identified("alice", A)
}
fn successor() -> Mailbox {
    Mailbox::identified("alice", B)
}
fn bob() -> Mailbox {
    Mailbox::login("bob")
}
fn carol() -> Mailbox {
    Mailbox::login("carol")
}
fn carol_id() -> Mailbox {
    Mailbox::identified("carol", C)
}
fn dave() -> Mailbox {
    Mailbox::login("dave")
}

fn mailboxes() -> [Mailbox; 6] {
    [alice(), successor(), bob(), carol(), carol_id(), dave()]
}

fn send(c: &CoreFile, from: &Mailbox, to: &Mailbox, body: &str, on: Option<SentOn>) -> MessageRef {
    let m = NewMessage {
        recipient: to.clone(),
        sender: Some(from.clone()),
        sender_proved: None,
        sender_nick: from.login.clone(),
        body: body.into(),
        sent_at: t(20),
        guid: None,
        kind: MessageKind::Message,
        media: None,
        signed: None,
        friendship: on,
        sender_address: None,
        re: None,
        emoji: None,
    };
    match c.inbox.push(&m, usize::MAX).unwrap() {
        Pushed::Stored { reference, .. } => reference,
        other => panic!("expected {body:?} stored, got {other:?}"),
    }
}

fn react(c: &CoreFile, r: MessageRef, who: &Mailbox) {
    let reacted = c
        .inbox
        .react_message(&MessageReactAct {
            reference: r,
            who,
            nick: &who.login,
            key: &ReactionKey::emoji("👍").unwrap(),
            add: true,
            at: t(30),
            open_since: UNIX_EPOCH,
            max_keys: 8,
            max_per_user: 8,
        })
        .unwrap();
    assert!(matches!(reacted, MessageReacted::Applied(_)), "{reacted:?}");
}

fn ban(target: BanTarget) -> Ban {
    Ban {
        id: 0,
        target,
        reason: "spam".into(),
        note: None,
        actor: "op".into(),
        actor_fp: None,
        source: BanSource::Cli,
        created_at: t(5),
        expires_at: None,
        lifted_at: None,
        lifted_by: None,
        act: None,
    }
}

/// A file holding something for every part to move, merge or take:
/// friendships of the predecessor and the successor with one party, so a
/// rotation merges them; mail and reactions under every key; a bare
/// login's rows for a claim; and a ban on the predecessor.
fn seeded(new: &dyn Fn() -> CoreFile) -> CoreFile {
    let c = new();
    let r = &c.relationships;
    let first = r.befriend(&alice(), &bob(), t(10)).unwrap();
    r.befriend(&successor(), &bob(), t(11)).unwrap();
    send(
        &c,
        &alice(),
        &bob(),
        "instant",
        Some(SentOn::Relation(first)),
    );
    let to_alice = send(&c, &bob(), &alice(), "to alice", None);
    react(&c, to_alice, &alice());
    let to_successor = send(&c, &bob(), &successor(), "to the successor", None);
    react(&c, to_successor, &successor());
    send(&c, &dave(), &successor(), "dave to the successor", None);
    let between = send(&c, &alice(), &successor(), "between", None);
    react(&c, between, &alice());
    react(&c, between, &successor());
    let from_carol = send(&c, &carol(), &bob(), "from carol", None);
    react(&c, from_carol, &carol());
    send(&c, &bob(), &carol(), "to carol", None);
    let from_dave = send(&c, &dave(), &bob(), "from dave", None);
    react(&c, from_dave, &dave());
    r.set_blocked(&carol(), &dave(), true, t(12)).unwrap();
    r.set_alias(&carol(), &bob(), Some("b")).unwrap();
    c.moderation.ban(&ban(BanTarget::Identity(A))).unwrap();
    c.moderation
        .ban(&ban(BanTarget::Login("mallory".into())))
        .unwrap();
    c
}

/// One of each part, each finding something to do in a seeded file. The
/// relationship write names carol's bare login, which a claim moves, so
/// the order the store applies them in shows.
fn parts() -> Vec<TxPart> {
    vec![
        TxPart::Purge(dave()),
        TxPart::Claim {
            login: "carol".into(),
            fp: C,
        },
        TxPart::RotateRows {
            from: A,
            to: B,
            now: t(100),
            report: Report::of(&successor(), &bob(), t(100)),
            owe: vec![(Work::Settle(B), Cause::Always)],
        },
        TxPart::InboxUnlinked {
            login: "dave".into(),
            fp: A,
        },
        TxPart::Relationships(
            vec![
                Part::SetAlias(carol(), bob(), Some("bee".into())),
                Part::SetBlocked(bob(), dave(), true, t(50)),
                Part::Owe(Work::Settle(C), Cause::Always),
            ],
            Report {
                pairs: vec![(carol(), bob()), (carol_id(), bob())],
                now: t(100),
            },
        ),
        TxPart::Meta(MetaKey::Imported, b"yes".to_vec()),
        TxPart::Job(JobSpec::purge(StoreName::News, &dave())),
    ]
}

/// What each part does, by the store methods an act calls today.
fn by_methods(c: &CoreFile, part: &TxPart) -> Result<Answer, StoreError> {
    let reactor = |fp: &[u8; 32]| Mailbox::identified("", *fp);
    Ok(match part {
        TxPart::Purge(of) => Answer::Purged(c.inbox.purge(of)?),
        TxPart::Claim { login, fp } => {
            let rekeyed = c.relationships.claim(login, fp, &[])?;
            let restamped = c.inbox.restamp(&rekeyed.merged)?;
            let mail = c.inbox.claim(login, fp)?;
            let lost = c.inbox.rekey_message_reactions(
                &Mailbox::login(login.clone()),
                &Mailbox::identified(login.clone(), *fp),
            )?;
            Answer::Claimed(Moved {
                mail,
                lost,
                rekeyed,
                restamped,
            })
        }
        TxPart::InboxUnlinked { login, fp } => {
            c.inbox.unlinked(login, fp)?;
            Answer::Nothing
        }
        TxPart::Relationships(parts, report) => {
            let (did, left) = c.relationships.write(parts, report)?;
            Answer::Wrote(did, left)
        }
        TxPart::RotateRows {
            from,
            to,
            now,
            report,
            owe,
        } => {
            let mail = c.inbox.rotate(from, to)?;
            let lost = c
                .inbox
                .rekey_message_reactions(&reactor(from), &reactor(to))?;
            let (rekeyed, left) = c.relationships.rotate_reporting(from, to, report, owe)?;
            let restamped = c.inbox.restamp(&rekeyed.merged)?;
            let mut bans = Vec::new();
            for b in c.moderation.bans(Some(*now), None, usize::MAX)? {
                if b.target == BanTarget::Identity(*from) {
                    bans.push(c.moderation.ban(&Ban {
                        target: BanTarget::Identity(*to),
                        ..b
                    })?);
                }
            }
            Answer::Rotated {
                moved: Moved {
                    mail,
                    lost,
                    rekeyed,
                    restamped,
                },
                left,
                bans,
            }
        }
        TxPart::Fail { .. } => unreachable!("not a part of an act"),
        _ => unreachable!("no method stands for it"),
    })
}

/// Every message any of the mailboxes holds, by its reference: what a
/// reference, which is random, is compared across two files by.
fn bodies(c: &CoreFile) -> HashMap<MessageRef, String> {
    let mut found = HashMap::new();
    for m in mailboxes() {
        for msg in c.inbox.list(&m, None, 100).unwrap() {
            found.insert(msg.reference, msg.body);
        }
    }
    found
}

/// Everything the file holds that the parts touch, read through the
/// store traits, references named by their messages' bodies.
fn state(c: &CoreFile) -> String {
    let now = t(1000);
    let mut out = String::new();
    for m in mailboxes() {
        let msgs = c.inbox.list(&m, None, 100).unwrap();
        let refs: Vec<_> = msgs.iter().map(|x| x.reference).collect();
        let reactions = c
            .inbox
            .message_reactions(&refs, &m, UNIX_EPOCH, None)
            .unwrap();
        for x in &msgs {
            out += &format!(
                "{m:?} {} {} {:?} {:?} {:?} {:?} {:?}\n",
                x.id,
                x.cursor,
                x.sender,
                x.body,
                x.friendship,
                x.delivered_at,
                reactions.get(&x.reference),
            );
        }
        out += &format!(
            "{:?} {:?} {:?} {:?}\n",
            c.inbox.counts(&m).unwrap(),
            c.inbox.last_cursor(&m).unwrap(),
            c.relationships.relationships(&m, now).unwrap(),
            c.relationships.naming(&m, now).unwrap(),
        );
    }
    out += &format!(
        "{:?}\n{:?} {:?}\n{:?}\n{:?}\n",
        c.relationships.owed().unwrap(),
        c.relationships.moved(&A).unwrap(),
        c.relationships.orphans(now).unwrap(),
        c.moderation.bans(None, None, usize::MAX).unwrap(),
        (c.meta)(),
    );
    for store in StoreName::ALL {
        out += &format!("{:?}\n", c.store.jobs(store, 0).unwrap());
    }
    out += &format!(
        "{:?}\n{:?}\n",
        c.store.load().unwrap(),
        c.relationships.rotation_from(&[9; 32]).unwrap()
    );
    out
}

/// An answer as it compares across files: its lost references by body.
fn shown(c: &CoreFile, a: &Answer) -> String {
    let bodies = bodies(c);
    let mut a = a.clone();
    let lost = match &mut a {
        Answer::Claimed(m) | Answer::Rotated { moved: m, .. } => std::mem::take(&mut m.lost),
        _ => Vec::new(),
    };
    let lost: Vec<_> = lost.iter().map(|r| bodies.get(r)).collect();
    format!("{a:?} lost {lost:?}")
}

fn each_part_alone_answers_as_its_methods_do(new: &dyn Fn() -> CoreFile) {
    let untouched = state(&seeded(new));
    for part in parts() {
        let (committed, methods) = (seeded(new), seeded(new));
        let answers = committed
            .store
            .commit(&StoreTx {
                expect: Vec::new(),
                parts: vec![part.clone()],
            })
            .unwrap()
            .answers;
        assert_eq!(answers.len(), 1, "{part:?}");
        let after = state(&committed);
        assert_ne!(after, untouched, "{part:?} changed nothing");
        if let TxPart::Meta(key, value) = &part {
            assert_eq!(answers[0], Answer::Nothing);
            assert_eq!(
                (committed.meta)().get(key.as_str()).map(String::as_bytes),
                Some(&value[..]),
            );
            continue;
        }
        if let TxPart::Job(spec) = &part {
            assert_eq!(answers[0], Answer::Job(1));
            let job = Job {
                id: 1,
                spec: spec.clone(),
            };
            let listed = committed.store.jobs(spec.store(), 0).unwrap();
            assert_eq!(listed, [JobRow { job, done: false }]);
            continue;
        }
        let answer = by_methods(&methods, &part).unwrap();
        assert_eq!(
            shown(&committed, &answers[0]),
            shown(&methods, &answer),
            "{part:?}"
        );
        assert_eq!(after, state(&methods), "{part:?}");
    }
}

fn a_commit_failing_at_any_part_changes_nothing(new: &dyn Fn() -> CoreFile) {
    let whole = StoreTx {
        expect: Vec::new(),
        parts: [parts(), accounts::parts()].concat(),
    };
    let seeded = |new| {
        let c = seeded(new);
        accounts::seed(&c);
        c
    };
    let c = seeded(new);
    let before = state(&c);
    c.store.commit(&whole).unwrap();
    assert_ne!(state(&c), before, "the whole commit changed nothing");
    for after in 0..=whole.parts.len() {
        let c = seeded(new);
        let before = state(&c);
        let mut failing = whole.clone();
        failing.parts.push(TxPart::Fail { after });
        // The parts before the fault ran, so it is their writes that went.
        let e = c.store.commit(&failing).unwrap_err();
        assert_eq!(e.0, format!("failed after {after} parts"));
        assert_eq!(state(&c), before, "failing after {after}");
    }
}

fn a_rotation_no_store_can_place_is_refused(new: &dyn Fn() -> CoreFile) {
    let rotate = |from, to| TxPart::RotateRows {
        from,
        to,
        now: t(100),
        report: Report::of(&successor(), &bob(), t(100)),
        owe: vec![],
    };
    // A second rotation would find the first's moves under a key the
    // three stores resolve each their own way.
    let cases = [
        ("one key to itself", vec![rotate(A, A)]),
        ("two in one commit", vec![rotate(B, C), rotate(A, B)]),
    ];
    for (name, parts) in cases {
        let c = seeded(new);
        let before = state(&c);
        assert!(
            c.store
                .commit(&StoreTx {
                    expect: Vec::new(),
                    parts
                })
                .is_err(),
            "{name}"
        );
        assert_eq!(state(&c), before, "{name}");
    }
}

fn the_store_orders_the_parts_whatever_their_listed_order(new: &dyn Fn() -> CoreFile) {
    let listed = parts();
    let c = seeded(new);
    let answers = c
        .store
        .commit(&StoreTx {
            expect: Vec::new(),
            parts: listed.clone(),
        })
        .unwrap()
        .answers;
    let expected: Vec<_> = answers.iter().map(|a| shown(&c, a)).collect();
    let expected_state = state(&c);
    for turn in 1..listed.len() {
        let mut order: Vec<usize> = (0..listed.len()).collect();
        order.rotate_left(turn);
        order.reverse();
        let c = seeded(new);
        let parts = order.iter().map(|&i| listed[i].clone()).collect();
        let answers = c
            .store
            .commit(&StoreTx {
                expect: Vec::new(),
                parts,
            })
            .unwrap()
            .answers;
        let mut got = vec![String::new(); listed.len()];
        for (a, &i) in answers.iter().zip(&order) {
            got[i] = shown(&c, a);
        }
        assert_eq!(got, expected, "listed as {order:?}");
        assert_eq!(state(&c), expected_state, "listed as {order:?}");
    }
}

fn owed_jobs_are_listed_by_store_and_marked_done(new: &dyn Fn() -> CoreFile) {
    let c = new();
    let commit = |parts: Vec<TxPart>| {
        c.store.commit(&StoreTx {
            expect: Vec::new(),
            parts,
        })
    };
    let specs = [
        JobSpec::purge(StoreName::History, &alice()),
        JobSpec::claim(StoreName::News, "carol", C),
        JobSpec::rotate(StoreName::History, Some("alice"), A, B),
        JobSpec::rotate(StoreName::Push, None, A, B),
    ];
    let answers = commit(specs.iter().cloned().map(TxPart::Job).collect())
        .unwrap()
        .answers;
    assert_eq!(answers, (1..=4).map(Answer::Job).collect::<Vec<_>>());
    let listed = |store, above| -> Vec<(i64, bool)> {
        let rows = c.store.jobs(store, above).unwrap();
        rows.iter().map(|r| (r.job.id, r.done)).collect()
    };
    let history = c.store.jobs(StoreName::History, 0).unwrap();
    assert_eq!(history[1].job.spec, specs[2], "read back as written");
    assert_eq!(listed(StoreName::History, 0), [(1, false), (3, false)]);
    assert_eq!(listed(StoreName::History, 1), [(3, false)]);
    assert_eq!(listed(StoreName::Avatars, 0), []);

    commit(vec![TxPart::JobDone(1)]).unwrap();
    commit(vec![TxPart::JobDone(1)]).expect("done again is no change");
    commit(vec![TxPart::Settle(vec![2, 3])]).unwrap();
    assert_eq!(listed(StoreName::History, 0), [(1, true), (3, true)]);
    assert_eq!(listed(StoreName::News, 0), [(2, true)]);

    // A job never written refuses the whole commit, and a commit that
    // fails writes no job and issues no id.
    let before = state(&c);
    for parts in [
        vec![TxPart::JobDone(99)],
        vec![TxPart::Settle(vec![4, 99])],
        vec![TxPart::Job(specs[0].clone()), TxPart::Fail { after: 1 }],
    ] {
        assert!(commit(parts.clone()).is_err(), "{parts:?}");
        assert_eq!(state(&c), before, "{parts:?}");
    }
    let answers = commit(vec![TxPart::Job(specs[0].clone())]).unwrap().answers;
    assert_eq!(answers, [Answer::Job(5)]);
}
