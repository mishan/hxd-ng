//! What every separate store's [`JobStore`] must answer, run against the
//! memory stores (through [`super::Marked`]) here and against SQLite in
//! `hxd-store-sqlite`: each job kind does what the store's own methods
//! do, empties what it moves or takes, tells across its ops what its
//! methods answer, finishes across ops with the marker set only by its
//! last, and is never applied twice.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{owed, Act, Applied, Job, JobKind, JobSpec, JobStore, Owes, StoreName, Told};
use crate::avatar::{Avatar, AvatarId, AvatarOwner, AvatarRef, AvatarStore};
use crate::history::{conformance::line, ChatLog};
use crate::inbox::Mailbox;
use crate::media::MediaType;
use crate::news::{Author, BodyType, NewNode, NewPost, NewsStore, NodeKind, SubScope};
use crate::push::{Device, DeviceId, PushStore};

/// A separate store under its own trait, beside the [`JobStore`] that
/// applies its jobs: for SQLite one store under both.
pub struct Stores {
    pub history: (Arc<dyn JobStore>, Arc<dyn ChatLog>),
    pub news: (Arc<dyn JobStore>, Arc<dyn NewsStore>),
    pub avatars: (Arc<dyn JobStore>, Arc<dyn AvatarStore>),
    pub push: (Arc<dyn JobStore>, Arc<dyn PushStore>),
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

/// Every mailbox a seeded store holds rows under.
fn mailboxes() -> [Mailbox; 6] {
    [
        alice(),
        Mailbox::login("alice"),
        Mailbox::identified("alice", B),
        Mailbox::login("carol"),
        Mailbox::identified("carol", C),
        Mailbox::login("bob"),
    ]
}

/// What the acts owe, each store's jobs once: a linked account deleted
/// and an unlinked one, a claim, two rotations.
fn jobs() -> Vec<JobSpec> {
    let (alice, carol) = (alice(), Mailbox::login("carol"));
    [
        Act::Delete(&alice),
        Act::Delete(&carol),
        Act::Claim {
            login: "carol",
            fp: C,
        },
        Act::Rotate {
            login: Some("alice"),
            from: A,
            to: B,
        },
        // Into a key that holds rows of its own.
        Act::Rotate {
            login: Some("carol"),
            from: C,
            to: A,
        },
    ]
    .into_iter()
    .flat_map(owed)
    .collect()
}

/// The mailboxes a job leaves nothing under: a reaction is forgotten
/// under the bare login too, and an account's avatar is its login's.
pub fn emptied(job: &JobSpec) -> Vec<Mailbox> {
    let login = Mailbox::login(job.login().unwrap_or_default());
    match (job.kind(), job.store()) {
        (JobKind::Purge, StoreName::History | StoreName::Push) => vec![job.mailbox(), login],
        (JobKind::Purge, StoreName::Avatars) => vec![login],
        (JobKind::Purge, _) => vec![job.mailbox()],
        (JobKind::Claim, _) => vec![login],
        (JobKind::Rotate, _) => vec![Mailbox::identified("", job.fp().unwrap())],
    }
}

/// Where a move takes rows from and to, in the stores that keep what
/// they move: a rotation drops the devices, and history's are checked by
/// the whole state.
fn moved(job: &JobSpec) -> Option<(Mailbox, Mailbox)> {
    let login = job.login().unwrap_or_default();
    let key = |fp: [u8; 32]| Mailbox::identified(login, fp);
    match (job.kind(), job.store()) {
        (_, StoreName::History | StoreName::Avatars) | (JobKind::Purge, _) => None,
        (JobKind::Rotate, StoreName::Push) => None,
        (JobKind::Claim, _) => Some((Mailbox::login(login), key(job.fp()?))),
        (JobKind::Rotate, _) => Some((key(job.fp()?), key(job.to_fp()?))),
    }
}

/// The memory stores, each under its job half.
pub fn memory() -> Stores {
    use crate::avatar::MemoryAvatars;
    use crate::history::MemoryLog;
    use crate::news::memory::MemoryNews;
    use crate::push::memory::MemoryDevices;
    let log: Arc<dyn ChatLog> = Arc::new(MemoryLog::default());
    let news: Arc<dyn NewsStore> = Arc::new(MemoryNews::new());
    let avatars: Arc<dyn AvatarStore> = Arc::new(MemoryAvatars::default());
    let push: Arc<dyn PushStore> = Arc::new(MemoryDevices::default());
    Stores {
        history: (Arc::new(super::Marked::new(log.clone())), log),
        news: (Arc::new(super::Marked::new(news.clone())), news),
        avatars: (Arc::new(super::Marked::new(avatars.clone())), avatars),
        push: (Arc::new(super::Marked::new(push.clone())), push),
    }
}

pub fn run(new: &dyn Fn() -> Stores) {
    each_job_does_what_its_methods_do_once(new);
}

fn each_job_does_what_its_methods_do_once(new: &dyn Fn() -> Stores) {
    for spec in jobs() {
        let store = spec.store();
        let (jobbed, methods) = (seeded(new), seeded(new));
        let jobs = jobs_of(&jobbed, store);
        let before = state(&jobbed, store);
        let moving = moved(&spec).map(|(from, to)| (held(&jobbed, store, &from), to));
        let job = Job { id: 5, spec };
        let mut told = Told::default();
        let mut ops = 0;
        loop {
            assert_eq!(jobs.applied_through(store).unwrap(), 0, "{job:?}");
            ops += 1;
            assert!(ops < 100, "{job:?} never finished");
            match jobs.apply_job(&job, 1).unwrap() {
                Applied::More(t) => told.extend(t),
                Applied::Done(t) => break told.extend(t),
                Applied::Skipped => panic!("{job:?} skipped above the marker"),
            }
        }
        assert_eq!(jobs.applied_through(store).unwrap(), 5);
        let after = state(&jobbed, store);
        assert_ne!(after, before, "{job:?} changed nothing");
        let mut methods_told = owe_by_methods(&methods, &job.spec);
        assert_eq!(after, state(&methods, store), "{job:?}");
        for t in [&mut told, &mut methods_told] {
            t.lines.sort_unstable();
            t.lines.dedup();
            t.devices
                .sort_by_key(|d| format!("{:?} {}", d.owner, d.devid.as_str()));
        }
        assert_eq!(
            told, methods_told,
            "{job:?} told otherwise than its methods"
        );
        // Every history and push job here changes some line's reactions
        // or takes some device, so a store telling nothing fails.
        let tells = matches!(store, StoreName::History | StoreName::Push);
        assert_eq!(told.is_empty(), !tells, "{job:?} told {told:?}");
        for m in emptied(&job.spec) {
            assert_eq!(held(&jobbed, store, &m), "", "{job:?} left {m:?}");
        }
        if let Some((was, to)) = moving {
            let now = held(&jobbed, store, &to);
            let now: Vec<_> = now.split(' ').collect();
            let lost: Vec<_> = (was.split(' ')).filter(|r| !now.contains(r)).collect();
            assert!(lost.is_empty(), "{job:?} did not bring {lost:?} to {to:?}");
        }
        // Applied again, or one before it, the store is left alone.
        for id in [5, 4] {
            let again = Job { id, ..job.clone() };
            assert_eq!(jobs.apply_job(&again, 1).unwrap(), Applied::Skipped);
        }
        assert_eq!(state(&jobbed, store), after, "{job:?} again");
        // Each store's marker is its own, wherever they share a file.
        for other in StoreName::ALL.into_iter().filter(|s| *s != store) {
            assert_eq!(jobs_of(&jobbed, other).applied_through(other).unwrap(), 0);
        }
    }
}

pub fn jobs_of(s: &Stores, store: StoreName) -> &dyn JobStore {
    match store {
        StoreName::History => &*s.history.0,
        StoreName::News => &*s.news.0,
        StoreName::Avatars => &*s.avatars.0,
        StoreName::Push => &*s.push.0,
    }
}

fn owe_by_methods(s: &Stores, job: &JobSpec) -> Told {
    match job.store() {
        StoreName::History => s.history.1.owe(job),
        StoreName::News => s.news.1.owe(job),
        StoreName::Avatars => s.avatars.1.owe(job),
        StoreName::Push => s.push.1.owe(job),
    }
    .unwrap()
}

pub(crate) fn avatar(bytes: &[u8]) -> Avatar {
    Avatar {
        meta: AvatarRef {
            id: AvatarId::of(bytes),
            mime: MediaType::Png,
            width: 1,
            height: 1,
        },
        bytes: bytes.into(),
        legacy_gif: None,
    }
}

pub(crate) fn device(owner: &Mailbox, id: &str) -> Device {
    Device {
        owner: owner.clone(),
        devid: DeviceId::parse(id).unwrap(),
        endpoint: format!("https://push.example/{id}"),
        p256dh: [4; 65],
        auth: [9; 16],
        expires: None,
        registered_at: t(10),
        last_push_at: None,
        delivery_point: None,
        epoch: 0,
    }
}

/// Rows under every mailbox, each store's own way, with some the
/// successor and the claimed key already hold, so a move must merge.
pub fn seeded(new: &dyn Fn() -> Stores) -> Stores {
    let s = new();
    let log = &s.history.1;
    let id = log.append_all(&[line(1)]).unwrap()[0].id;
    for (m, e) in mailboxes().iter().flat_map(|m| [(m, "👍"), (m, "🎉")]) {
        crate::history::conformance::react(&**log, m, id, e, true, 50);
    }
    let news = &s.news.1;
    let cat = |name: &str| {
        let node = NewNode {
            parent: None,
            kind: NodeKind::Category,
            name: name.into(),
            guid: [name.len() as u8; 16],
            at: t(5),
        };
        news.create_node(&node, 16).unwrap().id
    };
    let (general, other) = (cat("General"), cat("Other"));
    for m in mailboxes() {
        news.subscribe(&m, SubScope::Category(general), 16, t(6))
            .unwrap();
    }
    // What the source holds and its destination does not, so a claim
    // and a rotation each bring something over.
    for m in [alice(), Mailbox::login("carol")] {
        news.subscribe(&m, SubScope::Category(other), 16, t(6))
            .unwrap();
    }
    let post = NewPost {
        category: general,
        parent: None,
        author: Author {
            nick: "Alice".into(),
            login: Some("alice".into()),
            fingerprint: Some(A),
        },
        guest: None,
        subject: "hi".into(),
        body: "hi".into(),
        mime: BodyType::Plain,
        plain: None,
        refs: Vec::new(),
        at: t(7),
        follow: None,
        attachments: Vec::new(),
        attachment_owner: None,
        attachment_cutoff: t(0),
        feed: None,
        signed: None,
    };
    news.post(&post, 8, 8).unwrap();
    let owners = [
        AvatarOwner::Account("alice".into()),
        AvatarOwner::Account("carol".into()),
        AvatarOwner::Identity(A),
        AvatarOwner::Identity(C),
    ];
    for (n, owner) in owners.into_iter().enumerate() {
        s.avatars.1.save(&owner, Some(&avatar(&[n as u8]))).unwrap();
    }
    for m in mailboxes() {
        for id in ["phone-install", "tablet-install"] {
            s.push.1.register(&device(&m, id), 8).unwrap();
        }
    }
    let carol = Mailbox::login("carol");
    s.push
        .1
        .register(&device(&carol, "laptop-install"), 8)
        .unwrap();
    s
}

/// What `store` holds under `m`, empty for nothing.
pub fn held(s: &Stores, store: StoreName, m: &Mailbox) -> String {
    let mut out = String::new();
    match store {
        StoreName::History => {
            let mine = s.history.1.reactions(&[1], Some(m)).unwrap();
            let mine = mine.get(&1).map(|r| r.mine.clone()).unwrap_or_default();
            if !mine.is_empty() {
                out += &format!("{mine:?}");
            }
        }
        StoreName::News => {
            for sub in s.news.1.subscriptions(m).unwrap() {
                out += &format!("{:?} ", sub.scope);
            }
        }
        StoreName::Avatars => {
            let owner = match m.fingerprint {
                Some(fp) => AvatarOwner::Identity(fp),
                None => AvatarOwner::Account(m.login.clone()),
            };
            if let Some(a) = s.avatars.1.load(&owner).unwrap() {
                out += &format!("{:?}", a.meta.id);
            }
        }
        StoreName::Push => {
            for d in s.push.1.devices(m, t(20)).unwrap() {
                out += &format!("{} ", d.devid.as_str());
            }
        }
    }
    out
}

fn state(s: &Stores, store: StoreName) -> String {
    let mut out = String::new();
    for m in mailboxes() {
        out += &format!("{m:?}: {}\n", held(s, store, &m));
    }
    match store {
        StoreName::History => out += &format!("{:?}", s.history.1.reactors_on(&[1]).unwrap()),
        // What an account wrote stays when it goes, and moves with its key.
        StoreName::News => {
            for fp in [A, B] {
                let by = s
                    .news
                    .1
                    .articles_by(&Mailbox::identified("", fp), UNIX_EPOCH);
                out += &format!("wrote {:?}\n", by.unwrap());
            }
        }
        _ => {}
    }
    out
}
