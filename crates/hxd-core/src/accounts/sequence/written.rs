//! What a run's sessions write to the separate stores as they serve, held
//! to a model that knows only the accounts' commits (6). A device is under
//! the mailbox its account had as it was queued: a link moves the bare
//! login's to the key, an unlink leaves the key's, a rotation drops them,
//! and a delete takes what is under the login and the key it links. An
//! avatar is its login's until the account goes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::{granting, Ablated, Act, Dump, Run, Stores, KEYS, LOGINS};
use crate::account::AuthBackend;
use crate::account_store::{RotationState, Snapshot};
use crate::accounts::account_parts;
use crate::avatar::{AvatarImages, AvatarLimits, AvatarOwner, AvatarPolicy};
use crate::inbox::Mailbox;
use crate::media::{Canonical, MediaCodec, MediaReject, MediaType};
use crate::outbox::{conformance, MailboxKey, StoreName};
use crate::push::{Device, DeviceId, PushPolicy, Registration};
use crate::roster::Uid;
use crate::Core;

/// Where each row must be, by the commits alone.
#[derive(Default)]
pub(super) struct Written {
    /// By the mailbox it is under: one device may be under several.
    devices: BTreeSet<(MailboxKey, String)>,
    /// Each login's, as the bytes it was given as.
    avatars: BTreeMap<String, Vec<u8>>,
    /// Every mailbox an account has had.
    known: BTreeSet<MailboxKey>,
}

impl Written {
    /// A commit's change of the accounts, its mailboxes' rows with it.
    pub(super) fn follow(&mut self, before: &Snapshot, after: &Snapshot) {
        for (login, now) in &after.accounts {
            self.known.insert(MailboxKey::Login(login.clone()));
            self.known.extend(now.fingerprint.map(MailboxKey::Key));
        }
        for (login, was) in &before.accounts {
            let bare = MailboxKey::Login(login.clone());
            match (was.fingerprint, after.accounts.get(login)) {
                (key, None) => {
                    let key = key.map(MailboxKey::Key);
                    (self.devices).retain(|(m, _)| *m != bare && Some(m) != key.as_ref());
                    self.avatars.remove(login);
                }
                (None, Some(now)) => {
                    let Some(key) = now.fingerprint else { continue };
                    let devices = std::mem::take(&mut self.devices);
                    let to = |m| if m == bare { MailboxKey::Key(key) } else { m };
                    self.devices = devices.into_iter().map(|(m, id)| (to(m), id)).collect();
                }
                _ => {}
            }
        }
        let moved = |s: &Snapshot, from: &[u8; 32]| {
            (s.rotations.get(from)).is_some_and(|r| r.state == RotationState::Moved)
        };
        for (from, r) in &after.rotations {
            self.known.insert(MailboxKey::Key(r.successor));
            if moved(after, from) && !moved(before, from) {
                (self.devices).retain(|(m, _)| *m != MailboxKey::Key(*from));
            }
        }
    }

    fn under(&self, of: &MailboxKey) -> Vec<String> {
        let mine = self.devices.iter().filter(|(m, _)| m == of);
        mine.map(|(_, id)| id.clone()).collect()
    }
}

fn mailbox(of: &MailboxKey) -> Mailbox {
    match of {
        MailboxKey::Login(login) => Mailbox::login(login.clone()),
        MailboxKey::Key(fp) => Mailbox::identified("", *fp),
    }
}

/// An avatar that is the bytes it was given.
struct AsGiven;

impl MediaCodec for AsGiven {
    fn canonicalize(&self, _: &[u8]) -> Result<Canonical, MediaReject> {
        Err(MediaReject::Unsupported)
    }

    fn avatar(&self, input: &[u8], _: &AvatarLimits) -> Result<AvatarImages, MediaReject> {
        Ok(AvatarImages {
            canonical: Canonical {
                mime: MediaType::Png,
                width: 1,
                height: 1,
                bytes: input.to_vec(),
            },
            legacy_gif: None,
        })
    }
}

/// `core` with the run's push and avatar stores, and no limit on either
/// a run could reach.
pub(super) fn attach_stores(core: Core, stores: &conformance::Stores) -> Core {
    let avatars = AvatarPolicy {
        set_interval: Duration::ZERO,
        ..AvatarPolicy::default()
    };
    core.with_avatars(stores.avatars.1.clone(), Arc::new(AsGiven), avatars)
        .with_devices(stores.push.1.clone())
        .with_push_policy(PushPolicy {
            max_devices: 1000,
            ..PushPolicy::default()
        })
}

fn sorted(devices: Vec<Device>) -> Vec<String> {
    let mut ids: Vec<_> = (devices.iter())
        .map(|d| d.devid.as_str().to_owned())
        .collect();
    ids.sort();
    ids
}

impl Run {
    fn devices_under(&self, of: &MailboxKey) -> Vec<String> {
        let store = &self.jobs.push.1;
        sorted(store.devices(&mailbox(of), SystemTime::now()).unwrap())
    }

    fn avatar_stored(&self, login: &str) -> Option<Vec<u8>> {
        let owner = AvatarOwner::Account(login.into());
        let stored = self.jobs.avatars.1.load(&owner).unwrap();
        stored.map(|a| a.bytes.to_vec())
    }

    /// The model begun from what the seeded stores hold once everyone has
    /// logged in.
    pub(super) fn start_written(&mut self) {
        let snap = self.stores.accounts.load().unwrap();
        let mut written = Written::default();
        written.follow(&Snapshot::default(), &snap);
        written.known.extend(KEYS.map(MailboxKey::Key));
        for of in written.known.clone() {
            for id in self.devices_under(&of) {
                written.devices.insert((of.clone(), id));
            }
        }
        for login in LOGINS {
            let stored = self.avatar_stored(login);
            written.avatars.extend(stored.map(|a| (login.into(), a)));
        }
        *self.planned.written.lock().unwrap() = written;
    }

    fn mailbox_of(&self, login: &str) -> Option<MailboxKey> {
        let key = self.accounts.key_of(login)?;
        Some(key.map_or_else(|| MailboxKey::Login(login.into()), MailboxKey::Key))
    }

    /// A row written by `who`'s newest session, `racing` landing while
    /// it is queued: its place among the commits is where it was queued.
    pub(super) fn write(
        &mut self,
        who: usize,
        avatar: bool,
        racing: Option<Act>,
    ) -> Result<(), String> {
        let uid = self.uid_of(who).ok_or("no session")?;
        self.writes += 1;
        let (login, n) = (LOGINS[who], self.writes);
        let answer = match racing {
            None => {
                let made = self.checked(|run| send(&run.core, uid, avatar, n));
                if made.is_ok() {
                    self.due(login, avatar, n);
                }
                made
            }
            Some(_) if self.ablated == Ablated::AvatarUnshown => {
                self.due(login, true, n);
                let row = conformance::avatar(&bytes(n));
                let owner = AvatarOwner::Account(login.into());
                self.jobs.avatars.1.save(&owner, Some(&row)).unwrap();
                return Ok(());
            }
            Some(act) if self.ablated == Ablated::WriteUnresolved => {
                let owner = mailbox(&self.mailbox_of(login).unwrap());
                self.due(login, avatar, n);
                self.act(act, who)?;
                self.tick(Instant::now());
                let row = conformance::device(&owner, device_id(n).as_str());
                self.jobs.push.1.register(&row, 1000).map(drop).unwrap();
                return Ok(());
            }
            Some(act) => {
                let core = self.core.clone();
                let parked = self.queued.arm("queued");
                std::thread::scope(|t| {
                    let sending = t.spawn(|| send(&core, uid, avatar, n));
                    let queued = parked.arrived_while(|| !sending.is_finished());
                    let parked = queued.then_some(parked);
                    if queued {
                        self.due(login, avatar, n);
                    }
                    let changed = self.checked(|run| run.act(act, who));
                    if matches!(act, Act::Rotate { .. }) {
                        self.move_rotations();
                    }
                    if let Some(parked) = parked {
                        parked.release();
                    }
                    let sent = sending.join().expect("the write");
                    assert!(!queued || sent.is_ok(), "{login}: queued, then {sent:?}");
                    self.ran.overtaken += usize::from(queued && changed.is_ok());
                    match queued {
                        true => changed,
                        false => Err(format!("never queued: {sent:?}")),
                    }
                })
            }
        };
        self.reads_its_own(login);
        answer
    }

    /// Row `n` of `login`'s taken now.
    fn due(&self, login: &str, avatar: bool, n: usize) {
        let mut written = self.planned.written.lock().unwrap();
        let person = self.accounts.lookup(login).is_ok_and(|a| a.is_person());
        match avatar {
            true if person => drop(written.avatars.insert(login.into(), bytes(n))),
            true => {}
            false => {
                let of = self.mailbox_of(login).expect("a session's account");
                written.devices.insert((of, device_id(n).as_str().into()));
            }
        }
    }

    /// A read of `login`'s devices, whatever is queued: what the commits
    /// left it, and no failure of a job behind it.
    fn reads_its_own(&mut self, login: &str) {
        let Some(of) = self.mailbox_of(login) else {
            return;
        };
        let store = self.core.push_store().unwrap();
        match store.devices(&mailbox(&of), SystemTime::now()) {
            Ok(read) => {
                let due = self.planned.written.lock().unwrap().under(&of);
                assert_eq!(sorted(read), due, "{login}: read another's devices");
            }
            Err(e) => assert!(self.injected(), "{login}: a read refused: {e}"),
        }
    }

    /// Check 6, once nothing is queued.
    pub(super) fn written_where_due(&mut self, what: &str) {
        let written = self.planned.written.lock().unwrap();
        for of in &written.known {
            let (held, due) = (self.devices_under(of), written.under(of));
            self.ran.written += held.iter().filter(|id| id.starts_with(DEVICE)).count();
            assert_eq!(
                held, due,
                "{what}: what {of:?} holds is not where the commits put it"
            );
        }
        for login in LOGINS {
            let (held, due) = (self.avatar_stored(login), written.avatars.get(login));
            self.ran.written += usize::from(held.as_deref().is_some_and(is_ours));
            assert_eq!(
                held.as_ref(),
                due,
                "{what}: {login}'s avatar is not where the commits put it"
            );
        }
    }

    /// Every session of a person shows the avatar its account set.
    pub(super) fn shows_what_was_set(&mut self, what: &str) {
        let written = self.planned.written.lock().unwrap();
        let r = self.core.roster.lock().unwrap();
        for s in (r.users.values()).filter(|s| !s.system && !s.kicked && s.is_person) {
            let shown = s.avatar.as_ref().map(|a| a.bytes.to_vec());
            self.ran.shown += usize::from(shown.as_deref().is_some_and(is_ours));
            assert_eq!(
                shown.as_ref(),
                written.avatars.get(&s.login),
                "{what}: {} shows an avatar its account did not set",
                s.login
            );
        }
    }
}

/// How the rows a run's sessions wrote begin, the seeded ones otherwise.
const DEVICE: &str = "run-device-";
const AVATAR: &str = "avatar ";

fn is_ours(avatar: &[u8]) -> bool {
    avatar.starts_with(AVATAR.as_bytes())
}

fn device_id(n: usize) -> DeviceId {
    DeviceId::parse(&format!("{DEVICE}{n}")).unwrap()
}

fn bytes(n: usize) -> Vec<u8> {
    format!("{AVATAR}{n}").into()
}

fn registration(n: usize) -> Registration {
    Registration {
        devid: device_id(n),
        endpoint: format!("https://push.example/run-{n}"),
        p256dh: [4; 65],
        auth: [9; 16],
        expires: None,
    }
}

/// Row `n` stored by `uid`, as a frontend asks for it.
fn send(core: &Core, uid: Uid, avatar: bool, n: usize) -> Result<(), String> {
    match avatar {
        true => (core.set_avatar(uid, &bytes(n)).map(drop)).map_err(|e| format!("{e:?}")),
        false => (core.push_register(uid, registration(n)).map(drop)).map_err(|e| format!("{e:?}")),
    }
}

/// What the account made again does first.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum First {
    Reads,
    /// So its writes wait behind the purges.
    Writes,
    /// And its reads do not wait for the purges.
    ReadsAhead,
}

/// Alice's account deleted with a device and an avatar stored in
/// `separate`, and one made at once, before the purges are applied, under
/// her login, and her key where `linked`: its session is answered, and its
/// rows are left, as one's made under a login and a key nobody had. The
/// hold that refuses such an account today is passed by.
pub fn recreated(
    new_store: &dyn Fn() -> (Stores, Dump),
    separate: &dyn Fn() -> conformance::Stores,
    linked: bool,
    first: First,
) {
    let answers = |login: &str, key: [u8; 32]| {
        let mut run = Run::over(new_store, separate, Ablated::None);
        if linked {
            run.act(Act::Link, 1).unwrap();
            let pw = run.passwords[1].clone();
            run.login(1, Some(&pw), None).unwrap();
        }
        run.write(1, false, None).unwrap();
        run.write(1, true, None).unwrap();
        run.act(Act::Delete, 1).unwrap();
        run.drain();
        let parts = account_parts(login, granting(1), linked.then_some(key));
        run.accounts.put(parts);
        for w in &run.writers {
            w.ablate(crate::outbox::Ablated {
                reads_never_wait: first == First::ReadsAhead,
                ..Default::default()
            });
        }
        let (uid, _rx) = run.attach(run.accounts.stamped(login)).unwrap();
        let of = run.mailbox_of(login).unwrap();
        let purging = |run: &Run| {
            for store in [StoreName::Push, StoreName::Avatars] {
                assert!(run.accounts.undone_jobs(&[store]) > 0, "{store:?}");
                let w = &run.writers[2 + usize::from(store == StoreName::Push)];
                assert!(w.job_names(&MailboxKey::Login("alice".into())), "{store:?}");
            }
        };
        let answered = |run: &Run| {
            // Not `avatar_of`, which finds no session before the announce.
            let shown = (run.core.roster.lock().unwrap().users[&uid].avatar.as_ref())
                .map(|a| a.bytes.to_vec());
            let store = run.core.push_store().unwrap();
            let read = store.devices(&mailbox(&of), SystemTime::now()).unwrap();
            (shown, sorted(read))
        };
        purging(&run);
        let before = (first != First::Writes).then(|| {
            run.core.restore_avatar(uid);
            answered(&run)
        });
        run.core.announce(uid);
        for avatar in [false, true] {
            send(&run.core, uid, avatar, 100).unwrap();
        }
        let then = answered(&run);
        run.tick(Instant::now());
        let stored = (run.avatar_stored(login), run.devices_under(&of));
        assert_eq!(then, stored, "{login}: what it stored is not what is left");
        let theirs = vec![device_id(100).as_str().to_owned()];
        assert_eq!(stored, (Some(bytes(100)), theirs), "{login}'s own");
        (before, then)
    };
    assert_eq!(
        answers(LOGINS[1], KEYS[1]),
        answers("alice2", [77; 32]),
        "answered by what was there before"
    );
}
