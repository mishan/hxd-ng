//! What a run's sessions write to the separate stores as they serve, held
//! to a model that knows only the accounts' commits (6). A device is under
//! the mailbox its account had as it was queued: a link moves the bare
//! login's to the key, an unlink leaves the key's, a rotation drops them,
//! and a delete takes what is under the login and the key it links. A
//! category followed goes the same way, but to a rotation's successor. An
//! avatar is its login's until the account goes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use super::{granting, Ablated, Act, Dump, Row, Run, Stores, KEYS, LOGINS};
use crate::access::bit;
use crate::account::AuthBackend;
use crate::account_store::{RotationState, Snapshot};
use crate::accounts::account_parts;
use crate::avatar::{AvatarImages, AvatarLimits, AvatarOwner, AvatarPolicy};
use crate::history::{HistoryPolicy, LineId};
use crate::inbox::Mailbox;
use crate::media::{Canonical, MediaCodec, MediaReject, MediaType};
use crate::news::{NewNode, NewsError, NewsPolicy, NodeKind, NotifyPolicy, SubScope, Subscription};
use crate::outbox::{conformance, MailboxKey, StoreName};
use crate::push::{Device, DeviceId, PushPolicy, Registration};
use crate::reaction::{ReactionKey, ReactionPolicy, Reactions};
use crate::roster::Uid;
use crate::Core;

/// Where each row must be, by the commits alone.
#[derive(Default)]
pub(super) struct Written {
    /// By the mailbox it is under: one device may be under several.
    devices: BTreeSet<(MailboxKey, String)>,
    follows: BTreeSet<(MailboxKey, String)>,
    /// The lines reacted to.
    reactions: BTreeSet<(MailboxKey, String)>,
    /// The scopes the run made to be followed.
    ours: BTreeSet<String>,
    /// Each login's, as the bytes it was given as.
    avatars: BTreeMap<String, Vec<u8>>,
    /// Every mailbox an account has had.
    known: BTreeSet<MailboxKey>,
}

impl Written {
    /// What sessions of `login`'s left under it before a link that owed no
    /// claim, `fp`'s.
    pub(super) fn claimed(&mut self, login: &str, fp: [u8; 32]) {
        let (bare, key) = (MailboxKey::Login(login.into()), MailboxKey::Key(fp));
        for rows in self.keyed() {
            rekey(rows, &bare, &key);
        }
    }

    /// The rows a link moves and a delete takes.
    fn keyed(&mut self) -> [&mut BTreeSet<(MailboxKey, String)>; 3] {
        [&mut self.devices, &mut self.follows, &mut self.reactions]
    }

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
                    for rows in self.keyed() {
                        rows.retain(|(m, _)| *m != bare && Some(m) != key.as_ref());
                    }
                    self.avatars.remove(login);
                }
                (None, Some(now)) => {
                    let Some(key) = now.fingerprint else { continue };
                    self.claimed(login, key);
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
                let old = MailboxKey::Key(*from);
                (self.devices).retain(|(m, _)| *m != old);
                let mut to = r.successor;
                while moved(after, &to) {
                    to = after.rotations[&to].successor;
                }
                for rows in [&mut self.follows, &mut self.reactions] {
                    rekey(rows, &old, &MailboxKey::Key(to));
                }
            }
        }
    }
}

fn under(rows: &BTreeSet<(MailboxKey, String)>, of: &MailboxKey) -> Vec<String> {
    let mine = rows.iter().filter(|(m, _)| m == of);
    mine.map(|(_, id)| id.clone()).collect()
}

fn rekey(rows: &mut BTreeSet<(MailboxKey, String)>, from: &MailboxKey, to: &MailboxKey) {
    let now = |m| if m == *from { to.clone() } else { m };
    let was = std::mem::take(rows);
    rows.extend(was.into_iter().map(|(m, id)| (now(m), id)));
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

/// `core` with the run's news, push and avatar stores, and no limit on
/// any a run could reach.
pub(super) fn attach_stores(core: Core, stores: &conformance::Stores) -> Core {
    let avatars = AvatarPolicy {
        set_interval: Duration::ZERO,
        ..AvatarPolicy::default()
    };
    let news = NewsPolicy {
        notify: Some(NotifyPolicy {
            max_subs: 1000,
            ..NotifyPolicy::default()
        }),
        ..NewsPolicy::default()
    };
    let reactions = ReactionPolicy {
        burst: 1_000_000,
        ..ReactionPolicy::default()
    };
    core.with_history(stores.history.1.clone(), HistoryPolicy::default())
        .with_reactions(reactions)
        .with_news(stores.news.1.clone(), news)
        .with_avatars(stores.avatars.1.clone(), Arc::new(AsGiven), avatars)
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

    fn follows_under(&self, of: &MailboxKey) -> Vec<String> {
        let rows = self.jobs.news.1.subscriptions(&mailbox(of)).unwrap();
        scopes(rows)
    }

    /// The lines `of` holds a reaction on.
    fn reacted_under(&self, of: &MailboxKey) -> Vec<String> {
        let shown = (self.jobs.history.1).reactions(&self.lines(), Some(&mailbox(of)));
        own_lines(shown.unwrap())
    }

    /// Every line of the log's.
    fn lines(&self) -> Vec<LineId> {
        let last = self.core.roster.lock().unwrap().last_ids.get(&0).copied();
        (1..=last.unwrap_or_default()).collect()
    }

    /// A line relayed in the lobby that nobody has reacted to yet.
    fn line(&self) -> LineId {
        let line = crate::history::conformance::line(1);
        let id = self.jobs.history.1.append_all(&[line]).unwrap()[0].id;
        self.core.roster.lock().unwrap().last_ids.insert(0, id);
        id
    }

    /// A category nobody follows yet.
    fn category(&self, n: usize) -> SubScope {
        let node = NewNode {
            parent: None,
            kind: NodeKind::Category,
            name: format!("run {n}"),
            guid: std::array::from_fn(|i| n.to_le_bytes().get(i).copied().unwrap_or(0xff)),
            at: SystemTime::now(),
        };
        SubScope::Category(self.jobs.news.1.create_node(&node, 16).unwrap().id)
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
            for id in self.follows_under(&of) {
                written.follows.insert((of.clone(), id));
            }
            for id in self.reacted_under(&of) {
                written.reactions.insert((of.clone(), id));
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
        row: Row,
        racing: Option<Act>,
    ) -> Result<(), String> {
        let uid = self.uid_of(who).ok_or("no session")?;
        self.writes += 1;
        let (login, n) = (LOGINS[who], self.writes);
        let sent = match row {
            Row::Device => Sent::Device(n),
            Row::Avatar => Sent::Avatar(n),
            Row::Follow => Sent::Follow(self.category(n)),
            Row::Reaction => Sent::Reaction(self.line()),
        };
        let answer = match racing {
            None => {
                let made = self.checked(|run| send(&run.core, uid, sent));
                if made.is_ok() {
                    self.due(login, sent);
                }
                made
            }
            Some(_) if self.ablated == Ablated::AvatarUnshown => {
                self.due(login, sent);
                let row = conformance::avatar(&bytes(n));
                let owner = AvatarOwner::Account(login.into());
                self.jobs.avatars.1.save(&owner, Some(&row)).unwrap();
                return Ok(());
            }
            Some(act) if self.ablated == Ablated::WriteUnresolved => {
                let owner = mailbox(&self.mailbox_of(login).unwrap());
                self.due(login, sent);
                self.act(act, who)?;
                // Past the claims owed once too, which would mend it.
                for _ in 0..2 {
                    self.tick(Instant::now());
                }
                match sent {
                    Sent::Follow(scope) => {
                        let news = &self.jobs.news.1;
                        let made = news.subscribe(&owner, scope, 1000, SystemTime::now());
                        made.map(drop).unwrap();
                    }
                    Sent::Reaction(line) => {
                        let log = &self.jobs.history.1;
                        crate::history::conformance::react(&**log, &owner, line, "👍", true, 50);
                    }
                    _ => {
                        let row = conformance::device(&owner, device_id(n).as_str());
                        self.jobs.push.1.register(&row, 1000).map(drop).unwrap();
                    }
                }
                return Ok(());
            }
            Some(act) => {
                let core = self.core.clone();
                let storing = sent;
                let of = core.mailbox_now(uid).expect("a session of the login");
                let parked = self.queued.arm("queued");
                std::thread::scope(|t| {
                    let sending = t.spawn(|| send(&core, uid, sent));
                    let queued = parked.arrived_while(|| !sending.is_finished());
                    let parked = queued.then_some(parked);
                    if queued {
                        self.due(login, sent);
                    }
                    let changed = self.checked(|run| run.act(act, who));
                    if matches!(act, Act::Rotate { .. }) {
                        self.move_rotations();
                    }
                    if let Some(parked) = parked {
                        parked.release();
                    }
                    let sent = sending.join().expect("the write");
                    // A reaction's place is at the desk, where a job ahead of
                    // it may fail yet.
                    let held_back = self.injected() && self.core.desk_holds_back(&of);
                    if let (true, Err(_), Sent::Reaction(line)) = (held_back, &sent, storing) {
                        let mut written = self.planned.written.lock().unwrap();
                        (written.reactions).retain(|(_, l)| *l != line.to_string());
                        return Err(format!("{sent:?}"));
                    }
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

    /// What `login` sent taken now.
    fn due(&self, login: &str, sent: Sent) {
        let mut written = self.planned.written.lock().unwrap();
        let person = self.accounts.lookup(login).is_ok_and(|a| a.is_person());
        let of = || self.mailbox_of(login).expect("a session's account");
        match sent {
            Sent::Avatar(n) if person => drop(written.avatars.insert(login.into(), bytes(n))),
            Sent::Avatar(_) => {}
            Sent::Device(n) => {
                (written.devices).insert((of(), device_id(n).as_str().into()));
            }
            Sent::Follow(scope) => {
                written.ours.insert(scope.key());
                written.follows.insert((of(), scope.key()));
            }
            Sent::Reaction(line) => {
                written.ours.insert(line.to_string());
                written.reactions.insert((of(), line.to_string()));
            }
        }
    }

    /// A read of `login`'s devices, its reactions and what it follows, whatever is
    /// queued: what the commits left it, and no failure of a job behind it.
    fn reads_its_own(&mut self, login: &str) {
        let Some(of) = self.mailbox_of(login) else {
            return;
        };
        let store = self.core.push_store().unwrap();
        match store.devices(&mailbox(&of), SystemTime::now()) {
            Ok(read) => {
                let due = under(&self.planned.written.lock().unwrap().devices, &of);
                assert_eq!(sorted(read), due, "{login}: read another's devices");
            }
            Err(e) => assert!(self.injected(), "{login}: a read refused: {e}"),
        }
        let who = LOGINS.iter().position(|l| *l == login).unwrap();
        let stays = |uid: &Uid| self.core.staying(*uid).is_ok();
        if let Some(uid) = self.uid_of(who).filter(stays) {
            match self.core.line_reactions(uid, &self.lines()) {
                Ok(read) => {
                    let due = under(&self.planned.written.lock().unwrap().reactions, &of);
                    assert_eq!(own_lines(read), due, "{login}: shown another's reactions");
                    self.ran.own += 1;
                }
                Err(e) => assert!(self.injected(), "{login}: a read refused: {e}"),
            }
        }
        // An edit leaves out of a row what its role grants, so a role's end
        // may take the news from it.
        let reads = (self.accounts.lookup(login))
            .is_ok_and(|a| a.has_inbox && a.access.has(bit::READ_NEWS));
        let Some(uid) = self.uid_of(who).filter(|_| reads) else {
            return;
        };
        match self.core.news_subs(uid) {
            Ok(read) => {
                let due = under(&self.planned.written.lock().unwrap().follows, &of);
                assert_eq!(scopes(read), due, "{login}: read what another follows");
                self.ran.reads += 1;
            }
            // A session of an act's that ends it, still in the run's list.
            Err(NewsError::NoSession) => {
                let r = self.core.roster.lock().unwrap();
                let ends = r.leaving(uid) || r.users[&uid].account_gone;
                assert!(ends, "{login}: a read refused to a session that stays");
            }
            Err(e) => assert!(self.injected(), "{login}: a read refused: {e:?}"),
        }
    }

    /// Check 6, once nothing is queued.
    pub(super) fn written_where_due(&mut self, what: &str) {
        let written = self.planned.written.lock().unwrap();
        for of in &written.known {
            let (held, due) = (self.follows_under(of), under(&written.follows, of));
            self.ran.followed += held.iter().filter(|id| written.ours.contains(*id)).count();
            assert_eq!(
                held, due,
                "{what}: what {of:?} follows is not where the commits put it"
            );
            let (held, due) = (self.reacted_under(of), under(&written.reactions, of));
            self.ran.reacted += held.iter().filter(|id| written.ours.contains(*id)).count();
            assert_eq!(
                held, due,
                "{what}: what {of:?} reacted to is not where the commits put it"
            );
            let (held, due) = (self.devices_under(of), under(&written.devices, of));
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

/// A row on its way: which device or avatar, or what is followed.
#[derive(Clone, Copy)]
enum Sent {
    Device(usize),
    Avatar(usize),
    Follow(SubScope),
    Reaction(LineId),
}

/// `sent` stored by `uid`, as a frontend asks for it.
fn send(core: &Core, uid: Uid, sent: Sent) -> Result<(), String> {
    match sent {
        Sent::Avatar(n) => (core.set_avatar(uid, &bytes(n)).map(drop)).map_err(said),
        Sent::Device(n) => (core.push_register(uid, registration(n)).map(drop)).map_err(said),
        Sent::Follow(scope) => (core.news_subscribe(uid, scope).map(drop)).map_err(said),
        Sent::Reaction(line) => {
            let key = ReactionKey::emoji("👍").unwrap();
            (core.react(uid, 0, line, &key, true).map(drop)).map_err(said)
        }
    }
}

fn said(e: impl std::fmt::Debug) -> String {
    format!("{e:?}")
}

fn scopes(rows: Vec<Subscription>) -> Vec<String> {
    let mut keys: Vec<_> = rows.iter().map(|s| s.scope.key()).collect();
    keys.sort();
    keys
}

/// The lines of `shown` its reader holds a reaction on.
fn own_lines(shown: HashMap<LineId, Reactions>) -> Vec<String> {
    let mine = shown.into_iter().filter(|(_, r)| !r.mine.is_empty());
    let mut lines: Vec<_> = mine.map(|(id, _)| id.to_string()).collect();
    lines.sort();
    lines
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

/// Alice's account deleted with a device, an avatar and a category
/// followed stored in `separate`, and one made at once, before the purges are applied, under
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
        for row in [Row::Device, Row::Avatar, Row::Follow, Row::Reaction] {
            run.write(1, row, None).unwrap();
        }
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
            for (at, store) in [
                (0, StoreName::History),
                (1, StoreName::News),
                (2, StoreName::Avatars),
                (3, StoreName::Push),
            ] {
                assert!(run.accounts.undone_jobs(&[store]) > 0, "{store:?}");
                let w = &run.writers[at];
                assert!(w.job_names(&MailboxKey::Login("alice".into())), "{store:?}");
            }
        };
        let answered = |run: &Run| {
            // Not `avatar_of`, which finds no session before the announce.
            let shown = (run.core.roster.lock().unwrap().users[&uid].avatar.as_ref())
                .map(|a| a.bytes.to_vec());
            let store = run.core.push_store().unwrap();
            let read = store.devices(&mailbox(&of), SystemTime::now()).unwrap();
            let follows = scopes(run.core.news_subs(uid).unwrap());
            let reacted = own_lines(run.core.line_reactions(uid, &run.lines()).unwrap());
            (shown, sorted(read), follows, reacted)
        };
        purging(&run);
        let before = (first != First::Writes).then(|| {
            run.core.restore_avatar(uid);
            answered(&run)
        });
        run.core.announce(uid);
        let (followed, line) = (run.category(100), run.line());
        let follow = Sent::Follow(followed);
        for sent in [
            Sent::Device(100),
            Sent::Avatar(100),
            follow,
            Sent::Reaction(line),
        ] {
            send(&run.core, uid, sent).unwrap();
        }
        let then = answered(&run);
        run.tick(Instant::now());
        let stored = (
            run.avatar_stored(login),
            run.devices_under(&of),
            run.follows_under(&of),
            run.reacted_under(&of),
        );
        assert_eq!(then, stored, "{login}: what it stored is not what is left");
        let theirs = vec![device_id(100).as_str().to_owned()];
        let own = (
            Some(bytes(100)),
            theirs,
            vec![followed.key()],
            vec![line.to_string()],
        );
        assert_eq!(stored, own, "{login}'s own");
        (before, then)
    };
    assert_eq!(
        answers(LOGINS[1], KEYS[1]),
        answers("alice2", [77; 32]),
        "answered by what was there before"
    );
}
