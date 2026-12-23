//! Sequences of account acts by `root`, `alice` and `bob`, run against a
//! real core over a given store, conformance-style, as
//! [`crate::messaging::sequence`] runs friendship acts. After every step,
//! whatever failed in it:
//!
//! 1. an act or a login answered with an error leaves the store, the view
//!    and every session as they were, and tells nothing, but for what an
//!    unlink owes, written before its account commit and moot should that
//!    fail; a login racing an act is held to this from its attach, its
//!    racing act apart;
//! 2. the view is what a fresh load of the store builds;
//! 3. every session on the roster carries its account as the view
//!    resolves it and the color its roles give, no session is left for a login the view lacks, and one
//!    may act for its account exactly while the account links the key it
//!    acts under;
//! 4. every session was last told the account the view holds for it.
//!
//! And with nothing failing, ticks until quiet leave no job pending and
//! no owed relationship work, and a second round changes and tells
//! nothing (17).
//!
//! [`run_failing_each_call`] replays a sequence with each account commit,
//! a tick's settles among them, then each relationship-store call, of
//! each step failing in turn. The
//! separate stores' jobs are applied by writers the run steps itself, so
//! every run is the same run. Each check counts its runs ([`Ran`]), so a
//! check that never ran cannot pass for one that held.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::access::bit;
use crate::account::resolve::{AccountRow, Role};
use crate::account::{
    Account, AccountEdit, AuthBackend, AuthError, LinkOutcome, Proof, RoleEdit, StampedAccount,
    UnlinkOutcome,
};
use crate::account_store::failing::Failing as AccountsFailing;
use crate::account_store::{link, password, AccountStore, Committed, Snapshot, StoreTx, TxPart};
use crate::accounts::Accounts;
use crate::admin::WriteMode;
use crate::inbox::Mailbox;
use crate::inbox::StoreError;
use crate::messaging::MessagingError;
use crate::outbox::{conformance, JobRow, JobStore, Outbox, StoreName, Writer};
use crate::relationships::failing::Failing as RelationshipsFailing;
use crate::roster::{AttachInfo, Event, Uid};
use crate::{AccessBits, Core, Events, InboxPolicy};

pub use crate::messaging::sequence::{memory_dumped, Dump, Stores};

/// The run's store as it is outside the failing one, counting the
/// commits made around that.
struct Counted {
    inner: Arc<dyn AccountStore>,
    commits: AtomicUsize,
}

impl AccountStore for Counted {
    fn load(&self) -> Result<Snapshot, StoreError> {
        self.inner.load()
    }

    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        self.commits.fetch_add(1, Ordering::SeqCst);
        self.inner.commit_then(tx, then)
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.inner.jobs(store, above)
    }
}

const LOGINS: [&str; 3] = ["root", "alice", "bob"];
/// The key each of [`LOGINS`] links, when it links one.
const KEYS: [[u8; 32]; 3] = [[3; 32], [2; 32], [1; 32]];
/// How many sessions a login keeps at most: more add nothing a check
/// reads.
const SESSIONS: usize = 2;

/// One step, read from a number so a property test can shrink a sequence
/// of them: bit 0 is who (alice or bob), bits 1 to 4 the act, the rest
/// its variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Not `right`: the first password once it has been changed, a
    /// wrong one before.
    Login {
        right: bool,
    },
    /// By password, or by the key the account links.
    LoginRacing {
        by_key: bool,
        racing: Racing,
    },
    Act(Act),
    RacingDelete,
    Restart,
    Tick,
    Clock(u64),
}

/// What lands between a login's read of its account and its attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Racing {
    Act(Act),
    /// A delete, its purges, and the login made again.
    Recreated,
}

/// An act that commits to the accounts, by itself or racing a login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Edit(u32),
    Password(u32),
    Pronouns(u32),
    RoleWrite(u32),
    RoleDelete,
    Delete,
    Unlink,
    Link,
    /// The account made a bot, or a bot an account with a password.
    Bot(u32),
}

impl Step {
    pub fn of(n: u32) -> (Step, usize) {
        let who = 1 + (n & 1) as usize;
        let v = n >> 5;
        let act = |k: u32| match k {
            0 => Act::Edit(v),
            1 => Act::Password(v),
            2 => Act::Pronouns(v),
            3 => Act::RoleWrite(v),
            4 => Act::RoleDelete,
            5 => Act::Delete,
            6 => Act::Unlink,
            7 => Act::Link,
            _ => Act::Bot(v),
        };
        let step = match (n >> 1) & 15 {
            0 => Step::Login { right: v % 4 != 3 },
            1 => Step::LoginRacing {
                by_key: v / 10 % 2 == 1,
                racing: match v % 10 {
                    9 => Racing::Recreated,
                    k => Racing::Act(act(k)),
                },
            },
            k @ 2..=7 => Step::Act(act(k - 2)),
            8 => Step::RacingDelete,
            9 => Step::Restart,
            10 | 11 => Step::Clock(1 + u64::from(v % 12)),
            k @ 13..=15 => Step::Act(act(k - 7)),
            _ => Step::Tick,
        };
        (step, who)
    }
}

/// The number [`Step::of`] reads as `kind` (bits 1 to 4) by `who` (1 for
/// alice, 2 for bob) with variant `v`.
pub const fn step(kind: u32, who: u32, v: u32) -> u32 {
    v << 5 | kind << 1 | (who - 1)
}

/// How many times each check ran, and how many failures were injected
/// and the step answered with an error, which check 1 then held.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ran {
    pub unchanged: usize,
    pub view: usize,
    pub sessions: usize,
    /// Of `sessions`, those of `alice` and `bob`, and the checks that
    /// found one of theirs in the run: `root` is always on, so a run
    /// that lost the others would count sessions all the same.
    pub others: usize,
    pub others_due: usize,
    /// Commits made around the failing store once the run is set up: a
    /// commit there is one no failure can reach.
    pub raw_commits: usize,
    /// Check 3's key half: a session refused, its account no longer
    /// linking the key it acts under.
    pub keys: usize,
    /// Logins refused as they attached, and racing ones admitted.
    pub refused: usize,
    pub admitted: usize,
    pub told: usize,
    pub quiet: usize,
    pub injected: usize,
    /// Cases whose failure was injected past a step's first account
    /// commit, and past its first relationship call: a failing run that
    /// only ever fails the first proves nothing of the rest. Every act
    /// commits once, so the commits counted are a tick's settles.
    pub later_commit: usize,
    pub later_call: usize,
}

impl Ran {
    pub fn add(&mut self, o: Ran) {
        self.unchanged += o.unchanged;
        self.view += o.view;
        self.sessions += o.sessions;
        self.others += o.others;
        self.others_due += o.others_due;
        self.raw_commits += o.raw_commits;
        self.keys += o.keys;
        self.refused += o.refused;
        self.admitted += o.admitted;
        self.told += o.told;
        self.quiet += o.quiet;
        self.injected += o.injected;
        self.later_commit += o.later_commit;
        self.later_call += o.later_call;
    }

    /// Checks 2 to 4 ran after some step, on a session of `alice` or
    /// `bob` where there was one, and check 17 at some tick; and nothing
    /// committed around the failing store.
    pub fn each_step_ran(&self, what: &str) {
        let Ran {
            view,
            sessions,
            others,
            others_due,
            told,
            quiet,
            raw_commits,
            ..
        } = *self;
        assert!(
            [view, sessions, told, quiet].iter().all(|n| *n > 0) && (others > 0 || others_due == 0),
            "{what}: a check never ran: {self:?}"
        );
        assert_eq!(raw_commits, 0, "{what}: a commit no failure reaches");
    }

    /// Every check ran, and a failure was injected and held to check 1,
    /// at every target past its first call too.
    pub fn all_ran(&self, what: &str) {
        let Ran {
            unchanged,
            view,
            sessions,
            told,
            quiet,
            injected,
            later_commit,
            later_call,
            keys,
            refused,
            admitted,
            others: _,
            others_due: _,
            raw_commits,
        } = *self;
        assert_eq!(raw_commits, 0, "{what}: a commit no failure reaches");
        assert!(
            [
                unchanged,
                view,
                sessions,
                told,
                quiet,
                injected,
                later_commit,
                later_call,
                keys,
                refused,
                admitted,
            ]
            .iter()
            .all(|n| *n > 0),
            "{what}: a check never ran: {self:?}"
        );
    }
}

/// A piece of the harness's acts turned off, so a scenario shows the
/// check it names catches the bug it stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ablated {
    None,
    /// Check 1: an edit writes the store behind the view and answers an
    /// error.
    ErrorWrites,
    /// Check 1's other half: an edit tells its sessions something and
    /// answers an error.
    ErrorTells,
    /// Check 2: an edit writes the store behind the view.
    ViewBehind,
    /// Check 3: an edit installed and given to no session.
    NotGiven,
    /// Check 4: an edit given to its sessions and told to none.
    Untold,
    /// Check 17: the push writer never stepped.
    WriterStopped,
}

struct Session {
    uid: Uid,
    login: String,
    rx: Events,
    /// What it was last told of its account, pronouns as its own row
    /// last showed them.
    told: Account,
}

pub struct Run {
    stores: Stores,
    dump: Dump,
    db: Arc<AccountsFailing>,
    raw: Arc<Counted>,
    fail: Arc<RelationshipsFailing>,
    /// Whether a failure fired inside an act since the plan was last
    /// set, rather than in what the harness does around one.
    fired_in_act: bool,
    /// Whether a relationship call failed since the plan was last set:
    /// the wrapper forgets a failure once asked.
    call_failed: bool,
    jobs: conformance::Stores,
    writers: Vec<Arc<Writer<dyn JobStore>>>,
    accounts: Arc<Accounts>,
    core: Arc<Core>,
    sessions: Vec<Session>,
    passwords: [String; 3],
    root: Uid,
    ablated: Ablated,
    pub ran: Ran,
}

/// What an edit by variant `v` grants.
fn granting(v: u32) -> AccessBits {
    let mut bits = AccessBits::empty().with(bit::SEND_CHAT);
    if v & 1 == 1 {
        bits = bits.with(bit::READ_CHAT);
    }
    if v & 2 == 2 {
        bits = bits.with(bit::DISCONNECT_USERS);
    }
    bits
}

/// The account as check 4 compares it: its pronouns as a row shows them,
/// and no key, a change of which no session is told.
fn shown(account: &Account) -> Account {
    let mut a = account.clone();
    a.identity.fingerprint = None;
    a.pronouns = crate::pronouns::shown(account, &Default::default());
    a
}

impl Run {
    /// `root` may do anything, `alice` holds `mods`, `bob` links a key,
    /// each with a password; each logged in once.
    pub fn new(new_store: &dyn Fn() -> (Stores, Dump), ablated: Ablated) -> Run {
        let (mut stores, dump) = new_store();
        let hasher = password::Hasher::cheap();
        let passwords = LOGINS.map(|l| format!("{l}-pw"));
        let mods = Role {
            access: AccessBits::empty().with(bit::DISCONNECT_USERS),
            ..Role::empty("mods")
        };
        let mut parts = vec![TxPart::PutRole(mods)];
        for (login, pw) in LOGINS.iter().zip(&passwords) {
            let mut row = AccountRow {
                login: (*login).into(),
                ..AccountRow::default()
            };
            match *login {
                "root" => {
                    row.access = (0..64).map(|b| (b, true)).collect();
                    row.extra.insert("manage_roles".into(), true);
                }
                "alice" => row.roles = vec!["mods".into()],
                _ => {}
            }
            parts.push(TxPart::CreateAccount(row, UNIX_EPOCH));
            parts.push(password::set(login, pw, &hasher, None).unwrap());
        }
        parts.push(link::link("bob", KEYS[2]));
        let tx = StoreTx {
            expect: Vec::new(),
            parts,
        };
        stores.accounts.commit(&tx).unwrap();
        let db = Arc::new(AccountsFailing::new(stores.accounts.clone()));
        let raw = Arc::new(Counted {
            inner: stores.accounts.clone(),
            commits: AtomicUsize::new(0),
        });
        stores.accounts = raw.clone();
        let fail = Arc::new(RelationshipsFailing::new(stores.relationships.clone()));
        let jobs = conformance::seeded(&conformance::memory);
        let at = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut run = Run {
            accounts: Accounts::for_test(db.clone()),
            core: Arc::new(Core::new()),
            stores,
            dump,
            db,
            raw,
            fail,
            fired_in_act: false,
            call_failed: false,
            jobs,
            writers: Vec::new(),
            sessions: Vec::new(),
            passwords,
            root: 0,
            ablated,
            ran: Ran::default(),
        };
        run.serve(crate::clock::Clock::frozen(at)).unwrap();
        run
    }

    /// A core over the run's stores, as the binary starts one: each
    /// store's jobs replayed, then the accounts, then everyone logged in.
    /// A replay's error is the start's, before anything is replaced.
    fn serve(&mut self, clock: crate::clock::Clock) -> Result<(), String> {
        let targets = [
            (StoreName::History, self.jobs.history.0.clone()),
            (StoreName::News, self.jobs.news.0.clone()),
            (StoreName::Avatars, self.jobs.avatars.0.clone()),
            (StoreName::Push, self.jobs.push.0.clone()),
        ];
        for (name, target) in &targets {
            crate::outbox::replay(&*self.db, Some(&**target), *name, 16)
                .map_err(|e| format!("replaying {name:?}: {e}"))?;
        }
        self.writers = (targets.into_iter())
            .map(|(name, target)| Writer::new(name, Some(target), 64, 16))
            .collect();
        let queues = (self.writers.iter())
            .map(|w| w.clone() as Arc<dyn crate::outbox::JobQueue>)
            .collect();
        self.accounts = Accounts::for_test(self.db.clone());
        (self.accounts)
            .install_through(Arc::new(Outbox::new(queues)))
            .unwrap();
        let mut core = Core::new()
            .with_inbox(
                self.stores.inbox.clone(),
                self.accounts.clone(),
                InboxPolicy::default(),
            )
            .with_relationships(self.fail.clone())
            .with_admin(self.accounts.clone());
        core.roster.lock().unwrap().clock = clock.clone();
        core.clock = clock;
        self.core = Arc::new(core);
        self.sessions.clear();
        for who in 0..3 {
            let pw = self.passwords[who].clone();
            if let Err(e) = self.login(who, Some(&pw), None) {
                assert_ne!(who, 0, "root logs in: {e}");
            }
        }
        self.root = self
            .sessions
            .iter()
            .find(|s| s.login == "root")
            .unwrap()
            .uid;
        Ok(())
    }

    /// The account a login by the password `given`, or by `who`'s key,
    /// reads.
    fn read(&self, who: usize, given: Option<&str>) -> Result<StampedAccount, String> {
        let read = match given {
            Some(given) => {
                (self.accounts).authenticate_stamped(LOGINS[who], Proof::Plain(given.as_bytes()))
            }
            None => (self.accounts.find_by_fingerprint_stamped(&KEYS[who]))
                .and_then(|found| found.ok_or(AuthError::NoSuchAccount)),
        };
        read.map_err(|e| format!("{e:?}"))
    }

    /// What races a login, made: whether it changed the account. Its own
    /// answers are held to check 1, and are not the login's.
    fn race(&mut self, racing: Racing, who: usize) -> bool {
        match racing {
            Racing::Act(act) => self.act_checked(act, who).is_ok(),
            Racing::Recreated => {
                let deleted = self.act_checked(Act::Delete, who).is_ok();
                self.tick(Instant::now());
                let _ = self.act_checked(Act::Edit(1), who);
                deleted
            }
        }
    }

    /// A login as a frontend makes one: the account read, the session
    /// attached, then announced; `racing` landing between the read and
    /// the attach. One refused as it attaches leaves everything as it
    /// was; one is refused where what it proved opens the account no
    /// more, an unlinked key aside, and never where nothing changed.
    fn login(
        &mut self,
        who: usize,
        given: Option<&str>,
        racing: Option<Racing>,
    ) -> Result<(), String> {
        let login = LOGINS[who];
        let read = self.read(who, given);
        let changed = racing.is_some_and(|racing| self.race(racing, who));
        self.drain();
        let before = self.state(false);
        let read = read?;
        let account = read.account.clone();
        let attached = self.core.attach(AttachInfo {
            account: Some(Box::new(read)),
            identity: account.identity.fingerprint,
            admin: account.access.has(bit::DISCONNECT_USERS),
            can_detach: account.can_detach,
            has_inbox: account.has_inbox,
            attach_news: account.attach_news,
            set_avatar: account.set_avatar,
            moderate: account.moderate,
            can_spam: account.can_spam,
            manage_rooms: account.manage_rooms,
            set_subject: account.set_subject,
            is_person: account.is_person(),
            transport: crate::Transport {
                roles: true,
                ..Default::default()
            },
            ..crate::roster::test_attach_info(login, account.access)
        });
        let (uid, rx) = match attached {
            Ok(attached) => attached,
            Err(refused) => {
                assert!(changed, "{login}: {refused:?}, and nothing had changed");
                assert_eq!(self.state(false), before, "a refused attach left a change");
                assert_eq!(self.drain(), 0, "a refused attach told something");
                self.ran.refused += 1;
                return Err(format!("{refused:?}"));
            }
        };
        if racing.is_some() {
            let link = self.accounts.key_of(login);
            let opens = match given {
                Some(_) => self.read(who, given).is_ok(),
                None => link == Some(None) || link == Some(Some(KEYS[who])),
            };
            assert!(opens, "{login}: admitted by what no longer opens it");
            let another = changed && racing == Some(Racing::Recreated);
            assert!(!another, "{login}: admitted to another account of its name");
            self.ran.admitted += 1;
        }
        self.core.announce(uid);
        // What its login reply carries: a change of pronouns alone reaches
        // it there, not as an event.
        let told = shown(&self.core.session_account(uid).expect("on the roster"));
        self.sessions.push(Session {
            uid,
            login: login.into(),
            rx,
            told,
        });
        Ok(())
    }

    /// `who`'s newest session.
    fn uid_of(&self, who: usize) -> Option<Uid> {
        (self.sessions.iter().rev())
            .find(|s| s.login == LOGINS[who])
            .map(|s| s.uid)
    }

    /// `act` by root, or by `who`'s own session where only it may.
    fn act(&mut self, act: Act, who: usize) -> Result<(), String> {
        let login = LOGINS[who];
        let e = |e: &dyn std::fmt::Debug| format!("{e:?}");
        let root = self.root;
        match act {
            Act::Edit(v) => {
                let created = self.accounts.lookup(login).is_err();
                let edit = AccountEdit {
                    login: login.into(),
                    name: Some(format!("{login} {v}")),
                    access: Some(granting(v)),
                    ..AccountEdit::default()
                };
                if !matches!(self.ablated, Ablated::None | Ablated::WriterStopped) {
                    return self.ablated_edit(&edit);
                }
                (self
                    .core
                    .account_write(root, &edit, WriteMode::CreateOrModify))
                .map_err(|x| e(&x))?;
                if created {
                    self.passwords[who].clear();
                }
                Ok(())
            }
            Act::Password(v) => {
                let pw = format!("{login}-{v}");
                let edit = AccountEdit {
                    login: login.into(),
                    password: Some(pw.clone()),
                    ..AccountEdit::default()
                };
                (self.core.account_write(root, &edit, WriteMode::Modify)).map_err(|x| e(&x))?;
                self.passwords[who] = pw;
                Ok(())
            }
            Act::Pronouns(v) => {
                let value = ["she/her", "they/them", "he/him"][v as usize % 3];
                let value = (v % 4 != 3).then_some(value);
                match self.uid_of(who) {
                    Some(uid) => {
                        let serial = self.core.session_serial(uid).unwrap();
                        let set = self.core.set_pronouns(uid, serial, value);
                        set.map(drop).map_err(|x| e(&x))
                    }
                    None => (self.core.operator_pronouns(login, value))
                        .map(drop)
                        .map_err(|x| e(&x)),
                }
            }
            Act::RoleWrite(v) => {
                let create = !self.core.roles_shown().iter().any(|r| r.name == "mods");
                let edit = RoleEdit {
                    name: "mods".into(),
                    access: Some(granting(v)),
                    color: Some((v & 4 == 4).then_some(v)),
                    ..RoleEdit::default()
                };
                (self.core.role_write(root, &edit, create))
                    .map(drop)
                    .map_err(|x| e(&x))
            }
            Act::RoleDelete => (self.core.role_delete(root, "mods")).map_err(|x| e(&x)),
            Act::Delete => (self.core.account_delete(root, login)).map_err(|x| e(&x)),
            Act::Bot(v) => {
                let account = (self.accounts.lookup(login)).map_err(|x| e(&x))?;
                let bot = !account.is_bot();
                let pw = match bot {
                    true => String::new(),
                    false => format!("{login}-{v}"),
                };
                let edit = AccountEdit {
                    login: login.into(),
                    password: Some(pw.clone()),
                    bot: Some(bot),
                    ..AccountEdit::default()
                };
                (self.core.account_write(root, &edit, WriteMode::Modify)).map_err(|x| e(&x))?;
                self.passwords[who] = pw;
                Ok(())
            }
            Act::Unlink => {
                let out = self.core.friendships_unlinking(&KEYS[who], |owe| {
                    let owe = || owe().map_err(|e| AuthError::Backend(e.to_string()));
                    self.accounts.unlink_identity(&KEYS[who], &owe)
                });
                match out {
                    Ok(UnlinkOutcome::Unlinked(_)) => Ok(()),
                    other => Err(e(&other.map(|_| "not unlinked"))),
                }
            }
            Act::Link => {
                let out = (self.core).friendships_linking(&KEYS[who], || {
                    (self.accounts).link_identity(login, &KEYS[who], &|| Ok(()))
                });
                match out {
                    Ok(LinkOutcome::Linked(_)) => Ok(()),
                    other => Err(e(&other.map(|_| "not linked"))),
                }
            }
        }
    }

    /// An edit as [`Ablated`] breaks it.
    fn ablated_edit(&mut self, edit: &AccountEdit) -> Result<(), String> {
        let behind = || {
            let mut stored = self.stores.accounts.load().unwrap().accounts[&edit.login].clone();
            stored.row.name.clone_from(&edit.name);
            let parts = vec![TxPart::UpdateAccount(stored.row)];
            let tx = StoreTx {
                expect: Vec::new(),
                parts,
            };
            self.stores.accounts.commit(&tx).unwrap();
        };
        match self.ablated {
            Ablated::ErrorWrites => {
                behind();
                return Err("ablated".into());
            }
            Ablated::ViewBehind => {
                behind();
                return Ok(());
            }
            Ablated::ErrorTells => {
                let mut r = self.core.roster.lock().unwrap();
                r.broadcast_where(&Event::RolesChanged(Vec::new().into()), None, |_| true);
                return Err("ablated".into());
            }
            _ => {}
        }
        let check = |_: Option<&Account>, _: &Account| -> Result<(), crate::AdminError> { Ok(()) };
        let account = (crate::AccountAdmin::write_account(&*self.accounts, edit, &check))
            .map_err(|e| format!("{e:?}"))?;
        if self.ablated == Ablated::Untold {
            let mut r = self.core.roster.lock().unwrap();
            for s in r.users.values_mut().filter(|s| s.login == edit.login) {
                s.account = Some(Box::new(account.clone()));
            }
        }
        Ok(())
    }

    /// The core's store, the view and every session, as text; of the
    /// store, where `but_owed`, its accounts, their jobs and every
    /// account's relationships, and not what is owed them.
    fn state(&self, but_owed: bool) -> String {
        let store = match but_owed {
            true => {
                let wall = self.core.clock.wall();
                let of = |m: Mailbox| {
                    let rel = &self.stores.relationships;
                    let rows = rel.relationships(&m, wall).unwrap();
                    (rows, rel.naming(&m, wall).unwrap())
                };
                let rows = LOGINS.iter().zip(KEYS).map(|(login, key)| {
                    let keyed = Mailbox::identified(*login, key);
                    (of(Mailbox::login(*login)), of(keyed))
                });
                let accounts = self.stores.accounts.load().unwrap();
                let jobs = StoreName::ALL.map(|s| self.stores.accounts.jobs(s, 0).unwrap());
                format!("{accounts:?} {jobs:?} {:?}", rows.collect::<Vec<_>>())
            }
            false => (self.dump)(),
        };
        let mut sessions: Vec<String> = (self.core.roster.lock().unwrap().users.iter())
            .map(|(uid, s)| format!("{uid} {:?} {:?} {:?}", s.access, s.account, s.info))
            .collect();
        sessions.sort();
        let accounts = crate::AccountAdmin::list_accounts(&*self.accounts);
        // A turn past its interval holds nothing back, whether or not
        // it has been pruned yet.
        let now = self.core.clock.now();
        let turns: std::collections::BTreeMap<_, _> = (self.core.pronoun_turns.lock().unwrap())
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) < crate::pronouns::INTERVAL)
            .map(|(login, at)| (login.clone(), *at))
            .collect();
        let roles_note = *self.core.roles_note.lock().unwrap();
        format!("{store}\n{accounts:?}\n{sessions:?}\n{turns:?}\n{roles_note:?}")
    }

    /// What each session was told since last asked, taken into what it
    /// was last told of its account; how many events there were. A
    /// kicked session's connection closes, as a frontend's does.
    fn drain(&mut self) -> usize {
        let mut n = 0;
        // A device of a person is told its own row under the person's.
        let rows: Vec<Uid> = {
            let r = self.core.roster.lock().unwrap();
            self.sessions.iter().map(|s| r.row_uid(s.uid)).collect()
        };
        for (s, own) in self.sessions.iter_mut().zip(rows) {
            while let Ok(se) = s.rx.try_recv() {
                n += 1;
                match se.event {
                    Event::AccountChanged(a) => s.told = shown(&a),
                    Event::Changed(row) if row.uid == own => {
                        s.told.pronouns = row.pronouns.clone();
                    }
                    _ => {}
                }
            }
        }
        let kicked: Vec<Uid> = {
            let r = self.core.roster.lock().unwrap();
            (self.sessions.iter())
                .filter(|s| r.users.get(&s.uid).is_none_or(|u| u.kicked))
                .map(|s| s.uid)
                .collect()
        };
        for uid in &kicked {
            self.core.end_session(*uid);
        }
        self.sessions.retain(|s| !kicked.contains(&s.uid));
        // Their parting is told too.
        match kicked.is_empty() {
            true => n,
            false => n + self.drain(),
        }
    }

    /// The `k`-th account commit from now fails, or the `k`-th
    /// relationship call; 0 neither.
    fn fail_nth(&mut self, accounts: bool, k: u32) {
        self.db.stop();
        self.fail.fail_nth(0);
        self.call_failed = false;
        self.fired_in_act = false;
        match accounts {
            true => self.db.fail_nth(k),
            false => self.fail.fail_nth(k as usize),
        }
    }

    /// Whether the failure [`Self::fail_nth`] planned was injected.
    fn injected(&mut self) -> bool {
        self.call_failed |= self.fail.failed().is_some();
        self.db.failed() || self.call_failed
    }

    /// `f`, held to check 1 if it answers an error: nothing it could
    /// change changed, and nobody was told anything.
    fn checked(&mut self, f: impl FnOnce(&mut Run) -> Result<(), String>) -> Result<(), String> {
        self.checked_but(false, f)
    }

    /// `act`, checked. An unlink writes what it owes before its account
    /// commit, so one failing there leaves that owed, moot, and a link
    /// refused settles it: neither is held to the relationships.
    fn act_checked(&mut self, act: Act, who: usize) -> Result<(), String> {
        let owes = matches!(act, Act::Unlink | Act::Link);
        self.checked_but(owes, |run| run.act(act, who))
    }

    fn checked_but(
        &mut self,
        but_owed: bool,
        f: impl FnOnce(&mut Run) -> Result<(), String>,
    ) -> Result<(), String> {
        self.drain();
        let was = self.injected();
        let before = self.state(but_owed);
        let answer = f(self);
        let fired = !was && self.injected();
        self.fired_in_act |= fired;
        if let Err(why) = &answer {
            let what = format!("an act answered {why}");
            assert_eq!(
                self.state(but_owed),
                before,
                "{what}: an error left a change"
            );
            assert_eq!(self.drain(), 0, "{what}: an error told something");
            self.ran.unchanged += 1;
            if fired {
                self.ran.injected += 1;
            }
        }
        answer
    }

    /// Checks 2 to 4.
    fn legal(&mut self, what: &str) {
        self.drain();
        assert!(
            self.accounts.view_is_loaded(),
            "{what}: the view is not the store"
        );
        self.ran.view += 1;
        if self.sessions.iter().any(|s| s.login != "root") {
            self.ran.others_due += 1;
        }
        let mut acting = Vec::new();
        let roles = self.core.roles_shown();
        let r = self.core.roster.lock().unwrap();
        for (uid, s) in r.users.iter().filter(|(_, s)| !s.system && !s.kicked) {
            let view = self.accounts.lookup(&s.login);
            let view = view.unwrap_or_else(|e| {
                panic!("{what}: session {uid} left for {}, which is {e:?}", s.login)
            });
            assert_eq!(
                s.account.as_deref(),
                Some(&view),
                "{what}: session {uid}'s account is not the view's"
            );
            assert_eq!(
                s.info.role_color,
                crate::admin::role_color(&roles, &view.roles),
                "{what}: session {uid}'s color is not its roles'"
            );
            let given_up = s.identity.is_some() && view.identity.fingerprint != s.identity;
            acting.push((*uid, given_up));
            self.ran.sessions += 1;
            self.ran.others += usize::from(s.login != "root");
            let mine = self.sessions.iter().find(|m| m.uid == *uid);
            let mine = mine.unwrap_or_else(|| panic!("{what}: session {uid} is not the run's"));
            assert_eq!(
                mine.told,
                shown(&view.masked(&s.mask)),
                "{what}: session {uid} was told an account that is not the view's"
            );
            self.ran.told += 1;
        }
        drop(r);
        for (uid, given_up) in acting {
            let want = match given_up {
                true => Err(MessagingError::NotDeviceProved),
                false => Ok(()),
            };
            let acts = self.core.friend_act(uid).map(drop);
            assert_eq!(acts, want, "{what}: session {uid} under its key");
            self.ran.keys += usize::from(given_up);
        }
    }

    /// The writers stepped until each is idle, what they applied recorded
    /// done through the failing store, then the owed tick. At `now`, so a
    /// clean round can be had past a failed settle's backoff.
    fn tick(&self, now: Instant) {
        // The push writer is the last.
        let stepped = match self.ablated {
            Ablated::WriterStopped => 3,
            _ => 4,
        };
        for w in &self.writers[..stepped] {
            while !matches!(
                w.step(now),
                crate::outbox::Stepped::Idle(_) | crate::outbox::Stepped::Failed(_)
            ) {}
            w.settle(&*self.db, now, 1);
        }
        self.core.owed_tick();
        self.core.flush_roles_changed();
    }

    /// Check 17: ticks with nothing failing leave no job and no owed work,
    /// and a second round changes and tells nothing.
    fn quiet(&mut self, what: &str) {
        self.db.stop();
        self.fail.fail_nth(0);
        // Past the backoff of a job or a drop that failed.
        let hour = Duration::from_secs(3600);
        let later = Instant::now() + hour;
        self.core.clock.advance(hour);
        self.tick(later);
        for s in StoreName::ALL {
            let jobs = self.stores.accounts.jobs(s, 0).unwrap();
            let undone: Vec<_> = jobs.iter().filter(|r| !r.done).collect();
            assert!(
                undone.is_empty(),
                "{what}: a job pending after clean ticks: {undone:?}"
            );
        }
        let owed = self.stores.relationships.owed().unwrap();
        assert!(
            owed.is_empty(),
            "{what}: owed work after clean ticks: {owed:?}"
        );
        self.drain();
        let before = self.state(false);
        self.tick(later);
        assert_eq!(
            self.state(false),
            before,
            "{what}: a second round of ticks changed it"
        );
        assert_eq!(
            self.drain(),
            0,
            "{what}: a second round of ticks told something"
        );
        self.ran.quiet += 1;
        self.ran.raw_commits = self.raw.commits.load(Ordering::SeqCst);
    }

    /// One step, held to every check that runs after one.
    pub fn step(&mut self, n: u32) -> Result<(), String> {
        let (step, who) = Step::of(n);
        let what = format!("{step:?} of {}", LOGINS[who]);
        let answer = match step {
            Step::Login { right } => {
                if self
                    .sessions
                    .iter()
                    .filter(|s| s.login == LOGINS[who])
                    .count()
                    >= SESSIONS
                {
                    let oldest = (self.sessions.iter())
                        .find(|s| s.login == LOGINS[who])
                        .map(|s| s.uid)
                        .unwrap();
                    self.core.end_session(oldest);
                    self.sessions.retain(|s| s.uid != oldest);
                }
                let first = format!("{}-pw", LOGINS[who]);
                let given = match right {
                    true => self.passwords[who].clone(),
                    false if self.passwords[who] != first => first,
                    false => "wrong".into(),
                };
                self.checked(|run| run.login(who, Some(&given), None))
            }
            Step::LoginRacing { by_key, racing } => {
                let given = (!by_key).then(|| self.passwords[who].clone());
                self.login(who, given.as_deref(), Some(racing))
            }
            Step::Act(act) => self.act_checked(act, who),
            Step::RacingDelete => self.racing_delete(who),
            Step::Restart => {
                let clock = self.core.clock.clone();
                let started = self.serve(clock.clone());
                if started.is_err() {
                    // Started again, as an operator would; the failure
                    // planned has been spent.
                    self.serve(clock).unwrap();
                }
                started
            }
            Step::Tick => {
                self.tick(Instant::now());
                Ok(())
            }
            Step::Clock(s) => {
                self.core.clock.advance(Duration::from_secs(s));
                self.core.flush_roles_changed();
                Ok(())
            }
        };
        self.legal(&what);
        self.ran.raw_commits = self.raw.commits.load(Ordering::SeqCst);
        if step == Step::Tick && !self.injected() {
            self.quiet(&what);
        }
        answer
    }

    /// Root's block of `who` waiting, once it has looked the account up,
    /// while `who` is deleted: whichever lands first, nothing names the
    /// deleted account once both are done.
    fn racing_delete(&mut self, who: usize) -> Result<(), String> {
        let Ok(account) = self.accounts.lookup(LOGINS[who]) else {
            return Err("no such account".into());
        };
        let core = self.core.clone();
        let root = self.root;
        let parked = self.accounts.park.arm("by login");
        let deleted = std::thread::scope(|t| {
            let blocking = t.spawn(|| core.inbox_block(root, LOGINS[who], true));
            let arrived = parked.arrived_while(|| !blocking.is_finished());
            let parked = match arrived && !core.friend_writes.is_held() {
                true => Some(parked),
                false => {
                    parked.release();
                    None
                }
            };
            let deleted = self.checked(|run| run.act(Act::Delete, who));
            if let Some(parked) = parked {
                parked.release();
            }
            let _ = blocking.join().expect("the block");
            deleted
        });
        if deleted.is_ok() {
            let m = Mailbox {
                login: account.login.clone(),
                fingerprint: account.identity.fingerprint,
            };
            let wall = self.core.clock.wall();
            for m in crate::accounts::purged_with(&m) {
                let rel = &self.stores.relationships;
                assert!(
                    rel.naming(&m, wall).unwrap().is_empty(),
                    "a row names {m:?}"
                );
                assert!(
                    rel.relationships(&m, wall).unwrap().is_empty(),
                    "{m:?}'s rows"
                );
            }
        }
        deleted
    }
}

/// Run `steps` from a store `new_store` makes, every step held to checks
/// 2 to 4 and every error to check 1, and quiet at the end (17).
pub fn run(new_store: &dyn Fn() -> (Stores, Dump), steps: &[u32]) -> Ran {
    run_ablated(new_store, steps, Ablated::None)
}

/// What a scenario's step answers: `Ok`, or an error saying this.
pub type Answer = Result<(), &'static str>;

fn answered(what: &str, got: &Result<(), String>, want: Answer) {
    let fits = match (got, want) {
        (Ok(()), Ok(())) => true,
        (Err(e), Err(says)) => e.contains(says),
        _ => false,
    };
    assert!(fits, "{what}: answered {got:?}, not {want:?}");
}

/// Every fixed scenario run from stores `new_store` makes, each step
/// answering as the scenario says, then with each call failing in turn:
/// every check ran, a failure was injected past the first call of each
/// target somewhere, and every scenario failed some step.
pub fn run_scenarios(new_store: &dyn Fn() -> (Stores, Dump)) {
    let mut failing = Ran::default();
    for (name, steps) in SCENARIOS {
        let mut run = Run::new(new_store, Ablated::None);
        for &(n, want) in *steps {
            let got = run.step(n);
            answered(&format!("{name}: {:?}", Step::of(n)), &got, want);
        }
        run.quiet(name);
        run.ran.each_step_ran(name);
        let numbers: Vec<u32> = steps.iter().map(|(n, _)| *n).collect();
        let ran = run_failing_each_call(new_store, &numbers);
        ran.each_step_ran(name);
        assert!(ran.injected > 0, "{name}: nothing failed: {ran:?}");
        failing.add(ran);
    }
    failing.all_ran("the fixed scenarios failing");
}

/// [`run`] with `ablated` turned off.
pub fn run_ablated(new_store: &dyn Fn() -> (Stores, Dump), steps: &[u32], ablated: Ablated) -> Ran {
    let mut run = Run::new(new_store, ablated);
    for &n in steps {
        let _ = run.step(n);
    }
    run.quiet("the end");
    run.ran
}

/// Each step of `steps` with each account commit it makes, then each
/// relationship-store call, failing in turn, the steps before it replayed
/// on a fresh store: held to [`run`]'s checks, and quiet once the failure
/// is lifted. What every case ran, together.
pub fn run_failing_each_call(new_store: &dyn Fn() -> (Stores, Dump), steps: &[u32]) -> Ran {
    let mut ran = Ran::default();
    for i in 0..steps.len() {
        for accounts in [true, false] {
            for k in 1.. {
                let mut run = Run::new(new_store, Ablated::None);
                for &m in &steps[..i] {
                    let _ = run.step(m);
                }
                run.fail_nth(accounts, k);
                let _ = run.step(steps[i]);
                let failed = run.injected();
                if failed && k >= 2 {
                    match accounts {
                        true => run.ran.later_commit += 1,
                        false if run.fired_in_act => run.ran.later_call += 1,
                        false => {}
                    }
                }
                run.quiet(&format!(
                    "after {:?} with call {k} failing",
                    Step::of(steps[i])
                ));
                ran.add(run.ran);
                if !failed {
                    break;
                }
            }
        }
    }
    ran
}

/// A scenario on two stores side by side: each step answered as the
/// scenario says on both, and the accounts, roles and jobs loaded alike
/// after it, hashes and the clock's times aside.
pub fn differential(
    a: &dyn Fn() -> (Stores, Dump),
    b: &dyn Fn() -> (Stores, Dump),
    steps: &[(u32, Answer)],
) {
    let (mut x, mut y) = (Run::new(a, Ablated::None), Run::new(b, Ablated::None));
    let kind = |r: Result<(), String>| r.map_err(|e| e.split('(').next().unwrap_or("").to_owned());
    let loaded = |run: &Run| {
        let snap = run.stores.accounts.load().unwrap();
        let accounts: Vec<_> = (snap.accounts.into_values())
            .map(|s| {
                (
                    s.row,
                    s.password.is_some(),
                    s.fingerprint,
                    s.generation,
                    s.cred_gen,
                )
            })
            .collect();
        let jobs = StoreName::ALL.map(|s| run.stores.accounts.jobs(s, 0).unwrap());
        format!("{accounts:?}\n{:?}\n{jobs:?}", snap.roles)
    };
    for &(n, want) in steps {
        let what = format!("{:?}", Step::of(n));
        let (p, q) = (x.step(n), y.step(n));
        answered(&what, &p, want);
        answered(&what, &q, want);
        assert_eq!(kind(p), kind(q), "{what}: answered apart");
        assert_eq!(loaded(&x), loaded(&y), "{what}: loaded apart");
    }
}

const OK: Answer = Ok(());
const LOGIN: u32 = 0;
const RACING: u32 = 1;
const EDIT: u32 = 2;
const PASSWORD: u32 = 3;
const PRONOUNS: u32 = 4;
const ROLE_WRITE: u32 = 5;
const ROLE_DELETE: u32 = 6;
const DELETE: u32 = 7;
const RACING_DELETE: u32 = 8;
const RESTART: u32 = 9;
const CLOCK: u32 = 10;
const TICK: u32 = 12;
const UNLINK: u32 = 13;
const LINK: u32 = 14;
const BOT: u32 = 15;

/// The fixed scenarios every store runs, by name: a login racing each
/// act, by password and by key; a delete, its login
/// refused until its purges are done and made again after; a restart
/// between a delete and its purges; a block racing a delete; a role
/// written and deleted under its holders; a password changed, the old
/// one refused; pronouns inside their interval and past it; a key given
/// up under its sessions and linked again.
pub const SCENARIOS: &[(&str, &[(u32, Answer)])] = &[
    (
        "a login racing each act",
        &[
            (step(RACING, 1, 0), OK),
            (step(RACING, 1, 1), Err("credentials changed")),
            (step(RACING, 2, 2), OK),
            (step(RACING, 1, 3), OK),
            (step(RACING, 2, 4), OK),
            (step(RACING, 1, 23), OK),
            (step(RACING, 1, 8), Err("credentials changed")),
            (step(LOGIN, 1, 0), Err("BadProof")),
            (step(BOT, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(RACING, 1, 9), Err("credentials changed")),
            (step(RACING, 2, 5), Err("account is gone")),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a key's login racing each act",
        &[
            (step(RACING, 2, 10), OK),
            (step(RACING, 2, 11), Err("credentials changed")),
            (step(RACING, 2, 12), OK),
            (step(RACING, 2, 13), OK),
            (step(RACING, 2, 14), OK),
            (step(RACING, 2, 16), OK),
            (step(RACING, 2, 17), Err("NoSuchAccount")),
            (step(RACING, 2, 17), OK),
            (step(RACING, 2, 19), Err("credentials changed")),
            (step(LINK, 2, 0), Err("not linked")),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a delete made again once its purges are done",
        &[
            (step(DELETE, 2, 0), OK),
            (step(EDIT, 2, 1), Err("waits for a deleted account's purge")),
            (step(TICK, 1, 0), OK),
            (step(EDIT, 2, 1), OK),
            (step(LOGIN, 2, 0), OK),
        ],
    ),
    (
        "a restart between a delete and its purges",
        &[
            (step(DELETE, 1, 0), OK),
            (step(RESTART, 1, 0), OK),
            (step(TICK, 1, 0), OK),
            (step(EDIT, 1, 2), OK),
            (step(LOGIN, 1, 0), OK),
        ],
    ),
    (
        "a block racing a delete",
        &[
            (step(RACING_DELETE, 1, 0), OK),
            (step(RACING_DELETE, 2, 0), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a role written and deleted under its holders",
        &[
            (step(LOGIN, 1, 0), OK),
            (step(ROLE_WRITE, 1, 0), OK),
            (step(ROLE_DELETE, 1, 0), OK),
            (step(ROLE_WRITE, 1, 3), OK),
            (step(EDIT, 1, 1), OK),
        ],
    ),
    (
        "a password changed, the old one refused",
        &[
            (step(PASSWORD, 1, 7), OK),
            (step(LOGIN, 1, 3), Err("BadProof")),
            (step(LOGIN, 1, 0), OK),
            (step(RESTART, 1, 0), OK),
        ],
    ),
    (
        "pronouns inside their interval and past it",
        &[
            (step(PRONOUNS, 1, 0), OK),
            (step(PRONOUNS, 1, 1), Err("RateLimited")),
            (step(CLOCK, 1, 11), OK),
            (step(PRONOUNS, 1, 1), OK),
            (step(PRONOUNS, 2, 3), OK),
        ],
    ),
    (
        "a key given up under its sessions and linked again",
        &[
            (step(UNLINK, 1, 0), Err("not unlinked")),
            (step(UNLINK, 2, 0), OK),
            (step(LOGIN, 2, 0), OK),
            (step(LINK, 2, 0), OK),
            (step(LINK, 2, 0), Err("not linked")),
            (step(RACING, 2, 6), OK),
            (step(RACING, 2, 7), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
];

/// Each ablation, and a scenario that must fail its check: pinned as
/// failing tests by whoever runs the harness.
pub const ABLATIONS: &[(Ablated, &[u32])] = &[
    (Ablated::ErrorWrites, &[step(EDIT, 1, 0)]),
    (Ablated::ErrorTells, &[step(EDIT, 1, 0)]),
    (Ablated::ViewBehind, &[step(EDIT, 1, 0)]),
    (Ablated::NotGiven, &[step(EDIT, 1, 1)]),
    (Ablated::Untold, &[step(EDIT, 1, 1)]),
    (
        Ablated::WriterStopped,
        &[step(DELETE, 1, 0), step(TICK, 1, 0)],
    ),
];

#[cfg(test)]
mod tests;
