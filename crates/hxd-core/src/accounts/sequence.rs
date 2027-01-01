//! Sequences of account acts by `root`, `alice` and `bob`, run against a
//! real core over a given store, conformance-style, as
//! [`crate::messaging::sequence`] runs friendship acts. After every step,
//! whatever failed in it:
//!
//! 1. an act or a login answered with an error leaves the store, the view
//!    and every session as they were, and tells nothing; a login racing an act is held to this from its attach, its
//!    racing act apart;
//! 2. the view is what a fresh load of the store builds;
//! 3. every session on the roster carries its account as the view
//!    resolves it and the color its roles give, no session is left for a login the view lacks, and one
//!    may act for its account exactly while the account links the key it
//!    acts under;
//! 4. every session was last told the account the view holds for it;
//!
//! every purge a commit owes names the account as that commit found it
//! (13); and every stored
//! message to or from an account is under the key it links only if the
//! account has linked it since the message was sent, or since it was last
//! seen under the bare login, and none to one that links its key is left
//! there (14).
//!
//! Every session shows the avatar its account set, and once nothing is
//! queued, what sessions wrote to the news, push and avatar stores is where the
//! commits since put it (6, `written`).
//!
//! A device's token logs its account in exactly while nothing has taken it,
//! and no session stands on one taken (`tokens`).
//!
//! And with nothing failing, ticks until quiet leave no job pending and
//! no owed relationship work, and a second round changes and tells
//! nothing (17).
//!
//! [`run_failing_each_call`] replays a sequence with each account commit,
//! a tick's settles among them, then each relationship-store call, then
//! each job a writer applies, of each step failing in turn. The
//! separate stores' jobs are applied by writers the run steps itself, so
//! every run is the same run. Each check counts its runs ([`Ran`]), so a
//! check that never ran cannot pass for one that held.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::access::bit;
use crate::account::resolve::{AccountRow, Role};
use crate::account::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AuthBackend, AuthError, LinkOutcome,
    Proof, RoleEdit, StampedAccount, UnlinkOutcome,
};
use crate::account_store::failing::Failing as AccountsFailing;
use crate::account_store::{
    link, password, AccountStore, Committed, MetaKey, RotationState, Snapshot, StoreTx,
    StoredAccount, TxPart,
};
use crate::accounts::Accounts;
use crate::admin::WriteMode;
use crate::inbox::Mailbox;
use crate::inbox::StoreError;
use crate::outbox::{
    conformance, owed, Applied, Job, JobKind, JobRow, JobStore, StoreName, Writer,
};
use crate::relationships::failing::{Failing as RelationshipsFailing, Park};
use crate::roster::{AttachInfo, Event, Uid};
use crate::{AccessBits, Core, Events, InboxPolicy};
use tokens::{TokenStep, Tokens};
use written::Written;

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

/// A separate store whose `n`-th job from now, over all of them, fails.
struct JobsFailing {
    inner: Arc<dyn JobStore>,
    plan: Arc<JobPlan>,
}

#[derive(Default)]
struct JobPlan {
    /// Counting down to the one that fails, at 1; 0 for none.
    nth: AtomicUsize,
    failed: AtomicBool,
}

impl JobStore for JobsFailing {
    fn applied_through(&self, store: StoreName) -> Result<i64, StoreError> {
        self.inner.applied_through(store)
    }

    fn apply_job(&self, job: &Job, budget: usize) -> Result<Applied, StoreError> {
        let nth = self.plan.nth.load(Ordering::SeqCst);
        self.plan.nth.store(nth.saturating_sub(1), Ordering::SeqCst);
        if nth == 1 {
            self.plan.failed.store(true, Ordering::SeqCst);
            return Err(StoreError("injected".into()));
        }
        self.inner.apply_job(job, budget)
    }
}

/// The run's store, holding every job a commit writes to the accounts as
/// that commit found and left them (13).
struct JobsHeld {
    inner: Arc<dyn AccountStore>,
    /// How many jobs were held to them, and each that did not fit.
    held: AtomicUsize,
    broken: Mutex<Vec<String>>,
    written: Mutex<Written>,
    tokens: Mutex<Tokens>,
}

impl AccountStore for JobsHeld {
    fn load(&self) -> Result<Snapshot, StoreError> {
        self.inner.load()
    }

    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        let jobs: Vec<_> = (tx.parts.iter())
            .filter_map(|p| match p {
                TxPart::Job(spec) => Some(spec),
                _ => None,
            })
            .collect();
        let before = self.inner.load()?;
        let committed = self.inner.commit_then(tx, then)?;
        let after = self.inner.load()?;
        self.written.lock().unwrap().follow(&before, &after);
        self.tokens.lock().unwrap().follow(&before, &after);
        for job in jobs {
            let login = job.login().unwrap_or_default();
            let (was, is) = (before.accounts.get(login), after.accounts.get(login));
            let fits = match job.kind() {
                JobKind::Purge => is.is_none() && was.is_some_and(|a| a.fingerprint == job.fp()),
                // By the link, or once for a link made before it owed any.
                JobKind::Claim => {
                    let links =
                        |a: Option<&StoredAccount>| a.is_some_and(|a| a.fingerprint == job.fp());
                    let once = !before.meta.contains_key(MetaKey::ClaimsOwed.as_str())
                        && after.meta.contains_key(MetaKey::ClaimsOwed.as_str());
                    if once && links(is) {
                        self.written
                            .lock()
                            .unwrap()
                            .claimed(login, job.fp().unwrap());
                    }
                    job.store() != StoreName::Avatars
                        && links(is)
                        && was.is_some()
                        && (once || !links(was))
                }
                // The link and the row moved in the commit that owes it.
                JobKind::Rotate => {
                    let from = job.fp().unwrap();
                    let moved = |s: &Snapshot| {
                        (s.rotations.get(&from)).is_some_and(|r| r.state == RotationState::Moved)
                    };
                    let links = |s: &Snapshot, k: Option<[u8; 32]>| {
                        (s.accounts.values()).any(|a| a.fingerprint == k)
                    };
                    let linked = match job.login() {
                        Some(_) => {
                            was.is_some_and(|a| a.fingerprint == Some(from))
                                && is.is_some_and(|a| a.fingerprint == job.to_fp())
                        }
                        None => !links(&before, Some(from)) && !links(&after, job.to_fp()),
                    };
                    linked && !moved(&before) && moved(&after)
                }
            };
            self.held.fetch_add(1, Ordering::SeqCst);
            if !fits {
                self.broken.lock().unwrap().push(format!("{job:?}"));
            }
        }
        Ok(committed)
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.inner.jobs(store, above)
    }
}

const LOGINS: [&str; 3] = ["root", "alice", "bob"];
/// The key each of [`LOGINS`] links, when it links one.
const KEYS: [[u8; 32]; 3] = [[3; 32], [2; 32], [1; 32]];
/// The key of an account no step acts on, which a rotation onto it waits
/// for.
const TAKEN: [u8; 32] = [9; 32];
/// How many sessions a login keeps at most: more add nothing a check
/// reads.
const SESSIONS: usize = 2;

/// One step, read from a number so a property test can shrink a sequence
/// of them: bit 0 is who (alice or bob), bits 1 to 5 the act, the rest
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
    /// A private message from root to the account by its login, or from its
    /// newest session to root.
    Send {
        to: bool,
    },
    /// The account's newest session blocking root, or no more.
    Block(bool),
    /// The account's key unlinked while a login's claim for it is under
    /// way, then mail sent to the account.
    ClaimRacingUnlink,
    /// Mail to the account by its login, its mailbox read before the
    /// account's key is linked, or unlinked where it links one, and stored
    /// after.
    SendRacingLink,
    /// A row stored by the account's newest session, with what lands while
    /// the write is queued.
    Write {
        row: Row,
        racing: Option<Act>,
    },
    Token(TokenStep),
    Restart,
    Tick,
    Clock(u64),
}

/// What a session stores in a separate store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Row {
    Device,
    Avatar,
    /// A category followed.
    Follow,
    /// A reaction to a line of the lobby's.
    Reaction,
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
    /// Made again linking its key, by the key's own login or the operator.
    CreateLinked,
    ImportLinked,
    /// The account made a bot, or a bot an account with a password.
    Bot(u32),
    /// The key rotated, linked or not: to a new one, or onto one another
    /// account links.
    Rotate {
        taken: bool,
    },
}

impl Step {
    pub fn of(n: u32) -> (Step, usize) {
        let who = 1 + (n & 1) as usize;
        let v = n >> 6;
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
        let step = match (n >> 1) & 31 {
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
            16 => Step::Act(Act::CreateLinked),
            17 => Step::Act(Act::ImportLinked),
            // The rest are weights: what a drawn run needs often.
            18 | 19 => Step::Send { to: v % 2 == 0 },
            20 => Step::Block(v % 2 == 0),
            21 => Step::ClaimRacingUnlink,
            22 => Step::SendRacingLink,
            23 | 24 => Step::Act(Act::Link),
            25 | 26 => Step::Login { right: true },
            27 => Step::Act(Act::Rotate { taken: v % 4 == 3 }),
            k @ 28..=30 => Step::Write {
                row: match (k, v % 2) {
                    (30, _) => Row::Reaction,
                    (29, _) => Row::Follow,
                    (_, 1) => Row::Avatar,
                    _ => Row::Device,
                },
                racing: match v / 2 % 5 {
                    0 => None,
                    1 => Some(Act::Link),
                    2 => Some(Act::Unlink),
                    3 => Some(Act::Rotate { taken: false }),
                    _ => Some(Act::Delete),
                },
            },
            31 => Step::Token(TokenStep::of(v)),
            _ => Step::Tick,
        };
        (step, who)
    }
}

/// The number [`Step::of`] reads as `kind` (bits 1 to 5) by `who` (1 for
/// alice, 2 for bob) with variant `v`.
pub const fn step(kind: u32, who: u32, v: u32) -> u32 {
    v << 6 | kind << 1 | (who - 1)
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
    /// Check 3's key half: a session held to the key its account links.
    pub keys: usize,
    /// Logins refused as they attached, and racing ones admitted.
    pub refused: usize,
    pub admitted: usize,
    /// Jobs held to their commit, stored messages held to the link of
    /// whose they are, and rows a login's claim moved.
    pub jobs: usize,
    pub mail: usize,
    pub claimed: usize,
    /// Claims an unlink was offered in the middle of.
    pub raced: usize,
    /// Sends a link or an unlink landed in the middle of.
    pub crossed: usize,
    /// Rotations moved, and those found waiting for the key they land on.
    pub rotated: usize,
    pub waited: usize,
    /// Rows held to where the commits put them, follows among them, writes
    /// a commit landed on before they were applied, and avatars a session
    /// shows held to the one its account set.
    pub written: usize,
    pub followed: usize,
    pub reacted: usize,
    /// Reads of what its own account follows, and of its reactions,
    /// answered to a session.
    pub reads: usize,
    pub own: usize,
    /// Tokens presented that should log in, and that should not, and
    /// sessions held to the token they stand on.
    pub tokens: usize,
    pub tokens_dead: usize,
    pub tokens_held: usize,
    pub overtaken: usize,
    pub shown: usize,
    pub told: usize,
    pub quiet: usize,
    pub injected: usize,
    /// Cases whose failure was injected past a step's first account
    /// commit, past its first relationship call, and past its first job: a
    /// failing run that only ever fails the first proves nothing of the rest. Every act
    /// commits once, so the commits counted are a tick's settles.
    pub later_commit: usize,
    pub later_call: usize,
    pub later_job: usize,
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
        self.jobs += o.jobs;
        self.mail += o.mail;
        self.claimed += o.claimed;
        self.raced += o.raced;
        self.crossed += o.crossed;
        self.rotated += o.rotated;
        self.waited += o.waited;
        self.written += o.written;
        self.followed += o.followed;
        self.reacted += o.reacted;
        self.reads += o.reads;
        self.own += o.own;
        self.tokens += o.tokens;
        self.tokens_dead += o.tokens_dead;
        self.tokens_held += o.tokens_held;
        self.overtaken += o.overtaken;
        self.shown += o.shown;
        self.told += o.told;
        self.quiet += o.quiet;
        self.injected += o.injected;
        self.later_commit += o.later_commit;
        self.later_call += o.later_call;
        self.later_job += o.later_job;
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
            later_job,
            written,
            followed,
            reacted,
            reads,
            own,
            tokens,
            tokens_dead,
            tokens_held,
            overtaken,
            shown,
            keys,
            refused,
            admitted,
            jobs,
            mail,
            claimed,
            raced,
            crossed,
            rotated,
            waited,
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
                later_job,
                written,
                followed,
                reacted,
                reads,
                own,
                tokens,
                tokens_dead,
                tokens_held,
                overtaken,
                shown,
                keys,
                refused,
                admitted,
                jobs,
                mail,
                claimed,
                raced,
                crossed,
                rotated,
                waited,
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
    /// Check 3's key half: a link that ends none of its sessions.
    LinkEndsNone,
    /// Check 4: an edit given to its sessions and told to none.
    Untold,
    /// Check 17: the push writer never stepped.
    WriterStopped,
    /// Check 13: a delete planned before a link of the account and
    /// committed after it, expecting nothing.
    UncheckedPlan,
    /// Check 14: a login's claim decided, and committed once the hold it
    /// was decided under has gone, expecting nothing.
    ClaimOutsideHold,
    /// Check 14: a link's claim made after its commit, its hold gone.
    LinkClaimsAfter,
    /// Check 6: a device stored under the mailbox its session had before
    /// what landed while it waited.
    WriteUnresolved,
    /// Check 6's other half: an avatar stored and shown on no session.
    AvatarUnshown,
}

struct Session {
    uid: Uid,
    login: String,
    rx: Events,
    /// What it was last told of its account, pronouns as its own row
    /// last showed them.
    told: Account,
}

/// A message sent, and whether the account it is to or from has linked its
/// key since, or since it was last seen under the bare login: only then may
/// it be the key's.
struct Sent {
    who: usize,
    to: bool,
    body: String,
    linked: bool,
}

pub struct Run {
    stores: Stores,
    dump: Dump,
    db: Arc<AccountsFailing>,
    raw: Arc<Counted>,
    planned: Arc<JobsHeld>,
    sent: Vec<Sent>,
    fail: Arc<RelationshipsFailing>,
    /// Whether a failure fired inside an act since the plan was last
    /// set, rather than in what the harness does around one.
    fired_in_act: bool,
    /// Whether a relationship call failed since the plan was last set:
    /// the wrapper forgets a failure once asked.
    call_failed: bool,
    jobs: conformance::Stores,
    jobs_plan: Arc<JobPlan>,
    /// Holds a live write once it is queued.
    queued: Arc<Park>,
    /// How many live writes were made, each its own row.
    writes: usize,
    /// In the order of [`StoreName::ALL`].
    writers: [Arc<Writer<dyn JobStore>>; 4],
    accounts: Arc<Accounts>,
    core: Arc<Core>,
    sessions: Vec<Session>,
    passwords: [String; 3],
    /// The key each login links or would, its last rotation's successor.
    keys: [[u8; 32]; 3],
    /// How many successors were made.
    made: u8,
    root: Uid,
    ablated: Ablated,
    pub ran: Ran,
}

/// What an edit by variant `v` grants.
fn granting(v: u32) -> AccessBits {
    let mut bits = (AccessBits::empty().with(bit::SEND_CHAT)).with(bit::READ_NEWS);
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
        Self::over(new_store, &conformance::memory, ablated)
    }

    /// [`Self::new`], its separate stores the ones `separate` makes.
    fn over(
        new_store: &dyn Fn() -> (Stores, Dump),
        separate: &dyn Fn() -> conformance::Stores,
        ablated: Ablated,
    ) -> Run {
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
                access: [bit::READ_NEWS, bit::READ_CHAT, bit::SEND_CHAT]
                    .map(|b| (b, true))
                    .into(),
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
        parts.extend(super::account_parts("taken", granting(0), Some(TAKEN)));
        let tx = StoreTx {
            expect: Vec::new(),
            parts,
        };
        stores.accounts.commit(&tx).unwrap();
        let planned = Arc::new(JobsHeld {
            inner: stores.accounts.clone(),
            held: AtomicUsize::new(0),
            broken: Mutex::default(),
            written: Mutex::default(),
            tokens: Mutex::default(),
        });
        let db = Arc::new(AccountsFailing::new(planned.clone()));
        let raw = Arc::new(Counted {
            inner: stores.accounts.clone(),
            commits: AtomicUsize::new(0),
        });
        stores.accounts = raw.clone();
        let fail = Arc::new(RelationshipsFailing::new(stores.relationships.clone()));
        let mut jobs = conformance::seeded(separate);
        let jobs_plan = Arc::new(JobPlan::default());
        for job in [
            &mut jobs.history.0,
            &mut jobs.news.0,
            &mut jobs.avatars.0,
            &mut jobs.push.0,
        ] {
            *job = Arc::new(JobsFailing {
                inner: job.clone(),
                plan: jobs_plan.clone(),
            });
        }
        let at = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let mut run = Run {
            accounts: Accounts::for_test(db.clone()),
            core: Arc::new(Core::new()),
            stores,
            dump,
            db,
            raw,
            planned,
            sent: Vec::new(),
            fail,
            fired_in_act: false,
            call_failed: false,
            jobs,
            jobs_plan,
            queued: Arc::default(),
            writes: 0,
            writers: StoreName::ALL.map(|s| Writer::new(s, None, 1, 1)),
            sessions: Vec::new(),
            passwords,
            keys: KEYS,
            made: 0,
            root: 0,
            ablated,
            ran: Ran::default(),
        };
        run.serve(crate::clock::Clock::frozen(at)).unwrap();
        run.start_written();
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
        self.writers = targets.map(|(name, target)| Writer::new(name, Some(target), 64, 16));
        self.accounts = Accounts::for_test(self.db.clone());
        let mut core = Core::new()
            .with_inbox(
                self.stores.inbox.clone(),
                self.accounts.clone(),
                InboxPolicy::default(),
            )
            .with_relationships(self.fail.clone())
            .with_admin(self.accounts.clone());
        core = written::attach_stores(core, &self.jobs).with_writers_by_hand(
            self.db.clone(),
            &self.writers,
            &self.queued,
        );
        let outbox = core.job_outbox().unwrap();
        self.accounts.install_through(outbox).unwrap();
        core.roster.lock().unwrap().clock = clock.clone();
        core.clock = clock;
        self.core = Arc::new(core);
        self.sessions.clear();
        self.floors_again();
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
            None => (self.accounts.find_by_fingerprint_stamped(&self.keys[who]))
                .and_then(|found| found.ok_or(AuthError::NoSuchAccount)),
        };
        read.map_err(|e| format!("{e:?}"))
    }

    /// What a login of `account` claims for the key it links: a claim that
    /// fails leaves the login to go on, and the next to claim.
    fn claim(&mut self, account: &Account) {
        let Some(fp) = account.identity.fingerprint else {
            return;
        };
        let claimed = self.core.claim_at_login(&account.login, &fp);
        if self.count_claim(claimed) {
            let left = self.claimable(&account.login);
            assert!(!left, "a claim left something");
        }
    }

    /// Whether a claim was made: only an injected failure may refuse one.
    fn count_claim<E: std::fmt::Debug>(&mut self, claimed: Result<usize, E>) -> bool {
        match &claimed {
            Ok(moved) => self.ran.claimed += moved,
            Err(why) => assert!(self.injected(), "a claim failed: {why:?}"),
        }
        claimed.is_ok()
    }

    fn claimable(&self, login: &str) -> bool {
        let (inbox, related) = (&self.stores.inbox, &self.stores.relationships);
        inbox.claimable(login).unwrap() || related.claimable(login).unwrap()
    }

    /// A message to `who`'s login from root, or to root's from `who`'s
    /// newest session.
    fn send(&mut self, who: usize, to: bool) -> Result<(), String> {
        let from = match to {
            true => self.root,
            false => self.uid_of(who).ok_or("no session")?,
        };
        let body = format!("message {}", self.sent.len());
        let login = if to { LOGINS[who] } else { "root" };
        self.sent.push(Sent {
            who,
            to,
            body: body.clone(),
            linked: self.links(who),
        });
        (self.core.msg_login(from, login, body, None, None))
            .map(drop)
            .map_err(|e| format!("{e:?}"))
    }

    /// A message to root's under `who`'s bare login while its account links
    /// its key, as a session a link did not end sent one: what a login is
    /// left to claim.
    fn left_by_an_older_server(&mut self, who: usize) {
        let body = format!("message {}", self.sent.len());
        let (to, from) = (Mailbox::login("root"), Mailbox::login(LOGINS[who]));
        let left = crate::inbox::conformance::msg(&to, &from, &body, self.core.clock.wall());
        self.stores.inbox.push(&left, usize::MAX).unwrap();
        self.sent.push(Sent {
            who,
            to: false,
            body,
            linked: true,
        });
    }

    fn links(&self, who: usize) -> bool {
        matches!(self.accounts.key_of(LOGINS[who]), Some(Some(_)))
    }

    /// Check 14: every message to or from an account is the key's only if
    /// the account has linked it since the message was sent, and none to an
    /// account that links its key is left under the bare login.
    fn mail_follows_links(&mut self, what: &str) {
        for who in 1..3 {
            let links = self.links(who);
            for s in self.sent.iter_mut().filter(|s| s.who == who) {
                s.linked |= links;
            }
        }
        let inbox = self.stores.inbox.clone();
        let under = |m: &Mailbox| inbox.list(m, None, 1000).unwrap();
        let mut held = 0;
        for (who, login) in LOGINS.iter().enumerate().skip(1) {
            let links = self.links(who);
            let keyed = Mailbox::identified(*login, self.keys[who]);
            let found = (under(&keyed).into_iter().map(|m| (m.body, true, true)))
                .chain((under(&Mailbox::login(*login)).into_iter()).map(|m| (m.body, true, false)))
                .chain(
                    (under(&Mailbox::login("root")).into_iter()).filter_map(|m| {
                        let from = m.sender.filter(|s| s.login == *login)?;
                        Some((m.body, false, from.fingerprint.is_some()))
                    }),
                );
            for (body, to, keyed) in found {
                let sent = (self.sent.iter_mut())
                    .find(|s| s.who == who && s.to == to && s.body == body)
                    .unwrap_or_else(|| panic!("{what}: {body} is not {login}'s"));
                assert!(
                    sent.linked || !keyed,
                    "{what}: {body} moved onto a key {login} had stopped linking"
                );
                assert!(
                    keyed || !to || !links,
                    "{what}: {body} left under {login}, which links a key"
                );
                if !keyed {
                    sent.linked = links;
                }
                held += 1;
            }
        }
        self.ran.mail += held;
    }

    /// What races a login, made: whether it changed the account. Its own
    /// answers are held to check 1, and are not the login's.
    fn race(&mut self, racing: Racing, who: usize) -> bool {
        match racing {
            Racing::Act(act) => self.checked(|run| run.act(act, who)).is_ok(),
            Racing::Recreated => {
                let deleted = self.checked(|run| run.act(Act::Delete, who)).is_ok();
                self.tick(Instant::now());
                let _ = self.checked(|run| run.act(Act::Edit(1), who));
                deleted
            }
        }
    }

    fn attach(&self, read: StampedAccount) -> Result<(Uid, Events), crate::AttachRefused> {
        let account = read.account.clone();
        let login = account.login.clone();
        self.core.attach(AttachInfo {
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
            ..crate::roster::test_attach_info(&login, account.access)
        })
    }

    /// A login as a frontend makes one: the account read, what its key is
    /// owed claimed, the session attached, then announced; `racing` landing between the read and
    /// the attach. One refused as it attaches leaves everything as it
    /// was; one is refused where what it proved opens the account no
    /// more, and never where nothing changed.
    fn login(
        &mut self,
        who: usize,
        given: Option<&str>,
        racing: Option<Racing>,
    ) -> Result<(), String> {
        let login = LOGINS[who];
        let read = self.read(who, given);
        if let Ok(StampedAccount { account, .. }) = &read {
            self.claim(account);
        }
        let changed = racing.is_some_and(|racing| self.race(racing, who));
        self.drain();
        let before = self.state();
        let read = read?;
        let attached = self.attach(read);
        let (uid, rx) = match attached {
            Ok(attached) => attached,
            Err(refused) => {
                assert!(changed, "{login}: {refused:?}, and nothing had changed");
                assert_eq!(self.state(), before, "a refused attach left a change");
                assert_eq!(self.drain(), 0, "a refused attach told something");
                self.ran.refused += 1;
                return Err(format!("{refused:?}"));
            }
        };
        if racing.is_some() {
            let link = self.accounts.key_of(login);
            let opens = match given {
                Some(_) => self.read(who, given).is_ok(),
                None => link == Some(None) || link == Some(Some(self.keys[who])),
            };
            assert!(opens, "{login}: admitted by what no longer opens it");
            let another = changed && racing == Some(Racing::Recreated);
            assert!(!another, "{login}: admitted to another account of its name");
            self.ran.admitted += 1;
        }
        self.core.restore_avatar(uid);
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
                let breaks = matches!(
                    self.ablated,
                    Ablated::ErrorWrites
                        | Ablated::ErrorTells
                        | Ablated::ViewBehind
                        | Ablated::NotGiven
                        | Ablated::Untold
                );
                if breaks {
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
            Act::Delete if self.ablated == Ablated::UncheckedPlan => {
                let of = Mailbox::login(login);
                let jobs = owed(crate::outbox::Act::Delete(&of));
                let linked = self.core.account_link(login, &self.keys[who], false);
                linked.map_err(|x| e(&x))?;
                let parts = [TxPart::DeleteAccount(login.into()), TxPart::Purge(of)];
                (self.accounts).put(
                    parts
                        .into_iter()
                        .chain(jobs.into_iter().map(TxPart::Job))
                        .collect(),
                );
                Ok(())
            }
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
            Act::Unlink => match self.core.account_unlink(&self.keys[who], Some(login)) {
                Ok(UnlinkOutcome::Unlinked(_)) => Ok(()),
                other => Err(e(&other.map(|_| "not unlinked"))),
            },
            Act::Link if self.ablated == Ablated::LinkEndsNone => {
                self.accounts.put(vec![link::link(login, self.keys[who])]);
                self.core.follow_links();
                Ok(())
            }
            Act::Link if self.ablated == Ablated::LinkClaimsAfter => {
                self.accounts.put(vec![link::link(login, self.keys[who])]);
                self.act(Act::Unlink, who)?;
                self.send(who, true)?;
                self.accounts.put(vec![TxPart::Claim {
                    login: login.into(),
                    fp: self.keys[who],
                }]);
                Ok(())
            }
            Act::Link => match self.core.account_link(login, &self.keys[who], false) {
                Ok(LinkOutcome::Linked(_)) => {
                    assert!(!self.claimable(login), "{login}: a link left something");
                    Ok(())
                }
                other => Err(e(&other.map(|_| "not linked"))),
            },
            // A taken login is passed over for one near it, which is none
            // of the run's.
            Act::CreateLinked if !self.links(who) && self.accounts.lookup(login).is_ok() => {
                Err("not free".into())
            }
            Act::CreateLinked => {
                let linked = self.links(who);
                let made =
                    (self.core).account_create_linked(login, login, &self.keys[who], granting(1));
                let (account, new) = made.map_err(|x| e(&x))?;
                assert_eq!((&*account.login, new), (login, !linked));
                if new {
                    self.passwords[who].clear();
                }
                Ok(())
            }
            Act::Rotate { taken } => {
                let from = self.keys[who];
                self.made += 1;
                let to = if taken { TAKEN } else { [100 + self.made; 32] };
                if !self.accounts.accept_rotation(&from, &to, None, None) {
                    return Err("not accepted".into());
                }
                if !taken {
                    self.keys[who] = to;
                }
                Ok(())
            }
            Act::ImportLinked => {
                let pw = format!("{login}-imported");
                let row = crate::accounts::row_granting(login, granting(1));
                let prepared = self
                    .accounts
                    .prepare_import(row, Some(&pw), Some(self.keys[who]));
                let made = (self.core).operator_account_import(prepared.map_err(|x| e(&x))?, false);
                made.map_err(|x| e(&x))?;
                self.passwords[who] = pw;
                Ok(())
            }
        }
    }

    /// Every unfinished rotation moved, as the owed tick asks: one that
    /// fails leaves everything as it was.
    fn move_rotations(&mut self) {
        for (from, _) in self.accounts.unfinished(None) {
            self.core.rotation_written(&self.accounts, &from);
            self.drain();
            let (was, before) = (self.injected(), self.state());
            match self.core.rotate_committed(&self.accounts, &from, false) {
                Ok(true) => self.ran.rotated += 1,
                Ok(false) => self.ran.waited += 1,
                Err(e) => {
                    assert_eq!(self.state(), before, "a rotation failed with {e} and moved");
                    assert_eq!(self.drain(), 0, "a rotation failed with {e} and told");
                    self.ran.unchanged += 1;
                    self.ran.injected += usize::from(!was && self.injected());
                }
            }
        }
    }

    /// Nothing the core keeps is under a key whose rotation has moved, nor
    /// is one linked.
    fn rotated_away(&self, what: &str) {
        let snap = self.stores.accounts.load().unwrap();
        let wall = self.core.clock.wall();
        for (from, _) in (snap.rotations.iter()).filter(|(_, r)| r.state == RotationState::Moved) {
            let of = Mailbox::identified("", *from);
            assert!(
                snap.accounts.values().all(|a| a.fingerprint != Some(*from)),
                "{what}: a key rotated away is linked"
            );
            let rel = &self.stores.relationships;
            let rows = [rel.relationships(&of, wall), rel.naming(&of, wall)];
            assert!(
                rows.iter().all(|r| r.as_ref().unwrap().is_empty()),
                "{what}: a friendship left under a key rotated away"
            );
            assert!(
                self.stores.inbox.list(&of, None, 1000).unwrap().is_empty(),
                "{what}: mail left under a key rotated away"
            );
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
        let account = (crate::AccountAdmin::write_account(&*self.accounts, edit, &check, &|| {}))
            .map_err(|e| format!("{e:?}"))?;
        if self.ablated == Ablated::Untold {
            let mut r = self.core.roster.lock().unwrap();
            for s in r.users.values_mut().filter(|s| s.login == edit.login) {
                s.account = Some(Box::new(account.clone()));
            }
        }
        Ok(())
    }

    /// The core's store, the view and every session, as text.
    fn state(&self) -> String {
        let store = (self.dump)();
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

    /// The `k`-th call from now on `target` fails.
    fn fail_nth(&mut self, target: Target, k: u32) {
        self.db.stop();
        self.fail.fail_nth(0);
        self.call_failed = false;
        self.fired_in_act = false;
        match target {
            Target::Commits => self.db.fail_nth(k),
            Target::Relationships => self.fail.fail_nth(k as usize),
            Target::Jobs => self.jobs_plan.nth.store(k as usize, Ordering::SeqCst),
        }
    }

    /// Whether the failure [`Self::fail_nth`] planned was injected.
    fn injected(&mut self) -> bool {
        self.call_failed |= self.fail.failed().is_some();
        self.db.failed() || self.call_failed || self.jobs_plan.failed.load(Ordering::SeqCst)
    }

    /// `f`, held to check 1 if it answers an error: nothing it could
    /// change changed, and nobody was told anything.
    fn checked(&mut self, f: impl FnOnce(&mut Run) -> Result<(), String>) -> Result<(), String> {
        self.drain();
        let was = self.injected();
        let before = self.state();
        let answer = f(self);
        let fired = !was && self.injected();
        self.fired_in_act |= fired;
        if let Err(why) = &answer {
            let what = format!("an act answered {why}");
            assert_eq!(self.state(), before, "{what}: an error left a change");
            assert_eq!(self.drain(), 0, "{what}: an error told something");
            self.ran.unchanged += 1;
            if fired {
                self.ran.injected += 1;
            }
        }
        answer
    }

    /// Checks 2 to 4, 13 and 14.
    fn legal(&mut self, what: &str) {
        self.drain();
        let broken = std::mem::take(&mut *self.planned.broken.lock().unwrap());
        assert!(
            broken.is_empty(),
            "{what}: a job its commit does not fit: {broken:?}"
        );
        self.ran.jobs = self.planned.held.load(Ordering::SeqCst);
        self.rotated_away(what);
        self.mail_follows_links(what);
        self.shows_what_was_set(what);
        self.admits_by_tokens_that_stand(what);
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
            assert_eq!(
                s.identity, view.identity.fingerprint,
                "{what}: a session's key is not its account's"
            );
            self.ran.keys += usize::from(s.identity.is_some());
            acting.push(*uid);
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
        for uid in acting {
            let acts = self.core.friend_act(uid).map(drop);
            assert_eq!(acts, Ok(()), "{what}: a session under its key");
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
        // The history store's is stepped at the desk, by the owed tick.
        for w in &self.writers[1..stepped] {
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
        self.jobs_plan.nth.store(0, Ordering::SeqCst);
        self.fail.fail_nth(0);
        // Past the backoff of a job or a drop that failed.
        let hour = Duration::from_secs(3600);
        let later = Instant::now() + hour;
        self.core.clock.advance(hour);
        self.tick(later);
        self.move_rotations();
        self.tick(later);
        for s in StoreName::ALL {
            let jobs = self.stores.accounts.jobs(s, 0).unwrap();
            let undone: Vec<_> = jobs.iter().filter(|r| !r.done).collect();
            assert!(
                undone.is_empty(),
                "{what}: a job pending after clean ticks: {undone:?}"
            );
        }
        let stuck: Vec<_> = (self.accounts.unfinished(None).into_iter())
            .filter(|(_, to)| self.accounts.lands(to) != TAKEN)
            .collect();
        assert!(
            stuck.is_empty(),
            "{what}: a rotation stranded after clean ticks: {stuck:?}"
        );
        let owed = self.stores.relationships.owed().unwrap();
        assert!(
            owed.is_empty(),
            "{what}: owed work after clean ticks: {owed:?}"
        );
        self.drain();
        let before = self.state();
        self.move_rotations();
        self.tick(later);
        assert_eq!(
            self.state(),
            before,
            "{what}: a second round of ticks changed it"
        );
        assert_eq!(
            self.drain(),
            0,
            "{what}: a second round of ticks told something"
        );
        self.written_where_due(what);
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
            Step::Act(act) => {
                let acted = self.checked(|run| run.act(act, who));
                if matches!(act, Act::Rotate { .. }) {
                    self.move_rotations();
                }
                acted
            }
            Step::RacingDelete => self.racing_delete(who),
            Step::Send { to } => self.checked(|run| run.send(who, to)),
            Step::Block(on) => self.checked(|run| {
                let uid = run.uid_of(who).ok_or("no session")?;
                (run.core.inbox_block(uid, "root", on)).map_err(|e| format!("{e:?}"))
            }),
            Step::ClaimRacingUnlink => self.claim_racing_unlink(who),
            Step::SendRacingLink => self.send_racing_link(who),
            Step::Write { row, racing } => self.write(who, row, racing),
            Step::Token(step) => self.token_step(step, who),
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
                self.move_rotations();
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

    /// A login's claim of `who`'s decided and held there while the key is
    /// unlinked, and mail then sent to `who` by login.
    fn claim_racing_unlink(&mut self, who: usize) -> Result<(), String> {
        let (login, fp) = (LOGINS[who], self.keys[who]);
        if self.ablated == Ablated::ClaimOutsideHold {
            if self.links(who) {
                self.act(Act::Unlink, who)?;
                self.send(who, true)?;
            }
            self.accounts.put(vec![TxPart::Claim {
                login: login.into(),
                fp,
            }]);
            return Ok(());
        }
        if !self.links(who) {
            return Err("links no key".into());
        }
        self.left_by_an_older_server(who);
        let core = &self.core;
        let parked = self.accounts.park.arm("claim decided");
        let (arrived, claimed, unlinked) = std::thread::scope(|t| {
            let claiming = t.spawn(|| core.claim_at_login(login, &fp));
            let arrived = parked.arrived_while(|| !claiming.is_finished());
            assert!(
                !arrived || core.friend_writes.is_held(),
                "a claim decided outside the hold an unlink takes"
            );
            let unlinking = t.spawn(|| core.account_unlink(&fp, None));
            parked.release();
            (arrived, claiming.join().unwrap(), unlinking.join().unwrap())
        });
        self.count_claim(claimed);
        self.ran.raced += usize::from(arrived);
        let unlinked = match unlinked {
            Ok(UnlinkOutcome::Unlinked(_)) => Ok(()),
            other => Err(format!("{:?}", other.map(|_| "not unlinked"))),
        };
        let _ = self.checked(|run| run.send(who, true));
        // A login that read the link before the unlink, claiming after it.
        if unlinked.is_ok() {
            let late = self.core.claim_at_login(login, &fp);
            let refused = late.is_err() && self.injected();
            assert!(refused || matches!(late, Ok(0)), "claiming late: {late:?}");
        }
        unlinked
    }

    /// Root's mail to `who` waiting, once it has read the account's
    /// mailbox, while the account's key is linked or unlinked: refused by
    /// that no more than it would be before or after.
    fn send_racing_link(&mut self, who: usize) -> Result<(), String> {
        let login = LOGINS[who];
        let (core, root) = (self.core.clone(), self.root);
        let links = self.links(who);
        let body = format!("message {}", self.sent.len());
        let says = body.clone();
        let parked = self.accounts.park.arm("by login");
        let (sent, crossed, changed) = std::thread::scope(|t| {
            let sending = t.spawn(|| core.msg_login(root, login, says, None, None));
            let arrived = parked.arrived_while(|| !sending.is_finished());
            let act = if links { Act::Unlink } else { Act::Link };
            let changed = self.checked(|run| run.act(act, who));
            parked.release();
            let crossed = arrived && changed.is_ok();
            (sending.join().expect("the send"), crossed, changed)
        });
        self.ran.crossed += usize::from(crossed);
        // Stored after the change it crossed, so never the key given up's.
        self.sent.push(Sent {
            who,
            to: true,
            body,
            linked: links && !crossed,
        });
        let fair = matches!(sent, Ok(_) | Err(crate::ChatError::Blocked));
        let known = self.accounts.inbox_account(login).is_some();
        assert!(
            fair || !known || self.injected(),
            "{login}: mail refused for a link beside it: {sent:?}"
        );
        changed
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

/// What [`run_failing_each_call`] fails a call of.
#[derive(Clone, Copy)]
enum Target {
    Commits,
    Relationships,
    Jobs,
}

/// Each step of `steps` with each account commit it makes, then each
/// relationship-store call, then each job, failing in turn, the steps before it replayed
/// on a fresh store: held to [`run`]'s checks, and quiet once the failure
/// is lifted. What every case ran, together.
pub fn run_failing_each_call(new_store: &dyn Fn() -> (Stores, Dump), steps: &[u32]) -> Ran {
    let mut ran = Ran::default();
    for i in 0..steps.len() {
        for target in [Target::Commits, Target::Relationships, Target::Jobs] {
            for k in 1.. {
                let mut run = Run::new(new_store, Ablated::None);
                for &m in &steps[..i] {
                    let _ = run.step(m);
                }
                run.fail_nth(target, k);
                let _ = run.step(steps[i]);
                let failed = run.injected();
                if failed && k >= 2 {
                    match target {
                        Target::Commits => run.ran.later_commit += 1,
                        Target::Relationships if run.fired_in_act => run.ran.later_call += 1,
                        Target::Relationships => {}
                        Target::Jobs => run.ran.later_job += 1,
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
                    s.tokens.len(),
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
const RELINKED: Answer = Err("Relinked");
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
const CREATE_LINKED: u32 = 16;
const IMPORT_LINKED: u32 = 17;
const SEND: u32 = 18;
const BLOCK: u32 = 20;
const CLAIM_RACING: u32 = 21;
const SEND_RACING: u32 = 22;
const ROTATE: u32 = 27;
const WRITE: u32 = 28;
const FOLLOW: u32 = 29;
const REACT: u32 = 30;
const TOKEN: u32 = 31;

/// The fixed scenarios every store runs, by name: a login racing each
/// act, by password and by key; a deleted login
/// made again before its purges; a restart
/// between a delete and its purges; a block racing a delete; a role
/// written and deleted under its holders; a password changed, the old
/// one refused; pronouns inside their interval and past it; a key given
/// up under its sessions and linked again; mail following a link, an
/// unlink racing a login's claim among them; an account made again with its
/// key.
pub const SCENARIOS: &[(&str, &[(u32, Answer)])] = &[
    (
        "a device's token, and all that takes it",
        &[
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(TOKEN, 1, tokens::LOGIN), OK),
            (step(EDIT, 1, 1), OK),
            (step(RESTART, 1, 0), OK),
            (step(TOKEN, 1, tokens::LOGIN), OK),
            (step(TOKEN, 1, tokens::LOGOUT), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(PASSWORD, 1, 1), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(LINK, 1, 0), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(TOKEN, 1, tokens::RESET), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(RESTART, 1, 0), OK),
            (step(TOKEN, 1, tokens::LOGIN), OK),
            (step(TOKEN, 1, tokens::DEVICE_END), OK),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(TOKEN, 1, tokens::SIGN_OUT), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (step(DELETE, 1, 0), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("NoSuchAccount")),
            (step(EDIT, 1, 0), OK),
            (step(TOKEN, 1, tokens::LOGIN), Err("BadProof")),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a token taken as its login goes on",
        &[
            // Between the issue and the attach, the password's own login
            // refused or not.
            (
                step(TOKEN, 1, tokens::racing(tokens::REMEMBER, 0)),
                Err("credentials changed"),
            ),
            (
                step(TOKEN, 1, tokens::racing(tokens::REMEMBER, 1)),
                RELINKED,
            ),
            (step(TOKEN, 1, tokens::racing(tokens::REMEMBER, 2)), OK),
            (step(TOKEN, 1, tokens::racing(tokens::REMEMBER, 3)), OK),
            (
                step(TOKEN, 1, tokens::racing(tokens::REMEMBER, 5)),
                RELINKED,
            ),
            // Between the read and the issue: no token, or none told.
            (
                step(TOKEN, 1, tokens::racing(tokens::REMEMBER_LATE, 0)),
                Err("credentials changed"),
            ),
            (
                step(TOKEN, 1, tokens::racing(tokens::REMEMBER_LATE, 1)),
                RELINKED,
            ),
            // Between a token's own check and its attach.
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (
                step(TOKEN, 1, tokens::racing(tokens::LOGIN, 2)),
                Err("signed out"),
            ),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (
                step(TOKEN, 1, tokens::racing(tokens::LOGIN, 3)),
                Err("signed out"),
            ),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (
                step(TOKEN, 1, tokens::racing(tokens::LOGIN, 0)),
                Err("credentials changed"),
            ),
            (step(TOKEN, 1, tokens::REMEMBER), OK),
            (
                step(TOKEN, 1, tokens::racing(tokens::LOGIN, 4)),
                Err("gone"),
            ),
            (step(TICK, 1, 0), OK),
        ],
    ),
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
            (step(RACING, 2, 16), RELINKED),
            (step(RACING, 2, 17), Err("NoSuchAccount")),
            (step(RACING, 2, 17), OK),
            (step(RACING, 2, 19), Err("credentials changed")),
            (step(LINK, 2, 0), Err("not linked")),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a login made again before its purges, twice",
        &[
            (step(WRITE, 2, 0), OK),
            (step(FOLLOW, 2, 0), OK),
            (step(REACT, 2, 0), OK),
            (step(DELETE, 2, 0), OK),
            (step(EDIT, 2, 1), OK),
            (step(PASSWORD, 2, 1), OK),
            (step(LOGIN, 2, 0), OK),
            (step(WRITE, 2, 0), OK),
            (step(FOLLOW, 2, 0), OK),
            (step(REACT, 2, 0), OK),
            (step(DELETE, 2, 0), OK),
            (step(EDIT, 2, 1), OK),
            (step(PASSWORD, 2, 1), OK),
            (step(LINK, 2, 0), OK),
            (step(LOGIN, 2, 0), OK),
            (step(WRITE, 2, 0), OK),
            (step(FOLLOW, 2, 0), OK),
            (step(REACT, 2, 0), OK),
            (step(RESTART, 2, 0), OK),
            (step(TICK, 1, 0), OK),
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
            (step(RACING, 2, 6), RELINKED),
            (step(RACING, 2, 7), RELINKED),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "mail following a key linked, given up as it is claimed, and linked again",
        &[
            (step(SEND, 1, 0), OK),
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(SEND, 1, 1), OK),
            (step(CLAIM_RACING, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(SEND, 1, 1), OK),
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(SEND, 1, 1), OK),
            (step(BLOCK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(CLAIM_RACING, 1, 0), OK),
            (step(CLAIM_RACING, 1, 0), Err("links no key")),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "mail whose recipient links and unlinks as it is sent",
        &[
            (step(SEND_RACING, 1, 0), OK),
            (step(SEND_RACING, 1, 0), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "a block made under no key, claimed by a link with no mail beside it",
        &[
            (step(BLOCK, 1, 0), OK),
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
        ],
    ),
    (
        "pronouns set beside a login",
        &[(step(LOGIN, 2, 0), OK), (step(PRONOUNS, 2, 8), OK)],
    ),
    (
        "pronouns set after a role is deleted under a login",
        &[(step(RACING, 2, 4), OK), (step(PRONOUNS, 2, 6), OK)],
    ),
    (
        "a key rotated under its sessions, stopped before its jobs, and rotated on",
        &[
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(SEND, 1, 0), OK),
            (step(SEND, 1, 1), OK),
            (step(BLOCK, 1, 0), OK),
            (step(ROTATE, 1, 0), OK),
            (step(RESTART, 1, 0), OK),
            (step(SEND, 1, 1), OK),
            (step(TICK, 1, 0), OK),
            (step(ROTATE, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(UNLINK, 1, 0), OK),
            (step(LINK, 1, 0), OK),
        ],
    ),
    (
        "a key no account links rotated, and its successor linked",
        &[
            (step(SEND, 2, 0), OK),
            (step(UNLINK, 2, 0), OK),
            (step(ROTATE, 2, 0), OK),
            (step(TICK, 1, 0), OK),
            (step(LINK, 2, 0), OK),
            (step(LOGIN, 2, 0), OK),
        ],
    ),
    (
        "a key rotated onto one another account links",
        &[
            (step(SEND, 2, 0), OK),
            (step(ROTATE, 2, 3), OK),
            (step(TICK, 1, 0), OK),
            (step(LOGIN, 2, 0), OK),
            (step(ROTATE, 2, 0), Err("not accepted")),
            (step(UNLINK, 2, 0), OK),
            (step(LINK, 2, 0), Err("rotated to another key")),
            (step(CREATE_LINKED, 2, 0), Err("not free")),
            (step(DELETE, 2, 0), OK),
            (step(TICK, 1, 0), OK),
            (step(CREATE_LINKED, 2, 0), Err("rotated to another key")),
            (step(IMPORT_LINKED, 2, 0), Err("rotated to another key")),
        ],
    ),
    (
        "a key rotated while a deleted account's purge names it",
        &[
            (step(DELETE, 2, 0), OK),
            (step(ROTATE, 2, 0), OK),
            (step(IMPORT_LINKED, 2, 0), OK),
            (step(LOGIN, 2, 0), OK),
            (step(WRITE, 2, 0), OK),
            (step(FOLLOW, 2, 0), OK),
            (step(REACT, 2, 0), OK),
            (step(ROTATE, 2, 0), OK),
            (step(SEND, 2, 0), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "devices and avatars written beside each act",
        &[
            (step(WRITE, 1, 0), OK),
            (step(WRITE, 1, 1), OK),
            (step(WRITE, 1, 2), OK),
            (step(WRITE, 1, 0), Err("no session")),
            (step(LOGIN, 1, 0), OK),
            (step(WRITE, 1, 0), OK),
            (step(WRITE, 1, 4), OK),
            (step(LOGIN, 1, 0), OK),
            (step(WRITE, 1, 0), OK),
            (step(WRITE, 1, 3), OK),
            (step(LOGIN, 1, 0), OK),
            (step(WRITE, 1, 6), OK),
            (step(LOGIN, 1, 0), OK),
            (step(WRITE, 1, 0), OK),
            (step(WRITE, 1, 8), OK),
            (step(RESTART, 1, 0), OK),
            (step(TICK, 1, 0), OK),
            (step(EDIT, 1, 1), OK),
            (step(PASSWORD, 1, 1), OK),
            (step(LOGIN, 1, 0), OK),
            (step(WRITE, 1, 0), OK),
            (step(WRITE, 2, 9), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "categories followed beside each act",
        &[
            (step(FOLLOW, 1, 0), OK),
            (step(FOLLOW, 1, 2), OK),
            (step(LOGIN, 1, 0), OK),
            (step(FOLLOW, 1, 0), OK),
            (step(FOLLOW, 1, 4), OK),
            (step(LOGIN, 1, 0), OK),
            (step(FOLLOW, 1, 0), OK),
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(FOLLOW, 1, 6), OK),
            (step(RESTART, 1, 0), OK),
            (step(FOLLOW, 2, 6), OK),
            (step(TICK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(FOLLOW, 1, 8), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "reactions made beside each act",
        &[
            (step(REACT, 1, 0), OK),
            (step(REACT, 1, 2), OK),
            (step(LOGIN, 1, 0), OK),
            (step(REACT, 1, 0), OK),
            (step(REACT, 1, 4), OK),
            (step(LOGIN, 1, 0), OK),
            (step(REACT, 1, 0), OK),
            (step(LINK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(REACT, 1, 6), OK),
            (step(RESTART, 1, 0), OK),
            (step(REACT, 2, 6), OK),
            (step(TICK, 1, 0), OK),
            (step(LOGIN, 1, 0), OK),
            (step(REACT, 1, 8), OK),
            (step(TICK, 1, 0), OK),
        ],
    ),
    (
        "an account made again with its key",
        &[
            (step(CREATE_LINKED, 2, 0), OK),
            (step(DELETE, 2, 0), OK),
            (step(CREATE_LINKED, 2, 0), OK),
            (step(SEND, 2, 0), OK),
            (step(UNLINK, 2, 0), Err("not unlinked")),
            (step(DELETE, 2, 0), OK),
            (step(IMPORT_LINKED, 2, 0), OK),
            (step(LOGIN, 2, 0), OK),
            (step(SEND, 2, 0), OK),
            (step(UNLINK, 2, 0), OK),
            (step(IMPORT_LINKED, 2, 0), Err("Exists")),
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
        Ablated::LinkEndsNone,
        &[step(LOGIN, 1, 0), step(LINK, 1, 0)],
    ),
    (
        Ablated::WriterStopped,
        &[step(DELETE, 1, 0), step(TICK, 1, 0)],
    ),
    (Ablated::UncheckedPlan, &[step(DELETE, 1, 0)]),
    (
        Ablated::ClaimOutsideHold,
        &[step(LINK, 1, 0), step(CLAIM_RACING, 1, 0)],
    ),
    (Ablated::LinkClaimsAfter, &[step(LINK, 1, 0)]),
    (Ablated::WriteUnresolved, &[step(WRITE, 1, 2)]),
    (Ablated::AvatarUnshown, &[step(WRITE, 1, 3)]),
];

mod tokens;
mod written;

pub use written::{recreated, First};

#[cfg(test)]
mod tests;
