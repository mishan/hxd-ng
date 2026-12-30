//! The outbox's sequence harness (§16, §17): a deterministic driver over
//! commits, installs, live writes and reads, writer steps, `JobDone`,
//! faults in the core and in a store, crashes, and a store's snapshots
//! and restores, run against a given core store, with a small model of
//! accounts standing in for the view and model stores standing in for
//! the separate ones. After a run, with nothing failing, it checks:
//!
//! - every job is done, every configured store's marker at its last job,
//!   and every row a store holds is a live account's, under the mailbox
//!   that account has now, while every write a live account was answered
//!   for is held (invariant 6), a store restored from an older copy and
//!   replayed included, its writes since the copy counted lost (11);
//! - every done job applied again through its store's marker changes
//!   nothing (11);
//!
//! - every row a job's op took or moved once the store was serving is
//!   told, by the op's follow-up, exactly once (invariant 6's follow-ups);
//!
//! and as it runs: no live write under a mailbox a cut job names lands
//! between the job's ops (12), what a job names is what the core's state
//! at its commit says (13), and a read keyed by a mailbox never finds
//! another account's rows.
//!
//! Each [`Ablation`] turns one piece of the mechanism off, and
//! [`scenarios`] pins one run per ablation that its check must catch, so
//! a search that finds nothing is known to be able to find something.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{
    owed, replay, Ablated, Act, Applied, Job, JobKind, JobQueue, JobSpec, JobStore, Live,
    MailboxKey, Outbox, Pending, ReadTicket, Stepped, StoreName, Told, Writer,
};
use crate::account_store::failing::Failing;
use crate::account_store::{AccountStore, StoreTx, TxPart};
use crate::inbox::{Mailbox, StoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ablation {
    None,
    /// The newest commit installed first.
    OutOfOrderInstalls,
    /// No jobs queued at install; a writer finds them in the job table
    /// when it next steps.
    PolledJobs,
    /// The stores keep no marker.
    NoMarker,
    /// A cut job lets live writes under its own mailboxes through.
    Unparked,
    /// What waits behind the current job holds nothing behind it.
    BehindUnblocked,
    /// A read never waits for what is queued under its mailbox.
    ReadsNeverWait,
    /// The harness's planner reads the view, which an earlier commit may
    /// not have reached, as if `account_writes` were released before the
    /// install. What catches it is the harness comparing that plan with
    /// what the committed state owes, a check of the planner standing in
    /// for the acts; invariant 13 is checked against real acts once they
    /// write jobs (slice 6).
    PlannerReadsView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Create(u8),
    Delete(u8),
    Link(u8),
    Rotate(u8),
    Install,
    Login(u8),
    /// A session's live write, to a configured store.
    Write(u8, u8),
    Read(u8, u8),
    Step(u8),
    Flush(u8),
    /// The pending jobs no queue holds queued again, as the owed tick
    /// does.
    Requeue,
    /// The store's next two calls fail.
    StoreFault(u8),
    /// The core's next commit fails.
    CoreFault,
    Snapshot(u8),
    /// The store back to its last snapshot, and a restart.
    Restore(u8),
    Crash,
}

impl Op {
    /// An op from a drawn number, installs and steps the likeliest.
    pub fn decode(n: u32) -> Op {
        let (a, b) = ((n >> 8) as u8, (n >> 16) as u8);
        match n % 21 {
            0 => Op::Create(a),
            1 => Op::Delete(a),
            2 => Op::Link(a),
            3 => Op::Rotate(a),
            4..=6 => Op::Install,
            7 => Op::Login(a),
            8 | 9 => Op::Write(a, b),
            10 => Op::Read(a, b),
            11..=13 => Op::Step(a),
            14 => Op::Flush(a),
            15 => Op::StoreFault(a),
            16 => Op::CoreFault,
            17 => Op::Snapshot(a),
            18 => Op::Restore(a),
            19 => Op::Requeue,
            _ => Op::Crash,
        }
    }
}

const LOGINS: u8 = 3;
/// The stores the harness configures, by their place in
/// [`StoreName::ALL`]; avatars' section is absent.
const CONFIGURED: [usize; 3] = [0, 1, 3];
const BOUND: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Account {
    /// Which account of this login: a re-created one is another.
    inc: u32,
    fp: Option<[u8; 32]>,
}

type Accounts = BTreeMap<String, Account>;

fn key_of(login: &str, a: &Account) -> MailboxKey {
    match a.fp {
        Some(fp) => MailboxKey::Key(fp),
        None => MailboxKey::Login(login.to_string()),
    }
}

#[derive(Debug, Clone, Default)]
struct ModelState {
    /// Each row by the write that made it.
    rows: BTreeMap<u64, MailboxKey>,
    marker: i64,
    fail: u32,
    /// The names of a job between its ops.
    cut: Option<Vec<MailboxKey>>,
    broken: Vec<String>,
    /// Off while a start replays, which tells nobody: nobody is served
    /// yet.
    serving: bool,
    /// The rows jobs' ops took or moved while serving, and those their
    /// follow-ups were told.
    took: Vec<u64>,
    told: Vec<u64>,
}

/// A separate store: rows keyed by mailbox, a purge cut a row at a time.
pub struct Model {
    state: Mutex<ModelState>,
    no_marker: bool,
}

impl Model {
    fn lock(&self) -> std::sync::MutexGuard<'_, ModelState> {
        self.state.lock().unwrap()
    }

    fn write(&self, id: u64, under: &MailboxKey) -> Result<(), StoreError> {
        let mut st = self.lock();
        if st.fail > 0 {
            st.fail -= 1;
            return Err(StoreError("injected".into()));
        }
        if st.cut.as_ref().is_some_and(|names| names.contains(under)) {
            let broke = format!("a write under {under:?} went between a cut job's ops");
            st.broken.push(broke);
        }
        st.rows.insert(id, under.clone());
        Ok(())
    }

    fn read(&self, under: &MailboxKey) -> Vec<u64> {
        let st = self.lock();
        (st.rows.iter())
            .filter(|(_, k)| *k == under)
            .map(|(id, _)| *id)
            .collect()
    }

    fn rows(&self) -> BTreeMap<u64, MailboxKey> {
        self.lock().rows.clone()
    }
}

impl JobStore for Model {
    fn applied_through(&self, _: StoreName) -> Result<i64, StoreError> {
        Ok(if self.no_marker {
            0
        } else {
            self.lock().marker
        })
    }

    fn apply_job(&self, job: &Job, budget: usize) -> Result<Applied, StoreError> {
        let mut st = self.lock();
        if st.fail > 0 {
            st.fail -= 1;
            return Err(StoreError("injected".into()));
        }
        if !self.no_marker && job.id <= st.marker {
            return Ok(Applied::Skipped);
        }
        let spec = &job.spec;
        let mut moving = |from: MailboxKey, to: MailboxKey| {
            let mut moved = Vec::new();
            for (id, k) in st.rows.iter_mut().filter(|(_, k)| **k == from) {
                *k = to.clone();
                moved.push(*id);
            }
            moved
        };
        let (touched, more) = match spec.kind() {
            JobKind::Purge => {
                let of = MailboxKey::from(&spec.mailbox());
                let ids: Vec<u64> = (st.rows.iter())
                    .filter(|(_, k)| **k == of)
                    .map(|(id, _)| *id)
                    .take(budget.saturating_add(1))
                    .collect();
                let taken: Vec<u64> = ids.iter().take(budget).copied().collect();
                for id in &taken {
                    st.rows.remove(id);
                }
                (taken, ids.len() > budget)
            }
            JobKind::Claim => (
                moving(
                    MailboxKey::Login(spec.login().unwrap().into()),
                    MailboxKey::Key(spec.fp().unwrap()),
                ),
                false,
            ),
            JobKind::Rotate => (
                moving(
                    MailboxKey::Key(spec.fp().unwrap()),
                    MailboxKey::Key(spec.to_fp().unwrap()),
                ),
                false,
            ),
        };
        if st.serving {
            st.took.extend(&touched);
        }
        let told = Told {
            lines: touched,
            ..Told::default()
        };
        if more {
            st.cut = Some(spec.names());
            return Ok(Applied::More(told));
        }
        st.cut = None;
        st.marker = job.id;
        Ok(Applied::Done(told))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    Queued,
    /// Applied, at this tick of the stores' write clock.
    Kept(u64),
    Refused,
    /// Never answered, or gone with a restored store.
    Lost,
}

#[derive(Debug, Clone)]
struct Write {
    login: String,
    inc: u32,
    store: usize,
    fate: Fate,
}

/// What the writes were, shared with the ops that apply them.
#[derive(Clone, Default)]
struct Log {
    writes: Arc<Mutex<Vec<Write>>>,
    tick: Arc<AtomicU64>,
}

type Session = (String, u32);

impl Log {
    /// A live write under `key` for `session`, queued on `writer` and
    /// logged by its fate.
    fn write(
        &self,
        live: &Live<'_>,
        writer: &Writer<Model>,
        store: usize,
        session: &Session,
        key: MailboxKey,
    ) {
        let mut writes = self.writes.lock().unwrap();
        let id = writes.len();
        writes.push(Write {
            login: session.0.clone(),
            inc: session.1,
            store,
            fate: Fate::Queued,
        });
        drop(writes);
        let (log, under) = (self.clone(), key.clone());
        let op = Box::new(move |m: &Model| {
            let wrote = m.write(id as u64, &under);
            let fate = match wrote {
                Ok(()) => Fate::Kept(log.tick.fetch_add(1, Ordering::SeqCst) + 1),
                Err(_) => Fate::Refused,
            };
            log.writes.lock().unwrap()[id].fate = fate;
            wrote
        });
        if writer.write(live, vec![key], op).is_err() {
            self.writes.lock().unwrap()[id].fate = Fate::Refused;
        }
    }

    /// Whatever `under` holds in `model` is `session`'s.
    fn check_read(&self, model: &Model, under: &MailboxKey, session: &Session) -> Option<String> {
        let writes = self.writes.lock().unwrap();
        let other = (model.read(under).into_iter())
            .map(|id| &writes[id as usize])
            .find(|w| (&w.login, w.inc) != (&session.0, session.1))?;
        Some(format!(
            "a read under {under:?} by {session:?} found {other:?}"
        ))
    }
}

/// An act decided from `planner`, standing or not by `committed`: the
/// accounts after it, the jobs it names, and those `committed` says it
/// owes.
type Planned = (Accounts, Vec<JobSpec>, Vec<JobSpec>);

fn plan(
    op: Op,
    committed: &Accounts,
    planner: &Accounts,
    next_key: &mut u16,
    next_inc: &mut u32,
) -> Option<Planned> {
    let (Op::Create(i) | Op::Delete(i) | Op::Link(i) | Op::Rotate(i)) = op else {
        return None;
    };
    let login = format!("a{}", i % LOGINS);
    let now = committed.get(&login);
    let seen = planner.get(&login).or(now).and_then(|a| a.fp);
    let now_fp = now.and_then(|a| a.fp);
    let mut after = committed.clone();
    let mut fresh = || {
        *next_key += 1;
        let mut k = [0; 32];
        k[..2].copy_from_slice(&next_key.to_be_bytes());
        k
    };
    let (named, owes) = match (op, now) {
        (Op::Create(_), None) => {
            *next_inc += 1;
            let inc = *next_inc;
            after.insert(login, Account { inc, fp: None });
            (vec![], vec![])
        }
        (Op::Delete(_), Some(_)) => {
            after.remove(&login);
            let owes = |fingerprint| {
                owed(Act::Delete(&Mailbox {
                    login: login.clone(),
                    fingerprint,
                }))
            };
            (owes(seen), owes(now_fp))
        }
        (Op::Link(_), Some(a)) if a.fp.is_none() => {
            let fp = fresh();
            after.get_mut(&login).unwrap().fp = Some(fp);
            let jobs = owed(Act::Claim { login: &login, fp });
            (jobs.clone(), jobs)
        }
        (Op::Rotate(_), Some(a)) if a.fp.is_some() => {
            let to = fresh();
            after.get_mut(&login).unwrap().fp = Some(to);
            let owes = |from| {
                owed(Act::Rotate {
                    login: Some(&login),
                    from,
                    to,
                })
            };
            (owes(seen.or(now_fp).unwrap()), owes(now_fp.unwrap()))
        }
        _ => return None,
    };
    Some((after, named, owes))
}

struct World {
    ablation: Ablation,
    core: Arc<Failing>,
    committed: Accounts,
    view: Accounts,
    outbox: Arc<Outbox>,
    writers: Vec<Arc<Writer<Model>>>,
    models: Vec<Arc<Model>>,
    pending: VecDeque<(Pending, Accounts)>,
    sessions: Vec<Session>,
    log: Log,
    snapshots: Vec<Option<(ModelState, u64)>>,
    polled: Vec<i64>,
    now: Instant,
    next_inc: u32,
    next_key: u16,
    /// Reads not yet ready, each checked at the step that makes it so:
    /// what it reads then is the store after the items ahead of it.
    reads: Vec<(usize, MailboxKey, ReadTicket, Session)>,
    broken: Vec<String>,
}

/// The writers and the outbox of a start, each store brought forward
/// first; a replay that fails refuses the start, which is tried again
/// as a supervisor would, each try spending a fault.
type Started = (Arc<Outbox>, Vec<Arc<Writer<Model>>>);

fn start(
    core: &Arc<Failing>,
    models: &[Arc<Model>],
    ablation: Ablation,
) -> Result<Started, String> {
    let mut writers = Vec::new();
    for (i, name) in StoreName::ALL.into_iter().enumerate() {
        let target = CONFIGURED.contains(&i).then(|| models[i].clone());
        let mut tries = 0;
        models[i].lock().serving = false;
        loop {
            match replay(&**core, target.as_deref(), name, 1) {
                Ok(_) => break,
                Err(_) if tries < 20 => tries += 1,
                Err(e) => return Err(format!("{name:?} would not start: {e}")),
            }
        }
        let writer = Writer::new(name, target, BOUND, 1);
        models[i].lock().serving = true;
        writer.ablate(Ablated {
            unparked: ablation == Ablation::Unparked,
            behind_unblocked: ablation == Ablation::BehindUnblocked,
            reads_never_wait: ablation == Ablation::ReadsNeverWait,
        });
        writers.push(writer);
    }
    let queues = (writers.iter())
        .map(|w| w.clone() as Arc<dyn JobQueue>)
        .collect();
    Ok((Arc::new(Outbox::new(queues)), writers))
}

fn highest(core: &dyn AccountStore, store: StoreName) -> i64 {
    let rows = core.jobs(store, 0).unwrap_or_default();
    rows.last().map_or(0, |r| r.job.id)
}

impl World {
    fn new(core: Arc<dyn AccountStore>, ablation: Ablation) -> Self {
        let core = Arc::new(Failing::new(core));
        let models: Vec<_> = (0..StoreName::ALL.len())
            .map(|_| {
                Arc::new(Model {
                    state: Mutex::default(),
                    no_marker: ablation == Ablation::NoMarker,
                })
            })
            .collect();
        let (outbox, writers) = start(&core, &models, ablation).expect("a first start");
        World {
            ablation,
            polled: StoreName::ALL.iter().map(|s| highest(&*core, *s)).collect(),
            core,
            committed: Accounts::new(),
            view: Accounts::new(),
            outbox,
            writers,
            models,
            pending: VecDeque::new(),
            sessions: Vec::new(),
            log: Log::default(),
            snapshots: vec![None; StoreName::ALL.len()],
            now: Instant::now(),
            next_inc: 0,
            next_key: 0,
            reads: Vec::new(),
            broken: Vec::new(),
        }
    }

    /// Check every read that is ready now: whatever it finds under its
    /// mailbox is its session's.
    fn settle_reads(&mut self) {
        let (ready, waiting) = std::mem::take(&mut self.reads)
            .into_iter()
            .partition(|(i, _, t, _)| self.writers[*i].read_ready(t));
        self.reads = waiting;
        let ready: Vec<_> = ready;
        for (i, key, _, session) in ready {
            let found = self.log.check_read(&self.models[i], &key, &session);
            self.broken.extend(found);
        }
    }

    fn act(&mut self, op: Op) {
        let planner = match self.ablation {
            Ablation::PlannerReadsView => &self.view,
            _ => &self.committed,
        };
        let planned = plan(
            op,
            &self.committed,
            planner,
            &mut self.next_key,
            &mut self.next_inc,
        );
        let Some((after, named, owes)) = planned else {
            return;
        };
        if named != owes {
            self.broken.push(format!(
                "{op:?}'s jobs name {named:?} where its commit leaves {owes:?}"
            ));
        }
        let tx = StoreTx {
            expect: Vec::new(),
            parts: named.into_iter().map(TxPart::Job).collect(),
        };
        if let Ok(p) = self.outbox.commit(&*self.core, &tx) {
            self.committed = after.clone();
            self.pending.push_back((p, after));
        }
    }

    fn install(&mut self) {
        let next = match self.ablation {
            Ablation::OutOfOrderInstalls => self.pending.pop_back(),
            _ => self.pending.pop_front(),
        };
        let Some((p, after)) = next else { return };
        match self.ablation {
            Ablation::OutOfOrderInstalls => p.install_out_of_turn(|_| {}),
            Ablation::PolledJobs => p.install_without_jobs(|_| {}),
            _ => p.install(|_| {}),
        }
        self.view = after;
    }

    /// Session `s`, while it stays: a delete ends a login's sessions.
    fn session(&self, s: u8) -> Option<Session> {
        let s = (self.sessions).get(s as usize % self.sessions.len().max(1))?;
        (self.view.get(&s.0).map(|a| a.inc) == Some(s.1)).then(|| s.clone())
    }

    fn poll(&mut self, i: usize) {
        if self.ablation != Ablation::PolledJobs {
            return;
        }
        let found = (self.core.jobs(StoreName::ALL[i], self.polled[i])).unwrap_or_default();
        for row in found {
            self.polled[i] = row.job.id;
            if !row.done {
                self.writers[i].push_job(row.job);
            }
        }
    }

    fn crash(&mut self, restore: Option<usize>) {
        for (p, _) in self.pending.drain(..) {
            p.crash();
        }
        let mut writes = self.log.writes.lock().unwrap();
        for w in writes.iter_mut().filter(|w| w.fate == Fate::Queued) {
            w.fate = Fate::Lost;
        }
        if let Some(i) = restore {
            if let Some((snap, at)) = self.snapshots[i].clone() {
                // The rows and the marker go back; what was seen broken,
                // and what was taken and told, stays.
                let mut model = self.models[i].lock();
                let (broken, took, told) = (
                    std::mem::take(&mut model.broken),
                    std::mem::take(&mut model.took),
                    std::mem::take(&mut model.told),
                );
                *model = ModelState {
                    broken,
                    took,
                    told,
                    ..snap
                };
                drop(model);
                let lost = |w: &Write| w.store == i && matches!(w.fate, Fate::Kept(t) if t > at);
                for w in writes.iter_mut().filter(|w| lost(w)) {
                    w.fate = Fate::Lost;
                }
            }
        }
        drop(writes);
        self.sessions.clear();
        self.reads.clear();
        self.view = self.committed.clone();
        match start(&self.core, &self.models, self.ablation) {
            Ok((outbox, writers)) => (self.outbox, self.writers) = (outbox, writers),
            Err(e) => self.broken.push(e),
        }
        let core = &*self.core;
        self.polled = StoreName::ALL.iter().map(|s| highest(core, *s)).collect();
    }

    fn apply(&mut self, op: Op) {
        let configured = |k: u8| CONFIGURED[k as usize % CONFIGURED.len()];
        let any = |k: u8| k as usize % StoreName::ALL.len();
        match op {
            Op::Create(_) | Op::Delete(_) | Op::Link(_) | Op::Rotate(_) => self.act(op),
            Op::Install => self.install(),
            Op::Login(i) => {
                let login = format!("a{}", i % LOGINS);
                if let Some(a) = self.view.get(&login) {
                    self.sessions.push((login, a.inc));
                }
            }
            Op::Write(s, k) => {
                let Ok(live) = self.outbox.live() else {
                    return;
                };
                let Some(session) = self.session(s) else {
                    return;
                };
                let key = key_of(&session.0, &self.view[&session.0]);
                let i = configured(k);
                self.log.write(&live, &self.writers[i], i, &session, key);
            }
            Op::Read(s, k) => {
                let Ok(live) = self.outbox.live() else {
                    return;
                };
                let Some(session) = self.session(s) else {
                    return;
                };
                let key = key_of(&session.0, &self.view[&session.0]);
                let i = configured(k);
                let Ok(ticket) = self.writers[i].read_after(&live, &key) else {
                    return;
                };
                drop(live);
                self.reads.push((i, key, ticket, session));
                self.settle_reads();
            }
            Op::Step(k) => {
                self.poll(any(k));
                self.now += Duration::from_secs(1);
                let stepped = self.writers[any(k)].step_and_settle(&*self.core, self.now);
                self.tell(any(k), stepped);
                self.settle_reads();
            }
            Op::Flush(k) => {
                let _ = self.writers[any(k)].flush_done(&*self.core);
            }
            Op::Requeue => {
                let _ = self.outbox.requeue(&*self.core);
            }
            Op::StoreFault(k) => self.models[configured(k)].lock().fail += 2,
            Op::CoreFault => {
                self.core.fail.fetch_add(1, Ordering::SeqCst);
            }
            Op::Snapshot(k) => {
                let i = configured(k);
                let mut snap = self.models[i].lock().clone();
                snap.fail = 0;
                self.snapshots[i] = Some((snap, self.log.tick.load(Ordering::SeqCst)));
            }
            Op::Restore(k) => self.crash(Some(configured(k))),
            Op::Crash => self.crash(None),
        }
    }

    /// A step's follow-up: the rows its op touched told.
    fn tell(&self, i: usize, stepped: Stepped) {
        if let Stepped::Job(_, Applied::More(t) | Applied::Done(t)) = stepped {
            self.models[i].lock().told.extend(t.lines);
        }
    }

    /// Everything installed, applied and recorded, nothing failing.
    fn quiesce(&mut self) {
        self.core.fail.store(0, Ordering::SeqCst);
        self.models.iter().for_each(|m| m.lock().fail = 0);
        let late = self.now + Duration::from_secs(86_400);
        let mut steps = 0;
        for _ in 0..1000 {
            let mut busy = !self.pending.is_empty();
            while !self.pending.is_empty() {
                self.install();
            }
            for i in 0..self.writers.len() {
                self.poll(i);
                loop {
                    let stepped = self.writers[i].step_and_settle(&*self.core, late);
                    steps += 1;
                    if steps > 100_000 {
                        let store = StoreName::ALL[i];
                        let broke = format!("never quiet: {store:?} last stepped {stepped:?}");
                        self.broken.push(broke);
                        return;
                    }
                    if matches!(stepped, Stepped::Idle(_)) {
                        break;
                    }
                    self.tell(i, stepped);
                    self.settle_reads();
                    busy = true;
                }
                busy |= (self.writers[i].flush_done(&*self.core)).is_ok_and(|n| n > 0);
            }
            if !busy {
                return;
            }
        }
        self.broken.push("never quiet".into());
    }

    fn finish(mut self) -> Result<(), String> {
        self.quiesce();
        self.settle_reads();
        for (i, key, _, session) in &self.reads {
            let store = StoreName::ALL[*i];
            let broke = format!("{session:?}'s read under {key:?} in {store:?} never ready");
            self.broken.push(broke);
        }
        let mut broken = std::mem::take(&mut self.broken);
        broken.extend(converged(
            &*self.core,
            &self.committed,
            &self.models,
            &self.log,
        ));
        match broken.is_empty() {
            true => Ok(()),
            false => Err(broken.join("\n")),
        }
    }
}

/// Invariants 6 and 11 over a quiet run.
fn converged(
    core: &dyn AccountStore,
    committed: &Accounts,
    models: &[Arc<Model>],
    log: &Log,
) -> Vec<String> {
    let mut broken = Vec::new();
    let writes = log.writes.lock().unwrap().clone();
    let live = |w: &Write| committed.get(&w.login).filter(|a| a.inc == w.inc);
    for (i, store) in StoreName::ALL.into_iter().enumerate() {
        let jobs = core.jobs(store, 0).unwrap();
        if let Some(r) = jobs.iter().find(|r| !r.done) {
            broken.push(format!("{store:?} job {} left pending", r.job.id));
        }
        if !CONFIGURED.contains(&i) {
            continue;
        }
        let model = &models[i];
        let last = jobs.last().map_or(0, |r| r.job.id);
        if model.lock().marker != last {
            broken.push(format!("{store:?}'s marker is not at its last job {last}"));
        }
        broken.extend(model.lock().broken.iter().cloned());
        let (mut took, mut told) = {
            let st = model.lock();
            (st.took.clone(), st.told.clone())
        };
        took.sort_unstable();
        told.sort_unstable();
        if took != told {
            broken.push(format!(
                "{store:?}'s jobs took or moved {took:?} and told {told:?}"
            ));
        }
        let rows = model.rows();
        for (id, under) in &rows {
            let w = &writes[*id as usize];
            match live(w) {
                None => broken.push(format!("{store:?} holds {w:?}, of a deleted account")),
                Some(a) if key_of(&w.login, a) != *under => {
                    broken.push(format!("{store:?} holds {w:?} stranded under {under:?}"))
                }
                Some(_) => {}
            }
        }
        for (id, w) in writes.iter().enumerate().filter(|(_, w)| w.store == i) {
            let kept = matches!(w.fate, Fate::Kept(_));
            if kept && live(w).is_some() && !rows.contains_key(&(id as u64)) {
                broken.push(format!("{store:?} lost {w:?}, answered as kept"));
            }
        }
        for r in &jobs {
            let again = model.apply_job(&r.job, usize::MAX);
            if again.ok() != Some(Applied::Skipped) || model.rows() != rows {
                broken.push(format!(
                    "{store:?}'s job {} applied again changed it",
                    r.job.id
                ));
                break;
            }
        }
    }
    broken
}

/// Run `ops` on a core from `new_core`, then quiesce and check,
/// answering every violation found.
pub fn run(
    new_core: &dyn Fn() -> Arc<dyn AccountStore>,
    ops: &[Op],
    ablation: Ablation,
) -> Result<(), String> {
    let mut w = World::new(new_core(), ablation);
    for &op in ops {
        w.apply(op);
    }
    w.finish()
}

/// [`run`] over drawn numbers, with nothing turned off.
pub fn run_drawn(new_core: &dyn Fn() -> Arc<dyn AccountStore>, steps: &[u32]) {
    let ops: Vec<Op> = steps.iter().map(|&n| Op::decode(n)).collect();
    if let Err(e) = run(new_core, &ops, Ablation::None) {
        panic!("{ops:?}:\n{e}");
    }
}

/// A run pinned for what it shows: with `caught`, that the ablation's
/// check catches it, saying so; without, that it holds.
pub struct Scenario {
    pub name: &'static str,
    pub ops: Vec<Op>,
    pub caught: Option<(Ablation, &'static str)>,
}

pub fn scenarios() -> Vec<Scenario> {
    use Op::*;
    // An account whose session has written `n` rows to the history store.
    let wrote = |n: usize, more: &[Op]| {
        let mut ops = vec![Create(0), Install, Login(0)];
        ops.extend(std::iter::repeat_n([Write(0, 0), Step(0)], n).flatten());
        ops.extend_from_slice(more);
        ops
    };
    let recreated = [Create(0), Install, Login(0), Write(1, 0)];
    let scenario = |name, ops, caught| Scenario { name, ops, caught };
    vec![
        scenario(
            "a link overtaken by the delete after it",
            wrote(1, &[Link(0), Delete(0), Install, Install]),
            Some((Ablation::OutOfOrderInstalls, "of a deleted account")),
        ),
        scenario(
            "a re-created login's write queued before the old purge",
            wrote(
                1,
                &[&[Delete(0), Install][..], &recreated, &[Step(0)]].concat(),
            ),
            Some((Ablation::PolledJobs, "answered as kept")),
        ),
        scenario(
            "a purge replayed over a re-created login's rows",
            wrote(
                1,
                &[
                    &[Delete(0), Install, Step(0), Flush(0)][..],
                    &recreated,
                    &[Step(0), Crash],
                ]
                .concat(),
            ),
            Some((Ablation::NoMarker, "answered as kept")),
        ),
        scenario(
            "a re-created login's write between a cut purge's ops, then a restore",
            wrote(
                2,
                &[
                    &[Snapshot(0), Delete(0), Install][..],
                    &recreated,
                    &[Step(0); 4],
                    &[Restore(0)],
                ]
                .concat(),
            ),
            Some((Ablation::Unparked, "between a cut job's ops")),
        ),
        scenario(
            "a delete planned before the link ahead of it installed",
            wrote(1, &[Link(0), Delete(0), Install, Install]),
            Some((Ablation::PlannerReadsView, "where its commit leaves")),
        ),
        scenario(
            "a write behind a purge that waits on a cut one, under its mailbox",
            vec![
                Create(0),
                Install,
                Create(1),
                Install,
                Login(0),
                Login(1),
                Write(0, 0),
                Write(1, 0),
                Write(1, 0),
                Step(0),
                Step(0),
                Step(0),
                Delete(1),
                Install,
                Delete(0),
                Install,
                Create(0),
                Install,
                Login(0),
                Write(2, 0),
                Step(0),
                Step(0),
            ],
            Some((Ablation::BehindUnblocked, "answered as kept")),
        ),
        scenario(
            "a re-created login's read before the old purge is applied",
            wrote(
                1,
                &[
                    &[Delete(0), Install][..],
                    &recreated[..3],
                    &[Read(1, 0), Step(0)],
                ]
                .concat(),
            ),
            Some((Ablation::ReadsNeverWait, "found")),
        ),
        scenario(
            "a store restored from before a delete, replayed",
            wrote(
                1,
                &[
                    &[Snapshot(0), Delete(0), Install, Step(0), Flush(0)][..],
                    &recreated,
                    &[Step(0), Restore(0)],
                ]
                .concat(),
            ),
            None,
        ),
        scenario(
            "a failing purge, its replay failing, and a JobDone failing",
            wrote(
                2,
                &[
                    Delete(0),
                    Install,
                    StoreFault(0),
                    Step(0),
                    Crash,
                    Create(1),
                    Install,
                    Login(1),
                    Write(0, 0),
                    Step(0),
                    CoreFault,
                    Flush(0),
                    Flush(0),
                ],
            ),
            None,
        ),
        scenario(
            "a crash between a job and its JobDone",
            wrote(
                1,
                &[
                    Link(0),
                    Install,
                    Step(0),
                    Step(1),
                    Crash,
                    Login(0),
                    Write(0, 0),
                    Read(0, 0),
                ],
            ),
            None,
        ),
        scenario(
            "a read waits behind a rotation and a doomed session writes nothing",
            wrote(
                1,
                &[
                    Link(0),
                    Install,
                    Rotate(0),
                    Install,
                    Read(0, 0),
                    Step(0),
                    Step(0),
                    Read(0, 0),
                    Delete(0),
                    Install,
                    Write(0, 0),
                ],
            ),
            None,
        ),
    ]
}

/// Every scenario as pinned, on cores from `new_core`: each holds with
/// nothing turned off, and each ablation's is caught by its check.
pub fn check_scenarios(new_core: &dyn Fn() -> Arc<dyn AccountStore>) {
    for s in scenarios() {
        if let Err(e) = run(new_core, &s.ops, Ablation::None) {
            panic!("{}: {e}", s.name);
        }
        if let Some((ablation, says)) = s.caught {
            match run(new_core, &s.ops, ablation) {
                Ok(()) => panic!("{}: {ablation:?} went uncaught", s.name),
                Err(e) => assert!(e.contains(says), "{}: {ablation:?} caught as {e}", s.name),
            }
        }
    }
}

/// A small xorshift, so a threaded run is drawn from its seed.
struct Draw(u64);

impl Draw {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
}

/// Acts on two threads, a session on a third and every writer on its
/// own, installs racing each other to the sequence; then quiesced and
/// checked as [`run`] checks.
pub fn run_threaded(new_core: &dyn Fn() -> Arc<dyn AccountStore>, seed: u64) -> Result<(), String> {
    let mut w = World::new(new_core(), Ablation::None);
    let committed = Mutex::new(Accounts::new());
    let view = Mutex::new(Accounts::new());
    let keys = Mutex::new((0u16, 0u32));
    let broken = Mutex::new(Vec::new());
    let running: Vec<_> = (w.writers.iter().zip(&w.models))
        .map(|(wr, model)| {
            let model = model.clone();
            wr.clone().spawn(w.core.clone(), move |t| {
                model.lock().told.extend(t.lines);
            })
        })
        .collect();
    std::thread::scope(|scope| {
        let (core, outbox, log) = (&w.core, &w.outbox, &w.log);
        let (writers, models) = (&w.writers, &w.models);
        let (committed, view, keys, broken) = (&committed, &view, &keys, &broken);
        for t in 0..2u64 {
            scope.spawn(move || {
                let mut draw = Draw(seed * 4 + t + 1);
                for _ in 0..60 {
                    let n = draw.next();
                    let a = (n >> 8) as u8;
                    let op =
                        [Op::Create(a), Op::Delete(a), Op::Link(a), Op::Rotate(a)][n as usize % 4];
                    // Decided and committed under one lock, as an act
                    // under `account_writes`; installed after it, so
                    // installs race to the sequence.
                    let (p, after) = {
                        let mut now = committed.lock().unwrap();
                        let mut k = keys.lock().unwrap();
                        let (next_key, next_inc) = &mut *k;
                        let Some((after, named, _)) = plan(op, &now, &now, next_key, next_inc)
                        else {
                            continue;
                        };
                        let tx = StoreTx {
                            expect: Vec::new(),
                            parts: named.into_iter().map(TxPart::Job).collect(),
                        };
                        let p = outbox.commit(&**core, &tx).expect("nothing fails here");
                        *now = after.clone();
                        (p, after)
                    };
                    p.install(|_| *view.lock().unwrap() = after);
                }
            });
        }
        scope.spawn(move || {
            let mut draw = Draw(seed * 4 + 3);
            let mut sessions: Vec<Session> = Vec::new();
            for _ in 0..400 {
                let n = draw.next();
                let i = CONFIGURED[n as usize % CONFIGURED.len()];
                let Ok(live) = outbox.live() else {
                    continue;
                };
                let v = view.lock().unwrap();
                if (n >> 4) % 4 == 0 {
                    let login = format!("a{}", (n >> 8) % LOGINS as u32);
                    if let Some(a) = v.get(&login) {
                        sessions.push((login, a.inc));
                    }
                    continue;
                }
                let at = (n >> 12) as usize % sessions.len().max(1);
                let Some(s) = sessions.get(at).cloned() else {
                    continue;
                };
                let Some(a) = v.get(&s.0).filter(|a| a.inc == s.1) else {
                    continue;
                };
                let key = key_of(&s.0, a);
                drop(v);
                if (n >> 4) % 4 == 1 {
                    let ticket = writers[i].read_after(&live, &key);
                    drop(live);
                    if ticket
                        .and_then(|t| writers[i].wait_read(&t, Duration::from_secs(5)))
                        .is_ok()
                    {
                        let found = log.check_read(&models[i], &key, &s);
                        broken.lock().unwrap().extend(found);
                    }
                } else {
                    log.write(&live, &writers[i], i, &s, key);
                }
            }
        });
    });
    drop(running);
    w.committed = committed.into_inner().unwrap();
    w.broken.extend(broken.into_inner().unwrap());
    w.finish()
}
