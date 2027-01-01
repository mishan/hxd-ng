//! A separate store's writer (§4.4, rule 2): the one holder of its write
//! connection, applying one queue of live writes and owed jobs in order,
//! so the store's history is the order the acts and writes happened in.
//!
//! A job that fails, or is cut into ops, stays at the head as the
//! *current* job: what is queued under a mailbox it names waits behind
//! it, every other live write goes ahead, and the jobs behind it wait,
//! since a store's marker moves through its jobs in id order.

use std::collections::{BTreeSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::{Applied, Job, JobKind, JobStore, Live, MailboxKey, StoreName, Told};
use crate::account_store::{AccountStore, StoreTx, TxPart};
use crate::inbox::StoreError;

/// A live write: run on the writer's thread against the store, its
/// result the caller's answer.
pub type LiveOp<S> = Box<dyn FnOnce(&S) -> Result<(), StoreError> + Send>;

/// A live write's answer, sent once it is applied: an op that panicked
/// is answered with an error. Waited on holding nothing ranked.
pub struct Answer {
    ticket: u64,
    done: Receiver<Result<(), StoreError>>,
}

impl Answer {
    #[track_caller]
    pub fn recv(&self) -> Result<Result<(), StoreError>, std::sync::mpsc::RecvError> {
        crate::instrument::waits("a writer's answer", crate::instrument::WRITER_WAITS);
        self.done.recv()
    }

    #[track_caller]
    pub fn recv_timeout(
        &self,
        within: Duration,
    ) -> Result<Result<(), StoreError>, std::sync::mpsc::RecvTimeoutError> {
        crate::instrument::waits("a writer's answer", crate::instrument::WRITER_WAITS);
        self.done.recv_timeout(within)
    }
}

/// Why a live write or a read was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Past the queue's bound, behind a job that has failed, or past its
    /// wait.
    Busy,
    /// The store's section is absent.
    NotConfigured,
}

/// What a writer's step did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stepped {
    /// Nothing to do before `Some` time, or before something is queued.
    Idle(Option<Instant>),
    Live,
    Job(i64, Applied),
    Failed(i64),
}

/// Where an install hands a store its jobs.
pub trait JobQueue: Send + Sync {
    fn store(&self) -> StoreName;
    /// Queued whatever the bound: an act already committed cannot be
    /// refused.
    fn push_job(&self, job: Job);
    /// Whether job `id` is queued, being applied, or applied and not yet
    /// recorded done: what a job found pending is not queued again for.
    fn holds(&self, id: i64) -> bool;
}

/// A read's place in the queue: it waits for the items before it that
/// name its mailbox.
#[derive(Debug, Clone)]
pub struct ReadTicket {
    of: MailboxKey,
    before: u64,
}

enum Work<S: ?Sized> {
    Job(Job),
    Live(Vec<MailboxKey>, LiveOp<S>, Sender<Result<(), StoreError>>),
}

struct Item<S: ?Sized> {
    ticket: u64,
    work: Work<S>,
}

impl<S: ?Sized> Item<S> {
    fn names(&self) -> Vec<MailboxKey> {
        match &self.work {
            Work::Job(job) => job.spec.names(),
            Work::Live(names, ..) => names.clone(),
        }
    }
}

struct Current {
    ticket: u64,
    job: Job,
    names: Vec<MailboxKey>,
    attempts: u32,
    retry_at: Option<Instant>,
}

struct State<S: ?Sized> {
    queue: VecDeque<Item<S>>,
    current: Option<Current>,
    /// A live write taken off the queue and being applied.
    running: Option<(u64, Vec<MailboxKey>)>,
    /// Applied, by the marker; not yet recorded done in the core.
    done: Vec<i64>,
    /// After a failed settlement, when a busy writer tries again.
    settle_at: Option<Instant>,
    next_ticket: u64,
    live: usize,
    /// Whether the last step took a live write, so a cut job and the
    /// live writes beside it take turns.
    live_turn: bool,
    /// Bumped at every push, for the thread's wait.
    pushed: u64,
    #[cfg(any(test, feature = "test-support"))]
    ablated: Ablated,
}

/// Pieces of the writer a harness scenario turns off, to show its check
/// catches each.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct Ablated {
    /// A cut or failing job lets live writes under its own mailboxes
    /// through.
    pub unparked: bool,
    /// What waits behind the current job holds nothing behind it.
    pub behind_unblocked: bool,
    /// A read never waits for what is queued under its mailbox.
    pub reads_never_wait: bool,
}

pub struct Writer<S: ?Sized> {
    name: StoreName,
    target: Option<Arc<S>>,
    bound: usize,
    budget: usize,
    state: Mutex<State<S>>,
    changed: Condvar,
    /// Held by a step through the op it applies outside `state`, so two
    /// callers stepping one writer never apply at once.
    stepping: Mutex<()>,
}

/// How many applied jobs a busy writer records done at a time.
pub(crate) const FLUSH_BATCH: usize = 64;

const BACKOFF_FIRST: Duration = Duration::from_secs(1);
const BACKOFF_MOST: Duration = Duration::from_secs(60);

impl<S: JobStore + ?Sized> Writer<S> {
    /// The writer of `name`, its store brought forward by [`replay`]
    /// first, at the start: `None` for a store whose section is absent,
    /// whose jobs are marked done as they come. `bound` live writes may
    /// wait; a cut job's ops take `budget` rows.
    pub fn new(name: StoreName, target: Option<Arc<S>>, bound: usize, budget: usize) -> Arc<Self> {
        Arc::new(Writer {
            name,
            target,
            bound,
            budget,
            state: Mutex::new(State {
                queue: VecDeque::new(),
                current: None,
                running: None,
                done: Vec::new(),
                settle_at: None,
                next_ticket: 1,
                live: 0,
                live_turn: false,
                pushed: 0,
                #[cfg(any(test, feature = "test-support"))]
                ablated: Ablated::default(),
            }),
            changed: Condvar::new(),
            stepping: Mutex::new(()),
        })
    }
}

impl<S: ?Sized> Writer<S> {
    fn lock(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push(&self, st: &mut State<S>, work: Work<S>) -> u64 {
        let ticket = st.next_ticket;
        st.next_ticket += 1;
        st.pushed += 1;
        st.queue.push_back(Item { ticket, work });
        self.changed.notify_all();
        ticket
    }

    /// Whether what is queued now under `names` would wait on a job that
    /// has failed: one it names, or one behind it, which the marker's order
    /// holds back too. Nobody is made to wait on a store that is down.
    fn behind_failed(st: &State<S>, names: &[MailboxKey]) -> bool {
        let named = |of: &[MailboxKey]| of.iter().any(|n| names.contains(n));
        st.current.as_ref().is_some_and(|c| {
            let queued = |i: &Item<S>| matches!(i.work, Work::Job(_)) && named(&i.names());
            c.attempts > 0 && (named(&c.names) || st.queue.iter().any(queued))
        })
    }

    /// Queue a live write under `names`, the mailboxes it resolved from
    /// the view under `live`, so it is ordered against every install.
    pub fn write(
        &self,
        _live: &Live<'_>,
        names: Vec<MailboxKey>,
        op: LiveOp<S>,
    ) -> Result<Answer, Refused> {
        if self.target.is_none() {
            return Err(Refused::NotConfigured);
        }
        let mut st = self.lock();
        if st.live >= self.bound || Self::behind_failed(&st, &names) {
            return Err(Refused::Busy);
        }
        st.live += 1;
        let (tx, rx) = channel();
        let ticket = self.push(&mut st, Work::Live(names, op, tx));
        Ok(Answer { ticket, done: rx })
    }

    /// What a live write came to. One not begun `within` that is taken off
    /// the queue and refused, so it is never applied once its caller was
    /// told it was not; one begun is waited out.
    #[track_caller]
    pub fn finish(
        &self,
        answer: Answer,
        within: Duration,
    ) -> Result<Result<(), StoreError>, Refused> {
        if let Ok(done) = answer.recv_timeout(within) {
            return Ok(done);
        }
        let mut st = self.lock();
        if let Some(i) = st.queue.iter().position(|i| i.ticket == answer.ticket) {
            st.queue.remove(i);
            st.live -= 1;
            self.changed.notify_all();
            return Err(Refused::Busy);
        }
        drop(st);
        let lost = |_| Err(StoreError("a write lost its writer".into()));
        Ok(answer.recv().unwrap_or_else(lost))
    }

    /// A read under `of`'s place behind what is queued now.
    pub fn read_after(&self, _live: &Live<'_>, of: &MailboxKey) -> Result<ReadTicket, Refused> {
        let st = self.lock();
        if Self::behind_failed(&st, std::slice::from_ref(of)) {
            return Err(Refused::Busy);
        }
        Ok(ReadTicket {
            of: of.clone(),
            before: st.next_ticket,
        })
    }

    fn waits(st: &State<S>, t: &ReadTicket) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if st.ablated.reads_never_wait {
            return false;
        }
        let names = |ticket: u64, names: &[MailboxKey]| ticket < t.before && names.contains(&t.of);
        st.queue.iter().any(|i| names(i.ticket, &i.names()))
            || st
                .current
                .as_ref()
                .is_some_and(|c| names(c.ticket, &c.names))
            || st.running.as_ref().is_some_and(|(n, r)| names(*n, r))
    }

    /// Whether nothing queued before the read names its mailbox.
    pub fn read_ready(&self, t: &ReadTicket) -> bool {
        !Self::waits(&self.lock(), t)
    }

    /// Wait until the read is ready, or answer busy past `within`.
    #[track_caller]
    pub fn wait_read(&self, t: &ReadTicket, within: Duration) -> Result<(), Refused> {
        crate::instrument::waits("a read's place", crate::instrument::WRITER_WAITS);
        let deadline = Instant::now() + within;
        let mut st = self.lock();
        while Self::waits(&st, t) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Refused::Busy);
            }
            st = self
                .changed
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        Ok(())
    }

    /// Whether a queued or current job names `of`: a read by something
    /// other than a mailbox drops the rows it would attribute to one.
    pub fn job_names(&self, of: &MailboxKey) -> bool {
        let st = self.lock();
        st.current.as_ref().is_some_and(|c| c.names.contains(of))
            || (st.queue.iter())
                .any(|i| matches!(&i.work, Work::Job(j) if j.spec.names().contains(of)))
    }

    /// Every mailbox a queued or current job names ([`Self::job_names`]).
    pub(crate) fn names_of_jobs(&self) -> BTreeSet<MailboxKey> {
        let st = self.lock();
        let queued = st.queue.iter().filter_map(|i| match &i.work {
            Work::Job(j) => Some(j.spec.names()),
            Work::Live(..) => None,
        });
        let current = st.current.iter().map(|c| c.names.clone());
        queued.chain(current).flatten().collect()
    }

    /// Every mailbox a purge still to be applied takes the rows of.
    pub(crate) fn names_of_purges(&self) -> BTreeSet<MailboxKey> {
        let st = self.lock();
        let queued = st.queue.iter().filter_map(|i| match &i.work {
            Work::Job(j) => Some(j),
            Work::Live(..) => None,
        });
        (st.current.iter().map(|c| &c.job).chain(queued))
            .filter(|j| j.spec.kind() == JobKind::Purge)
            .flat_map(|j| j.spec.names())
            .collect()
    }

    /// The job the next step that applies a job applies.
    pub fn next_job(&self) -> Option<i64> {
        let st = self.lock();
        let queued = st.queue.iter().find_map(|i| match &i.work {
            Work::Job(j) => Some(j.id),
            Work::Live(..) => None,
        });
        st.current.as_ref().map(|c| c.job.id).or(queued)
    }

    /// Whether an act under `names` waits on a job that has failed
    /// ([`Self::behind_failed`]).
    pub(crate) fn holds_back(&self, names: &[MailboxKey]) -> bool {
        Self::behind_failed(&self.lock(), names)
    }

    /// The first live write that may go ahead of the current job: none
    /// under a mailbox it names, or that a job or a waiting write before
    /// it names, so each mailbox's items keep their order.
    fn runnable(st: &State<S>, current: &Current) -> Option<usize> {
        let mut blocked: BTreeSet<MailboxKey> = BTreeSet::new();
        #[cfg(any(test, feature = "test-support"))]
        let (park, behind) = (!st.ablated.unparked, !st.ablated.behind_unblocked);
        #[cfg(not(any(test, feature = "test-support")))]
        let (park, behind) = (true, true);
        if park {
            blocked.extend(current.names.iter().cloned());
        }
        for (i, item) in st.queue.iter().enumerate() {
            let names = item.names();
            let live = matches!(item.work, Work::Live(..));
            if live && !names.iter().any(|n| blocked.contains(n)) {
                return Some(i);
            }
            if behind {
                blocked.extend(names);
            }
        }
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn live_waiting(&self) -> usize {
        self.lock().live
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn ablate(&self, ablated: Ablated) {
        self.lock().ablated = ablated;
    }
}

impl<S: JobStore + ?Sized> Writer<S> {
    /// Apply one item, or one op of the current job, as of `now`.
    pub fn step(&self, now: Instant) -> Stepped {
        let _claim = self.stepping.lock().unwrap_or_else(|e| e.into_inner());
        let mut st = self.lock();
        let live_at = match &st.current {
            Some(cur) => {
                let ready = cur.retry_at.is_none_or(|t| t <= now);
                match (ready, Self::runnable(&st, cur)) {
                    (true, Some(i)) if !st.live_turn => Some(i),
                    (true, _) => None,
                    (false, Some(i)) => Some(i),
                    (false, None) => return Stepped::Idle(cur.retry_at),
                }
            }
            None => match st.queue.front() {
                None => return Stepped::Idle(None),
                Some(Item {
                    work: Work::Live(..),
                    ..
                }) => Some(0),
                Some(_) => {
                    let Some(Item {
                        ticket,
                        work: Work::Job(job),
                    }) = st.queue.pop_front()
                    else {
                        unreachable!("the front is a job")
                    };
                    let Some(_) = &self.target else {
                        st.done.push(job.id);
                        self.changed.notify_all();
                        return Stepped::Job(job.id, Applied::Done(Told::default()));
                    };
                    st.current = Some(Current {
                        ticket,
                        names: job.spec.names(),
                        job,
                        attempts: 0,
                        retry_at: None,
                    });
                    None
                }
            },
        };
        st.live_turn = live_at.is_some();
        let target = self
            .target
            .as_ref()
            .expect("only a configured store queues work");
        if let Some(i) = live_at {
            let item = st.queue.remove(i).expect("a runnable index");
            let Work::Live(names, op, answer) = item.work else {
                unreachable!("only a live write is runnable")
            };
            st.live -= 1;
            st.running = Some((item.ticket, names));
            drop(st);
            let done = self.unwound("a live write", || op(target));
            let _ = answer.send(done);
            self.lock().running = None;
            self.changed.notify_all();
            return Stepped::Live;
        }
        let job = st.current.as_ref().expect("a current job").job.clone();
        drop(st);
        let applied = self.unwound("a job", || target.apply_job(&job, self.budget));
        let mut st = self.lock();
        let cur = st.current.as_mut().expect("only this step clears it");
        let stepped = match applied {
            Ok(Applied::More(told)) => {
                cur.attempts = 0;
                cur.retry_at = None;
                Stepped::Job(job.id, Applied::More(told))
            }
            Ok(a) => {
                st.current = None;
                st.done.push(job.id);
                Stepped::Job(job.id, a)
            }
            Err(e) => {
                cur.attempts += 1;
                let wait = BACKOFF_FIRST.saturating_mul(1 << cur.attempts.min(6).saturating_sub(1));
                cur.retry_at = Some(now + wait.min(BACKOFF_MOST));
                tracing::warn!(
                    store = self.name.as_str(),
                    job = job.id,
                    "a job failed: {e}"
                );
                Stepped::Failed(job.id)
            }
        };
        self.changed.notify_all();
        stepped
    }

    /// `f`, a panic in it caught and answered as an error, so the
    /// writer's thread lives on: a job that panics is retried as one
    /// that failed.
    fn unwound<T>(
        &self,
        what: &str,
        f: impl FnOnce() -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
            tracing::error!(store = self.name.as_str(), "{what} panicked");
            Err(StoreError(format!("{what} panicked")))
        })
    }

    /// [`Self::step`], recording what it applied done once a batch of it
    /// waits, so a writer that never runs out of work never stops
    /// recording.
    pub(crate) fn step_and_settle(&self, core: &dyn AccountStore, now: Instant) -> Stepped {
        let stepped = self.step(now);
        self.settle(core, now, FLUSH_BATCH);
        stepped
    }

    /// Record what it applied done once `at_least` of it waits, answering
    /// whether nothing is left failed. After a failure the ids are kept
    /// and the writer waits before trying again, rather than copying the
    /// whole of them at every step or every return to idle.
    pub(crate) fn settle(&self, core: &dyn AccountStore, now: Instant, at_least: usize) -> bool {
        let (due, waiting) = {
            let st = self.lock();
            let due = st.done.len() >= at_least.max(1);
            (due && st.settle_at.is_none_or(|t| t <= now), due)
        };
        if !due {
            return !waiting;
        }
        let failed = self.flush_done(core).is_err();
        self.lock().settle_at = failed.then(|| now + BACKOFF_FIRST);
        !failed
    }

    /// Record in the core every job applied since the last flush,
    /// answering how many. On failure they are kept for the next: the
    /// store's marker already says they are applied.
    pub fn flush_done(&self, core: &dyn AccountStore) -> Result<usize, StoreError> {
        let done = std::mem::take(&mut self.lock().done);
        if done.is_empty() {
            return Ok(0);
        }
        let n = done.len();
        let tx = StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Settle(done.clone())],
        };
        if let Err(e) = core.commit(&tx) {
            let mut st = self.lock();
            let later = std::mem::replace(&mut st.done, done);
            st.done.extend(later);
            return Err(e);
        }
        Ok(n)
    }

    /// The writer's thread, stepping as work comes, `told` each op that
    /// committed, and flushing what it applied whenever it runs out,
    /// until the handle is dropped.
    pub fn spawn(
        self: Arc<Self>,
        core: Arc<dyn AccountStore>,
        told: impl Fn(Told) + Send + 'static,
    ) -> Running
    where
        S: 'static,
    {
        let stop = Arc::new(AtomicBool::new(false));
        let (writer, stopping) = (self.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let pushed = writer.lock().pushed;
                let wake = match writer.step_and_settle(&*core, Instant::now()) {
                    Stepped::Idle(wake) => wake,
                    Stepped::Job(_, Applied::More(t) | Applied::Done(t)) => {
                        told(t);
                        continue;
                    }
                    _ => continue,
                };
                let flushed = writer.settle(&*core, Instant::now(), 1);
                let most = if flushed { BACKOFF_MOST } else { BACKOFF_FIRST };
                let wait = wake.map_or(most, |t| t.saturating_duration_since(Instant::now()));
                let st = writer.lock();
                if st.pushed == pushed && !stopping.load(Ordering::SeqCst) {
                    drop(writer.changed.wait_timeout(st, wait.min(most)));
                }
            }
        });
        Running {
            stop,
            writer: self,
            thread: Some(thread),
        }
    }
}

impl<S: Send + Sync + ?Sized> JobQueue for Writer<S> {
    fn store(&self) -> StoreName {
        self.name
    }

    fn push_job(&self, job: Job) {
        let mut st = self.lock();
        self.push(&mut st, Work::Job(job));
    }

    fn holds(&self, id: i64) -> bool {
        let st = self.lock();
        st.current.as_ref().is_some_and(|c| c.job.id == id)
            || st.done.contains(&id)
            || (st.queue.iter()).any(|i| matches!(&i.work, Work::Job(j) if j.id == id))
    }
}

/// A writer's thread, stopped and joined when dropped.
pub struct Running {
    stop: Arc<AtomicBool>,
    writer: Arc<dyn Wake>,
    thread: Option<JoinHandle<()>>,
}

trait Wake: Send + Sync {
    fn wake(&self);
}

impl<S: ?Sized + Send + Sync> Wake for Writer<S> {
    fn wake(&self) {
        let mut st = self.lock();
        st.pushed += 1;
        self.changed.notify_all();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.writer.wake();
        if let Some(t) = self.thread.take() {
            if t.join().is_err() {
                tracing::error!("a store's writer thread panicked");
            }
        }
    }
}
