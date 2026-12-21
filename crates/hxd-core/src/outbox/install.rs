//! The commit sequence and the install lock (§4.4 "Enqueued at install,
//! in commit order", §5.3 steps 1, 2 and 4's enqueue).
//!
//! A commit takes the sequence's next value while it still holds the
//! core's commit connection, so the sequence is the commit order; an
//! install waits for the one before it, then, holding the install lock
//! exclusive, runs its caller's step (the view and the sessions, once
//! there is a view) and queues the commit's jobs. A live write or a
//! mailbox-keyed read holds the lock shared while it resolves its
//! mailbox and queues, so it lands wholly before an install or wholly
//! after it.

use std::collections::BTreeMap;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard};

use super::{Job, JobQueue, Refused, StoreName};
use crate::account_store::{AccountStore, Committed, StoreTx};
use crate::inbox::StoreError;
use crate::instrument::Rank;

/// What a test runs at a seam.
#[cfg(any(test, feature = "test-support"))]
pub(super) type Seam = Box<dyn FnOnce() + Send>;

pub struct Outbox {
    /// The next commit's place.
    next: AtomicU64,
    /// Held from a commit's start to its place taken, and briefly by a
    /// requeue on each side of its read of the jobs: a store whose jobs
    /// are read on another connection than its commits shows a commit
    /// before its `then`.
    committing: Mutex<()>,
    installed: Mutex<Turns>,
    turn: Condvar,
    install: RwLock<()>,
    queues: BTreeMap<StoreName, Arc<dyn JobQueue>>,
    stale: AtomicBool,
    /// Told once the outbox is stale: the binary's exit (§5.3).
    when_stale: Mutex<Vec<Box<dyn Fn() + Send + Sync>>>,
    /// Each store's highest job with none pending at or below it, where
    /// [`Outbox::requeue`] reads from: a done job is never pending again.
    requeued_through: Mutex<BTreeMap<StoreName, i64>>,
    /// Every thread refused, for the test of an abandoned install's
    /// fallback.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) no_threads: AtomicBool,
    /// Installs waiting for an earlier turn, for a test to know one is.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) waiting: std::sync::atomic::AtomicUsize,
    /// What a test runs once where [`Outbox::seam`] names it.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) seams: Mutex<BTreeMap<&'static str, Seam>>,
}

#[derive(Default)]
struct Turns {
    /// The last place installed.
    last: u64,
    /// The jobs of installs abandoned before their turn, queued when it
    /// comes.
    abandoned: BTreeMap<u64, Vec<Job>>,
}

/// The install lock, held shared.
pub struct Live<'a>(
    #[allow(dead_code)] RwLockReadGuard<'a, ()>,
    #[allow(dead_code)] Rank,
);

/// The install lock, held exclusive.
struct Installing<'a>(
    #[allow(dead_code)] std::sync::RwLockWriteGuard<'a, ()>,
    #[allow(dead_code)] Rank,
);

/// A commit made and not yet installed. Dropped uninstalled, by a caller
/// that returned early, it marks the outbox stale, since the view is
/// behind the store, and its jobs are queued in its turn without the
/// dropping thread waiting for it: by a thread of its own, or, where none
/// can be made, by the next install, so until one comes they are only
/// in the job table, for a restart's replay. A step that panics marks it
/// stale and queues them under the install lock it holds.
pub struct Pending {
    outbox: Arc<Outbox>,
    seq: u64,
    pub committed: Committed,
    jobs: Vec<Job>,
    installed: bool,
}

impl Outbox {
    /// One queue for each store.
    pub fn new(queues: Vec<Arc<dyn JobQueue>>) -> Self {
        let queues: BTreeMap<_, _> = queues.into_iter().map(|q| (q.store(), q)).collect();
        assert!(
            StoreName::ALL.iter().all(|s| queues.contains_key(s)),
            "every store has a queue, if only to mark its jobs done"
        );
        Outbox {
            next: AtomicU64::new(1),
            committing: Mutex::new(()),
            installed: Mutex::default(),
            turn: Condvar::new(),
            install: RwLock::new(()),
            queues,
            stale: AtomicBool::new(false),
            when_stale: Mutex::default(),
            requeued_through: Mutex::default(),
            #[cfg(any(test, feature = "test-support"))]
            no_threads: AtomicBool::new(false),
            #[cfg(any(test, feature = "test-support"))]
            waiting: Default::default(),
            #[cfg(any(test, feature = "test-support"))]
            seams: Mutex::default(),
        }
    }

    /// Commit `tx`, taking its place in the sequence only if it commits.
    pub fn commit(
        self: &Arc<Self>,
        core: &dyn AccountStore,
        tx: &StoreTx,
    ) -> Result<Pending, StoreError> {
        let mut seq = 0;
        let _committing = self.committing.lock().unwrap_or_else(|e| e.into_inner());
        let committed = core.commit_then(tx, &mut || {
            seq = self.next.fetch_add(1, Ordering::SeqCst);
        })?;
        Ok(Pending {
            outbox: self.clone(),
            seq,
            jobs: committed.jobs(tx),
            committed,
            installed: false,
        })
    }

    /// Hold the install lock shared, for a live write or a read: busy
    /// while the outbox is stale, a write or a read resolved from a view
    /// behind the store being one that could land under the wrong
    /// mailbox (§5.3). A thread holding one never takes a second: a
    /// writer waiting for the lock holds new readers back. An install
    /// dropped by a thread holding one never waits on it.
    #[track_caller]
    pub fn live(&self) -> Result<Live<'_>, Refused> {
        let rank = Rank::taking("Install");
        let held = self.install.read().unwrap_or_else(|e| e.into_inner());
        match self.is_stale() {
            true => Err(Refused::Busy),
            false => Ok(Live(held, rank)),
        }
    }

    /// Queue every pending job no queue holds, a commit's made outside
    /// the sequence, answering how many. Queued under the install lock,
    /// so they land wholly before or after every live write, and only while
    /// every commit that took a place is installed, since a job queued
    /// before its install would go ahead of the live writes decided
    /// before it, and of an earlier commit's jobs, which the marker
    /// would then skip.
    ///
    /// The read may see a commit landed whose `then` has not yet taken
    /// its place. So the places taken are noted before the read and
    /// again after it, each under `committing`, which a commit holds
    /// from its start through its `then`, and a read across which they
    /// moved queues nothing, for the next tick to retry. A job the read
    /// saw is a commit's that landed before the read ended: one that
    /// took its place before the first note is held back by the turn
    /// below until it is installed, and one that took it later had
    /// taken it by the second, which waits for a place-taking under way.
    /// Neither the read nor the second note, taken before the install
    /// lock, holds anything a commit or an install waits on. A commit
    /// that takes its place after the second note has no job in the
    /// read, and may install and queue its jobs before this takes the
    /// install lock, its turn not yet advanced: so the places are read
    /// once more under the lock, and having moved, nothing is queued, or
    /// an older job would go behind that commit's, for the marker to
    /// skip. A commit queues jobs only at its install, after its place.
    pub fn requeue(&self, core: &dyn AccountStore) -> Result<usize, StoreError> {
        let mut floors = self
            .requeued_through
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut found = Vec::new();
        let places = || {
            let _committing = self.committing.lock().unwrap_or_else(|e| e.into_inner());
            self.next.load(Ordering::SeqCst)
        };
        let before = places();
        for store in StoreName::ALL {
            let floor = floors.entry(store).or_default();
            let rows = core.jobs(store, *floor)?;
            let done = rows.iter().take_while(|r| r.done).last();
            *floor = done.map_or(*floor, |r| r.job.id);
            found.extend(rows.into_iter().filter(|r| !r.done).map(|r| r.job));
        }
        drop(floors);
        let moved = places() != before;
        self.seam("requeue noted");
        let _held = self.installing();
        let moved = moved || self.next.load(Ordering::SeqCst) != before;
        if moved || before != self.turns().last + 1 {
            return Ok(0);
        }
        let lost: Vec<Job> = (found.into_iter())
            .filter(|j| !self.queues[&j.spec.store()].holds(j.id))
            .collect();
        self.enqueue(&lost);
        Ok(lost.len())
    }

    /// Where a test pauses or acts between two steps.
    fn seam(&self, _at: &'static str) {
        #[cfg(any(test, feature = "test-support"))]
        {
            // Out of the map before it runs, so a pause leaves it free.
            let f = self
                .seams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(_at);
            if let Some(f) = f {
                f();
            }
        }
    }

    #[track_caller]
    fn installing(&self) -> Installing<'_> {
        let rank = Rank::taking("Install");
        Installing(
            self.install.write().unwrap_or_else(|e| e.into_inner()),
            rank,
        )
    }

    /// Whether an install was abandoned, leaving the view behind.
    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::SeqCst)
    }

    /// Call `f` once the outbox is stale, at once if it is already. It
    /// may be called under the install lock, so it must take no lock an
    /// install or a live write holds.
    pub fn when_stale(&self, f: Box<dyn Fn() + Send + Sync>) {
        let mut hooks = self.when_stale.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_stale() {
            f();
        }
        hooks.push(f);
    }

    /// The view left behind the store by the install of commit `seq`.
    fn mark_stale(&self, seq: u64, how: &str) {
        let hooks = self.when_stale.lock().unwrap_or_else(|e| e.into_inner());
        if self.stale.swap(true, Ordering::SeqCst) {
            return;
        }
        tracing::error!(
            "the accounts' view is behind their store: the install of commit {seq} {how}; \
             every login and write is refused from now on"
        );
        for f in hooks.iter() {
            f();
        }
    }

    /// How many commits have taken a place in the sequence.
    pub fn places_taken(&self) -> u64 {
        self.next.load(Ordering::SeqCst) - 1
    }

    /// The place the next install takes.
    pub fn next_install(&self) -> u64 {
        self.turns().last + 1
    }

    fn turns(&self) -> std::sync::MutexGuard<'_, Turns> {
        self.installed.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait for the installs before `seq`, queueing in its turn any an
    /// abandoned one left with nobody to queue it.
    fn wait_turn(&self, seq: u64) {
        let mut turns = self.turns();
        while turns.last + 1 < seq {
            let next = turns.last + 1;
            match turns.abandoned.remove(&next) {
                Some(jobs) => {
                    drop(turns);
                    self.enqueue_locked(&jobs);
                    self.advance(next);
                    turns = self.turns();
                }
                None => {
                    #[cfg(any(test, feature = "test-support"))]
                    self.waiting.fetch_add(1, Ordering::SeqCst);
                    turns = self.turn.wait(turns).unwrap_or_else(|e| e.into_inner());
                }
            }
        }
    }

    /// An abandoned install's jobs queued and its turn advanced, by
    /// whoever takes them from `slot` first.
    fn hand_off(&self, seq: u64, slot: &Mutex<Option<Vec<Job>>>) {
        let jobs = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(jobs) = jobs {
            self.enqueue_locked(&jobs);
            self.advance(seq);
        }
    }

    fn enqueue_locked(&self, jobs: &[Job]) {
        let _held = self.installing();
        self.enqueue(jobs);
    }

    fn enqueue(&self, jobs: &[Job]) {
        for job in jobs {
            self.queues[&job.spec.store()].push_job(job.clone());
        }
    }

    /// `seq` installed, and each abandoned install after it, queued in
    /// its turn.
    fn advance(&self, mut seq: u64) {
        loop {
            let mut turns = self.turns();
            turns.last = turns.last.max(seq);
            let next = turns.last + 1;
            let Some(jobs) = turns.abandoned.remove(&next) else {
                self.turn.notify_all();
                return;
            };
            drop(turns);
            self.enqueue_locked(&jobs);
            seq = next;
        }
    }
}

impl Pending {
    /// Install: after the install before it, under the install lock
    /// exclusive, `step`, then the jobs queued on their stores in id
    /// order, as one step against every live write.
    pub fn install(mut self, step: impl FnOnce(&Committed)) {
        self.outbox.wait_turn(self.seq);
        self.locked(step);
    }

    /// [`Self::install`] without waiting its turn: the ablation a harness
    /// scenario shows caught.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_out_of_turn(mut self, step: impl FnOnce(&Committed)) {
        self.locked(step);
    }

    /// Install with its jobs left for the writers to find some other
    /// way: the ablation of a writer that learns of jobs by polling.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_without_jobs(mut self, step: impl FnOnce(&Committed)) {
        self.jobs.clear();
        self.install(step);
    }

    /// Gone with the process that made it: nothing is installed or
    /// queued, as after a crash, where a start's replay applies its jobs.
    #[cfg(any(test, feature = "test-support"))]
    pub fn crash(mut self) {
        self.installed = true;
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn jobs(&self) -> &[Job] {
        &self.jobs
    }

    fn locked(&mut self, step: impl FnOnce(&Committed)) {
        let held = self.outbox.installing();
        // Marked stale before the lock goes, so no live write resolves
        // against what a panicking step left half made.
        let stepped = catch_unwind(AssertUnwindSafe(|| step(&self.committed)));
        if stepped.is_err() {
            self.outbox.mark_stale(self.seq, "panicked");
        }
        self.outbox.enqueue(&self.jobs);
        self.installed = true;
        drop(held);
        self.outbox.seam("install queued");
        self.outbox.advance(self.seq);
        if let Err(panic) = stepped {
            resume_unwind(panic);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.installed {
            return;
        }
        self.outbox.mark_stale(self.seq, "was abandoned");
        let jobs = std::mem::take(&mut self.jobs);
        let mut turns = self.outbox.turns();
        if turns.last + 1 < self.seq {
            turns.abandoned.insert(self.seq, jobs);
            return;
        }
        drop(turns);
        // Its turn, but the dropping thread may hold the install lock
        // shared: the jobs are queued once every reader lets go, by a
        // thread that waits for that in its place. Where none can be
        // made, they wait for the next install, which queues them in
        // this turn before its own; the outbox is stale meanwhile.
        let (outbox, seq) = (self.outbox.clone(), self.seq);
        let slot = Arc::new(Mutex::new(Some(jobs)));
        #[cfg(any(test, feature = "test-support"))]
        let refused = outbox.no_threads.load(Ordering::SeqCst);
        #[cfg(not(any(test, feature = "test-support")))]
        let refused = false;
        let (theirs, held) = (slot.clone(), outbox.clone());
        let spawned = (!refused).then(|| {
            std::thread::Builder::new()
                .name("outbox-install".into())
                .spawn(move || held.hand_off(seq, &theirs))
        });
        if !matches!(spawned, Some(Ok(_))) {
            tracing::error!("no thread for an abandoned install: left to the next");
            let jobs = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(jobs) = jobs {
                // An install may already be waiting for this turn.
                outbox.turns().abandoned.insert(seq, jobs);
                outbox.turn.notify_all();
            }
        }
    }
}
