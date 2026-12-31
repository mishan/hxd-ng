//! The outbox's writers in a running server (§4.4, rule 2): one thread
//! for each of the news, avatar and push stores, applying the jobs an
//! install queues there, and the history store's jobs applied at the
//! reaction desk, as ops in order with its live ones. Each job's
//! follow-up (§7.2) is told once its op commits: a line whose reactions
//! it took or merged is owed its room's summary, and a device it took or
//! moved is told to the gateway. The news, avatar and push stores' live
//! writes and keyed reads take their places on their writers
//! ([`StoreQueue`]); the history store's take theirs at the desk.

use std::collections::{BTreeSet, HashSet};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{
    Answer, Applied, Job, JobQueue, JobStore, MailboxKey, Outbox, Refused, Running, Stepped,
    StoreName, Told, Writer,
};
use crate::account_store::AccountStore;
use crate::inbox::{Mailbox, StoreError};
use crate::reaction::{reactor_key, Live, Owe, Poster};
use crate::Core;

/// How many live writes may wait on a writer.
const BOUND: usize = 1024;
/// The rows one op of a cut job takes: short enough that a desk op of
/// it holds the desk for a moment.
const BUDGET: usize = 1000;
/// How long a live write, or a read's place, is waited for.
const WAIT: Duration = Duration::from_secs(2);

/// Each separate store under its job half, `None` for a section absent,
/// whose jobs are marked done as they come.
#[derive(Default)]
pub struct JobStores {
    pub history: Option<Arc<dyn JobStore>>,
    pub news: Option<Arc<dyn JobStore>>,
    pub avatars: Option<Arc<dyn JobStore>>,
    pub push: Option<Arc<dyn JobStore>>,
}

pub(crate) struct Writers {
    core: Arc<dyn AccountStore>,
    outbox: Arc<Outbox>,
    history: Arc<AtDesk>,
    _running: Vec<Running>,
}

/// A separate store's live writes and keyed reads, each given its place
/// among the jobs its writer applies.
pub(crate) struct StoreQueue {
    outbox: Arc<Outbox>,
    writer: Arc<Writer<dyn JobStore>>,
    /// Set where no thread runs the writer: a caller steps it until what
    /// it waits for is done, held first at "queued".
    #[cfg(any(test, feature = "test-support"))]
    by_hand: Option<Arc<crate::relationships::failing::Park>>,
}

/// What a queued write answers, once it is applied.
type Made<T> = Arc<Mutex<Option<T>>>;

impl StoreQueue {
    /// The write `decide` answers, made by the store's writer in its place
    /// under the mailboxes it names: `None` where it decides on none. It
    /// is asked under the install lock, so what it reads of an account is
    /// what every job queued before the write left. An error is a write
    /// not made, then or later.
    pub(crate) fn write<T: Send + 'static, F>(
        &self,
        decide: impl FnOnce() -> Option<(Vec<MailboxKey>, F)>,
    ) -> Result<Option<T>, StoreError>
    where
        F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    {
        let Some((answer, made)) = self.queue(decide)? else {
            return Ok(None);
        };
        #[cfg(any(test, feature = "test-support"))]
        self.step_until(|| self.writer.live_waiting() == 0);
        self.writer.finish(answer, WAIT).map_err(busy)??;
        let made = made.lock().unwrap().take();
        Ok(made)
    }

    fn queue<T: Send + 'static, F>(
        &self,
        decide: impl FnOnce() -> Option<(Vec<MailboxKey>, F)>,
    ) -> Result<Option<(Answer, Made<T>)>, StoreError>
    where
        F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    {
        let live = self.outbox.live().map_err(busy)?;
        let Some((names, op)) = decide() else {
            return Ok(None);
        };
        let made = Made::default();
        let keep = made.clone();
        let op = move |_: &dyn JobStore| {
            *keep.lock().unwrap() = Some(op()?);
            Ok(())
        };
        let answer = (self.writer.write(&live, names, Box::new(op))).map_err(busy)?;
        Ok(Some((answer, made)))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn step_until(&self, done: impl Fn() -> bool) {
        let Some(park) = &self.by_hand else {
            return;
        };
        park.at("queued");
        let mut now = std::time::Instant::now();
        for _ in 0..1000 {
            if done() {
                return;
            }
            self.writer.step(now);
            // Past the backoff of a job that failed, and no further: one that
            // fails here is due again by a caller's next tick.
            now += Duration::from_secs(60);
        }
        panic!("stepped, and what is waited for never done");
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.writer.live_waiting()
    }

    /// Every mailbox a job still to be applied names.
    pub(crate) fn names_of_jobs(&self) -> BTreeSet<MailboxKey> {
        self.writer.names_of_jobs()
    }

    /// Wait for a read under `of` to have its place: behind every write and
    /// job queued there before it.
    pub(crate) fn read(&self, of: &MailboxKey) -> Result<(), StoreError> {
        let live = self.outbox.live().map_err(busy)?;
        let ticket = self.writer.read_after(&live, of).map_err(busy)?;
        drop(live);
        #[cfg(any(test, feature = "test-support"))]
        self.step_until(|| self.writer.read_ready(&ticket));
        self.writer.wait_read(&ticket, WAIT).map_err(busy)
    }
}

/// The history store's queue: a job goes on its writer, and a step of
/// the writer is posted to the desk in the same place, so it is applied
/// after every desk op posted before its install and before every one
/// after. What the desk holds in memory for the accounts the job names
/// follows there and then, whether or not the log takes the job.
struct AtDesk {
    writer: Arc<Writer<dyn JobStore>>,
    desk: Poster,
    /// The highest job queued, how far a retry may go.
    last: AtomicI64,
    /// Holds a reaction once it is queued, in a harness.
    #[cfg(any(test, feature = "test-support"))]
    park: Option<Arc<crate::relationships::failing::Park>>,
}

impl JobQueue for AtDesk {
    fn store(&self) -> StoreName {
        StoreName::History
    }

    fn push_job(&self, job: Job) {
        let upto = job.id;
        // Once a job, though it is queued again.
        let first = self.last.fetch_max(upto, Ordering::SeqCst) < upto;
        let follows = first.then(|| job.spec.clone());
        self.writer.push_job(job);
        self.desk.post(move |c, live| {
            if let Some(job) = follows {
                live.follow(&job, c.clock.now());
            }
            c.desk_jobs(live, upto);
        });
    }

    fn holds(&self, id: i64) -> bool {
        self.writer.holds(id)
    }
}

impl Core {
    /// Start the writers of the separate stores' jobs, over the core file
    /// `core`, each store brought forward by the start's replay; after
    /// [`Core::with_notifications`], whose gateway a push job's follow-up
    /// tells, and after the news, the avatars and the devices, whose live
    /// writes are queued from here on.
    pub fn with_job_writers(mut self, core: Arc<dyn AccountStore>, stores: JobStores) -> Self {
        let mut queues: Vec<Arc<dyn JobQueue>> = Vec::new();
        let mut running = Vec::new();
        let (mut news, mut avatars, mut push) = (None, None, None);
        let (reads_news, pushes) = (stores.news.is_some(), stores.push.is_some());
        for (name, target) in [
            (StoreName::News, stores.news),
            (StoreName::Avatars, stores.avatars),
            (StoreName::Push, stores.push),
        ] {
            let writer = Writer::new(name, target, BOUND, BUDGET);
            let gateway = self.gateway.clone().filter(|_| name == StoreName::Push);
            running.push(writer.clone().spawn(core.clone(), move |t: Told| {
                // A claim's rows are the key's now, to subscribe again; a
                // purge's or a rotation's gained nothing, and the wake that
                // `added` gives a gateway costs it one pass for nothing.
                if let (Some(g), false) = (&gateway, t.devices.is_empty()) {
                    g.devices_changed(true, &t.devices);
                }
            }));
            match name {
                StoreName::News => news = Some(writer.clone()),
                StoreName::Avatars => avatars = Some(writer.clone()),
                StoreName::Push => push = Some(writer.clone()),
                _ => {}
            }
            queues.push(writer);
        }
        let history = Arc::new(AtDesk {
            writer: Writer::new(StoreName::History, stores.history, BOUND, BUDGET),
            desk: self.desk.poster(),
            last: AtomicI64::new(0),
            #[cfg(any(test, feature = "test-support"))]
            park: None,
        });
        queues.push(history.clone());
        let outbox = Arc::new(Outbox::new(queues));
        let queue = |writer: Option<Arc<Writer<dyn JobStore>>>| StoreQueue {
            outbox: outbox.clone(),
            writer: writer.expect("among the three"),
            #[cfg(any(test, feature = "test-support"))]
            by_hand: None,
        };
        self.queue_live(
            reads_news.then(|| queue(news)),
            queue(avatars),
            pushes.then(|| queue(push)),
        );
        self.writers = Some(Writers {
            outbox,
            core,
            history,
            _running: running,
        });
        self
    }

    /// From here on the live writes and keyed reads of the stores this core
    /// has take their places on their writers.
    fn queue_live(
        &mut self,
        news: Option<StoreQueue>,
        avatars: StoreQueue,
        push: Option<StoreQueue>,
    ) {
        self.news_queue = news.filter(|_| self.news.is_some());
        if let Some(state) = &mut self.avatars {
            state.queue = Some(avatars);
        }
        if let (Some(devices), Some(push)) = (&self.devices, push) {
            devices.queue_through(push);
        }
    }

    /// [`Self::with_job_writers`] over writers no thread runs, the history
    /// store's stepped at the desk as ever.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_writers_by_hand(
        mut self,
        core: Arc<dyn AccountStore>,
        [history, news, avatars, push]: &[Arc<Writer<dyn JobStore>>; 4],
        park: &Arc<crate::relationships::failing::Park>,
    ) -> Self {
        let history = Arc::new(AtDesk {
            writer: history.clone(),
            desk: self.desk.poster(),
            last: AtomicI64::new(0),
            park: Some(park.clone()),
        });
        let outbox = Arc::new(Outbox::new(vec![
            history.clone(),
            news.clone(),
            avatars.clone(),
            push.clone(),
        ]));
        self.writers = Some(Writers {
            outbox: outbox.clone(),
            core,
            history,
            _running: Vec::new(),
        });
        let queue = |writer: &Arc<Writer<dyn JobStore>>| StoreQueue {
            outbox: outbox.clone(),
            writer: writer.clone(),
            by_hand: Some(park.clone()),
        };
        self.queue_live(Some(queue(news)), queue(avatars), Some(queue(push)));
        self
    }

    fn avatar_queue(&self) -> Option<&StoreQueue> {
        self.avatars.as_ref()?.queue.as_ref()
    }

    /// `op` made on the avatar store in its place under `names`
    /// ([`StoreQueue::write`]). On a core with no writers, made at once.
    pub(crate) fn avatar_write<T: Send + 'static>(
        &self,
        names: Vec<MailboxKey>,
        may: impl FnOnce() -> bool,
        op: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Option<T>, StoreError> {
        match self.avatar_queue() {
            Some(q) => q.write(|| may().then_some((names, op))),
            None => may().then(op).transpose(),
        }
    }

    /// [`Self::avatar_write`], waited on by nobody.
    pub(crate) fn avatar_write_later(
        &self,
        names: Vec<MailboxKey>,
        op: impl FnOnce() -> Result<(), StoreError> + Send + 'static,
    ) {
        let op = move || {
            if let Err(e) = op() {
                tracing::warn!(target: "avatar", "{e}");
            }
            Ok(())
        };
        let queued = match self.avatar_queue() {
            None => op(),
            Some(q) => (q.queue(|| Some((names, op)))).map(drop),
        };
        if let Err(e) = queued {
            tracing::warn!(target: "avatar", "{e}");
        }
    }

    /// Wait for a read of the avatars under `of` to have its place
    /// ([`StoreQueue::read`]).
    pub(crate) fn avatar_read(&self, of: &MailboxKey) -> Result<(), StoreError> {
        (self.avatar_queue()).map_or(Ok(()), |q| q.read(of))
    }

    /// The outbox an account commit's jobs are installed through, once
    /// the writers run.
    pub fn job_outbox(&self) -> Option<Arc<Outbox>> {
        self.writers.as_ref().map(|w| w.outbox.clone())
    }

    /// At the desk: the history store's jobs through `upto`, each op's
    /// lines owed their rooms' summaries. One that fails stays at the head of the writer, those behind it waiting
    /// there for the marker's order, and the desk goes on with its other
    /// ops, refusing those under a mailbox any of them names
    /// ([`Self::desk_holds_back`]); the owed tick tries it again. A cut job's next op is the desk's next, before
    /// every op behind this one, so the desk is held for an op at a
    /// time and the job stays in its place among them.
    pub(crate) fn desk_jobs(&self, live: &mut Live, upto: i64) {
        let Some(w) = &self.writers else {
            return;
        };
        let history = &w.history.writer;
        let now = self.clock.now();
        while history.next_job().is_some_and(|id| id <= upto) {
            match history.step_and_settle(&*w.core, now) {
                Stepped::Job(_, Applied::Done(t)) => owe(live, t, now),
                Stepped::Job(_, Applied::More(t)) => {
                    owe(live, t, now);
                    return self.desk_continue(move |c, live| c.desk_jobs(live, upto));
                }
                Stepped::Job(_, Applied::Skipped) => {}
                _ => return,
            }
        }
    }

    /// Whether a history job that has failed holds back what is under
    /// `of`, asked at the desk, where every job queued before the op asking
    /// has been tried.
    pub(crate) fn desk_holds_back(&self, of: &Mailbox) -> bool {
        (self.writers.as_ref())
            .is_some_and(|w| w.history.writer.holds_back(&[MailboxKey::from(of)]))
    }

    /// At the desk: the reactors whose reactions a purge still owed takes,
    /// which are not those of an account made since under the name.
    pub(crate) fn desk_purging(&self) -> HashSet<String> {
        let purged = (self.writers.as_ref()).map(|w| w.history.writer.names_of_purges());
        (purged.into_iter().flatten())
            .map(|name| match name {
                MailboxKey::Login(login) => reactor_key(&Mailbox::login(login)),
                MailboxKey::Key(key) => reactor_key(&Mailbox::identified("", key)),
            })
            .collect()
    }

    /// Wait for a read of `of`'s own reactions to have its place, behind
    /// the jobs that move or take them: refused behind one that has failed.
    pub(crate) fn desk_read(&self, of: &Mailbox) -> Result<(), StoreError> {
        let named = |w: &Writers| w.history.writer.job_names(&MailboxKey::from(of));
        if !self.writers.as_ref().is_some_and(named) {
            return Ok(());
        }
        let of = of.clone();
        match self.desk_caught(move |c, _| c.desk_holds_back(&of)) {
            Some(false) => Ok(()),
            _ => Err(busy(Refused::Busy)),
        }
    }

    /// A reaction queued and not yet waited on.
    pub(crate) fn reaction_queued(&self) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(park) = self.writers.as_ref().and_then(|w| w.history.park.as_ref()) {
            park.at("queued");
        }
    }

    /// `queue` under the install lock held shared, so what it reads of an
    /// account is what every job at the desk before it left.
    pub(crate) fn under_live<T>(&self, queue: impl FnOnce() -> T) -> Result<T, StoreError> {
        let live = (self.writers.as_ref()).map(|w| w.outbox.live()).transpose();
        let _live = live.map_err(busy)?;
        Ok(queue())
    }

    /// The owed tick's part: the pending jobs no queue holds queued
    /// again, the history store's head tried again at the desk, and what
    /// it applied recorded done.
    pub(crate) fn jobs_tick(&self) {
        let Some(w) = &self.writers else {
            return;
        };
        if let Err(e) = w.outbox.requeue(&*w.core) {
            tracing::warn!("outbox: reading the pending jobs: {e}");
        }
        let upto = w.history.last.load(Ordering::SeqCst);
        self.desk(move |c, live| c.desk_jobs(live, upto));
        w.history.writer.settle(&*w.core, self.clock.now(), 1);
    }
}

fn busy(why: Refused) -> StoreError {
    StoreError(match why {
        Refused::Busy => "the store is busy".into(),
        Refused::NotConfigured => "the store has no writer".into(),
    })
}

fn owe(live: &mut Live, told: Told, now: std::time::Instant) {
    for line in told.lines {
        live.owe(line, Owe::Summary, now);
    }
}
