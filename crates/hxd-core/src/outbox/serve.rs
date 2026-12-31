//! The outbox's writers in a running server (§4.4, rule 2): one thread
//! for each of the news, avatar and push stores, applying the jobs an
//! install queues there, and the history store's jobs applied at the
//! reaction desk, as ops in order with its live ones. Each job's
//! follow-up (§7.2) is told once its op commits: a line whose reactions
//! it took or merged is owed its room's summary, and a device it took or
//! moved is told to the gateway. The avatar and push stores' live
//! writes and keyed reads take their places on their writers
//! ([`StoreQueue`]); the other stores' are on their own paths.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{
    Answer, Applied, Job, JobQueue, JobStore, MailboxKey, Outbox, Refused, Running, Stepped,
    StoreName, Told, Writer,
};
use crate::account_store::AccountStore;
use crate::inbox::StoreError;
use crate::reaction::{Live, Owe, Poster};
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
    avatars: StoreQueue,
    _running: Vec<Running>,
}

/// A separate store's live writes and keyed reads, each given its place
/// among the jobs its writer applies.
pub(crate) struct StoreQueue {
    outbox: Arc<Outbox>,
    writer: Arc<Writer<dyn JobStore>>,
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

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.writer.live_waiting()
    }

    /// Wait for a read under `of` to have its place: behind every write and
    /// job queued there before it.
    pub(crate) fn read(&self, of: &MailboxKey) -> Result<(), StoreError> {
        let live = self.outbox.live().map_err(busy)?;
        let ticket = self.writer.read_after(&live, of).map_err(busy)?;
        drop(live);
        self.writer.wait_read(&ticket, WAIT).map_err(busy)
    }
}

/// The history store's queue: a job goes on its writer, and a step of
/// the writer is posted to the desk in the same place, so it is applied
/// after every desk op posted before its install and before every one
/// after.
struct AtDesk {
    writer: Arc<Writer<dyn JobStore>>,
    desk: Poster,
    /// The highest job queued, how far a retry may go.
    last: AtomicI64,
}

impl JobQueue for AtDesk {
    fn store(&self) -> StoreName {
        StoreName::History
    }

    fn push_job(&self, job: Job) {
        let upto = job.id;
        self.last.fetch_max(upto, Ordering::SeqCst);
        self.writer.push_job(job);
        self.desk.post(move |c, live| c.desk_jobs(live, upto));
    }

    fn holds(&self, id: i64) -> bool {
        self.writer.holds(id)
    }
}

impl Core {
    /// Start the writers of the separate stores' jobs, over the core file
    /// `core`, each store brought forward by the start's replay; after
    /// [`Core::with_notifications`], whose gateway a push job's follow-up
    /// tells.
    pub fn with_job_writers(mut self, core: Arc<dyn AccountStore>, stores: JobStores) -> Self {
        let mut queues: Vec<Arc<dyn JobQueue>> = Vec::new();
        let mut running = Vec::new();
        let (mut avatars, mut push) = (None, None);
        let pushes = stores.push.is_some();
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
                StoreName::Avatars => avatars = Some(writer.clone()),
                StoreName::Push => push = pushes.then(|| writer.clone()),
                _ => {}
            }
            queues.push(writer);
        }
        let history = Arc::new(AtDesk {
            writer: Writer::new(StoreName::History, stores.history, BOUND, BUDGET),
            desk: self.desk.poster(),
            last: AtomicI64::new(0),
        });
        queues.push(history.clone());
        let outbox = Arc::new(Outbox::new(queues));
        let queue = |writer| StoreQueue {
            outbox: outbox.clone(),
            writer,
        };
        if let (Some(devices), Some(push)) = (&self.devices, push) {
            devices.queue_through(queue(push));
        }
        self.writers = Some(Writers {
            avatars: queue(avatars.expect("among the three")),
            outbox,
            core,
            history,
            _running: running,
        });
        self
    }

    /// `op` made on the avatar store in its place under `names`
    /// ([`StoreQueue::write`]). On a core with no writers, made at once.
    pub(crate) fn avatar_write<T: Send + 'static>(
        &self,
        names: Vec<MailboxKey>,
        may: impl FnOnce() -> bool,
        op: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
    ) -> Result<Option<T>, StoreError> {
        match &self.writers {
            Some(w) => w.avatars.write(|| may().then_some((names, op))),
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
        let queued = match &self.writers {
            None => op(),
            Some(w) => (w.avatars.queue(|| Some((names, op)))).map(drop),
        };
        if let Err(e) = queued {
            tracing::warn!(target: "avatar", "{e}");
        }
    }

    /// Wait for a read of the avatars under `of` to have its place
    /// ([`StoreQueue::read`]).
    pub(crate) fn avatar_read(&self, of: &MailboxKey) -> Result<(), StoreError> {
        (self.writers.as_ref()).map_or(Ok(()), |w| w.avatars.read(of))
    }

    /// The outbox an account commit's jobs are installed through, once
    /// the writers run.
    pub fn job_outbox(&self) -> Option<Arc<Outbox>> {
        self.writers.as_ref().map(|w| w.outbox.clone())
    }

    /// At the desk: the history store's jobs through `upto`, each op's
    /// lines owed their rooms' summaries. One that fails stays at the
    /// head of the writer, those behind it waiting there for the marker's
    /// order, and the desk goes on with its other ops; the owed tick
    /// tries it again. A cut job's next op is the desk's next, before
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
