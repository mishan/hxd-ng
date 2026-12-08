//! The outbox's writers in a running server (§4.4, rule 2): one thread
//! for each of the news, avatar and push stores, applying the jobs an
//! install queues there, and the history store's jobs applied at the
//! reaction desk, as ops in order with its live ones. Each job's
//! follow-up (§7.2) is told once its op commits: a line whose reactions
//! it took or merged is owed its room's summary, and a device it took or
//! moved is told to the gateway. Live writes stay on their own paths
//! until they move onto the writers.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use super::{Applied, Job, JobQueue, JobStore, Outbox, Running, Stepped, StoreName, Told, Writer};
use crate::account_store::AccountStore;
use crate::reaction::{Live, Owe, Poster};
use crate::Core;

/// How many live writes may wait on a writer.
const BOUND: usize = 1024;
/// The rows one op of a cut job takes: short enough that a desk op of
/// it holds the desk for a moment.
const BUDGET: usize = 1000;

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
            queues.push(writer);
        }
        let history = Arc::new(AtDesk {
            writer: Writer::new(StoreName::History, stores.history, BOUND, BUDGET),
            desk: self.desk.poster(),
            last: AtomicI64::new(0),
        });
        queues.push(history.clone());
        self.writers = Some(Writers {
            outbox: Arc::new(Outbox::new(queues)),
            core,
            history,
            _running: running,
        });
        self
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

fn owe(live: &mut Live, told: Told, now: std::time::Instant) {
    for line in told.lines {
        live.owe(line, Owe::Summary, now);
    }
}
