use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::harness;
use super::writer::FLUSH_BATCH;
use super::*;
use crate::account_store::MemoryDb;

fn core() -> Arc<dyn AccountStore> {
    Arc::new(MemoryDb::new())
}

#[test]
fn memory_stores_pass_the_job_conformance_suite() {
    conformance::run(&conformance::memory);
}

#[test]
fn keeps_the_pinned_outbox_scenarios_and_catches_each_ablation() {
    harness::check_scenarios(&core);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1000))]
    #[test]
    fn keeps_every_outbox_invariant_over_drawn_sequences(
        steps in proptest::collection::vec(proptest::prelude::any::<u32>(), 1..80)
    ) {
        harness::run_drawn(&core, &steps);
    }
}

#[test]
fn keeps_every_outbox_invariant_with_installs_racing() {
    for seed in 1..4 {
        harness::run_threaded(&core, seed).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

/// A store that records what it applied, failing or cutting its jobs when
/// told to.
#[derive(Default)]
struct Recorder {
    applied: Mutex<Vec<String>>,
    fail: Mutex<u32>,
    cut: Mutex<u32>,
    marker: Mutex<i64>,
}

impl JobStore for Recorder {
    fn applied_through(&self, _: StoreName) -> Result<i64, StoreError> {
        Ok(*self.marker.lock().unwrap())
    }

    fn apply_job(&self, job: &Job, _: usize) -> Result<Applied, StoreError> {
        let mut fail = self.fail.lock().unwrap();
        if *fail > 0 {
            *fail -= 1;
            return Err(StoreError("down".into()));
        }
        let mut cut = self.cut.lock().unwrap();
        if *cut > 0 {
            *cut -= 1;
            return Ok(Applied::More(Told::default()));
        }
        let mut marker = self.marker.lock().unwrap();
        if job.id <= *marker {
            return Ok(Applied::Skipped);
        }
        self.applied.lock().unwrap().push(format!("job {}", job.id));
        *marker = job.id;
        Ok(Applied::Done(Told::default()))
    }
}

fn wrote(what: &str) -> LiveOp<Recorder> {
    let what = what.to_string();
    Box::new(move |s: &Recorder| {
        s.applied.lock().unwrap().push(what);
        Ok(())
    })
}

fn login(l: &str) -> MailboxKey {
    MailboxKey::Login(l.into())
}

fn purge(id: i64, of: &str) -> Job {
    Job {
        id,
        spec: JobSpec::purge(StoreName::History, &Mailbox::login(of)),
    }
}

/// An outbox over a history writer on `store`, the other stores absent.
fn outbox(store: Arc<Recorder>) -> (Arc<Outbox>, Arc<Writer<Recorder>>) {
    let history = Writer::new(StoreName::History, Some(store), 2, 1);
    let mut queues: Vec<Arc<dyn JobQueue>> = vec![history.clone()];
    for name in &StoreName::ALL[1..] {
        queues.push(Writer::<Recorder>::new(*name, None, 2, 1));
    }
    (Arc::new(Outbox::new(queues)), history)
}

#[test]
fn a_failing_job_parks_its_own_mailboxes_and_lets_the_rest_through() {
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    *store.fail.lock().unwrap() = 1;
    w.push_job(purge(1, "a"));
    let live = outbox.live().unwrap();
    w.write(&live, vec![login("a")], wrote("a")).unwrap();
    w.write(&live, vec![login("b")], wrote("b")).unwrap();
    w.push_job(purge(2, "c"));
    drop(live);
    let t0 = Instant::now();
    assert_eq!(w.step(t0), Stepped::Failed(1));
    assert_eq!(w.step(t0), Stepped::Live, "b goes ahead of the failing job");
    let retry = match w.step(t0) {
        Stepped::Idle(Some(at)) => at,
        other => panic!("a parked write and a job in backoff, but {other:?}"),
    };
    assert!(retry > t0);
    assert_eq!(
        w.step(retry),
        Stepped::Job(1, Applied::Done(Told::default()))
    );
    assert_eq!(w.step(retry), Stepped::Live);
    assert_eq!(
        w.step(retry),
        Stepped::Job(2, Applied::Done(Told::default()))
    );
    assert_eq!(w.step(retry), Stepped::Idle(None));
    assert_eq!(*store.applied.lock().unwrap(), ["b", "job 1", "a", "job 2"]);
}

#[test]
fn what_would_wait_on_a_job_that_failed_is_refused_at_once() {
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    w.push_job(purge(1, "a"));
    w.push_job(purge(2, "c"));
    let t0 = Instant::now();
    *store.cut.lock().unwrap() = 1;
    let cut = Stepped::Job(1, Applied::More(Told::default()));
    assert_eq!(w.step(t0), cut);
    let live = outbox.live().unwrap();
    assert!(w.read_after(&live, &login("a")).is_ok(), "under way");
    *store.fail.lock().unwrap() = 1;
    assert_eq!(w.step(t0), Stepped::Failed(1));
    for held in ["a", "c"] {
        let refused = w.write(&live, vec![login("b"), login(held)], wrote(held));
        assert_eq!(refused.err(), Some(Refused::Busy), "{held}");
        let refused = w.read_after(&live, &login(held));
        assert_eq!(refused.err(), Some(Refused::Busy), "{held}");
    }
    assert!(w.read_after(&live, &login("b")).is_ok());
    let b = w.write(&live, vec![login("b")], wrote("b")).unwrap();
    drop(live);
    assert_eq!(w.step(t0), Stepped::Live);
    assert_eq!(w.finish(b, Duration::ZERO), Ok(Ok(())));
    let later = t0 + Duration::from_secs(5);
    while w.step(later) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["b", "job 1", "job 2"]);
    let live = outbox.live().unwrap();
    assert!(w.write(&live, vec![login("a")], wrote("a")).is_ok());
}

#[test]
fn a_write_not_begun_in_time_is_never_applied_and_one_begun_is_waited_out() {
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    let live = outbox.live().unwrap();
    let late = w.write(&live, vec![login("a")], wrote("late")).unwrap();
    let behind = w.read_after(&live, &login("a")).unwrap();
    assert!(!w.read_ready(&behind));
    // A wait is made holding nothing ranked.
    drop(live);
    let short = Duration::from_millis(5);
    assert_eq!(w.finish(late, short), Err(Refused::Busy));
    assert!(
        w.read_ready(&behind),
        "nothing is left for a read to wait on"
    );
    assert_eq!(w.step(Instant::now()), Stepped::Idle(None));

    let (begun, on_begun) = std::sync::mpsc::channel();
    let (go, on_go) = std::sync::mpsc::channel::<()>();
    let slow: LiveOp<Recorder> = Box::new(move |_| {
        begun.send(()).unwrap();
        on_go.recv().unwrap();
        Err(StoreError("full".into()))
    });
    // The queue's bound is two: the one taken off left its place.
    let live = outbox.live().unwrap();
    let slow = w.write(&live, vec![login("a")], slow).unwrap();
    w.write(&live, vec![login("a")], wrote("next")).unwrap();
    drop(live);
    std::thread::scope(|t| {
        t.spawn(|| while w.step(Instant::now()) != Stepped::Idle(None) {});
        on_begun.recv().unwrap();
        let answered = t.spawn(|| w.finish(slow, short));
        std::thread::sleep(short * 4);
        let early = answered.is_finished();
        go.send(()).unwrap();
        assert!(!early, "answered before it was known");
        assert_eq!(answered.join().unwrap(), Ok(Err(StoreError("full".into()))));
    });
    assert_eq!(*store.applied.lock().unwrap(), ["next"]);
}

#[test]
fn live_writes_past_the_bound_are_busy_and_jobs_always_enter() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    let live = outbox.live().unwrap();
    for n in 0..2 {
        w.write(&live, vec![login("a")], wrote(&n.to_string()))
            .unwrap();
    }
    let refused = w.write(&live, vec![login("a")], wrote("late"));
    assert_eq!(refused.err(), Some(Refused::Busy));
    w.push_job(purge(1, "a"));
    drop(live);
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["0", "1", "job 1"]);

    // A store not configured: its writes refused, its jobs done once
    // an install routes them to it.
    let ws: Vec<_> = (StoreName::ALL.iter())
        .map(|n| Writer::<Recorder>::new(*n, None, 2, 1))
        .collect();
    let routed = Arc::new(Outbox::new(
        ws.iter().map(|w| w.clone() as Arc<dyn JobQueue>).collect(),
    ));
    let avatars = &ws[2];
    assert_eq!(avatars.store(), StoreName::Avatars);
    let refused = avatars.write(&routed.live().unwrap(), vec![login("a")], wrote("x"));
    assert_eq!(refused.err(), Some(Refused::NotConfigured));
    let gone = Mailbox::login("a");
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![TxPart::Job(JobSpec::purge(StoreName::Avatars, &gone))],
    };
    let p = routed.commit(&*core, &tx).unwrap();
    let id = p.jobs()[0].id;
    p.install(|_| {});
    assert_eq!(
        avatars.step(Instant::now()),
        Stepped::Job(id, Applied::Done(Told::default()))
    );
    assert_eq!(avatars.flush_done(&*core), Ok(1));
    assert!(core.jobs(StoreName::Avatars, 0).unwrap()[0].done);
}

#[test]
fn a_read_waits_for_what_is_queued_under_its_mailbox_alone() {
    let (outbox, w) = outbox(Arc::new(Recorder::default()));
    w.push_job(purge(1, "a"));
    let live = outbox.live().unwrap();
    let (a, b) = (
        w.read_after(&live, &login("a")).unwrap(),
        w.read_after(&live, &login("b")).unwrap(),
    );
    drop(live);
    assert!(w.job_names(&login("a")) && !w.job_names(&login("b")));
    assert!(!w.read_ready(&a) && w.read_ready(&b));
    assert_eq!(
        w.wait_read(&a, Duration::from_millis(10)),
        Err(Refused::Busy)
    );
    // What is queued after the read does not hold it.
    w.write(&outbox.live().unwrap(), vec![login("a")], wrote("later"))
        .unwrap();
    w.step(Instant::now());
    assert!(w.read_ready(&a));
    assert!(w.wait_read(&a, Duration::ZERO).is_ok());
}

fn job_tx(of: &str) -> StoreTx {
    StoreTx {
        expect: Vec::new(),
        parts: vec![TxPart::Job(JobSpec::purge(
            StoreName::History,
            &Mailbox::login(of),
        ))],
    }
}

/// Whatever leaves the view behind, a step that panics or an install
/// abandoned, tells whoever waits on the outbox going stale once,
/// however many installs end so after it, and one that asks after it is
/// told at once; an install that finishes tells nobody.
#[test]
fn going_stale_is_told_once_however_it_happens() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    type End = fn(Pending);
    let ways: [(&str, End); 3] = [
        ("installed", |p| p.install(|_| {})),
        ("panicked", |p| {
            let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p.install(|_| panic!("in the step"))
            }));
            assert!(died.is_err());
        }),
        ("abandoned", drop),
    ];
    for (way, end) in ways {
        let core = core();
        let (outbox, _w) = outbox(Arc::new(Recorder::default()));
        let told = Arc::new(AtomicUsize::new(0));
        let count = told.clone();
        outbox.when_stale(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
        // Twice, the second on an outbox already stale.
        end(outbox.commit(&*core, &job_tx("a")).unwrap());
        end(outbox.commit(&*core, &job_tx("b")).unwrap());
        let stale = way != "installed";
        assert_eq!(outbox.is_stale(), stale, "{way}");
        assert_eq!(told.load(Ordering::SeqCst), usize::from(stale), "{way}");
        let late = Arc::new(AtomicUsize::new(0));
        let count = late.clone();
        outbox.when_stale(Box::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
        }));
        assert_eq!(
            late.load(Ordering::SeqCst),
            usize::from(stale),
            "{way}: late"
        );
    }
}

#[test]
fn installs_go_in_commit_order_and_an_abandoned_one_holds_nobody() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    let failed = outbox.commit(
        &*core,
        &StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::JobDone(99)],
        },
    );
    assert!(failed.is_err(), "a failed commit takes no place");
    let first = outbox.commit(&*core, &job_tx("a")).unwrap();
    let second = outbox.commit(&*core, &job_tx("b")).unwrap();
    let third = outbox.commit(&*core, &job_tx("c")).unwrap();
    assert_eq!((first.seq(), second.seq(), third.seq()), (1, 2, 3));
    let order = Arc::new(Mutex::new(Vec::new()));
    let later = {
        let order = order.clone();
        std::thread::spawn(move || second.install(|_| order.lock().unwrap().push(2)))
    };
    std::thread::sleep(Duration::from_millis(50));
    assert!(
        order.lock().unwrap().is_empty(),
        "the second waited for the first"
    );
    // The first's step panics: its jobs are queued all the same, the view
    // marked stale, and the installs behind it go on.
    let panicked = std::thread::spawn(move || first.install(|_| panic!("in the step")));
    assert!(panicked.join().is_err());
    later.join().unwrap();
    third.install(|_| order.lock().unwrap().push(3));
    assert_eq!(*order.lock().unwrap(), [2, 3]);
    assert!(outbox.is_stale());
    assert_eq!(outbox.live().err(), Some(Refused::Busy), "stale: no writes");
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["job 1", "job 2", "job 3"]);
}

/// An install dropped before its turn waits for nobody: its jobs are
/// queued in its turn by the install that brings it.
#[test]
fn an_install_dropped_before_its_turn_is_queued_in_it() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    let first = outbox.commit(&*core, &job_tx("a")).unwrap();
    let second = outbox.commit(&*core, &job_tx("b")).unwrap();
    assert!(outbox.live().is_ok());
    let (dropped, gone) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        drop(second);
        let _ = dropped.send(());
    });
    gone.recv_timeout(Duration::from_secs(5))
        .expect("the drop waited for the first install");
    assert_eq!(outbox.live().err(), Some(Refused::Busy));
    first.install(|_| {});
    let third = outbox.commit(&*core, &job_tx("c")).unwrap();
    assert_eq!(
        outbox.next_install(),
        third.seq(),
        "the second's turn taken"
    );
    third.install(|_| {});
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["job 1", "job 2", "job 3"]);
}

/// A store that panics instead of answering.
struct Panicking(Mutex<u32>);

impl JobStore for Panicking {
    fn applied_through(&self, _: StoreName) -> Result<i64, StoreError> {
        Ok(0)
    }
    fn apply_job(&self, _: &Job, _: usize) -> Result<Applied, StoreError> {
        let mut left = self.0.lock().unwrap();
        if *left > 0 {
            *left -= 1;
            drop(left);
            panic!("the store panicked");
        }
        Ok(Applied::Done(Told::default()))
    }
}

#[test]
fn a_panic_in_a_write_or_a_job_is_answered_and_the_writer_goes_on() {
    let w = Writer::new(
        StoreName::History,
        Some(Arc::new(Panicking(Mutex::new(1)))),
        4,
        1,
    );
    let queues: Vec<Arc<dyn JobQueue>> = std::iter::once(w.clone() as Arc<dyn JobQueue>)
        .chain(
            StoreName::ALL[1..]
                .iter()
                .map(|n| Writer::<Panicking>::new(*n, None, 2, 1) as Arc<dyn JobQueue>),
        )
        .collect();
    let outbox = Outbox::new(queues);
    let live = outbox.live().unwrap();
    let panics = w.write(
        &live,
        vec![login("b")],
        Box::new(|_| panic!("in the write")),
    );
    let fine = w.write(&live, vec![login("b")], Box::new(|_| Ok(())));
    drop(live);
    w.push_job(purge(1, "a"));
    let t0 = Instant::now();
    assert_eq!(w.step(t0), Stepped::Live);
    assert!(
        panics.unwrap().recv().unwrap().is_err(),
        "answered with an error"
    );
    assert_eq!(w.step(t0), Stepped::Live);
    assert_eq!(fine.unwrap().recv().unwrap(), Ok(()));
    assert_eq!(w.step(t0), Stepped::Failed(1), "a panicking job fails");
    let later = t0 + Duration::from_secs(120);
    assert_eq!(
        w.step(later),
        Stepped::Job(1, Applied::Done(Told::default())),
        "and is retried"
    );
}

#[test]
fn a_start_replays_what_its_store_missed_and_records_every_job_done() {
    let core = core();
    let commit = |parts| {
        core.commit(&StoreTx {
            expect: Vec::new(),
            parts,
        })
        .unwrap()
    };
    for of in ["a", "b", "c"] {
        commit(job_tx(of).parts);
    }
    commit(vec![TxPart::JobDone(1)]);
    // Applied through 2, which a crash left unrecorded: 3 is replayed,
    // 1 done before is not, and 2 and 3 are recorded done.
    let store = Arc::new(Recorder::default());
    *store.marker.lock().unwrap() = 2;
    replay(&*core, Some(&*store), StoreName::History, 1).unwrap();
    assert_eq!(*store.applied.lock().unwrap(), ["job 3"]);
    let done = |s| core.jobs(s, 0).unwrap().iter().all(|r| r.done);
    assert!(done(StoreName::History));
    // A store not configured holds nobody's place.
    commit(vec![TxPart::Job(JobSpec::purge(
        StoreName::Push,
        &Mailbox::login("a"),
    ))]);
    assert!(!done(StoreName::Push));
    replay::<Recorder>(&*core, None, StoreName::Push, 1).unwrap();
    assert!(done(StoreName::Push));
}

/// A core whose commits all fail, counting them.
struct Refusing(Arc<dyn AccountStore>, std::sync::atomic::AtomicUsize);
impl AccountStore for Refusing {
    fn load(&self) -> Result<crate::account_store::Snapshot, StoreError> {
        self.0.load()
    }
    fn commit_then(
        &self,
        _: &StoreTx,
        _: &mut dyn FnMut(),
    ) -> Result<crate::account_store::Committed, StoreError> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Err(StoreError("down".into()))
    }
    fn jobs(&self, s: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.0.jobs(s, above)
    }
}

#[test]
fn a_flush_that_fails_keeps_what_it_would_have_recorded() {
    let core = core();
    let (_, w) = outbox(Arc::new(Recorder::default()));
    core.commit(&job_tx("a")).unwrap();
    w.push_job(core.jobs(StoreName::History, 0).unwrap()[0].job.clone());
    w.step(Instant::now());
    assert!(w
        .flush_done(&Refusing(core.clone(), Default::default()))
        .is_err());
    assert_eq!(w.flush_done(&*core), Ok(1));
    assert!(core.jobs(StoreName::History, 0).unwrap()[0].done);
}

/// A thread dropping an install in its turn while it holds the install
/// lock shared is not blocked by it: the jobs are queued once it lets go.
#[test]
fn an_install_dropped_in_its_turn_under_a_live_guard_does_not_block() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    let first = outbox.commit(&*core, &job_tx("a")).unwrap();
    let (done, dropped) = std::sync::mpsc::channel();
    let held = outbox.clone();
    std::thread::spawn(move || {
        let live = held.live().unwrap();
        drop(first);
        drop(live);
        let _ = done.send(());
    });
    dropped
        .recv_timeout(Duration::from_secs(5))
        .expect("the drop blocked on the lock its own thread held");
    let second = outbox.commit(&*core, &job_tx("b")).unwrap();
    second.install(|_| {});
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["job 1", "job 2"]);
}

/// A store whose every op takes a while, counting how many run at once.
#[derive(Default)]
struct Slow {
    inside: std::sync::atomic::AtomicUsize,
    most: std::sync::atomic::AtomicUsize,
}

impl Slow {
    fn enter(&self) {
        use std::sync::atomic::Ordering::SeqCst;
        let now = self.inside.fetch_add(1, SeqCst) + 1;
        self.most.fetch_max(now, SeqCst);
        std::thread::sleep(Duration::from_millis(10));
        self.inside.fetch_sub(1, SeqCst);
    }
}

impl JobStore for Slow {
    fn applied_through(&self, _: StoreName) -> Result<i64, StoreError> {
        Ok(0)
    }
    fn apply_job(&self, _: &Job, _: usize) -> Result<Applied, StoreError> {
        self.enter();
        Ok(Applied::Done(Told::default()))
    }
}

#[test]
fn two_threads_stepping_one_writer_never_apply_at_once() {
    let store = Arc::new(Slow::default());
    let w = Writer::new(StoreName::History, Some(store.clone()), 16, 1);
    let queues: Vec<Arc<dyn JobQueue>> = std::iter::once(w.clone() as Arc<dyn JobQueue>)
        .chain(
            StoreName::ALL[1..]
                .iter()
                .map(|n| Writer::<Slow>::new(*n, None, 2, 1) as Arc<dyn JobQueue>),
        )
        .collect();
    let outbox = Outbox::new(queues);
    let live = outbox.live().unwrap();
    for n in 0..6 {
        let op: LiveOp<Slow> = Box::new(|s: &Slow| {
            s.enter();
            Ok(())
        });
        w.write(&live, vec![login(&n.to_string())], op).unwrap();
        w.push_job(purge(n + 1, &format!("j{n}")));
    }
    drop(live);
    let steppers: Vec<_> = (0..2)
        .map(|_| {
            let w = w.clone();
            std::thread::spawn(move || while w.step(Instant::now()) != Stepped::Idle(None) {})
        })
        .collect();
    for s in steppers {
        s.join().expect("a stepper panicked");
    }
    assert_eq!(store.most.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// A writer kept busy still records what it applied, a batch at a time,
/// rather than only once it runs out of work.
#[test]
fn a_busy_writer_records_its_jobs_done_in_batches() {
    let core = core();
    let (_, w) = outbox(Arc::new(Recorder::default()));
    let tx = StoreTx {
        expect: Vec::new(),
        parts: (0..FLUSH_BATCH + 2)
            .map(|n| {
                TxPart::Job(JobSpec::purge(
                    StoreName::History,
                    &Mailbox::login(n.to_string()),
                ))
            })
            .collect(),
    };
    core.commit(&tx).unwrap();
    for row in core.jobs(StoreName::History, 0).unwrap() {
        w.push_job(row.job);
    }
    for _ in 0..FLUSH_BATCH {
        assert!(matches!(
            w.step_and_settle(&*core, Instant::now()),
            Stepped::Job(..)
        ));
    }
    let done = core.jobs(StoreName::History, 0).unwrap();
    assert_eq!(done.iter().filter(|r| r.done).count(), FLUSH_BATCH);
}

/// A busy writer whose settlement failed tries again once its wait is
/// up, not at every step behind it.
#[test]
fn a_busy_writer_waits_to_settle_again_after_a_failure() {
    let core = core();
    let (_, w) = outbox(Arc::new(Recorder::default()));
    let tx = StoreTx {
        expect: Vec::new(),
        parts: (0..FLUSH_BATCH + 4)
            .map(|n| {
                TxPart::Job(JobSpec::purge(
                    StoreName::History,
                    &Mailbox::login(n.to_string()),
                ))
            })
            .collect(),
    };
    core.commit(&tx).unwrap();
    for row in core.jobs(StoreName::History, 0).unwrap() {
        w.push_job(row.job);
    }
    let down = Refusing(core.clone(), Default::default());
    let now = Instant::now();
    for _ in 0..FLUSH_BATCH + 4 {
        w.step_and_settle(&down, now);
    }
    assert_eq!(down.1.load(std::sync::atomic::Ordering::SeqCst), 1);
    w.step_and_settle(&*core, now + std::time::Duration::from_secs(120));
    let done = core.jobs(StoreName::History, 0).unwrap();
    assert!(done.iter().all(|r| r.done), "settled once the wait was up");
}

/// An idle writer whose settlement failed waits to try again too.
#[test]
fn an_idle_writer_waits_to_settle_again_after_a_failure() {
    let core = core();
    let (_, w) = outbox(Arc::new(Recorder::default()));
    core.commit(&job_tx("a")).unwrap();
    w.push_job(core.jobs(StoreName::History, 0).unwrap()[0].job.clone());
    let now = Instant::now();
    w.step(now);
    let down = Refusing(core.clone(), Default::default());
    assert!(!w.settle(&down, now, 1));
    assert!(!w.settle(&down, now, 1));
    assert_eq!(down.1.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(w.settle(&*core, now + Duration::from_secs(120), 1));
    assert!(core.jobs(StoreName::History, 0).unwrap()[0].done);
}

/// An install already waiting its turn when the one before it is
/// abandoned with no thread to be had is woken to queue its jobs.
#[test]
fn an_install_waiting_when_the_one_before_is_left_to_it_goes_on() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    outbox
        .no_threads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first = outbox.commit(&*core, &job_tx("a")).unwrap();
    let second = outbox.commit(&*core, &job_tx("b")).unwrap();
    let (done, installed) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        second.install(|_| {});
        let _ = done.send(());
    });
    // The count rises under the turns lock the wait then releases, so
    // the drop's notice cannot come before the wait.
    let deadline = Instant::now() + Duration::from_secs(5);
    while outbox.waiting.load(std::sync::atomic::Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "the second install never waited");
        std::thread::yield_now();
    }
    drop(first);
    installed
        .recv_timeout(Duration::from_secs(5))
        .expect("the waiting install was never told its turn had come");
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["job 1", "job 2"]);
}

/// With no thread to be had and the install lock held shared by the
/// dropping thread, the drop still returns: the next install queues the
/// abandoned jobs first, once the lock is let go.
#[test]
fn an_install_dropped_in_its_turn_under_a_live_guard_without_a_thread_is_left_to_the_next() {
    let core = core();
    let store = Arc::new(Recorder::default());
    let (outbox, w) = outbox(store.clone());
    outbox
        .no_threads
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let first = outbox.commit(&*core, &job_tx("a")).unwrap();
    let (done, dropped) = std::sync::mpsc::channel();
    let held = outbox.clone();
    std::thread::spawn(move || {
        let live = held.live().unwrap();
        drop(first);
        let _ = done.send(());
        drop(live);
    });
    dropped
        .recv_timeout(Duration::from_secs(5))
        .expect("the drop blocked on the lock its own thread held");
    assert!(
        outbox.live().is_err(),
        "a stale outbox admits no live write"
    );
    let second = outbox.commit(&*core, &job_tx("b")).unwrap();
    let (done, installed) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        second.install(|_| {});
        let _ = done.send(());
    });
    installed
        .recv_timeout(Duration::from_secs(5))
        .expect("the next install waited on a turn nobody took");
    while w.step(Instant::now()) != Stepped::Idle(None) {}
    assert_eq!(*store.applied.lock().unwrap(), ["job 1", "job 2"]);
}

/// A gateway that keeps what it is told of the registry.
#[derive(Default)]
struct Gateway(Mutex<Vec<(bool, Vec<crate::push::Device>)>>);

impl crate::notify::NotificationGateway for Gateway {
    fn notify(&self, _: &crate::notify::Notification<'_>) {}
    fn devices_changed(&self, added: bool, taken: &[crate::push::Device]) {
        self.0.lock().unwrap().push((added, taken.to_vec()));
    }
}

/// A job no install queued, a direct commit's, is queued by the owed
/// tick and applied by its store's writer, and the devices it took are
/// told to the gateway once.
#[test]
fn the_owed_tick_queues_a_job_no_install_did() {
    let push: Arc<dyn PushStore> = Arc::new(crate::push::memory::MemoryDevices::default());
    let bob = Mailbox::login("bob");
    let device = crate::push::Device {
        owner: bob.clone(),
        devid: crate::push::DeviceId::parse("phone-install").unwrap(),
        endpoint: "https://push.example/phone".into(),
        p256dh: [4; 65],
        auth: [9; 16],
        expires: None,
        registered_at: UNIX_EPOCH,
        last_push_at: None,
        delivery_point: None,
        epoch: 0,
    };
    push.register(&device, 8).unwrap();
    let gateway = Arc::new(Gateway::default());
    let store = core();
    let stores = JobStores {
        push: Some(Arc::new(Marked::new(push.clone()))),
        ..JobStores::default()
    };
    let core = crate::Core::new()
        .with_notifications(gateway.clone())
        .with_job_writers(store.clone(), stores);
    store
        .commit(&StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Job(JobSpec::purge(StoreName::Push, &bob))],
        })
        .unwrap();
    let done = || store.jobs(StoreName::Push, 0).unwrap()[0].done;
    let until = Instant::now() + Duration::from_secs(10);
    core.owed_tick();
    while !done() {
        assert!(Instant::now() < until, "the job was never applied");
        std::thread::sleep(Duration::from_millis(5));
        core.owed_tick();
    }
    assert!(push.devices(&bob, UNIX_EPOCH).unwrap().is_empty());
    core.owed_tick();
    assert_eq!(*gateway.0.lock().unwrap(), [(true, vec![device])]);
}

/// A gate a store's call stops at once: it says it has come, then waits
/// to be let go.
struct Gate {
    came: Mutex<Option<std::sync::mpsc::Sender<()>>>,
    go: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl Gate {
    /// The gate, how a test hears a call has come, and lets it go.
    fn new() -> (
        Gate,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Sender<()>,
    ) {
        let (came, on_came) = std::sync::mpsc::channel();
        let (go, on_go) = std::sync::mpsc::channel();
        let gate = Gate {
            came: Mutex::new(Some(came)),
            go: Mutex::new(Some(on_go)),
        };
        (gate, on_came, go)
    }

    fn open() -> Gate {
        Gate {
            came: Mutex::default(),
            go: Mutex::default(),
        }
    }

    fn pass(&self) {
        let (came, go) = (
            self.came.lock().unwrap().take(),
            self.go.lock().unwrap().take(),
        );
        if let (Some(came), Some(go)) = (came, go) {
            came.send(()).unwrap();
            go.recv().unwrap();
        }
    }
}

/// A core whose jobs are read on another connection than its commits:
/// a commit is seen before its `then`. The first commit stops at
/// `landed` between the two, and the first read of the jobs at `read`
/// before it reads.
struct Beside {
    inner: Arc<MemoryDb>,
    landed: Gate,
    read: Gate,
}

impl AccountStore for Beside {
    fn load(&self) -> Result<crate::account_store::Snapshot, StoreError> {
        self.inner.load()
    }
    fn commit_then(
        &self,
        tx: &StoreTx,
        then: &mut dyn FnMut(),
    ) -> Result<crate::account_store::Committed, StoreError> {
        let committed = self.inner.commit(tx)?;
        self.landed.pass();
        then();
        Ok(committed)
    }
    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.read.pass();
        self.inner.jobs(store, above)
    }
}

/// A queue keeping each job it is given.
struct Kept(StoreName, Mutex<Vec<i64>>);

impl JobQueue for Kept {
    fn store(&self) -> StoreName {
        self.0
    }
    fn push_job(&self, job: Job) {
        self.1.lock().unwrap().push(job.id);
    }
    fn holds(&self, id: i64) -> bool {
        self.1.lock().unwrap().contains(&id)
    }
}

fn kept() -> (Arc<Outbox>, Vec<Arc<Kept>>) {
    let kept: Vec<Arc<Kept>> = (StoreName::ALL.iter())
        .map(|s| Arc::new(Kept(*s, Mutex::default())))
        .collect();
    let queues = kept.iter().map(|k| k.clone() as Arc<dyn JobQueue>);
    (Arc::new(Outbox::new(queues.collect())), kept)
}

/// A commit of a push job through `outbox`, on a thread of its own.
fn committing(outbox: &Arc<Outbox>, store: &Arc<Beside>) -> std::thread::JoinHandle<()> {
    let (o, s) = (outbox.clone(), store.clone());
    std::thread::spawn(move || {
        let tx = StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::Job(JobSpec::purge(
                StoreName::Push,
                &Mailbox::login("bob"),
            ))],
        };
        o.commit(&*s, &tx).unwrap().install(|_| {});
    })
}

/// The owed tick's requeue never takes a job whose commit landed during
/// its read and has not yet taken its place, wherever the core reads its
/// jobs from: it queues nothing that round, and the job is queued once,
/// by its install.
#[test]
fn a_requeue_never_takes_a_job_whose_commit_has_no_place_yet() {
    let (landed, on_land, land) = Gate::new();
    let (read, on_read, let_read) = Gate::new();
    let store = Arc::new(Beside {
        inner: Arc::new(MemoryDb::new()),
        landed,
        read,
    });
    let (outbox, kept) = kept();
    let (answered, answer) = std::sync::mpsc::channel();
    let (o, s) = (outbox.clone(), store.clone());
    let tick = std::thread::spawn(move || answered.send(o.requeue(&*s).unwrap()).unwrap());
    on_read.recv().unwrap();
    let committer = committing(&outbox, &store);
    on_land.recv().unwrap();
    let_read.send(()).unwrap();
    let early = answer.recv_timeout(Duration::from_millis(300));
    assert!(
        early.is_err(),
        "requeued {early:?} before the commit's place"
    );
    land.send(()).unwrap();
    committer.join().unwrap();
    tick.join().unwrap();
    assert_eq!(answer.recv().unwrap(), 0);
    let pushed = kept.iter().find(|k| k.0 == StoreName::Push).unwrap();
    assert_eq!(pushed.1.lock().unwrap().len(), 1, "queued once");
}

/// A requeue whose read of the jobs waits on the store holds no commit
/// back: a commit through the outbox meanwhile is made and installed.
#[test]
fn a_commit_never_waits_on_a_requeues_read() {
    let (read, on_read, let_read) = Gate::new();
    let store = Arc::new(Beside {
        inner: Arc::new(MemoryDb::new()),
        landed: Gate::open(),
        read,
    });
    let (outbox, kept) = kept();
    let (o, s) = (outbox.clone(), store.clone());
    let tick = std::thread::spawn(move || o.requeue(&*s).unwrap());
    on_read.recv().unwrap();
    let committer = committing(&outbox, &store);
    let until = Instant::now() + Duration::from_secs(5);
    while !committer.is_finished() {
        assert!(Instant::now() < until, "the commit waited on the read");
        std::thread::sleep(Duration::from_millis(5));
    }
    committer.join().unwrap();
    let_read.send(()).unwrap();
    assert_eq!(tick.join().unwrap(), 0, "the read saw a place taken");
    let pushed = kept.iter().find(|k| k.0 == StoreName::Push).unwrap();
    assert_eq!(pushed.1.lock().unwrap().len(), 1, "queued once");
}

/// A pause at an outbox seam, told when it is reached and let go.
fn pause(
    outbox: &Outbox,
    at: &'static str,
) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (came, on_came) = std::sync::mpsc::channel();
    let (go, on_go) = std::sync::mpsc::channel::<()>();
    let f = move || {
        came.send(()).unwrap();
        on_go.recv().unwrap();
    };
    outbox.seams.lock().unwrap().insert(at, Box::new(f));
    (on_came, go)
}

/// A requeue that noted the places before a commit took one queues
/// nothing once that commit has installed and queued its jobs and not
/// yet advanced its turn: an older pending job queued then would go
/// behind the commit's, for the store's marker to skip.
#[test]
fn a_requeue_queues_nothing_behind_an_install_whose_turn_has_not_advanced() {
    let store = Arc::new(MemoryDb::new());
    let job = |who: &str| StoreTx {
        expect: Vec::new(),
        parts: vec![TxPart::Job(JobSpec::purge(
            StoreName::Push,
            &Mailbox::login(who),
        ))],
    };
    // Written outside the sequence, so no queue holds it.
    store.commit(&job("alice")).unwrap();
    let (outbox, kept) = kept();
    let (noted, after_notes) = pause(&outbox, "requeue noted");
    let (o, s) = (outbox.clone(), store.clone());
    let tick = std::thread::spawn(move || o.requeue(&*s).unwrap());
    noted.recv().unwrap();
    let (queued, advance) = pause(&outbox, "install queued");
    let (o, s) = (outbox.clone(), store.clone());
    let committer = std::thread::spawn(move || o.commit(&*s, &job("bob")).unwrap().install(|_| {}));
    queued.recv().unwrap();
    after_notes.send(()).unwrap();
    assert_eq!(tick.join().unwrap(), 0, "queued behind the install");
    advance.send(()).unwrap();
    committer.join().unwrap();
    let pushed = kept.iter().find(|k| k.0 == StoreName::Push).unwrap();
    assert_eq!(*pushed.1.lock().unwrap(), [2]);
}
