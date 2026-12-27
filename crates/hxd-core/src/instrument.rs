//! What the server can say about itself under load.
//!
//! Every function here is a no-op unless the `metrics` feature is on, in
//! which case it records through the [`metrics`](https://docs.rs/metrics)
//! facade and whatever recorder the binary installed. Callers never
//! `cfg` anything: the frontends and the stores call these
//! unconditionally, and only this crate and the binary know the feature
//! exists. The metric names live here and nowhere else, so this file is
//! also the catalog `docs/metrics.md` describes.
//!
//! Label values are either `&'static str` or bounded by construction — a
//! transaction type from the wire is labeled only when it is one the
//! server knows, never as the client sent it, because every distinct
//! label value is a series the recorder keeps forever.

use std::ops::{Deref, DerefMut};
use std::sync::{LockResult, Mutex, MutexGuard, PoisonError};

#[cfg(feature = "metrics")]
use std::cell::RefCell;
#[cfg(feature = "metrics")]
use std::collections::HashMap;
#[cfg(feature = "metrics")]
use std::hash::Hash;
#[cfg(feature = "metrics")]
use std::panic::Location;
#[cfg(feature = "metrics")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "metrics")]
use std::thread::LocalKey;
#[cfg(feature = "metrics")]
use std::time::{Duration, Instant};

/// Whether the binary has installed its recorder. Until it has, every
/// handle found records nowhere, and keeping one would keep it doing
/// that for good.
#[cfg(feature = "metrics")]
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Called by the binary once its recorder is the global one, after which
/// the handles found are kept.
pub fn installed() {
    #[cfg(feature = "metrics")]
    INSTALLED.store(true, Ordering::Release);
}

/// The handles one thread has found, by their label values. Finding a
/// handle is most of what recording one value costs (building a key,
/// copying it, hashing and comparing it in a registry every thread
/// shares), and the handle found is the same every time.
#[cfg(feature = "metrics")]
type Handles<K, H> = RefCell<HashMap<K, H>>;

/// `f` applied to the handle `cache` holds for `key`, found by `make` the
/// first time. A thread being torn down, whose cache is already gone,
/// finds it every time.
#[cfg(feature = "metrics")]
fn with_handle<K: Hash + Eq, H>(
    cache: &'static LocalKey<Handles<K, H>>,
    key: K,
    make: impl FnOnce() -> H,
    f: impl FnOnce(&H),
) {
    if !INSTALLED.load(Ordering::Acquire) {
        return f(&make());
    }
    let mut work = Some((make, f));
    let _ = cache.try_with(|c| {
        let (make, f) = work.take().expect("taken once");
        f(c.borrow_mut().entry(key).or_insert_with(make));
    });
    if let Some((make, f)) = work {
        f(&make());
    }
}

/// `metrics::$kind!(name, label => value, ...)` through this thread's
/// cache, the values being `&'static str`, then `f` applied to it. A
/// value is evaluated again when the handle is first found, so each is
/// a plain place, never a call.
#[cfg(feature = "metrics")]
macro_rules! handle {
    (@str $v:expr) => { &'static str };
    (@type histogram) => { metrics::Histogram };
    (@type counter) => { metrics::Counter };
    (@type gauge) => { metrics::Gauge };
    ($kind:ident($name:literal $(, $l:literal => $v:expr)*), $f:expr) => {{
        thread_local! {
            static CACHE: Handles<($(handle!(@str $v),)*), handle!(@type $kind)> =
                RefCell::default();
        }
        with_handle(
            &CACHE,
            ($($v,)*),
            || metrics::$kind!($name $(, $l => $v)*),
            $f,
        )
    }};
}

/// A `std::sync::Mutex` that reports how long each caller waited for it
/// and how long it held it, labeled by the lock's name and by the call
/// site (`#[track_caller]`), so a lock's worst holder is named without an
/// edit at any of its sites.
///
/// `lock()` returns what `Mutex::lock` returns, guard type aside, so
/// `.lock().unwrap()` and `.unwrap_or_else(|e| e.into_inner())` read the
/// same at every site. The hold is recorded after the inner guard is
/// released: the recording is never part of what it measures.
pub struct TimedMutex<T> {
    #[cfg_attr(not(feature = "metrics"), allow(dead_code))]
    name: &'static str,
    inner: Mutex<T>,
}

impl<T> TimedMutex<T> {
    pub const fn named(name: &'static str, value: T) -> Self {
        TimedMutex {
            name,
            inner: Mutex::new(value),
        }
    }

    #[track_caller]
    pub fn lock(&self) -> LockResult<TimedGuard<'_, T>> {
        #[cfg(feature = "metrics")]
        let site = Location::caller();
        #[cfg(feature = "metrics")]
        let asked = Instant::now();
        #[cfg(any(test, feature = "test-support"))]
        let rank = order::taking(self.name, std::panic::Location::caller());
        let wrap = |guard| TimedGuard {
            guard: Some(guard),
            #[cfg(any(test, feature = "test-support"))]
            rank,
            #[cfg(feature = "metrics")]
            held: Held::start(self.name, site, asked),
        };
        match self.inner.lock() {
            Ok(guard) => Ok(wrap(guard)),
            Err(poisoned) => Err(PoisonError::new(wrap(poisoned.into_inner()))),
        }
    }

    /// Whether another holds it now, for a test to know a racer waits.
    #[cfg(any(test, feature = "test-support"))]
    pub fn is_held(&self) -> bool {
        matches!(
            self.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for TimedMutex<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimedMutex")
            .field("name", &self.name)
            .field("inner", &self.inner)
            .finish()
    }
}

/// The name a defaulted lock reports: the protected type's own, without
/// its path. `Core`'s locks are defaulted with it, so a lock's name is
/// the name of what it guards.
impl<T: Default> Default for TimedMutex<T> {
    fn default() -> Self {
        let full = std::any::type_name::<T>();
        let name = full.rsplit("::").next().unwrap_or(full);
        TimedMutex::named(name, T::default())
    }
}

/// The guard [`TimedMutex::lock`] hands out; it derefs to the value.
pub struct TimedGuard<'a, T> {
    /// Always `Some` until `drop` takes it, so that the lock is released
    /// before the hold is recorded.
    guard: Option<MutexGuard<'a, T>>,
    #[cfg(any(test, feature = "test-support"))]
    rank: Option<usize>,
    #[cfg(feature = "metrics")]
    held: Held,
}

impl<T> Deref for TimedGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("guard present until drop")
    }
}

impl<T> DerefMut for TimedGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("guard present until drop")
    }
}

impl<T> Drop for TimedGuard<'_, T> {
    fn drop(&mut self) {
        drop(self.guard.take());
        #[cfg(any(test, feature = "test-support"))]
        order::released(self.rank);
        #[cfg(feature = "metrics")]
        self.held.finish();
    }
}

/// A lock that is not a [`TimedMutex`], ranked in the lock order as one
/// is from its taking until this is dropped: taken just before the lock,
/// dropped with it.
pub(crate) struct Rank {
    #[cfg(any(test, feature = "test-support"))]
    rank: Option<usize>,
}

impl Rank {
    #[track_caller]
    pub(crate) fn taking(_name: &'static str) -> Rank {
        Rank {
            #[cfg(any(test, feature = "test-support"))]
            rank: order::taking(_name, std::panic::Location::caller()),
        }
    }
}

impl Drop for Rank {
    fn drop(&mut self) {
        #[cfg(any(test, feature = "test-support"))]
        order::released(self.rank);
    }
}

/// A thread about to wait on `what`, an answer another thread gives,
/// holding only locks `allowed` names: a wait under any other is a stall
/// the order cannot show, since the waiter takes nothing more.
#[track_caller]
pub(crate) fn waits(_what: &'static str, _allowed: &[&str]) {
    #[cfg(any(test, feature = "test-support"))]
    order::waits(_what, _allowed, std::panic::Location::caller());
}

/// What the desk may be waited on under: `friend_writes` or a room's
/// serial and the bans' writes, but never `pm_reacting`, which the desk
/// never meets, the install lock or the roster.
pub(crate) const DESK_WAITS: &[&str] = &["FriendWriting", "BanWriting", "LogSerial"];

/// What a writer's answer, or a read's place behind it, may be waited on
/// under: nothing ranked.
pub(crate) const WRITER_WAITS: &[&str] = &[];

/// A known violation of the wait order, kept until the part that fixes
/// it: one wait, under the locks it adds to what that wait allows.
#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
pub(crate) struct Excuse {
    pub name: &'static str,
    pub wait: &'static str,
    pub adds: &'static [&'static str],
}

/// Today's rotation waits on the desk for its reactions' rekey under
/// `account_writes` and `rotations`, the one wait the order excuses,
/// until the rotation's moves become jobs of its commit.
pub(crate) const ROTATION_REKEY: Excuse = Excuse {
    name: "a rotation rekeys reactions at the desk under account_writes",
    wait: "the desk",
    adds: &["AccountWrites", "Rotating"],
};

/// `f`, its waits on what `excuse` names let be under the locks it adds,
/// `excuse` one of [`order::ALLOWED`], so the list says what is left.
pub(crate) fn excused<R>(_excuse: &'static Excuse, f: impl FnOnce() -> R) -> R {
    #[cfg(any(test, feature = "test-support"))]
    let _excused = order::Excused::new(_excuse);
    f()
}

/// The lock order of `docs/proposals/account-store.md` §9, asserted at
/// each acquisition in test builds: a lock taken while one at or after
/// it is held panics, naming both and where each was taken, so every
/// suite checks the order without a test that races for the deadlock.
/// A wait on another thread's answer is held to what it may be reached
/// under ([`waits`]).
#[cfg(any(test, feature = "test-support"))]
pub(crate) mod order {
    use std::cell::{Cell, RefCell};
    use std::panic::Location;

    /// By the names the locks report, in the order they are taken.
    const ORDER: &[&str] = &[
        "AccountWrites",
        "RoomWrites",
        "Rotating",
        "FriendWriting",
        "BanWriting",
        "InboxFlush",
        "PmReactions",
        "AnchorWrites",
        "AccountsWrites",
        "LogSerial",
        "Install",
        "RosterInner",
    ];

    /// The waits excused, each until the part it names fixes it.
    pub(crate) const ALLOWED: &[&super::Excuse] = &[&super::ROTATION_REKEY];

    thread_local! {
        static HELD: RefCell<Vec<(usize, &'static Location<'static>)>> =
            const { RefCell::new(Vec::new()) };
        static EXCUSED: Cell<Option<&'static super::Excuse>> = const { Cell::new(None) };
        static STRICT: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) struct Excused(Option<&'static super::Excuse>);

    impl Excused {
        pub(super) fn new(excuse: &'static super::Excuse) -> Self {
            assert!(
                ALLOWED.iter().any(|a| a.name == excuse.name),
                "no such allowed wait: {}",
                excuse.name
            );
            Excused(EXCUSED.replace(Some(excuse)))
        }
    }

    impl Drop for Excused {
        fn drop(&mut self) {
            EXCUSED.set(self.0);
        }
    }

    /// No wait excused on this thread until the answer is dropped: for
    /// the test that shows the checker reports an allowed one.
    #[cfg(test)]
    pub(crate) fn strict() -> impl Drop {
        struct Strict(bool);
        impl Drop for Strict {
            fn drop(&mut self) {
                STRICT.set(self.0);
            }
        }
        Strict(STRICT.replace(true))
    }

    pub(super) fn waits(what: &str, allowed: &[&str], site: &'static Location<'static>) {
        let excuse = EXCUSED.get().filter(|e| e.wait == what && !STRICT.get());
        let adds = excuse.map_or(&[][..], |e| e.adds);
        HELD.with_borrow(|held| {
            let refused = |r: &usize| !allowed.contains(&ORDER[*r]) && !adds.contains(&ORDER[*r]);
            if let Some((r, at)) = held.iter().find(|(r, _)| refused(r)) {
                panic!(
                    "wait order: {what} waited on at {site} while {} is held, taken at {at}",
                    ORDER[*r]
                );
            }
        });
    }

    pub(super) fn taking(name: &str, site: &'static Location<'static>) -> Option<usize> {
        let rank = ORDER.iter().position(|n| *n == name)?;
        HELD.with_borrow_mut(|held| {
            if let Some((r, at)) = held.iter().find(|(r, _)| *r >= rank) {
                panic!(
                    "lock order: {name} taken at {site} while {} is held, taken at {at}",
                    ORDER[*r]
                );
            }
            held.push((rank, site));
        });
        Some(rank)
    }

    pub(super) fn released(rank: Option<usize>) {
        let Some(rank) = rank else { return };
        // A thread being torn down has no record left to keep.
        let _ = HELD.try_with(|held| {
            let mut held = held.borrow_mut();
            if let Some(i) = held.iter().rposition(|(r, _)| *r == rank) {
                held.remove(i);
            }
        });
    }
}

/// The clock readings a guard carries. Both are recorded in `finish`,
/// after the lock is released: formatting the site and looking up the
/// histograms is not free, and done while holding the lock it would be
/// counted in the very hold it measures, and paid by every waiter.
#[cfg(feature = "metrics")]
struct Held {
    lock: &'static str,
    site: &'static Location<'static>,
    asked: Instant,
    got: Instant,
}

#[cfg(feature = "metrics")]
impl Held {
    fn start(lock: &'static str, site: &'static Location<'static>, asked: Instant) -> Self {
        Held {
            lock,
            site,
            asked,
            got: Instant::now(),
        }
    }

    fn finish(&self) {
        let held = self.got.elapsed();
        thread_local! {
            static CACHE: Handles<
                (&'static str, &'static Location<'static>),
                (metrics::Histogram, metrics::Histogram),
            > = RefCell::default();
        }
        with_handle(
            &CACHE,
            (self.lock, self.site),
            || {
                let (lock, site) = (self.lock, site_label(self.site));
                (
                    metrics::histogram!("hxd_lock_wait_seconds",
                        "lock" => lock, "site" => site.clone()),
                    metrics::histogram!("hxd_lock_hold_seconds",
                        "lock" => lock, "site" => site),
                )
            },
            |(wait, hold)| {
                wait.record(self.got - self.asked);
                hold.record(held);
            },
        );
    }
}

/// `hxd-core/src/chat.rs:256`: the workspace's `crates/` prefix is the
/// same on every site and says nothing.
#[cfg(feature = "metrics")]
fn site_label(site: &Location<'_>) -> String {
    let file = site.file();
    let file = file.strip_prefix("crates/").unwrap_or(file);
    format!("{file}:{}", site.line())
}

/// Wrap a closure bound for `spawn_blocking` so the pool reports how long
/// it sat queued before a thread took it, and how many are running.
/// `what` names the caller's kind of work, not the call.
pub fn blocking<R>(what: &'static str, f: impl FnOnce() -> R) -> impl FnOnce() -> R {
    #[cfg(feature = "metrics")]
    let queued = Instant::now();
    move || {
        #[cfg(feature = "metrics")]
        let _running = {
            handle!(histogram("hxd_blocking_queue_seconds", "what" => what), |h| {
                h.record(queued.elapsed())
            });
            InFlight::enter()
        };
        #[cfg(not(feature = "metrics"))]
        let _ = what;
        f()
    }
}

/// `hxd_blocking_in_flight`, decremented however the closure ends.
#[cfg(feature = "metrics")]
struct InFlight;

#[cfg(feature = "metrics")]
impl InFlight {
    fn enter() -> Self {
        handle!(gauge("hxd_blocking_in_flight"), |h| h.increment(1.0));
        InFlight
    }
}

#[cfg(feature = "metrics")]
impl Drop for InFlight {
    fn drop(&mut self) {
        handle!(gauge("hxd_blocking_in_flight"), |h| h.decrement(1.0));
    }
}

/// A started clock, or nothing at all without the feature.
#[derive(Clone, Copy)]
pub struct Timer {
    #[cfg(feature = "metrics")]
    at: Instant,
}

impl Timer {
    pub fn start() -> Self {
        Timer {
            #[cfg(feature = "metrics")]
            at: Instant::now(),
        }
    }

    #[cfg(feature = "metrics")]
    fn elapsed(self) -> Duration {
        self.at.elapsed()
    }
}

/// One event fanned out to `recipients` sessions, under the roster lock.
pub fn fanout(event: &'static str, recipients: usize, took: Timer) {
    #[cfg(feature = "metrics")]
    {
        handle!(histogram("hxd_fanout_seconds", "event" => event), |h| h.record(took.elapsed()));
        handle!(histogram("hxd_fanout_recipients", "event" => event), |h| {
            h.record(recipients as f64)
        });
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (event, recipients, took);
}

/// Where an outbox put an event.
#[derive(Clone, Copy)]
pub enum Pushed {
    /// Onto an attached connection's channel.
    Live,
    /// Into a detached session's replay buffer.
    Buffered,
    /// Nowhere, and lost to it: a detached session's buffer was already
    /// broken or broke on this one, or its connection fell a whole
    /// channel behind.
    Dropped,
    /// Nowhere, and nobody was reading: a connection that is going and
    /// has not said so yet, or the server account, which reads nothing.
    Closed,
}

/// Events pushed, tallied by the caller and recorded once: a fan-out
/// runs under the roster lock, and one recorder lookup per recipient
/// there would be paid by everyone waiting for it.
#[derive(Clone, Copy, Default)]
pub struct Tally {
    live: u64,
    buffered: u64,
    dropped: u64,
    closed: u64,
}

impl Tally {
    pub fn add(&mut self, to: Pushed) {
        match to {
            Pushed::Live => self.live += 1,
            Pushed::Buffered => self.buffered += 1,
            Pushed::Dropped => self.dropped += 1,
            Pushed::Closed => self.closed += 1,
        }
    }

    pub fn record(self) {
        #[cfg(feature = "metrics")]
        for (sink, n) in [
            ("live", self.live),
            ("buffered", self.buffered),
            ("dropped", self.dropped),
            ("closed", self.closed),
        ] {
            if n > 0 {
                handle!(counter("hxd_events_pushed_total", "sink" => sink), |h| h.increment(n));
            }
        }
    }
}

/// An attached session's client fell behind and its connection is
/// dropped: its channel filled (`count`), passed its own byte bound
/// (`own`), or held more than its share of the server's budget once that
/// was spent (`server`, `crate::budget`).
pub fn outbox_lagged(bound: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_outbox_lagged_total", "bound" => bound), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = bound;
}

/// One WAL checkpoint of the database `db`: a `passive` pass and the
/// pages the log held when it began, or a `rewind` that emptied it.
pub fn checkpoint(db: &str, kind: &'static str, took: Timer, wal_pages: u64) {
    #[cfg(feature = "metrics")]
    {
        let db = db.to_owned();
        metrics::histogram!("hxd_sqlite_checkpoint_seconds", "db" => db.clone(), "kind" => kind)
            .record(took.elapsed());
        if kind == "passive" {
            metrics::gauge!("hxd_sqlite_wal_pages", "db" => db).set(wal_pages as f64);
        }
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (db, kind, took, wal_pages);
}

/// A rewind of `db`'s log that a reader held off: a long read on one of
/// the server's own connections to the file, or a reader outside it.
pub fn checkpoint_busy(db: &str) {
    #[cfg(feature = "metrics")]
    metrics::counter!("hxd_sqlite_rewind_busy_total", "db" => db.to_owned()).increment(1);
    #[cfg(not(feature = "metrics"))]
    let _ = db;
}

/// A session kicked for talking faster than it may: `chat` past its
/// chat lines, `spam` past its spam points.
pub fn flood_kick(what: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_flood_kicks_total", "what" => what), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = what;
}

/// A request answered `rate_limited` on `wire`: `requests` past its
/// session's request limit, `news_post` past its account's news
/// posts, `folder` past its folders, `history` and `news_search` past
/// their own.
pub fn rate_limited(wire: &'static str, reason: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_rate_limited_total", "wire" => wire, "reason" => reason), |h| {
        h.increment(1)
    });
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, reason);
}

/// A line's reaction summary not sent to a session on `wire`, past what
/// it may be sent of them at once: the line is left to be read again.
pub fn reaction_summary_skipped(wire: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_reaction_summaries_skipped_total", "wire" => wire), |h| {
        h.increment(1)
    });
    #[cfg(not(feature = "metrics"))]
    let _ = wire;
}

/// A login refused because the server was already working on as many as
/// it takes (`Core::admit_login`).
pub fn login_refused_busy() {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_logins_refused_busy_total"), |h| h.increment(1));
}

/// Something refused for coming too fast or too often from one address
/// or account, before any work was done on it: `login` (an address past
/// its failed logins, at one login or at all of them), `account` (a
/// login or resume past its account's connections, or its account's
/// rate), `challenge`
/// (`/identity/challenge`), `fetch` (an avatar or a news image),
/// `upload` (an upload refused before its body was read).
pub fn throttled(what: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_throttled_total", "what" => what), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = what;
}

/// A news feed's poll (`docs/news-feeds.md` §4): `fetched`,
/// `not_modified` or `failed`.
pub fn feed_poll(outcome: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_news_feed_polls_total", "outcome" => outcome), |h| {
        h.increment(1)
    });
    #[cfg(not(feature = "metrics"))]
    let _ = outcome;
}

/// What a feed's import did to its articles.
pub fn feed_items(posted: usize, revised: usize, pruned: u64) {
    #[cfg(feature = "metrics")]
    for (what, n) in [
        ("posted", posted as u64),
        ("revised", revised as u64),
        ("pruned", pruned),
    ] {
        handle!(counter("hxd_news_feed_articles_total", "what" => what), |h| {
            h.increment(n)
        });
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (posted, revised, pruned);
}

/// A detached session's buffer overflowed; its resume will be a resync.
pub fn outbox_broken() {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_outbox_broken_total"), |h| h.increment(1));
}

/// How many items were waiting in a connection's outbound queue when its
/// consumer took the next one. A client that reads slowly shows up here
/// as the tail, long before it shows up anywhere else.
pub fn queue_depth(wire: &'static str, depth: usize) {
    #[cfg(feature = "metrics")]
    handle!(histogram("hxd_outbox_depth", "wire" => wire), |h| h.record(depth as f64));
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, depth);
}

/// Frames and bytes queued for writing across every connection of a
/// wire. Signed: the writer subtracts what it wrote, and what it never
/// will when its connection ends.
pub fn write_queued(wire: &'static str, frames: i64, bytes: i64) {
    #[cfg(feature = "metrics")]
    {
        handle!(gauge("hxd_write_queued_frames", "wire" => wire), |h| h.increment(frames as f64));
        handle!(gauge("hxd_write_queued_bytes", "wire" => wire), |h| h.increment(bytes as f64));
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, frames, bytes);
}

/// One write to a socket, from the call to the flush: a peer that stops
/// reading turns into time spent here.
pub fn socket_write(wire: &'static str, took: Timer) {
    #[cfg(feature = "metrics")]
    handle!(histogram("hxd_socket_write_seconds", "wire" => wire), |h| h.record(took.elapsed()));
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, took);
}

/// Which way a frame went.
#[derive(Clone, Copy)]
pub enum Dir {
    In,
    Out,
}

/// What a frame is, as a label: a name, or a legacy transaction type,
/// which is formatted only the first time a thread records it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind<'a> {
    Name(&'a str),
    Type(u32),
}

/// One frame on a wire. The caller passes a [`Kind`] the server knows,
/// or `Name("other")`: see the module note on label values.
pub fn frame(wire: &'static str, dir: Dir, kind: Kind<'static>, bytes: usize) {
    frames(wire, dir, kind, 1, bytes);
}

/// `count` frames of one kind, `bytes` between them: what one write of a
/// batch records, once per kind in it rather than once per frame, since
/// finding a labeled counter is the cost here and a login storm writes
/// millions of frames.
pub fn frames(wire: &'static str, dir: Dir, kind: Kind<'static>, count: usize, bytes: usize) {
    #[cfg(feature = "metrics")]
    {
        let dir = match dir {
            Dir::In => "in",
            Dir::Out => "out",
        };
        thread_local! {
            static CACHE: Handles<(&'static str, &'static str, Kind<'static>), metrics::Counter> =
                RefCell::default();
        }
        with_handle(
            &CACHE,
            (wire, dir, kind),
            || {
                let kind = match kind {
                    Kind::Name(name) => name.to_owned(),
                    Kind::Type(ty) => ty.to_string(),
                };
                metrics::counter!("hxd_frames_total", "wire" => wire, "dir" => dir, "type" => kind)
            },
            |h| h.increment(count as u64),
        );
        handle!(counter("hxd_frame_bytes_total", "wire" => wire, "dir" => dir), |h| {
            h.increment(bytes as u64)
        });
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, dir, kind, count, bytes);
}

/// From the first byte of a connection to a session on the roster.
/// `auth` is how it logged in: `guest`, `password`, `identity`, `resume`.
pub fn login(wire: &'static str, auth: &'static str, took: Timer) {
    #[cfg(feature = "metrics")]
    handle!(histogram("hxd_login_seconds", "wire" => wire, "auth" => auth), |h| {
        h.record(took.elapsed())
    });
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, auth, took);
}

/// A connection ended, and why.
pub fn disconnect(wire: &'static str, reason: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_disconnects_total", "wire" => wire, "reason" => reason), |h| {
        h.increment(1)
    });
    #[cfg(not(feature = "metrics"))]
    let _ = (wire, reason);
}

/// One call into the media plane, made under the roster lock.
pub fn voice_call(op: &'static str, took: Timer) {
    #[cfg(feature = "metrics")]
    handle!(histogram("hxd_voice_media_seconds", "op" => op), |h| h.record(took.elapsed()));
    #[cfg(not(feature = "metrics"))]
    let _ = (op, took);
}

/// A voice operation refused because the session had spent its
/// allowance (`crate::voice::VoiceLimits`): `join` or `video`.
pub fn voice_refused(what: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_voice_refused_total", "what" => what), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = what;
}

/// Inbound RTP the SFU dropped for arriving faster than its stream may:
/// `packets` of `stream` (`audio`, `camera`, `screen`).
pub fn voice_policed(stream: &'static str, packets: u64) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_voice_policed_packets_total", "stream" => stream), |h| {
        h.increment(packets)
    });
    #[cfg(not(feature = "metrics"))]
    let _ = (stream, packets);
}

/// A stream the SFU ended for staying far over its rate: the session,
/// for `audio`, or the publication, for `camera` or `screen`.
pub fn voice_policed_end(stream: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_voice_policed_ends_total", "stream" => stream), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = stream;
}

/// A client's trickled ICE candidate the SFU ignored because the session
/// already holds as many as it takes.
pub fn voice_ice_ignored() {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_voice_ice_ignored_total"), |h| h.increment(1));
}

/// A file transfer in progress, `download` or `upload`, until the guard
/// drops.
pub fn transfer_open(dir: &'static str) -> Open {
    #[cfg(feature = "metrics")]
    handle!(gauge("hxd_transfers_open", "dir" => dir), |h| h.increment(1.0));
    #[cfg(not(feature = "metrics"))]
    let _ = dir;
    Open {
        #[cfg(feature = "metrics")]
        dir,
    }
}

/// [`transfer_open`]'s guard.
#[must_use = "the transfer counts as open until this drops"]
pub struct Open {
    #[cfg(feature = "metrics")]
    dir: &'static str,
}

#[cfg(feature = "metrics")]
impl Drop for Open {
    fn drop(&mut self) {
        handle!(gauge("hxd_transfers_open", "dir" => self.dir), |h| h.decrement(1.0));
    }
}

/// A server link established, `took` after its session began, counted as
/// up until the guard drops.
pub fn link_up(took: Timer) -> LinkUp {
    #[cfg(feature = "metrics")]
    {
        handle!(histogram("hxd_link_establish_seconds"), |h| h
            .record(took.elapsed()));
        handle!(gauge("hxd_links_up"), |h| h.increment(1.0));
    }
    #[cfg(not(feature = "metrics"))]
    let _ = took;
    LinkUp(())
}

/// [`link_up`]'s guard.
#[must_use = "the link counts as up until this drops"]
pub struct LinkUp(());

#[cfg(feature = "metrics")]
impl Drop for LinkUp {
    fn drop(&mut self) {
        handle!(gauge("hxd_links_up"), |h| h.decrement(1.0));
    }
}

/// A server link ended, established or not, and why: the link session's
/// own label, whichever side dialed.
pub fn link_end(reason: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_link_ends_total", "reason" => reason), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = reason;
}

/// A link queue that could not take the next item: `feed`, the core's
/// one export feed, after which every link starts over; `export`, one
/// link's share of it, or `relay`, what other links pass on through it,
/// after which that link does.
pub fn link_lagged(queue: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_link_lagged_total", "queue" => queue), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = queue;
}

/// Something a peer sent or a local user asked of one, not carried out
/// for a bound: `chat`, a ghost's line past the lines waiting to be
/// logged; `ghost`, a user past the ghost bounds or the uids; `request`,
/// a request past those a link may have waiting.
pub fn link_dropped(what: &'static str) {
    #[cfg(feature = "metrics")]
    handle!(counter("hxd_link_dropped_total", "what" => what), |h| h.increment(1));
    #[cfg(not(feature = "metrics"))]
    let _ = what;
}

/// How many items were waiting in a link queue (`feed`, `export`,
/// `relay`, `chat`) when its consumer woke for the next one: once for
/// all it then takes together.
pub fn link_queue_depth(queue: &'static str, depth: usize) {
    #[cfg(feature = "metrics")]
    handle!(histogram("hxd_link_queue_depth", "queue" => queue), |h| h.record(depth as f64));
    #[cfg(not(feature = "metrics"))]
    let _ = (queue, depth);
}

/// A peer's snapshot of `users`, applied here in `took`: every ghost it
/// shows, changes or parts, told to every local session.
pub fn link_snapshot(users: usize, took: Timer) {
    #[cfg(feature = "metrics")]
    {
        handle!(histogram("hxd_link_snapshot_seconds"), |h| h
            .record(took.elapsed()));
        handle!(histogram("hxd_link_snapshot_users"), |h| h
            .record(users as f64));
    }
    #[cfg(not(feature = "metrics"))]
    let _ = (users, took);
}

/// A gauge whose value the binary reads at scrape time rather than one
/// kept up to date as things happen.
pub fn gauge(name: &'static str, labels: &[(&'static str, &'static str)], value: f64) {
    #[cfg(feature = "metrics")]
    metrics::gauge!(name, labels).set(value);
    #[cfg(not(feature = "metrics"))]
    let _ = (name, labels, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Guarded(u32);

    #[test]
    fn a_defaulted_lock_is_named_for_what_it_guards() {
        let m = TimedMutex::<Guarded>::default();
        assert_eq!(m.name, "Guarded");
        *m.lock().unwrap() = Guarded(7);
        assert_eq!(m.lock().unwrap().0, 7);
    }

    /// Taken in order, and again once the later one is let go, they are
    /// let be; the earlier taken under the later is refused.
    #[test]
    fn a_lock_taken_under_one_after_it_in_the_order_panics() {
        let (account, roster) = (
            TimedMutex::named("AccountWrites", ()),
            TimedMutex::named("RosterInner", ()),
        );
        {
            let _a = account.lock().unwrap();
            let _r = roster.lock().unwrap();
        }
        let r = roster.lock().unwrap();
        drop(r);
        let _a = account.lock().unwrap();
        drop(_a);
        let _r = roster.lock().unwrap();
        let taken = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(account.lock());
        }));
        let message = taken.expect_err("account_writes under the roster");
        let message = message.downcast_ref::<String>().unwrap();
        assert!(
            message.starts_with("lock order: AccountWrites"),
            "{message}"
        );
    }

    /// Each wait point is held to what it may be reached under: the
    /// desk under `friend_writes`, the bans' writes or a room's serial,
    /// never under `account_writes` or the install lock; a writer's
    /// answer under nothing ranked. Each is let be with nothing held.
    #[test]
    fn each_wait_is_refused_under_a_lock_it_may_not_be_reached_under() {
        let lock = |name| TimedMutex::named(name, ());
        let (accounts, friends, logs) = (
            lock("AccountWrites"),
            lock("FriendWriting"),
            lock("LogSerial"),
        );
        let refused = |f: &dyn Fn()| {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let got = got.expect_err("the wait refused");
            got.downcast_ref::<String>().unwrap().clone()
        };
        waits("the desk", DESK_WAITS);
        waits("a writer's answer", WRITER_WAITS);
        {
            let _f = friends.lock().unwrap();
            let _s = logs.lock().unwrap();
            waits("the desk", DESK_WAITS);
        }
        let _s = logs.lock().unwrap();
        let said = refused(&|| waits("a writer's answer", WRITER_WAITS));
        assert!(said.starts_with("wait order: a writer's answer"), "{said}");
        drop(_s);
        let _a = accounts.lock().unwrap();
        let said = refused(&|| waits("the desk", DESK_WAITS));
        assert!(said.contains("while AccountWrites is held"), "{said}");
        drop(_a);
        let _install = Rank::taking("Install");
        let said = refused(&|| waits("the desk", DESK_WAITS));
        assert!(said.contains("while Install is held"), "{said}");
    }

    /// The install lock is ranked between the account locks and the
    /// roster: an account lock taken under it is refused.
    #[test]
    #[should_panic(expected = "lock order: AccountWrites taken")]
    fn an_account_lock_taken_under_the_install_lock_panics() {
        let _install = Rank::taking("Install");
        drop(TimedMutex::named("AccountWrites", ()).lock());
    }

    /// Today's rotation waits on the desk under `account_writes`, the one
    /// wait excused by name: let be as it stands, and reported once the
    /// excuse is refused.
    #[test]
    fn the_rotations_wait_on_the_desk_is_reported_without_its_excuse() {
        let core = crate::Core::new();
        core.rotate_identity(&[1; 32], &[2; 32]).unwrap();
        let _strict = order::strict();
        let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(core.rotate_identity(&[3; 32], &[4; 32]));
        }));
        let got = got.expect_err("the wait reported");
        let said = got.downcast_ref::<String>().unwrap();
        assert!(
            said.starts_with("wait order: the desk waited on")
                && said.contains("while AccountWrites is held"),
            "{said}"
        );
    }

    /// An excuse adds its locks to its own wait alone: under it, another
    /// wait, or its own under a lock it does not add, is still refused.
    #[test]
    fn an_excused_wait_is_let_be_under_what_it_adds_alone() {
        let refused = |f: &dyn Fn()| {
            let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let got = got.expect_err("the wait refused");
            got.downcast_ref::<String>().unwrap().clone()
        };
        excused(&ROTATION_REKEY, || {
            let accounts = TimedMutex::named("AccountWrites", ());
            let _a = accounts.lock().unwrap();
            waits("the desk", DESK_WAITS);
            let said = refused(&|| waits("a writer's answer", WRITER_WAITS));
            assert!(said.contains("while AccountWrites is held"), "{said}");
            drop(_a);
            let _install = Rank::taking("Install");
            let said = refused(&|| waits("the desk", DESK_WAITS));
            assert!(said.contains("while Install is held"), "{said}");
        });
    }

    #[test]
    fn a_poisoned_lock_still_hands_out_its_value() {
        let m = std::sync::Arc::new(TimedMutex::named("t", 1u32));
        let m2 = m.clone();
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            panic!("poison it");
        })
        .join();
        let g = m.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(*g, 1);
    }

    #[test]
    fn blocking_runs_the_closure() {
        assert_eq!(blocking("test", || 41 + 1)(), 42);
    }
}
