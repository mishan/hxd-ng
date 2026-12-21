//! An [`AccountStore`] that fails its next commits when told to, for what
//! a failed commit leaves.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use super::{AccountStore, Committed, Snapshot, StoreTx};
use crate::inbox::StoreError;
use crate::outbox::{JobRow, StoreName};

pub struct Failing {
    inner: Arc<dyn AccountStore>,
    /// How many of the next commits fail.
    pub fail: AtomicU32,
    /// Counting down to the one commit that fails, at 1; 0 for none.
    nth: AtomicU32,
    failed: AtomicBool,
    before: Mutex<Option<Before>>,
}

type Before = Arc<dyn Fn(&StoreTx) -> bool + Send + Sync>;

impl Failing {
    pub fn new(inner: Arc<dyn AccountStore>) -> Self {
        Failing {
            inner,
            fail: AtomicU32::new(0),
            nth: AtomicU32::new(0),
            failed: AtomicBool::new(false),
            before: Mutex::new(None),
        }
    }

    /// The `n`-th commit from now fails, 1 the next; 0 none.
    pub fn fail_nth(&self, n: u32) {
        self.nth.store(n, Ordering::SeqCst);
        self.failed.store(false, Ordering::SeqCst);
    }

    /// No commit fails from now, whether or not one already did.
    pub fn stop(&self) {
        self.nth.store(0, Ordering::SeqCst);
    }

    /// Each commit from now handed to `f` first, which may hold it, and
    /// failed where `f` answers true: for a commit picked by what it
    /// writes.
    pub fn before_commit(&self, f: impl Fn(&StoreTx) -> bool + Send + Sync + 'static) {
        *self.before.lock().unwrap() = Some(Arc::new(f));
    }

    /// Whether the commit [`Self::fail_nth`] named has failed.
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }
}

impl AccountStore for Failing {
    fn load(&self) -> Result<Snapshot, StoreError> {
        self.inner.load()
    }

    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        let before = self.before.lock().unwrap().clone();
        if before.is_some_and(|f| f(tx)) {
            return Err(StoreError("injected".into()));
        }
        let n = self.nth.load(Ordering::SeqCst);
        if n > 0 {
            self.nth.store(n - 1, Ordering::SeqCst);
            if n == 1 {
                self.failed.store(true, Ordering::SeqCst);
                return Err(StoreError("injected".into()));
            }
        }
        let mut left = self.fail.load(Ordering::SeqCst);
        while left > 0 {
            match (self.fail).compare_exchange(left, left - 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return Err(StoreError("injected".into())),
                Err(now) => left = now,
            }
        }
        self.inner.commit_then(tx, then)
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.inner.jobs(store, above)
    }
}
