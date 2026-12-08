//! An [`AccountStore`] that fails its next commits when told to, for what
//! a failed commit leaves.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use super::{AccountStore, Committed, Snapshot, StoreTx};
use crate::inbox::StoreError;
use crate::outbox::{JobRow, StoreName};

pub struct Failing {
    inner: Arc<dyn AccountStore>,
    /// How many of the next commits fail.
    pub fail: AtomicU32,
}

impl Failing {
    pub fn new(inner: Arc<dyn AccountStore>) -> Self {
        Failing {
            inner,
            fail: AtomicU32::new(0),
        }
    }
}

impl AccountStore for Failing {
    fn load(&self) -> Result<Snapshot, StoreError> {
        self.inner.load()
    }

    fn commit_then(&self, tx: &StoreTx, then: &mut dyn FnMut()) -> Result<Committed, StoreError> {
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
