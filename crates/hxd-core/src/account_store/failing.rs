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
        let fail = self.fail.load(Ordering::SeqCst);
        if fail > 0 {
            self.fail.store(fail - 1, Ordering::SeqCst);
            return Err(StoreError("injected".into()));
        }
        self.inner.commit_then(tx, then)
    }

    fn jobs(&self, store: StoreName, above: i64) -> Result<Vec<JobRow>, StoreError> {
        self.inner.jobs(store, above)
    }
}
