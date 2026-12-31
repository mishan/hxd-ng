//! The registry with each write and each read of one mailbox's rows in its
//! place on the store's writer (`crate::outbox`), among the jobs that move
//! or take that mailbox's: whoever makes it, the domain or a gateway.
//! Before the writers run, and in a process with none, each goes straight
//! to the store.

use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use super::{Device, PushStore};
use crate::inbox::{Mailbox, StoreError};
use crate::outbox::{MailboxKey, StoreQueue};

pub(crate) struct Queued {
    /// The store itself, for a write already in its place.
    pub(super) store: Arc<dyn PushStore>,
    pub(super) queue: OnceLock<StoreQueue>,
}

impl Queued {
    pub(super) fn new(store: Arc<dyn PushStore>) -> Self {
        Queued {
            store,
            queue: OnceLock::new(),
        }
    }

    /// The write `decide` answers, given the store itself, as
    /// [`StoreQueue::write`] makes one.
    pub(super) fn write_if<T: Send + 'static, F>(
        &self,
        decide: impl FnOnce() -> Option<(Vec<MailboxKey>, F)>,
    ) -> Result<Option<T>, StoreError>
    where
        F: FnOnce(&dyn PushStore) -> Result<T, StoreError> + Send + 'static,
    {
        let store = self.store.clone();
        let decided = || decide().map(|(names, op)| (names, move || op(&*store)));
        match self.queue.get() {
            Some(q) => q.write(decided),
            None => decided().map(|(_, op)| op()).transpose(),
        }
    }

    pub(super) fn write<T: Send + 'static>(
        &self,
        names: Vec<MailboxKey>,
        op: impl FnOnce(&dyn PushStore) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let made = self.write_if(|| Some((names, op)))?;
        Ok(made.expect("a write decided on is made or an error"))
    }
    /// `owner`'s devices, once what was queued before under it is done.
    pub(super) fn devices(
        &self,
        owner: &Mailbox,
        now: SystemTime,
    ) -> Result<Vec<Device>, StoreError> {
        if let Some(q) = self.queue.get() {
            q.read(&MailboxKey::from(owner))?;
        }
        self.store.devices(owner, now)
    }
}
