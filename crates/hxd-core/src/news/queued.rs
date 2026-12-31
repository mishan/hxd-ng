//! The domain's writes to the news under a mailbox, and its reads of one
//! mailbox's rows, each in its place on the store's writer
//! (`crate::outbox`), among the jobs that move or take that mailbox's. On
//! a core with no writers each goes straight to the store. What is under
//! no mailbox, the tree and an article already posted, waits for nothing.

use std::collections::BTreeSet;

use super::{store_failed, NewsError, NewsStore};
use crate::inbox::Mailbox;
use crate::outbox::MailboxKey;
use crate::roster::{Core, Uid};

impl Core {
    /// The write `decide` answers, given the store, as
    /// [`crate::outbox::StoreQueue::write`] makes one.
    pub(super) fn news_write_if<T: Send + 'static, F>(
        &self,
        decide: impl FnOnce() -> Option<(Vec<MailboxKey>, F)>,
    ) -> Result<Option<T>, NewsError>
    where
        F: FnOnce(&dyn NewsStore) -> Result<T, NewsError> + Send + 'static,
    {
        let store = self.news_store()?.clone();
        // What the store refuses is an answer; only a store that fails is
        // the writer's error.
        let decided = || decide().map(|(names, op)| (names, move || Ok(op(&*store))));
        let made = match &self.news_queue {
            Some(q) => q.write(decided),
            None => decided().map(|(_, op)| op()).transpose(),
        };
        (made.map_err(NewsError::from))
            .and_then(Option::transpose)
            .map_err(store_failed)
    }

    /// `op` under the mailbox `uid`'s account has as it is queued.
    pub(super) fn news_write<T: Send + 'static>(
        &self,
        uid: Uid,
        op: impl FnOnce(&dyn NewsStore, &Mailbox) -> Result<T, NewsError> + Send + 'static,
    ) -> Result<T, NewsError> {
        let made = self.news_write_if(|| {
            let of = self.mailbox_now(uid)?;
            let names = vec![MailboxKey::from(&of)];
            Some((names, move |store: &dyn NewsStore| op(store, &of)))
        })?;
        made.ok_or(NewsError::NoSession)
    }

    /// `read` of what is under the mailbox `uid`'s account has, once what
    /// was queued before under it is done: again where a link has moved the
    /// account to another meanwhile, and its rows with it.
    pub(super) fn news_read<T>(
        &self,
        uid: Uid,
        read: impl Fn(&dyn NewsStore, &Mailbox) -> Result<T, NewsError>,
    ) -> Result<T, NewsError> {
        let store = self.news_store()?;
        let mut of = self.mailbox_now(uid).ok_or(NewsError::NoSession)?;
        loop {
            if let Some(q) = &self.news_queue {
                (q.read(&MailboxKey::from(&of))).map_err(|e| store_failed(e.into()))?;
            }
            let answer = read(&**store, &of).map_err(store_failed)?;
            let now = self.mailbox_now(uid).ok_or(NewsError::NoSession)?;
            if now == of {
                return Ok(answer);
            }
            of = now;
        }
    }

    /// The mailboxes whose rows a job is still to move or take.
    pub(super) fn news_moving(&self) -> BTreeSet<MailboxKey> {
        (self.news_queue.as_ref()).map_or_else(BTreeSet::new, |q| q.names_of_jobs())
    }
}
