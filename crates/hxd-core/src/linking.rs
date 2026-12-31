//! Every change of an account's identity link but a rotation's, as one commit
//! (`docs/proposals/account-store.md` §7.2): the account, what the core
//! keeps under its login or its key, decided and installed under one hold, so that no claim is ever
//! made of a link given up since.

use std::cell::RefCell;
use std::sync::Arc;

use crate::account::{Account, AuthError, LinkOutcome, PreparedImport, UnlinkOutcome};
use crate::account_store::{Answer, Committed, Expect, MetaKey, StoreTx, TxPart};
use crate::accounts::{auth_failed, Accounts, Installed};
use crate::inbox::{Mailbox, StoreError};
use crate::messaging::FriendWrites;
use crate::outbox::{owed, Act, JobKind, StoreName};
use crate::relationships::{Cause, Did, OwedId, Part, Report, Work};
use crate::{AccessBits, AdminError, Core, Uid};

/// How many linked accounts' claims one commit owes.
pub(crate) const CLAIMS: usize = 64;

/// How far the claims owed once have been written.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum ClaimsOwed {
    /// Not read since the start.
    #[default]
    Unread,
    /// Through this login, in order.
    Through(String),
    Done,
}

impl Accounts {
    /// Owe the claims of the next linked accounts after `owed_through`,
    /// answering how many. Under the hold every change of a link takes, so each still
    /// links its key as its claim is written.
    fn owe_claims(
        &self,
        _writing: &FriendWrites<'_>,
        owed_through: &mut ClaimsOwed,
    ) -> Result<usize, StoreError> {
        if *owed_through == ClaimsOwed::Unread {
            let meta = self.store.load()?.meta;
            let read = |key: MetaKey| meta.get(key.as_str());
            *owed_through = match (read(MetaKey::ClaimsOwed), read(MetaKey::ClaimsOwedThrough)) {
                (Some(_), _) => ClaimsOwed::Done,
                (None, through) => ClaimsOwed::Through(
                    through.map_or_else(String::new, |t| String::from_utf8_lossy(t).into_owned()),
                ),
            };
        }
        let ClaimsOwed::Through(after) = &*owed_through else {
            return Ok(0);
        };
        for store in StoreName::ALL {
            let jobs = self.store.jobs(store, 0)?;
            if jobs
                .iter()
                .any(|j| !j.done && j.job.spec.kind() == JobKind::Claim)
            {
                return Ok(0);
            }
        }
        let next = self.linked_after(after, CLAIMS);
        let done = next.len() < CLAIMS;
        let mut tx = StoreTx::default();
        for (login, fp) in &next {
            tx.expect.push(Expect::Links(login.clone(), *fp));
            let claims = owed(Act::Claim { login, fp: *fp });
            tx.parts.extend(claims.into_iter().map(TxPart::Job));
        }
        let through = next
            .last()
            .map_or_else(|| after.clone(), |(l, _)| l.clone());
        tx.parts.push(match done {
            true => TxPart::Meta(MetaKey::ClaimsOwed, b"1".to_vec()),
            false => TxPart::Meta(MetaKey::ClaimsOwedThrough, through.clone().into_bytes()),
        });
        self.commit(&tx)?;
        *owed_through = match done {
            true => ClaimsOwed::Done,
            false => ClaimsOwed::Through(through),
        };
        Ok(next.len())
    }
}

impl Core {
    /// Link `login` to `fp`, by the operator or by a client the account
    /// lets link itself: its mail, message reactions and relationships
    /// claimed for the key, and what an unlink of the key owed settled.
    pub fn account_link(
        &self,
        login: &str,
        fp: &[u8; 32],
        operator: bool,
    ) -> Result<LinkOutcome, AuthError> {
        self.account_link_proving(login, fp, operator, None)
    }

    /// [`Self::account_link`] by the proof session `proving` makes, which
    /// is not ended with the account's others unless it is announced: a
    /// proof that then fails ends it ([`Self::end_if_relinked`]).
    pub fn account_link_proving(
        &self,
        login: &str,
        fp: &[u8; 32],
        operator: bool,
        proving: Option<Uid>,
    ) -> Result<LinkOutcome, AuthError> {
        let accounts = self.served_accounts().map_err(auth_failed)?;
        let with = |login: &str| {
            let settling = self.linking_parts(fp).map_err(auth_failed)?;
            let mut parts = self.claiming(login, fp, settling);
            parts.extend(
                owed(Act::Claim { login, fp: *fp })
                    .into_iter()
                    .map(TxPart::Job),
            );
            Ok(parts)
        };
        self.linking(
            proving,
            |installed| accounts.link_with(login, fp, operator, &with, installed),
            |writing, outcome, owed, _| {
                if let LinkOutcome::Linked(a) = outcome {
                    self.claimed(writing, &Mailbox::identified(&*a.login, *fp), owed);
                    self.forget_news_budget(&Mailbox::login(&*a.login));
                }
            },
        )
    }

    /// Clear the link to `fp`, only from the account `only_if` names where
    /// it names one: what was the key's stays the key's, every block of it
    /// is the account's too, and what only a linked key keeps is owed its
    /// drop.
    pub fn account_unlink(
        &self,
        fp: &[u8; 32],
        only_if: Option<&str>,
    ) -> Result<UnlinkOutcome, AuthError> {
        let accounts = self.served_accounts().map_err(auth_failed)?;
        let with = |login: &str| {
            let cursors = TxPart::InboxUnlinked {
                login: login.to_owned(),
                fp: *fp,
            };
            // Those a rotation half done has yet to bring to the key too.
            let half = accounts.half_rotated(&Mailbox::identified(login, *fp));
            let half = half.into_iter().filter_map(|m| m.fingerprint);
            let keys: Vec<_> = std::iter::once(*fp).chain(half).collect();
            let (mut parts, report) = self.blocks_kept(login, &keys).map_err(auth_failed)?;
            parts.extend(self.unlinking_parts(fp));
            Ok((std::iter::once(cursors))
                .chain(self.relating(parts, report))
                .collect())
        };
        self.linking(
            None,
            |installed| accounts.unlink_with(fp, only_if, &with, installed),
            |writing, outcome, owed, answers| {
                if matches!(outcome, UnlinkOutcome::Unlinked(_)) {
                    for answer in answers {
                        if let Answer::Wrote(did, left) = answer {
                            self.tell_blocks_kept(did, left);
                        }
                    }
                    self.sweep_held(writing, Vec::new(), owed);
                }
            },
        )
    }

    /// The account linking `fp`, or one made linking it, under `proposed`
    /// or a login near it; whether it was made.
    pub fn account_create_linked(
        &self,
        proposed: &str,
        name: &str,
        fp: &[u8; 32],
        access: AccessBits,
    ) -> Result<(Account, bool), AuthError> {
        let accounts = self.served_accounts().map_err(auth_failed)?;
        let with = |_: &str| self.new_link_parts(fp);
        self.linking(
            None,
            |installed| accounts.create_linked_with(proposed, name, fp, access, &with, installed),
            |_, _, _, _| {},
        )
    }

    /// A prepared account made for the operator, with the key it links if
    /// any, `None` where the login has an account and `if_absent` leaves it
    /// be.
    pub fn operator_account_import(
        &self,
        prepared: PreparedImport,
        if_absent: bool,
    ) -> Result<Option<Account>, AdminError> {
        let accounts = self.admin.as_deref().ok_or(AdminError::Unsupported)?;
        let fp = prepared.fingerprint;
        let with = |_: &str| fp.map_or_else(|| Ok(Vec::new()), |fp| self.new_link_parts(&fp));
        self.linking(
            None,
            |installed| accounts.import_with(prepared, if_absent, &with, installed),
            |_, _, _, _| {},
        )
    }

    /// Claim for `fp` what a link left the core file keyed by `login`
    /// alone, made while the server kept no mail or by one that let a
    /// session under no key outlive it, as a login of the account does:
    /// nothing where nothing is, or where the account no longer links the
    /// key. How much mail moved; a claim that fails is the next login's to
    /// make, and no reason to refuse this one.
    pub fn claim_at_login(&self, login: &str, fp: &[u8; 32]) -> Result<usize, StoreError> {
        let accounts = self.served_accounts()?;
        let mail = (self.inbox.as_ref()).map_or(Ok(false), |s| s.claimable(login))?;
        let related = (self.relationships.as_ref()).map_or(Ok(false), |s| s.claimable(login))?;
        if !mail && !related {
            return Ok(0);
        }
        // Held from the decision through the commit, as an unlink holds it,
        // so the key is still the account's when its rows move.
        let writing = self.friend_writes();
        if accounts.key_of(login) != Some(Some(*fp)) {
            return Ok(0);
        }
        accounts.at("claim decided");
        self.claim_by(&writing, login, fp, |parts| {
            let expect = vec![Expect::Links(login.to_owned(), *fp)];
            accounts.commit(&StoreTx { expect, parts })
        })
    }

    /// A claim's parts made by `commit`, told and settled. How much mail
    /// moved.
    pub(crate) fn claim_by(
        &self,
        writing: &FriendWrites<'_>,
        login: &str,
        fp: &[u8; 32],
        commit: impl FnOnce(Vec<TxPart>) -> Result<Committed, StoreError>,
    ) -> Result<usize, StoreError> {
        let sends = self.flushing.lock().unwrap_or_else(|e| e.into_inner());
        let reacting = self.pm_reacting.lock().unwrap_or_else(|e| e.into_inner());
        let committed = commit(self.claiming(login, fp, Vec::new()))?;
        let (mail, owed) = self.tell_claimed(&committed);
        drop((reacting, sends));
        self.claimed(writing, &Mailbox::identified(login, *fp), &owed);
        Ok(mail)
    }

    /// The next batch of the claims owed once: what sessions of an account
    /// left in the separate stores under its bare login after a link that
    /// owed those stores no claim of it. A batch waits for the claims before it to be
    /// done, so one that fails holds back its batch's mailboxes and not
    /// every linked account's.
    pub(crate) fn claims_tick(&self) {
        let Some(accounts) = self.admin.as_deref() else {
            return;
        };
        let mut owed = self.claims.lock().unwrap_or_else(|e| e.into_inner());
        if *owed == ClaimsOwed::Done {
            return;
        }
        match accounts.owe_claims(&self.friend_writes(), &mut owed) {
            Ok(0) => {}
            Ok(n) => tracing::info!("claiming what {n} linked accounts left under their logins"),
            Err(e) => tracing::warn!("owing the linked accounts' claims: {e}"),
        }
    }

    /// The accounts this core serves, if it serves any.
    pub fn accounts(&self) -> Option<Arc<Accounts>> {
        self.admin.clone()
    }

    fn served_accounts(&self) -> Result<&Accounts, StoreError> {
        (self.admin.as_deref()).ok_or_else(|| StoreError("no accounts are served".into()))
    }

    /// The claim of what `login` keeps alone for `fp`, with what its fold
    /// leaves to settle owed and `more` written beside it. None where the
    /// core keeps no mail and no relationships: what the file holds from
    /// when it did is claimed at a login once it does again.
    fn claiming(&self, login: &str, fp: &[u8; 32], more: Vec<Part>) -> Vec<TxPart> {
        if self.inbox.is_none() && self.relationships.is_none() {
            return Vec::new();
        }
        let claim = TxPart::Claim {
            login: login.to_owned(),
            fp: *fp,
        };
        let mut related = vec![Part::Owe(Work::Settle(*fp), Cause::Always)];
        related.extend(more);
        (std::iter::once(claim))
            .chain(self.relating(related, Report::none()))
            .collect()
    }

    /// `parts` as a commit's, where relationships are kept.
    fn relating(&self, parts: Vec<Part>, report: Report) -> Option<TxPart> {
        let kept = self.relationships.is_some() && !parts.is_empty();
        kept.then_some(TxPart::Relationships(parts, report))
    }

    /// What goes with a new account linking `fp`: it has nothing to claim.
    fn new_link_parts(&self, fp: &[u8; 32]) -> Result<Vec<TxPart>, AuthError> {
        let settling = self.linking_parts(fp).map_err(auth_failed)?;
        Ok(self
            .relating(settling, Report::none())
            .into_iter()
            .collect())
    }

    /// `change` made and installed under the locks of every act that reads a
    /// link or writes the core's rows under the mailbox it names, so each
    /// lands wholly before it or after; the sessions it leaves under another
    /// key than their account's end in it, but `proving`. `then` is given
    /// what it owes and answered, under the friendships' hold alone.
    fn linking<T, E>(
        &self,
        proving: Option<Uid>,
        change: impl FnOnce(Installed<'_>) -> Result<T, E>,
        then: impl FnOnce(&FriendWrites<'_>, &T, &[OwedId], &[Answer]),
    ) -> Result<T, E> {
        let _account = self.begin_account_write();
        let writing = self.friend_writes();
        let sends = self.flushing.lock().unwrap_or_else(|e| e.into_inner());
        let reacting = self.pm_reacting.lock().unwrap_or_else(|e| e.into_inner());
        let committed = RefCell::new(None);
        let out = change(&|c| {
            self.follow_links();
            let changed: Vec<&str> = c.rows.accounts.keys().map(String::as_str).collect();
            self.end_relinked(&changed, proving);
            *committed.borrow_mut() = Some(c.clone());
        })?;
        let committed = committed.into_inner().unwrap_or_default();
        let (_, owed) = self.tell_claimed(&committed);
        drop((reacting, sends));
        then(&writing, &out, &owed, &committed.answers);
        Ok(out)
    }

    /// The message reactions a commit's claim lost told, under
    /// `pm_reacting`; how much mail it moved, and what the commit owes.
    fn tell_claimed(&self, committed: &Committed) -> (usize, Vec<OwedId>) {
        let (mut mail, mut owed) = (0, Vec::new());
        for answer in &committed.answers {
            match answer {
                Answer::Claimed(moved) => {
                    self.pm_announce(&moved.lost);
                    mail += moved.mail;
                }
                Answer::Wrote(did, _) => owed.extend(did.iter().filter_map(|d| match d {
                    Did::Owed(id) => Some(*id),
                    _ => None,
                })),
                _ => {}
            }
        }
        (mail, owed)
    }
}

#[cfg(test)]
impl Core {
    /// A login's claim, as [`Core::claim_at_login`] makes one, on a core
    /// that serves no accounts, its stores `db`'s.
    pub(crate) fn claim_on(
        &self,
        db: &crate::account_store::MemoryDb,
        login: &str,
        fp: &[u8; 32],
    ) -> usize {
        use crate::account_store::AccountStore;
        use crate::outbox::JobSpec;
        let mail = self.claim_by(&self.friend_writes(), login, fp, |parts| {
            let expect = Vec::new();
            db.commit(&StoreTx { expect, parts })
        });
        self.follow_job(JobSpec::claim(StoreName::History, login, *fp));
        mail.unwrap()
    }
}
