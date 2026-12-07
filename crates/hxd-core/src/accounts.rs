//! The accounts as the core file holds them, served from memory
//! (`docs/proposals/account-store.md` §5.2, §8): a view built from the
//! store at start and replaced only from what a commit read back, so no
//! login, lookup or mailbox question reads the disk. Passwords are
//! verified through the [`Verifier`]'s bound, HOPE proofs through the
//! [`HopeSecrets`].
//!
//! The account writes are not served from here yet: each answers that
//! the store does not take it, until they move onto the store's commits.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use crate::access::AccessBits;
use crate::account::resolve::{resolve, Roles};
use crate::account_store::password::{
    self, Hasher, HopeSecrets, PasswordHash, Verifier, VerifyError,
};
use crate::account_store::{AccountStore, Rows, Snapshot, StoreTx, StoredAccount};
use crate::inbox::{Mailbox, StoreError};
use crate::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AdminError, AuthBackend, AuthError,
    LinkCheck, LinkOutcome, Proof, RoleView, UnlinkOutcome, WriteCheck,
};

#[cfg(test)]
mod tests;

/// What a write answers until the writes move onto the store.
const UNWIRED: &str = "account writes are not served from the store yet";

/// How many password verifies run at once: each holds argon2's memory
/// for its run, and a handful already reach the CPU's throughput (§6.1),
/// so more only costs memory and latency.
pub fn verify_running() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get() / 2)
        .clamp(1, 6)
}

/// An account as the view holds it: its rows, and what they resolve to.
struct Entry {
    stored: StoredAccount,
    account: Account,
}

#[derive(Default)]
struct View {
    accounts: HashMap<String, Arc<Entry>>,
    by_fp: HashMap<[u8; 32], String>,
    roles: Arc<Roles>,
}

impl View {
    fn build(snap: Snapshot) -> View {
        let mut view = View {
            roles: Arc::new(snap.roles.into_values().collect()),
            ..View::default()
        };
        for stored in snap.accounts.into_values() {
            view.put(stored);
        }
        view
    }

    fn put(&mut self, stored: StoredAccount) {
        let row = &stored.row;
        let account = resolve(
            row,
            stored.password.is_some(),
            stored.fingerprint,
            &self.roles,
        );
        if let Some(fp) = stored.fingerprint {
            self.by_fp.insert(fp, row.login.clone());
        }
        let entry = Arc::new(Entry { stored, account });
        self.accounts.insert(entry.stored.row.login.clone(), entry);
    }

    fn remove(&mut self, login: &str) {
        if let Some(fp) = self
            .accounts
            .remove(login)
            .and_then(|e| e.stored.fingerprint)
        {
            self.by_fp.remove(&fp);
        }
    }

    /// The next view: this one with each account row `rows` answers as
    /// it now reads. A role's commit would resolve every holder again,
    /// and no commit here writes one yet.
    fn with(&self, rows: &Rows) -> View {
        assert!(rows.roles.is_empty(), "a role written through the view");
        let mut next = View {
            accounts: self.accounts.clone(),
            by_fp: self.by_fp.clone(),
            roles: self.roles.clone(),
        };
        for (login, stored) in &rows.accounts {
            next.remove(login);
            if let Some(stored) = stored {
                next.put(stored.clone());
            }
        }
        next
    }
}

/// The accounts service: the three account traits, answered from the
/// view.
pub struct Accounts {
    store: Arc<dyn AccountStore>,
    view: RwLock<Arc<View>>,
    hasher: Arc<Hasher>,
    verifier: Verifier,
    hope: Option<HopeSecrets>,
    /// The server's own login, which nobody logs in as or looks up.
    reserved: Option<String>,
    /// Held from a rehash's read of the view through its install.
    writes: Mutex<()>,
    /// The logins whose secret did not open, said once a run each.
    unopened: Mutex<HashSet<String>>,
}

impl Accounts {
    /// The accounts `store` holds. At most `running` verifies run at once
    /// and `waiting` more wait; `hope` is given while HOPE is on and its
    /// key opens.
    pub fn open(
        store: Arc<dyn AccountStore>,
        hasher: Arc<Hasher>,
        running: usize,
        waiting: usize,
        hope: Option<HopeSecrets>,
        reserved: Option<&str>,
    ) -> Result<Accounts, StoreError> {
        let view = View::build(store.load()?);
        if hope.is_some() {
            let unsealed = (view.accounts.values())
                .filter(|e| e.stored.password.is_some() && e.stored.hope.is_none())
                .count();
            if unsealed > 0 {
                tracing::info!(
                    "{unsealed} accounts have a password and no HOPE secret: their HOPE \
                     logins are refused until each password is next set"
                );
            }
        }
        Ok(Accounts {
            store,
            view: RwLock::new(Arc::new(view)),
            verifier: Verifier::new(hasher.clone(), running, waiting),
            hasher,
            hope,
            reserved: reserved.map(str::to_ascii_lowercase),
            writes: Mutex::new(()),
            unopened: Mutex::new(HashSet::new()),
        })
    }

    fn view(&self) -> Arc<View> {
        self.view.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The account `login` names, case aside; never the reserved one.
    fn entry(&self, login: &str) -> Option<Arc<Entry>> {
        let login = login.to_ascii_lowercase();
        if self.reserved.as_deref() == Some(login.as_str()) {
            return None;
        }
        self.view().accounts.get(&login).cloned()
    }

    /// The view replaced by one with what a commit made under `_writing`
    /// read back.
    fn install(&self, _writing: &std::sync::MutexGuard<'_, ()>, rows: &Rows) {
        let next = Arc::new(self.view().with(rows));
        *self.view.write().unwrap_or_else(|e| e.into_inner()) = next;
    }

    /// `login`'s hash `from` made again at this build's parameters, from
    /// the password that has just verified against it. The store takes
    /// it only while the account still holds `from`, so a password set
    /// since is kept, with its secret. A login goes on whatever becomes
    /// of it.
    fn rehash(&self, login: &str, given: &[u8], from: &PasswordHash) {
        let parts = match self.verifier.rehash_blocking(login, given, from) {
            Ok(Some(part)) => vec![part],
            Ok(None) => return,
            Err(e) => return tracing::warn!(login, "rehash: {e}"),
        };
        let writing = self.writes.lock().unwrap_or_else(|e| e.into_inner());
        match self.store.commit(&StoreTx {
            expect: Vec::new(),
            parts,
        }) {
            Ok(committed) => self.install(&writing, &committed.rows),
            Err(e) => tracing::info!(login, "rehash not made: {e}"),
        }
    }

    fn plain(&self, login: &str, given: &[u8]) -> Result<Account, AuthError> {
        let entry = self.entry(login);
        let hash = entry.as_ref().and_then(|e| e.stored.password.clone());
        let verified = match self.verifier.verify_blocking(hash.as_ref(), given) {
            Ok(verified) => verified,
            Err(VerifyError::Unreadable) => {
                tracing::warn!(login, "a stored password hash this build does not verify");
                false
            }
            Err(e) => return Err(AuthError::Backend(e.to_string())),
        };
        let entry = entry.ok_or(AuthError::NoSuchAccount)?;
        let s = &entry.stored;
        // An account whose only credential is a linked identity, or a
        // bot, which has none, is not reached by a password, "" included.
        let ok = match &hash {
            _ if s.row.bot => false,
            Some(_) => verified,
            None => given.is_empty() && s.fingerprint.is_none(),
        };
        if !ok {
            return Err(AuthError::BadProof);
        }
        if let Some(h) = hash.filter(|h| !self.hasher.is_current(h)) {
            self.rehash(&entry.account.login, given, &h);
        }
        Ok(entry.account.clone())
    }

    fn keyed(&self, login: &str, check: &dyn Fn(&str) -> bool) -> Result<Account, AuthError> {
        let entry = self.entry(login);
        let Some(entry) = entry else {
            if let Some(h) = &self.hope {
                let _ = h.check(login, None, check);
            }
            return Err(AuthError::NoSuchAccount);
        };
        let s = &entry.stored;
        let ok = match (&self.hope, &s.password) {
            // No secret reaches a bot, whatever its row holds: it costs
            // what a wrong password does.
            (Some(h), _) if s.row.bot => {
                let _ = h.check(&s.row.login, None, check);
                false
            }
            _ if s.row.bot => false,
            (_, None) => s.fingerprint.is_none() && check(""),
            (None, Some(_)) => false,
            (Some(h), Some(_)) => match h.check(&s.row.login, s.hope.as_ref(), check) {
                Ok(ok) => ok,
                Err(password::Unopened) => {
                    let mut said = self.unopened.lock().unwrap_or_else(|e| e.into_inner());
                    if said.insert(s.row.login.clone()) {
                        tracing::warn!(login = %s.row.login, "its HOPE secret does not open");
                    }
                    false
                }
            },
        };
        ok.then(|| entry.account.clone()).ok_or(AuthError::BadProof)
    }
}

impl std::fmt::Debug for Accounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (f.debug_struct("Accounts"))
            .field("accounts", &self.view().accounts.len())
            .field("verifier", &self.verifier)
            .finish_non_exhaustive()
    }
}

/// A login as an account file could be named: what an administrator may
/// ask for by name.
fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 31
        && (login.bytes())
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'@'))
        && !login.starts_with('.')
}

/// An account as the mailbox rule keys it, and what it may do.
fn keyed(account: &Account) -> (Mailbox, AccessBits) {
    let mailbox = match account.identity.fingerprint {
        Some(fp) => Mailbox::identified(account.login.clone(), fp),
        None => Mailbox::login(account.login.clone()),
    };
    (mailbox, account.access)
}

impl AuthBackend for Accounts {
    fn authenticate(&self, login: &str, proof: Proof<'_>) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        match proof {
            Proof::Plain(given) => self.plain(login, given),
            Proof::Keyed(check) => self.keyed(login, check),
        }
    }

    /// The logins a HOPE proof can be for: those with a secret, and those
    /// with no password, which the empty one opens.
    fn logins(&self) -> Result<Vec<String>, AuthError> {
        let view = self.view();
        let mut logins: Vec<String> = (view.accounts.values())
            .filter(|e| e.stored.password.is_none() || e.stored.hope.is_some())
            .map(|e| e.stored.row.login.clone())
            .filter(|l| self.reserved.as_ref() != Some(l))
            .collect();
        logins.sort();
        Ok(logins)
    }

    fn lookup(&self, login: &str) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        let entry = self.entry(login).ok_or(AuthError::NoSuchAccount)?;
        Ok(entry.account.clone())
    }

    fn find_by_fingerprint(&self, fingerprint: &[u8; 32]) -> Result<Option<Account>, AuthError> {
        let view = self.view();
        let login = view.by_fp.get(fingerprint);
        Ok(login.and_then(|l| self.entry(l)).map(|e| e.account.clone()))
    }

    fn link_identity(
        &self,
        _login: &str,
        _fingerprint: &[u8; 32],
        _check: LinkCheck<'_>,
    ) -> Result<LinkOutcome, AuthError> {
        Err(AuthError::Backend(UNWIRED.into()))
    }

    fn unlink_identity(
        &self,
        _fingerprint: &[u8; 32],
        _check: LinkCheck<'_>,
    ) -> Result<UnlinkOutcome, AuthError> {
        Err(AuthError::Backend(UNWIRED.into()))
    }

    fn rotate_link(&self, _from: &[u8; 32], _to: &[u8; 32]) -> Result<Option<Account>, AuthError> {
        Err(AuthError::Backend(UNWIRED.into()))
    }

    fn find_or_create_linked(
        &self,
        _proposed: &str,
        _name: &str,
        _fingerprint: &[u8; 32],
        _access: AccessBits,
        _check: LinkCheck<'_>,
    ) -> Result<(Account, bool), AuthError> {
        Err(AuthError::Backend(UNWIRED.into()))
    }

    fn reserved_by(&self, name: &str) -> Result<Option<String>, AuthError> {
        let entry = self.entry(name).filter(|e| e.account.identity.reserve_name);
        Ok(entry.map(|e| e.account.login.clone()))
    }
}

impl AccountAdmin for Accounts {
    fn read_account(&self, login: &str) -> Result<Account, AdminError> {
        let login = login.to_ascii_lowercase();
        if !valid_login(&login) {
            return Err(AdminError::InvalidLogin);
        }
        let entry = self.entry(&login).ok_or(AdminError::NoSuchAccount)?;
        Ok(entry.account.clone())
    }

    fn list_accounts(&self) -> Result<Vec<Account>, AdminError> {
        let view = self.view();
        let mut all: Vec<Account> = (view.accounts.values())
            .filter(|e| self.reserved.as_ref() != Some(&e.stored.row.login))
            .map(|e| e.account.clone())
            .collect();
        all.sort_by(|a, b| a.login.cmp(&b.login));
        Ok(all)
    }

    fn write_account(
        &self,
        _edit: &AccountEdit,
        _check: WriteCheck<'_>,
    ) -> Result<Account, AdminError> {
        Err(AdminError::Backend(UNWIRED.into()))
    }

    fn delete_account(
        &self,
        _login: &str,
        _check: &dyn Fn(&Account) -> Result<(), AdminError>,
    ) -> Result<(), AdminError> {
        Err(AdminError::Backend(UNWIRED.into()))
    }

    /// What the account's row names, in bit order, then its `[extra]`.
    fn own_keys(&self, login: &str) -> Result<Vec<String>, AdminError> {
        self.read_account(login)?;
        let entry = self.entry(login).ok_or(AdminError::NoSuchAccount)?;
        let row = &entry.stored.row;
        let (mut own, mut raw, mut deny) = (Vec::new(), Vec::new(), Vec::new());
        for (b, on) in &row.access {
            match crate::access::NAMES.iter().find(|(_, n)| n == b) {
                Some((name, _)) => own.push(format!("{name}={on}")),
                None if *on => raw.push(b.to_string()),
                None => deny.push(b.to_string()),
            }
        }
        for (key, bits) in [("raw_bits", raw), ("raw_deny", deny)] {
            if !bits.is_empty() {
                own.push(format!("{key}=[{}]", bits.join(", ")));
            }
        }
        own.extend(row.extra.iter().map(|(k, v)| format!("extra.{k}={v}")));
        Ok(own)
    }

    fn roles(&self) -> Vec<RoleView> {
        let mut all: Vec<RoleView> = self.view().roles.iter().map(|r| r.view()).collect();
        all.sort_by(|a, b| b.position.cmp(&a.position).then(a.name.cmp(&b.name)));
        all
    }
}

impl AccountDirectory for Accounts {
    fn inbox_account(&self, login: &str) -> Option<Mailbox> {
        // An empty login addresses nobody, never the guest.
        let entry = self.entry(login).filter(|e| e.account.has_inbox)?;
        Some(keyed(&entry.account).0)
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        let account = match who.fingerprint {
            // Whatever the account is called now.
            Some(fp) => self.find_by_fingerprint(&fp).ok()??,
            // An unidentified mailbox names an account with no identity:
            // one linked since is addressed by its key.
            None => (self.entry(&who.login))
                .filter(|e| e.stored.fingerprint.is_none())?
                .account
                .clone(),
        };
        account.has_inbox.then_some(account.access)
    }

    fn account(&self, login: &str) -> Option<(Mailbox, AccessBits)> {
        self.entry(login).map(|e| keyed(&e.account))
    }

    fn account_by_login(&self, login: &str) -> Result<Option<(Mailbox, AccessBits)>, StoreError> {
        Ok(self.account(login))
    }

    fn account_by_key(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<(Mailbox, AccessBits)>, StoreError> {
        let found = self.find_by_fingerprint(fingerprint).ok().flatten();
        Ok(found.as_ref().map(keyed))
    }
}
