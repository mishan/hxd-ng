//! Logins by device token, in the password's place: one issued to a
//! login that asked to be remembered, accepted from a later one, and
//! taken away with the sessions it admitted.
//!
//! A token [`stands`](Accounts::token_stands) while its account has the
//! credential and the link it was issued under, which the store sees to,
//! and the linked identity no device epoch floor above the one the token
//! keeps, which is asked here, a floor being no row of the account's. It
//! is asked wherever a token is relied on: at the login, again as its
//! session attaches, and of every session whenever a token may have gone
//! or a floor has risen.
//!
//! A login is issued its token *before* it attaches, so a session holds
//! the one it was given from its first moment, and whatever ends a token
//! finds the session by it. Only an attach that took the token lets it
//! be told.

use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::{Accounts, Entry, STALE};
use crate::account::{AdminError, AuthError, StampedAccount};
use crate::account_store::token::{self, DeviceToken, Selector};
use crate::account_store::StoreTx;
use crate::ending::EndedBy;
use crate::inbox::StoreError;
use crate::roster::{Core, Event, RosterInner, Uid, UserSession};

const DAY: u64 = 24 * 60 * 60;
/// How long a token is good for since a session last held it.
const IDLE: u64 = 30 * DAY;
/// How long since it was issued, however much it is used: with no
/// rotation, all that bounds a copy nobody revokes.
const ABSOLUTE: u64 = 90 * DAY;
/// How old `used_at` grows before it is written again.
const TOUCH: u64 = DAY;
/// How many an account may hold.
pub(crate) const MOST: usize = 10;

const PREFIX: &str = "hxt1.";

/// The token a session attaches with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionToken {
    /// What it logged in by: no session without it.
    Proved(Selector),
    /// Issued to a login its password proved, which goes on without it.
    Issued(Selector),
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digits = s.as_bytes();
    if digits.len() != 2 * N || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// The selector of `given` and the hash of its secret.
fn parse(given: &str) -> Option<(Selector, [u8; 32])> {
    let (selector, secret) = given.strip_prefix(PREFIX)?.split_once('.')?;
    let secret: [u8; 32] = unhex(secret)?;
    Some((unhex(selector)?, Sha256::digest(secret).into()))
}

/// A new token: what the device keeps, its selector and its verifier.
fn mint() -> Result<(String, Selector, [u8; 32]), StoreError> {
    let (mut selector, mut secret) = ([0; 16], [0; 32]);
    for bytes in [&mut selector[..], &mut secret[..]] {
        getrandom::getrandom(bytes).map_err(StoreError::new)?;
    }
    let told = format!("{PREFIX}{}.{}", hex(&selector), hex(&secret));
    Ok((told, selector, Sha256::digest(secret).into()))
}

fn expired(token: &DeviceToken, now: u64) -> bool {
    now >= token.used_at.saturating_add(IDLE) || now >= token.created_at.saturating_add(ABSOLUTE)
}

/// Whether the account may have tokens: one person's, with a password
/// for one to stand in for, as no bot has, whose sessions may outlast a
/// connection.
fn may_remember(entry: &Entry) -> bool {
    entry.stored.password.is_some() && entry.stored.row.login != "guest" && entry.account.can_detach
}

fn stands(entry: &Entry, token: &DeviceToken, floor: &dyn Fn(&[u8; 32]) -> u64) -> bool {
    let floor = entry.stored.fingerprint.as_ref().map_or(0, floor);
    // The credential a second time: the store deletes the tokens of one
    // that changes.
    token.cred_gen == entry.stored.cred_gen && token.floor >= floor
}

impl Accounts {
    fn token_login(
        &self,
        login: &str,
        given: &str,
        now: u64,
        floor: &dyn Fn(&[u8; 32]) -> u64,
    ) -> Result<StampedAccount, AuthError> {
        // Not the token's failure, or its device would forget it.
        if self.outbox().is_stale() {
            return Err(AuthError::Backend(STALE.into()));
        }
        let entry = self.entry(login).ok_or(AuthError::NoSuchAccount)?;
        let (selector, hash) = parse(given).ok_or(AuthError::BadProof)?;
        let token = (entry.stored.tokens.get(&selector)).ok_or(AuthError::BadProof)?;
        let differ = (hash.iter().zip(&token.verifier)).fold(0, |d, (a, b)| d | (a ^ b));
        let good = differ == 0
            && stands(&entry, token, floor)
            && !expired(token, now)
            && may_remember(&entry);
        if !good {
            return Err(AuthError::BadProof);
        }
        Ok(StampedAccount {
            token: Some(SessionToken::Proved(selector)),
            ..entry.stamped()
        })
    }

    /// The devices `login`'s account is remembered on at `now`, the last
    /// used first. A token a reset of the account's identity has taken is
    /// among them until the server deletes it.
    pub fn remembered(&self, login: &str, now: u64) -> Vec<DeviceToken> {
        let tokens = self.entry(login).map(|e| e.stored.tokens.clone());
        let mut live: Vec<_> = (tokens.into_iter().flat_map(|t| t.into_values()))
            .filter(|t| !expired(t, now))
            .collect();
        live.sort_by_key(|t| std::cmp::Reverse((t.used_at, t.created_at)));
        live
    }

    /// Whether a session under `login` may go on by the token. Asked
    /// under the roster lock: memory alone.
    fn token_stands(
        &self,
        login: &str,
        selector: &Selector,
        floor: &dyn Fn(&[u8; 32]) -> u64,
    ) -> bool {
        self.entry(login).is_some_and(|e| {
            (e.stored.tokens.get(selector)).is_some_and(|token| stands(&e, token, floor))
        })
    }

    fn commit_tokens(
        &self,
        parts: Vec<crate::account_store::TxPart>,
        installed: impl FnOnce(),
    ) -> Result<(), StoreError> {
        let expect = Vec::new();
        self.commit_then(&StoreTx { expect, parts }, |_| installed())
            .map(drop)
    }
}

impl Core {
    /// The identity each account with tokens links: its resets take them,
    /// with no session of its here.
    pub fn token_identities(&self) -> Vec<[u8; 32]> {
        let Some(accounts) = self.admin.as_ref() else {
            return Vec::new();
        };
        (accounts.view().accounts.values())
            .filter(|e| !e.stored.tokens.is_empty())
            .filter_map(|e| e.stored.fingerprint)
            .collect()
    }

    fn floor_of(&self, key: &[u8; 32]) -> u64 {
        self.published_floor(key).unwrap_or(0)
    }

    /// Whether a login may be given a token here.
    pub fn remembers_devices(&self) -> bool {
        self.admin.is_some()
    }

    /// A login by the token `given` in its password's place, before its
    /// bans and limits: what it attaches with. A token nobody holds, one
    /// that no longer stands and one not good for this login are one
    /// answer, on which the device forgets it; [`AuthError::Backend`] is
    /// the server's own failure, on which it does not.
    pub fn token_login(&self, login: &str, given: &str) -> Result<StampedAccount, AuthError> {
        let accounts = self.admin.as_ref().ok_or(AuthError::NoSuchAccount)?;
        accounts.token_login(login, given, self.clock.unix(), &|k| self.floor_of(k))
    }

    /// A token for the login that read `read` and asked to be remembered,
    /// before it attaches with it; `None` for an account that may have
    /// none. Past [`MOST`], the one longest unused goes, one no session
    /// holds first. What is answered is the credential its device keeps,
    /// never logged, and told only once an attach has taken it
    /// ([`Self::session_token`]); it is revoked where none does. None for a
    /// login by a token, which would outlive that token's end. Blocks.
    pub fn issue_token(
        &self,
        read: &mut StampedAccount,
        device: Option<String>,
        addr: Option<IpAddr>,
    ) -> Result<Option<String>, StoreError> {
        let (Some(accounts), Some(stamp), None) = (self.admin.as_ref(), read.stamp, read.token)
        else {
            return Ok(None);
        };
        let (login, link) = (&read.account.login, read.account.identity.fingerprint);
        // Most that may have none wait for nobody's write.
        if !accounts.entry(login).is_some_and(|e| may_remember(&e)) {
            return Ok(None);
        }
        // Read before the commit: a reset learned after it is then above
        // what the token keeps.
        let floor = link.as_ref().map_or(0, |k| self.floor_of(k));
        let (told, selector, verifier) = mint()?;
        let writing = accounts.writing()?;
        let Some(entry) = accounts.entry(login).filter(|e| may_remember(e)) else {
            return Ok(None);
        };
        let held = self.held_tokens();
        let mut oldest: Vec<_> = (entry.stored.tokens.iter())
            .map(|(s, t)| (held.contains(s), t.used_at, *s))
            .collect();
        oldest.sort_unstable();
        let past = (oldest.len() + 1).saturating_sub(MOST);
        let mut parts: Vec<_> = (oldest.iter().take(past))
            .map(|(_, _, s)| token::revoke(login, *s))
            .collect();
        let now = self.clock.unix();
        let made = DeviceToken {
            verifier,
            cred_gen: stamp.cred_gen,
            floor,
            device,
            created_at: now,
            used_at: now,
            addr,
        };
        parts.push(token::issue(login, selector, made, link));
        accounts.write_then(&writing, Vec::new(), parts, &|_| self.end_signed_out())?;
        read.token = Some(SessionToken::Issued(selector));
        Ok(Some(told))
    }

    /// The token `uid`'s session holds: after an attach, whether it took
    /// the one it was given.
    pub fn session_token(&self, uid: Uid) -> Option<Selector> {
        self.roster.lock().unwrap().users.get(&uid)?.token
    }

    fn token_admits(&self, login: &str, selector: &Selector) -> bool {
        (self.admin.as_ref())
            .is_some_and(|a| a.token_stands(login, selector, &|k| self.floor_of(k)))
    }

    /// The token an attach under the roster lock gives its session, or
    /// that it has none to stand on.
    pub(crate) fn attach_token(
        &self,
        login: &str,
        token: Option<SessionToken>,
    ) -> Result<Option<Selector>, crate::roster::AttachRefused> {
        match token {
            Some(SessionToken::Proved(s)) if !self.token_admits(login, &s) => Err(
                crate::roster::AttachRefused::Account("its device was signed out"),
            ),
            Some(SessionToken::Proved(s)) => Ok(Some(s)),
            Some(SessionToken::Issued(s)) => Ok(self.token_admits(login, &s).then_some(s)),
            None => Ok(None),
        }
    }

    fn held_tokens(&self) -> std::collections::HashSet<Selector> {
        let r = self.roster.lock().unwrap();
        r.users.values().filter_map(|s| s.token).collect()
    }

    /// End every session whose token no longer stands. Run in the install
    /// of whatever may take a token, and once a floor has risen: a login
    /// attaching after either is judged by what it left.
    pub(crate) fn end_signed_out(&self) {
        let mut r = self.roster.lock().unwrap();
        let out = |s: &UserSession| {
            !s.kicked && (s.token).is_some_and(|t| !self.token_admits(&s.login, &t))
        };
        let uids = r.users.values().filter(|s| out(s)).map(|s| s.info.uid);
        let uids = uids.collect();
        r.sign_out(uids);
    }

    /// Revoke `login`'s token, a login's that was not told it among them.
    /// Blocks.
    pub fn revoke_token(&self, login: &str, selector: Selector) -> Result<(), StoreError> {
        self.revoke_token_then(login, selector, || {})
    }

    /// [`Self::revoke_token`], `first` run in its install before the
    /// sessions the token admitted are ended.
    pub(crate) fn revoke_token_then(
        &self,
        login: &str,
        selector: Selector,
        first: impl FnOnce(),
    ) -> Result<(), StoreError> {
        let Some(accounts) = self.admin.as_ref() else {
            return Ok(());
        };
        accounts.commit_tokens(vec![token::revoke(login, selector)], || {
            first();
            self.end_signed_out();
        })
    }

    /// `uid` logs out, its token revoked with it. An error is the
    /// revocation's: its session stays, so its client knows that its
    /// token does too. Blocks.
    pub fn log_out(&self, uid: Uid) -> Result<(), StoreError> {
        let (login, token, serial) = {
            let mut r = self.roster.lock().unwrap();
            let sess = r.users.get(&uid);
            let holds = sess.and_then(|s| Some((s.login.clone(), s.token?, s.serial)));
            let Some(holds) = holds else {
                r.end_session(uid);
                return Ok(());
            };
            holds
        };
        self.revoke_token_then(&login, token, || {
            let mut r = self.roster.lock().unwrap();
            if r.users.get(&uid).is_some_and(|s| s.serial == serial) {
                r.end_session(uid);
            }
        })
    }

    /// Every token of `login`'s account, or of every account, revoked and
    /// every session of it ended, however it logged in: one with no token
    /// is told it was kicked, which its client takes as an end to logging
    /// in by itself. How many there were. Blocks.
    pub fn sign_out_accounts(&self, login: Option<&str>) -> Result<usize, AdminError> {
        let accounts = self.admin.as_ref().ok_or(AdminError::Unsupported)?;
        let failed = |e: StoreError| AdminError::Backend(e.to_string());
        // Held from the read: a token issued meanwhile would be missed.
        let writing = accounts.writing().map_err(failed)?;
        let logins: Vec<String> = match login {
            Some(login) => {
                let entry = accounts.entry(login).ok_or(AdminError::NoSuchAccount)?;
                vec![entry.stored.row.login.clone()]
            }
            None => (accounts.view().accounts.values())
                .filter(|e| !e.stored.tokens.is_empty())
                .map(|e| e.stored.row.login.clone())
                .collect(),
        };
        let ended = std::cell::Cell::new(0);
        let end = || {
            let mut r = self.roster.lock().unwrap();
            let of = |s: &&UserSession| {
                !s.system && !s.kicked && (login.is_none() || s.login == logins[0])
            };
            let uids: Vec<Uid> = r.users.values().filter(of).map(|s| s.info.uid).collect();
            ended.set(uids.len());
            r.sign_out(uids);
        };
        let parts: Vec<_> = logins.iter().map(|l| token::revoke_all(l)).collect();
        match parts.is_empty() {
            true => end(),
            false => {
                (accounts.write_then(&writing, Vec::new(), parts, &|_| end())).map_err(failed)?
            }
        }
        Ok(ended.get())
    }

    /// The use of each token a session holds written once a day, or of
    /// `only`'s, which a login by token asks for, its session perhaps gone
    /// by the next tick; then the tokens no login may follow deleted, but
    /// one a session holds: that session goes on. A commit that fails leaves
    /// the rest to the next tick, which may find the store less busy.
    /// Blocks.
    pub fn tokens_tick(&self, only: Option<Uid>) {
        let Some(accounts) = self.admin.as_ref() else {
            return;
        };
        let now = self.clock.unix();
        let held: Vec<(String, Selector, Option<IpAddr>)> = {
            let r = self.roster.lock().unwrap();
            (r.users.iter())
                .filter(|(uid, _)| only.is_none_or(|o| o == **uid))
                .filter_map(|(_, s)| Some((s.login.clone(), s.token?, s.addr)))
                .collect()
        };
        let wrote = |what: &str, done: Result<(), StoreError>| {
            if let Err(e) = &done {
                tracing::info!("{what} a device's token: {e}");
            }
            done.is_ok()
        };
        for (login, selector, addr) in held {
            let used = (accounts.entry(&login))
                .and_then(|e| e.stored.tokens.get(&selector).map(|t| t.used_at));
            if used.is_some_and(|at| now >= at.saturating_add(TOUCH)) {
                let at = UNIX_EPOCH + Duration::from_secs(now);
                let parts = vec![token::touch(&login, selector, at, addr)];
                if !wrote("noting the use of", accounts.commit_tokens(parts, || {})) {
                    return;
                }
            }
        }
        if only.is_some() {
            return;
        }
        let held = self.held_tokens();
        for entry in accounts.view().accounts.values() {
            let login = &entry.stored.row.login;
            for (selector, t) in &entry.stored.tokens {
                let dead = expired(t, now) || !stands(entry, t, &|k| self.floor_of(k));
                if dead
                    && !held.contains(selector)
                    && !wrote("deleting", self.revoke_token(login, *selector))
                {
                    return;
                }
            }
        }
    }
}

impl RosterInner {
    /// End `uids`, each that had a token told its device was signed out.
    fn sign_out(&mut self, uids: Vec<Uid>) {
        self.persons_ending(&uids);
        for uid in uids {
            let (by, told) = match self.users.get(&uid).and_then(|s| s.token) {
                Some(_) => (EndedBy::SignedOut, Event::SignedOut),
                None => (EndedBy::Kicked, Event::Kicked),
            };
            self.remember_end(uid, by);
            self.end_told(uid, told);
        }
    }
}
