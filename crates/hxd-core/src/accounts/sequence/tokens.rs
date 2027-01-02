//! The tokens a run's devices were told, held to a model that knows only
//! what should take one: a commit that moves its account's credential or
//! link or ends the account, a reset of the key it links, and the acts
//! that sign a device out. After every step each token ever told is
//! presented, and must log its account in exactly while nothing has taken
//! it; and every session that stands on a token stands on one not taken.

use std::collections::HashMap;

use super::{Act, Run, Session, LOGINS, SESSIONS};
use crate::account::{AuthBackend, StampedAccount};
use crate::account_store::token::Selector;
use crate::account_store::Snapshot;
use crate::accounts::SessionToken;

struct Token {
    login: &'static str,
    selector: Selector,
    /// What its device keeps.
    secret: String,
    /// Whether an attach took it, so that its device was told it.
    told: bool,
    taken: bool,
}

#[derive(Default)]
pub(super) struct Tokens {
    all: Vec<Token>,
    /// The device epoch floors learned, which a start reads again.
    floors: HashMap<[u8; 32], u64>,
}

impl Tokens {
    /// A commit's change of the accounts.
    pub(super) fn follow(&mut self, before: &Snapshot, after: &Snapshot) {
        for t in &mut self.all {
            let of = |s: &Snapshot| {
                (s.accounts.get(t.login)).map(|a| (a.cred_gen, a.fingerprint, a.created_at))
            };
            let now = of(after);
            t.taken |= now.is_none() || now != of(before);
        }
    }

    fn take(&mut self, which: impl Fn(&Token) -> bool) {
        for t in self.all.iter_mut().filter(|t| which(t)) {
            t.taken = true;
        }
    }
}

/// What lands in the middle of a login that has to do with a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Race {
    Act(Act),
    SignOut,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStep {
    /// A password login that asks to be remembered, with what lands
    /// between its read and the issue, and between the issue and its
    /// attach.
    Remember(Option<Race>, Option<Race>),
    /// A login by the token its device was last told, and what lands
    /// between its check and its attach.
    Login(Option<Race>),
    /// Of the newest session.
    Logout,
    DeviceEnd,
    SignOut,
    Reset,
}

pub const REMEMBER: u32 = 0;
pub const LOGIN: u32 = 1;
pub const LOGOUT: u32 = 2;
pub const DEVICE_END: u32 = 3;
pub const SIGN_OUT: u32 = 4;
pub const RESET: u32 = 5;
/// [`REMEMBER`], what lands doing so before the issue.
pub const REMEMBER_LATE: u32 = 6;

/// The variant of [`TokenStep::of`] that is `step` with the `race`-th act
/// landing in it.
pub const fn racing(step: u32, race: u32) -> u32 {
    step + 8 * (race + 1)
}

impl TokenStep {
    pub fn of(v: u32) -> TokenStep {
        let race = match v / 8 % 8 {
            0 => None,
            1 => Some(Race::Act(Act::Password(v / 64))),
            2 => Some(Race::Act(Act::Link)),
            3 => Some(Race::SignOut),
            4 => Some(Race::Reset),
            5 => Some(Race::Act(Act::Delete)),
            6 => Some(Race::Act(Act::Unlink)),
            _ => Some(Race::Act(Act::Edit(v / 64))),
        };
        match v % 8 {
            LOGIN | 7 => TokenStep::Login(race),
            LOGOUT => TokenStep::Logout,
            DEVICE_END => TokenStep::DeviceEnd,
            SIGN_OUT => TokenStep::SignOut,
            RESET => TokenStep::Reset,
            REMEMBER_LATE => TokenStep::Remember(race, None),
            _ => TokenStep::Remember(None, race),
        }
    }
}

impl Run {
    fn tokens(&self) -> std::sync::MutexGuard<'_, Tokens> {
        self.planned.tokens.lock().unwrap()
    }

    /// The floors kept in the store read into a core just started.
    pub(super) fn floors_again(&self) {
        for (key, floor) in &self.tokens().floors {
            self.core.raise_floor(*key, *floor);
        }
    }

    pub(super) fn token_step(&mut self, step: TokenStep, who: usize) -> Result<(), String> {
        match step {
            TokenStep::Remember(before, after) => self.remember(who, before, after),
            TokenStep::Login(race) => self.token_login(who, race),
            TokenStep::Logout => self.checked(|run| {
                let uid = run.uid_of(who).ok_or("no session")?;
                let token = run.core.session_token(uid);
                run.core.log_out(uid).map_err(|e| e.0)?;
                run.tokens().take(|t| Some(t.selector) == token);
                assert!(run.core.session_serial(uid).is_none(), "it logged out");
                Ok(())
            }),
            TokenStep::DeviceEnd => self.checked(|run| {
                let uid = run.uid_of(who).ok_or("no session")?;
                let token = run.core.session_token(uid);
                let device = run.core.roster.lock().unwrap().users[&uid].device;
                (run.core.device_end(uid, device)).map_err(|e| format!("{e:?}"))?;
                run.tokens().take(|t| Some(t.selector) == token);
                Ok(())
            }),
            TokenStep::SignOut => self.race_with(Race::SignOut, who),
            TokenStep::Reset => self.race_with(Race::Reset, who),
        }
    }

    fn race_with(&mut self, race: Race, who: usize) -> Result<(), String> {
        let login = LOGINS[who];
        match race {
            Race::Act(act) => self.checked(|run| run.act(act, who)),
            Race::SignOut => self.checked(|run| {
                let ended =
                    (run.core.sign_out_accounts(Some(login))).map_err(|e| format!("{e:?}"))?;
                run.tokens().take(|t| t.login == login);
                run.drain();
                let left = run.sessions.iter().filter(|s| s.login == login).count();
                assert_eq!(left, 0, "signed out, {ended} ended");
                Ok(())
            }),
            Race::Reset => {
                let key = self.keys[who];
                let floor = {
                    let mut tokens = self.tokens();
                    let floor = tokens.floors.entry(key).or_default();
                    *floor += 1;
                    *floor
                };
                if self.links(who) {
                    self.tokens().take(|t| t.login == login);
                }
                self.core.raise_floor(key, floor);
                Ok(())
            }
        }
    }

    /// The oldest session of `who`'s ended where it has as many as the run
    /// keeps.
    fn room_for(&mut self, who: usize) {
        let mut of = self.sessions.iter().filter(|s| s.login == LOGINS[who]);
        let (oldest, n) = (of.next().map(|s| s.uid), of.count() + 1);
        if let (Some(oldest), true) = (oldest, n >= SESSIONS) {
            self.core.end_session(oldest);
            self.sessions.retain(|s| s.uid != oldest);
        }
    }

    fn remember(
        &mut self,
        who: usize,
        before: Option<Race>,
        after: Option<Race>,
    ) -> Result<(), String> {
        let login = LOGINS[who];
        let holds = |t: &&Token| t.login == login && !t.taken;
        let held = self.tokens().all.iter().filter(holds).count();
        if held + 1 >= crate::accounts::tokens::MOST {
            return Err("as many as it may have".into());
        }
        self.room_for(who);
        let given = self.passwords[who].clone();
        let mut read = self.read(who, Some(&given))?;
        self.claim(&read.account);
        if let Some(race) = before {
            let _ = self.race_with(race, who);
        }
        let mut told = None;
        let issued = self.checked(|run| {
            told = (run.core.issue_token(&mut read, None, None)).map_err(|e| e.0)?;
            Ok(())
        });
        if let (Ok(()), Some(secret), Some(SessionToken::Issued(selector))) =
            (&issued, &told, read.token)
        {
            self.tokens().all.push(Token {
                login,
                selector,
                secret: secret.clone(),
                told: false,
                taken: false,
            });
        }
        if let Some(race) = after {
            let _ = self.race_with(race, who);
        }
        let token = read.token;
        let attached = self.attach_read(who, read);
        let took = (attached.as_ref().ok()).and_then(|uid| self.core.session_token(*uid));
        if let Some(SessionToken::Issued(selector)) = token {
            if took == Some(selector) {
                let mut tokens = self.tokens();
                let t = tokens.all.iter_mut().find(|t| t.selector == selector);
                t.unwrap().told = true;
            } else {
                let gone = self.core.revoke_token(login, selector).is_ok();
                assert!(gone || self.injected(), "not revoked, and nothing failed");
            }
        }
        attached.map(drop)
    }

    fn token_login(&mut self, who: usize, race: Option<Race>) -> Result<(), String> {
        let login = LOGINS[who];
        let secret = {
            let tokens = self.tokens();
            let last = tokens.all.iter().rfind(|t| t.login == login && t.told);
            last.ok_or("told none")?.secret.clone()
        };
        self.room_for(who);
        let read = (self.core.token_login(login, &secret)).map_err(|e| format!("{e:?}"))?;
        if let Some(race) = race {
            let _ = self.race_with(race, who);
        }
        self.attach_read(who, read).map(drop)
    }

    /// `read`'s session attached and announced. One refused changes and
    /// tells nothing.
    fn attach_read(&mut self, who: usize, read: StampedAccount) -> Result<crate::Uid, String> {
        self.drain();
        let before = self.state();
        let (uid, rx) = match self.attach(read) {
            Ok(attached) => attached,
            Err(refused) => {
                assert_eq!(self.state(), before, "a refused attach left a change");
                assert_eq!(self.drain(), 0, "a refused attach told something");
                return Err(format!("{refused:?}"));
            }
        };
        self.core.restore_avatar(uid);
        self.core.announce(uid);
        let told = super::shown(&self.core.session_account(uid).expect("on the roster"));
        self.sessions.push(Session {
            uid,
            login: LOGINS[who].into(),
            rx,
            told,
        });
        Ok(uid)
    }

    pub(super) fn admits_by_tokens_that_stand(&mut self, what: &str) {
        let (mut stood, mut dead, mut held) = (0, 0, 0);
        let tokens = self.tokens();
        for t in tokens.all.iter().filter(|t| t.told) {
            for login in LOGINS {
                let answer = self.core.token_login(login, &t.secret);
                let may = (self.accounts.lookup(login)).is_ok_and(|a| a.can_detach);
                let good = login == t.login && !t.taken && may;
                assert_eq!(
                    answer.is_ok(),
                    good,
                    "{what}: {}'s token as {login}'s, taken: {}, answered {answer:?}",
                    t.login,
                    t.taken
                );
                stood += usize::from(good);
                dead += usize::from(t.taken);
            }
        }
        let r = self.core.roster.lock().unwrap();
        for s in r.users.values().filter(|s| !s.kicked) {
            let Some(token) = s.token else { continue };
            let on = tokens.all.iter().find(|t| t.selector == token);
            let on = on.unwrap_or_else(|| panic!("{what}: a token nobody issued"));
            assert!(!on.taken, "{what}: {} stands on a token taken", s.login);
            held += 1;
        }
        drop((r, tokens));
        self.ran.tokens += stood;
        self.ran.tokens_dead += dead;
        self.ran.tokens_held += held;
    }
}
