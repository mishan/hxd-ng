//! Device login tokens: what an ng device that asked to be remembered
//! presents in its password's place. A row of its account, as a HOPE
//! secret is, and written only through a [`TokenChange`] made here.
//!
//! A token is of the credential and the link it was issued under, so the
//! store takes an account's tokens in whatever part moves either: no
//! caller can move one and leave them.

use std::net::IpAddr;
use std::time::SystemTime;

use super::rows::secs;
use super::TxPart;

/// What names a token: not secret, and told to an operator.
pub type Selector = [u8; 16];

/// A token as the store holds it, under its [`Selector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceToken {
    /// SHA-256 of the secret.
    pub verifier: [u8; 32],
    /// The account's `cred_gen` its login read.
    pub cred_gen: u64,
    /// The device epoch floor of the identity the account linked then, 0
    /// for none: a higher one is a reset since.
    pub floor: u64,
    /// The device's own name for itself, as persons are shown it.
    pub device: Option<String>,
    /// Seconds since the epoch.
    pub created_at: u64,
    pub used_at: u64,
    /// Where it was last used from, as of `used_at`.
    pub addr: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenChange {
    login: String,
    change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Refused unless the account has the token's `cred_gen` and links
    /// this key.
    Issue(Selector, DeviceToken, Option<[u8; 32]>),
    /// Refused where the token is gone.
    Touch(Selector, u64, Option<IpAddr>),
    /// One already gone is no error: a revocation wants it gone.
    Revoke(Selector),
    RevokeAll,
}

impl TokenChange {
    pub fn login(&self) -> &str {
        &self.login
    }
    pub fn change(&self) -> &Change {
        &self.change
    }
}

fn part(login: &str, change: Change) -> TxPart {
    TxPart::Token(TokenChange {
        login: login.to_owned(),
        change,
    })
}

/// `token` issued to `login`, whose login read `link` as what it links.
pub fn issue(
    login: &str,
    selector: Selector,
    token: DeviceToken,
    link: Option<[u8; 32]>,
) -> TxPart {
    part(login, Change::Issue(selector, token, link))
}

/// The token used at `at`.
pub fn touch(login: &str, selector: Selector, at: SystemTime, addr: Option<IpAddr>) -> TxPart {
    part(login, Change::Touch(selector, secs(at), addr))
}

pub fn revoke(login: &str, selector: Selector) -> TxPart {
    part(login, Change::Revoke(selector))
}

pub fn revoke_all(login: &str) -> TxPart {
    part(login, Change::RevokeAll)
}
