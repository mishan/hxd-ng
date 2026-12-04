//! The one writer of an account's identity link
//! (`docs/proposals/account-store.md` §5.4): an [`AccountRow`] has no
//! fingerprint, so only a [`LinkChange`] made here moves one.
//!
//! [`AccountRow`]: crate::account::resolve::AccountRow

use super::TxPart;

/// `login` linked to `fingerprint`, or to nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkChange {
    login: String,
    fingerprint: Option<[u8; 32]>,
}

impl LinkChange {
    pub fn login(&self) -> &str {
        &self.login
    }
    pub fn fingerprint(&self) -> Option<&[u8; 32]> {
        self.fingerprint.as_ref()
    }
}

/// `login` linked to `fingerprint`, whatever it linked before.
pub fn link(login: &str, fingerprint: [u8; 32]) -> TxPart {
    TxPart::Link(LinkChange {
        login: login.to_owned(),
        fingerprint: Some(fingerprint),
    })
}

/// `login` linked to nothing.
pub fn unlink(login: &str) -> TxPart {
    TxPart::Link(LinkChange {
        login: login.to_owned(),
        fingerprint: None,
    })
}
