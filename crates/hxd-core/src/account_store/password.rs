//! The one writer of an account's password and its HOPE secret
//! (`docs/proposals/account-store.md` §5.4): a [`PasswordChange`] or the
//! clearing of every secret is made here and nowhere else, so no other
//! path can pair a hash with a secret it was not sealed with, or leave a
//! secret behind its password.

use super::TxPart;

/// A password as the store keeps it: a PHC string. Never shown.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHash(String);

impl PasswordHash {
    /// A hash as a store reads it back. Reading one gives no way to write
    /// it: only a [`PasswordChange`] does.
    pub fn from_stored(phc: String) -> Self {
        PasswordHash(phc)
    }

    pub fn phc(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for PasswordHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PasswordHash(..)")
    }
}

/// A password sealed for HOPE under the key `key_id` names (§6.2).
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    key_id: Vec<u8>,
    nonce: Vec<u8>,
    sealed: Vec<u8>,
}

impl SealedSecret {
    /// A secret as a store reads it back.
    pub fn from_stored(key_id: Vec<u8>, nonce: Vec<u8>, sealed: Vec<u8>) -> Self {
        SealedSecret {
            key_id,
            nonce,
            sealed,
        }
    }

    pub fn key_id(&self) -> &[u8] {
        &self.key_id
    }
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }
    pub fn sealed(&self) -> &[u8] {
        &self.sealed
    }
}

impl std::fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedSecret(..)")
    }
}

/// An account's password set or cleared, its HOPE secret always with it:
/// whatever secret the account had goes in the same transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordChange {
    login: String,
    hash: Option<PasswordHash>,
    hope: Option<SealedSecret>,
}

impl PasswordChange {
    pub fn login(&self) -> &str {
        &self.login
    }
    pub fn hash(&self) -> Option<&PasswordHash> {
        self.hash.as_ref()
    }
    pub fn hope(&self) -> Option<&SealedSecret> {
        self.hope.as_ref()
    }
}

/// `login`'s password taken away, and its secret with it.
pub fn clear(login: &str) -> TxPart {
    TxPart::Password(PasswordChange {
        login: login.to_owned(),
        hash: None,
        hope: None,
    })
}

/// `login`'s password set to a hash made elsewhere, for the conformance
/// suite until the hasher writes them.
#[cfg(any(test, feature = "test-support"))]
pub fn set_for_test(login: &str, phc: &str, hope: Option<SealedSecret>) -> TxPart {
    TxPart::Password(PasswordChange {
        login: login.to_owned(),
        hash: Some(PasswordHash(phc.to_owned())),
        hope,
    })
}

/// What [`TxPart::ClearHopeSecrets`] carries: only [`clear_all`] makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllSecrets(());

/// Every account's HOPE secret taken away (`hxd hope clear`).
pub fn clear_all() -> TxPart {
    TxPart::ClearHopeSecrets(AllSecrets(()))
}
