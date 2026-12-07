//! HOPE secrets (`docs/proposals/account-store.md` §6.2): HOPE's step 2
//! is a MAC keyed by the password itself, which no hash can answer, so
//! while HOPE is on each password is also kept sealed under a key of its
//! own, in a file apart from the database, and opened only to be handed
//! to the MAC's check.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{HashError, SealedSecret};

#[cfg(test)]
mod tests;

/// Bound into every seal beside the login, so a sealed secret is never
/// mistaken for another use of the key.
const LABEL: &[u8] = b"hxd-ng hope secret v1\0";

/// The key the secrets are sealed under: 32 random bytes, wiped when
/// dropped, and never shown.
pub struct HopeKey {
    key: Zeroizing<[u8; 32]>,
    id: Vec<u8>,
}

impl HopeKey {
    pub fn generate() -> Result<HopeKey, HashError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *key).map_err(|e| HashError::Failed(e.to_string()))?;
        Ok(HopeKey::new(key))
    }

    /// A key as its file holds it: 64 hex digits.
    pub fn from_hex(text: &str) -> Option<HopeKey> {
        let text = text.as_bytes();
        let mut key = Zeroizing::new([0u8; 32]);
        if text.len() != 64 {
            return None;
        }
        for (byte, pair) in key.iter_mut().zip(text.chunks(2)) {
            let digit = |c: u8| (c as char).to_digit(16);
            *byte = (digit(pair[0])? * 16 + digit(pair[1])?) as u8;
        }
        Some(HopeKey::new(key))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_bytes(key: [u8; 32]) -> HopeKey {
        HopeKey::new(Zeroizing::new(key))
    }

    fn new(key: Zeroizing<[u8; 32]>) -> HopeKey {
        let hash = Sha256::new()
            .chain_update(b"hxd-ng hope secret key id\0")
            .chain_update(*key)
            .finalize();
        HopeKey {
            id: hex(&hash[..16]).into_bytes(),
            key,
        }
    }

    /// Which key this is, kept beside every secret sealed under it and in
    /// `store_meta`: a hash, which says nothing of the key.
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// The key as its file holds it.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(&*self.key))
    }

    fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&*self.key))
    }
}

impl fmt::Debug for HopeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (f.debug_struct("HopeKey"))
            .field("id", &String::from_utf8_lossy(&self.id))
            .finish_non_exhaustive()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The login a sealed secret is bound to, so one moved to another
/// account does not open there.
fn bound_to(login: &str) -> Vec<u8> {
    [LABEL, login.as_bytes()].concat()
}

/// A stored secret that did not open: tampered with, sealed for another
/// login, or under another key. Said for the log; a login reads it as a
/// refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unopened;

/// Seals passwords for HOPE and checks a HOPE proof against one.
pub struct HopeSecrets {
    key: HopeKey,
    /// A random password nobody holds, sealed for no login: what a check
    /// with no secret to open opens, so it costs what any other does.
    dummy: SealedSecret,
    /// That password, which a secret that does not open is checked
    /// against, so it too costs one open and one check.
    nobodys: Zeroizing<String>,
    opens: AtomicU64,
}

impl HopeSecrets {
    pub fn new(key: HopeKey) -> Result<HopeSecrets, HashError> {
        let mut random = Zeroizing::new([0u8; 16]);
        getrandom::getrandom(&mut *random).map_err(|e| HashError::Failed(e.to_string()))?;
        let nobodys = Zeroizing::new(hex(&*random));
        let mut secrets = HopeSecrets {
            dummy: SealedSecret::from_stored(vec![], vec![], vec![]),
            key,
            nobodys,
            opens: AtomicU64::new(0),
        };
        secrets.dummy = secrets.seal("", &secrets.nobodys)?;
        Ok(secrets)
    }

    pub fn key_id(&self) -> &[u8] {
        self.key.id()
    }

    /// `password` sealed for `login`, under a nonce of its own.
    pub(super) fn seal(&self, login: &str, password: &str) -> Result<SealedSecret, HashError> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|e| HashError::Failed(e.to_string()))?;
        let aad = bound_to(login);
        let payload = Payload {
            msg: password.as_bytes(),
            aad: &aad,
        };
        let sealed = (self
            .key
            .cipher()
            .encrypt(Nonce::from_slice(&nonce), payload))
        .map_err(|_| HashError::Failed("sealing a HOPE secret failed".into()))?;
        Ok(SealedSecret::from_stored(
            self.key.id.clone(),
            nonce.to_vec(),
            sealed,
        ))
    }

    fn open(&self, login: &str, s: &SealedSecret) -> Option<Zeroizing<String>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        if s.nonce().len() != 12 {
            return None;
        }
        let aad = bound_to(login);
        let payload = Payload {
            msg: s.sealed(),
            aad: &aad,
        };
        let opened = (self
            .key
            .cipher()
            .decrypt(Nonce::from_slice(s.nonce()), payload))
        .ok()
        .map(Zeroizing::new)?;
        let password = std::str::from_utf8(&opened).ok()?;
        Some(Zeroizing::new(password.to_owned()))
    }

    /// Whether `proof` holds of `login`'s password, opened from `stored`;
    /// the password goes to `proof` and nowhere else. With no secret (an
    /// unknown login, or an account with none) it opens and checks the
    /// dummy all the same and answers false, so a wrong password to an
    /// account and any password to none cost and answer alike. One that
    /// does not open is [`Unopened`], after a check of the dummy's
    /// password.
    pub fn check(
        &self,
        login: &str,
        stored: Option<&SealedSecret>,
        proof: &dyn Fn(&str) -> bool,
    ) -> Result<bool, Unopened> {
        let Some(stored) = stored else {
            let dummy = self.open("", &self.dummy);
            proof(dummy.as_deref().map_or("", String::as_str));
            return Ok(false);
        };
        match self.open(login, stored) {
            Some(password) => Ok(proof(&password)),
            None => {
                proof(&self.nobodys);
                Err(Unopened)
            }
        }
    }

    /// How many secrets have been opened or tried, the dummy's among them.
    #[cfg(any(test, feature = "test-support"))]
    pub fn opens(&self) -> u64 {
        self.opens.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for HopeSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (f.debug_struct("HopeSecrets").field("key", &self.key)).finish_non_exhaustive()
    }
}
