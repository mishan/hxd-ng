//! The one writer of an account's password and its HOPE secret
//! (`docs/proposals/account-store.md` §5.4): a [`PasswordChange`] or the
//! clearing of every secret is made here and nowhere else, so no other
//! path can pair a hash with a secret it was not sealed with, or leave a
//! secret behind its password. The [`Hasher`] makes and checks the
//! argon2id hashes (§6.1), and the [`Verifier`] runs its checks off the
//! executor, so many at once.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use argon2::password_hash::{self, PasswordHasher, PasswordVerifier, Salt, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;

use super::TxPart;

mod hope;
#[cfg(test)]
mod tests;

pub use hope::{HopeKey, HopeSecrets, Unopened};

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

/// `login`'s password set to `password`, hashed, and sealed for HOPE by
/// `hope`, which is given while HOPE is on and only then: whatever secret
/// the account had goes either way, so none outlives its password.
/// Refuses an empty password: an account without one has none
/// ([`clear`]). Blocks for an argon2 run.
pub fn set(
    login: &str,
    password: &str,
    hasher: &Hasher,
    hope: Option<&HopeSecrets>,
) -> Result<TxPart, HashError> {
    if password.is_empty() {
        return Err(HashError::Empty);
    }
    Ok(TxPart::Password(PasswordChange {
        login: login.to_owned(),
        hash: Some(hasher.hash(password.as_bytes())?),
        hope: hope.map(|h| h.seal(login, password)).transpose()?,
    }))
}

/// A password's hash made again at this build's parameters: the same
/// password, so its HOPE secret stands and the account's credential has
/// not changed (§8). Applied only while the account still holds `from`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rehash {
    login: String,
    from: PasswordHash,
    to: PasswordHash,
}

impl Rehash {
    pub fn login(&self) -> &str {
        &self.login
    }
    pub fn from(&self) -> &PasswordHash {
        &self.from
    }
    pub fn to(&self) -> &PasswordHash {
        &self.to
    }
}

/// `login`'s hash `from`, which `password` has just verified against,
/// replaced by one at this build's parameters. Blocks for an argon2 run.
pub fn rehash(
    login: &str,
    password: &[u8],
    from: &PasswordHash,
    hasher: &Hasher,
) -> Result<TxPart, HashError> {
    if password.is_empty() {
        return Err(HashError::Empty);
    }
    Ok(TxPart::Rehash(Rehash {
        login: login.to_owned(),
        from: from.clone(),
        to: hasher.hash(password)?,
    }))
}

/// `login`'s password set to a hash made elsewhere, for the conformance
/// suite, which checks what a store keeps rather than what a hash says.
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
pub struct AllSecrets {
    next: Vec<u8>,
}

impl AllSecrets {
    /// The id of the key every secret is sealed under from this commit on.
    pub fn next_key_id(&self) -> &[u8] {
        &self.next
    }
}

/// Every account's HOPE secret taken away, and `next` recorded as the key
/// sealed under from then on (`hxd hope clear`).
pub fn clear_all(next: &HopeKey) -> TxPart {
    TxPart::ClearHopeSecrets(AllSecrets {
        next: next.id().to_vec(),
    })
}

/// The parameters this build hashes with: memory in KiB, passes, lanes.
/// Measured in §6.1.
const PARAMS: (u32, u32, u32) = (19 * 1024, 2, 1);

/// The most a stored hash may ask of a verify. One past it is not run,
/// so no row, however it was made, costs a login more than this, nor the
/// verifies [`Verifier`] runs at once more than this times their bound.
const CEILING: (u32, u32, u32) = (64 * 1024, 8, 4);

/// Makes and checks argon2id hashes at this build's parameters.
pub struct Hasher {
    params: Params,
    /// What a check with no hash to check runs against: a hash of a random
    /// password nobody holds, at the same parameters.
    dummy: PasswordHash,
    runs: AtomicU64,
}

/// Why no hash was made. Never carries the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// An account without a password has none, never an empty one.
    Empty,
    /// argon2 or the OS's random source failed.
    Failed(String),
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HashError::Empty => f.write_str("an empty password is no password"),
            HashError::Failed(why) => write!(f, "hashing a password failed: {why}"),
        }
    }
}

impl std::error::Error for HashError {}

fn failed(e: impl fmt::Display) -> HashError {
    HashError::Failed(e.to_string())
}

impl Hasher {
    pub fn new() -> Result<Hasher, HashError> {
        let (m, t, p) = PARAMS;
        Hasher::with(Params::new(m, t, p, None).map_err(failed)?)
    }

    /// The least argon2 allows, for tests that hash many passwords.
    #[cfg(any(test, feature = "test-support"))]
    pub fn cheap() -> Hasher {
        Hasher::with(Params::new(Params::MIN_M_COST, 1, 1, None).unwrap()).unwrap()
    }

    fn with(params: Params) -> Result<Hasher, HashError> {
        let mut hasher = Hasher {
            params,
            dummy: PasswordHash(String::new()),
            runs: AtomicU64::new(0),
        };
        let mut nobodys = [0u8; 32];
        getrandom::getrandom(&mut nobodys).map_err(failed)?;
        hasher.dummy = hasher.hash(&nobodys)?;
        zeroize::Zeroize::zeroize(&mut nobodys);
        Ok(hasher)
    }

    fn argon2(&self) -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, self.params.clone())
    }

    fn hash(&self, password: &[u8]) -> Result<PasswordHash, HashError> {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt).map_err(failed)?;
        let salt = SaltString::encode_b64(&salt).map_err(failed)?;
        let phc = self.argon2().hash_password(password, &salt);
        Ok(PasswordHash(phc.map_err(failed)?.to_string()))
    }

    /// Whether `stored` was made at this build's parameters, so a login
    /// that verifies against it need not hash its password again.
    pub fn is_current(&self, stored: &PasswordHash) -> bool {
        within_ceiling(&stored.0).is_some_and(|(_, params)| {
            (params.m_cost(), params.t_cost(), params.p_cost())
                == (
                    self.params.m_cost(),
                    self.params.t_cost(),
                    self.params.p_cost(),
                )
        })
    }

    /// Whether `given` is the password `stored` was made from. With no
    /// hash (an unknown login, a bot, an account without a password), or
    /// one it will not run, it runs one verify against the dummy all the
    /// same, so what it answers and how long it takes say nothing of
    /// which it met; a hash it will not run is also said, for the log.
    /// Blocks for an argon2 run: a login's goes through [`Verifier`].
    pub fn check(&self, stored: Option<&PasswordHash>, given: &[u8]) -> Result<bool, Unreadable> {
        let stored = stored.map(|s| within_ceiling(&s.0).ok_or(Unreadable));
        let dummy = within_ceiling(&self.dummy.0).expect("the dummy is this build's own");
        let against = match &stored {
            Some(Ok((hash, _))) => hash,
            _ => &dummy.0,
        };
        self.runs.fetch_add(1, Ordering::Relaxed);
        let matched = self.argon2().verify_password(given, against).is_ok();
        match stored {
            Some(Ok(_)) => Ok(matched),
            Some(Err(e)) => Err(e),
            None => Ok(false),
        }
    }

    /// How many verifies have run, the dummy's among them.
    #[cfg(any(test, feature = "test-support"))]
    pub fn runs(&self) -> u64 {
        self.runs.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (f.debug_struct("Hasher")
            .field("m_kib", &self.params.m_cost()))
        .field("t", &self.params.t_cost())
        .field("p", &self.params.p_cost())
        .finish_non_exhaustive()
    }
}

/// An argon2id hash, at version 0x13, asking no more than [`CEILING`].
fn within_ceiling(phc: &str) -> Option<(password_hash::PasswordHash<'_>, Params)> {
    let hash = password_hash::PasswordHash::new(phc).ok()?;
    let argon2id = Algorithm::try_from(hash.algorithm).ok() == Some(Algorithm::Argon2id);
    let params = Params::try_from(&hash).ok()?;
    let (m, t, p) = CEILING;
    // A salt argon2 accepts and an output to compare, so the verify runs
    // rather than failing at once.
    let mut salt = [0u8; Salt::MAX_LENGTH];
    let salted = (hash.salt)
        .and_then(|s| s.decode_b64(&mut salt).ok())
        .is_some_and(|s| s.len() >= argon2::MIN_SALT_LEN);
    (argon2id
        && salted
        && hash.hash.is_some()
        && hash.version == Some(Version::V0x13.into())
        && params.m_cost() <= m
        && params.t_cost() <= t
        && params.p_cost() <= p)
        .then_some((hash, params))
}

/// A stored hash this build will not verify: not argon2id, or past the
/// ceiling. No store write makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unreadable;

/// Why a verify gave no answer. Never carries the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// As many verifies running and waiting as the bound allows.
    Busy,
    /// The account's hash is [`Unreadable`].
    Unreadable,
    /// The verify's thread panicked or the runtime is shutting down.
    Failed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::Busy => "too many password checks at once",
            VerifyError::Unreadable => "a stored password hash this build does not verify",
            VerifyError::Failed => "a password check failed to run",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Runs the [`Hasher`]'s verifies on the blocking pool, so a login's
/// argon2 never holds an executor thread, at most `running` at once, so
/// the memory a storm costs is the parameter times that rather than
/// times the logins in flight.
pub struct Verifier {
    hasher: Arc<Hasher>,
    running: Arc<Semaphore>,
    /// The running and the waiting together: one past it is refused busy
    /// rather than queued.
    admitted: Arc<Semaphore>,
}

impl Verifier {
    pub fn new(hasher: Arc<Hasher>, running: usize, waiting: usize) -> Verifier {
        assert!(running > 0, "a verifier that runs none would wait forever");
        Verifier {
            hasher,
            running: Arc::new(Semaphore::new(running)),
            admitted: Arc::new(Semaphore::new(running + waiting)),
        }
    }

    /// Whether `given` is the password `stored` was made from, as
    /// [`Hasher::check`] answers. An empty password is never verified:
    /// no stored password is empty, so it is refused at once, whatever
    /// `stored` is.
    pub async fn verify(
        &self,
        stored: Option<PasswordHash>,
        given: Vec<u8>,
    ) -> Result<bool, VerifyError> {
        // Wiped however this returns: busy, given up or answered.
        let given = zeroize::Zeroizing::new(given);
        if given.is_empty() {
            return Ok(false);
        }
        let admitted =
            (self.admitted.clone().try_acquire_owned()).map_err(|_| VerifyError::Busy)?;
        let running =
            (self.running.clone().acquire_owned().await).map_err(|_| VerifyError::Failed)?;
        let hasher = self.hasher.clone();
        // The permits go with the work, so a login that gives up waiting
        // does not free a place while its argon2 still runs.
        let work = crate::instrument::blocking("password", move || {
            let _held = (admitted, running);
            hasher.check(stored.as_ref(), &given)
        });
        match tokio::task::spawn_blocking(work).await {
            Ok(Ok(matched)) => Ok(matched),
            Ok(Err(Unreadable)) => Err(VerifyError::Unreadable),
            Err(_) => Err(VerifyError::Failed),
        }
    }

    /// [`Self::verify`] for a caller already on the blocking pool, as a
    /// login is: the argon2 runs on the caller's thread, under the same
    /// bound, which it waits for parked.
    pub fn verify_blocking(
        &self,
        stored: Option<&PasswordHash>,
        given: &[u8],
    ) -> Result<bool, VerifyError> {
        if given.is_empty() {
            return Ok(false);
        }
        let _admitted = (self.admitted.try_acquire()).map_err(|_| VerifyError::Busy)?;
        let _running = park_on(self.running.acquire()).map_err(|_| VerifyError::Failed)?;
        (self.hasher.check(stored, given)).map_err(|Unreadable| VerifyError::Unreadable)
    }

    /// Every place a verify is admitted to, taken until the answer is
    /// dropped, so each verify meanwhile is refused busy.
    #[cfg(any(test, feature = "test-support"))]
    pub fn hold_all(&self) -> tokio::sync::SemaphorePermit<'_> {
        let all = self.admitted.available_permits() as u32;
        (self.admitted.try_acquire_many(all)).expect("no verify under way")
    }

    /// [`rehash`] of `from`, which `given` has just verified against,
    /// run in a place among the verifies running, for it costs one.
    /// `None` when none is free at once: a login never waits on its
    /// rehash, and the account keeps its hash for a later login to make.
    pub fn rehash_blocking(
        &self,
        login: &str,
        given: &[u8],
        from: &PasswordHash,
    ) -> Result<Option<TxPart>, HashError> {
        let Ok(_running) = self.running.try_acquire() else {
            return Ok(None);
        };
        rehash(login, given, from, &self.hasher).map(Some)
    }
}

/// `f` run to its end on this thread, parked while it waits.
fn park_on<F: std::future::Future>(f: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(Unpark(std::thread::current())).into();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut f = std::pin::pin!(f);
    loop {
        if let std::task::Poll::Ready(out) = f.as_mut().poll(&mut cx) {
            return out;
        }
        std::thread::park();
    }
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (f.debug_struct("Verifier").field("hasher", &self.hasher))
            .field("running", &self.running.available_permits())
            .field("admitted", &self.admitted.available_permits())
            .finish()
    }
}
