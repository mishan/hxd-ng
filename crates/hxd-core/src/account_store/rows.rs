//! The account rows of the core file (`docs/proposals/account-store.md`
//! §4.2), as both stores read them back, and the expectations a commit
//! holds them to (§5.1).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use super::password::{PasswordHash, SealedSecret};
use super::token::{DeviceToken, Selector};
use crate::account::resolve::{extra_slot, AccountRow, Role, ACCOUNT_EXTRA_KEYS};
use crate::account::Extras;
use crate::inbox::StoreError;

/// The `store_meta` key of the counter every generation is taken from.
pub const GENERATION: &str = "next_generation";

/// The `store_meta` key of the key every HOPE secret is sealed under:
/// recorded by the first seal and replaced by a clear, and written by
/// nothing else, so no secret is kept that the key in use cannot open.
pub const HOPE_KEY_ID: &str = "hope_key_id";

/// An account as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAccount {
    pub row: AccountRow,
    pub password: Option<PasswordHash>,
    pub hope: Option<SealedSecret>,
    pub fingerprint: Option<[u8; 32]>,
    /// The devices that may log in without the password.
    pub tokens: BTreeMap<Selector, DeviceToken>,
    /// Taken from the store's counter at every change but to its tokens,
    /// which no editor of an account writes: never reused.
    pub generation: u64,
    /// Taken from the counter at the create and at every change to how
    /// the account authenticates by a secret: its password,
    /// `identity_login` and `bot` as they resolve ([`authenticates`]).
    /// Never its link, which a login is judged by through the session's
    /// key (§8).
    pub cred_gen: u64,
    /// Seconds since the epoch.
    pub created_at: u64,
}

/// A successor commitment: the first one stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorRow {
    pub successor: [u8; 32],
    /// The commitment is its rotation's `next`.
    pub via_next: bool,
}

/// What a rotation accepted or held here has done (§7.1): none, then
/// unfinished ([`Self::unfinished`]), then moved; or none, then held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationState {
    Pending,
    Moved,
    /// Nothing, ever: the predecessor is refused, and its successor takes
    /// nothing of it.
    Held,
    /// Pending, and kept from moving by the account that links where it
    /// lands.
    Waiting,
    /// Left half done by a build that kept rotations in the successors
    /// file: its link has moved, and perhaps not all its rows. The login
    /// is the one the link went to when it was imported: linking where it
    /// lands, or a key it lands through.
    Finishing(Option<String>),
}

impl RotationState {
    /// Whether it has moves still to make.
    pub fn unfinished(&self) -> bool {
        !matches!(self, RotationState::Moved | RotationState::Held)
    }

    pub fn code(&self) -> i64 {
        match self {
            RotationState::Pending => 0,
            RotationState::Moved => 1,
            RotationState::Held => 2,
            RotationState::Waiting => 3,
            RotationState::Finishing(_) => 4,
        }
    }

    pub fn login(&self) -> Option<&str> {
        match self {
            RotationState::Finishing(login) => login.as_deref(),
            _ => None,
        }
    }

    pub fn from_code(code: i64, login: Option<String>) -> Option<Self> {
        Some(match code {
            0 => RotationState::Pending,
            1 => RotationState::Moved,
            2 => RotationState::Held,
            3 => RotationState::Waiting,
            4 => RotationState::Finishing(login),
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationRow {
    pub successor: [u8; 32],
    pub state: RotationState,
    /// Seconds since the epoch.
    pub accepted_at: u64,
}

/// A rotation's step (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotationChange {
    /// Accepted, pending its moves, with its record where it came with
    /// one.
    Accept {
        from: [u8; 32],
        to: [u8; 32],
        at: SystemTime,
        record: Option<Vec<u8>>,
    },
    /// Held, refusing the predecessor and moving nothing.
    Hold {
        from: [u8; 32],
        to: [u8; 32],
        at: SystemTime,
    },
    /// The record of a rotation on file, shown after it was accepted.
    Record {
        from: [u8; 32],
        to: [u8; 32],
        record: Vec<u8>,
    },
    /// Everything an unfinished rotation moves has moved.
    Moved([u8; 32]),
    /// An unfinished rotation waits.
    Wait([u8; 32]),
    /// A pending rotation is one left half done, whose link the login
    /// given, if any, has.
    Finishing([u8; 32], Option<String>),
}

impl RotationChange {
    /// The predecessor the step is of.
    pub fn from(&self) -> [u8; 32] {
        match self {
            RotationChange::Accept { from, .. }
            | RotationChange::Hold { from, .. }
            | RotationChange::Record { from, .. }
            | RotationChange::Moved(from)
            | RotationChange::Wait(from)
            | RotationChange::Finishing(from, _) => *from,
        }
    }

    /// Where the step takes a rotation on file from the state `was`, for
    /// one that does: both stores' one answer to which steps there are.
    pub fn step(&self, was: &RotationState) -> Option<RotationState> {
        match self {
            RotationChange::Moved(_) => was.unfinished().then_some(RotationState::Moved),
            RotationChange::Wait(_) => was.unfinished().then_some(RotationState::Waiting),
            RotationChange::Finishing(_, login) => {
                (*was == RotationState::Pending).then(|| RotationState::Finishing(login.clone()))
            }
            _ => None,
        }
    }
}

/// A fact a commit was decided on, checked inside its transaction before
/// any part is applied: one unmet refuses the whole commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expect {
    /// The account reads at this generation.
    Generation(String, u64),
    /// No account of this login.
    Absent(String),
    /// No account links this key.
    Unlinked([u8; 32]),
    /// The account links this key.
    Links(String, [u8; 32]),
    RoleIs(String, Option<Role>),
    NoRotationFrom([u8; 32]),
    AnchorIs([u8; 32], Option<[u8; 32]>),
}

/// The account rows, read inside a transaction: what an expectation is
/// checked against and a commit's touched rows are answered from.
pub trait ReadRows {
    fn account(&self, login: &str) -> Result<Option<StoredAccount>, StoreError>;
    fn linking(&self, fingerprint: &[u8; 32]) -> Result<Option<String>, StoreError>;
    fn role(&self, name: &str) -> Result<Option<Role>, StoreError>;
    fn anchor(&self, identity: &[u8; 32]) -> Result<Option<AnchorRow>, StoreError>;
    fn rotation(&self, from: &[u8; 32]) -> Result<Option<RotationRow>, StoreError>;
}

impl Expect {
    pub fn met(&self, rows: &dyn ReadRows) -> Result<bool, StoreError> {
        Ok(match self {
            Expect::Generation(login, g) => rows.account(login)?.map(|a| a.generation) == Some(*g),
            Expect::Absent(login) => rows.account(login)?.is_none(),
            Expect::Unlinked(fp) => rows.linking(fp)?.is_none(),
            Expect::Links(login, fp) => {
                rows.account(login)?.and_then(|a| a.fingerprint) == Some(*fp)
            }
            Expect::RoleIs(name, role) => rows.role(name)? == *role,
            Expect::NoRotationFrom(fp) => rows.rotation(fp)?.is_none(),
            Expect::AnchorIs(id, s) => rows.anchor(id)?.map(|a| a.successor) == *s,
        })
    }
}

/// Everything the view is built from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub accounts: BTreeMap<String, StoredAccount>,
    pub roles: BTreeMap<String, Role>,
    pub anchors: BTreeMap<[u8; 32], AnchorRow>,
    pub rotations: BTreeMap<[u8; 32], RotationRow>,
    /// `store_meta` as it reads.
    pub meta: BTreeMap<String, Vec<u8>>,
}

/// The account rows a commit touched, by key.
#[derive(Debug, Clone, Default)]
pub struct Touched {
    pub logins: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub anchors: BTreeSet<[u8; 32]>,
    pub rotations: BTreeSet<[u8; 32]>,
}

/// Each touched row as it now reads, or its absence.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rows {
    pub accounts: BTreeMap<String, Option<StoredAccount>>,
    pub roles: BTreeMap<String, Option<Role>>,
    pub anchors: BTreeMap<[u8; 32], Option<AnchorRow>>,
    pub rotations: BTreeMap<[u8; 32], Option<RotationRow>>,
}

impl Touched {
    /// The rows `part` names.
    pub fn name(&mut self, part: &super::TxPart) {
        use super::TxPart as P;
        match part {
            P::CreateAccount(row, _) | P::UpdateAccount(row) => {
                self.logins.insert(row.login.clone());
            }
            P::DeleteAccount(login) => {
                self.logins.insert(login.clone());
            }
            P::Password(p) => {
                self.logins.insert(p.login().to_owned());
            }
            P::Rehash(r) => {
                self.logins.insert(r.login().to_owned());
            }
            P::Link(l) => {
                self.logins.insert(l.login().to_owned());
            }
            P::Token(t) => {
                self.logins.insert(t.login().to_owned());
            }
            P::PutRole(role) => {
                self.roles.insert(role.name.clone());
            }
            P::DeleteRole(name) => {
                self.roles.insert(name.clone());
            }
            P::Anchor { identity, .. } => {
                self.anchors.insert(*identity);
            }
            P::Rotation(change) => {
                self.rotations.insert(change.from());
            }
            _ => {}
        }
    }

    pub fn read(&self, rows: &dyn ReadRows) -> Result<Rows, StoreError> {
        let mut out = Rows::default();
        for login in &self.logins {
            out.accounts.insert(login.clone(), rows.account(login)?);
        }
        for name in &self.roles {
            out.roles.insert(name.clone(), rows.role(name)?);
        }
        for id in &self.anchors {
            out.anchors.insert(*id, rows.anchor(id)?);
        }
        for from in &self.rotations {
            out.rotations.insert(*from, rows.rotation(from)?);
        }
        Ok(out)
    }
}

/// What of a row says how its account authenticates, with a password or
/// not: whether it is a bot, and whether its identity may log in, as
/// `resolve` reads the flag.
pub fn authenticates(row: &AccountRow, has_password: bool) -> (bool, bool) {
    let identity = !row.bot && (!has_password || row.identity_login.unwrap_or(true));
    (row.bot, identity)
}

/// Whole seconds since the epoch, as both stores keep a time.
pub fn secs(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Why a new login is refused, by both stores alike: SQLite's `lower` and
/// `length` read ASCII case and characters, and `length` stops at a NUL,
/// so a NUL is refused before either store can read it its own way.
pub fn login_refusal(login: &str) -> Option<String> {
    let fits = (1..=31).contains(&login.chars().count());
    (*login != login.to_ascii_lowercase() || !fits || login.contains('\0'))
        .then(|| format!("login {login:?} is not lowercase, 1 to 31 characters and free of NUL"))
}

/// Why a role is refused, by both stores alike: a color past 0xRRGGBB,
/// or an `[extra]` grant no role may give, which a role's row has no key
/// to keep.
pub fn role_refusal(role: &Role) -> Option<String> {
    if role.color.is_some_and(|c| c > 0xff_ffff) {
        return Some(format!("{}: color out of range", role.name));
    }
    let mut kept = Extras::<bool>::default();
    for key in role.extra_names() {
        *extra_slot(&mut kept, key).expect("a role's key") = true;
    }
    (kept != role.extra).then(|| format!("{}: grants an [extra] key no role may", role.name))
}

/// Why a rotation's step is refused, by both stores alike, given the
/// successor of the record kept from its predecessor, if any: a record
/// is of a rotation on file and never one held, a held rotation takes no
/// record, and no step stands beside a record naming another successor,
/// which `keep_rotation`, keeping the first, would otherwise pass over.
pub fn rotation_refusal(
    change: &RotationChange,
    rows: &dyn ReadRows,
    kept: Option<[u8; 32]>,
) -> Result<Option<String>, StoreError> {
    let astray = |to: &[u8; 32]| kept.is_some_and(|k| k != *to);
    Ok(match change {
        RotationChange::Record { from, to, .. } => {
            let on_file = rows.rotation(from)?;
            let ok = on_file.is_some_and(|r| r.successor == *to && r.state != RotationState::Held);
            if !ok {
                Some("a record is of a rotation on file to its successor".into())
            } else {
                astray(to).then(|| "a record kept names another successor".into())
            }
        }
        RotationChange::Accept { to, .. } => {
            astray(to).then(|| "a record kept names another successor".into())
        }
        RotationChange::Hold { .. } => kept
            .is_some()
            .then(|| "a held rotation takes no record, and one is kept".into()),
        // Held to its state where it is made ([`RotationChange::step`]).
        RotationChange::Moved(_) | RotationChange::Wait(_) | RotationChange::Finishing(..) => None,
    })
}

/// Why a secret is refused, by both stores alike, given the key id
/// `store_meta` records: one sealed under another key.
pub fn hope_key_refusal(recorded: Option<&[u8]>, secret: &SealedSecret) -> Option<String> {
    recorded
        .is_some_and(|id| id != secret.key_id())
        .then(|| "a HOPE secret sealed under another key than the one recorded".into())
}

/// The account checks the schema makes per statement, made by a store
/// that has no schema to make them.
pub fn row_refusal(a: &StoredAccount) -> Option<String> {
    let login = &a.row.login;
    if let Some(why) = login_refusal(login) {
        return Some(why);
    }
    if a.row.bot && (a.password.is_some() || a.fingerprint.is_some() || login == "guest") {
        return Some(format!(
            "{login}: a bot has no password, no link and is not guest"
        ));
    }
    let roles = &a.row.roles;
    if (1..roles.len()).any(|i| roles[..i].contains(&roles[i])) {
        return Some(format!("{login}: a role listed twice"));
    }
    if let Some(b) = a.row.access.keys().find(|b| **b > 63) {
        return Some(format!("{login}: bit {b} is out of range"));
    }
    if let Some(k) = (a.row.extra.keys()).find(|k| !ACCOUNT_EXTRA_KEYS.contains(&k.as_str())) {
        return Some(format!("{login}: no [extra] key {k:?}"));
    }
    None
}
