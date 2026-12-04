//! The account rows of the core file (`docs/proposals/account-store.md`
//! §4.2), as both stores read them back, and the expectations a commit
//! holds them to (§5.1).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use super::password::{PasswordHash, SealedSecret};
use crate::account::resolve::{AccountRow, Role, ACCOUNT_EXTRA_KEYS};
use crate::inbox::StoreError;

/// The `store_meta` key of the counter every generation is taken from.
pub const GENERATION: &str = "next_generation";

/// An account as the store holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAccount {
    pub row: AccountRow,
    pub password: Option<PasswordHash>,
    pub hope: Option<SealedSecret>,
    pub fingerprint: Option<[u8; 32]>,
    /// Taken from the store's counter at every change: never reused.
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
/// pending, then moved; or none, then held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationState {
    Pending,
    Moved,
    /// Nothing, ever: the predecessor is refused, and its successor takes
    /// nothing of it.
    Held,
}

impl RotationState {
    pub fn code(self) -> i64 {
        match self {
            RotationState::Pending => 0,
            RotationState::Moved => 1,
            RotationState::Held => 2,
        }
    }

    pub fn from_code(code: i64) -> Option<Self> {
        Some(match code {
            0 => RotationState::Pending,
            1 => RotationState::Moved,
            2 => RotationState::Held,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// Everything a pending rotation moves has moved.
    Moved([u8; 32]),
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
            P::Link(l) => {
                self.logins.insert(l.login().to_owned());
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
                self.rotations.insert(match change {
                    RotationChange::Accept { from, .. }
                    | RotationChange::Hold { from, .. }
                    | RotationChange::Record { from, .. }
                    | RotationChange::Moved(from) => *from,
                });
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

/// What of a row says how its account authenticates: whether it is a
/// bot, and whether its identity may log in, `None` resolving to true.
pub fn authenticates(row: &AccountRow) -> (bool, bool) {
    (row.bot, row.identity_login.unwrap_or(true))
}

/// Whole seconds since the epoch, as both stores keep a time.
pub fn secs(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The account checks the schema makes per statement, made by a store
/// that has no schema to make them.
pub fn row_refusal(a: &StoredAccount) -> Option<String> {
    let login = &a.row.login;
    // SQLite's `lower` and `length`: ASCII case, and characters.
    if *login != login.to_ascii_lowercase() || !(1..=31).contains(&login.chars().count()) {
        return Some(format!(
            "login {login:?} is not lowercase or not 1 to 31 characters"
        ));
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
