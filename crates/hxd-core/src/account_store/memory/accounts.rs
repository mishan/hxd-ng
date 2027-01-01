//! The account rows in memory, refusing what the SQLite schema refuses.

use std::collections::BTreeMap;

use crate::account::resolve::Role;
use crate::account_store::rows::{authenticates, role_refusal, row_refusal, secs};
use crate::account_store::token::{Change, TokenChange};
use crate::account_store::{
    AnchorRow, Answer, ReadRows, RotationChange, RotationRow, RotationState, Snapshot,
    StoredAccount, Touched, TxPart,
};
use crate::inbox::StoreError;

#[derive(Default, Clone)]
pub(crate) struct AccountRows {
    accounts: BTreeMap<String, StoredAccount>,
    roles: BTreeMap<String, Role>,
    anchors: BTreeMap<[u8; 32], AnchorRow>,
    rotations: BTreeMap<[u8; 32], RotationRow>,
}

fn refused(why: impl Into<String>) -> StoreError {
    StoreError(why.into())
}

impl ReadRows for AccountRows {
    fn account(&self, login: &str) -> Result<Option<StoredAccount>, StoreError> {
        Ok(self.accounts.get(login).cloned())
    }
    fn linking(&self, fp: &[u8; 32]) -> Result<Option<String>, StoreError> {
        Ok((self.accounts.values())
            .find(|a| a.fingerprint.as_ref() == Some(fp))
            .map(|a| a.row.login.clone()))
    }
    fn role(&self, name: &str) -> Result<Option<Role>, StoreError> {
        Ok(self.roles.get(name).cloned())
    }
    fn anchor(&self, id: &[u8; 32]) -> Result<Option<AnchorRow>, StoreError> {
        Ok(self.anchors.get(id).copied())
    }
    fn rotation(&self, from: &[u8; 32]) -> Result<Option<RotationRow>, StoreError> {
        Ok(self.rotations.get(from).cloned())
    }
}

impl AccountRows {
    pub(crate) fn snapshot(&self, meta: BTreeMap<String, Vec<u8>>) -> Snapshot {
        Snapshot {
            accounts: self.accounts.clone(),
            roles: self.roles.clone(),
            anchors: self.anchors.clone(),
            rotations: self.rotations.clone(),
            meta,
        }
    }

    fn existing(&mut self, login: &str) -> Result<&mut StoredAccount, StoreError> {
        (self.accounts.get_mut(login)).ok_or_else(|| refused(format!("no account {login}")))
    }

    fn roles_exist(&self, roles: &[String]) -> Result<(), StoreError> {
        match roles.iter().find(|r| !self.roles.contains_key(*r)) {
            Some(r) => Err(refused(format!("no role {r}"))),
            None => Ok(()),
        }
    }

    /// Refused as the schema's checks and unique link refuse it.
    fn checked(&self, login: &str) -> Result<(), StoreError> {
        let Some(a) = self.accounts.get(login) else {
            return Ok(());
        };
        if let Some(why) = row_refusal(a) {
            return Err(refused(why));
        }
        if let Some(fp) = &a.fingerprint {
            if (self.accounts.values())
                .any(|o| o.row.login != login && o.fingerprint == a.fingerprint)
            {
                return Err(refused(format!("{fp:02x?} is linked already")));
            }
        }
        Ok(())
    }

    /// Apply an account part at generation `g`; `None` for a part that is
    /// not one.
    pub(crate) fn apply(
        &mut self,
        part: &TxPart,
        g: u64,
        touched: &mut Touched,
    ) -> Option<Result<Answer, StoreError>> {
        let done = match part {
            TxPart::CreateAccount(row, at) => (|| {
                if self.accounts.contains_key(&row.login) {
                    return Err(refused(format!("{} exists", row.login)));
                }
                self.roles_exist(&row.roles)?;
                self.accounts.insert(
                    row.login.clone(),
                    StoredAccount {
                        row: row.clone(),
                        password: None,
                        hope: None,
                        fingerprint: None,
                        tokens: BTreeMap::new(),
                        generation: g,
                        cred_gen: g,
                        created_at: secs(*at),
                    },
                );
                self.checked(&row.login)
            })(),
            TxPart::UpdateAccount(row) => (|| {
                self.roles_exist(&row.roles)?;
                let a = self.existing(&row.login)?;
                let password = a.password.is_some();
                if authenticates(&a.row, password) != authenticates(row, password) {
                    a.cred_gen = g;
                    a.tokens.clear();
                }
                a.row = row.clone();
                a.generation = g;
                self.checked(&row.login)
            })(),
            TxPart::DeleteAccount(login) => (self.accounts.remove(login).map(drop))
                .ok_or_else(|| refused(format!("no account {login}"))),
            TxPart::Password(p) => (|| {
                let a = self.existing(p.login())?;
                a.password = p.hash().cloned();
                a.hope = p.hope().cloned();
                (a.generation, a.cred_gen) = (g, g);
                a.tokens.clear();
                self.checked(p.login())
            })(),
            TxPart::Rehash(r) => (|| {
                let a = self.existing(r.login())?;
                if a.password.as_ref() != Some(r.from()) {
                    return Err(refused(format!("{}: its hash has changed", r.login())));
                }
                a.password = Some(r.to().clone());
                a.generation = g;
                Ok(())
            })(),
            TxPart::Link(l) => (|| {
                let a = self.existing(l.login())?;
                a.fingerprint = l.fingerprint().copied();
                a.tokens.clear();
                a.generation = g;
                self.checked(l.login())
            })(),
            TxPart::Token(t) => self.token(t),
            TxPart::PutRole(role) => {
                if let Some(why) = role_refusal(role) {
                    Err(refused(why))
                } else {
                    self.roles.insert(role.name.clone(), role.clone());
                    Ok(())
                }
            }
            TxPart::DeleteRole(name) => match self.roles.remove(name) {
                None => Err(refused(format!("no role {name}"))),
                Some(_) => {
                    for a in self.accounts.values_mut() {
                        if a.row.roles.contains(name) {
                            a.row.roles.retain(|r| r != name);
                            a.generation = g;
                            touched.logins.insert(a.row.login.clone());
                        }
                    }
                    Ok(())
                }
            },
            TxPart::ClearHopeSecrets(_) => {
                for a in self.accounts.values_mut().filter(|a| a.hope.is_some()) {
                    a.hope = None;
                    a.generation = g;
                    touched.logins.insert(a.row.login.clone());
                }
                Ok(())
            }
            TxPart::Anchor {
                identity,
                successor,
                via_next,
            } => {
                if self.anchors.contains_key(identity) {
                    Err(refused("the first anchor stands"))
                } else {
                    self.anchors.insert(
                        *identity,
                        AnchorRow {
                            successor: *successor,
                            via_next: *via_next,
                        },
                    );
                    Ok(())
                }
            }
            TxPart::Rotation(change) => self.rotate(change),
            _ => return None,
        };
        Some(done.map(|()| Answer::Nothing))
    }

    fn token(&mut self, t: &TokenChange) -> Result<(), StoreError> {
        let account = self.accounts.get_mut(t.login());
        match (t.change(), account) {
            (Change::Issue(selector, token, link), Some(a))
                if a.cred_gen == token.cred_gen
                    && a.fingerprint == *link
                    && !a.tokens.contains_key(selector) =>
            {
                a.tokens.insert(*selector, token.clone());
            }
            (Change::Issue(..), _) => return Err(refused("the account it was issued to changed")),
            (Change::Touch(selector, at, addr), a) => {
                let token = a.and_then(|a| a.tokens.get_mut(selector));
                let token = token.ok_or_else(|| refused("no such token"))?;
                (token.used_at, token.addr) = (*at, *addr);
            }
            (Change::Revoke(selector), Some(a)) => drop(a.tokens.remove(selector)),
            (Change::RevokeAll, Some(a)) => a.tokens.clear(),
            (Change::Revoke(_) | Change::RevokeAll, None) => {}
        }
        Ok(())
    }

    fn rotate(&mut self, change: &RotationChange) -> Result<(), StoreError> {
        let (from, to, at, state) = match change {
            RotationChange::Accept { from, to, at, .. } => (from, to, at, RotationState::Pending),
            RotationChange::Hold { from, to, at } => (from, to, at, RotationState::Held),
            RotationChange::Record { .. } => return Ok(()),
            step => {
                let r = self.rotations.get_mut(&step.from());
                let (r, state) = r
                    .and_then(|r| step.step(&r.state).map(|s| (r, s)))
                    .ok_or_else(|| refused("no rotation on file takes that step"))?;
                r.state = state;
                return Ok(());
            }
        };
        if self.rotations.contains_key(from) {
            return Err(refused("a key rotates once"));
        }
        let live = |r: &RotationRow| r.successor == *to && r.state != RotationState::Held;
        if state != RotationState::Held && self.rotations.values().any(live) {
            return Err(refused("one live rotation into a key"));
        }
        self.rotations.insert(
            *from,
            RotationRow {
                successor: *to,
                state,
                accepted_at: secs(*at),
            },
        );
        Ok(())
    }
}
