//! The account rows of the core file (`docs/proposals/account-store.md`
//! §4.2): each account part one or a few statements, run inside the
//! commit's transaction, the schema's checks and references refusing
//! what they refuse and the rest refused here. A delete takes the rows
//! that name what it deletes itself, as the memory store must, rather
//! than leave it to the references' cascades.

use std::collections::BTreeMap;

use hxd_core::access::AccessBits;
use hxd_core::account::resolve::{extra_slot, AccountRow, Role};
use hxd_core::account_store::password::{PasswordHash, SealedSecret};
use hxd_core::account_store::rows::{
    hope_key_refusal, login_refusal, role_refusal, rotation_refusal, secs, GENERATION, HOPE_KEY_ID,
};
use hxd_core::account_store::token::{Change, DeviceToken, TokenChange};
use hxd_core::account_store::{
    AnchorRow, ReadRows, RotationChange, RotationRow, RotationState, Snapshot, StoredAccount,
    Touched, TxPart,
};
use hxd_core::inbox::StoreError;
use hxd_core::Extras;
use rusqlite::{params, Connection, OptionalExtension};

fn sql<T>(r: rusqlite::Result<T>) -> Result<T, StoreError> {
    r.map_err(StoreError::new)
}

fn refused(why: impl Into<String>) -> StoreError {
    StoreError(why.into())
}

fn key(blob: Vec<u8>) -> Result<[u8; 32], StoreError> {
    blob.try_into()
        .map_err(|_| refused("a stored key is not 32 bytes"))
}

/// The rows as `conn` reads them, inside a commit's transaction or not.
pub(crate) struct Read<'a>(pub &'a Connection);

impl ReadRows for Read<'_> {
    fn account(&self, login: &str) -> Result<Option<StoredAccount>, StoreError> {
        let c = self.0;
        type Cols = (
            Option<String>,
            Option<String>,
            bool,
            Option<Vec<u8>>,
            (Option<bool>, Option<bool>, Option<bool>),
            Option<String>,
            (i64, i64, i64),
        );
        let found: Option<Cols> = sql(c
            .query_row(
                "SELECT name, password_hash, bot, identity_fp, identity_login, allow_self_link,
                        reserve_name, pronouns, generation, cred_gen, created_at
                 FROM account WHERE login = ?1",
                params![login],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        (r.get(4)?, r.get(5)?, r.get(6)?),
                        r.get(7)?,
                        (r.get(8)?, r.get(9)?, r.get(10)?),
                    ))
                },
            )
            .optional())?;
        let Some((name, hash, bot, fp, (il, asl, rn), pronouns, (g, cg, at))) = found else {
            return Ok(None);
        };
        let pairs = |q: &str| -> Result<Vec<(rusqlite::types::Value, i64)>, StoreError> {
            let mut stmt = sql(c.prepare_cached(q))?;
            let rows = sql(stmt.query_map(params![login], |r| Ok((r.get(0)?, r.get(1)?))))?;
            sql(rows.collect())
        };
        let mut access = BTreeMap::new();
        for (b, on) in pairs("SELECT bit, granted FROM account_access WHERE login = ?1")? {
            if let rusqlite::types::Value::Integer(b) = b {
                access.insert(b as u8, on != 0);
            }
        }
        let mut extra = BTreeMap::new();
        for (k, on) in pairs("SELECT key, value FROM account_extra WHERE login = ?1")? {
            if let rusqlite::types::Value::Text(k) = k {
                extra.insert(k, on != 0);
            }
        }
        let mut roles = Vec::new();
        for (r, _) in pairs("SELECT role, ord FROM account_role WHERE login = ?1 ORDER BY ord")? {
            if let rusqlite::types::Value::Text(r) = r {
                roles.push(r);
            }
        }
        let hope = sql(c
            .query_row(
                "SELECT key_id, nonce, sealed FROM hope_secret WHERE login = ?1",
                params![login],
                |r| Ok(SealedSecret::from_stored(r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional())?;
        let mut stmt = sql(c.prepare_cached(
            "SELECT selector, verifier, cred_gen, floor, device, created_at, used_at, addr
             FROM device_token WHERE login = ?1",
        ))?;
        let rows = sql(stmt.query_map(params![login], |r| {
            Ok((
                r.get(0)?,
                DeviceToken {
                    verifier: r.get(1)?,
                    cred_gen: r.get::<_, i64>(2)? as u64,
                    floor: r.get::<_, i64>(3)? as u64,
                    device: r.get(4)?,
                    created_at: r.get::<_, i64>(5)? as u64,
                    used_at: r.get::<_, i64>(6)? as u64,
                    addr: (r.get::<_, Option<String>>(7)?).and_then(|a| a.parse().ok()),
                },
            ))
        }))?;
        let tokens = sql(rows.collect())?;
        Ok(Some(StoredAccount {
            row: AccountRow {
                login: login.to_owned(),
                name,
                bot,
                identity_login: il,
                allow_self_link: asl,
                reserve_name: rn,
                pronouns,
                access,
                extra,
                roles,
            },
            password: hash.map(PasswordHash::from_stored),
            hope,
            fingerprint: fp.map(key).transpose()?,
            tokens,
            generation: g as u64,
            cred_gen: cg as u64,
            created_at: at as u64,
        }))
    }

    fn linking(&self, fp: &[u8; 32]) -> Result<Option<String>, StoreError> {
        sql(self
            .0
            .query_row(
                "SELECT login FROM account WHERE identity_fp = ?1",
                params![&fp[..]],
                |r| r.get(0),
            )
            .optional())
    }

    fn role(&self, name: &str) -> Result<Option<Role>, StoreError> {
        let c = self.0;
        let found = sql(c
            .query_row(
                "SELECT title, color, position, mentionable FROM role WHERE name = ?1",
                params![name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<u32>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )
            .optional())?;
        let Some((title, color, position, mentionable)) = found else {
            return Ok(None);
        };
        let mut access = AccessBits::empty();
        let mut stmt = sql(c.prepare_cached("SELECT bit FROM role_access WHERE role = ?1"))?;
        for b in sql(stmt.query_map(params![name], |r| r.get::<_, u8>(0)))? {
            access = access.with(sql(b)?);
        }
        let mut extra = Extras::<bool>::default();
        let mut stmt = sql(c.prepare_cached("SELECT key FROM role_extra WHERE role = ?1"))?;
        for k in sql(stmt.query_map(params![name], |r| r.get::<_, String>(0)))? {
            if let Some(slot) = extra_slot(&mut extra, &sql(k)?) {
                *slot = true;
            }
        }
        Ok(Some(Role {
            name: name.to_owned(),
            title,
            color,
            position,
            mentionable,
            access,
            extra,
        }))
    }

    fn anchor(&self, id: &[u8; 32]) -> Result<Option<AnchorRow>, StoreError> {
        let found = sql(self
            .0
            .query_row(
                "SELECT successor, via_next FROM identity_anchor WHERE identity = ?1",
                params![&id[..]],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, bool>(1)?)),
            )
            .optional())?;
        found
            .map(|(s, via_next)| {
                Ok(AnchorRow {
                    successor: key(s)?,
                    via_next,
                })
            })
            .transpose()
    }

    fn rotation(&self, from: &[u8; 32]) -> Result<Option<RotationRow>, StoreError> {
        let found = sql(self
            .0
            .query_row(
                "SELECT successor, state, accepted_at, login FROM identity_rotation_state
                 WHERE predecessor = ?1",
                params![&from[..]],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional())?;
        found
            .map(|(s, state, at, login)| {
                Ok(RotationRow {
                    successor: key(s)?,
                    state: RotationState::from_code(state, login)
                        .ok_or_else(|| refused(format!("rotation state {state}")))?,
                    accepted_at: at as u64,
                })
            })
            .transpose()
    }
}

/// Every key of a column, for [`load`].
fn all<T: rusqlite::types::FromSql>(c: &Connection, q: &str) -> Result<Vec<T>, StoreError> {
    let mut stmt = sql(c.prepare(q))?;
    let rows = sql(stmt.query_map([], |r| r.get(0)))?;
    sql(rows.collect())
}

pub(crate) fn load(c: &Connection) -> Result<Snapshot, StoreError> {
    let read = Read(c);
    let mut snap = Snapshot::default();
    for login in all::<String>(c, "SELECT login FROM account")? {
        if let Some(a) = read.account(&login)? {
            snap.accounts.insert(login, a);
        }
    }
    for name in all::<String>(c, "SELECT name FROM role")? {
        if let Some(r) = read.role(&name)? {
            snap.roles.insert(name, r);
        }
    }
    for id in all::<Vec<u8>>(c, "SELECT identity FROM identity_anchor")? {
        let id = key(id)?;
        if let Some(a) = read.anchor(&id)? {
            snap.anchors.insert(id, a);
        }
    }
    for from in all::<Vec<u8>>(c, "SELECT predecessor FROM identity_rotation_state")? {
        let from = key(from)?;
        if let Some(r) = read.rotation(&from)? {
            snap.rotations.insert(from, r);
        }
    }
    let mut stmt = sql(c.prepare("SELECT key, CAST(value AS BLOB) FROM store_meta"))?;
    let rows = sql(stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))))?;
    snap.meta = sql(rows.collect())?;
    Ok(snap)
}

/// The generation a commit's account writes take.
pub(crate) fn next_generation(c: &Connection) -> Result<u64, StoreError> {
    let last: Option<String> = sql(c
        .query_row(
            "SELECT CAST(value AS TEXT) FROM store_meta WHERE key = ?1",
            params![GENERATION],
            |r| r.get(0),
        )
        .optional())?;
    let next = last.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) + 1;
    sql(c.execute(
        "INSERT INTO store_meta (key, value) VALUES (?1, CAST(?2 AS BLOB))
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        params![GENERATION, next.to_string()],
    ))?;
    Ok(next)
}

/// The key id `store_meta` records for the HOPE secrets, if any.
fn hope_key(c: &Connection) -> Result<Option<Vec<u8>>, StoreError> {
    sql(c
        .query_row(
            "SELECT CAST(value AS BLOB) FROM store_meta WHERE key = ?1",
            params![HOPE_KEY_ID],
            |r| r.get(0),
        )
        .optional())
}

/// The row's own bits, extras and roles, as `row` has them.
fn write_owned(c: &Connection, row: &AccountRow) -> Result<(), StoreError> {
    let login = &row.login;
    for table in ["account_access", "account_extra", "account_role"] {
        sql(c.execute(
            &format!("DELETE FROM {table} WHERE login = ?1"),
            params![login],
        ))?;
    }
    for (b, on) in &row.access {
        sql(c.execute(
            "INSERT INTO account_access (login, bit, granted) VALUES (?1, ?2, ?3)",
            params![login, b, on],
        ))?;
    }
    for (k, on) in &row.extra {
        sql(c.execute(
            "INSERT INTO account_extra (login, key, value) VALUES (?1, ?2, ?3)",
            params![login, k, on],
        ))?;
    }
    for (ord, role) in row.roles.iter().enumerate() {
        if Read(c).role(role)?.is_none() {
            return Err(refused(format!("no role {role}")));
        }
        sql(c.execute(
            "INSERT INTO account_role (login, role, ord) VALUES (?1, ?2, ?3)",
            params![login, role, ord as i64],
        ))?;
    }
    Ok(())
}

/// One statement's count of rows, refused where it found none.
fn one(n: usize, what: impl FnOnce() -> String) -> Result<(), StoreError> {
    match n {
        0 => Err(refused(what())),
        _ => Ok(()),
    }
}

/// Apply an account part at generation `g`; `None` for a part that is
/// not one.
pub(crate) fn part_in(
    c: &Connection,
    part: &TxPart,
    g: u64,
    touched: &mut Touched,
) -> Option<Result<(), StoreError>> {
    let g = g as i64;
    let no_account = |login: &str| format!("no account {login}");
    Some(match part {
        TxPart::CreateAccount(row, at) => (|| {
            if let Some(why) = login_refusal(&row.login) {
                return Err(refused(why));
            }
            sql(c.execute(
                "INSERT INTO account (login, name, bot, identity_login, allow_self_link,
                     reserve_name, pronouns, generation, cred_gen, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9)",
                params![
                    row.login,
                    row.name,
                    row.bot,
                    row.identity_login,
                    row.allow_self_link,
                    row.reserve_name,
                    row.pronouns,
                    g,
                    secs(*at) as i64
                ],
            ))?;
            write_owned(c, row)
        })(),
        TxPart::UpdateAccount(row) => (|| {
            let n = sql(c.execute(
                "UPDATE account SET name = ?2, bot = ?3, identity_login = ?4,
                     allow_self_link = ?5, reserve_name = ?6, pronouns = ?7,
                     cred_gen = CASE WHEN bot IS ?3
                                 AND (NOT bot AND (password_hash IS NULL
                                                   OR COALESCE(identity_login, 1)))
                                  IS (NOT ?3 AND (password_hash IS NULL OR COALESCE(?4, 1)))
                                THEN cred_gen ELSE ?8 END,
                     generation = ?8
                 WHERE login = ?1",
                params![
                    row.login,
                    row.name,
                    row.bot,
                    row.identity_login,
                    row.allow_self_link,
                    row.reserve_name,
                    row.pronouns,
                    g
                ],
            ))?;
            one(n, || no_account(&row.login))?;
            stale_tokens(c, &row.login)?;
            write_owned(c, row)
        })(),
        TxPart::DeleteAccount(login) => (|| {
            let n = sql(c.execute("DELETE FROM account WHERE login = ?1", params![login]))?;
            one(n, || no_account(login))?;
            for table in [
                "account_access",
                "account_extra",
                "account_role",
                "hope_secret",
                "device_token",
            ] {
                sql(c.execute(
                    &format!("DELETE FROM {table} WHERE login = ?1"),
                    params![login],
                ))?;
            }
            Ok(())
        })(),
        TxPart::Password(p) => (|| {
            let n = sql(c.execute(
                "UPDATE account SET password_hash = ?2, generation = ?3, cred_gen = ?3
                 WHERE login = ?1",
                params![p.login(), p.hash().map(PasswordHash::phc), g],
            ))?;
            one(n, || no_account(p.login()))?;
            stale_tokens(c, p.login())?;
            sql(c.execute(
                "DELETE FROM hope_secret WHERE login = ?1",
                params![p.login()],
            ))?;
            if let Some(s) = p.hope() {
                if let Some(why) = hope_key_refusal(hope_key(c)?.as_deref(), s) {
                    return Err(StoreError(why));
                }
                sql(c.execute(
                    "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
                     ON CONFLICT (key) DO NOTHING",
                    params![HOPE_KEY_ID, s.key_id()],
                ))?;
                sql(c.execute(
                    "INSERT INTO hope_secret (login, key_id, nonce, sealed) VALUES (?1, ?2, ?3, ?4)",
                    params![p.login(), s.key_id(), s.nonce(), s.sealed()],
                ))?;
            }
            Ok(())
        })(),
        TxPart::Rehash(r) => (|| {
            let n = sql(c.execute(
                "UPDATE account SET password_hash = ?3, generation = ?4
                 WHERE login = ?1 AND password_hash = ?2",
                params![r.login(), r.from().phc(), r.to().phc(), g],
            ))?;
            one(n, || format!("{}: no account holding that hash", r.login()))
        })(),
        TxPart::Link(l) => (|| {
            let n = sql(c.execute(
                "UPDATE account SET identity_fp = ?2, generation = ?3 WHERE login = ?1",
                params![l.login(), l.fingerprint().map(|f| &f[..]), g],
            ))?;
            one(n, || no_account(l.login()))?;
            revoke_all(c, l.login())
        })(),
        TxPart::Token(t) => token(c, t),
        TxPart::PutRole(role) => (|| {
            if let Some(why) = role_refusal(role) {
                return Err(refused(why));
            }
            sql(c.execute(
                "INSERT INTO role (name, title, color, position, mentionable)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (name) DO UPDATE SET title = excluded.title,
                     color = excluded.color, position = excluded.position,
                     mentionable = excluded.mentionable",
                params![
                    role.name,
                    role.title,
                    role.color,
                    role.position,
                    role.mentionable
                ],
            ))?;
            for table in ["role_access", "role_extra"] {
                sql(c.execute(
                    &format!("DELETE FROM {table} WHERE role = ?1"),
                    params![role.name],
                ))?;
            }
            for b in (0..64u8).filter(|b| role.access.has(*b)) {
                sql(c.execute(
                    "INSERT INTO role_access (role, bit) VALUES (?1, ?2)",
                    params![role.name, b],
                ))?;
            }
            for k in role.extra_names() {
                sql(c.execute(
                    "INSERT INTO role_extra (role, key) VALUES (?1, ?2)",
                    params![role.name, k],
                ))?;
            }
            Ok(())
        })(),
        TxPart::DeleteRole(name) => (|| {
            let holders: Vec<String> = {
                let mut stmt = sql(c.prepare("SELECT login FROM account_role WHERE role = ?1"))?;
                let rows = sql(stmt.query_map(params![name], |r| r.get(0)))?;
                sql(rows.collect())?
            };
            for table in ["account_role", "role_access", "role_extra"] {
                sql(c.execute(
                    &format!("DELETE FROM {table} WHERE role = ?1"),
                    params![name],
                ))?;
            }
            let n = sql(c.execute("DELETE FROM role WHERE name = ?1", params![name]))?;
            one(n, || format!("no role {name}"))?;
            for login in holders {
                sql(c.execute(
                    "UPDATE account SET generation = ?2 WHERE login = ?1",
                    params![login, g],
                ))?;
                touched.logins.insert(login);
            }
            Ok(())
        })(),
        TxPart::ClearHopeSecrets(next) => (|| {
            let holders: Vec<String> = all(c, "SELECT login FROM hope_secret")?;
            sql(c.execute("DELETE FROM hope_secret", []))?;
            sql(c.execute(
                "INSERT INTO store_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                params![HOPE_KEY_ID, next.next_key_id()],
            ))?;
            for login in holders {
                sql(c.execute(
                    "UPDATE account SET generation = ?2 WHERE login = ?1",
                    params![login, g],
                ))?;
                touched.logins.insert(login);
            }
            Ok(())
        })(),
        TxPart::Anchor {
            identity,
            successor,
            via_next,
        } => sql(c.execute(
            "INSERT INTO identity_anchor (identity, successor, via_next) VALUES (?1, ?2, ?3)",
            params![&identity[..], &successor[..], via_next],
        ))
        .map(drop),
        TxPart::Rotation(change) => rotate(c, change),
        _ => return None,
    })
}

/// The login's tokens of a credential it no longer has.
fn stale_tokens(c: &Connection, login: &str) -> Result<(), StoreError> {
    sql(c.execute(
        "DELETE FROM device_token WHERE login = ?1
         AND cred_gen <> (SELECT cred_gen FROM account WHERE login = ?1)",
        params![login],
    ))
    .map(drop)
}

fn revoke_all(c: &Connection, login: &str) -> Result<(), StoreError> {
    sql(c.execute("DELETE FROM device_token WHERE login = ?1", params![login])).map(drop)
}

fn token(c: &Connection, t: &TokenChange) -> Result<(), StoreError> {
    let login = t.login();
    match t.change() {
        Change::Issue(selector, token, link) => {
            let n = sql(c.execute(
                "INSERT INTO device_token (login, selector, verifier, cred_gen, floor, device,
                     created_at, used_at, addr)
                 SELECT login, ?2, ?3, cred_gen, ?5, ?6, ?7, ?8, ?9 FROM account
                 WHERE login = ?1 AND cred_gen = ?4 AND identity_fp IS ?10",
                params![
                    login,
                    selector,
                    token.verifier,
                    token.cred_gen as i64,
                    token.floor as i64,
                    token.device,
                    token.created_at as i64,
                    token.used_at as i64,
                    token.addr.map(|a| a.to_string()),
                    link.as_ref().map(|f| &f[..]),
                ],
            ))?;
            one(n, || "the account it was issued to changed".into())
        }
        Change::Touch(selector, at, addr) => {
            let n = sql(c.execute(
                "UPDATE device_token SET used_at = ?3, addr = ?4
                 WHERE login = ?1 AND selector = ?2",
                params![login, selector, *at as i64, addr.map(|a| a.to_string())],
            ))?;
            one(n, || "no such token".into())
        }
        Change::Revoke(selector) => sql(c.execute(
            "DELETE FROM device_token WHERE login = ?1 AND selector = ?2",
            params![login, selector],
        ))
        .map(drop),
        Change::RevokeAll => revoke_all(c, login),
    }
}

fn rotate(c: &Connection, change: &RotationChange) -> Result<(), StoreError> {
    let kept = crate::relationships::kept_successor_in(c, &change.from())?;
    if let Some(why) = rotation_refusal(change, &Read(c), kept)? {
        return Err(refused(why));
    }
    let (from, to, at, state) = match change {
        RotationChange::Accept {
            from,
            to,
            at,
            record,
        } => {
            if let Some(record) = record {
                crate::relationships::keep_rotation_in(c, from, to, record)?;
            }
            (from, to, at, RotationState::Pending)
        }
        RotationChange::Hold { from, to, at } => (from, to, at, RotationState::Held),
        RotationChange::Record { from, to, record } => {
            return crate::relationships::keep_rotation_in(c, from, to, record)
        }
        step => {
            let state = (Read(c).rotation(&step.from())?)
                .and_then(|r| step.step(&r.state))
                .ok_or_else(|| refused("no rotation on file takes that step"))?;
            return sql(c.execute(
                "UPDATE identity_rotation_state SET state = ?2, login = ?3 WHERE predecessor = ?1",
                params![&step.from()[..], state.code(), state.login()],
            ))
            .map(drop);
        }
    };
    sql(c.execute(
        "INSERT INTO identity_rotation_state (predecessor, successor, state, accepted_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![&from[..], &to[..], state.code(), secs(*at) as i64],
    ))
    .map(drop)
}
