//! The import (`docs/proposals/account-store.md` §11): the accounts
//! directory, the roles file and the successors file read into the rows
//! one commit writes, by §11.2's rule that who can log in, and how, what
//! each identity reaches and what each mailbox is keyed by is the same
//! after as before. A finding that would change that refuses the whole
//! import; one that would not is dropped or skipped and reported.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use hl_identity::Fingerprint;
use hxd_core::account::resolve::{AccountRow, Roles};
use hxd_core::account_store::password::{self, HashError, Hasher, HopeSecrets};
use hxd_core::account_store::{
    link, AnchorRow, RotationChange, RotationState, Snapshot, StoreTx, TxPart,
};
use hxd_core::accounts::verify_running;
use hxd_core::inbox::Mailbox;
use hxd_core::outbox::{JobSpec, StoreName};
use hxd_core::relationships::{self, RelationshipStore, Report};

use crate::codec::{self, named_bit, AccountFile};
use crate::successors::{self, Moves};
use crate::valid_login;

#[cfg(any(test, feature = "test-support"))]
pub mod differential;
#[cfg(test)]
mod tests;

/// Where the import reads from.
pub struct Sources<'a> {
    pub accounts: &'a Path,
    pub roles: Option<&'a Path>,
    pub successors: Option<&'a Path>,
    /// The reserved system login, which no file makes an account.
    pub reserved: Option<&'a str>,
}

/// What the import found in one file: never a line's text, which may
/// hold a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: PathBuf,
    pub line: Option<usize>,
    pub reason: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(n) => write!(f, "{}:{n}: {}", self.file.display(), self.reason),
            None => write!(f, "{}: {}", self.file.display(), self.reason),
        }
    }
}

/// Every refusal the sources hold, at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub Vec<Finding>);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.0.iter().enumerate() {
            write!(f, "{}{r}", if i == 0 { "" } else { "\n" })?;
        }
        Ok(())
    }
}

/// An account as it imports.
#[derive(Clone)]
pub struct Imported {
    pub row: AccountRow,
    password: Option<String>,
    pub fingerprint: Option<[u8; 32]>,
}

impl Imported {
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// The password as written, to be hashed.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }
}

impl fmt::Debug for Imported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        (f.debug_struct("Imported").field("row", &self.row))
            .field("has_password", &self.has_password())
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// A delete a stop left unfinished: its mailbox, and the relationships'
/// other mailboxes it purges, as the delete purges them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delete {
    pub mailbox: Mailbox,
    pub also: Vec<Mailbox>,
}

/// A rotation as it imports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub from: [u8; 32],
    pub to: [u8; 32],
    pub moves: Moves,
    /// Its record, where the store does not hold it yet.
    pub record: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct Import {
    pub roles: Roles,
    pub accounts: Vec<Imported>,
    pub deletes: Vec<Delete>,
    pub anchors: Vec<([u8; 32], AnchorRow)>,
    pub rotations: Vec<Rotation>,
    /// What was dropped or skipped.
    pub report: Vec<Finding>,
}

impl Import {
    /// The one commit that writes it, made at `at`, each password hashed
    /// by `hasher`, and sealed by `hope` while HOPE is on: the store keeps
    /// none as written. Blocks for an argon2 run per password.
    pub fn tx(
        &self,
        at: SystemTime,
        hasher: &Hasher,
        hope: Option<&HopeSecrets>,
    ) -> Result<StoreTx, HashError> {
        let mut parts: Vec<TxPart> = self.roles.iter().cloned().map(TxPart::PutRole).collect();
        let hashed = bounded(&self.accounts, verify_running(), |a| {
            (a.password.as_ref())
                .map(|p| password::set(&a.row.login, p, hasher, hope))
                .transpose()
        })?;
        for (a, hashed) in self.accounts.iter().zip(hashed) {
            parts.push(TxPart::CreateAccount(a.row.clone(), at));
            parts.extend(hashed);
            if let Some(fp) = a.fingerprint {
                parts.push(link::link(&a.row.login, fp));
            }
        }
        parts.extend(successor_parts(&self.anchors, &self.rotations, at));
        for d in &self.deletes {
            parts.push(TxPart::Purge(d.mailbox.clone()));
            let purged = std::iter::once(&d.mailbox).chain(&d.also);
            let purged = purged.cloned().map(relationships::Part::Purge).collect();
            parts.push(TxPart::Relationships(purged, Report::none()));
            for store in StoreName::ALL {
                parts.push(TxPart::Job(JobSpec::purge(store, &d.mailbox)));
            }
        }
        Ok(StoreTx {
            expect: Vec::new(),
            parts,
        })
    }
}

fn successor_parts(
    anchors: &[([u8; 32], AnchorRow)],
    rotations: &[Rotation],
    at: SystemTime,
) -> Vec<TxPart> {
    let mut parts: Vec<_> = (anchors.iter())
        .map(|(identity, a)| TxPart::Anchor {
            identity: *identity,
            successor: a.successor,
            via_next: a.via_next,
        })
        .collect();
    for r in rotations {
        let (from, to) = (r.from, r.to);
        parts.push(TxPart::Rotation(match r.moves {
            Moves::Held => RotationChange::Hold { from, to, at },
            _ => RotationChange::Accept {
                from,
                to,
                at,
                record: r.record.clone(),
            },
        }));
        if r.moves == Moves::Done {
            parts.push(TxPart::Rotation(RotationChange::Moved(from)));
        }
    }
    parts
}

/// The successors file alone, as a core file already holding the accounts
/// takes it: the parts of the one commit, made at `at`, and what was
/// dropped or skipped. `has` is what the core file holds.
///
/// It may hold commitments and rotations already, taken by a start that
/// did not find the file: refused unless the file says each of them too,
/// so what is on file after is what the file says.
///
/// The file does not say how far a pending rotation got, so it is told
/// from the links as they are now. One whose predecessor no account links
/// has moved its link, or had none to move, and is finished rather than
/// planned again. One said to have moved whose predecessor an account still
/// links left that account behind, another linking the key it lands on: it
/// waits, or is pending where nobody links that key now. One pending in the
/// file stays so whoever links the key: noting it waiting is what places
/// its bans there, which one that moved placed already.
pub fn successors_alone(
    path: &Path,
    core: &dyn RelationshipStore,
    has: &Snapshot,
    at: SystemTime,
) -> Result<(Vec<TxPart>, Vec<Finding>), Refused> {
    let mut f = Findings::default();
    let (anchors, mut rotations) = successors(path, core, &mut f);
    // What the reader refused it leaves out, which is not unsaid.
    if f.refused.is_empty() {
        unsaid(path, has, &anchors, &rotations, &mut f);
    }
    if !f.refused.is_empty() {
        return Err(Refused(f.refused));
    }
    let links = |fp: &[u8; 32]| {
        let mut accounts = has.accounts.values();
        let linked = accounts.find(|a| a.fingerprint.as_ref() == Some(fp));
        linked.map(|a| a.row.login.clone())
    };
    let onward: HashMap<_, _> = (rotations.iter())
        .filter(|r| r.moves != Moves::Held)
        .map(|r| (r.from, r.to))
        .collect();
    // Bounded for a file whose rotations loop.
    let walk = |to: [u8; 32]| {
        std::iter::successors(Some(to), |k| onward.get(k).copied()).take(onward.len() + 1)
    };
    let mut left_behind = HashSet::new();
    for r in rotations.iter_mut().filter(|r| r.moves == Moves::Done) {
        // In a loop, it would wait for itself.
        if let Some(login) = links(&r.from).filter(|_| walk(r.to).all(|k| k != r.from)) {
            let (from, to) = (Fingerprint(r.from), Fingerprint(r.to));
            let what = format!(
                "the rotation from {from} to {to} left {login} linking the key it rotated \
                 away; it moves to {to} once no other account links that"
            );
            f.report(path, None, what);
            r.moves = Moves::Pending;
            left_behind.insert(r.from);
        }
    }
    let mut parts = successor_parts(&anchors, &rotations, at);
    for r in rotations.iter().filter(|r| r.moves == Moves::Pending) {
        let lands = walk(r.to).last().expect("the walk starts at `to`");
        let step = match (links(&r.from), links(&lands)) {
            // Where the link of one that moved it went: on the key it lands
            // on, or on one that is still to rotate on.
            (None, _) => RotationChange::Finishing(r.from, walk(r.to).find_map(|k| links(&k))),
            (Some(_), Some(_)) if left_behind.contains(&r.from) => RotationChange::Wait(r.from),
            _ => continue,
        };
        parts.push(TxPart::Rotation(step));
    }
    parts.retain(|p| match p {
        TxPart::Anchor { identity, .. } => !has.anchors.contains_key(identity),
        TxPart::Rotation(change) => match (has.rotations.get(&change.from()), change) {
            (None, _) => true,
            (Some(_), RotationChange::Accept { .. } | RotationChange::Hold { .. }) => false,
            (Some(r), _) => r.state == RotationState::Pending,
        },
        _ => true,
    });
    for r in rotations {
        if let (true, Some(record)) = (has.rotations.contains_key(&r.from), r.record) {
            let (from, to) = (r.from, r.to);
            parts.push(TxPart::Rotation(RotationChange::Record {
                from,
                to,
                record,
            }));
        }
    }
    Ok((parts, f.report))
}

/// Refuse where `has` holds what the file does not say. Within what it
/// says, its reader has settled what may stand beside what; of anything
/// else, such as a rotation from a key the file commits to another,
/// nothing has.
fn unsaid(
    path: &Path,
    has: &Snapshot,
    anchors: &[([u8; 32], AnchorRow)],
    rotations: &[Rotation],
    f: &mut Findings,
) {
    let anchors: HashMap<_, _> = anchors.iter().map(|(id, a)| (id, a.successor)).collect();
    let rotations: HashMap<_, _> = (rotations.iter())
        .map(|r| (&r.from, (r.to, r.moves == Moves::Held)))
        .collect();
    let mut lines = Vec::new();
    for (id, a) in &has.anchors {
        if anchors.get(id) != Some(&a.successor) {
            let next = if a.via_next { "next " } else { "" };
            let successor = successors::b64(&a.successor);
            lines.push(format!("{} = {next}{successor}", Fingerprint(*id)));
        }
    }
    for (from, r) in &has.rotations {
        let held = r.state == RotationState::Held;
        if rotations.get(from) != Some(&(r.successor, held)) {
            let (from, to) = (Fingerprint(*from), Fingerprint(r.successor));
            lines.push(format!("{from} => {to}{}", if held { " held" } else { "" }));
        }
    }
    if !lines.is_empty() {
        let what = format!(
            "a start that did not find this file took into the core file what it does not say, \
             and might have refused. If every line below is right, put them all first in this \
             file, removing none, and start again. If one is not, or this is said again, put back \
             a copy of the core file from before that start:\n{}",
            lines.join("\n")
        );
        f.refuse(path, None, what);
    }
}

/// Read every source into what one commit writes, or refuse with every
/// refusal at once. `core` is the relationships of the core file the
/// import will commit to: the rotation records it keeps, and where a
/// rotation moved a deleted account's rows.
pub fn import(src: &Sources, core: &dyn RelationshipStore) -> Result<Import, Refused> {
    let mut f = Findings::default();
    let roles = match src.roles.map(|p| (p, std::fs::read_to_string(p))) {
        None => Roles::default(),
        Some((_, Err(e))) if e.kind() == std::io::ErrorKind::NotFound => Roles::default(),
        Some((p, read)) => {
            match read
                .map_err(|e| e.to_string())
                .and_then(|t| codec::parse_roles(&t))
            {
                Ok(roles) => roles,
                Err(e) => {
                    f.refuse(p, None, e);
                    Roles::default()
                }
            }
        }
    };
    let (accounts, deletes) = accounts(src, &roles, core, &mut f);
    let (anchors, rotations) = match src.successors {
        Some(p) => successors(p, core, &mut f),
        None => Default::default(),
    };
    if !f.refused.is_empty() {
        return Err(Refused(f.refused));
    }
    Ok(Import {
        roles,
        accounts,
        deletes,
        anchors,
        rotations,
        report: f.report,
    })
}

#[derive(Default)]
struct Findings {
    refused: Vec<Finding>,
    report: Vec<Finding>,
}

impl Findings {
    fn refuse(&mut self, file: &Path, line: Option<usize>, reason: impl Into<String>) {
        self.refused.push(finding(file, line, reason));
    }
    fn report(&mut self, file: &Path, line: Option<usize>, reason: impl Into<String>) {
        self.report.push(finding(file, line, reason));
    }
}

fn finding(file: &Path, line: Option<usize>, reason: impl Into<String>) -> Finding {
    Finding {
        file: file.to_owned(),
        line,
        reason: reason.into(),
    }
}

/// The file's text parsed, or why not, by line and the parser's message
/// alone, never the text it stopped at.
fn parse(path: &Path) -> Result<AccountFile, (Option<usize>, String)> {
    let text = std::fs::read_to_string(path).map_err(|e| (None, e.to_string()))?;
    parse_text(&text)
}

fn parse_text(text: &str) -> Result<AccountFile, (Option<usize>, String)> {
    toml::from_str(text).map_err(|e| {
        let line = e.span().map(|s| text[..s.start].matches('\n').count() + 1);
        // A message about a value may quote it, and this one is a secret:
        // read as a table, however its key is spelled.
        let table = toml::from_str::<toml::Table>(text);
        let secret = table.is_ok_and(|t| t.get("password").is_some_and(|p| !p.is_str()));
        match secret {
            true => (line, "password is not a string".to_owned()),
            false => (line, e.message().to_owned()),
        }
    })
}

fn accounts(
    src: &Sources,
    roles: &Roles,
    core: &dyn RelationshipStore,
    f: &mut Findings,
) -> (Vec<Imported>, Vec<Delete>) {
    let dir = src.accounts;
    // A listing cut short could miss an account, or a delete whose login
    // or key would then go to someone else.
    // Sorted, so what a refusal names doesn't hang on the order the
    // filesystem lists the directory in.
    let mut names = match std::fs::read_dir(dir).and_then(|rd| {
        rd.map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>, _>>()
    }) {
        Ok(names) => names,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Default::default(),
        Err(e) => {
            f.refuse(dir, None, e.to_string());
            return Default::default();
        }
    };
    names.sort();
    let mut live: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut tombstones = Vec::new();
    let mut folded = Vec::new();
    for name in names {
        if let Some(login) = name.strip_suffix(".toml.deleting") {
            if valid_login(login) {
                tombstones.push((name.clone(), login.to_ascii_lowercase()));
            }
            continue;
        }
        let Some(login) = name.strip_suffix(".toml").filter(|l| valid_login(l)) else {
            // A lookup by login opens `<login>.toml`, which a filesystem
            // that folds case answers with this file too.
            let cut = name.len().saturating_sub(5);
            let (stem, ext) = name.split_at_checked(cut).unwrap_or_default();
            if ext.eq_ignore_ascii_case(".toml") && valid_login(stem) {
                folded.push((name.clone(), stem.to_ascii_lowercase()));
            }
            continue;
        };
        // Through a symlink, as a lookup reads it.
        match std::fs::metadata(dir.join(&name)) {
            Ok(m) if !m.is_file() => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => f.refuse(&dir.join(&name), None, e.to_string()),
            Ok(_) => {}
        }
        live.entry(login.to_ascii_lowercase())
            .or_default()
            .push(name.clone());
    }
    // Listed by no lookup, by key or of every login; reached by its login
    // alone, where it is reached at all.
    for (name, login) in folded {
        let path = dir.join(&name);
        let lookup = std::fs::metadata(dir.join(format!("{login}.toml")));
        if !live.contains_key(&login) && lookup.is_ok_and(|m| m.is_file()) {
            let why =
                format!("its login reaches it, but no listing does; rename it to {login}.toml");
            f.refuse(&path, None, why);
        } else if std::fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            f.report(
                &path,
                None,
                "its extension not lowercase, no login reaches it; skipped",
            );
        }
    }
    let mut accounts = Vec::new();
    let mut linked: HashMap<[u8; 32], PathBuf> = HashMap::new();
    for (login, names) in &live {
        if names.len() > 1 {
            let path = dir.join(&names[0]);
            f.refuse(
                &path,
                None,
                format!("{} names the same login", names[1..].join(", ")),
            );
            continue;
        }
        let path = dir.join(&names[0]);
        if names[0] != format!("{login}.toml") {
            // A lookup opens `<login>.toml`: on a filesystem that folds case
            // that is this file, and on one that does not, nothing.
            let folded = std::fs::metadata(dir.join(format!("{login}.toml")));
            if !folded.is_ok_and(|m| m.is_file()) {
                // Its key still stands in a lookup by key, which finds it
                // and then no account: no other account may take the key.
                let key = parse(&path).ok().and_then(|file| canonical(&file));
                if let Some(other) = key.and_then(|fp| linked.insert(fp, path.clone())) {
                    f.refuse(
                        &path,
                        None,
                        format!("links the key {} links", other.display()),
                    );
                }
                f.report(
                    &path,
                    None,
                    "not lowercase, so no login reaches it; skipped",
                );
                continue;
            }
        }
        if src.reserved.map(str::to_ascii_lowercase).as_deref() == Some(login.as_str()) {
            f.report(&path, None, "the reserved system login; skipped");
            continue;
        }
        let file = match parse(&path) {
            Ok(file) => file,
            Err((line, why)) => {
                f.refuse(&path, line, why);
                continue;
            }
        };
        let Some(a) = account(login, &path, file, roles, f) else {
            continue;
        };
        if let Some(fp) = a.fingerprint {
            if let Some(other) = linked.insert(fp, path.clone()) {
                f.refuse(
                    &path,
                    None,
                    format!("links the key {} links", other.display()),
                );
            }
        }
        accounts.push(a);
    }
    let mut deletes = Vec::new();
    for (name, login) in tombstones {
        let path = dir.join(&name);
        if live.contains_key(&login) {
            f.refuse(
                &path,
                None,
                "a delete unfinished beside a live file of its login",
            );
            continue;
        }
        let file = match parse(&path) {
            Ok(file) => file,
            Err((line, why)) => {
                f.refuse(&path, line, why);
                continue;
            }
        };
        let mut also = Vec::new();
        let fingerprint = file.fingerprint();
        // Its purge would take the live account's rows.
        if let Some(other) = fingerprint.and_then(|fp| linked.get(&fp)) {
            let why = format!("a delete unfinished whose key {} links", other.display());
            f.refuse(&path, None, why);
            continue;
        }
        if let Some(fp) = fingerprint {
            also.push(Mailbox::login(login.clone()));
            // And where a rotation moved its rows, but for a key an
            // account links, whose rows are its own.
            let owned = |k: &[u8; 32]| accounts.iter().any(|a| a.fingerprint == Some(*k));
            match core.moved(&fp) {
                Ok(moved) if moved != fp && !owned(&moved) => {
                    also.push(Mailbox::identified(login.clone(), moved));
                }
                Ok(_) => {}
                Err(e) => f.refuse(&path, None, format!("reading the store: {e}")),
            }
        }
        let mailbox = Mailbox { login, fingerprint };
        deletes.push(Delete { mailbox, also });
    }
    (accounts, deletes)
}

/// One account file's text, `<login>.toml` of the old layout, as `hxd
/// account import` reads it: held to the rules a directory's file is
/// (§11.2), its roles against `roles`, every refusal at once and none
/// quoting the file's text.
pub fn one(
    login: &str,
    text: &str,
    roles: &Roles,
    reserved: Option<&str>,
) -> Result<(Imported, Vec<Finding>), Refused> {
    let mut f = Findings::default();
    let path = PathBuf::from(format!("{login}.toml"));
    let reserved = reserved.is_some_and(|r| r.eq_ignore_ascii_case(login));
    if !valid_login(login) || login != login.to_ascii_lowercase() || reserved {
        f.refuse(&path, None, "not a login an account may have");
        return Err(Refused(f.refused));
    }
    let imported = match parse_text(text) {
        Ok(file) => account(login, &path, file, roles, &mut f),
        Err((line, why)) => {
            f.refuse(&path, line, why);
            None
        }
    };
    match imported {
        Some(a) if f.refused.is_empty() => Ok((a, f.report)),
        _ => Err(Refused(f.refused)),
    }
}

/// The key a file links, where a lookup by key finds it: one spelled so
/// that only a parse reads it reaches nothing.
fn canonical(file: &AccountFile) -> Option<[u8; 32]> {
    let text = file.identity.fingerprint.as_deref()?;
    let fp = hl_identity::Fingerprint::parse(text)?;
    fp.to_string().eq_ignore_ascii_case(text).then_some(fp.0)
}

/// One account file's account, `None` where it is refused.
fn account(
    login: &str,
    path: &Path,
    mut file: AccountFile,
    roles: &Roles,
    f: &mut Findings,
) -> Option<Imported> {
    let refused = f.refused.len();
    if file.bot {
        if file.identity.fingerprint.is_some() {
            f.refuse(path, None, "a bot account has no linked identity");
        }
        if login == "guest" {
            f.refuse(path, None, "the guest account cannot be a bot");
        }
        if file.password().is_some() {
            f.report(
                path,
                None,
                "a bot's password, which nothing checks, dropped",
            );
        }
        file.password = None;
    }
    // Shared by whoever logs in as it, so no one identity's.
    if login == "guest" && file.identity.fingerprint.is_some() {
        f.refuse(
            path,
            None,
            "the guest account is shared, so it links no identity",
        );
    }
    let fingerprint = canonical(&file);
    let parsed = file.fingerprint();
    // A bot's key is refused above.
    if let (Some(fp), None, false) = (parsed, fingerprint, file.bot) {
        // Its mailbox is keyed by the key, though no lookup by key finds it:
        // neither linked nor unlinked keeps both.
        let why = format!(
            "identity.fingerprint is spelled other than canonically; rewrite it as {}",
            Fingerprint(fp)
        );
        f.refuse(path, None, why);
    } else if file.identity.fingerprint.is_some() && fingerprint.is_none() && !file.bot {
        if file.password().is_some() {
            f.report(
                path,
                None,
                "identity.fingerprint, which reaches no identity, dropped",
            );
        } else {
            f.refuse(
                path,
                None,
                "identity.fingerprint reaches no identity and there is no password: \
                 nothing logs in to it, and dropping the key would open it to the empty password",
            );
        }
    }
    if f.refused.len() > refused {
        return None;
    }
    for key in file.access.named.keys().filter(|k| named_bit(k).is_none()) {
        f.report(path, None, format!("unknown access key {key:?} dropped"));
    }
    let raw = file.access.raw_bits.iter().chain(&file.access.raw_deny);
    for b in raw.filter(|b| **b > 63) {
        f.report(path, None, format!("bit {b}, past 63, dropped"));
    }
    if let Some((_, false)) = file.profile.pronouns() {
        f.report(path, None, "pronouns the rule rejects dropped");
    }
    let mut row = file.row(login);
    let mut seen = HashSet::new();
    row.roles.retain(|name| {
        let why = match (roles.get(name), seen.insert(name.clone())) {
            (None, _) => "no role",
            (_, false) => "a role listed again",
            _ => return true,
        };
        f.report(path, None, format!("{why} {name:?} dropped"));
        false
    });
    Some(Imported {
        row,
        password: file.password().map(str::to_owned),
        fingerprint,
    })
}

fn successors(
    path: &Path,
    core: &dyn RelationshipStore,
    f: &mut Findings,
) -> (Vec<([u8; 32], AnchorRow)>, Vec<Rotation>) {
    let read = match std::fs::read(path) {
        Ok(bytes) => successors::read(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Default::default(),
        // Imported empty, every anchor would be forgotten for good.
        Err(e) => {
            f.refuse(path, None, e.to_string());
            return Default::default();
        }
    };
    for (line, what) in &read.warnings {
        f.report(path, *line, what.clone());
    }
    // Skipped, a commitment or a rotated key's refusal could be lost.
    for n in &read.not_text {
        let what = "not UTF-8, so what it says cannot be told; correct the line, or delete it if \
                    it says nothing this server should keep, then start again";
        f.refuse(path, Some(*n), what);
    }
    let mut anchors: Vec<_> = (read.anchors.iter())
        .map(|(id, s)| {
            let via_next = read.successors.contains(id);
            let row = AnchorRow {
                successor: *s,
                via_next,
            };
            (id.0, row)
        })
        .collect();
    anchors.sort_by_key(|(id, _)| *id);
    let mut rotations = Vec::new();
    let mut into: HashMap<Fingerprint, Fingerprint> = HashMap::new();
    for from in &read.order {
        let (to, mut moves) = read.rotated[from];
        let kept = match core.rotation_from(&from.0) {
            Ok(kept) => kept.map(|(s, _)| s),
            Err(e) => {
                f.refuse(path, None, format!("reading the store: {e}"));
                continue;
            }
        };
        // The store holds one live rotation into a key; a second, from an
        // older build, stays refused and moves nothing more.
        let first = (moves != Moves::Held)
            .then(|| into.get(&to).copied())
            .flatten();
        if first.is_some() {
            moves = Moves::Held;
            let what = format!(
                "a second rotation into {}, from {}, held",
                to.short(),
                from.short()
            );
            f.report(path, None, what);
        }
        // Imported or left out, the store would take neither: the step it
        // refuses, or a predecessor refused today let in.
        if let (Some(_), Some(first)) = (kept.filter(|k| *k == to.0), first) {
            let what = format!(
                "the rotation from {from} to {to} would be held, as the second into {to} \
                 after the one from {first}, but the store keeps its record; move its line \
                 before {first}'s in the successors file so it is the one imported live, \
                 then start again. If {first} also has a record kept, no edit of the file \
                 imports both: the store holds one live rotation into a key and no hold \
                 beside a record, and the install needs support"
            );
            f.refuse(path, None, what);
            continue;
        }
        if kept == Some(to.0) && moves == Moves::Held {
            let what = format!(
                "the rotation from {from} to {to} is held, but the store keeps its record, \
                 which a held rotation never has; neither a hold nor a live rotation keeps \
                 what the server holds now, and the install needs support"
            );
            f.refuse(path, None, what);
            continue;
        }
        if let Some(k) = kept.filter(|k| moves == Moves::Held || *k != to.0) {
            let what = format!(
                "the rotation from {from} {} {to}, but the store keeps a record of a \
                 rotation from it to {}; fix the successors file by hand to agree with \
                 the record, then start again",
                if moves == Moves::Held {
                    "is held, into"
                } else {
                    "is to"
                },
                Fingerprint(k),
            );
            f.refuse(path, None, what);
            continue;
        }
        if moves != Moves::Held {
            into.insert(to, *from);
        }
        rotations.push(Rotation {
            from: from.0,
            to: to.0,
            moves,
            record: (read.records.get(from).cloned()).filter(|_| moves != Moves::Held),
        });
    }
    (anchors, rotations)
}

/// `f` of each of `items`, in order, on at most `threads` threads at
/// once: the import's hashing, held to what the login path verifies on,
/// so an import beside a running server leaves it the rest of the cores.
/// No item is begun once one has failed, and the first failure in order
/// is the answer.
fn bounded<T: Sync, R: Send, E: Send>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> Result<R, E> + Sync,
) -> Result<Vec<R>, E> {
    let mut log = |got| tracing::info!("import: {got} of {} hashed", items.len());
    bounded_with(items, threads, f, &std::time::Instant::now, &mut log)
}

/// How often the import's progress is logged.
const PROGRESS_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// [`bounded`], telling `progress` how many are done each time
/// [`PROGRESS_EVERY`] passes by `clock`, whether or not results arrive
/// meanwhile.
fn bounded_with<T: Sync, R: Send, E: Send>(
    items: &[T],
    threads: usize,
    f: impl Fn(&T) -> Result<R, E> + Sync,
    clock: &dyn Fn() -> std::time::Instant,
    progress: &mut dyn FnMut(usize),
) -> Result<Vec<R>, E> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, RecvTimeoutError};
    let (next, failed) = (AtomicUsize::new(0), AtomicBool::new(false));
    let (tx, rx) = channel();
    let mut out: Vec<Option<Result<R, E>>> = items.iter().map(|_| None).collect();
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, items.len().max(1)) {
            let (tx, next, failed, f) = (tx.clone(), &next, &failed, &f);
            s.spawn(move || {
                while !failed.load(Ordering::SeqCst) {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(item) = items.get(i) else { break };
                    let r = f(item);
                    failed.fetch_or(r.is_err(), Ordering::SeqCst);
                    if tx.send((i, r)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(tx);
        let (mut got, mut due) = (0, clock() + PROGRESS_EVERY);
        loop {
            let now = clock();
            if now >= due {
                progress(got);
                due = now + PROGRESS_EVERY;
            }
            match rx.recv_timeout(due.saturating_duration_since(now)) {
                Ok((i, r)) => {
                    out[i] = Some(r);
                    got += 1;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    // An item not begun follows the failure that stopped it.
    out.into_iter().map_while(|r| r).collect()
}
