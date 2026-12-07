//! The import keeps who can log in (`docs/proposals/account-store.md`
//! §14.9): every read [`FileAuth`] answers from the sources, the same
//! read answered from the imported rows as a store loads them back,
//! resolved. Shared by the tests and the `account_import` fuzz target.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, UNIX_EPOCH};

use hxd_core::access::AccessBits;
use hxd_core::account::resolve::{resolve, Roles};
use hxd_core::account_store::password::Hasher;
use hxd_core::account_store::{AccountStore, RotationState, Snapshot};
use hxd_core::inbox::Mailbox;
use hxd_core::relationships::RelationshipStore;
use hxd_core::{Account, AccountAdmin, AccountDirectory, AuthBackend, AuthError, Proof};

use super::{import, Import, Refused, Sources};
use crate::successors::{self, Moves};
use crate::FileAuth;

/// Import `src` into `store`, whose relationships are `core`, and hold
/// every answer to [`FileAuth`]'s; the snapshot the store loads back.
/// A refusal commits nothing and names a file of the sources for each
/// reason; an import that is not refused is one the store takes whole.
pub fn check(
    src: &Sources,
    store: &dyn AccountStore,
    core: &dyn RelationshipStore,
) -> Result<(Import, Snapshot), Refused> {
    let before = store.load().unwrap();
    let import = match import(src, core) {
        Ok(import) => import,
        Err(refused) => {
            assert_eq!(store.load().unwrap(), before);
            let sources = [Some(src.accounts), src.roles, src.successors];
            for r in &refused.0 {
                assert!(!r.reason.is_empty(), "{r}");
                assert!(
                    sources.iter().flatten().any(|s| r.file.starts_with(s)),
                    "{r}: names no source"
                );
            }
            return Err(refused);
        }
    };
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let hasher = Hasher::cheap();
    if let Err(e) = store.commit(&import.tx(at, &hasher).unwrap()) {
        panic!("the store refused an import: {e}");
    }
    let snap = store.load().unwrap();
    let mut file = FileAuth::new(src.accounts);
    if let Some(roles) = src.roles {
        file = file.with_roles(roles).unwrap();
    }
    if let Some(reserved) = src.reserved {
        file = file.reserving(reserved);
    }
    let view = View::new(&snap, &import, &hasher);
    accounts(&file, &view, &import);
    successors(src, &snap, &import, core);
    Ok((import, snap))
}

/// The imported rows, resolved, as the view will answer from them.
struct View<'a> {
    snap: &'a Snapshot,
    roles: Roles,
    hasher: &'a Hasher,
    /// What a keyed proof is checked against, which the store will hold
    /// sealed for HOPE (§6.2) but does not yet: the passwords as imported.
    keyed: BTreeMap<&'a str, &'a str>,
}

impl<'a> View<'a> {
    fn new(snap: &'a Snapshot, import: &'a Import, hasher: &'a Hasher) -> Self {
        let keyed = (import.accounts.iter())
            .filter_map(|a| Some((a.row.login.as_str(), a.password.as_deref()?)))
            .collect();
        View {
            snap,
            roles: snap.roles.values().cloned().collect(),
            hasher,
            keyed,
        }
    }

    /// As a login names an account: empty, the guest.
    fn lookup(&self, login: &str) -> Result<Account, AuthError> {
        let login = if login.is_empty() { "guest" } else { login };
        self.account(login).ok_or(AuthError::NoSuchAccount)
    }

    fn account(&self, login: &str) -> Option<Account> {
        let a = self.snap.accounts.get(&login.to_ascii_lowercase())?;
        Some(resolve(
            &a.row,
            a.password.is_some(),
            a.fingerprint,
            &self.roles,
        ))
    }

    fn authenticate(&self, login: &str, proof: Proof<'_>) -> Result<Account, AuthError> {
        let account = self.lookup(login)?;
        let a = &self.snap.accounts[&account.login];
        if a.password.is_none() && a.fingerprint.is_some() || a.row.bot {
            return Err(AuthError::BadProof);
        }
        let ok = match (proof, &a.password) {
            (Proof::Plain(given), None) => given.is_empty(),
            (Proof::Plain(given), stored) => self.hasher.check(stored.as_ref(), given).unwrap(),
            (Proof::Keyed(check), _) => {
                check(self.keyed.get(account.login.as_str()).unwrap_or(&""))
            }
        };
        ok.then_some(account).ok_or(AuthError::BadProof)
    }

    fn by_key(&self, fp: &[u8; 32]) -> Option<Account> {
        let (login, _) = (self.snap.accounts.iter()).find(|(_, a)| a.fingerprint == Some(*fp))?;
        self.lookup(login).ok()
    }

    fn mailbox_access(&self, who: &Mailbox) -> Option<AccessBits> {
        let account = match who.fingerprint {
            Some(fp) => self.by_key(&fp)?,
            None => self
                .account(&who.login)
                .filter(|a| a.identity.fingerprint.is_none())?,
        };
        account.has_inbox.then_some(account.access)
    }
}

fn keyed(a: Account) -> (Mailbox, AccessBits) {
    let mailbox = match a.identity.fingerprint {
        Some(fp) => Mailbox::identified(a.login, fp),
        None => Mailbox::login(a.login),
    };
    (mailbox, a.access)
}

/// An answer, its backend's failure text aside.
fn answer(r: Result<Account, AuthError>) -> Result<Account, AuthError> {
    r.map_err(|e| match e {
        AuthError::Backend(_) => AuthError::Backend(String::new()),
        e => e,
    })
}

fn accounts(file: &FileAuth, view: &View, import: &Import) {
    // What a file says that a lookup cannot reach (a name not lowercase on
    // a filesystem that keeps case, the reserved login) is listed by
    // `FileAuth` and not imported.
    let listed: BTreeSet<String> = AuthBackend::logins(file).unwrap().into_iter().collect();
    let reached: BTreeSet<String> = (listed.iter())
        .filter(|l| file.lookup(l).is_ok())
        .cloned()
        .collect();
    let imported: BTreeSet<String> = view.snap.accounts.keys().cloned().collect();
    assert_eq!(imported, reached, "logins");
    let mut logins = listed.clone();
    logins.extend(["", "guest", "nobody"].map(String::from));
    logins.extend(listed.iter().map(|l| l.to_ascii_uppercase()));
    for login in &logins {
        let want = answer(file.lookup(login)).map(|a| normalized(file, a));
        assert_eq!(view.lookup(login), want, "lookup {login:?}");
        let lower = login.to_ascii_lowercase();
        let imported = import.accounts.iter().find(|a| a.row.login == lower);
        let tries = ["", "wrong"].into_iter().map(String::from);
        for given in tries.chain(imported.and_then(|a| a.password.clone())) {
            let check = |s: &str| s == given;
            let want = answer(file.authenticate(login, Proof::Plain(given.as_bytes())));
            let got = view.authenticate(login, Proof::Plain(given.as_bytes()));
            assert_eq!(got, want.map(|a| normalized(file, a)), "plain {login:?}");
            let want = answer(file.authenticate(login, Proof::Keyed(&check)));
            let got = view.authenticate(login, Proof::Keyed(&check));
            assert_eq!(got, want.map(|a| normalized(file, a)), "keyed {login:?}");
        }
        // Addressed, an empty login is nobody, not the guest.
        let found = view.account(login);
        assert_eq!(
            found
                .clone()
                .filter(|a| a.identity.reserve_name)
                .map(|a| a.login),
            file.reserved_by(login).unwrap(),
            "reserved_by {login:?}"
        );
        assert_eq!(
            found.clone().filter(|a| a.has_inbox).map(|a| keyed(a).0),
            file.inbox_account(login),
            "inbox_account {login:?}"
        );
        assert_eq!(
            found.map(keyed),
            file.account_by_login(login).unwrap(),
            "account_by_login {login:?}"
        );
        let who = Mailbox::login(login.clone());
        assert_eq!(
            view.mailbox_access(&who),
            file.mailbox_access(&who),
            "mailbox_access {login:?}"
        );
    }
    let mut keys: BTreeSet<[u8; 32]> = (reached.iter())
        .filter_map(|l| file.lookup(l).unwrap().identity.fingerprint)
        .collect();
    keys.extend(import.deletes.iter().filter_map(|d| d.mailbox.fingerprint));
    keys.insert([0xee; 32]);
    for fp in &keys {
        let want = file.find_by_fingerprint(fp).unwrap();
        assert_eq!(
            view.by_key(fp),
            want.map(|a| normalized(file, a)),
            "find_by_fingerprint {fp:?}"
        );
        assert_eq!(
            view.by_key(fp).map(keyed),
            file.account_by_key(fp).unwrap(),
            "account_by_key {fp:?}"
        );
        let who = Mailbox::identified("anyone", *fp);
        assert_eq!(view.mailbox_access(&who), file.mailbox_access(&who));
    }
    let listed: BTreeMap<String, Account> = (file.list_accounts().unwrap().into_iter())
        .map(|a| (a.login.clone(), normalized(file, a)))
        .collect();
    let resolved: BTreeMap<String, Account> = (view.snap.accounts.keys())
        .map(|l| (l.clone(), view.lookup(l).unwrap()))
        .collect();
    assert_eq!(resolved, listed, "list_accounts");
    let mut roles: Vec<_> = view.roles.iter().map(|r| r.view()).collect();
    roles.sort_by(|a, b| b.position.cmp(&a.position).then(a.name.cmp(&b.name)));
    assert_eq!(roles, AccountAdmin::roles(file), "roles");
}

/// An account `FileAuth` answers, as the import is to keep it: the roles
/// it lists that exist, once each, since a name with no role behind it
/// grants nothing.
fn normalized(file: &FileAuth, mut a: Account) -> Account {
    let roles = file.roles();
    let mut seen = BTreeSet::new();
    (a.roles).retain(|r| roles.get(r).is_some() && seen.insert(r.clone()));
    let mut seen = BTreeSet::new();
    (a.config.roles).retain(|r| seen.insert(r.clone()));
    a
}

/// What the successors file says, as `Anchors::load` holds it, is what
/// the store holds, but for the rotations the import holds or leaves out
/// and says so.
fn successors(src: &Sources, snap: &Snapshot, import: &Import, core: &dyn RelationshipStore) {
    let read = match src.successors.map(std::fs::read) {
        Some(Ok(bytes)) => successors::read(&bytes),
        _ => Default::default(),
    };
    let anchors: BTreeMap<_, _> = (read.anchors.iter())
        .map(|(id, s)| (id.0, (*s, read.successors.contains(id))))
        .collect();
    let stored: BTreeMap<_, _> = (snap.anchors.iter())
        .map(|(id, a)| (*id, (a.successor, a.via_next)))
        .collect();
    assert_eq!(stored, anchors, "anchors");
    // The first rotation on file into a key imports as it is; each later
    // one into that key, held.
    let mut live = std::collections::HashSet::new();
    for from in &read.order {
        let (to, moves) = read.rotated[from];
        let row = (snap.rotations.get(&from.0)).unwrap_or_else(|| panic!("{from:?} left out"));
        assert_eq!(row.successor, to.0, "rotation from {from:?}");
        let state = match moves {
            Moves::Held => RotationState::Held,
            _ if !live.insert(to) => RotationState::Held,
            Moves::Pending => RotationState::Pending,
            Moves::Done => RotationState::Moved,
        };
        assert_eq!(row.state, state, "rotation from {from:?}");
        if state != RotationState::Held && read.records.contains_key(from) {
            let kept = core.rotation_from(&from.0).unwrap();
            assert_eq!(kept.map(|(s, _)| s), Some(to.0), "record of {from:?}");
        }
    }
    assert_eq!(snap.rotations.len(), import.rotations.len());
}

/// The `account_import` fuzz target's input: a roles file, a successors
/// file, then account files under a few logins and an unfinished delete,
/// apart by NUL, which none of them may hold.
pub fn fuzz_one(dir: &std::path::Path, data: &[u8]) {
    let mut parts = data.split(|b| *b == 0);
    let accounts = dir.join("accounts");
    std::fs::create_dir_all(&accounts).unwrap();
    let (roles, successors) = (dir.join("roles.toml"), dir.join("successors"));
    for path in [&roles, &successors] {
        std::fs::write(path, parts.next().unwrap_or_default()).unwrap();
    }
    let names = [
        "alice.toml",
        "bob.toml",
        "Carol.toml",
        "guest.toml",
        "system.toml",
    ];
    for (name, body) in names.iter().chain(&["erin.toml.deleting"]).zip(parts) {
        std::fs::write(accounts.join(name), body).unwrap();
    }
    let src = Sources {
        accounts: &accounts,
        roles: Some(&roles),
        successors: Some(&successors),
        reserved: Some("system"),
    };
    let store = hxd_core::account_store::MemoryDb::new();
    let _ = check(&src, &store, &*store.relationships);
}

/// Seeds for [`fuzz_one`]: each part as an operator would write it.
pub fn seeds() -> Vec<Vec<u8>> {
    let key = hl_identity::Fingerprint([1; 32]);
    let account = format!(
        "name = \"Alice\"\npassword = \"pw\"\nroles = [\"mods\", \"ghosts\"]\n\
         [access]\nsend_chat = true\nbogus = true\nraw_bits = [55, 64]\nraw_deny = [9]\n\
         [extra]\ninbox = true\npersonal = true\n\
         [identity]\nfingerprint = \"{key}\"\nlogin = false\n\
         [profile]\npronouns = \"she/her\"\n"
    );
    let roles = "[role.mods]\ntitle = \"Mods\"\ncolor = 255\nposition = 2\n\
                 access = { send_chat = true, raw_bits = [56] }\nextra = { moderate = true }\n";
    let next = hl_identity::Fingerprint([2; 32]);
    let successors =
        format!("{key} = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\n{key} => {next} moved\n");
    vec![
        [
            roles.as_bytes(),
            b"\0",
            successors.as_bytes(),
            b"\0",
            account.as_bytes(),
        ]
        .concat(),
        b"\0\0password = \"x\"\n\0bot = true\npassword = \"x\"\n".to_vec(),
        format!("\0garbage\n\0password = \"x\"\n\0\0\0\0\0[identity]\nfingerprint = \"{key}\"\n")
            .into_bytes(),
    ]
}
