//! The import keeps who can log in (`docs/proposals/account-store.md`
//! §14.9): every read [`FileAuth`] answers from the sources, the same
//! read answered by [`Accounts`] from the imported rows as a store loads
//! them back; and every write [`FileAuth`] makes, made alike by
//! [`Accounts`] on those rows. Shared by the tests and the
//! `account_import` fuzz target.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use hxd_core::access::AccessBits;
use hxd_core::account_store::failing::Failing;
use hxd_core::account_store::password::{Hasher, HopeKey, HopeSecrets};
use hxd_core::account_store::{AccountStore, Committed, RotationState, Snapshot, StoreTx};
use hxd_core::accounts::Accounts;
use hxd_core::inbox::{Mailbox, StoreError};
use hxd_core::outbox::{JobRow, StoreName};
use hxd_core::relationships::RelationshipStore;
use hxd_core::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AdminError, AuthBackend, AuthError,
    LinkOutcome, Proof, RoleEdit, RoleView, UnlinkOutcome,
};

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
    let hasher = Arc::new(Hasher::cheap());
    let hope = HopeSecrets::new(HopeKey::generate().unwrap()).unwrap();
    if let Err(e) = store.commit(&import.tx(at, &hasher, Some(&hope)).unwrap()) {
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
    let loaded = Arc::new(Loaded(snap.clone()));
    let view = Accounts::open(loaded, hasher, 1, 0, Some(hope), src.reserved).unwrap();
    let passwords = (import.accounts.iter())
        .filter_map(|a| Some((a.row.login.clone(), a.password.clone()?)))
        .collect();
    let keys = import.deletes.iter().filter_map(|d| d.mailbox.fingerprint);
    accounts(&file, &view, &snap, &passwords, keys.collect());
    successors(src, &snap, &import, core);
    Ok((import, snap))
}

/// The rows a store loaded, served as that store would serve them.
struct Loaded(Snapshot);

impl AccountStore for Loaded {
    fn load(&self) -> Result<Snapshot, StoreError> {
        Ok(self.0.clone())
    }
    fn commit_then(&self, _: &StoreTx, _: &mut dyn FnMut()) -> Result<Committed, StoreError> {
        Err(StoreError("the import's check writes nothing".into()))
    }
    fn jobs(&self, _: StoreName, _: i64) -> Result<Vec<JobRow>, StoreError> {
        Ok(Vec::new())
    }
}

/// An answer, its backend's failure text aside.
fn answer(r: Result<Account, AuthError>) -> Result<Account, AuthError> {
    r.map_err(|e| match e {
        AuthError::Backend(_) => AuthError::Backend(String::new()),
        e => e,
    })
}

/// Every read of `file` and `view` alike, trying each login with its
/// password in `passwords`, and each key in `keys` beside those linked.
fn accounts(
    file: &FileAuth,
    view: &Accounts,
    snap: &Snapshot,
    passwords: &BTreeMap<String, String>,
    mut keys: BTreeSet<[u8; 32]>,
) {
    // What a file says that a lookup cannot reach (a name not lowercase on
    // a filesystem that keeps case, the reserved login) is listed by
    // `FileAuth` and not imported.
    let listed: BTreeSet<String> = AuthBackend::logins(file).unwrap().into_iter().collect();
    let reached: BTreeSet<String> = (listed.iter())
        .filter(|l| file.lookup(l).is_ok())
        .cloned()
        .collect();
    let imported: BTreeSet<String> = snap.accounts.keys().cloned().collect();
    assert_eq!(imported, reached, "logins");
    let mut logins = listed.clone();
    logins.extend(["", "guest", "nobody"].map(String::from));
    logins.extend(listed.iter().map(|l| l.to_ascii_uppercase()));
    for login in &logins {
        let want = answer(file.lookup(login)).map(|a| normalized(file, a));
        assert_eq!(view.lookup(login), want, "lookup {login:?}");
        let tries = ["", "wrong"].into_iter().map(String::from);
        for given in tries.chain(passwords.get(&login.to_ascii_lowercase()).cloned()) {
            let check = |s: &str| s == given;
            let want = answer(file.authenticate(login, Proof::Plain(given.as_bytes())));
            let got = view.authenticate(login, Proof::Plain(given.as_bytes()));
            assert_eq!(got, want.map(|a| normalized(file, a)), "plain {login:?}");
            let want = answer(file.authenticate(login, Proof::Keyed(&check)));
            let got = view.authenticate(login, Proof::Keyed(&check));
            assert_eq!(got, want.map(|a| normalized(file, a)), "keyed {login:?}");
        }
        // Addressed, an empty login is nobody, not the guest.
        let reserved = view.reserved_by(login).unwrap();
        assert_eq!(
            reserved,
            file.reserved_by(login).unwrap(),
            "reserved_by {login:?}"
        );
        let inbox = view.inbox_account(login);
        assert_eq!(inbox, file.inbox_account(login), "inbox_account {login:?}");
        assert_eq!(
            view.account_by_login(login).unwrap(),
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
    keys.extend((reached.iter()).filter_map(|l| file.lookup(l).unwrap().identity.fingerprint));
    keys.insert([0xee; 32]);
    for fp in &keys {
        let want = file.find_by_fingerprint(fp).unwrap();
        assert_eq!(
            view.find_by_fingerprint(fp).unwrap(),
            want.map(|a| normalized(file, a)),
            "find_by_fingerprint {fp:?}"
        );
        assert_eq!(
            view.account_by_key(fp).unwrap(),
            file.account_by_key(fp).unwrap(),
            "account_by_key {fp:?}"
        );
        let who = Mailbox::identified("anyone", *fp);
        assert_eq!(view.mailbox_access(&who), file.mailbox_access(&who));
    }
    let listed: BTreeMap<String, Account> = (file.list_accounts().unwrap().into_iter())
        .map(|a| (a.login.clone(), normalized(file, a)))
        .collect();
    let resolved: BTreeMap<String, Account> = (view.list_accounts().unwrap().into_iter())
        .map(|a| (a.login.clone(), a))
        .collect();
    assert_eq!(resolved, listed, "list_accounts");
    assert_eq!(
        AccountAdmin::roles(view),
        AccountAdmin::roles(file),
        "roles"
    );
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

/// An account write, as either backend takes it.
#[derive(Debug, Clone)]
pub enum Write {
    Account(AccountEdit),
    Pronouns(String, Option<String>),
    Role(RoleEdit, bool),
    DeleteRole(String),
    Link(String, [u8; 32]),
    Unlink([u8; 32]),
    Rotate([u8; 32], [u8; 32]),
    CreateLinked(String, [u8; 32], AccessBits),
    Delete(String),
}

/// One step of [`twin`]: a write, whether its check refuses it, and
/// whether the store's commit fails.
pub type Step = (Write, bool, bool);

/// `src` imported into `store`, whose relationships are `core`, then
/// each step made through [`FileAuth`] on the sources and through
/// [`Accounts`] on the store: each answered alike, its check asked alike,
/// and then every read answered alike and the view what a fresh load
/// builds. A step whose commit fails is made on the store's side alone,
/// and leaves the view, the store and its jobs as they were. Nothing
/// applies a delete's jobs, so its login and key stay held on both, as a
/// file's tombstone holds them until the delete is finished.
pub fn twin(
    src: &Sources,
    steps: &[Step],
    store: Arc<dyn AccountStore>,
    core: &dyn RelationshipStore,
) {
    let hasher = Arc::new(Hasher::cheap());
    let hope = HopeSecrets::new(HopeKey::generate().unwrap()).unwrap();
    let import = import(src, core).expect("the sources import");
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    store
        .commit(&import.tx(at, &hasher, Some(&hope)).unwrap())
        .unwrap();
    let failing = Arc::new(Failing::new(store.clone()));
    let view = Accounts::open(failing.clone(), hasher, 1, 0, Some(hope), src.reserved).unwrap();
    let mut file = FileAuth::new(src.accounts);
    if let Some(roles) = src.roles {
        file = file.with_roles(roles).unwrap();
    }
    if let Some(reserved) = src.reserved {
        file = file.reserving(reserved);
    }
    let mut passwords: BTreeMap<String, String> = (import.accounts.iter())
        .filter_map(|a| Some((a.row.login.clone(), a.password.clone()?)))
        .collect();
    let mut keys = BTreeSet::new();
    for (n, (write, refuse, fail)) in steps.iter().enumerate() {
        let jobs = || StoreName::ALL.map(|n| store.jobs(n, 0).unwrap());
        if *fail {
            let (shown, loaded) = (view.list_accounts().unwrap(), store.load().unwrap());
            let owed = jobs();
            failing.fail.store(1, Ordering::SeqCst);
            let asked = make(&view, &file, write, *refuse);
            let failed = failing.fail.swap(0, Ordering::SeqCst) == 0;
            assert!(
                !failed || asked.0.is_err(),
                "step {n}: {write:?} answered {asked:?}"
            );
            assert_eq!(
                view.list_accounts().unwrap(),
                shown,
                "step {n}: the view moved"
            );
            assert_eq!(store.load().unwrap(), loaded, "step {n}: the store moved");
            assert_eq!(jobs(), owed, "step {n}: a job written");
            assert!(view.view_is_loaded(), "step {n}");
            continue;
        }
        let got = make(&view, &file, write, *refuse);
        let want = make(&file, &file, write, *refuse);
        assert_eq!(got, want, "step {n}: {write:?}");
        if let (Write::Account(edit), Ok(_)) = (write, &got.0) {
            if let Some(p) = &edit.password {
                passwords.insert(edit.login.to_ascii_lowercase(), p.clone());
            }
        }
        match write {
            Write::Link(_, k) | Write::Unlink(k) | Write::CreateLinked(_, k, _) => {
                keys.insert(*k);
            }
            Write::Rotate(a, b) => keys.extend([*a, *b]),
            _ => {}
        }
        assert!(view.view_is_loaded(), "step {n}: {write:?}");
        accounts(
            &file,
            &view,
            &store.load().unwrap(),
            &passwords,
            keys.clone(),
        );
    }
}

/// What a backend answered a write, its failure's text aside, and what
/// its check was asked, each account as the import keeps it.
type Asked = (Result<String, String>, Vec<String>);

/// `write` made through `backend`, `file` normalizing what it answers.
fn make<B>(backend: &B, file: &FileAuth, write: &Write, refuse: bool) -> Asked
where
    B: AuthBackend + AccountAdmin,
{
    let asked = std::cell::RefCell::new(Vec::new());
    let shown = |a: &Account| format!("{:?}", normalized(file, a.clone()));
    let listed = |all: &[Account]| {
        let mut all: Vec<String> = all.iter().map(shown).collect();
        all.sort();
        all
    };
    let write_check = |before: Option<&Account>, after: &Account| {
        asked
            .borrow_mut()
            .push(format!("{:?} {}", before.map(shown), shown(after)));
        if refuse {
            return Err(AdminError::NotAllowed);
        }
        Ok(())
    };
    let role_check =
        |before: Option<&RoleView>, after: Option<&RoleView>, now: &[Account], then: &[Account]| {
            let (now, then) = (listed(now), listed(then));
            asked
                .borrow_mut()
                .push(format!("{before:?} {after:?} {now:?} {then:?}"));
            if refuse {
                return Err(AdminError::NotAllowed);
            }
            Ok(())
        };
    let delete_check = |account: &Account| {
        asked
            .borrow_mut()
            .push(format!("delete {}", shown(account)));
        if refuse {
            return Err(AdminError::NotAllowed);
        }
        Ok(())
    };
    let link_check = || {
        asked.borrow_mut().push("link".into());
        if refuse {
            return Err(AuthError::BadProof);
        }
        Ok(())
    };
    fn text(e: impl std::fmt::Debug) -> String {
        let e = format!("{e:?}");
        match e.split_once("Backend(") {
            Some((kind, _)) => format!("{kind}Backend"),
            None => e,
        }
    }
    let answer = match write {
        Write::Account(edit) => (backend.write_account(edit, &write_check))
            .map(|a| shown(&a))
            .map_err(text),
        Write::Pronouns(login, p) => (backend.write_pronouns(login, p.as_deref()))
            .map(|a| shown(&a))
            .map_err(text),
        Write::Role(edit, create) => (backend.write_role(edit, *create, &role_check))
            .map(|r| format!("{r:?}"))
            .map_err(text),
        Write::DeleteRole(name) => (backend.delete_role(name, &role_check))
            .map(|()| String::new())
            .map_err(text),
        Write::Link(login, fp) => (backend.link_identity(login, fp, &link_check))
            .map(|o| match o {
                LinkOutcome::Linked(a) => format!("Linked {}", shown(&a)),
                LinkOutcome::Already(a) => format!("Already {}", shown(&a)),
                LinkOutcome::Taken(a) => format!("Taken {}", shown(&a)),
                LinkOutcome::Refused(a) => format!("Refused {}", shown(&a)),
            })
            .map_err(text),
        Write::Unlink(fp) => (backend.unlink_identity(fp, &link_check))
            .map(|o| match o {
                UnlinkOutcome::Unlinked(a) => format!("Unlinked {}", shown(&a)),
                UnlinkOutcome::WouldOrphan(a) => format!("WouldOrphan {}", shown(&a)),
                UnlinkOutcome::NotLinked => "NotLinked".into(),
            })
            .map_err(text),
        Write::Rotate(from, to) => (backend.rotate_link(from, to))
            .map(|a| format!("{:?}", a.map(|a| normalized(file, a))))
            .map_err(text),
        Write::CreateLinked(proposed, fp, access) => {
            (backend.find_or_create_linked(proposed, "Made", fp, *access, &link_check))
                .map(|(a, made)| format!("{} {made}", shown(&a)))
                .map_err(text)
        }
        Write::Delete(login) => (backend.delete_account(login, &delete_check))
            .map(|()| String::new())
            .map_err(text),
    };
    (answer, asked.into_inner())
}
