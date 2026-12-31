use std::collections::BTreeMap;
use std::time::UNIX_EPOCH;

use super::*;
use crate::account::resolve::{AccountRow, Role};
use crate::account_store::password::{HopeKey, SealedSecret};
use crate::account_store::{link, MemoryDb, TxPart};
use crate::outbox::{conformance, JobStores};

const PW: &str = "pw";

fn row(login: &str) -> AccountRow {
    AccountRow {
        login: login.into(),
        ..AccountRow::default()
    }
}

/// alice has a password and its secret; carol a password with no secret;
/// unread a hash this build does not verify; unopened a secret that does
/// not open; kiosk no password; linked no password and a key; robot is
/// a bot. alice's hash was made at `made_with`'s parameters.
fn accounts(made_with: &Hasher, hasher: Hasher) -> (Arc<MemoryDb>, Accounts) {
    let store = Arc::new(MemoryDb::new());
    let key = HopeKey::from_bytes([7; 32]);
    let hope = HopeSecrets::new(HopeKey::from_bytes([7; 32])).unwrap();
    let at = UNIX_EPOCH;
    let mut parts = Vec::new();
    for login in ["alice", "carol", "unread", "unopened", "kiosk", "linked"] {
        parts.push(TxPart::CreateAccount(row(login), at));
    }
    parts.push(TxPart::CreateAccount(
        AccountRow {
            bot: true,
            ..row("robot")
        },
        at,
    ));
    parts.push(password::set("alice", PW, made_with, Some(&hope)).unwrap());
    parts.push(password::set("carol", PW, made_with, None).unwrap());
    // argon2i, which this build does not run.
    let argon2i = "$argon2i$v=19$m=16,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo";
    parts.push(password::set_for_test("unread", argon2i, None));
    let torn = SealedSecret::from_stored(key.id().to_vec(), vec![0; 12], vec![0; 40]);
    let unopened = password::set("unopened", PW, made_with, None).unwrap();
    let TxPart::Password(p) = &unopened else {
        unreachable!()
    };
    parts.push(password::set_for_test(
        "unopened",
        p.hash().unwrap().phc(),
        Some(torn),
    ));
    parts.push(link::link("linked", [1; 32]));
    store
        .commit(&StoreTx {
            expect: Vec::new(),
            parts,
        })
        .unwrap();
    let accounts = Accounts::open(store.clone(), Arc::new(hasher), 2, 8, Some(hope), None).unwrap();
    (store, accounts)
}

/// What a login answers, as a frontend tells it apart.
fn answer(r: &Result<Account, AuthError>) -> &'static str {
    match r {
        Ok(_) => "admitted",
        Err(AuthError::NoSuchAccount) => "no such account",
        Err(AuthError::BadProof) => "wrong password",
        Err(AuthError::Backend(_)) => "backend",
        Err(AuthError::Busy) => "busy",
    }
}

/// Every refusal of a non-empty password answers as a wrong password or
/// an unknown login, which the login path tells alike, and costs one
/// verify, or one secret opened, whatever it met; and changes nothing.
#[test]
fn a_refused_login_answers_costs_and_changes_alike_whatever_it_met() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let plain = [
        ("nobody", "no such account"),
        ("alice", "wrong password"),
        ("unread", "wrong password"),
        ("kiosk", "wrong password"),
        ("linked", "wrong password"),
        ("robot", "wrong password"),
    ];
    let keyed = [
        ("nobody", "no such account"),
        ("alice", "wrong password"),
        ("carol", "wrong password"),
        ("unopened", "wrong password"),
        ("robot", "wrong password"),
    ];
    let before = store.load().unwrap();
    let shown: BTreeMap<_, _> = (a.list_accounts().unwrap().into_iter())
        .map(|a| (a.login.clone(), a))
        .collect();
    for (login, want) in plain {
        let runs = a.hasher.runs();
        let got = a.authenticate(login, Proof::Plain(b"wrong"));
        assert_eq!(answer(&got), want, "plain {login}");
        assert_eq!(a.hasher.runs() - runs, 1, "plain {login}: one verify");
    }
    let hope = a.hope.as_ref().unwrap();
    for (login, want) in keyed {
        let opens = hope.opens();
        let got = a.authenticate(login, Proof::Keyed(&|p| p == "wrong"));
        assert_eq!(answer(&got), want, "keyed {login}");
        assert_eq!(hope.opens() - opens, 1, "keyed {login}: one open");
    }
    // An empty password is no guess: refused at once, but where no
    // password stands in its way.
    for login in ["nobody", "alice", "unread", "linked", "robot"] {
        let runs = a.hasher.runs();
        assert!(a.authenticate(login, Proof::Plain(b"")).is_err(), "{login}");
        assert_eq!(a.hasher.runs(), runs, "{login}: no verify");
    }
    assert_eq!(store.load().unwrap(), before, "the store as it was");
    let after: BTreeMap<_, _> = (a.list_accounts().unwrap().into_iter())
        .map(|a| (a.login.clone(), a))
        .collect();
    assert_eq!(after, shown, "the view as it was");
}

/// The right proofs admit, each the way it is meant to.
#[test]
fn each_account_is_reached_as_it_should_be() {
    let (_, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let admitted = |login: &str, proof| answer(&a.authenticate(login, proof));
    assert_eq!(admitted("ALICE", Proof::Plain(PW.as_bytes())), "admitted");
    assert_eq!(admitted("alice", Proof::Keyed(&|p| p == PW)), "admitted");
    assert_eq!(admitted("carol", Proof::Plain(PW.as_bytes())), "admitted");
    assert_eq!(admitted("kiosk", Proof::Plain(b"")), "admitted");
    assert_eq!(
        admitted("kiosk", Proof::Keyed(&|p| p.is_empty())),
        "admitted"
    );
    assert_eq!(a.lookup("linked").unwrap().login, "linked");
    assert_eq!(
        a.find_by_fingerprint(&[1; 32]).unwrap().map(|a| a.login),
        Some("linked".into())
    );
    // HOPE names a login only by MAC, over those a secret or no password
    // can answer for.
    assert_eq!(
        a.logins().unwrap(),
        ["alice", "kiosk", "linked", "robot", "unopened"]
    );
}

/// A login on a hash made at older parameters has it made again at this
/// build's, and is the same credential: its generation moves, its
/// `cred_gen` and secret stay. A refused login rehashes nothing.
#[test]
fn a_login_on_an_old_hash_rehashes_it_and_its_credential_stands() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::new().unwrap());
    let was = store.load().unwrap().accounts["alice"].clone();
    assert!(!a.hasher.is_current(was.password.as_ref().unwrap()));
    assert!(a.authenticate("alice", Proof::Plain(b"wrong")).is_err());
    assert_eq!(store.load().unwrap().accounts["alice"], was);

    a.authenticate("alice", Proof::Plain(PW.as_bytes()))
        .unwrap();
    let now = store.load().unwrap().accounts["alice"].clone();
    assert!(a.hasher.is_current(now.password.as_ref().unwrap()));
    assert!(now.generation > was.generation);
    assert_eq!((now.cred_gen, &now.hope), (was.cred_gen, &was.hope));
    // The view took it, and the new hash verifies.
    let viewed = a.entry("alice").unwrap().stored.clone();
    assert_eq!(viewed, now);
    a.authenticate("alice", Proof::Plain(PW.as_bytes()))
        .unwrap();
    assert_eq!(store.load().unwrap().accounts["alice"], now);
}

/// A password set between a login's verify and its rehash stands: the
/// rehash is of the hash verified, and the store keeps the newer one,
/// with its secret.
#[test]
fn a_rehash_leaves_a_password_set_since_its_verify() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::new().unwrap());
    let verified = (store.load().unwrap().accounts["alice"].password.clone()).unwrap();
    let set = password::set("alice", "other", &Hasher::cheap(), None).unwrap();
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![set],
    };
    a.commit(&tx).unwrap();
    let was = store.load().unwrap().accounts["alice"].clone();
    a.rehash("alice", PW.as_bytes(), &verified);
    assert_eq!(store.load().unwrap().accounts["alice"], was);
    assert_eq!(a.entry("alice").unwrap().stored, was);
}

/// Rows a store loaded, served as they are, writing nothing.
struct Fixed(Snapshot);

impl AccountStore for Fixed {
    fn load(&self) -> Result<Snapshot, StoreError> {
        Ok(self.0.clone())
    }
    fn commit_then(
        &self,
        _: &StoreTx,
        _: &mut dyn FnMut(),
    ) -> Result<crate::account_store::Committed, StoreError> {
        Err(StoreError("fixed".into()))
    }
    fn jobs(
        &self,
        _: crate::outbox::StoreName,
        _: i64,
    ) -> Result<Vec<crate::outbox::JobRow>, StoreError> {
        Ok(Vec::new())
    }
}

/// A bot is reached by neither proof, even where its row holds a
/// password and a secret that would answer, as no store writes it.
#[test]
fn no_password_or_secret_reaches_a_bot() {
    let hope = HopeSecrets::new(HopeKey::from_bytes([7; 32])).unwrap();
    let mut snap = Snapshot::default();
    let TxPart::Password(p) = password::set("robot", PW, &Hasher::cheap(), Some(&hope)).unwrap()
    else {
        unreachable!()
    };
    let robot = StoredAccount {
        row: AccountRow {
            bot: true,
            ..row("robot")
        },
        password: p.hash().cloned(),
        hope: p.hope().cloned(),
        fingerprint: None,
        generation: 1,
        cred_gen: 1,
        created_at: 0,
    };
    snap.accounts.insert("robot".into(), robot);
    let store = Arc::new(Fixed(snap));
    let a = Accounts::open(store, Arc::new(Hasher::cheap()), 1, 1, Some(hope), None).unwrap();
    let keyed = a.authenticate("robot", Proof::Keyed(&|p| p == PW));
    assert_eq!(answer(&keyed), "wrong password");
    let plain = a.authenticate("robot", Proof::Plain(PW.as_bytes()));
    assert_eq!(answer(&plain), "wrong password");
}

/// A bot holding a key, as no store writes it (`MemoryDb` refuses the
/// row at commit), is found by no lookup by that key.
#[test]
fn no_lookup_by_key_finds_a_bot() {
    let mut snap = Snapshot::default();
    let robot = StoredAccount {
        row: AccountRow {
            bot: true,
            ..row("robot")
        },
        password: None,
        hope: None,
        fingerprint: Some([9; 32]),
        generation: 1,
        cred_gen: 1,
        created_at: 0,
    };
    snap.accounts.insert("robot".into(), robot);
    let a = Accounts::open(
        Arc::new(Fixed(snap)),
        Arc::new(Hasher::cheap()),
        1,
        1,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        a.lookup("robot").unwrap().identity.fingerprint,
        Some([9; 32])
    );
    assert_eq!(a.find_by_fingerprint(&[9; 32]).unwrap(), None);
    assert_eq!(a.account_by_key(&[9; 32]).unwrap(), None);
}

/// A server on the store: `root` may do anything to accounts and roles,
/// `alice` holds `mods` and `bob` links key 1, each logged in once, and
/// the store failing its next commit when told to; its relationships
/// failing a call when told to, and the separate stores, seeded, given
/// their jobs by writers.
struct Served {
    core: crate::Core,
    accounts: Arc<Accounts>,
    store: Arc<MemoryDb>,
    failing: Arc<crate::account_store::failing::Failing>,
    relationships: Arc<crate::relationships::failing::Failing>,
    stores: conformance::Stores,
    sessions: Vec<(crate::Uid, crate::Events)>,
}

fn served() -> Served {
    use crate::access::bit;
    let store = Arc::new(MemoryDb::new());
    let all = (0..64).fold(AccessBits::empty(), |a, b| a.with(b));
    let mut root = row("root");
    root.access = (0..64).map(|b| (b, true)).collect();
    root.extra.insert("manage_roles".into(), true);
    let mods = Role {
        access: AccessBits::empty().with(bit::DISCONNECT_USERS),
        ..Role::empty("mods")
    };
    let alice = AccountRow {
        roles: vec!["mods".into()],
        ..row("alice")
    };
    let hasher = Hasher::cheap();
    let mut parts = vec![TxPart::PutRole(mods)];
    for r in [root, alice, row("bob")] {
        let login = r.login.clone();
        parts.push(TxPart::CreateAccount(r, UNIX_EPOCH));
        parts.push(password::set(&login, PW, &hasher, None).unwrap());
    }
    parts.push(link::link("bob", [1; 32]));
    let tx = StoreTx {
        expect: Vec::new(),
        parts,
    };
    store.commit(&tx).unwrap();
    let failing = Arc::new(crate::account_store::failing::Failing::new(store.clone()));
    let accounts =
        Arc::new(Accounts::open(failing.clone(), Arc::new(hasher), 1, 1, None, None).unwrap());
    let relationships = Arc::new(crate::relationships::failing::Failing::new(
        store.relationships.clone(),
    ));
    let stores = conformance::seeded(&conformance::memory);
    let jobs = JobStores {
        history: Some(stores.history.0.clone()),
        news: Some(stores.news.0.clone()),
        avatars: Some(stores.avatars.0.clone()),
        push: Some(stores.push.0.clone()),
    };
    let policy = crate::InboxPolicy::default();
    let core = crate::Core::new()
        .with_inbox(store.inbox.clone(), accounts.clone(), policy)
        .with_relationships(relationships.clone())
        .with_admin(accounts.clone())
        .with_job_writers(store.clone(), jobs);
    accounts
        .install_through(core.job_outbox().unwrap())
        .unwrap();
    let sessions = ["root", "alice", "bob"].map(|login| {
        let read = accounts.stamped(login);
        let account = read.account.clone();
        let (uid, rx) = core
            .attach(crate::roster::AttachInfo {
                identity: account.identity.fingerprint,
                account: Some(Box::new(read)),
                ..crate::roster::test_attach_info(login, account.access)
            })
            .unwrap();
        core.announce(uid);
        (uid, rx)
    });
    assert_eq!(accounts.lookup("root").unwrap().access, all);
    // Each session as its account now gives it.
    core.reload_accounts();
    Served {
        core,
        accounts,
        store,
        failing,
        relationships,
        stores,
        sessions: sessions.into(),
    }
}

/// An account write as its caller makes it: whether it was made.
type Act = fn(&Served) -> bool;

/// Every account write a server serves from the store.
fn acts() -> Vec<(&'static str, Act)> {
    use crate::admin::WriteMode;
    use crate::{AccountEdit, RoleEdit};
    fn root(s: &Served) -> crate::Uid {
        s.sessions[0].0
    }
    vec![
        ("modify", |s| {
            let edit = AccountEdit {
                login: "alice".into(),
                access: Some(AccessBits::empty()),
                ..AccountEdit::default()
            };
            (s.core.account_write(root(s), &edit, WriteMode::Modify)).is_ok()
        }),
        ("create", |s| {
            let edit = AccountEdit {
                login: "newbie".into(),
                password: Some(PW.into()),
                ..AccountEdit::default()
            };
            (s.core.account_write(root(s), &edit, WriteMode::Create)).is_ok()
        }),
        ("pronouns", |s| {
            let alice = s.sessions[1].0;
            let serial = s.core.session_serial(alice).unwrap();
            s.core.set_pronouns(alice, serial, Some("she/her")).is_ok()
        }),
        ("role", |s| {
            let edit = RoleEdit {
                name: "mods".into(),
                access: Some(AccessBits::empty()),
                ..RoleEdit::default()
            };
            s.core.role_write(root(s), &edit, false).is_ok()
        }),
        ("role delete", |s| {
            s.core.role_delete(root(s), "mods").is_ok()
        }),
        ("link", |s| {
            s.core.account_link("alice", &[2; 32], false).is_ok()
        }),
        ("unlink", |s| s.core.account_unlink(&[1; 32], None).is_ok()),
        ("create linked", |s| {
            let none = AccessBits::empty();
            (s.core.account_create_linked("x", "X", &[3; 32], none)).is_ok()
        }),
        ("delete", |s| s.core.account_delete(root(s), "bob").is_ok()),
    ]
}

/// What each session holds and shows, as the roster has it.
fn sessions(s: &Served) -> Vec<String> {
    let r = s.core.roster.lock().unwrap();
    (s.sessions.iter())
        .map(|(uid, _)| {
            let u = &r.users[uid];
            format!("{:?} {:?} {:?}", u.access, u.account, u.info)
        })
        .collect()
}

/// A write whose commit fails leaves the view, the store and every
/// session as they were and tells nobody anything; the same write with
/// the commit made changes the store and the view as one.
#[test]
fn a_write_whose_commit_fails_changes_nothing_and_tells_nobody() {
    for (name, act) in acts() {
        let mut s = served();
        let (loaded, shown, held) = (
            s.store.load().unwrap(),
            s.accounts.list_accounts(),
            sessions(&s),
        );
        for (_, rx) in &mut s.sessions {
            crate::roster::drain(rx);
        }
        s.failing.fail.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(!act(&s), "{name}: answered as made");
        assert_eq!(
            s.failing.fail.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{name}: no commit"
        );
        assert_eq!(s.store.load().unwrap(), loaded, "{name}: the store");
        assert_eq!(s.accounts.list_accounts(), shown, "{name}: the view");
        assert_eq!(sessions(&s), held, "{name}: the sessions");
        for (uid, rx) in &mut s.sessions {
            assert_eq!(crate::roster::drain(rx), [], "{name}: told {uid:?}");
        }

        let s = served();
        let loaded = s.store.load().unwrap();
        assert!(act(&s), "{name}: not made");
        assert_ne!(s.store.load().unwrap(), loaded, "{name}: made nothing");
        assert!(s.accounts.view_is_loaded(), "{name}");
    }
}

/// A key moved from one account to another in one commit is the second's
/// in the view, whichever login sorts first.
#[test]
fn a_key_moved_between_accounts_in_one_commit_is_installed_where_it_went() {
    let (_, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![link::unlink("linked"), link::link("alice", [1; 32])],
    };
    a.commit(&tx).unwrap();
    let found = a.find_by_fingerprint(&[1; 32]).unwrap();
    assert_eq!(found.map(|a| a.login), Some("alice".into()));
    assert!(a.view_is_loaded());
}

/// Given the job writers' outbox before their first commit, the accounts
/// commit in its sequence; once a commit has taken a place, installed or
/// not, another is refused, and the view left stale stays so.
#[test]
fn the_accounts_commit_through_the_outbox_given_before_their_first_commit() {
    let (_, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let outbox = || {
        let queues = StoreName::ALL.map(|s| Arc::new(NoJobs(s)) as Arc<dyn JobQueue>);
        Arc::new(Outbox::new(queues.into()))
    };
    let theirs = outbox();
    a.install_through(theirs.clone()).unwrap();
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![TxPart::CreateAccount(row("dave"), UNIX_EPOCH)],
    };
    a.commit(&tx).unwrap();
    assert_eq!(theirs.next_install(), 2);
    assert!(a.install_through(outbox()).is_err());
    // A commit that has its place and is not yet installed, and then one
    // abandoned, leaving the view stale.
    let (store, b) = accounts(&Hasher::cheap(), Hasher::cheap());
    let pending = b.outbox().commit(&*store, &tx).unwrap();
    assert!(b.install_through(outbox()).is_err());
    drop(pending);
    assert!(b.install_through(outbox()).is_err());
    assert!(b.commit(&tx).is_err(), "still stale");
}

/// Once an install is abandoned, the view is behind the store: no login
/// is answered from it, by the password it held or the one set since,
/// and no write is decided from it.
#[test]
fn a_view_left_behind_its_store_answers_no_login_and_takes_no_write() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let set = password::set("alice", "new", &Hasher::cheap(), None).unwrap();
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![set],
    };
    drop(a.outbox().commit(&*store, &tx).unwrap());
    for given in [PW, "new"] {
        let got = a.authenticate("alice", Proof::Plain(given.as_bytes()));
        assert_eq!(answer(&got), "backend", "{given}");
    }
    assert!(
        matches!(a.find_by_fingerprint(&[9; 32]), Err(AuthError::Backend(_))),
        "a lookup by key"
    );
    let after = store.load().unwrap();
    assert!(a.write_pronouns("alice", Some("she/her")).is_err());
    let again = password::set("alice", "newer", &Hasher::cheap(), None).unwrap();
    let again = StoreTx {
        expect: Vec::new(),
        parts: vec![again],
    };
    assert!(a.commit(&again).is_err(), "a commit made directly");
    assert_eq!(store.load().unwrap(), after);
}

/// alice blocks bob, so a delete of bob has a row to purge and alice to
/// tell.
fn blocked_by_alice(s: &Served) {
    use crate::relationships::{Part, RelationshipStore, Report};
    let block = Part::SetBlocked(
        Mailbox::login("alice"),
        Mailbox::identified("bob", [1; 32]),
        true,
        std::time::SystemTime::now(),
    );
    s.store
        .relationships
        .write(&[block], &Report::none())
        .unwrap();
}

/// Everything a delete of bob could change, as it reads now: the store,
/// its jobs, the rows naming bob, the view and every session.
fn state(s: &Served) -> String {
    use crate::relationships::RelationshipStore;
    let now = std::time::SystemTime::now();
    let jobs: Vec<_> = (StoreName::ALL.iter())
        .map(|n| s.store.jobs(*n, 0).unwrap())
        .collect();
    let bob = Mailbox::identified("bob", [1; 32]);
    format!(
        "{:?}\n{jobs:?}\n{:?}\n{:?}\n{:?}",
        s.store.load().unwrap(),
        s.store.relationships.naming(&bob, now).unwrap(),
        s.accounts.list_accounts(),
        sessions(s),
    )
}

/// A delete refused, or failed at any store call it makes, writes
/// nothing and tells nobody: each relationship call it makes failed in
/// turn (its commit failing is among [`acts`]); with none failing it is
/// made.
#[test]
fn a_delete_refused_or_failed_at_any_store_call_writes_nothing_and_tells_nobody() {
    for n in 0.. {
        let mut s = served();
        blocked_by_alice(&s);
        for (_, rx) in &mut s.sessions {
            crate::roster::drain(rx);
        }
        let before = state(&s);
        // The first round a session without the bit asks.
        let (by, failed) = match n {
            0 => (s.sessions[1].0, None),
            n => {
                s.relationships.fail_nth(n);
                (s.sessions[0].0, Some(()))
            }
        };
        let made = s.core.account_delete(by, "bob");
        let failed = failed.and(s.relationships.failed());
        s.relationships.fail_nth(0);
        if n > 0 && failed.is_none() {
            made.unwrap();
            assert!(n > 2, "the delete read nothing to fail");
            assert_ne!(state(&s), before);
            break;
        }
        assert!(made.is_err(), "round {n}: made");
        assert_eq!(state(&s), before, "round {n}: {failed:?}");
        for (uid, rx) in &mut s.sessions {
            assert_eq!(crate::roster::drain(rx), [], "round {n}: told {uid:?}");
        }
    }
}

fn busy<E: std::fmt::Debug>(r: &Result<impl std::fmt::Debug, E>) -> bool {
    matches!(r, Err(e) if format!("{e:?}").contains("busy"))
}

/// A deleted account's login and key are held from a new account, a
/// link, an identity's new account and a rotation into it while a purge job
/// naming them is undone, and given back as the last of them is done,
/// another delete's held still.
#[test]
fn a_deleted_accounts_login_and_key_are_held_until_its_purges_are_done() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let ok = |_: &Account| Ok(());
    a.delete_account("linked", &ok).unwrap();
    a.delete_account("carol", &ok).unwrap();
    let pending = |login: &str| -> Vec<i64> {
        (StoreName::ALL.iter())
            .flat_map(|n| store.jobs(*n, 0).unwrap())
            .filter(|r| !r.done && r.job.spec.login() == Some(login))
            .map(|r| r.job.id)
            .collect()
    };
    let create = |login: &str| {
        let edit = crate::AccountEdit {
            login: login.into(),
            password: Some(PW.into()),
            ..crate::AccountEdit::default()
        };
        a.write_account(&edit, &|_, _| Ok(()))
    };
    let none = AccessBits::empty();
    let made = a.find_or_create_linked("linked", "L", &[5; 32], none, &|| Ok(()));
    assert_eq!(
        made.unwrap().0.login,
        "linked-2",
        "a held login is passed over"
    );
    let jobs = pending("linked");
    assert_eq!(jobs.len(), StoreName::ALL.len());
    for (n, id) in jobs.iter().enumerate() {
        assert!(busy(&create("linked")), "job {n}: a new account");
        let link = a.link_identity("alice", &[1; 32], &|| Ok(()));
        assert!(busy(&link), "job {n}: a link");
        let made = a.find_or_create_linked("x", "X", &[1; 32], none, &|| Ok(()));
        assert!(busy(&made), "job {n}: an identity's account");
        assert!(
            busy(&a.rotate_with(&[5; 32], &[1; 32], &|_| Ok(Vec::new()), &|| Ok(()), &|_| {})),
            "job {n}: a rotation"
        );
        let done = StoreTx {
            expect: Vec::new(),
            parts: vec![TxPart::JobDone(*id)],
        };
        store.commit(&done).unwrap();
    }
    create("linked").unwrap();
    let link = a.link_identity("alice", &[1; 32], &|| Ok(()));
    assert!(matches!(link, Ok(LinkOutcome::Linked(_))), "{link:?}");
    assert!(busy(&create("carol")), "another delete's jobs undone");
    assert!(a.view_is_loaded());
}

/// A store whose commit of a delete lands and whose process then dies
/// before the install.
struct DiesAfterDelete(Arc<MemoryDb>);

impl AccountStore for DiesAfterDelete {
    fn load(&self) -> Result<Snapshot, StoreError> {
        self.0.load()
    }
    fn commit_then(
        &self,
        tx: &StoreTx,
        then: &mut dyn FnMut(),
    ) -> Result<crate::account_store::Committed, StoreError> {
        let committed = self.0.commit_then(tx, then)?;
        let deletes = (tx.parts.iter()).any(|p| matches!(p, TxPart::DeleteAccount(_)));
        assert!(!deletes, "died");
        Ok(committed)
    }
    fn jobs(&self, s: StoreName, above: i64) -> Result<Vec<crate::outbox::JobRow>, StoreError> {
        self.0.jobs(s, above)
    }
}

/// A delete stopped at any step, its commit landed and the process gone
/// before the install, or with some of its stores' jobs applied and some
/// of those recorded done, is finished by the next start: its accounts
/// opened and each store's jobs replayed leave nothing of the account in
/// any store, no job undone and its login and key free.
#[test]
fn a_delete_stopped_at_any_step_is_finished_by_the_next_start() {
    use crate::outbox::{owed, replay, Act};
    let alice = Mailbox::identified("alice", [1; 32]);
    let stops = StoreName::ALL.len();
    // 0, the commit; 1 to 5, that many stores applied; 6 to 10, as many
    // applied and recorded done.
    for stop in 0..=2 * stops + 1 {
        let store = Arc::new(MemoryDb::new());
        let mut parts = vec![TxPart::CreateAccount(row("alice"), UNIX_EPOCH)];
        parts.push(password::set("alice", PW, &Hasher::cheap(), None).unwrap());
        parts.push(link::link("alice", [1; 32]));
        let tx = StoreTx {
            expect: Vec::new(),
            parts,
        };
        store.commit(&tx).unwrap();
        let stores = conformance::seeded(&conformance::memory);
        let open = |s: Arc<dyn AccountStore>| {
            Accounts::open(s, Arc::new(Hasher::cheap()), 1, 1, None, None).unwrap()
        };
        let ok = |_: &Account| Ok(());
        if stop == 0 {
            let a = open(Arc::new(DiesAfterDelete(store.clone())));
            let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                a.delete_account("alice", &ok)
            }));
            assert!(died.is_err());
        } else {
            open(store.clone()).delete_account("alice", &ok).unwrap();
        }
        let applied = match stop {
            0 => 0,
            s => (s - 1) % (stops + 1),
        };
        for name in StoreName::ALL.into_iter().take(applied) {
            let job = store.jobs(name, 0).unwrap().remove(0).job;
            let jobs = conformance::jobs_of(&stores, name);
            while matches!(
                jobs.apply_job(&job, 1).unwrap(),
                crate::outbox::Applied::More(_)
            ) {}
            if stop > stops + 1 {
                let done = StoreTx {
                    expect: Vec::new(),
                    parts: vec![TxPart::JobDone(job.id)],
                };
                store.commit(&done).unwrap();
            }
        }
        // The next start: the accounts, then each store's replay.
        let a = open(store.clone());
        for name in StoreName::ALL {
            replay(&*store, Some(conformance::jobs_of(&stores, name)), name, 1).unwrap();
            assert!(
                store.jobs(name, 0).unwrap().iter().all(|r| r.done),
                "{stop}"
            );
        }
        for job in owed(Act::Delete(&alice)) {
            for m in conformance::emptied(&job) {
                let left = conformance::held(&stores, job.store(), &m);
                assert_eq!(left, "", "stop {stop}: {job:?} left {m:?}");
            }
        }
        assert!(matches!(
            a.read_account("alice"),
            Err(AdminError::NoSuchAccount)
        ));
        let edit = crate::AccountEdit {
            login: "alice".into(),
            ..crate::AccountEdit::default()
        };
        a.write_account(&edit, &|_, _| Ok(())).unwrap();
        let none = AccessBits::empty();
        let made = a.find_or_create_linked("x", "X", &[1; 32], none, &|| Ok(()));
        assert!(made.unwrap().1, "stop {stop}: the key free");
    }
}

/// With nothing failing, a delete takes its mail under its key and its
/// bare login at once, and its jobs are applied by the writers and
/// recorded done as the owed tick runs, until nothing of the account is
/// left in any separate store, its account's avatar among it, and a new
/// account of its login is made with none of it.
#[test]
fn a_deletes_purges_converge_under_clean_ticks() {
    use crate::avatar::AvatarOwner;
    use crate::inbox::{conformance::msg, MessageStore};
    use crate::outbox::{owed, Act};
    let s = served();
    let mailboxes = purged_with(&Mailbox::identified("bob", [1; 32]));
    for to in &mailboxes {
        let m = msg(
            to,
            &Mailbox::login("alice"),
            "hi",
            std::time::SystemTime::now(),
        );
        s.store.inbox.push(&m, 8).unwrap();
        assert_eq!(s.store.inbox.purge_count(to).unwrap(), 1);
    }
    let owner = AvatarOwner::Account("bob".into());
    let avatar = s
        .stores
        .avatars
        .1
        .load(&AvatarOwner::Account("alice".into()));
    (s.stores.avatars.1)
        .save(&owner, avatar.unwrap().as_ref())
        .unwrap();
    let root = s.sessions[0].0;
    s.core.account_delete(root, "bob").unwrap();
    assert!(s.core.roster.lock().unwrap().users[&s.sessions[2].0].kicked);
    for m in &mailboxes {
        assert_eq!(s.store.inbox.purge_count(m).unwrap(), 0, "{m:?}");
    }
    let pending = || {
        (StoreName::ALL.iter())
            .flat_map(|n| s.store.jobs(*n, 0).unwrap())
            .any(|r| !r.done)
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while pending() {
        assert!(std::time::Instant::now() < until, "never converged");
        s.core.owed_tick();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let bob = Mailbox::identified("bob", [1; 32]);
    for job in owed(Act::Delete(&bob)) {
        for m in conformance::emptied(&job) {
            let left = conformance::held(&s.stores, job.store(), &m);
            assert_eq!(left, "", "{job:?} left {m:?}");
        }
    }
    let edit = crate::AccountEdit {
        login: "bob".into(),
        password: Some(PW.into()),
        ..crate::AccountEdit::default()
    };
    let mode = crate::admin::WriteMode::Create;
    s.core.account_write(root, &edit, mode).unwrap();
    assert_eq!(s.stores.avatars.1.load(&owner).unwrap(), None);
}

/// Alice's login under the key `key`, what is committed between its read
/// and its attach, and the attach: refused, saying why, with the roster as
/// it was, or on it with the account and the role color the view has by
/// then, told of the account only where it changed.
#[test]
fn an_attach_is_judged_by_what_its_account_is_by_then() {
    /// What it is, the login's key, what lands between, and whether the
    /// session is told or why it is refused.
    type Case = (
        &'static str,
        Option<[u8; 32]>,
        fn(&Accounts) -> Vec<TxPart>,
        Result<bool, crate::AttachRefused>,
    );
    use crate::AttachRefused::{Account, Relinked};
    const K: [u8; 32] = [2; 32];
    fn mods(color: u32) -> TxPart {
        TxPart::PutRole(Role {
            color: Some(color),
            ..Role::empty("mods")
        })
    }
    let cases: &[Case] = &[
        ("nothing", None, |_| vec![], Ok(false)),
        (
            "an edit",
            None,
            |_| {
                vec![TxPart::UpdateAccount(AccountRow {
                    name: Some("Al".into()),
                    roles: vec!["mods".into()],
                    ..row("alice")
                })]
            },
            Ok(true),
        ),
        (
            "a rehash",
            None,
            |a| {
                let from = a.entry("alice").unwrap().stored.password.clone().unwrap();
                vec![password::rehash("alice", PW.as_bytes(), &from, &Hasher::cheap()).unwrap()]
            },
            Ok(false),
        ),
        ("a recolor", None, |_| vec![mods(9)], Ok(false)),
        (
            "a password",
            None,
            |_| vec![password::set("alice", PW, &Hasher::cheap(), None).unwrap()],
            Err(Account("its credentials changed")),
        ),
        (
            "identity logins off",
            Some(K),
            |_| {
                vec![TxPart::UpdateAccount(AccountRow {
                    identity_login: Some(false),
                    roles: vec!["mods".into()],
                    ..row("alice")
                })]
            },
            Err(Account("its credentials changed")),
        ),
        (
            "a delete",
            None,
            |_| vec![TxPart::DeleteAccount("alice".into())],
            Err(Account("the account is gone")),
        ),
        (
            "a delete, and the login made again",
            None,
            |a| {
                a.put(vec![TxPart::DeleteAccount("alice".into())]);
                vec![
                    TxPart::CreateAccount(row("alice"), UNIX_EPOCH),
                    password::set("alice", PW, &Hasher::cheap(), None).unwrap(),
                ]
            },
            Err(Account("its credentials changed")),
        ),
        (
            "a link, the login under no key",
            None,
            |_| vec![link::link("alice", K)],
            Err(Relinked),
        ),
        (
            "a link of another key",
            Some(K),
            |_| vec![link::link("alice", [3; 32])],
            Err(Relinked),
        ),
        (
            "an unlink",
            Some(K),
            |_| vec![link::unlink("alice")],
            Err(Relinked),
        ),
    ];
    for (what, key, between, want) in cases {
        let (_, a) = accounts(&Hasher::cheap(), Hasher::cheap());
        let a = Arc::new(a);
        a.put(vec![
            mods(1),
            TxPart::UpdateAccount(AccountRow {
                roles: vec!["mods".into()],
                ..row("alice")
            }),
        ]);
        a.put(key.iter().map(|k| link::link("alice", *k)).collect());
        let core = crate::Core::new().with_admin(a.clone());
        let read = a.stamped("alice");
        a.put(between(&a));
        let attached = core.attach(crate::roster::AttachInfo {
            identity: *key,
            account: Some(Box::new(read)),
            ..crate::roster::test_attach_info("alice", AccessBits::empty())
        });
        let r = core.roster.lock().unwrap();
        match (attached, want) {
            (Ok((uid, mut rx)), Ok(told)) => {
                let (s, now) = (&r.users[&uid], a.stamped("alice").account);
                let color = crate::admin::role_color(&a.roles(), &now.roles);
                assert!(color.is_some(), "{what}");
                assert_eq!(s.info.role_color, color, "{what}");
                assert_eq!(s.account.as_deref(), Some(&now), "{what}");
                let heard = crate::roster::drain(&mut rx);
                assert_eq!(!heard.is_empty(), *told, "{what}: {heard:?}");
            }
            (Err(refused), Err(why)) => {
                assert_eq!(refused, *why, "{what}");
                assert!(r.users.is_empty(), "{what}");
            }
            (got, _) => panic!("{what}: {:?}", got.map(|(uid, _)| uid)),
        }
    }
}

/// A login is refused where the account it read vouches for nothing: one
/// read with no stamp, and any while the view is behind the store.
#[test]
fn an_attach_that_cannot_be_judged_is_refused() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let a = Arc::new(a);
    let core = crate::Core::new().with_admin(a.clone());
    let read = a.stamped("alice");
    let attach = |read: StampedAccount| {
        let attached = core.attach(crate::roster::AttachInfo {
            account: Some(Box::new(read)),
            ..crate::roster::test_attach_info("alice", AccessBits::empty())
        });
        attached.map(|_| ())
    };
    assert_eq!(attach(read.clone()), Ok(()));
    let unstamped = attach(read.account.clone().into());
    assert_eq!(unstamped, Err(crate::AttachRefused::Server("no stamp")));
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![password::set("alice", "new", &Hasher::cheap(), None).unwrap()],
    };
    drop(a.outbox().commit(&*store, &tx).unwrap());
    let behind = crate::AttachRefused::Server("the accounts are behind their store");
    assert_eq!(attach(read), Err(behind));
}

/// An unlink's commit owes what only a linked key keeps, orphans the key and
/// counts the bare login's mail on past the key's, its sessions that proved
/// the key making no more friendship acts; the commit of a link, or of an
/// account made with the key, settles what that owed.
#[test]
fn a_links_commit_settles_what_the_unlinks_owed() {
    use crate::inbox::MessageStore;
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    type Link = fn(&Served) -> bool;
    let links: [(&str, Link); 3] = [
        ("a link", |s| s.core.account_link("bob", &K, false).is_ok()),
        ("an account made", |s| {
            let none = AccessBits::empty();
            s.core.account_create_linked("new", "New", &K, none).is_ok()
        }),
        ("an import", |s| {
            let prepared = s
                .accounts
                .prepare_import(row("new"), None, Some(K))
                .unwrap();
            s.core.operator_account_import(prepared, false).is_ok()
        }),
    ];
    for (how, link) in links {
        let s = served();
        let (root, bob) = (s.sessions[0].0, s.sessions[2].0);
        s.core
            .msg_login(root, "bob", "hi".into(), None, None)
            .unwrap();
        let transport = |f: &dyn Fn(&mut crate::Transport)| {
            let mut r = s.core.roster.lock().unwrap();
            let t = &mut r.users.get_mut(&bob).unwrap().info.transport;
            f(t);
            t.friendships
        };
        transport(&|t| {
            t.friendships = true;
            t.identity = Some(crate::IdentityTag {
                fingerprint: K,
                device: [9; 32],
                handle: None,
                quiet_until: None,
                signs: false,
                can_sign: false,
                device_expires: u64::MAX,
                device_epoch: 0,
                sealed: None,
                device_cert: None,
            });
        });
        let related = &s.store.relationships;
        let owes = || {
            let owed = related.owed().unwrap().len();
            (owed, related.orphaned(&K).unwrap().is_some())
        };
        // The drops' first try fails, the read of who blocks the key before
        // it made, so what the commit owes is seen.
        s.relationships.fail_from(2);
        let other = s.core.account_unlink(&K, Some("alice")).unwrap();
        assert_eq!(other, UnlinkOutcome::NotLinked);
        let unlinked = s.core.account_unlink(&K, Some("bob")).unwrap();
        assert!(matches!(unlinked, UnlinkOutcome::Unlinked(_)));
        s.relationships.fail_nth(0);
        assert_eq!(owes(), (2, true));
        assert!(s.core.roster.lock().unwrap().leaving(bob), "{how}");
        let last = |m: &Mailbox| s.store.inbox.last_cursor(m).unwrap();
        assert_eq!(last(&Mailbox::login("bob")), 1);

        s.failing.fail.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(!link(&s), "{how}");
        assert_eq!(owes(), (2, true), "{how} that fails settles nothing");
        assert!(link(&s), "{how}");
        assert_eq!(owes(), (0, false), "{how}");
    }
}

/// A key whose rows a rotation moved on while no account linked it, linked
/// again with that rotation on file no more: what its unlink left to its
/// successor stays owed there.
#[test]
fn a_link_of_a_key_rotated_away_settles_nothing_of_its_successors() {
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    const TO: [u8; 32] = [4; 32];
    let s = served();
    s.core.account_unlink(&K, None).unwrap();
    s.store.relationships.rotate(&K, &TO).unwrap();
    let left = || {
        let related = &s.store.relationships;
        (related.owed().unwrap(), related.orphaned(&TO).unwrap())
    };
    let before = left();
    assert!(before.1.is_some());
    let linked = s.core.account_link("bob", &K, true).unwrap();
    assert!(matches!(linked, LinkOutcome::Linked(_)));
    assert_eq!(left(), before);
}

/// An account that may not link itself is linked by the operator alone.
#[test]
fn the_operator_links_an_account_that_may_not_link_itself() {
    let s = served();
    s.accounts.put(vec![TxPart::UpdateAccount(AccountRow {
        allow_self_link: Some(false),
        ..row("alice")
    })]);
    let link = |operator| s.core.account_link("alice", &[2; 32], operator).unwrap();
    assert!(matches!(link(false), LinkOutcome::Refused(_)));
    assert!(matches!(link(true), LinkOutcome::Linked(_)));
}

/// The separate stores' jobs of these tests, given a core of its own over
/// `s`'s accounts, as a server starts one.
fn started(s: &Served, down: &Arc<crate::rotation::testing::Down>) -> crate::Core {
    let stores = crate::outbox::JobStores {
        history: Some(s.stores.history.0.clone()),
        news: Some(down.clone()),
        push: Some(s.stores.push.0.clone()),
        ..Default::default()
    };
    let core = (crate::Core::new())
        .with_history(s.stores.history.1.clone(), Default::default())
        .with_relationships(s.relationships.clone())
        .with_admin(Accounts::for_test(s.store.clone()))
        .with_job_writers(s.store.clone(), stores);
    let accounts = core.accounts().unwrap();
    accounts
        .install_through(core.job_outbox().unwrap())
        .unwrap();
    core
}

/// What an account linked before its link owed the separate stores its
/// claim left under its bare login goes to its key once the server starts,
/// a batch at a time, each after the one before it is done; a login's own
/// after it gave its key up stays its own; and none is owed twice.
#[test]
fn what_linked_accounts_left_under_their_logins_is_claimed_once() {
    use crate::linking::CLAIMS;
    use crate::rotation::testing::{settle, Down};
    use std::sync::atomic::Ordering::SeqCst;
    let of = [StoreName::History, StoreName::News, StoreName::Push];
    let s = served();
    let key = |n: usize| {
        std::array::from_fn(|i| {
            if i == 0 {
                100
            } else {
                (n >> (8 * (i % 2))) as u8
            }
        })
    };
    // Alice in the first batch, carol and zed in the second.
    let mut linked: Vec<(String, [u8; 32])> =
        (0..CLAIMS).map(|n| (format!("b{n:03}"), key(n))).collect();
    linked.push(("carol".into(), key(900)));
    linked.push(("zed".into(), key(901)));
    for (login, fp) in &linked {
        s.accounts
            .put(super::account_parts(login, AccessBits::empty(), Some(*fp)));
    }
    s.accounts.put(vec![link::link("alice", key(902))]);
    let zed = Mailbox::login("zed");
    let carols = s.stores.news.1.subscriptions(&Mailbox::login("carol"));
    let general = carols.unwrap()[0].scope;
    (s.stores.news.1.subscribe(&zed, general, 16, UNIX_EPOCH)).unwrap();
    let held = |m: &Mailbox| of.map(|store| conformance::held(&s.stores, store, m));
    let none = of.map(|_| String::new());
    let (alice, carol) = (Mailbox::login("alice"), Mailbox::login("carol"));
    let was = held(&alice);
    assert!(was.iter().all(|h| !h.is_empty()), "{was:?}");
    let left = held(&carol);

    let news = Arc::new(Down(s.stores.news.0.clone(), true.into()));
    let core = started(&s, &news);
    let owed = |store| s.store.jobs(store, 0).unwrap().len();
    let one_batch = |core: &crate::Core| {
        for _ in 0..3 {
            core.owed_tick();
        }
        assert_eq!(owed(StoreName::News), CLAIMS, "one batch, while it fails");
        assert_eq!(held(&carol), left);
    };
    one_batch(&core);
    // Between the batches: zed's key given up, and a restart.
    core.account_unlink(&key(901), None).unwrap();
    drop(core);
    let core = started(&s, &news);
    one_batch(&core);
    news.1.store(false, SeqCst);
    settle(&core);
    core.owed_tick();
    settle(&core);
    // The last of the many, bob and carol.
    assert_eq!(owed(StoreName::News), CLAIMS + 3, "each once");
    assert_eq!(held(&alice), none);
    assert_eq!(held(&Mailbox::identified("alice", key(902))), was);
    assert_eq!(held(&carol), none);
    let carols = Mailbox::identified("carol", key(900));
    assert!(held(&carols).iter().all(|h| !h.is_empty()));
    assert!(!held(&zed)[1].is_empty(), "the login's own");
    let made = of.map(owed);
    drop(core);
    let core = started(&s, &news);
    for _ in 0..3 {
        core.owed_tick();
        settle(&core);
    }
    assert_eq!(of.map(owed), made, "owed once");
}

/// What the separate stores keep under the bare login goes to the key with
/// a link, and stays with it once the key is given up.
#[test]
fn a_link_claims_what_the_separate_stores_keep() {
    use crate::rotation::testing::{settle, Down};
    const K: [u8; 32] = [7; 32];
    let of = [StoreName::History, StoreName::News, StoreName::Push];
    let (bare, keyed) = (Mailbox::login("alice"), Mailbox::identified("alice", K));
    let s = served();
    let core = started(&s, &Arc::new(Down(s.stores.news.0.clone(), false.into())));
    let held = |m: &Mailbox| of.map(|store| conformance::held(&s.stores, store, m));
    let was = held(&bare);
    assert!(was.iter().all(|h| !h.is_empty()), "{was:?}");
    core.account_link("alice", &K, false).unwrap();
    settle(&core);
    assert_eq!(held(&bare), of.map(|_| String::new()));
    assert_eq!(held(&keyed), was);
    core.account_unlink(&K, None).unwrap();
    settle(&core);
    assert_eq!(held(&keyed), was);
}

/// Mail to a login whose key changes as it is sent is judged for the
/// mailbox it is stored in: refused by a block that one holds, or where it
/// was signed for the key before.
#[test]
fn mail_whose_recipient_links_as_it_is_sent_is_judged_for_the_key() {
    use crate::chat::SignedMsg;
    use crate::inbox::MessageStore;
    use crate::relationships::RelationshipStore;
    use crate::ChatError;
    const K: [u8; 32] = [2; 32];
    let signed = |to| SignedMsg {
        signature: crate::history::Signature {
            form: vec![1],
            content: [1; 32],
        },
        to,
    };
    // To alice as she links K, or bob as he gives up his key.
    for (case, to, key, sign, want) in [
        ("linked", "alice", Some(K), None, None),
        ("unlinked", "bob", None, None, None),
        ("blocked", "alice", Some(K), None, Some(ChatError::Blocked)),
        (
            "signed",
            "bob",
            None,
            Some(signed([1; 32])),
            Some(ChatError::NoIdentity),
        ),
        (
            "signed for another",
            "bob",
            Some(K),
            Some(signed([1; 32])),
            Some(ChatError::SignedElsewhere),
        ),
    ] {
        let s = served();
        let root = s.sessions[0].0;
        let now_of = Mailbox {
            login: to.into(),
            fingerprint: key,
        };
        if case == "blocked" {
            let (related, from) = (&s.store.relationships, Mailbox::login("root"));
            related
                .set_blocked(&now_of, &from, true, UNIX_EPOCH)
                .unwrap();
        }
        let parked = s.accounts.park.arm("by login");
        let sent = std::thread::scope(|t| {
            let sending = t.spawn(|| {
                let (serial, hi) = (s.core.session_serial(root).unwrap(), "hi".into());
                (s.core).msg_login_signed(root, serial, to, hi, None, None, sign, None, &[])
            });
            parked.arrived();
            s.accounts.put(vec![match key {
                Some(key) => link::link(to, key),
                None => link::unlink(to),
            }]);
            parked.release();
            sending.join().unwrap()
        });
        assert_eq!(sent.err(), want, "{case}");
        let stored = s.store.inbox.list(&now_of, None, 10).unwrap().len();
        assert_eq!(stored, usize::from(want.is_none()), "{case}");
    }
}

/// Mail named for a key its recipient links and gives up again before it is
/// stored reaches the account all the same.
#[test]
fn mail_whose_recipient_links_and_unlinks_as_it_is_sent_is_stored() {
    use crate::inbox::MessageStore;
    let s = served();
    let root = s.sessions[0].0;
    let naming = s.accounts.park.arm("naming");
    let sent = std::thread::scope(|t| {
        let sending = t.spawn(|| s.core.msg_login(root, "alice", "hi".into(), None, None));
        naming.arrived();
        s.accounts.put(vec![link::link("alice", [2; 32])]);
        let named = s.accounts.park.arm("by login");
        naming.release();
        named.arrived();
        s.accounts.put(vec![link::unlink("alice")]);
        named.release();
        sending.join().unwrap()
    });
    assert!(sent.is_ok(), "{sent:?}");
    let stored = (s.store.inbox).list(&Mailbox::login("alice"), None, 10);
    assert_eq!(stored.unwrap().len(), 1);
}

/// A link made while the core keeps no mail and no relationships leaves
/// what the file holds of them under the bare login, for a login to claim
/// and settle once it does.
#[test]
fn a_link_made_without_an_inbox_leaves_the_claim_to_a_later_login() {
    use crate::inbox::MessageStore;
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [2; 32];
    let s = served();
    let root = s.sessions[0].0;
    (s.core.msg_login(root, "alice", "hi".into(), None, None)).unwrap();
    let (alice, other) = (Mailbox::login("alice"), Mailbox::login("root"));
    (s.store
        .relationships
        .set_blocked(&alice, &other, true, UNIX_EPOCH))
    .unwrap();
    let left = || {
        let (mail, related) = (&s.store.inbox, &s.store.relationships);
        [mail.claimable("alice"), related.claimable("alice")].map(Result::unwrap)
    };
    let bare = crate::Core::new().with_admin(s.accounts.clone());
    let linked = bare.account_link("alice", &K, true).unwrap();
    assert!(matches!(linked, LinkOutcome::Linked(_)));
    assert_eq!(left(), [true, true]);
    assert_eq!(s.core.claim_at_login("alice", &K).unwrap(), 1);
    assert_eq!(left(), [false, false]);
}

/// A login as its account now stands.
fn logged_in(s: &Served, login: &str) -> crate::Uid {
    let read = s.accounts.stamped(login);
    let info = crate::roster::AttachInfo {
        identity: read.account.identity.fingerprint,
        has_inbox: read.account.has_inbox,
        ..crate::roster::test_attach_info(login, read.account.access)
    };
    let account = Some(Box::new(read));
    let (uid, rx) = (s.core.attach(crate::roster::AttachInfo { account, ..info })).unwrap();
    s.core.announce(uid);
    // Attached for the test's length.
    std::mem::forget(rx);
    uid
}

/// A blocked account sheds the block by no order of giving its identity up
/// and linking another, and an account the identity is linked to next is
/// blocked by it; each block is lifted on its own.
#[test]
fn a_block_outlasts_every_change_of_the_blockeds_link() {
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];
    let s = served();
    let root = logged_in(&s, "root");
    let blocked = |login: &str| {
        let from = logged_in(&s, login);
        let hi = || "hi".to_string();
        let by_login = s.core.msg_login(from, "root", hi(), None, None).err();
        let by_uid = s.core.msg(from, root, hi(), None, None).err();
        assert_eq!(by_login, by_uid, "{login}");
        by_login == Some(crate::ChatError::Blocked)
    };
    let unlink = |fp: &[u8; 32]| {
        let unlinked = s.core.account_unlink(fp, None).unwrap();
        assert!(matches!(unlinked, UnlinkOutcome::Unlinked(_)));
    };
    let link = |login: &str, fp: &[u8; 32]| {
        let linked = s.core.account_link(login, fp, true).unwrap();
        assert!(matches!(linked, LinkOutcome::Linked(_)));
    };
    assert!(!blocked("bob"));
    s.core.inbox_block(root, "bob", true).unwrap();
    assert!(blocked("bob"));
    unlink(&K);
    assert!(blocked("bob"), "unlinked");
    link("bob", &K2);
    assert!(blocked("bob"), "another key linked");
    unlink(&K2);
    assert!(blocked("bob"), "and given up");
    link("bob", &K);
    assert!(blocked("bob"), "the first linked again");
    unlink(&K);
    assert!(!blocked("alice"));
    link("alice", &K);
    assert!(blocked("alice"), "whoever the key is linked to");

    s.core.inbox_block(root, "bob", false).unwrap();
    assert!(!blocked("bob"), "lifted");
    assert!(blocked("alice"), "the key's still stands");
    s.core.inbox_block(root, "alice", false).unwrap();
    assert!(!blocked("alice"));
    let left = s.store.relationships.blocked(&Mailbox::login("root"));
    assert_eq!(left.unwrap(), [Mailbox::identified("bob", K2)]);
}

/// A block placed under an identity its blocker has since given up holds
/// once the blocker links it again, whatever the blocked unlinked between.
#[test]
fn a_block_outlasts_an_unlink_made_while_its_blocker_was_unlinked() {
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    const A: [u8; 32] = [2; 32];
    let s = served();
    s.core.account_link("alice", &A, true).unwrap();
    let alice = logged_in(&s, "alice");
    s.core.inbox_block(alice, "bob", true).unwrap();
    s.core.account_unlink(&A, None).unwrap();
    s.core.account_unlink(&K, None).unwrap();
    s.core.account_link("alice", &A, true).unwrap();
    let blocks = |m: &Mailbox| {
        let alice = Mailbox::identified("alice", A);
        s.store.relationships.is_blocked(&alice, m).unwrap()
    };
    assert!(blocks(&Mailbox::login("bob")));
    assert!(blocks(&Mailbox::identified("bob", K)));
}

/// An unlink that cannot read who blocks the key gives nothing up.
#[test]
fn an_unlink_that_cannot_read_the_blocks_of_its_key_is_refused() {
    const K: [u8; 32] = [1; 32];
    let s = served();
    s.core.inbox_block(s.sessions[0].0, "bob", true).unwrap();
    let before = state(&s);
    s.relationships.fail_nth(1);
    assert!(s.core.account_unlink(&K, None).is_err());
    assert!(s.relationships.failed().is_some());
    s.relationships.fail_nth(0);
    assert_eq!(state(&s), before);
    assert!(s.core.account_unlink(&K, None).is_ok());
}

/// A change of an account's link ends its sessions, attached or detached,
/// and no other's; one refused, or whose commit fails, ends none.
#[test]
fn a_change_of_an_accounts_link_ends_its_sessions_and_no_others() {
    use crate::roster::drain;
    const K: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];
    type Change = fn(&Served) -> bool;
    let changes: [(&str, &str, Change); 2] = [
        ("a link", "alice", |s| {
            let linked = s.core.account_link("alice", &K2, true);
            matches!(linked, Ok(LinkOutcome::Linked(_)))
        }),
        ("an unlink", "bob", |s| {
            let unlinked = s.core.account_unlink(&K, None);
            matches!(unlinked, Ok(UnlinkOutcome::Unlinked(_)))
        }),
    ];
    for (what, login, change) in changes {
        let mut s = served();
        let (root, own) = (s.sessions[0].0, logged_in(&s, login));
        s.core
            .roster
            .lock()
            .unwrap()
            .users
            .get_mut(&own)
            .unwrap()
            .can_detach = true;
        assert!(s.core.connection_lost(own, 8), "{what}: detached");
        let relinked = |s: &mut Served| -> Vec<usize> {
            (s.sessions.iter_mut())
                .map(|(_, rx)| {
                    drain(rx)
                        .into_iter()
                        .filter(|e| *e == crate::Event::Relinked)
                        .count()
                })
                .collect()
        };
        s.failing.fail.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(!change(&s), "{what}: its commit failing");
        assert_eq!(relinked(&mut s), [0, 0, 0], "{what}: failed");
        assert!(s.core.roster.lock().unwrap().users.contains_key(&own));

        assert!(change(&s), "{what}");
        let told = ["root", "alice", "bob"].map(|l| usize::from(l == login));
        assert_eq!(relinked(&mut s), told, "{what}");
        assert!(
            matches!(s.core.resume(own, 0), crate::Resume::Gone),
            "{what}"
        );
        let left = s
            .sessions
            .iter()
            .find(|x| x.0 != root && s.core.roster.lock().unwrap().leaving(x.0))
            .unwrap()
            .0;
        assert!(s.core.friend_act(left).is_err(), "{what}: acts no more");
        assert!(!s.core.connection_lost(left, 8), "{what}: nor detaches");
        assert!(s.core.friend_act(logged_in(&s, login)).is_ok(), "{what}");
        assert!(!change(&s), "{what}: made already");
        assert_eq!(relinked(&mut s), [0, 0, 0], "{what}: refused");
    }
}

/// A session that proved the key an unlink gives up is kicked, attached or
/// detached, so that its client does not log in with the key again.
#[test]
fn an_unlink_kicks_the_sessions_that_proved_its_key() {
    use crate::roster::drain;
    let mut s = served();
    let away = logged_in(&s, "bob");
    let serial = {
        let mut r = s.core.roster.lock().unwrap();
        for uid in [s.sessions[2].0, away] {
            let u = r.users.get_mut(&uid).unwrap();
            u.info.transport.identity = Some(tag([1; 32]));
            u.can_detach = true;
        }
        r.users[&away].serial
    };
    assert!(s.core.connection_lost(away, 8));
    s.core.account_unlink(&[1; 32], None).unwrap();
    let told = drain(&mut s.sessions[2].1);
    assert!(told.contains(&crate::Event::Kicked), "{told:?}");
    assert!(!told.contains(&crate::Event::Relinked), "{told:?}");
    let hour = std::time::Duration::from_secs(3600);
    let why = s.core.ended_by(away, serial, hour);
    assert_eq!(why, Some(crate::EndedBy::Kicked));
}

fn tag(fingerprint: [u8; 32]) -> crate::IdentityTag {
    crate::IdentityTag {
        fingerprint,
        device: [9; 32],
        handle: None,
        quiet_until: None,
        signs: false,
        can_sign: false,
        device_expires: u64::MAX,
        device_epoch: 0,
        sealed: None,
        device_cert: None,
    }
}

/// A login that proved a key its account gave up before it attached is
/// refused for good, not told to try again.
#[test]
fn a_login_by_a_key_given_up_as_it_attaches_is_not_made_again() {
    use crate::AttachRefused::{Account, Relinked};
    let s = served();
    let read = s.accounts.stamped("bob");
    s.core.account_unlink(&[1; 32], None).unwrap();
    let attach = |identity: Option<crate::IdentityTag>| {
        let info = crate::roster::test_attach_info("bob", read.account.access);
        let transport = crate::Transport {
            identity,
            ..info.transport.clone()
        };
        let account = Some(Box::new(read.clone()));
        let info = crate::roster::AttachInfo {
            account,
            transport,
            identity: Some([1; 32]),
            ..info
        };
        s.core.attach(info).map(drop).unwrap_err()
    };
    assert_eq!(attach(None), Relinked);
    assert!(matches!(attach(Some(tag([1; 32]))), Account(_)));
}

/// A session not yet announced outlives the link its own proof makes, and
/// no other's: a link of another account leaves it be, one of its own by
/// anyone else ends it, and so does its proof's failing.
#[test]
fn a_link_spares_the_session_proving_it_until_the_proof_fails() {
    const K: [u8; 32] = [2; 32];
    let joining = |s: &Served| {
        let read = s.accounts.stamped("alice");
        let info = crate::roster::test_attach_info("alice", read.account.access);
        let account = Some(Box::new(read));
        (s.core.attach(crate::roster::AttachInfo { account, ..info }))
            .unwrap()
            .0
    };
    let on = |s: &Served, uid| !s.core.roster.lock().unwrap().leaving(uid);
    let link = |s: &Served, by| {
        let linked = s.core.account_link_proving("alice", &K, false, by).unwrap();
        assert!(matches!(linked, LinkOutcome::Linked(_)));
    };

    let s = served();
    let proving = joining(&s);
    assert!(!s.core.device_proved(proving, tag(K)), "a key not linked");
    s.core.account_unlink(&[1; 32], None).unwrap();
    assert!(on(&s, proving), "another account's");
    link(&s, Some(proving));
    assert!(on(&s, proving) && !on(&s, s.sessions[1].0));
    assert!(s.core.device_proved(proving, tag(K)));
    s.core.end_if_relinked(proving);
    s.core.announce(proving);
    assert!(on(&s, proving) && s.core.friend_act(proving).is_ok());

    let s = served();
    let failing = joining(&s);
    link(&s, Some(failing));
    s.core.end_if_relinked(failing);
    assert!(!on(&s, failing), "its proof failed");

    let s = served();
    let (bystander, announced) = (joining(&s), s.sessions[1].0);
    link(&s, Some(announced));
    assert!(!on(&s, bystander), "another's proof");
    assert!(!on(&s, announced), "announced under the login alone");
    assert!(
        s.core.device_proved(announced, tag(K)),
        "proved all the same"
    );
}

/// Mail for a session on its way out waits for the next: handed to it, it
/// would be stamped delivered and read by nobody.
#[test]
fn mail_is_not_handed_to_a_session_on_its_way_out() {
    use crate::MsgOutcome::{Delivered, Queued};
    let s = served();
    let (root, alice) = (logged_in(&s, "root"), logged_in(&s, "alice"));
    s.core.end_session(s.sessions[1].0);
    let send = |uid: Option<crate::Uid>| match uid {
        Some(uid) => s.core.msg(root, uid, "hi".into(), None, None),
        None => s.core.msg_login(root, "alice", "hi".into(), None, None),
    };
    for uid in [None, Some(alice)] {
        assert!(matches!(send(uid), Ok(Delivered(_))), "{uid:?}: before");
    }
    crate::chat::kick_in(&mut s.core.roster.lock().unwrap(), alice).unwrap();
    for uid in [None, Some(alice)] {
        let sent = send(uid);
        assert!(matches!(sent, Ok(Queued { .. })), "{uid:?}: {sent:?}");
    }
    assert_eq!(s.core.flush_inbox(logged_in(&s, "alice")), 2);

    // One with no inbox is not there at all.
    let info = crate::roster::test_attach_info("bob", AccessBits::empty());
    let account = Some(Box::new(s.accounts.stamped("bob")));
    let identity = Some([1; 32]);
    let bob = crate::roster::AttachInfo {
        account,
        identity,
        ..info
    };
    let (bob, _rx) = s.core.attach(bob).unwrap();
    s.core.announce(bob);
    assert!(matches!(send(Some(bob)), Ok(Delivered(None))));
    crate::chat::kick_in(&mut s.core.roster.lock().unwrap(), bob).unwrap();
    assert_eq!(send(Some(bob)).err(), Some(crate::ChatError::NoSuchUser));
}

/// A block or an unblock by login lands on the account as it is linked by
/// then, whatever its link did since it was looked up.
#[test]
fn a_block_by_login_follows_a_link_changed_as_it_is_made() {
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];
    for on in [true, false] {
        for (login, to) in [("alice", Some(K2)), ("bob", None)] {
            let s = served();
            let root = logged_in(&s, "root");
            if !on {
                s.core.inbox_block(root, login, true).unwrap();
            }
            let now_of = Mailbox {
                login: login.into(),
                fingerprint: to,
            };
            let blocks = || {
                let root = Mailbox::login("root");
                (s.store.relationships.is_blocked(&root, &now_of)).unwrap()
            };
            let parked = s.accounts.park.arm("by login");
            let made = std::thread::scope(|t| {
                let blocking = t.spawn(|| s.core.inbox_block(root, login, on));
                parked.arrived();
                match to {
                    Some(key) => drop(s.core.account_link(login, &key, true).unwrap()),
                    None => drop(s.core.account_unlink(&K, None).unwrap()),
                }
                assert_eq!(blocks(), !on, "{login}: not made yet");
                parked.release();
                blocking.join().unwrap()
            });
            assert_eq!(made, Ok(()), "{login} {on}");
            assert_eq!(blocks(), on, "{login}");
        }
    }
}

/// The block an unblock by fingerprint lifts is found under the hold it is
/// lifted in, which a rotation takes to move it to another key.
#[test]
fn an_unblock_by_fingerprint_finds_its_block_under_the_hold() {
    let s = served();
    let root = logged_in(&s, "root");
    s.core.inbox_block(root, "bob", true).unwrap();
    let parked = s.relationships.park.arm("blocked");
    std::thread::scope(|t| {
        let lifting = t.spawn(|| s.core.inbox_unblock_fingerprint(root, &[1; 32]));
        parked.arrived();
        let held = s.core.friend_writes.is_held();
        parked.release();
        assert_eq!(lifting.join().unwrap(), Ok(()));
        assert!(held, "a rotation could move the block found");
    });
    assert!(s.core.inbox_blocked(root).unwrap().is_empty());
}

/// An act on a login whose key moves to another account as it is made lands
/// on the login's account, not on the one the key names by then.
#[test]
fn an_act_by_login_does_not_follow_a_key_moved_to_another_account() {
    use crate::inbox::MessageStore;
    use crate::relationships::RelationshipStore;
    const K: [u8; 32] = [1; 32];
    type On = fn(&Served, crate::Uid) -> bool;
    let acts: [(&str, On); 2] = [
        ("a block", |s, root| {
            s.core.inbox_block(root, "bob", true).is_ok()
        }),
        ("mail", |s, root| {
            (s.core.msg_login(root, "bob", "hi".into(), None, None)).is_ok()
        }),
    ];
    for (what, act) in acts {
        let s = served();
        let root = logged_in(&s, "root");
        let parked = s.accounts.park.arm("by login");
        std::thread::scope(|t| {
            let acting = t.spawn(|| act(&s, root));
            parked.arrived();
            s.core.account_unlink(&K, None).unwrap();
            s.core.account_link("alice", &K, true).unwrap();
            parked.release();
            assert!(acting.join().unwrap(), "{what}");
        });
        let reached = |m: &Mailbox| {
            let blocked = s.store.relationships.is_blocked(&Mailbox::login("root"), m);
            blocked.unwrap() || !s.store.inbox.list(m, None, 10).unwrap().is_empty()
        };
        assert!(reached(&Mailbox::login("bob")), "{what}");
        assert!(!reached(&Mailbox::identified("alice", K)), "{what}: alice");
    }
}
