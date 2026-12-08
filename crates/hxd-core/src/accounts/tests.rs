use std::collections::BTreeMap;
use std::time::UNIX_EPOCH;

use super::*;
use crate::account::resolve::{AccountRow, Role};
use crate::account_store::password::{HopeKey, SealedSecret};
use crate::account_store::{link, MemoryDb, TxPart};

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

/// A server on the store: `root` may do anything to accounts and roles,
/// `alice` holds `mods` and `bob` links key 1, each logged in once, and
/// the store failing its next commit when told to.
struct Served {
    core: crate::Core,
    accounts: Arc<Accounts>,
    store: Arc<MemoryDb>,
    failing: Arc<crate::account_store::failing::Failing>,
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
    let core = crate::Core::new().with_admin(accounts.clone());
    let sessions = ["root", "alice", "bob"].map(|login| {
        let account = accounts.lookup(login).unwrap();
        let (uid, rx) = core
            .attach(crate::roster::AttachInfo {
                identity: account.identity.fingerprint,
                account: Some(Box::new(account.clone())),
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
            let link = || s.accounts.link_identity("alice", &[2; 32], &|| Ok(()));
            s.core.friendships_linking(&[2; 32], link).is_ok()
        }),
        ("unlink", |s| {
            (s.core.friendships_unlinking(&[1; 32], |owe| {
                let owe = || owe().map_err(|e| AuthError::Backend(e.to_string()));
                s.accounts.unlink_identity(&[1; 32], &owe)
            }))
            .is_ok()
        }),
        ("create linked", |s| {
            let none = AccessBits::empty();
            let made = || (s.accounts).find_or_create_linked("x", "X", &[3; 32], none, &|| Ok(()));
            s.core.friendships_linking(&[3; 32], made).is_ok()
        }),
        ("rotate", |s| {
            let _writing = s.core.begin_account_write();
            s.accounts.rotate_link(&[1; 32], &[4; 32]).is_ok()
        }),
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

/// A commit owing a job is answered an error, and changes nothing,
/// until an account act writes jobs.
#[test]
fn a_commit_owing_a_job_is_refused() {
    let (store, a) = accounts(&Hasher::cheap(), Hasher::cheap());
    let before = store.load().unwrap();
    let gone = Mailbox::login("alice");
    let job = crate::outbox::JobSpec::purge(crate::outbox::StoreName::News, &gone);
    let tx = StoreTx {
        expect: Vec::new(),
        parts: vec![TxPart::DeleteAccount("carol".into()), TxPart::Job(job)],
    };
    assert!(a.commit(&tx).is_err());
    assert_eq!(store.load().unwrap(), before);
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
