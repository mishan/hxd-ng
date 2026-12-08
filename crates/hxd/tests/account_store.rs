//! The accounts in the core file (`docs/proposals/account-store.md`
//! §11.1, §8): an install's accounts directory and roles file, written as
//! the file backend writes them, imported at the first start and renamed
//! aside, then every login and lookup that worked on the files answered
//! alike from the store, on both wires; and a start that refuses, one
//! stopped between its commit and its renames, a fresh install, and the
//! sources that turn up after.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use hxd::import::Stop;
use hxd_auth_file::FileAuth;
use hxd_core::access::{bit, AccessBits};
use hxd_core::accounts::Accounts;
use hxd_core::inbox::Mailbox;
use hxd_core::{
    Account, AccountAdmin, AccountDirectory, AccountEdit, AdminError, AuthBackend, AuthError,
    Proof, RoleChange,
};
use hxd_testclient::legacy::{Client, Login};
use hxd_testclient::{ng, Error};
use hxhope::client::Offer;

const CAROL: [u8; 32] = [3; 32];
const DAVE: [u8; 32] = [4; 32];

/// Every account and its password, `""` for none.
const LOGINS: &[(&str, &str)] = &[
    ("alice", "alice-pw"),
    ("carol", "carol-pw"),
    ("dave", ""),
    ("helper", ""),
    ("frank", "frank-pw"),
    ("gina", "gina-pw"),
    ("guest", ""),
    ("kiosk", ""),
    ("empty", ""),
    ("server", "sys"),
    ("rita", "rita-pw"),
];

/// Accounts an operator wrote by hand: one with no password and no link
/// that is not the guest, one whose password is empty, the reserved
/// system login, and one that reserves its name and denies what its
/// role grants, with policy of its own and a bit with no name.
const BY_HAND: &[(&str, &str)] = &[
    ("kiosk", "name = \"Kiosk\"\n[access]\nread_chat = true\n"),
    ("empty", "password = \"\"\n[access]\nsend_chat = true\n"),
    ("server", "password = \"sys\"\n"),
    (
        "rita",
        "password = \"rita-pw\"\nroles = [\"mods\"]\n\
         [access]\ndisconnect_users = false\nraw_bits = [62]\n\
         [extra]\ncan_detach = false\ninbox = true\n\
         [identity]\nreserve_name = true\n",
    ),
];

/// An install as the file backend leaves one: the guest a first run
/// makes, a roles file, accounts with passwords and roles, one linked
/// with its password, one an identity made, and a bot.
fn install(dir: &Path) {
    let accounts = dir.join("accounts");
    FileAuth::bootstrap(&accounts).unwrap();
    std::fs::write(
        dir.join("roles.toml"),
        "[role.mods]\ntitle = \"Mods\"\nposition = 2\naccess = { disconnect_users = true }\n",
    )
    .unwrap();
    let files = FileAuth::new(&accounts)
        .with_roles(dir.join("roles.toml"))
        .unwrap();
    let ok = |_: Option<&Account>, _: &Account| Ok(());
    for (login, password) in LOGINS[..6].iter().filter(|(_, p)| !p.is_empty()) {
        let edit = AccountEdit {
            login: (*login).into(),
            password: Some((*password).into()),
            access: Some(
                AccessBits::empty()
                    .with(bit::SEND_CHAT)
                    .with(bit::READ_CHAT),
            ),
            roles: match *login {
                "alice" => vec![RoleChange::Set(vec!["mods".into()])],
                _ => vec![],
            },
            ..AccountEdit::default()
        };
        files.write_account(&edit, &ok).unwrap();
    }
    files.link_identity("carol", &CAROL, &|| Ok(())).unwrap();
    let made = files.find_or_create_linked("dave", "Dave", &DAVE, AccessBits::empty(), &|| Ok(()));
    assert_eq!(made.unwrap().0.login, "dave");
    let bot = AccountEdit {
        login: "helper".into(),
        bot: Some(true),
        ..AccountEdit::default()
    };
    files.write_account(&bot, &ok).unwrap();
    for (login, text) in BY_HAND {
        std::fs::write(accounts.join(format!("{login}.toml")), text).unwrap();
    }
}

fn files(dir: &Path) -> FileAuth {
    FileAuth::new(dir.join("accounts"))
        .with_roles(dir.join("roles.toml"))
        .unwrap()
        .reserving("server")
}

/// The config of a server on `dir`, with `sections`.
fn config(dir: &Path, sections: &str) -> hxd::Config {
    let d = dir.display();
    let text = format!(
        "[paths]\naccounts = \"{d}/accounts\"\n\
         [roles]\nfile = \"{d}/roles.toml\"\n\
         [hope]\nsecret_key = \"{d}/hope.key\"\n\
         [ng]\nbind = \"127.0.0.1:0\"\n\
         [system]\n\
         {sections}\n"
    );
    let path = dir.join("hxd-ng.toml");
    std::fs::write(&path, text).unwrap();
    let config = hxd::Config::load(&path).unwrap();
    hxd::check_config(&config).unwrap();
    config
}

/// The core file named, and the inbox in it.
fn pinned(dir: &Path) -> hxd::Config {
    let d = dir.display();
    config(
        dir,
        &format!("[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\""),
    )
}

/// What a login answers, its backend's text aside.
fn answer(r: Result<Account, AuthError>) -> Result<Account, AuthError> {
    r.map_err(|e| match e {
        AuthError::Backend(_) => AuthError::Backend(String::new()),
        e => e,
    })
}

/// Every read the file backend answered, the store answers alike.
fn same_answers(files: &FileAuth, store: &Accounts) {
    let mut logins: Vec<String> = LOGINS.iter().map(|(l, _)| l.to_string()).collect();
    logins.extend(["", "nobody", "ALICE"].map(String::from));
    for login in &logins {
        assert_eq!(
            answer(store.lookup(login)),
            answer(files.lookup(login)),
            "{login}"
        );
        let password = LOGINS.iter().find(|(l, _)| l == login).map(|(_, p)| *p);
        for given in ["", "wrong"].into_iter().chain(password) {
            let proof = || Proof::Plain(given.as_bytes());
            let (got, want) = (
                store.authenticate(login, proof()),
                files.authenticate(login, proof()),
            );
            assert_eq!(answer(got), answer(want), "{login} {given:?}");
            let check = |p: &str| p == given;
            let got = store.authenticate(login, Proof::Keyed(&check));
            let want = files.authenticate(login, Proof::Keyed(&check));
            assert_eq!(answer(got), answer(want), "{login} {given:?} keyed");
        }
        assert_eq!(
            store.reserved_by(login).unwrap(),
            files.reserved_by(login).unwrap()
        );
        assert_eq!(
            store.inbox_account(login),
            files.inbox_account(login),
            "{login}"
        );
        assert_eq!(
            store.account_by_login(login).unwrap(),
            files.account_by_login(login).unwrap()
        );
        let who = Mailbox::login(login.clone());
        assert_eq!(
            store.mailbox_access(&who),
            files.mailbox_access(&who),
            "{login}"
        );
        let read = |a: Result<Account, AdminError>| a.map_err(admin);
        assert_eq!(
            read(store.read_account(login)),
            read(files.read_account(login)),
            "{login}"
        );
        let sorted = |k: Result<Vec<String>, AdminError>| {
            k.map(|mut k| {
                k.sort();
                k
            })
            .map_err(admin)
        };
        assert_eq!(
            sorted(store.own_keys(login)),
            sorted(files.own_keys(login)),
            "{login}"
        );
    }
    // HOPE asks of the logins a secret or no password answers for, and
    // the import sealed every password: all of them, but the reserved.
    let mut want = AuthBackend::logins(files).unwrap();
    want.retain(|l| l != "server");
    want.sort();
    assert_eq!(store.logins().unwrap(), want);
    for fp in [CAROL, DAVE, [9; 32]] {
        let (got, want) = (
            store.find_by_fingerprint(&fp),
            files.find_by_fingerprint(&fp),
        );
        assert_eq!(got.unwrap(), want.unwrap(), "{fp:?}");
        assert_eq!(
            store.account_by_key(&fp).unwrap(),
            files.account_by_key(&fp).unwrap()
        );
        let who = Mailbox::identified("anyone", fp);
        assert_eq!(store.mailbox_access(&who), files.mailbox_access(&who));
    }
    let mut want = files.list_accounts().unwrap();
    want.sort_by(|a, b| a.login.cmp(&b.login));
    assert_eq!(store.list_accounts().unwrap(), want);
    assert_eq!(AccountAdmin::roles(store), AccountAdmin::roles(files));
}

/// An administrator's answer, its backend's text aside.
fn admin(e: AdminError) -> AdminError {
    match e {
        AdminError::Backend(_) => AdminError::Backend(String::new()),
        e => e,
    }
}

/// A copy of the sources as the import found them, for the file backend
/// to answer from once they are renamed.
fn keep(dir: &Path) -> tempfile::TempDir {
    let kept = tempfile::tempdir().unwrap();
    std::fs::create_dir(kept.path().join("accounts")).unwrap();
    for e in std::fs::read_dir(dir.join("accounts")).unwrap() {
        let e = e.unwrap().path();
        std::fs::copy(
            &e,
            kept.path().join("accounts").join(e.file_name().unwrap()),
        )
        .unwrap();
    }
    std::fs::copy(dir.join("roles.toml"), kept.path().join("roles.toml")).unwrap();
    kept
}

struct Server {
    legacy: SocketAddr,
    ng: SocketAddr,
}

/// A server built the way `hxd` builds one, its accounts from the store.
async fn serve(config: &hxd::Config) -> Server {
    let ctx = hxd::build_ctx_on_store(config, None, None, None, None).unwrap();
    let ng_ctx = hxd::build_ng_ctx(config, &ctx, None, None, None)
        .unwrap()
        .unwrap();
    let legacy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ngl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Server {
        legacy: legacy.local_addr().unwrap(),
        ng: ngl.local_addr().unwrap(),
    };
    tokio::spawn(hxd_session::serve(legacy, ctx));
    tokio::spawn(hxd_ng_session::serve(ngl, ng_ctx));
    server
}

fn sql(dir: &Path, statement: &str) {
    let c = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    assert_eq!(c.execute(statement, []).unwrap(), 1, "{statement}");
}

/// What a classic login is told when it is refused, plain or by HOPE.
async fn classic_refusal(addr: SocketAddr, login: &str, password: &str, hope: bool) -> String {
    let who = Login::account(login, login, password);
    let mut c = Client::connect(addr).await.unwrap();
    let r = match hope {
        true => c.login_hope(&Offer::new(*b"TEST"), &who).await.map(drop),
        false => c.login(&who).await.map(drop),
    };
    match r {
        Err(Error::Refused { text, .. }) => text,
        r => panic!("{login}: {r:?}"),
    }
}

async fn ng_refusal(addr: SocketAddr, login: &str, password: &str) -> (String, String) {
    match ng::Client::account(addr, login, password, login).await {
        Err(Error::Refused { code, text }) => (code, text),
        r => panic!("{login}: {:?}", r.map(|(_, hello)| hello)),
    }
}

/// An install upgraded: every account, role and link imported in one
/// commit and the sources renamed aside; every read answered as the files
/// answered it; a restart serving the same without importing again; and
/// on both wires every account logging in as before, by HOPE too, and
/// every refusal (no such account, a wrong password, a hash this build
/// does not verify, a secret that does not open) told alike.
#[tokio::test]
async fn an_upgraded_install_logs_in_and_looks_up_as_it_did() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let kept = keep(dir);
    let config = pinned(dir);
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert!(!dir.join("accounts").exists() && !dir.join("roles.toml").exists());
    assert!(dir.join("accounts.imported").join("alice.toml").exists());
    assert!(dir.join("roles.toml.imported").exists());
    same_answers(&files(kept.path()), &store);
    drop(store);
    let again = hxd::start_accounts(&config, Stop::Never).unwrap();
    same_answers(&files(kept.path()), &again);
    drop(again);

    sql(dir, "UPDATE account SET password_hash = '$argon2i$v=19$m=16,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo' WHERE login = 'frank'");
    sql(
        dir,
        "UPDATE hope_secret SET sealed = zeroblob(40) WHERE login = 'gina'",
    );
    let server = serve(&config).await;
    for (login, password) in [
        ("alice", "alice-pw"),
        ("carol", "carol-pw"),
        ("gina", "gina-pw"),
    ] {
        Client::login_at(server.legacy, &Login::account(login, login, password))
            .await
            .unwrap();
        ng::Client::account(server.ng, login, password, login)
            .await
            .unwrap();
    }
    Client::login_at(server.legacy, &Login::guest("visitor"))
        .await
        .unwrap();
    let mut kiosk = Client::connect(server.legacy).await.unwrap();
    (kiosk.login_hope(&Offer::new(*b"TEST"), &Login::account("kiosk", "kiosk", "")))
        .await
        .unwrap();
    let mut c = Client::connect(server.legacy).await.unwrap();
    c.login_hope(
        &Offer::new(*b"TEST"),
        &Login::account("alice", "alice", "alice-pw"),
    )
    .await
    .unwrap();

    let wrong = classic_refusal(server.legacy, "alice", "wrong", false).await;
    for (login, password) in [
        ("nobody", "x"),
        ("frank", "frank-pw"),
        ("dave", "x"),
        ("helper", "x"),
    ] {
        let refusal = classic_refusal(server.legacy, login, password, false).await;
        assert_eq!(refusal, wrong, "{login}");
    }
    for (login, password) in [("alice", "wrong"), ("nobody", "x"), ("gina", "gina-pw")] {
        let refusal = classic_refusal(server.legacy, login, password, true).await;
        assert_eq!(refusal, wrong, "{login} by HOPE");
    }
    let wrong = ng_refusal(server.ng, "alice", "wrong").await;
    for (login, password) in [("nobody", "x"), ("frank", "frank-pw"), ("dave", "x")] {
        assert_eq!(
            ng_refusal(server.ng, login, password).await,
            wrong,
            "{login}"
        );
    }
}

/// An import that would change who can log in starts nothing, writes
/// nothing and renames nothing; fixed, the next start imports.
#[test]
fn a_refused_import_starts_nothing_and_renames_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let broken = dir.join("accounts").join("erin.toml");
    std::fs::write(&broken, "password = [\"not a string\"]\n").unwrap();
    let config = pinned(dir);
    let refused = hxd::start_accounts(&config, Stop::Never).unwrap_err();
    assert!(refused.contains("erin.toml"), "{refused}");
    assert!(hxd::build_ctx_on_store(&config, None, None, None, None).is_err());
    assert!(dir.join("accounts").join("alice.toml").exists());
    assert!(!dir.join("accounts.imported").exists() && !dir.join("roles.toml.imported").exists());
    std::fs::remove_file(&broken).unwrap();
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert!(store.lookup("alice").is_ok());
    assert!(dir.join("accounts.imported").exists());
}

/// A start stopped once its import committed, before it renamed the
/// sources, is finished by the next: the renames made, nothing imported
/// twice. A source changed meanwhile is not the one imported, and stays.
#[test]
fn a_start_stopped_before_its_renames_is_finished_without_importing_again() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    hxd::start_accounts(&config, Stop::BeforeRenames).unwrap_err();
    assert!(dir.join("accounts").exists() && dir.join("roles.toml").exists());
    std::fs::write(dir.join("roles.toml"), "[role.late]\ntitle = \"Late\"\n").unwrap();
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert!(store
        .lookup("alice")
        .unwrap()
        .roles
        .contains(&"mods".to_string()));
    assert!(dir.join("accounts.imported").exists() && !dir.join("accounts").exists());
    assert!(dir.join("roles.toml").exists() && !dir.join("roles.toml.imported").exists());
    assert!(AccountAdmin::roles(&*store)
        .iter()
        .all(|r| r.name != "late"));
    drop(store);
    // A directory written after the import is no source either.
    std::fs::create_dir(dir.join("accounts")).unwrap();
    std::fs::write(dir.join("accounts").join("zed.toml"), "password = \"z\"\n").unwrap();
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert!(store.lookup("zed").is_err());
    assert!(dir.join("accounts").join("zed.toml").exists());
}

/// A new install makes the guest, once: a restart keeps it and makes no
/// other, and imports nothing that turns up.
#[test]
fn a_new_install_makes_the_guest_once() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = pinned(dir);
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert!(store.authenticate("", Proof::Plain(b"")).is_ok());
    assert_eq!(store.list_accounts().unwrap().len(), 1);
    assert!(!dir.join("accounts").exists() && !dir.join("accounts.imported").exists());
    drop(store);
    std::fs::create_dir(dir.join("accounts")).unwrap();
    std::fs::write(
        dir.join("accounts").join("alice.toml"),
        "password = \"a\"\n",
    )
    .unwrap();
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    assert_eq!(store.list_accounts().unwrap().len(), 1);
    assert!(store.lookup("alice").is_err());
}

/// The accounts are served from the core file only where the config
/// names it: refused otherwise, naming the line to add, before anything
/// is imported or renamed, so an older build still finds its accounts;
/// and a core with nothing in it beside accounts imported into another
/// is refused too.
#[test]
fn the_core_file_holding_the_accounts_is_named_in_the_config() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let unpinned = config(dir, &format!("[inbox]\ndb = \"{}/core.db\"", dir.display()));
    let refused = hxd::start_accounts(&unpinned, Stop::Never).unwrap_err();
    assert!(refused.contains("[store]\npath = "), "{refused}");
    assert!(dir.join("accounts").join("alice.toml").exists());
    assert!(!dir.join("accounts.imported").exists() && !dir.join("roles.toml.imported").exists());
    assert!(files(dir).lookup("alice").is_ok());
    hxd::start_accounts(&pinned(dir), Stop::Never).unwrap();
    assert!(dir.join("accounts.imported").exists());
    let elsewhere = config(
        dir,
        &format!("[store]\npath = \"{}/other.db\"", dir.display()),
    );
    let refused = hxd::start_accounts(&elsewhere, Stop::Never).unwrap_err();
    assert!(refused.contains("accounts.imported"), "{refused}");
}

/// The identity a password-less account was made for still reaches it
/// alone: no password, the empty one included, logs in to it.
#[test]
fn an_identity_made_account_is_still_its_identity_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let store: Arc<Accounts> = hxd::start_accounts(&pinned(dir), Stop::Never).unwrap();
    assert_eq!(
        store.find_by_fingerprint(&DAVE).unwrap().unwrap().login,
        "dave"
    );
    for given in ["", "x"] {
        let r = store.authenticate("dave", Proof::Plain(given.as_bytes()));
        assert_eq!(r.unwrap_err(), AuthError::BadProof);
    }
}

/// While HOPE is on, a first start whose HOPE key is not usable imports
/// nothing, since every password would lose its HOPE login; the key
/// made private, the next start imports.
#[cfg(unix)]
#[test]
fn an_import_waits_for_a_usable_hope_key() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let key = dir.join("hope.key");
    std::fs::write(&key, "ab".repeat(32)).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let config = pinned(dir);
    let refused = hxd::start_accounts(&config, Stop::Never).unwrap_err();
    assert!(refused.contains("hope.key"), "{refused}");
    assert!(dir.join("accounts").join("alice.toml").exists());
    assert!(!dir.join("accounts.imported").exists());
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = hxd::start_accounts(&config, Stop::Never).unwrap();
    let check = |p: &str| p == "alice-pw";
    assert!(store.authenticate("alice", Proof::Keyed(&check)).is_ok());
}

/// On the store the separate stores' jobs have writers: a job in the
/// core that no install queued, written here by hand, is queued by the
/// owed tick and applied to its store, which takes what it names and
/// moves its marker, and the job is recorded done.
#[test]
fn the_owed_tick_applies_a_job_no_install_queued() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let d = dir.display();
    let config = config(
        dir,
        &format!(
            "[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\"\n\
             [news]\ndb = \"{d}/news.db\""
        ),
    );
    let ctx = hxd::build_ctx_on_store(&config, None, None, None, None).unwrap();
    let news = rusqlite::Connection::open(dir.join("news.db")).unwrap();
    let subs = || -> i64 {
        news.query_row(
            "SELECT COUNT(*) FROM news_sub WHERE owner = 'carol'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    news.execute(
        "INSERT INTO news_sub (owner, scope, target, at) VALUES ('carol', 0, 1, 0)",
        [],
    )
    .unwrap();
    sql(
        dir,
        "INSERT INTO owed_job (store, kind, login, created_at) VALUES ('news', 0, 'carol', 0)",
    );
    let done = || -> bool {
        let c = rusqlite::Connection::open(dir.join("core.db")).unwrap();
        c.query_row(
            "SELECT done_at IS NOT NULL FROM owed_job WHERE login = 'carol'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    };
    assert_eq!(subs(), 1);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !done() {
        assert!(std::time::Instant::now() < until, "never applied");
        ctx.core.owed_tick();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(subs(), 0);
}

/// An account act holds the account and friendship locks across its
/// commit, so on the store it waits seconds for another writer on the
/// core file, not the minutes a shared connection would: past them it is
/// refused as busy, and changes nothing.
#[test]
fn an_account_write_behind_another_writer_is_refused_at_its_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let store = hxd::start_accounts(&pinned(dir), Stop::Never).unwrap();
    let writer = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (done, answer) = std::sync::mpsc::channel();
    let accounts = store.clone();
    std::thread::spawn(move || {
        let _ = done.send(accounts.write_pronouns("alice", Some("she/her")));
    });
    let answer = (answer.recv_timeout(std::time::Duration::from_secs(30)))
        .expect("the write waited past its deadline");
    assert!(
        matches!(&answer, Err(AdminError::Backend(e)) if e.contains("busy")),
        "{answer:?}"
    );
    writer.execute_batch("ROLLBACK").unwrap();
    assert_eq!(store.read_account("alice").unwrap().pronouns, None);
}

/// On the store a delete over the wire ends its account's session and is
/// one commit with its jobs, which the writers apply: once they are done
/// nothing of the account is left in a separate store, and its login may
/// be made again.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_on_the_store_ends_its_session_and_purges_its_stores() {
    use hxd_testclient::legacy::xor;
    use hxproto::messages::tag;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    std::fs::write(
        dir.join("accounts/boss.toml"),
        "password = \"pw\"\n[access]\ncreate_users = true\ndelete_users = true\n\
         read_chat = true\nsend_chat = true\n",
    )
    .unwrap();
    let d = dir.display();
    let config = config(
        dir,
        &format!(
            "[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\"\n\
             [news]\ndb = \"{d}/news.db\""
        ),
    );
    let ctx = hxd::build_ctx_on_store(&config, None, None, None, None).unwrap();
    let core = ctx.core.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(hxd_session::serve(listener, ctx));
    let news = rusqlite::Connection::open(dir.join("news.db")).unwrap();
    news.execute(
        "INSERT INTO news_sub (owner, scope, target, at) VALUES ('gina', 0, 1, 0)",
        [],
    )
    .unwrap();
    let login = |l: &'static str, p: &'static str| async move {
        Client::login_at(addr, &Login::account(l, l, p)).await
    };
    let mut boss = login("boss", "pw").await.unwrap();
    let mut gina = login("gina", "gina-pw").await.unwrap();
    let gina_login = [(tag::LOGIN, xor(b"gina"))];
    boss.call(0x015f, &gina_login).await.unwrap();
    let closed = loop {
        if let Err(e) = gina.recv().await {
            break e;
        }
    };
    assert!(matches!(closed, Error::Closed), "{closed:?}");
    let owed = || -> i64 {
        let c = rusqlite::Connection::open(dir.join("core.db")).unwrap();
        let q = "SELECT COUNT(*) FROM owed_job WHERE login = 'gina' AND done_at IS NULL";
        c.query_row(q, [], |r| r.get(0)).unwrap()
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while owed() > 0 {
        assert!(std::time::Instant::now() < until, "never applied");
        let core = core.clone();
        tokio::task::spawn_blocking(move || core.owed_tick())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let subs: i64 = news
        .query_row(
            "SELECT COUNT(*) FROM news_sub WHERE owner = 'gina'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(subs, 0);
    let create = [
        (tag::LOGIN, xor(b"gina")),
        (tag::PASSWORD, xor(b"new-pw")),
        (tag::NAME, b"Gina".to_vec()),
        (tag::ACCESS, AccessBits::empty().to_wire().to_vec()),
    ];
    boss.call(0x015e, &create).await.unwrap();
    login("gina", "new-pw").await.unwrap();
}

/// What the operator's commands that read the accounts answer: the roles
/// and who holds them, and which roles a room's gate may name.
fn operator_reads(config: &hxd::Config) -> Vec<String> {
    let mut said = vec![
        format!("{:?}", hxd::roles::list(config)),
        format!("{:?}", hxd::accounts::list(config)),
        format!("{:?}", hxd::accounts::show(config, "alice")),
        format!("{:?}", hxd::accounts::set_roles(config, "alice", &[])),
    ];
    for name in ["mods", "everyone", "ghost"] {
        said.push(format!("{:?}", hxd::roles::show(config, name)));
    }
    for gate in ["@mods", "@ghost"] {
        let args = ["edit", "nope", "--read", gate].map(String::from);
        said.push(format!("{:?}", hxd::rooms::command(config, &args)));
    }
    said
}

/// Every row of the core file.
fn rows(dir: &Path) -> Vec<String> {
    use rusqlite::{types::Value, OpenFlags};
    let c = rusqlite::Connection::open_with_flags(
        dir.join("core.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let tables: Vec<String> = c
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = Vec::new();
    for t in tables {
        let mut q = c.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
        let n = q.column_count();
        let mut found = q.query([]).unwrap();
        while let Some(r) = found.next().unwrap() {
            let row: Vec<Value> = (0..n).map(|i| r.get(i).unwrap()).collect();
            out.push(format!("{t} {row:?}"));
        }
    }
    out.sort();
    out
}

/// The core file and its sidecars, each with a hash of its bytes and
/// when it was last written, but the shared-memory index's, which every
/// reader of the log writes.
fn core_files(dir: &Path) -> Vec<(String, u64, std::time::SystemTime)> {
    use std::hash::{Hash, Hasher};
    let mut found: Vec<_> = (std::fs::read_dir(dir).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains("core.db"))
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with("-shm") {
                return (name, 0, std::time::UNIX_EPOCH);
            }
            let modified = p.metadata().unwrap().modified().unwrap();
            let mut hash = std::collections::hash_map::DefaultHasher::new();
            std::fs::read(&p).unwrap().hash(&mut hash);
            (name, hash.finish(), modified)
        })
        .collect();
    found.sort();
    found
}

/// The operator's commands that read the accounts read them where the
/// server does (§12): the files until a start has imported them, the
/// core file from then on, after a start stopped before its renames too,
/// and never a file that turns up where the sources were. Each answers
/// after the import as it did before, and writes nothing.
#[test]
fn the_operators_readers_follow_the_accounts_into_the_core_file() {
    for stop in [Stop::Never, Stop::BeforeRenames] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        install(dir);
        let mut config = pinned(dir);
        config.rooms.file = dir.join("rooms.toml");
        let before = operator_reads(&config);
        let started = hxd::start_accounts(&config, stop);
        assert_eq!(started.is_ok(), stop == Stop::Never);
        drop(started);
        std::fs::create_dir_all(dir.join("accounts")).unwrap();
        std::fs::write(dir.join("accounts/alice.toml"), "password = \"x\"\n").unwrap();
        std::fs::write(dir.join("roles.toml"), "[role.ghost]\n").unwrap();
        let (held, files) = (rows(dir), core_files(dir));
        assert_eq!(operator_reads(&config), before, "{stop:?}");
        assert_eq!(rows(dir), held, "{stop:?}: a reader wrote");
        assert_eq!(core_files(dir), files, "{stop:?}: a reader wrote");
    }
}

/// Beside a server serving the core file, with the accounts directory
/// renamed aside: `hxd friends retire` finds the accounts, and `hxd inbox
/// purge` a linked account's mail by its key.
#[tokio::test]
async fn the_readers_run_beside_a_server_on_the_core_file() {
    use hxd_core::inbox::{MessageKind, MessageStore, NewMessage};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let d = dir.display();
    let config = config(
        dir,
        &format!(
            "[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\"\n\
             [messaging]\nenabled = true"
        ),
    );
    let _server = serve(&config).await;
    assert!(!dir.join("accounts").exists());
    assert_eq!(hxd::friends_retire(&config, 1, true), Ok(Vec::new()));
    let store = hxd_store_sqlite::SqliteStore::open(
        dir.join("core.db"),
        hxd_store_sqlite::Synchronous::Normal,
    )
    .unwrap();
    let message = NewMessage {
        recipient: Mailbox::identified("carol", CAROL),
        sender: Some(Mailbox::login("alice")),
        sender_proved: None,
        sender_nick: "alice".into(),
        body: "while you were out".into(),
        sent_at: std::time::SystemTime::now(),
        guid: None,
        kind: MessageKind::Message,
        media: None,
        signed: None,
        friendship: None,
        sender_address: None,
        re: None,
        emoji: None,
    };
    store.push(&message, usize::MAX).unwrap();
    assert_eq!(hxd::inbox_purge(&config, "carol", None, true), Ok(1));
}

/// Once the accounts are in the core file, the commands that would write
/// the files are refused before they write anything, until they reach
/// the server's admin socket: nothing reads the files any more.
#[test]
fn the_file_writes_are_refused_once_imported() {
    use hxd::accounts::{self, Password};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    drop(hxd::start_accounts(&config, Stop::Never).unwrap());
    let on = ["send_chat=on".to_string()];
    let refusals = [
        accounts::add(&config, "zed", None, None, None, &Password::None, false),
        accounts::set_bot(&config, "alice", true, &Password::None),
        accounts::passwd(&config, "alice", &Password::None),
        accounts::set_access(&config, "alice", &on),
        accounts::set_roles(&config, "alice", &["+mods".to_string()]),
        accounts::remove(&config, "alice"),
        hxd::roles::add(&config, "crew", None, None, None, None),
        hxd::roles::set_access(&config, "mods", &on),
        hxd::roles::set_extra(&config, "mods", &["can_detach=on".to_string()]),
        hxd::roles::remove(&config, "mods"),
    ];
    for (n, r) in refusals.into_iter().enumerate() {
        let e = r.expect_err(&n.to_string());
        assert!(e.contains("admin socket"), "{n}: {e}");
    }
    assert!(!dir.join("accounts").exists() && !dir.join("roles.toml").exists());
}
