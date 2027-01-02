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
use hxd_core::access::AccessBits;
use hxd_core::accounts::Accounts;
use hxd_core::inbox::Mailbox;
use hxd_core::{
    Account, AccountAdmin, AccountDirectory, AdminError, AuthBackend, AuthError, Proof,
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
/// system login, and one that reserves its name, links only by the
/// operator, and denies what its role grants, with policy of its own and
/// a bit with no name.
const BY_HAND: &[(&str, &str)] = &[
    ("kiosk", "name = \"Kiosk\"\n[access]\nread_chat = true\n"),
    ("empty", "password = \"\"\n[access]\nsend_chat = true\n"),
    ("server", "password = \"sys\"\n"),
    (
        "rita",
        "password = \"rita-pw\"\nroles = [\"mods\"]\n\
         [access]\ndisconnect_users = false\nraw_bits = [62]\n\
         [extra]\ncan_detach = false\ninbox = true\n\
         [identity]\nreserve_name = true\nallow_self_link = false\n",
    ),
];

/// An install as the file backend left one: the guest a first run makes,
/// a roles file, accounts with passwords and roles, one linked with its
/// password, one an identity made, and a bot.
fn install(dir: &Path) {
    let accounts = dir.join("accounts");
    FileAuth::bootstrap(&accounts).unwrap();
    std::fs::write(
        dir.join("roles.toml"),
        "[role.mods]\ntitle = \"Mods\"\nposition = 2\naccess = { disconnect_users = true }\n",
    )
    .unwrap();
    let write = |login: &str, text: &str| {
        std::fs::write(accounts.join(format!("{login}.toml")), text).unwrap();
    };
    let linked = |key| {
        let key = hl_identity::Fingerprint(key);
        format!("[identity]\nfingerprint = \"{key}\"\n")
    };
    for (login, password) in LOGINS[..6].iter().filter(|(_, p)| !p.is_empty()) {
        let more = match *login {
            "alice" => "roles = [\"mods\"]\n",
            _ => "",
        };
        let link = match *login {
            "carol" => linked(CAROL),
            _ => String::new(),
        };
        write(
            login,
            &format!(
                "password = \"{password}\"\n{more}[access]\nread_chat = true\nsend_chat = true\n{link}"
            ),
        );
    }
    write(
        "dave",
        &format!("name = \"Dave\"\n[access]\n{}", linked(DAVE)),
    );
    write("helper", "bot = true\n");
    for (login, text) in BY_HAND {
        write(login, text);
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
    let ctx = hxd::build_ctx(config, None, None, None, None).unwrap();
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
    assert!(hxd::build_ctx(&config, None, None, None, None).is_err());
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

/// A new install makes the guest, once, or with `[store] guest = false`
/// none: a restart keeps what it made and makes no other, and imports
/// nothing that turns up.
#[test]
fn a_new_install_makes_the_guest_once() {
    for guest in [None, Some(false)] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let mut config = pinned(dir);
        config.store.guest = guest;
        let made = usize::from(guest.is_none());
        let store = hxd::start_accounts(&config, Stop::Never).unwrap();
        assert_eq!(store.authenticate("", Proof::Plain(b"")).is_ok(), made == 1);
        assert_eq!(store.list_accounts().unwrap().len(), made, "{guest:?}");
        assert!(!dir.join("accounts").exists() && !dir.join("accounts.imported").exists());
        drop(store);
        std::fs::create_dir(dir.join("accounts")).unwrap();
        std::fs::write(
            dir.join("accounts").join("alice.toml"),
            "password = \"a\"\n",
        )
        .unwrap();
        let store = hxd::start_accounts(&config, Stop::Never).unwrap();
        assert_eq!(store.list_accounts().unwrap().len(), made, "{guest:?}");
        assert!(store.lookup("alice").is_err());
    }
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

/// An install that leaves the accounts' view behind their store stops
/// the server (§5.3): `view_stale`, which `hxd` exits on, is done, and a
/// login is refused as busy meanwhile.
#[tokio::test]
async fn a_view_left_behind_its_store_stops_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let alice = || ctx.auth.authenticate("alice", Proof::Plain(b"alice-pw"));
    alice().unwrap();
    let stopping = hxd::view_stale(&ctx.core);
    tokio::pin!(stopping);
    tokio::select! {
        biased;
        () = &mut stopping => panic!("stopped with the view whole"),
        () = std::future::ready(()) => {}
    }
    // An install abandoned after its commit.
    let core = hxd_store_sqlite::SqliteStore::open(
        dir.join("core.db"),
        hxd_store_sqlite::Synchronous::Normal,
    )
    .unwrap();
    let outbox = ctx.core.job_outbox().unwrap();
    drop((outbox.commit(&core, &Default::default())).unwrap());
    tokio::time::timeout(std::time::Duration::from_secs(10), stopping)
        .await
        .expect("the server goes on with its view behind its store");
    let refused = alice().unwrap_err();
    assert!(refused.to_string().contains("busy"), "{refused}");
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
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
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
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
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

/// A command against a core no start has latched never imports (§11.1,
/// D10): on a new install with nothing to import it is refused, making
/// nothing, unless `--init` (`admin::init`) first makes the core as a
/// first start would, with the guest or without it as `[store] guest`
/// says, for it to make its change in; with a source to import, or on a core it
/// did not make, it answers that the import is due, and where a first
/// start would be refused it is refused before anything is made, so it
/// changes nothing and an existing core is never latched as fresh.
#[test]
fn a_command_on_an_unlatched_core_makes_a_new_one_or_leaves_the_import_to_a_start() {
    let add = || hxd::admin::Op::AccountAdd {
        login: "op".into(),
        name: None,
        like: None,
        access: None,
        password: None,
        bot: false,
    };
    let all = |dir: &Path| {
        let mut found: Vec<_> = (std::fs::read_dir(dir).unwrap())
            .map(|e| e.unwrap().path())
            // The lock, and the sidecars a read-only look at a WAL file
            // makes, holding nothing.
            .filter(|p| {
                let name = p.to_string_lossy();
                let empty = p.metadata().is_ok_and(|m| m.len() == 0);
                !(name.ends_with(".lock")
                    || name.ends_with("-shm")
                    || name.ends_with("-wal") && empty)
            })
            .map(|p| {
                use std::hash::{Hash, Hasher};
                let mut hash = std::collections::hash_map::DefaultHasher::new();
                if p.is_file() {
                    std::fs::read(&p).unwrap().hash(&mut hash);
                }
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    hash.finish(),
                )
            })
            .collect();
        found.sort();
        found
    };
    // (case, [store] guest, the logins made)
    let made: &[(&str, Option<bool>, &[&str])] = &[
        ("new", None, &["guest", "op"]),
        ("new without a guest", Some(false), &["op"]),
    ];
    for (case, guest, logins) in made {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let d = dir.display();
        let mut config = pinned(dir);
        config.store.guest = *guest;
        let before = all(dir);
        let refused = hxd::admin::request(&config, add()).unwrap_err();
        assert!(
            refused.contains(&format!("no core file at {d}/core.db")) && refused.contains("--init"),
            "{case}: {refused}"
        );
        assert_eq!(all(dir), before, "{case}: made something");
        hxd::admin::init(&config).unwrap_or_else(|e| panic!("{case}: {e}"));
        hxd::admin::request(&config, add()).unwrap_or_else(|e| panic!("{case}: {e}"));
        let store = hxd::start_accounts(&config, Stop::Never).unwrap();
        let mut listed: Vec<_> = (store.list_accounts().unwrap().into_iter())
            .map(|a| a.login)
            .collect();
        listed.sort();
        assert_eq!(listed, *logins, "{case}");
    }
    // Every way a command on an unlatched core is refused, each before it
    // makes or changes anything: (case, what is there, the refusal).
    let due = hxd::admin::IMPORT_DUE_TEXT;
    let unnamed = "must be named";
    let elsewhere = "imported into another";
    for (case, there, refusal) in [
        ("an accounts directory", &["accounts"][..], due),
        ("a roles file", &["roles"], due),
        ("a successors file", &["successors"], due),
        ("a core it did not make", &["core"], due),
        ("no [store] path", &["unnamed"], unnamed),
        (
            "no [store] path, a source",
            &["unnamed", "accounts"],
            unnamed,
        ),
        ("accounts imported elsewhere", &["aside"], elsewhere),
        (
            "imported elsewhere, a source",
            &["aside", "accounts"],
            elsewhere,
        ),
        (
            "successors imported elsewhere",
            &["successors.imported"],
            elsewhere,
        ),
        ("a store from before", &["history"], "before this build"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let d = dir.display();
        let has = |what| there.contains(&what);
        let sections = match (has("unnamed"), has("history")) {
            (true, _) => String::new(),
            (false, true) => {
                format!("[store]\npath = \"{d}/core.db\"\n[history]\ndb = \"{d}/history.db\"")
            }
            (false, false) => {
                format!("[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\"")
            }
        };
        let config = match has("successors") || has("successors.imported") {
            true => successors_config(dir),
            false => config(dir, &sections),
        };
        let sqlite = |name: &str| {
            let at = dir.join(name);
            drop(
                hxd_store_sqlite::SqliteStore::open(at, hxd_store_sqlite::Synchronous::Normal)
                    .unwrap(),
            )
        };
        if has("accounts") {
            install(dir);
        }
        if has("roles") {
            std::fs::write(dir.join("roles.toml"), "").unwrap();
        }
        if has("successors") {
            std::fs::write(dir.join("successors"), "").unwrap();
        }
        if has("successors.imported") {
            std::fs::write(dir.join("successors.imported"), "").unwrap();
        }
        if has("core") {
            sqlite("core.db");
        }
        if has("history") {
            sqlite("history.db");
        }
        if has("aside") {
            std::fs::create_dir(dir.join("accounts.imported")).unwrap();
        }
        let before = all(dir);
        let refused = hxd::admin::request(&config, add()).unwrap_err();
        assert!(refused.contains(refusal), "{case}: {refused}");
        assert_eq!(all(dir), before, "{case}: changed");
    }

    // A command's start imports nothing, whatever turns up once the
    // checks are made: the start itself answers that the import is due.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = pinned(dir);
    install(dir);
    let refused = hxd::start_accounts(&config, Stop::BeforeImport).unwrap_err();
    assert!(refused.starts_with(due), "{refused}");
    assert!(dir.join("accounts").exists() && !dir.join("accounts.imported").exists());
}

/// A command that finds another making the core, holding its lock,
/// waits for it as for a server starting, and goes on once it has made
/// it and lets go.
#[test]
fn a_command_waits_for_a_core_being_made() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = pinned(dir);
    let making = hxd::store::lock(&dir.join("core.db")).unwrap().unwrap();
    let op = hxd::admin::Op::AccountAdd {
        login: "op".into(),
        name: None,
        like: None,
        access: None,
        password: None,
        bot: false,
    };
    let asking = std::thread::spawn(move || hxd::admin::request(&config, op));
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        !asking.is_finished(),
        "gave up while the core was being made"
    );
    drop(hxd::start_accounts(&pinned(dir), Stop::BeforeImport).unwrap());
    drop(making);
    asking.join().unwrap().unwrap();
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

/// A server on the core file as `hxd` runs one: holding the file's lock,
/// with its admin socket where it could make one.
struct Holding {
    server: Server,
    socket: hxd::admin::AdminSocket,
}

async fn hold_and_serve(dir: &Path, config: &hxd::Config) -> Holding {
    let lock = hxd::store::hold(&dir.join("core.db")).unwrap();
    let ctx = hxd::build_ctx(config, None, None, None, None).unwrap();
    let ng_ctx = hxd::build_ng_ctx(config, &ctx, None, None, None)
        .unwrap()
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = listener.local_addr().unwrap();
    let again = hxd::Config::load(&dir.join("hxd-ng.toml")).unwrap();
    let socket = hxd::admin::listen(Arc::new(again), ctx.core.clone(), lock);
    tokio::spawn(hxd_ng_session::serve(listener, ng_ctx));
    Holding {
        server: Server { legacy: ng, ng },
        socket,
    }
}

/// An install imported into its core file, its config naming the admin
/// socket `admin`, if given, and a password file.
fn imported(dir: &Path, admin: Option<&str>) -> hxd::Config {
    install(dir);
    let d = dir.display();
    let socket = admin.map_or(String::new(), |a| format!("admin_socket = {a:?}\n"));
    let config = config(
        dir,
        &format!("[store]\npath = \"{d}/core.db\"\n{socket}[inbox]\ndb = \"{d}/core.db\""),
    );
    drop(hxd::start_accounts(&config, Stop::Never).unwrap());
    std::fs::write(dir.join("pw"), "new-pw\n").unwrap();
    config
}

/// Identity key `n`'s fingerprint, as an operator copies one.
fn key(n: u8) -> String {
    hl_identity::Fingerprint([n; 32]).to_string()
}

/// One of the operator's commands, as the command line runs it.
type Write = dyn Fn(&hxd::Config) -> Result<String, String> + Send;

/// The operator's writes, each with whether it is made: as many refused
/// as made, so the refusals are held to changing nothing.
fn operator_writes(dir: &Path) -> Vec<(bool, Box<Write>)> {
    use hxd::accounts::{self as a, Password};
    use hxd::roles as r;
    let pw = dir.join("pw");
    let file = move || Password::File(pw.clone());
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let imports = dir.join("imports");
    std::fs::create_dir_all(&imports).unwrap();
    for (name, text) in [
        ("ivy.toml", "name = \"Ivy\"\npassword = \"ivy-pw\"\nroles = [\"mods\"]\n[access]\nsend_chat = true\n".to_string()),
        ("jo.toml", format!("[identity]\nfingerprint = \"{}\"\n", key(9))),
        ("kit.toml", format!("password = \"kit-pw\"\n[identity]\nfingerprint = \"{}\"\n", key(7))),
        ("bad.toml", "name = \"Bad\"\npassword = 4242424242\n".to_string()),
        ("server.toml", "password = \"x\"\n".to_string()),
        ("nope.txt", "password = \"x\"\n".to_string()),
        ("guest.toml", format!("[identity]\nfingerprint = \"{}\"\n", key(10))),
        // Past a socket request, so neither path may take it.
        ("big.toml", format!("# {}\npassword = \"big-pw\"\n", "x".repeat(70_000))),
    ] {
        std::fs::write(imports.join(name), text).unwrap();
    }
    let import = move |name: &str, if_absent| {
        let path = imports.join(name);
        Box::new(move |c: &hxd::Config| a::import(c, &path, if_absent)) as Box<Write>
    };
    vec![
        (
            false,
            Box::new(|c| a::add(c, "alice", None, None, None, &Password::None, false)),
        ),
        (
            true,
            Box::new({
                let file = file.clone();
                move |c| {
                    a::add(
                        c,
                        "zed",
                        Some("Zed".into()),
                        None,
                        Some("send_chat,read_chat"),
                        &file(),
                        false,
                    )
                }
            }),
        ),
        (
            false,
            Box::new({
                let file = file.clone();
                move |c| a::passwd(c, "nobody", &file())
            }),
        ),
        (
            true,
            Box::new({
                let file = file.clone();
                move |c| a::passwd(c, "zed", &file())
            }),
        ),
        (
            true,
            Box::new(move |c| a::set_access(c, "alice", &s(&["send_chat=off"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_access(c, "alice", &s(&["read_chat=off", "bogus=on"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_roles(c, "alice", &s(&["+ghost"]))),
        ),
        (
            true,
            Box::new(move |c| a::set_roles(c, "zed", &s(&["+mods"]))),
        ),
        (
            true,
            Box::new(move |c| a::set_roles(c, "zed", &s(&["-crew", "-crew"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_access(c, "helper", &s(&["messaging=on"]))),
        ),
        (
            true,
            Box::new({
                let file = file.clone();
                move |c| a::set_bot(c, "helper", false, &file())
            }),
        ),
        (
            false,
            Box::new(|c| r::add(c, "Bad!", None, None, None, None)),
        ),
        (
            true,
            Box::new(|c| {
                r::add(
                    c,
                    "crew",
                    Some("Crew"),
                    Some("#00ff00"),
                    Some(3),
                    Some("read_chat"),
                )
            }),
        ),
        (
            false,
            Box::new(|c| r::add(c, "crew", None, None, None, None)),
        ),
        (
            true,
            Box::new(move |c| r::set_access(c, "crew", &s(&["send_chat=on"]))),
        ),
        (
            false,
            Box::new(move |c| r::set_extra(c, "crew", &s(&["nope=on"]))),
        ),
        (
            true,
            Box::new(move |c| r::set_extra(c, "crew", &s(&["moderate=on"]))),
        ),
        (false, Box::new(|c| r::remove(c, "everyone"))),
        (
            true,
            Box::new(move |c| a::set_roles(c, "zed", &s(&["+crew"]))),
        ),
        (true, Box::new(|c| r::remove(c, "crew"))),
        (false, Box::new(|c| a::remove(c, "nobody"))),
        (true, Box::new(move |c| a::link(c, "frank", &key(7)))),
        (true, Box::new(move |c| a::link(c, "frank", &key(7)))),
        (false, Box::new(move |c| a::link(c, "gina", &key(7)))),
        (false, Box::new(move |c| a::link(c, "frank", &key(8)))),
        (false, Box::new(move |c| a::link(c, "kiosk", &key(8)))),
        (false, Box::new(move |c| a::link(c, "server", &key(8)))),
        (false, Box::new(move |c| a::link(c, "nobody", &key(8)))),
        (false, Box::new(|c| a::link(c, "gina", "not a key"))),
        // The guest is shared, so it links no identity, password or not.
        (
            true,
            Box::new({
                let file = file.clone();
                move |c| a::passwd(c, "guest", &file())
            }),
        ),
        (false, Box::new(move |c| a::link(c, "guest", &key(8)))),
        (false, Box::new(move |c| a::link(c, "", &key(8)))),
        (true, Box::new(move |c| a::link(c, "rita", &key(6)))),
        (false, Box::new(|c| a::unlink(c, "gina"))),
        (false, Box::new(|c| a::unlink(c, "dave"))),
        (true, Box::new(|c| a::unlink(c, "frank"))),
        (true, Box::new(move |c| a::link(c, "gina", &key(7)))),
        (true, Box::new(|c| a::remove(c, "frank"))),
        (true, import("ivy.toml", false)),
        (false, import("ivy.toml", false)),
        (true, import("ivy.toml", true)),
        (true, import("jo.toml", false)),
        (false, import("bad.toml", false)),
        (false, import("server.toml", false)),
        (false, import("nope.txt", false)),
        (false, import("guest.toml", false)),
        (false, import("kit.toml", false)),
        (false, import("big.toml", false)),
        (
            true,
            Box::new(move |c| a::set(c, "zed", &s(&["name=Zeddy"]))),
        ),
        (
            true,
            Box::new(move |c| a::set(c, "zed", &s(&["pronouns=xe/xem"]))),
        ),
        (false, Box::new(move |c| a::set(c, "zed", &s(&["nick=Z"])))),
        (
            false,
            Box::new(move |c| a::set(c, "zed", &s(&["pronouns=xe  xem"]))),
        ),
        (
            false,
            Box::new(move |c| a::set(c, "zed", &s(&["name=Z", "pronouns=x"]))),
        ),
        (
            false,
            Box::new(move |c| a::set(c, "nobody", &s(&["name=N"]))),
        ),
        (
            true,
            Box::new(move |c| {
                r::set(
                    c,
                    "mods",
                    &s(&["title=Staff", "color=0x123456", "position=9"]),
                )
            }),
        ),
        (
            false,
            Box::new(move |c| r::set(c, "mods", &s(&["shade=1"]))),
        ),
        (
            false,
            Box::new(move |c| r::set(c, "mods", &s(&["title=X", "color=blue"]))),
        ),
        (
            false,
            Box::new(move |c| r::set(c, "ghost", &s(&["title=X"]))),
        ),
        (
            true,
            Box::new(move |c| a::set_extra(c, "zed", &s(&["can_detach=off", "set_subject=on"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_extra(c, "zed", &s(&["can_detach=off", "nope=on"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_extra(c, "zed", &s(&["can_detach=maybe"]))),
        ),
        (
            false,
            Box::new(move |c| a::set_extra(c, "nobody", &s(&["can_detach=off"]))),
        ),
        (true, Box::new(|c| a::sign_out(c, Some("zed")))),
        (false, Box::new(|c| a::sign_out(c, Some("nobody")))),
    ]
}

/// `account set`, `account extra` and `role set` change what they name
/// and nothing else, and refuse a key they do not know, changing nothing.
#[test]
fn the_operators_settings_change_what_they_name() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let shown = hxd::accounts::set(&config, "zed", &s(&["name=Zeddy"])).unwrap_err();
    assert!(shown.contains("no account"), "{shown}");
    let alice = |c: &hxd::Config| hxd::accounts::show(c, "alice").unwrap();
    let was = alice(&config);
    hxd::accounts::set(&config, "alice", &s(&["name=Al"])).unwrap();
    hxd::accounts::set(&config, "alice", &s(&["pronouns=she/her"])).unwrap();
    let now = alice(&config);
    assert!(
        now.contains("name: Al\n") && now.contains("pronouns: she/her"),
        "{now}"
    );
    assert_eq!(
        was.replace("name: alice", "name: Al"),
        now.replace("  pronouns: she/her\n", "")
    );
    hxd::accounts::set(&config, "alice", &s(&["pronouns="])).unwrap();
    assert!(!alice(&config).contains("pronouns:"));
    let was = alice(&config);
    hxd::accounts::set_extra(&config, "alice", &s(&["can_detach=off", "set_subject=on"])).unwrap();
    let now = alice(&config);
    assert!(
        now.contains("extra.can_detach=false") && now.contains("extra.set_subject=true"),
        "{now}"
    );
    let refused = hxd::accounts::set_extra(&config, "alice", &s(&["can_detach=on", "nope=on"]));
    assert!(refused.is_err());
    assert_eq!(alice(&config), now);
    assert_ne!(was, now);

    let mods = |c: &hxd::Config| hxd::roles::show(c, "mods").unwrap();
    let was = mods(&config);
    hxd::roles::set(
        &config,
        "mods",
        &s(&["title=Staff", "color=0x123456", "position=9"]),
    )
    .unwrap();
    let now = mods(&config);
    let expected = (was.replace("title: Mods", "title: Staff"))
        .replace("  position: 2", "  color: 0x123456\n  position: 9");
    assert_eq!(now, expected);
    hxd::roles::set(&config, "mods", &s(&["color="])).unwrap();
    assert!(!mods(&config).contains("color:"));
    for refused in [
        hxd::roles::set(&config, "mods", &s(&["title=X", "shade=1"])),
        hxd::accounts::set(&config, "alice", &s(&["name=X", "nick=Y"])),
    ] {
        assert!(refused.is_err(), "{refused:?}");
    }
    assert!(mods(&config).contains("title: Staff"));
    assert!(alice(&config).contains("name: Al\n"));
}

/// What the store says after the writes: every account, every role, and
/// whether the changed password logs in.
fn written(config: &hxd::Config) -> Vec<String> {
    let mut said = operator_reads(config);
    for login in ["zed", "helper", "frank", "gina", "dave", "ivy", "jo", "kit"] {
        said.push(format!("{:?}", hxd::accounts::show(config, login)));
    }
    let store = hxd::start_accounts(config, Stop::Never).unwrap();
    for login in ["zed", "helper"] {
        let told = store.authenticate(login, Proof::Plain(b"new-pw"));
        said.push(format!("{login}: {:?}", told.map(|a| a.login)));
    }
    {
        let told = store.authenticate("ivy", Proof::Plain(b"ivy-pw"));
        assert_eq!(told.as_ref().map(|a| a.login.as_str()).ok(), Some("ivy"));
        said.push(format!("ivy: {:?}", told.map(|a| a.login)));
    }
    said
}

/// The operator's writes over the admin socket to a running server, and
/// the same writes made directly with no server, answer alike and leave
/// the core file saying the same; on either path a refused write changes
/// no row, and over the socket tells a session nothing, while a made one
/// is told it at once.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn the_operators_writes_answer_alike_over_the_socket_and_directly() {
    let (by_socket, by_hand) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut answers = Vec::new();
    for (dir, server) in [(by_socket.path(), true), (by_hand.path(), false)] {
        let config = Arc::new(imported(dir, None));
        let held = match server {
            true => Some(hold_and_serve(dir, &config).await),
            false => None,
        };
        let mut alice = match &held {
            Some(h) => Some(
                ng::Client::account(h.server.ng, "alice", "alice-pw", "alice")
                    .await
                    .unwrap()
                    .0,
            ),
            None => None,
        };
        let mut said = Vec::new();
        for (n, (made, write)) in operator_writes(dir).into_iter().enumerate() {
            let before = rows(dir);
            let c = config.clone();
            let answer = tokio::task::spawn_blocking(move || write(&c))
                .await
                .unwrap();
            assert_eq!(answer.is_ok(), made, "{n}: {answer:?}");
            let told = match alice.as_mut() {
                Some(alice) => {
                    alice
                        .request_frame("emoji_list", serde_json::json!({}))
                        .await
                        .unwrap();
                    alice.rx.take_backlog().into_iter().map(|e| e.ev).collect()
                }
                None => Vec::new(),
            };
            if !made {
                assert_eq!(rows(dir), before, "{n}: a refused write changed the store");
                assert_eq!(told, Vec::<String>::new(), "{n}: a refused write was told");
            } else if n == 4 && server {
                assert!(told.contains(&"account_changed".to_string()), "{told:?}");
            }
            said.push(answer);
        }
        let quoted = format!("{said:?}").contains("4242424242");
        assert!(!quoted, "a refusal quoted a password");
        drop(held);
        assert!(!dir.join("accounts").exists() && !dir.join("roles.toml").exists());
        answers.push((said, written(&config)));
    }
    assert_eq!(answers[0], answers[1]);
}

/// `account show` lists the devices an account is remembered on, and
/// `account signout` forgets them and ends its sessions, the other
/// accounts' left alone but for `--all`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_signout_forgets_an_accounts_devices_and_ends_its_sessions() {
    use hxd::accounts::{show, sign_out};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let remember = |login: &str, password: &[u8]| {
        let accounts = hxd::start_accounts(&config, Stop::Never).unwrap();
        let mut read = (accounts.authenticate_stamped(login, Proof::Plain(password))).unwrap();
        let core = hxd_core::Core::new().with_admin(accounts);
        let (name, from) = ("Pixel\u{1b}[2J".to_string(), "192.0.2.7".parse().unwrap());
        (core.issue_token(&mut read, Some(name), Some(from)))
            .unwrap()
            .expect("a token");
    };
    let listed = |login: &str| {
        let shown = show(&config, login).unwrap();
        let of = |l: &&str| l.starts_with("  remembered on: ");
        shown
            .lines()
            .filter(of)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    remember("alice", b"alice-pw");
    remember("frank", b"frank-pw");
    let pixel = "  remembered on: \"Pixel\\u{1b}[2J\", last used today from 192.0.2.7, \
                 signed in today";
    assert_eq!(listed("alice"), [pixel]);

    let held = hold_and_serve(dir, &config).await;
    let mut alice = (ng::Client::account(held.server.ng, "alice", "alice-pw", "alice").await)
        .unwrap()
        .0;
    let mut frank = (ng::Client::account(held.server.ng, "frank", "frank-pw", "frank").await)
        .unwrap()
        .0;
    let run = |login: Option<&'static str>| {
        let c = config.clone();
        tokio::task::spawn_blocking(move || sign_out(&c, login))
    };
    let said = run(Some("alice")).await.unwrap();
    let ended = "signed out: 1 session ended, and no device is remembered";
    assert_eq!(said, Ok(format!("alice is {ended}")));
    alice.event("kicked").await.unwrap();
    assert_eq!((listed("alice").len(), listed("frank").len()), (0, 1));
    frank.request("ping", serde_json::json!({})).await.unwrap();

    let nobody = hxd::admin::Op::AccountSignout {
        login: None,
        all: false,
    };
    let c = config.clone();
    let said = tokio::task::spawn_blocking(move || hxd::admin::request(&c, nobody));
    assert!(said.await.unwrap().is_err(), "nobody named is not everyone");
    frank.request("ping", serde_json::json!({})).await.unwrap();

    let said = run(None).await.unwrap();
    assert_eq!(said, Ok(format!("every account is {ended}")));
    frank.event("kicked").await.unwrap();
    assert_eq!(listed("frank").len(), 0);
}

/// An import of a login, or of a key, whose deleted account's purge is
/// still owed is made at once.
#[test]
fn an_import_of_a_deleted_login_or_key_waits_for_no_purge() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    // Directly, so its purge jobs wait for the next start's replay.
    hxd::accounts::remove(&config, "carol").unwrap();
    for (name, text) in [
        ("carol.toml", "password = \"carol-pw\"\n".to_string()),
        (
            "lu.toml",
            format!(
                "password = \"lu-pw\"\n[identity]\nfingerprint = \"{}\"\n",
                key(3)
            ),
        ),
    ] {
        let file = dir.join(name);
        std::fs::write(&file, text).unwrap();
        hxd::accounts::import(&config, &file, false).unwrap();
    }
}

/// A command's start that meets a source it cannot read answers that
/// the import is due, as for one it can: it reads none, digests none. A
/// socket where the roles file is is there, and no one can read it.
#[cfg(unix)]
#[test]
fn a_commands_start_beside_an_unreadable_source_answers_import_due() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = pinned(dir);
    let roles = dir.join("roles.toml");
    let _socket = std::os::unix::net::UnixListener::bind(&roles).unwrap();
    assert!(std::fs::read(&roles).is_err(), "readable");
    let refused = hxd::start_accounts(&config, Stop::BeforeImport).unwrap_err();
    assert!(
        refused.starts_with(hxd::admin::IMPORT_DUE_TEXT),
        "{refused}"
    );
}

/// The guest is shared, so a start's import refuses a guest file that
/// links a key, as a link to the guest is refused.
#[test]
fn a_guest_file_linking_a_key_is_refused_at_the_import() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let guest = dir.join("accounts").join("guest.toml");
    let text = std::fs::read_to_string(&guest).unwrap();
    std::fs::write(
        &guest,
        format!("{text}[identity]\nfingerprint = \"{}\"\n", key(10)),
    )
    .unwrap();
    let refused = hxd::start_accounts(&pinned(dir), Stop::Never).unwrap_err();
    assert!(refused.contains("links no identity"), "{refused}");
    assert!(dir.join("accounts").exists());
}

/// A write that finds a server holding the core file and no socket to
/// reach it by, its socket turned off or one it could not make, is
/// refused saying so and writes nothing; that server runs on all the
/// same.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_beside_a_server_without_a_socket_is_refused() {
    for (admin, why) in [("", "admin_socket is off"), ("long", "has no admin socket")] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        // Longer than a socket's path may be.
        let long = dir.join("a".repeat(120)).join("sock");
        let admin = match admin {
            "" => String::new(),
            _ => long.display().to_string(),
        };
        let config = Arc::new(imported(dir, Some(&admin)));
        let held = hold_and_serve(dir, &config).await;
        assert!(!held.socket.is_listening());
        ng::Client::account(held.server.ng, "alice", "alice-pw", "alice")
            .await
            .unwrap();
        let before = rows(dir);
        let c = config.clone();
        let refused = tokio::task::spawn_blocking(move || {
            hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
        })
        .await
        .unwrap();
        assert!(
            refused.as_ref().is_err_and(|e| e.contains(why)),
            "{refused:?}"
        );
        assert_eq!(rows(dir), before);
    }
}

/// A server starting, holding the core file before it answers, is waited
/// for. One stopping lets go of the core file only once the act it
/// began has finished, so a write that finds its socket gone waits, then
/// is made directly after it.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_write_waits_for_a_server_starting_or_stopping() {
    use std::time::Duration;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let early = hxd::store::lock(&dir.join("core.db")).unwrap().unwrap();
    let write = |change: &'static str| {
        let c = config.clone();
        tokio::task::spawn_blocking(move || {
            hxd::accounts::set_access(&c, "alice", &[change.to_string()])
        })
    };
    let first = write("send_chat=off");
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(early);
    let held = hold_and_serve(dir, &config).await;
    assert!(first.await.unwrap().is_ok());

    // An act held at its commit by another writer of the file.
    let blocker = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let held_act = write("send_chat=on");
    let admitted_by = tokio::time::Instant::now() + Duration::from_secs(10);
    while held.socket.acts_under_way() == 0 {
        assert!(
            !held_act.is_finished(),
            "the write ended before its act began"
        );
        assert!(tokio::time::Instant::now() < admitted_by, "no act began");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stopping = tokio::task::spawn_blocking(move || drop(held));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        hxd::store::lock(&dir.join("core.db")).unwrap().is_none(),
        "the lock went while an act was under way"
    );
    let after = write("read_chat=off");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!after.is_finished());
    blocker.execute_batch("ROLLBACK").unwrap();
    assert!(held_act.await.unwrap().is_ok());
    stopping.await.unwrap();
    let told = after.await.unwrap().unwrap();
    assert!(
        told.contains("send_chat") && !told.contains("read_chat"),
        "{told}"
    );
}

/// A socket in a directory other users may enter is neither made by the
/// server nor trusted by the command, which sends nothing to whatever
/// answers there; and a server does not take over a socket another
/// answers at.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_is_used_only_where_no_one_else_may_enter() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let open = dir.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let path = open.join("sock");
    let config = Arc::new(imported(dir, Some(&path.display().to_string())));
    let held = hold_and_serve(dir, &config).await;
    assert!(!held.socket.is_listening());
    let mode = std::fs::metadata(&open).unwrap().permissions().mode();
    assert_eq!(
        mode & 0o777,
        0o777,
        "the server changed a directory it did not make"
    );

    // Answers whatever it is sent as the server would, and says what it
    // heard.
    // Greets as the server would, the core file's id and all, and says
    // what it heard in the time the command takes.
    let core_id: String = rusqlite::Connection::open(dir.join("core.db"))
        .unwrap()
        .query_row(
            "SELECT value FROM store_meta WHERE key = 'core_id'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let impostor = std::os::unix::net::UnixListener::bind(&path).unwrap();
    impostor.set_nonblocking(true).unwrap();
    let heard = std::thread::spawn(move || {
        use std::io::{BufRead, Write};
        for _ in 0..30 {
            if let Ok((mut s, _)) = impostor.accept() {
                s.set_nonblocking(false).unwrap();
                let _ = s.write_all(format!("{{\"core_id\": \"{core_id}\"}}\n").as_bytes());
                let mut line = String::new();
                let _ = std::io::BufReader::new(&s).read_line(&mut line);
                let _ = s.write_all(b"{\"ok\": true, \"result\": \"done\"}\n");
                return line;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        String::new()
    });
    let c = config.clone();
    let refused = tokio::task::spawn_blocking(move || {
        hxd::accounts::passwd(
            &c,
            "alice",
            &hxd::accounts::Password::File(c.paths.accounts.with_file_name("pw")),
        )
    })
    .await
    .unwrap();
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("nothing was sent")),
        "{refused:?}"
    );
    let heard = heard.join().unwrap();
    assert!(heard.is_empty(), "the impostor heard {heard}");
    drop(held);

    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let first = hold_and_serve(dir, &config).await;
    let spare = std::fs::File::open(dir.join("pw")).unwrap();
    let second = hxd::admin::listen(config.clone(), Arc::new(hxd_core::Core::new()), spare);
    assert!(!second.is_listening());
    drop(second);
    let c = config.clone();
    let made = tokio::task::spawn_blocking(move || {
        hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
    });
    assert!(made.await.unwrap().is_ok());
    drop(first);
}

/// The socket reads a request whole before acting: one past the bound, cut
/// short, or not a request is refused and changes nothing, and one
/// whose client hangs up before the answer is made all the same.
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_reads_a_request_whole_and_carries_it_through() {
    use std::io::{Read, Write};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let _held = hold_and_serve(dir, &config).await;
    let path = dir.join("core.db.admin").join("sock");
    let ask = move |request: &[u8], hang_up: bool| {
        let mut s = std::os::unix::net::UnixStream::connect(&path).unwrap();
        s.write_all(request).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        // One cut off past the bound may find the connection reset.
        if !hang_up {
            let _ = s.read_to_string(&mut answer);
        }
        answer
    };
    let rm = b"{\"v\": 1, \"op\": \"account.rm\", \"login\": \"frank\"}";
    // A whole request of `len` bytes, its last the newline.
    let padded = |login: &str, len: usize| {
        let head =
            format!("{{\"v\": 1, \"op\": \"account.rm\", \"login\": \"{login}\", \"pad\": \"");
        let pad = "x".repeat(len - head.len() - 3);
        format!("{head}{pad}\"}}\n").into_bytes()
    };
    let at_bound = padded("gina", 64 * 1024);
    assert_eq!(at_bound.len(), 64 * 1024);
    let answer = (tokio::task::spawn_blocking({
        let ask = ask.clone();
        move || ask(&at_bound, false)
    }))
    .await
    .unwrap();
    assert!(answer.contains("\"ok\":true"), "{answer}");
    let before = rows(dir);
    for request in [
        padded("frank", 64 * 1024 + 1),
        rm.to_vec(),
        b"{\"v\": 1, \"op\": \"account.rm\"}\n".to_vec(),
    ] {
        let ask = ask.clone();
        let answer = tokio::task::spawn_blocking(move || ask(&request, false))
            .await
            .unwrap();
        assert!(!answer.contains("\"ok\":true"), "{answer}");
    }
    assert_eq!(rows(dir), before);
    let whole = [&rm[..], b"\n"].concat();
    tokio::task::spawn_blocking(move || ask(&whole, true))
        .await
        .unwrap();
    for _ in 0..50 {
        if hxd::accounts::show(&config, "frank").is_err() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("frank was not deleted");
}

/// A socket file left by a server that has gone is removed and the
/// socket made in its place; past eight requests at once the rest are
/// refused as busy, doing nothing; and a command that may not enter the
/// socket's directory is told so, never writing directly.
#[tokio::test(flavor = "multi_thread")]
async fn the_socket_replaces_a_dead_one_and_refuses_past_its_bound() {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let admin = dir.join("core.db.admin");
    std::fs::create_dir(&admin).unwrap();
    std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = admin.join("sock");
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let held = hold_and_serve(dir, &config).await;
    assert!(held.socket.is_listening());

    // Each holds a place, sending nothing.
    let idle: Vec<_> = (0..8)
        .map(|_| std::os::unix::net::UnixStream::connect(&path).unwrap())
        .collect();
    let before = rows(dir);
    let p = path.clone();
    let answer = tokio::task::spawn_blocking(move || {
        let mut s = std::os::unix::net::UnixStream::connect(p).unwrap();
        s.write_all(b"{\"v\": 1, \"op\": \"account.rm\", \"login\": \"frank\"}\n")
            .unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).unwrap();
        answer
    })
    .await
    .unwrap();
    assert!(answer.contains("busy"), "{answer}");
    assert_eq!(rows(dir), before);
    drop(idle);

    std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o000)).unwrap();
    let c = config.clone();
    let refused = tokio::task::spawn_blocking(move || {
        hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
    })
    .await
    .unwrap();
    std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o700)).unwrap();
    // Root enters any directory, and is answered as the server's user is
    // where its credentials are read, and refused where they are not.
    let root = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir).unwrap()) == 0;
    let read = cfg!(any(target_os = "linux", target_os = "android"));
    match root {
        true if read => assert!(refused.is_ok(), "{refused:?}"),
        true => assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.contains("peer credentials")),
            "{refused:?}"
        ),
        false => {
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|e| e.contains("permission denied")),
                "{refused:?}"
            );
            assert_eq!(rows(dir), before);
        }
    }
}

/// Two servers' configs naming one socket path: the command for the
/// second core file sends nothing to the first's server, whose store is
/// left as it was.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn the_command_sends_nothing_to_another_core_files_server() {
    let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let shared = first.path().join("admin").join("sock");
    let shared = shared.display().to_string();
    let config = Arc::new(imported(first.path(), Some(&shared)));
    let held = hold_and_serve(first.path(), &config).await;
    assert!(held.socket.is_listening());
    let other = Arc::new(imported(second.path(), Some(&shared)));
    let before = rows(first.path());
    let c = other.clone();
    let refused = tokio::task::spawn_blocking(move || {
        hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
    })
    .await
    .unwrap();
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("another core file")),
        "{refused:?}"
    );
    assert_eq!(rows(first.path()), before);
}

/// A connection closed before any greeting, as one still queued when its
/// server stops is, sent nothing: the command waits it out as no server
/// and, once the lock is free, makes the write directly.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_closed_before_its_greeting_is_waited_out() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let admin = dir.join("core.db.admin");
    std::fs::create_dir(&admin).unwrap();
    std::fs::set_permissions(&admin, std::fs::Permissions::from_mode(0o700)).unwrap();
    let closing = std::os::unix::net::UnixListener::bind(admin.join("sock")).unwrap();
    closing.set_nonblocking(true).unwrap();
    let lock = hxd::store::lock(&dir.join("core.db")).unwrap().unwrap();
    let stopping = std::thread::spawn(move || {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while std::time::Instant::now() < until {
            if let Ok((s, _)) = closing.accept() {
                drop(s);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        drop((closing, lock));
    });
    let c = config.clone();
    let made = tokio::task::spawn_blocking(move || {
        hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
    })
    .await
    .unwrap();
    stopping.join().unwrap();
    assert!(made.is_ok(), "{made:?}");
}

/// Taking away read-chat from an account whose history follows it leaves
/// history following it, as the files do, rather than naming history as
/// the account's own.
#[test]
fn history_follows_read_chat_through_an_access_change() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    let own = || {
        let shown = hxd::accounts::show(&config, "kiosk").unwrap();
        let own = shown.lines().find(|l| l.contains("own keys:")).unwrap();
        own.to_string()
    };
    assert!(!own().contains("read_chat_history"), "{}", own());
    hxd::accounts::set_access(&config, "kiosk", &["read_chat=off".into()]).unwrap();
    assert!(!own().contains("read_chat_history"), "{}", own());
    assert!(own().contains("read_chat=false"), "{}", own());
}

/// Where the server's credentials are not read, the command sends a
/// running server nothing and says why.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[tokio::test(flavor = "multi_thread")]
async fn the_command_sends_nothing_where_it_cannot_read_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = Arc::new(imported(dir, None));
    let _held = hold_and_serve(dir, &config).await;
    let before = rows(dir);
    let c = config.clone();
    let refused = tokio::task::spawn_blocking(move || {
        hxd::accounts::set_access(&c, "alice", &["send_chat=off".into()])
    })
    .await
    .unwrap();
    assert!(
        refused
            .as_ref()
            .is_err_and(|e| e.contains("peer credentials")),
        "{refused:?}"
    );
    assert_eq!(rows(dir), before);
}

/// History named in the command is the account's own from then on, as a
/// key written in its file is: taking read-chat away after leaves it on.
#[test]
fn history_named_in_the_command_is_kept_through_read_chat() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    let shown = || hxd::accounts::show(&config, "kiosk").unwrap();
    hxd::accounts::set_access(&config, "kiosk", &["read_chat_history=on".into()]).unwrap();
    hxd::accounts::set_access(&config, "kiosk", &["read_chat=off".into()]).unwrap();
    let access = shown();
    let access = access.lines().find(|l| l.contains("  access:")).unwrap();
    assert!(access.contains("read_chat_history"), "{}", shown());
}

/// History an account names as its own outlasts a role that granted it
/// too, through an edit that does not name it.
#[test]
fn an_own_key_a_role_also_grants_outlasts_the_role() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    let history = |c: &hxd::Config| {
        let shown = hxd::accounts::show(c, "kiosk").unwrap();
        let access = shown.lines().find(|l| l.contains("  access:")).unwrap();
        access.contains("read_chat_history")
    };
    let on = |k: &str| vec![format!("{k}=on")];
    let off = |k: &str| vec![format!("{k}=off")];
    hxd::roles::set_access(&config, "mods", &on("read_chat_history")).unwrap();
    hxd::accounts::set_roles(&config, "kiosk", &["+mods".into()]).unwrap();
    hxd::accounts::set_access(&config, "kiosk", &on("read_chat_history")).unwrap();
    hxd::accounts::set_access(&config, "kiosk", &off("read_chat")).unwrap();
    hxd::roles::set_access(&config, "mods", &off("read_chat_history")).unwrap();
    assert!(
        history(&config),
        "{}",
        hxd::accounts::show(&config, "kiosk").unwrap()
    );
}

/// The operator's writes made directly with no server, on every Unix:
/// each made or refused as listed, a refused one changing no row.
#[test]
fn the_operators_writes_made_directly() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let config = imported(dir, None);
    for (n, (made, write)) in operator_writes(dir).into_iter().enumerate() {
        let before = rows(dir);
        let answer = write(&config);
        assert_eq!(answer.is_ok(), made, "{n}: {answer:?}");
        if !made {
            assert_eq!(rows(dir), before, "{n}: a refused write changed the store");
        }
    }
}

/// Before a start has imported the accounts directory, every write of
/// the operator's is refused as due, writing neither a core file nor the
/// files that start is to import.
#[test]
fn a_write_before_the_import_is_refused_as_due_and_writes_no_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    let files = || {
        let mut all: Vec<_> = (std::fs::read_dir(dir.join("accounts")).unwrap())
            .map(|e| e.unwrap().path())
            .chain([dir.join("roles.toml")])
            .map(|p| (std::fs::read_to_string(&p).unwrap(), p))
            .collect();
        all.sort();
        all
    };
    let before = files();
    let mut due = 0;
    for (n, (_, write)) in operator_writes(dir).into_iter().enumerate() {
        let answer = write(&config);
        assert!(answer.is_err(), "{n}: {answer:?}");
        due += answer.is_err_and(|e| e.starts_with(hxd::admin::IMPORT_DUE_TEXT)) as usize;
    }
    assert!(due > 0);
    assert_eq!(files(), before);
    assert!(!dir.join("core.db").exists());
}

/// The binary on the store answers the operator over its admin socket,
/// and stopping it on SIGTERM takes the socket's file away and lets the
/// core file's lock go: a command after finds no server and runs
/// directly.
#[cfg(target_os = "linux")]
#[test]
fn the_binary_on_the_store_serves_its_socket_and_lets_go_on_sigterm() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let d = dir.display();
    let ng = (std::net::TcpListener::bind("127.0.0.1:0").unwrap())
        .local_addr()
        .unwrap();
    std::fs::write(
        dir.join("hxd-ng.toml"),
        format!(
            "[server]\nclassic = false\n[ng]\nbind = \"{ng}\"\n[store]\npath = \"{d}/core.db\"\n\
             [hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n\
             [roles]\nfile = \"{d}/roles.toml\"\n"
        ),
    )
    .unwrap();
    let hxd = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_hxd"))
            .arg("--config")
            .arg(dir.join("hxd-ng.toml"))
            .args(args)
            .output()
            .unwrap()
    };
    // Killed however the test ends, so a failure leaves no server behind.
    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut server = std::process::Command::new(env!("CARGO_BIN_EXE_hxd"))
        .arg("--config")
        .arg(dir.join("hxd-ng.toml"))
        .stderr(std::fs::File::create(dir.join("log")).unwrap())
        .spawn()
        .map(Killed)
        .unwrap();
    let log = || std::fs::read_to_string(dir.join("log")).unwrap_or_default();
    let socket = dir.join("core.db.admin").join("sock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !socket.exists() {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "hxd exited: {}",
            log()
        );
        assert!(std::time::Instant::now() < deadline, "no admin socket");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let added = hxd(&["account", "add", "zed", "--no-password"]);
    assert!(added.status.success(), "{added:?}");
    // Everyone is signed out only where that is what was said.
    for (args, runs) in [
        (&["zed"][..], true),
        (&["--all"], true),
        (&[], false),
        (&["zed", "--all"], false),
    ] {
        let out = hxd(&[&["account", "signout"], args].concat());
        assert_eq!(out.status.success(), runs, "{args:?}: {out:?}");
    }
    assert!(
        hxd::store::lock(&dir.join("core.db")).unwrap().is_none(),
        "held while serving"
    );
    let pid = server.0.id().to_string();
    assert!(std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap()
        .success());
    assert!(server.0.wait().unwrap().success(), "{}", log());
    assert!(!socket.exists(), "the socket's file outlived its server");
    assert!(
        hxd::store::lock(&dir.join("core.db")).unwrap().is_some(),
        "the lock outlived it"
    );
    let shown = hxd(&["account", "show", "zed"]);
    assert!(shown.status.success(), "{shown:?}");
}

/// A file put over an account on the store sets what an operator's edit
/// can, `[extra]` included, and one setting anything more is refused
/// whole, the account as it was, never applied in part.
#[test]
fn a_file_put_over_an_account_setting_more_than_an_edit_can_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    let _ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let alice = dir.join("accounts").join("alice.toml");
    for more in [
        "[identity]\nlogin = false\n",
        "[identity]\nallow_self_link = false\n",
        "[identity]\nreserve_name = true\n",
    ] {
        let put = hxd::put_account(&alice, format!("name = \"Al\"\npassword = \"pw\"\n{more}"));
        assert!(put.is_err(), "{more}");
        assert_eq!(
            hxd::account_at(dir.join("accounts"), "alice").unwrap().name,
            "alice"
        );
    }
    hxd::put_account(&alice, "name = \"Al\"\npassword = \"pw\"\n").unwrap();
    assert_eq!(
        hxd::account_at(dir.join("accounts"), "alice").unwrap().name,
        "Al"
    );
}

/// A file put over an account sets its `[extra]` as the file says: one
/// that leaves out a key the account has is refused, since an edit would
/// merge where a file replaces.
#[test]
fn a_file_put_over_an_account_leaving_out_an_extra_it_has_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    let _ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let alice = dir.join("accounts").join("alice.toml");
    let text = |extra: &str| format!("name = \"Al\"\npassword = \"pw\"\n{extra}");
    hxd::put_account(&alice, text("[extra]\ncan_detach = false\n")).unwrap();
    let put = hxd::put_account(&alice, text("[extra]\nset_subject = true\n"));
    let said = put.unwrap_err().to_string();
    assert!(said.contains("can_detach"), "{said}");
    let put = hxd::put_account(&alice, text(""));
    assert!(put.unwrap_err().to_string().contains("can_detach"));
    let held = hxd::account_at(dir.join("accounts"), "alice").unwrap();
    assert!(!held.can_detach, "the account as it was");
}

/// A file put over an account on the store reaches the account's
/// sessions whole: the name it gives, or its login where it names none,
/// and the pronouns it sets or leaves out.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_put_over_an_account_reaches_its_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let config = pinned(dir);
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let core = ctx.core.clone();
    let ng_ctx = hxd::build_ng_ctx(&config, &ctx, None, None, None)
        .unwrap()
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = listener.local_addr().unwrap();
    tokio::spawn(hxd_ng_session::serve(listener, ng_ctx));
    let (alice, _) = ng::Client::account(ng, "alice", "alice-pw", "alice")
        .await
        .unwrap();
    let uid = alice.uid.unwrap() as u16;
    let seen = || {
        let a = core.session_account(uid).unwrap();
        (a.name, a.pronouns)
    };
    let alice_file = dir.join("accounts").join("alice.toml");
    let put = |text: &str| {
        let (path, text) = (alice_file.clone(), text.to_owned());
        tokio::task::spawn_blocking(move || hxd::put_account(path, text).unwrap())
    };
    put("name = \"Al\"\npassword = \"alice-pw\"\n[profile]\npronouns = \"she/her\"\n")
        .await
        .unwrap();
    assert_eq!(seen(), ("Al".into(), Some("she/her".into())));
    put("password = \"alice-pw\"\n").await.unwrap();
    assert_eq!(seen(), ("alice".into(), None));
}

/// [`pinned`], its identity successors imported from `dir/successors`.
fn successors_config(dir: &Path) -> hxd::Config {
    let d = dir.display();
    config(
        dir,
        &format!(
            "[store]\npath = \"{d}/core.db\"\n[inbox]\ndb = \"{d}/core.db\"\n\
             [identity]\nkey = \"{d}/server.key\"\nsuccessors = \"{d}/successors\"\n\
             hosts = [\"hl.example\"]"
        ),
    )
}

/// An install whose accounts an earlier build imported, with a rotation
/// in every state a successors file can leave them: `carol` (3) and `dave` (4)
/// link their keys, `eve` 6 and `hana` 10.
fn with_successors(dir: &Path) -> String {
    install(dir);
    for (login, n) in [("eve", 6), ("hana", 10)] {
        std::fs::write(
            dir.join("accounts").join(format!("{login}.toml")),
            format!(
                "password = \"pw\"\n[identity]\nfingerprint = \"{}\"\n",
                key(n)
            ),
        )
        .unwrap();
    }
    drop(hxd::start_accounts(&successors_config(dir), Stop::Never).unwrap());
    let rotations = [
        (3, 20, ""),
        // Landing on another account's key, past one that has moved.
        (4, 22, ""),
        (22, 6, " moved"),
        (7, 8, ""),
        (11, 12, " moved"),
        (13, 12, " held"),
        // Landing past a rotation that has moved, and past one that has not
        // though hana's link has come that far.
        (14, 15, ""),
        (15, 16, " moved"),
        (19, 10, ""),
        (10, 21, ""),
    ];
    let mut text: String = (rotations.iter())
        .map(|(from, to, m)| format!("{} => {}{m}\n", key(*from), key(*to)))
        .collect();
    let b64 = |n| hxd_ng_session::identity::b64(&[n; 32]);
    text += &format!("{} = {}\n", key(17), b64(18));
    // One a rotation brought its successor.
    text += &format!("{0} = {1}\n{0} = next {1}\n", key(8), b64(9));
    std::fs::write(dir.join("successors"), &text).unwrap();
    text
}

type Kept = (
    std::collections::BTreeMap<[u8; 32], hxd_core::account_store::AnchorRow>,
    std::collections::BTreeMap<[u8; 32], hxd_core::account_store::RotationRow>,
    Option<Vec<u8>>,
);

/// The commitments, the rotations and the import's marker the core file
/// holds.
fn kept_successors(dir: &Path) -> Kept {
    use hxd_core::account_store::{AccountStore, MetaKey};
    let path = dir.join("core.db");
    let store =
        hxd_store_sqlite::SqliteStore::open(&path, hxd_store_sqlite::Synchronous::Normal).unwrap();
    let snap = store.load().unwrap();
    let marker = snap.meta.get(MetaKey::SuccessorsImported.as_str()).cloned();
    (snap.anchors, snap.rotations, marker)
}

/// The successors file imported once into a core file whose accounts are
/// in: each pending rotation marked by what its keys' links say became of
/// it, the file renamed aside, and one written there later never read.
#[test]
fn a_successors_file_is_imported_once_by_what_its_links_say() {
    use hxd_core::account_store::RotationState as S;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    with_successors(dir);
    let config = successors_config(dir);
    drop(hxd::start_accounts(&config, Stop::Never).unwrap());
    let kept = kept_successors(dir);
    let states: Vec<_> = (kept.1.iter())
        .map(|(from, r)| (from[0], r.successor[0], r.state.clone()))
        .collect();
    let want = [
        (3, 20, S::Pending),
        (4, 22, S::Pending),
        (7, 8, S::Finishing(None)),
        (10, 21, S::Pending),
        (11, 12, S::Moved),
        (13, 12, S::Held),
        (14, 15, S::Finishing(None)),
        (15, 16, S::Moved),
        (19, 10, S::Finishing(Some("hana".into()))),
        (22, 6, S::Moved),
    ];
    assert_eq!(states, want);
    let anchors = (kept.0.iter()).map(|(id, a)| (id[0], a.successor[0], a.via_next));
    assert_eq!(anchors.collect::<Vec<_>>(), [(8, 9, true), (17, 18, false)]);
    assert!(!dir.join("successors").exists() && dir.join("successors.imported").exists());

    std::fs::write(
        dir.join("successors"),
        format!("{} => {}\n", key(30), key(31)),
    )
    .unwrap();
    drop(hxd::start_accounts(&config, Stop::Never).unwrap());
    assert_eq!(kept_successors(dir), kept);
    assert!(dir.join("successors").exists(), "left where it is");
}

/// A start stopped with the import committed is finished by the next,
/// importing nothing again; a file changed meanwhile is not the one
/// imported, and stays.
#[test]
fn a_successors_import_stopped_before_its_rename_is_finished() {
    for changed in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let text = with_successors(dir);
        let config = successors_config(dir);
        hxd::start_accounts(&config, Stop::BeforeRenames).unwrap_err();
        let kept = kept_successors(dir);
        assert_eq!(kept.1.len(), 10, "committed");
        assert!(dir.join("successors").exists());
        if changed {
            let more = format!("{text}{} => {}\n", key(30), key(31));
            std::fs::write(dir.join("successors"), more).unwrap();
        }
        drop(hxd::start_accounts(&config, Stop::Never).unwrap());
        assert_eq!(kept_successors(dir), kept, "{changed}");
        assert_eq!(dir.join("successors").exists(), changed);
        assert_eq!(dir.join("successors.imported").exists(), !changed);
    }
}

/// A start that cannot say what the file holds, or finds it renamed aside
/// by an import this core file does not have, is refused and changes
/// nothing: started, it would let a rotated key in and forget every
/// commitment. A command's start, and one with rotations off, leave both
/// as they were.
#[test]
fn a_successors_file_not_imported_changes_nothing() {
    let refused_with_one = |on: &hxd::Config| {
        let refused = hxd::start_accounts(on, Stop::Never).unwrap_err();
        assert!(refused.contains("successors.imported"), "{refused}");
        refused
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    with_successors(dir);
    let (file, aside) = (dir.join("successors"), dir.join("successors.imported"));
    let on = successors_config(dir);
    let nothing = kept_successors(dir);
    assert_eq!((nothing.1.len(), &nothing.2), (0, &None));

    let due = hxd::start_accounts(&on, Stop::BeforeImport).unwrap_err();
    assert!(due.starts_with(hxd::admin::IMPORT_DUE_TEXT), "{due}");
    let mut off = successors_config(dir);
    off.identity.as_mut().unwrap().successors = Default::default();
    drop(hxd::start_accounts(&off, Stop::Never).unwrap());
    let told = hxd::accounts::rotations(&off).unwrap();
    assert!(told.contains("rotations are off"), "{told}");
    assert_eq!(kept_successors(dir), nothing);
    assert!(file.exists());

    std::fs::rename(&file, &aside).unwrap();
    let refused = hxd::start_accounts(&on, Stop::Never).unwrap_err();
    assert!(refused.contains("successors.imported"), "{refused}");
    #[cfg(unix)]
    {
        // Renamed as the link it was, its volume not mounted.
        let volume = dir.join("volume");
        std::fs::rename(&aside, &volume).unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), &aside).unwrap();
        let refused = hxd::start_accounts(&on, Stop::Never).unwrap_err();
        assert!(refused.contains("successors.imported"), "{refused}");
        std::fs::rename(&volume, &aside).unwrap();
    }
    // Nor with a new file begun beside it, which its rename would lose.
    assert!(refused_with_one(&on).contains("rename that file back"));
    std::fs::write(&file, "").unwrap();
    let refused = refused_with_one(&on);
    assert!(
        refused.contains("put the lines of both files in"),
        "{refused}"
    );
    assert!(!refused.contains("rename that file back"), "{refused}");
    std::fs::remove_file(&file).unwrap();
    let away = dir.join("away");
    std::fs::rename(&aside, &away).unwrap();
    std::fs::create_dir(&file).unwrap();
    let refused = hxd::start_accounts(&on, Stop::Never).unwrap_err();
    assert!(refused.contains("not imported"), "{refused}");
    assert_eq!(kept_successors(dir), nothing);
    std::fs::remove_dir(&file).unwrap();
    std::fs::rename(&away, &aside).unwrap();

    std::fs::rename(&aside, &file).unwrap();
    // Nor one with a line no text can be read from, which is named.
    let text = std::fs::read(&file).unwrap();
    let line = text.iter().filter(|b| **b == b'\n').count() + 1;
    std::fs::write(&file, [&text[..], &b"\xff => \xfe\n"[..]].concat()).unwrap();
    let refused = hxd::start_accounts(&on, Stop::Never).unwrap_err();
    assert!(
        refused.contains(&format!("successors:{line}: not UTF-8")),
        "{refused}"
    );
    assert_eq!(kept_successors(dir), nothing);
    std::fs::write(&file, &text).unwrap();
    // Nor one whose commit fails at its last part.
    let db = rusqlite::Connection::open(dir.join("core.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER full BEFORE INSERT ON store_meta WHEN NEW.key = 'successors_imported'
         BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    )
    .unwrap();
    let refused = hxd::start_accounts(&on, Stop::Never).unwrap_err();
    assert!(refused.contains("disk full"), "{refused}");
    assert_eq!(kept_successors(dir), nothing);
    assert!(file.exists() && !aside.exists());
    db.execute_batch("DROP TRIGGER full").unwrap();
    drop(db);

    drop(hxd::start_accounts(&on, Stop::Never).unwrap());
    assert_eq!(kept_successors(dir).1.len(), 10, "fixed, it imports");
}

/// No file is no import: one a volume not mounted hid is imported by the
/// start that finds it, unless the core file took what it does not say
/// meanwhile, which is refused with the lines that say it. A link to
/// nothing is refused at once.
#[cfg(unix)]
#[test]
fn a_successors_file_found_by_a_later_start_is_not_ignored() {
    use hxd_core::account_store::{AccountStore, RotationChange, RotationState, StoreTx, TxPart};
    let anchor = |id: u8, to: u8| TxPart::Anchor {
        identity: [id; 32],
        successor: [to; 32],
        via_next: false,
    };
    let at = std::time::SystemTime::now();
    let rotation = |from: u8, to: u8| {
        TxPart::Rotation(RotationChange::Accept {
            from: [from; 32],
            to: [to; 32],
            at,
            record: None,
        })
    };
    let hold = TxPart::Rotation(RotationChange::Hold {
        from: [3; 32],
        to: [20; 32],
        at,
    });
    for (meanwhile, wrong) in [
        (vec![], None),
        (vec![anchor(17, 18), rotation(7, 8)], None),
        (vec![anchor(17, 40)], Some((17, true))),
        (vec![rotation(3, 40)], Some((3, true))),
        (vec![hold], Some((3, true))),
        (vec![rotation(40, 20)], Some((40, true))),
        // From a key the file commits to another, by a card where its
        // rotation brought none, and back again.
        (vec![rotation(17, 40)], Some((17, true))),
        (vec![anchor(20, 40)], Some((20, false))),
        (vec![rotation(20, 3)], Some((20, true))),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        with_successors(dir);
        let (file, volume) = (dir.join("successors"), dir.join("volume"));
        std::fs::rename(&file, &volume).unwrap();
        let config = successors_config(dir);
        drop(hxd::start_accounts(&config, Stop::Never).unwrap());
        std::os::unix::fs::symlink(dir.join("gone"), &file).unwrap();
        hxd::start_accounts(&config, Stop::Never).unwrap_err();
        std::fs::remove_file(&file).unwrap();
        let sync = hxd_store_sqlite::Synchronous::Normal;
        let store = hxd_store_sqlite::SqliteStore::open(dir.join("core.db"), sync).unwrap();
        let (expect, parts) = (Vec::new(), meanwhile);
        store.commit(&StoreTx { expect, parts }).unwrap();
        drop(store);
        let before = kept_successors(dir);
        std::fs::rename(&volume, &file).unwrap();
        let started = hxd::start_accounts(&config, Stop::Never).map(drop);
        assert_eq!(file.exists(), wrong.is_some());
        let kept = kept_successors(dir);
        match wrong {
            Some((n, sayable)) => {
                let refused = started.unwrap_err();
                let line = refused.lines().find(|l| l.starts_with(&key(n).to_string()));
                let line = line.unwrap_or_else(|| panic!("no line for {n}: {refused}"));
                assert_eq!(kept, before);
                // Made to say it, the file lets no key in it named in.
                let text = std::fs::read_to_string(&file).unwrap();
                std::fs::write(&file, format!("{line}\n{text}")).unwrap();
                let started = hxd::start_accounts(&config, Stop::Never).map(drop);
                let kept = kept_successors(dir);
                // A commitment a rotation's successor may not have is not
                // the file's to say.
                assert_eq!(started.is_ok(), sayable, "{started:?}");
                if started.is_ok() {
                    for from in [3, 4, 7, 10, 11, 13, 14, 15, 19, 22] {
                        assert!(kept.1.contains_key(&[from; 32]), "{line}: {from} let in");
                    }
                }
            }
            None => {
                started.unwrap();
                assert_eq!((kept.0.len(), kept.1.len()), (2, 10));
                let seventh = &kept.1[&[7; 32]].state;
                assert_eq!(*seventh, RotationState::Finishing(None));
            }
        }
    }
}

/// A successors file that cannot be imported refuses a first start before
/// the accounts are, so an older build still finds its files.
#[test]
fn a_refused_successors_file_leaves_the_accounts_where_they_were() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    std::fs::write(dir.join("successors"), b"\xff\n").unwrap();
    let config = successors_config(dir);
    let refused = hxd::start_accounts(&config, Stop::Never).unwrap_err();
    assert!(refused.contains("successors:1: not UTF-8"), "{refused}");
    assert!(dir.join("accounts").exists() && !dir.join("accounts.imported").exists());
    std::fs::write(dir.join("successors"), "").unwrap();
    drop(hxd::start_accounts(&config, Stop::Never).unwrap());
    let aside = ["accounts.imported", "successors.imported"].map(|f| dir.join(f).exists());
    assert_eq!(aside, [true, true], "fixed, both are imported");
}

/// One imported pending onto a key another account links brings that key
/// its predecessor's bans as it is first found waiting.
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_rotation_that_waits_still_brings_its_bans() {
    use hxd_core::ban::{BanSource, BanTarget, NewBan};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_owned();
    install(&dir);
    let config = successors_config(&dir);
    tokio::task::spawn_blocking(move || {
        let start = || {
            let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
            hxd::build_ng_ctx(&config, &ctx, None, None, None).unwrap();
            ctx
        };
        let ban = NewBan {
            target: BanTarget::Identity([3; 32]),
            reason: "spam".into(),
            note: None,
            expires_at: None,
            source: BanSource::Cli,
        };
        let ctx = start();
        (ctx.core
            .place_ban(hxd_core::moderation::Actor::Operator, ban))
        .unwrap();
        drop(ctx);
        // carol links 3 and dave 4.
        std::fs::write(
            dir.join("successors"),
            format!("{} => {}\n", key(3), key(4)),
        )
        .unwrap();
        let ctx = start();
        let bans = ctx.core.list_bans(true, None, 10).unwrap();
        let on = |n| {
            bans.iter()
                .any(|b| b.target == BanTarget::Identity([n; 32]))
        };
        assert!(on(3) && on(4), "{bans:?}");
        let state = &kept_successors(&dir).1[&[3; 32]].state;
        assert_eq!(*state, hxd_core::account_store::RotationState::Waiting);
    })
    .await
    .unwrap();
}

/// Rotations that lead back to a key an account links are left as they
/// were: made again, each would wait for itself.
#[test]
fn a_loop_of_rotations_is_imported_as_it_was() {
    use hxd_core::account_store::RotationState as S;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    let text = format!("{0} => {1} moved\n{1} => {0} moved\n", key(3), key(20));
    std::fs::write(dir.join("successors"), text).unwrap();
    drop(hxd::start_accounts(&successors_config(dir), Stop::Never).unwrap());
    let states = kept_successors(dir).1.into_values().map(|r| r.state);
    assert_eq!(states.collect::<Vec<_>>(), [S::Moved, S::Moved]);
}

/// An earlier build noted a rotation moved though its account stayed on
/// the old key, another account linking the new one: it is imported to be
/// made again, and lands once that account gives the key up. An operator is
/// told of it, and of nothing until the import.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_that_left_its_account_behind_is_imported_unfinished() {
    use hxd_core::account_store::RotationState as S;
    for taken in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        install(dir);
        let config = successors_config(dir);
        drop(hxd::start_accounts(&config, Stop::Never).unwrap());
        // carol links 3 and dave 4.
        let to = if taken { 4 } else { 20 };
        let text = format!("{} => {} moved\n", key(3), key(to));
        std::fs::write(dir.join("successors"), text).unwrap();
        let due = hxd::accounts::rotations(&config).unwrap_err();
        assert!(due.starts_with(hxd::admin::IMPORT_DUE_TEXT), "{due}");
        let edit = hxd::admin::Op::AccountUnlink {
            login: "carol".into(),
        };
        let due = hxd::admin::request(&config, edit).unwrap_err();
        assert!(due.starts_with(hxd::admin::IMPORT_DUE_TEXT), "{due}");

        drop(hxd::start_accounts(&config, Stop::Never).unwrap());
        let state = &kept_successors(dir).1[&[3; 32]].state;
        let want = if taken { S::Waiting } else { S::Pending };
        assert_eq!(*state, want, "taken: {taken}");
        let told = hxd::accounts::rotations(&config).unwrap();
        assert!(told.contains("(carol)"), "{told}");
        assert_eq!(told.contains("dave links"), taken, "{told}");
        if taken {
            use hxd::admin::Op;
            let (login, password) = ("dave".to_string(), "pw".to_string());
            for op in [
                Op::AccountPasswd {
                    login: login.clone(),
                    password,
                },
                Op::AccountUnlink { login },
            ] {
                hxd::admin::request(&config, op).unwrap();
            }
        }
        let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
        hxd::build_ng_ctx(&config, &ctx, None, None, None).unwrap();
        assert_eq!(kept_successors(dir).1[&[3; 32]].state, S::Moved);
        let carol = ctx.auth.find_by_fingerprint(&[to; 32]).unwrap().unwrap();
        assert_eq!(carol.login, "carol");
    }
}

/// A server started on the imported rows refuses every key rotated away
/// and finishes what was pending, and the next start knows it all from
/// the core file alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_on_the_imported_successors_refuses_and_finishes_as_on_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    install(dir);
    std::fs::write(
        dir.join("successors"),
        format!(
            "{} => {}\n{} => {} held\n",
            key(3),
            key(20),
            key(4),
            key(21)
        ),
    )
    .unwrap();
    for start in ["the import", "a restart"] {
        let config = successors_config(dir);
        tokio::task::spawn_blocking(move || {
            let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
            let ng = hxd::build_ng_ctx(&config, &ctx, None, None, None)
                .unwrap()
                .unwrap();
            let identity = ng.identity.unwrap();
            for (from, to) in [(3, 20), (4, 21)] {
                let fp = |n| hl_identity::Fingerprint([n; 32]);
                assert_eq!(identity.rotated_to(&fp(from)), Some(fp(to)), "{start}");
                let cert = hxd_core::CertRef {
                    identity: [from; 32],
                    device: [9; 32],
                    epoch: 0,
                };
                assert!(ctx.core.refuses(&cert), "{start}: let in");
            }
            let linking = |n| ctx.auth.find_by_fingerprint(&[n; 32]).unwrap();
            assert_eq!(linking(20).unwrap().login, "carol", "{start}");
            assert!(linking(4).is_some(), "{start}: a held one moves nothing");
        })
        .await
        .unwrap();
    }
    use hxd_core::account_store::RotationState;
    assert_eq!(kept_successors(dir).1[&[3; 32]].state, RotationState::Moved);
}
