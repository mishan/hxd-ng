//! Device tokens on the ng wire (`docs/hotline-ng.md` §6.1), on real
//! servers built from a config: one given to a password login that asks
//! to be remembered, a login by it in the password's place, here and on
//! the server's next start, and everything that refuses one, takes one
//! away or leaves it alone.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hl_identity::registrar::DeviceEpoch;
use hl_identity::{Fingerprint, IdentityKey};
use hxd_core::ban::{BanSource, BanTarget, NewBan};
use hxd_core::identity_records::KeptEpoch;
use hxd_core::moderation::Actor;
use hxd_testclient::{ng, Error};
use serde_json::{json, Value};

const DAY: u64 = 24 * 60 * 60;

struct Server {
    ng: SocketAddr,
    core: Arc<hxd_core::Core>,
}

fn carol() -> IdentityKey {
    IdentityKey::from_seed(&[7; 32])
}

/// A server on `dir`, where a wrong password is refused after three.
async fn start(dir: &Path) -> Server {
    let d = dir.display();
    let path = dir.join("hxd-ng.toml");
    let text = format!(
        "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n\
         [paths]\naccounts = \"{d}/accounts\"\n[inbox]\ndb = \"{d}/hx.db\"\n\
         [ng]\nbind = \"127.0.0.1:0\"\n[server]\ncoalesce = true\n[system]\n\
         [identity]\nhosts = [\"hl.example\"]\nkey = \"{d}/server.key\"\n\
         [limits]\nexempt = []\nconnections_per_addr = 0\nconnections_per_account = 0\n\
         reconnect_seconds = 0\nlogin_failures = 3\n"
    );
    std::fs::write(&path, text).unwrap();
    let config = hxd::Config::load(&path).unwrap();
    hxd::check_config(&config).unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    ctx.core.start_system_session().unwrap();
    let ng_ctx = hxd::build_ng_ctx(&config, &ctx, None, None, None)
        .unwrap()
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Server {
        ng: listener.local_addr().unwrap(),
        core: ctx.core.clone(),
    };
    tokio::spawn(hxd_ng_session::serve(listener, ng_ctx));
    server
}

/// [`start`], with accounts made in it.
async fn fresh(dir: &Path) -> Server {
    let server = start(dir).await;
    let linked = format!("[identity]\nfingerprint = \"{}\"\n", carol().fingerprint());
    for (login, more) in [
        ("alice", ""),
        ("bob", ""),
        ("mod", "disconnect_users = true\n"),
        ("carol", linked.as_str()),
        ("kept", "[extra]\ncan_detach = false\n"),
    ] {
        let text =
            format!("name = \"{login}\"\npassword = \"pw\"\n[access]\nsend_chat = true\n{more}");
        hxd::put_account(dir.join(format!("accounts/{login}.toml")), text).unwrap();
    }
    let open = dir.join("accounts/open.toml");
    hxd::put_account(open, "name = \"open\"\n[access]\nsend_chat = true\n").unwrap();
    server
}

type In = (ng::Client, Value);

async fn login(server: &Server, params: Value) -> Result<In, String> {
    let mut c = ng::Client::connect(server.ng).await.unwrap();
    match c.login(params).await {
        Ok(hello) => Ok((c, hello)),
        Err(Error::Refused { code, .. }) => Err(code),
        Err(e) => panic!("{e}"),
    }
}

/// A password login that asks to be remembered, on the device `label`.
async fn remembered(server: &Server, who: &str, label: &str) -> (ng::Client, String) {
    let (c, token, _) = device(server, who, label).await;
    (c, token)
}

/// [`remembered`], and the id it is known by to its person's others.
async fn device(server: &Server, who: &str, label: &str) -> (ng::Client, String, Value) {
    let params = json!({ "login": who, "password": "pw", "remember": true, "persons": true,
                         "device_label": label });
    let (c, hello) = login(server, params).await.unwrap();
    let token = hello["device_token"].as_str().expect("a token");
    (c, token.to_owned(), hello["self"]["device"].clone())
}

async fn by_token(server: &Server, who: &str, token: &str) -> Result<In, String> {
    let params = json!({ "login": who, "device_token": token, "persons": true });
    login(server, params).await
}

/// The devices `who` is remembered on, as the store says.
fn devices(dir: &Path, who: &str) -> Vec<String> {
    let db = rusqlite::Connection::open(dir.join("hx.db")).unwrap();
    let mut rows = db
        .prepare("SELECT device FROM device_token WHERE login = ? ORDER BY device")
        .unwrap();
    let rows = rows.query_map([who], |r| r.get::<_, Option<String>>(0));
    rows.unwrap()
        .map(|d| d.unwrap().unwrap_or_default())
        .collect()
}

/// The token logs in with no password, as often as it is asked and on the
/// server's next start, and the store keeps nothing that would.
#[tokio::test]
async fn a_remembered_device_logs_in_without_its_password_across_a_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let (_, hello) = login(&server, json!({ "login": "alice", "password": "pw" }))
        .await
        .unwrap();
    let caps = hello["caps"].as_array().unwrap();
    assert!(caps.contains(&json!("device_tokens")), "{caps:?}");
    assert!(hello.get("device_token").is_none(), "none was asked for");

    let (_first, token) = remembered(&server, "alice", "Pixel 8").await;
    assert_eq!(devices(tmp.path(), "alice"), ["Pixel 8"]);
    let again = start(tmp.path()).await;
    for server in [&server, &again, &again] {
        let (_, hello) = by_token(server, "alice", &token).await.unwrap();
        assert_eq!(hello["self"]["nick"], "alice");
        assert!(hello["detach"].is_object(), "a session like any other");
        assert!(hello.get("device_token").is_none(), "the token stays");
    }

    let (_, secret) = token.rsplit_once('.').unwrap();
    for file in ["hx.db", "hx.db-wal"] {
        let bytes = std::fs::read(tmp.path().join(file)).unwrap();
        let held = bytes.windows(secret.len()).any(|w| w == secret.as_bytes());
        assert!(!held, "{file} holds the token");
    }
}

/// What is not a good token is refused, as malformed or as one answer,
/// and none of it is counted as a guess at the password.
#[tokio::test]
async fn a_bad_token_is_refused_and_is_no_guess_at_the_password() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let (_a, token) = remembered(&server, "alice", "Pixel 8").await;
    let mut wrong = token.clone();
    let last = wrong.pop().unwrap();
    wrong.push(if last == '0' { '1' } else { '0' });
    for (params, code) in [
        (
            json!({ "login": "alice", "device_token": token, "password": "pw" }),
            "bad_request",
        ),
        (
            json!({ "login": "alice", "device_token": token, "password": "" }),
            "bad_request",
        ),
        (
            json!({ "login": "alice", "device_token": null }),
            "bad_request",
        ),
        (
            json!({ "login": "alice", "device_token": 7 }),
            "bad_request",
        ),
        (
            json!({ "login": "alice", "device_token": wrong }),
            "login_failed",
        ),
        (
            json!({ "login": "alice", "device_token": "hxt1." }),
            "login_failed",
        ),
        (
            json!({ "login": "bob", "device_token": token }),
            "login_failed",
        ),
        (
            json!({ "login": "nobody", "device_token": token }),
            "login_failed",
        ),
        (json!({ "device_token": token }), "login_failed"),
        // With no password of their own, and so let in by none.
        (
            json!({ "login": "open", "device_token": "" }),
            "login_failed",
        ),
        (json!({ "device_token": "" }), "login_failed"),
    ] {
        let got = login(&server, params.clone()).await.map(|(_, h)| h);
        assert_eq!(got, Err(code.to_string()), "{params}");
    }
    // As many as would lock out a guesser of passwords, and one more.
    for _ in 0..4 {
        let refused = by_token(&server, "alice", &wrong).await.map(drop);
        assert_eq!(refused, Err("login_failed".into()));
    }
    let good = json!({ "login": "alice", "password": "pw" });
    login(&server, good).await.expect("not locked out");
    by_token(&server, "alice", &token).await.expect("unhurt");
}

/// An account that may have no token logs in as if it had not asked, and
/// a login by a token is given no other.
#[tokio::test]
async fn a_login_that_may_not_be_remembered_goes_on_without_a_token() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let (_a, token) = remembered(&server, "alice", "Pixel 8").await;
    for params in [
        json!({ "remember": true }),
        json!({ "login": "open", "remember": true }),
        json!({ "login": "kept", "password": "pw", "remember": true }),
        json!({ "login": "alice", "device_token": token, "remember": true }),
    ] {
        let (_, hello) = login(&server, params.clone()).await.unwrap();
        assert!(hello.get("device_token").is_none(), "{params}");
    }
    for login in ["guest", "open", "kept"] {
        assert!(devices(tmp.path(), login).is_empty(), "{login}");
    }
    assert_eq!(devices(tmp.path(), "alice").len(), 1);
}

/// Whatever takes a token refuses it from then on and ends the sessions
/// it let in, attached or detached, each told why; another device's is
/// left alone unless the act is the account's.
#[tokio::test]
async fn a_token_taken_ends_its_sessions_and_admits_no_more() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let config = hxd::Config::load(&tmp.path().join("hxd-ng.toml")).unwrap();
    for (act, all) in [
        ("logout", false),
        ("device_end", false),
        ("password", true),
        ("signout", true),
    ] {
        let (mut phone, token, me) = device(&server, "carol", "phone").await;
        let (mut second, _) = by_token(&server, "carol", &token).await.unwrap();
        let (gone, _) = by_token(&server, "carol", &token).await.unwrap();
        let detached = gone.session.clone().unwrap();
        gone.close().await.unwrap();
        let (mut other, others) = remembered(&server, "carol", "tablet").await;
        match act {
            "logout" => drop(phone.request("logout", json!({})).await.unwrap()),
            "device_end" => {
                let end = json!({ "device": me });
                other.request("device_end", end).await.unwrap();
                phone.event("ended").await.unwrap();
            }
            "password" => {
                let op = hxd::admin::Op::AccountPasswd {
                    login: "carol".into(),
                    password: "pw".into(),
                };
                hxd::admin::run(&server.core, &config, &op).unwrap();
            }
            _ => assert_eq!(server.core.sign_out_accounts(Some("carol")), Ok(4)),
        }
        second.event("signed_out").await.unwrap();
        for session in [second.session.clone().unwrap(), detached] {
            let back = ng::Client::resume(server.ng, session, 0, vec![]).await;
            match back {
                Err(Error::Refused { code, .. }) => assert_eq!(code, "signed_out", "{act}"),
                _ => panic!("{act}: resumed"),
            }
        }
        let refused = by_token(&server, "carol", &token).await.map(drop);
        assert_eq!(refused, Err("login_failed".into()), "{act}");
        let still = by_token(&server, "carol", &others).await.map(drop);
        assert_eq!(still.is_err(), all, "{act}: {still:?}");
        server.core.sign_out_accounts(None).unwrap();
    }
}

/// A store that will not take the change: a logout and an ended device
/// are refused and nothing ends, so the client knows its token stands;
/// and a login that asks to be remembered is let in without one, which no
/// late answer leaves behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_the_store_cannot_take_or_give_changes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let (mut alice, token) = remembered(&server, "alice", "phone").await;
    let (mut carol, _) = remembered(&server, "carol", "phone").await;
    let (mut tablet, _, other) = device(&server, "carol", "tablet").await;

    let busy = rusqlite::Connection::open(tmp.path().join("hx.db")).unwrap();
    busy.execute_batch("BEGIN IMMEDIATE").unwrap();
    for (c, act, params) in [
        (&mut alice, "logout", json!({})),
        (&mut carol, "device_end", json!({ "device": other })),
    ] {
        match c.request(act, params).await {
            Err(Error::Refused { code, .. }) => assert_eq!(code, "server_error", "{act}"),
            r => panic!("{act}: {r:?}"),
        }
    }
    busy.execute_batch("COMMIT").unwrap();

    for c in [&mut alice, &mut carol, &mut tablet] {
        c.request("ping", json!({})).await.unwrap();
    }
    by_token(&server, "alice", &token).await.unwrap();
    alice.request("logout", json!({})).await.unwrap();
    assert!(by_token(&server, "alice", &token).await.is_err());

    // Every token issued, so that one is known to have come late: after
    // the login gave up on it, and before the store gave up on the issue.
    busy.execute_batch(
        "CREATE TABLE issued (device TEXT);
         CREATE TRIGGER issues AFTER INSERT ON device_token
         BEGIN INSERT INTO issued VALUES (NEW.device); END",
    )
    .unwrap();
    let late = || -> bool {
        let sql = "SELECT EXISTS (SELECT 1 FROM issued WHERE device = 'late')";
        busy.query_row(sql, [], |r| r.get(0)).unwrap()
    };
    for _ in 0..5 {
        busy.execute_batch("BEGIN IMMEDIATE").unwrap();
        let ask = json!({ "login": "bob", "password": "pw", "remember": true,
                          "device_label": "late" });
        let (mut bob, hello) = login(&server, ask).await.unwrap();
        busy.execute_batch("COMMIT").unwrap();
        assert!(hello.get("device_token").is_none(), "{hello}");
        bob.request("ping", json!({})).await.unwrap();
        // Issued behind the late one, which is then in the store or never.
        remembered(&server, "bob", "told").await;
        if late() {
            break;
        }
    }
    assert!(late(), "no issue outlived its login's wait");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while devices(tmp.path(), "bob").contains(&"late".to_string()) {
        assert!(tokio::time::Instant::now() < deadline, "one nobody holds");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A moderator's kick ends a session and takes no credential; a ban
/// refuses the token while it stands.
#[tokio::test]
async fn a_kick_leaves_the_token_and_a_ban_refuses_it_while_it_stands() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let (mut alice, token) = remembered(&server, "alice", "phone").await;
    let (mut moderator, _) = login(&server, json!({ "login": "mod", "password": "pw" }))
        .await
        .unwrap();
    let kick = json!({ "uid": alice.uid });
    moderator.request("kick", kick).await.unwrap();
    alice.event("kicked").await.unwrap();
    let (mut alice, _) = by_token(&server, "alice", &token).await.unwrap();

    let ban = NewBan {
        target: BanTarget::login("alice").unwrap(),
        reason: "flood".into(),
        note: None,
        expires_at: None,
        source: BanSource::Moderator,
    };
    let placed = server.core.place_ban(Actor::Operator, ban).unwrap();
    alice.event("kicked").await.unwrap();
    let refused = by_token(&server, "alice", &token).await.map(drop);
    assert_eq!(refused, Err("banned".into()));
    (server.core.lift_ban(Actor::Operator, placed[0].id)).unwrap();
    by_token(&server, "alice", &token).await.unwrap();
}

/// A device that comes back, however briefly, is remembered for thirty
/// days more, and none past ninety.
#[tokio::test]
async fn a_token_lasts_thirty_days_from_its_last_login_and_ninety_in_all() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let days = |n| server.core.clock().advance(Duration::from_secs(n * DAY));
    let (phone, token) = remembered(&server, "alice", "phone").await;
    let (tablet, idle) = remembered(&server, "alice", "tablet").await;
    for c in [phone, tablet] {
        c.close().await.unwrap();
    }
    for _ in 0..3 {
        days(29);
        let (mut c, _) = by_token(&server, "alice", &token).await.unwrap();
        // Answered only once the login's own work is done.
        c.request("ping", json!({})).await.unwrap();
        c.close().await.unwrap();
    }
    assert!(by_token(&server, "alice", &idle).await.is_err(), "unused");
    days(3);
    assert!(by_token(&server, "alice", &token).await.is_err(), "90 days");
}

/// A device reset kept from before this start, of an identity none of
/// whose devices has been here since: a token issued now is of after it,
/// and one the reset came after is not good.
#[tokio::test]
async fn a_token_is_issued_above_the_reset_its_identity_was_last_known_by() {
    let tmp = tempfile::tempdir().unwrap();
    let server = fresh(tmp.path()).await;
    let fp = Fingerprint::of(&carol().public()).0;
    let keep = |epoch| {
        let time = 1;
        let identity = carol().public();
        let record = (DeviceEpoch {
            identity,
            epoch,
            time,
        }
        .sign(&carol()))
        .unwrap();
        let kept = KeptEpoch {
            epoch,
            time,
            record,
        };
        let records = server.core.record_cache().unwrap();
        records.keep_epoch(&fp, &kept).unwrap();
    };
    keep(1);
    assert_eq!(server.core.published_floor(&fp), None, "not read yet");
    let (_c, token) = remembered(&server, "carol", "phone").await;
    assert_eq!(server.core.published_floor(&fp), Some(1));
    let again = start(tmp.path()).await;
    by_token(&again, "carol", &token)
        .await
        .expect("after the reset");

    keep(2);
    let later = start(tmp.path()).await;
    let refused = by_token(&later, "carol", &token).await.map(drop);
    assert_eq!(refused, Err("login_failed".into()), "before the reset");
}
