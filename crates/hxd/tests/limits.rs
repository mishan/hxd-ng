//! What one address is held to (`[limits]`, `hxd_core::limits`): so many
//! connections at once, and new ones no faster than a burst and then a
//! rate, on the classic wire and the ng one alike, counted together —
//! until they log in, when a person's connections count against their
//! account instead, and an account is held to so many. And what one
//! session is: mhxd's flood budgets, and on the ng wire its request
//! limit and its account's news posts.
//!
//! Each case builds a real server from a config file that takes loopback
//! off the exempt list, which is what makes the test's own address one
//! that is limited.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hxd_testclient::legacy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

struct Server {
    legacy: SocketAddr,
    ng: SocketAddr,
    tls: SocketAddr,
    /// The TLS port's certificate, for the client's trust store.
    cert: CertificateDer<'static>,
    core: Arc<hxd_core::Core>,
    auth: Arc<dyn hxd_core::AuthBackend>,
    serving: [tokio::task::JoinHandle<()>; 3],
}

impl Server {
    /// Stop serving and let go of the stores, as a process that exits
    /// would, so a restart is the only server on its files.
    async fn stop(self) {
        for task in self.serving {
            task.abort();
            assert!(task.await.is_err_and(|e| e.is_cancelled()));
        }
        timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&self.core) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the stopped server's core is let go");
    }
}

/// A server whose `[limits]` are `limits`, exempting `exempt` (a TOML
/// array) rather than loopback.
async fn start(dir: &Path, limits: &str) -> Server {
    start_exempting(dir, "[]", limits).await
}

async fn start_exempting(dir: &Path, exempt: &str, limits: &str) -> Server {
    let d = dir.display();
    let text = format!(
        "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[ng]\nbind = \"127.0.0.1:0\"\n\
         [limits]\nexempt = {exempt}\n{limits}\n"
    );
    let path = dir.join("hxd-ng.toml");
    std::fs::write(&path, &text).unwrap();
    let config = hxd::Config::load(&path).unwrap();
    hxd::check_config(&config).unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let ng_ctx = hxd::build_ng_ctx(&config, &ctx, None, None, None)
        .unwrap()
        .unwrap();
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, issued.cert.pem()).unwrap();
    std::fs::write(&key_path, issued.signing_key.serialize_pem()).unwrap();
    let tls = Arc::new(hxd_session::LegacyTls::load(&cert_path, &key_path).unwrap());
    let legacy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secure = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    Server {
        legacy: legacy.local_addr().unwrap(),
        ng: ng.local_addr().unwrap(),
        tls: secure.local_addr().unwrap(),
        cert: issued.cert.der().clone(),
        core: ctx.core.clone(),
        auth: ctx.auth.clone(),
        serving: [
            tokio::spawn(hxd_session::serve(legacy, ctx.clone())),
            tokio::spawn(hxd_session::serve_tls(secure, ctx, tls)),
            tokio::spawn(hxd_ng_session::serve(ng, ng_ctx)),
        ],
    }
}

/// A classic connection over TLS that gets as far as the server's
/// magic, or `None` when the server closes it first.
async fn classic_tls(server: &Server) -> Option<()> {
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(server.tls).await.unwrap();
    let mut s = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .ok()?;
    s.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.ok()?;
    let mut magic = [0u8; 8];
    match timeout(Duration::from_secs(5), s.read_exact(&mut magic)).await {
        Ok(Ok(_)) => Some(()),
        Ok(Err(_)) => None,
        Err(_) => panic!("the server neither answered nor closed"),
    }
}

/// Is `s` closed by the server within a moment, unanswered?
async fn closed_at_once(s: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        timeout(Duration::from_secs(3), s.read(&mut byte)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

/// A classic connection that gets as far as the server's magic, or
/// `None` when the server closes it first.
async fn classic(addr: SocketAddr) -> Option<TcpStream> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.ok()?;
    let mut magic = [0u8; 8];
    match timeout(Duration::from_secs(5), s.read_exact(&mut magic)).await {
        Ok(Ok(_)) => Some(s),
        Ok(Err(_)) => None,
        Err(_) => panic!("the server neither answered nor closed"),
    }
}

/// An ng WebSocket, or the HTTP status that refused it.
async fn ng(
    addr: SocketAddr,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>, u16> {
    match tokio_tungstenite::connect_async(format!("ws://{addr}/ng")).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status().as_u16()),
        Err(e) => panic!("ng: {e}"),
    }
}

#[tokio::test]
async fn an_address_holds_so_many_connections_across_both_wires() {
    let td = tempfile::tempdir().unwrap();
    let server = start(td.path(), "connections_per_addr = 3\nreconnect_seconds = 0").await;
    let first = classic(server.legacy).await.expect("the first");
    let _second = classic(server.legacy).await.expect("the second");
    let _third = ng(server.ng).await.expect("the third, on the other wire");
    // The fourth, on either wire: the classic one is closed unanswered,
    // as mhxd closes one past `conn_max`, and the ng one refused.
    assert!(classic(server.legacy).await.is_none(), "a fourth, classic");
    assert_eq!(ng(server.ng).await.err(), Some(429), "a fourth, ng");
    // A place freed is a place taken.
    drop(first);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while classic(server.legacy).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn past_its_burst_an_address_connects_no_faster_than_the_rate() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 3\nreconnect_seconds = 60",
    )
    .await;
    for _ in 0..3 {
        drop(classic(server.legacy).await.expect("within the burst"));
    }
    // Every connection closed, and still no fourth for a minute.
    assert!(classic(server.legacy).await.is_none(), "classic");
    assert_eq!(ng(server.ng).await.err(), Some(429), "ng");
}

#[tokio::test]
async fn a_tls_handshake_holds_its_place_from_accept() {
    let td = tempfile::tempdir().unwrap();
    let server = start(td.path(), "connections_per_addr = 2\nreconnect_seconds = 0").await;
    // Two connections that never begin their handshakes: counted from
    // the moment they are accepted, so one address cannot fill the
    // server's handshake slots, which are shared by every address.
    let _a = TcpStream::connect(server.tls).await.unwrap();
    let _b = TcpStream::connect(server.tls).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut third = TcpStream::connect(server.tls).await.unwrap();
    assert!(
        closed_at_once(&mut third).await,
        "a third is closed at accept, not left to time its handshake out"
    );
    assert!(
        classic(server.legacy).await.is_none(),
        "nor one on the plain port"
    );
    // A place freed is a place taken, and a finished handshake counts
    // once rather than again when its session begins.
    drop(_a);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while classic_tls(&server).await.is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the place never came back"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn an_exempt_address_is_not_limited() {
    // Loopback exempted by name, beside a block it is not in, with limits
    // that would otherwise refuse a second connection.
    let td = tempfile::tempdir().unwrap();
    let server = start_exempting(
        td.path(),
        "[\"192.0.2.0/24\", \"127.0.0.1\"]",
        "connections_per_addr = 1\nreconnect_seconds = 60",
    )
    .await;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(classic(server.legacy).await.expect("127.0.0.1 is exempt"));
    }
    let _ws = ng(server.ng).await.expect("on the ng wire too");
    classic_tls(&server).await.expect("and on the TLS port");

    // The default config: loopback exempt.
    let td = tempfile::tempdir().unwrap();
    let d = td.path().display();
    let path = td.path().join("hxd-ng.toml");
    std::fs::write(
        &path,
        format!("[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[limits]\nconnections_per_addr = 1\n"),
    )
    .unwrap();
    let config = hxd::Config::load(&path).unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let legacy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = legacy.local_addr().unwrap();
    tokio::spawn(hxd_session::serve(legacy, ctx));
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(classic(addr).await.expect("loopback is exempt by default"));
    }
}

// --- Accounts ----------------------------------------------------------

/// Accounts `person0` up to `person{n-1}`, each with password `pw` and
/// nothing else, beside the ones the server bootstrapped.
fn people(dir: &Path, n: usize) {
    let accounts = dir.join("accounts");
    for i in 0..n {
        hxd::put_account(
            accounts.join(format!("person{i}.toml")),
            format!("name = \"Person {i}\"\npassword = \"pw\"\n[access]\nread_chat = true\n"),
        )
        .unwrap();
    }
}

/// A 1.2-style password login: the session, or the error text it was
/// refused with.
async fn classic_person(addr: SocketAddr, login: &str) -> Result<legacy::Client, String> {
    let mut c = legacy::Client::connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let l = legacy::Login {
        version: 0,
        ..legacy::Login::account(login, login, "pw")
    };
    match c.login(&l).await {
        Ok(_) => Ok(c),
        Err(hxd_testclient::Error::Refused { text, .. }) => Err(text),
        Err(e) => panic!("classic login: {e}"),
    }
}

/// An ng password login: the socket and its reply.
async fn ng_person(addr: SocketAddr, login: &str) -> (Ws, Value) {
    let mut ws = ng(addr).await.expect("admitted");
    let reply = ask(
        &mut ws,
        1,
        "login",
        json!({ "login": login, "password": "pw" }),
    )
    .await;
    (ws, reply)
}

/// Retry `f` until it answers `Some`, as a client whose place has not
/// yet come back would, for a few seconds at most.
async fn eventually<T, F: std::future::Future<Output = Option<T>>>(
    what: &str,
    mut f: impl FnMut() -> F,
) -> T {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Carrier-grade NAT puts many people behind one address. Each of them
/// who logs in stops counting against it, on either wire, so however
/// many there are none is refused for the others; the address's places
/// are still there for connections nobody has vouched for. A guest is
/// one of those, and is held to them as before. (How fast the address
/// may connect is not given back at login, so this server holds it to
/// no rate: the rate is the unit tests' to show.)
#[tokio::test]
async fn people_behind_one_address_are_not_held_to_its_connection_cap() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 2\nreconnect_seconds = 0\nhttp_connections_per_addr = 2",
    )
    .await;
    people(td.path(), 6);
    let mut held = Vec::new();
    let mut sockets = Vec::new();
    for i in 0..3 {
        held.push(
            classic_person(server.legacy, &format!("person{i}"))
                .await
                .expect("a person on the classic wire"),
        );
        let (ws, reply) = ng_person(server.ng, &format!("person{}", i + 3)).await;
        assert!(
            reply.get("ok").is_some(),
            "a person on the ng wire: {reply}"
        );
        sockets.push(ws);
    }
    // Six people in, three on each wire, past every per-address count
    // there is, and the address still has its own places.
    let _guest = classic_guest(server.legacy, "guest one").await;
    let _ng_guest = ng_guest(server.ng, "guest two").await;
    assert!(
        classic(server.legacy).await.is_none(),
        "a third guest, classic"
    );
    assert_eq!(ng(server.ng).await.err(), Some(429), "a third guest, ng");
}

/// An account holds so many connections, from wherever they come, and a
/// login past it is refused with a reason on either wire. A detached ng
/// session holds none, and resuming it takes one like a login does.
#[tokio::test]
async fn an_account_holds_so_many_connections_on_both_wires() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\nconnections_per_account = 2",
    )
    .await;
    people(td.path(), 1);
    let (ws, reply) = ng_person(server.ng, "person0").await;
    let hello = reply["ok"].clone();
    assert!(hello["detach"].is_object(), "it may detach: {reply}");
    let _first = classic_person(server.legacy, "person0")
        .await
        .expect("the second");
    let text = classic_person(server.legacy, "person0")
        .await
        .err()
        .expect("a third, classic");
    assert!(text.contains("already connected"), "{text}");
    let (_refused, reply) = ng_person(server.ng, "person0").await;
    assert_eq!(
        reply["error"]["code"], "too_many_connections",
        "a third, ng: {reply}"
    );
    // A dropped socket leaves its session detached, and holding nothing.
    drop(ws);
    let second = eventually("the detached session's place never came back", || async {
        classic_person(server.legacy, "person0").await.ok()
    })
    .await;
    let resume = || async {
        let mut ws = ng(server.ng).await.expect("admitted");
        let reply = ask(
            &mut ws,
            1,
            "resume",
            json!({ "session": hello["session"], "token": hello["token"], "last_seq": 0 }),
        )
        .await;
        (ws, reply)
    };
    let (_ws, reply) = resume().await;
    assert_eq!(
        reply["error"]["code"], "too_many_connections",
        "a resume past the cap: {reply}"
    );
    drop(second);
    let (_ws, reply) = eventually("the resume never found a place", || async {
        let (ws, reply) = resume().await;
        (reply["error"]["code"] != "too_many_connections").then_some((ws, reply))
    })
    .await;
    // Attached either way: replayed, or told to sync.
    assert!(
        reply.get("ok").is_some() || reply["error"]["code"] == "resync_required",
        "resumed: {reply}"
    );
}

/// An account logs in no faster than its own rate, from an exempt
/// address too, and a login past it is told so on either wire: in the
/// classic login's error text, and as `rate_limited` with how long to
/// wait on ng.
#[tokio::test]
async fn an_account_logging_in_too_often_is_told_to_wait_on_both_wires() {
    let td = tempfile::tempdir().unwrap();
    let server = start_exempting(
        td.path(),
        "[\"127.0.0.0/8\", \"::1\"]",
        "reconnect_seconds = 600\nconnections_per_account = 2",
    )
    .await;
    people(td.path(), 2);
    let first = classic_person(server.legacy, "person0")
        .await
        .expect("the first");
    let (second, reply) = ng_person(server.ng, "person0").await;
    assert!(reply.get("ok").is_some(), "the second: {reply}");
    drop((first, second));
    // Both places come back when those two close; the burst does not.
    let text = eventually("the account's places never came back", || async {
        classic_person(server.legacy, "person0")
            .await
            .err()
            .filter(|t| !t.contains("already connected"))
    })
    .await;
    assert!(text.contains("too often"), "a third, classic: {text}");
    let (_refused, reply) = ng_person(server.ng, "person0").await;
    assert_eq!(
        reply["error"]["code"], "rate_limited",
        "a third, ng: {reply}"
    );
    let wait = reply["error"]["retry_after"].as_u64().expect("how long");
    assert!(wait > 0 && wait <= 600, "{reply}");
    // Another account behind the same address has its own.
    classic_person(server.legacy, "person1")
        .await
        .expect("another account");
}

/// A login that finds every password check taken, as one beside the
/// identity endpoints' checks can, is refused as busy on both wires, as
/// one past `logins_in_flight` is, never as a server error.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_finding_the_password_checks_full_is_told_busy_on_both_wires() {
    let td = tempfile::tempdir().unwrap();
    let server = start_exempting(
        td.path(),
        "[\"127.0.0.0/8\", \"::1\"]",
        "[server]\nlogins_in_flight = 1",
    )
    .await;
    const TRIES: usize = 40;
    people(td.path(), 2 * TRIES + 1);
    // Many more checks than the verifier takes, each taken again as soon
    // as it is done, so a login finds no place but by a narrow chance.
    // Stopped and joined however the test ends, so a failure leaves no
    // thread spending password checks under the tests after it.
    struct Fillers(
        Arc<std::sync::atomic::AtomicBool>,
        Vec<std::thread::JoinHandle<()>>,
    );
    impl Drop for Fillers {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            for f in self.1.drain(..) {
                let _ = f.join();
            }
        }
    }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fillers: Vec<_> = (0..4 * (hxd_core::accounts::verify_running() + 1))
        .map(|_| {
            let (auth, stop) = (server.auth.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let proof = hxd_core::Proof::Plain(b"pw");
                    let _ = auth.authenticate(&format!("person{}", 2 * TRIES), proof);
                }
            })
        })
        .collect();
    let fillers = Fillers(stop, fillers);
    let (mut classic, mut ng) = (false, false);
    for i in 0..TRIES {
        match classic_person(server.legacy, &format!("person{i}")).await {
            Err(text) if text.contains("busy") => classic = true,
            Err(text) => panic!("classic: {text}"),
            Ok(_) => {}
        }
        let (_ws, reply) = ng_person(server.ng, &format!("person{}", TRIES + i)).await;
        match reply["error"]["code"].as_str() {
            Some("rate_limited") => {
                assert!(reply["error"]["retry_after"].as_u64().is_some(), "{reply}");
                ng = true;
            }
            Some(_) => panic!("ng: {reply}"),
            None => {}
        }
        if classic && ng {
            break;
        }
    }
    drop(fillers);
    assert!(
        classic && ng,
        "a busy refusal on each wire: {classic}, {ng}"
    );
}

// --- Flooding ----------------------------------------------------------

use futures_util::{SinkExt, StreamExt};
use hxd_session::frame::{pack_frame, read_frame};
use hxproto::messages::tag;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

const HDR_TASK: u32 = 0x0001_0000;
const HDR_LOGIN: u32 = 0x6b;
const HDR_CHAT: u32 = 0x69;

/// A 1.2-style guest login: no version, so no agreement to answer.
async fn classic_guest(addr: SocketAddr, nick: &str) -> TcpStream {
    let mut s = classic(addr).await.expect("admitted");
    let login = pack_frame(
        HDR_LOGIN,
        1,
        0,
        &[
            (tag::NAME, nick.as_bytes().to_vec()),
            (tag::ICON, 1u16.to_be_bytes().to_vec()),
        ],
    );
    s.write_all(&login).await.unwrap();
    loop {
        let f = timeout(Duration::from_secs(5), read_frame(&mut s))
            .await
            .unwrap()
            .unwrap();
        if f.ty == HDR_TASK && f.trans == 1 {
            assert_eq!(f.flag, 0, "login failed");
            return s;
        }
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn ng_guest(addr: SocketAddr, nick: &str) -> (Ws, Value) {
    let mut ws = ng(addr).await.expect("admitted");
    let login = json!({ "id": 1, "req": "login", "params": { "nick": nick } });
    ws.send(Message::Text(login.to_string())).await.unwrap();
    let hello = next_reply(&mut ws, 1).await;
    (ws, hello["ok"].clone())
}

async fn next_reply(ws: &mut Ws, id: u64) -> Value {
    loop {
        let Message::Text(t) = ws.next().await.unwrap().unwrap() else {
            continue;
        };
        let v: Value = serde_json::from_str(&t).unwrap();
        if v["reply"] == id {
            return v;
        }
    }
}

/// An event of this kind matching `pred`, skipping the rest.
async fn event(ws: &mut Ws, ev: &str, pred: impl Fn(&Value) -> bool) -> Value {
    loop {
        let msg = timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap_or_else(|_| panic!("no {ev}"))
            .unwrap()
            .unwrap();
        let Message::Text(t) = msg else { continue };
        let v: Value = serde_json::from_str(&t).unwrap();
        if v["ev"] == ev && pred(&v["data"]) {
            return v["data"].clone();
        }
    }
}

const HDR_CHAT_PUSH: u32 = 0x6a;
const HDR_USER_GETLIST: u32 = 0x12c;

fn chat_frame(trans: u32, text: &str) -> Vec<u8> {
    pack_frame(HDR_CHAT, trans, 0, &[(tag::BODY, text.as_bytes().to_vec())])
}

/// A chat push as a classic client reads it: the body, the uid it names,
/// and the chat id when it is a private chat's.
struct Push {
    body: Vec<u8>,
    uid: u32,
    cid: Option<u32>,
}

/// The next chat push, skipping every other frame.
async fn chat_push(s: &mut TcpStream) -> Push {
    loop {
        let f = timeout(Duration::from_secs(5), read_frame(s))
            .await
            .expect("no chat push")
            .unwrap();
        if f.ty != HDR_CHAT_PUSH {
            continue;
        }
        let mut push = Push {
            body: Vec::new(),
            uid: 0,
            cid: None,
        };
        for c in f.chunks() {
            match c.tag {
                tag::BODY => push.body = c.data.to_vec(),
                tag::UID => push.uid = c.as_uint(),
                tag::CHAT_ID => push.cid = Some(c.as_uint()),
                _ => {}
            }
        }
        return push;
    }
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// The uid an ng watcher sees `nick` join as.
async fn joined_uid(ws: &mut Ws, nick: &str) -> u32 {
    let data = event(ws, "user_joined", |d| d["user"]["nick"] == nick).await;
    data["user"]["uid"].as_u64().unwrap() as u32
}

/// The server closes `s`: whatever it had left to say, then EOF.
async fn closed(s: &mut TcpStream) {
    let mut rest = Vec::new();
    let r = timeout(Duration::from_secs(5), s.read_to_end(&mut rest)).await;
    assert!(r.is_ok(), "the connection was not closed");
}

/// mhxd's `chat_max`: every line of a multi-line send counts, the send
/// that crosses the limit is refused whole, and the room hears mhxd's
/// `\r *** X was kicked for chat spamming` from the spammer — once,
/// however much more it had in flight.
#[tokio::test]
async fn a_user_past_its_chat_lines_is_kicked_once_and_the_room_told() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\n\
         chat_lines = 3\nchat_seconds = 60\nspam_points = 0",
    )
    .await;
    let (mut ng_watcher, _) = ng_guest(server.ng, "ngwatcher").await;
    let mut watcher = classic_guest(server.legacy, "watcher").await;
    let mut spammer = classic_guest(server.legacy, "spammer").await;
    let uid = joined_uid(&mut ng_watcher, "spammer").await;

    // Two lines, then two more: the fourth line is one past the limit.
    // And a burst behind it, already on the wire.
    let mut burst = chat_frame(2, "one\rtwo");
    burst.extend(chat_frame(3, "three\rfour"));
    for i in 0..40 {
        burst.extend(chat_frame(4 + i, &format!("buy now {i}")));
    }
    spammer.write_all(&burst).await.unwrap();

    let first = chat_push(&mut watcher).await;
    assert!(contains(&first.body, "one") && contains(&first.body, "two"));
    let notice = chat_push(&mut watcher).await;
    assert_eq!(
        notice.body, b"\r *** spammer was kicked for chat spamming",
        "mhxd's bytes, not a line of the send that crossed the limit"
    );
    assert_eq!(notice.uid, uid, "from the spammer, as mhxd sends it");
    assert_eq!(notice.cid, None, "into public chat, where it flooded");
    let heard = event(&mut ng_watcher, "notice", |d| {
        d["text"].as_str().is_some_and(|t| t.contains("spamming"))
    })
    .await;
    assert_eq!(heard["text"], "spammer was kicked for chat spamming");
    closed(&mut spammer).await;

    // Nothing more about it: a line of the watcher's own, after the
    // spammer is gone, is the next thing either watcher hears.
    watcher.write_all(&chat_frame(2, "sentinel")).await.unwrap();
    let next = chat_push(&mut watcher).await;
    assert!(contains(&next.body, "sentinel"), "{:?}", next.body);
    loop {
        let msg = timeout(Duration::from_secs(5), ng_watcher.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Text(t) = msg else { continue };
        let v: Value = serde_json::from_str(&t).unwrap();
        assert!(
            !(v["ev"] == "notice" && v["data"]["text"].as_str().unwrap().contains("spamming")),
            "a second notice: {v}"
        );
        if v["ev"] == "chat" && v["data"]["text"] == "sentinel" {
            break;
        }
    }
}

/// mhxd's `spam_max`: every classic transaction spends its price from
/// the window's budget, a user list 20 of 100, and the one that reaches
/// it is never answered; its sender is kicked and banned, and public
/// chat hears mhxd's announcement.
#[tokio::test]
async fn a_classic_user_past_its_spam_points_is_banned() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\n\
         spam_points = 100\nspam_seconds = 60\n[server]\nban_time = 60",
    )
    .await;
    let mut watcher = classic_guest(server.legacy, "watcher").await;
    let mut flooder = classic_guest(server.legacy, "flooder").await;
    let mut burst = Vec::new();
    for trans in 2..=9 {
        burst.extend(pack_frame(HDR_USER_GETLIST, trans, 0, &[]));
    }
    flooder.write_all(&burst).await.unwrap();
    let mut answered = Vec::new();
    loop {
        match timeout(Duration::from_secs(5), read_frame(&mut flooder)).await {
            Ok(Ok(f)) if f.ty == HDR_TASK => answered.push(f.trans),
            Ok(Ok(_)) => {}
            Ok(Err(_)) => break,
            Err(_) => panic!("the flooder was not disconnected"),
        }
    }
    assert_eq!(answered, [2, 3, 4, 5], "the fifth reaches 100 and is not");
    let notice = chat_push(&mut watcher).await;
    assert_eq!(
        notice.body,
        b"\r<flooder has been banned by flooder: spam_max exceeded: \
          100 >= 100, last transaction: 0x12c>"
            .as_slice()
    );
    assert!(
        classic(server.legacy).await.is_none(),
        "its address is banned"
    );
}

/// Lines sent in one go are each charged as they always were: the line
/// that reaches the budget is not heard, and those before it are, ahead
/// of the announcement.
#[tokio::test]
async fn a_burst_of_chat_past_its_spam_points_is_heard_up_to_the_kick() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\nchat_lines = 0\n\
         spam_points = 10\nspam_seconds = 60\n[server]\nban_time = 60",
    )
    .await;
    let mut watcher = classic_guest(server.legacy, "watcher").await;
    let mut spammer = classic_guest(server.legacy, "spammer").await;
    let mut burst = Vec::new();
    for i in 0..8 {
        burst.extend(chat_frame(2 + i, &format!("line {i}")));
    }
    spammer.write_all(&burst).await.unwrap();
    for i in 0..4 {
        let heard = chat_push(&mut watcher).await;
        assert!(
            contains(&heard.body, &format!("line {i}")),
            "{:?}",
            heard.body
        );
    }
    let notice = chat_push(&mut watcher).await;
    assert_eq!(
        notice.body,
        b"\r<spammer has been banned by spammer: spam_max exceeded: \
          10 >= 10, last transaction: 0x69>"
            .as_slice()
    );
    closed(&mut spammer).await;
}

/// The ng wire charges `msg` what mhxd charges a message, and answers
/// the one that reaches the budget `flooding` before the kick.
#[tokio::test]
async fn an_ng_user_past_its_spam_points_is_refused_flooding_and_banned() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\n\
         spam_points = 10\nspam_seconds = 60\n[server]\nban_time = 60",
    )
    .await;
    let (mut watcher, _) = ng_guest(server.ng, "watcher").await;
    let (mut sender, hello) = ng_guest(server.ng, "sender").await;
    let to = hello["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["nick"] == "watcher")
        .unwrap()["uid"]
        .clone();
    for id in 2..=5 {
        let msg = json!({ "id": id, "req": "msg", "params": { "to": to, "text": "hi" } });
        sender.send(Message::Text(msg.to_string())).await.unwrap();
        assert!(next_reply(&mut sender, id).await.get("ok").is_some());
    }
    let msg = json!({ "id": 6, "req": "msg", "params": { "to": to, "text": "hi" } });
    sender.send(Message::Text(msg.to_string())).await.unwrap();
    let refused = next_reply(&mut sender, 6).await;
    assert_eq!(refused["error"]["code"], "flooding", "{refused}");
    event(&mut sender, "kicked", |_| true).await;
    let notice = event(&mut watcher, "notice", |d| {
        d["text"].as_str().is_some_and(|t| t.contains("spam_max"))
    })
    .await;
    assert_eq!(
        notice["text"],
        "sender has been banned by sender: spam_max exceeded: 10 >= 10, last transaction: 0x6c"
    );
}

// --- Requests ----------------------------------------------------------

const HDR_USER_CHANGE: u32 = 0x130;

/// A request's reply, sent and awaited.
async fn ask(ws: &mut Ws, id: u64, req: &str, params: Value) -> Value {
    let msg = json!({ "id": id, "req": req, "params": params });
    ws.send(Message::Text(msg.to_string())).await.unwrap();
    timeout(Duration::from_secs(5), next_reply(ws, id))
        .await
        .unwrap_or_else(|_| panic!("no reply to {req}"))
}

/// A nick change on the ng wire costs what mhxd charges a User Change,
/// 20 points, so a guest renaming itself at socket speed is banned
/// rather than telling everyone present each time; and so does `signs`,
/// which everyone is told of as one, charged before it is refused as a
/// rename is.
#[tokio::test]
async fn an_ng_nick_flood_spends_spam_points_and_is_banned() {
    let rename = |id: u64| json!({ "nick": format!("n{id}") });
    let signs = |_: u64| json!({ "signs": "default" });
    for (req, params, answered, banned) in [
        ("nick", &rename as &dyn Fn(u64) -> Value, None, "n5"),
        ("signs", &signs, Some("unknown_method"), "renamer"),
    ] {
        let td = tempfile::tempdir().unwrap();
        let server = start(
            td.path(),
            "connections_per_addr = 0\nreconnect_seconds = 0\n\
             spam_points = 100\nspam_seconds = 60\n[server]\nban_time = 60",
        )
        .await;
        let (mut watcher, _) = ng_guest(server.ng, "watcher").await;
        let (mut renamer, _) = ng_guest(server.ng, "renamer").await;
        for id in 2..=5 {
            let reply = ask(&mut renamer, id, req, params(id)).await;
            assert_eq!(reply["error"]["code"].as_str(), answered, "{req}: {reply}");
        }
        let refused = ask(&mut renamer, 6, req, params(6)).await;
        assert_eq!(refused["error"]["code"], "flooding", "{req}: {refused}");
        event(&mut renamer, "kicked", |_| true).await;
        let notice = event(&mut watcher, "notice", |d| {
            d["text"].as_str().is_some_and(|t| t.contains("spam_max"))
        })
        .await;
        assert_eq!(
            notice["text"],
            format!(
                "{banned} has been banned by {banned}: spam_max exceeded: 100 >= 100, \
                 last transaction: 0x130"
            ),
            "{req}"
        );
    }
}

/// A nick or icon change that changes nothing tells nobody, on either
/// wire: the watcher's next `user_changed` for each is the real change
/// that followed it.
#[tokio::test]
async fn a_nick_that_changes_nothing_is_not_told() {
    let td = tempfile::tempdir().unwrap();
    let server = start(td.path(), "connections_per_addr = 0\nreconnect_seconds = 0").await;
    let (mut watcher, _) = ng_guest(server.ng, "watcher").await;

    let (mut same, _) = ng_guest(server.ng, "same").await;
    let uid = joined_uid(&mut watcher, "same").await;
    let ok = ask(&mut same, 2, "nick", json!({ "nick": "same" })).await;
    assert!(ok.get("ok").is_some(), "{ok}");
    ask(&mut same, 3, "nick", json!({ "nick": "renamed" })).await;
    let changed = event(&mut watcher, "user_changed", |d| d["user"]["uid"] == uid).await;
    assert_eq!(changed["user"]["nick"], "renamed", "the no-op was told");

    let mut classic_same = classic_guest(server.legacy, "old").await;
    let uid = joined_uid(&mut watcher, "old").await;
    let change = |trans, nick: &str| {
        pack_frame(
            HDR_USER_CHANGE,
            trans,
            0,
            &[
                (tag::NAME, nick.as_bytes().to_vec()),
                (tag::ICON, 1u16.to_be_bytes().to_vec()),
            ],
        )
    };
    classic_same.write_all(&change(2, "old")).await.unwrap();
    classic_same.write_all(&change(3, "new")).await.unwrap();
    let changed = event(&mut watcher, "user_changed", |d| d["user"]["uid"] == uid).await;
    assert_eq!(changed["user"]["nick"], "new", "the classic no-op was told");
}

/// One account's news posts are held to `news_posts`, and the one past
/// it is answered `rate_limited` with how long to wait. A post refused
/// for what it says costs none of them.
#[tokio::test]
async fn an_account_past_its_news_posts_is_told_how_long_to_wait() {
    let td = tempfile::tempdir().unwrap();
    let accounts = td.path().join("accounts");
    std::fs::create_dir_all(&accounts).unwrap();
    hxd::put_account(
        accounts.join("writer.toml"),
        "name = \"writer\"\npassword = \"pw\"\n[access]\nread_news = true\n\
         post_news = true\ncreate_categories = true\n",
    )
    .unwrap();
    let d = td.path().display();
    let server = start(
        td.path(),
        &format!(
            "connections_per_addr = 0\nreconnect_seconds = 0\nspam_points = 0\n\
             news_posts = 2\nnews_post_seconds = 600\n[news]\ndb = \"{d}/news.db\""
        ),
    )
    .await;
    let mut ws = ng(server.ng).await.expect("admitted");
    let login = ask(
        &mut ws,
        1,
        "login",
        json!({ "login": "writer", "password": "pw" }),
    )
    .await;
    assert!(login.get("ok").is_some(), "{login}");
    let made = ask(
        &mut ws,
        2,
        "news_node_create",
        json!({ "kind": "category", "name": "General" }),
    )
    .await;
    let category = made["ok"]["node"]["id"].as_u64().expect("a category");
    let post =
        |n: u64| json!({ "category": category, "subject": format!("post {n}"), "body": "hi" });
    let untitled = json!({ "category": category, "subject": "", "body": "hi" });
    let bad = ask(&mut ws, 3, "news_post", untitled).await;
    assert_eq!(bad["error"]["code"], "bad_request", "{bad}");
    for id in 4..=5 {
        let ok = ask(&mut ws, id, "news_post", post(id)).await;
        assert!(
            ok.get("ok").is_some(),
            "the refused one was given back: {ok}"
        );
    }
    let refused = ask(&mut ws, 6, "news_post", post(6)).await;
    assert_eq!(refused["error"]["code"], "rate_limited", "{refused}");
    // One post each 300 s, less what a slow runner took to get here:
    // not the whole bucket's 600, and not a wait that has run out.
    let wait = refused["error"]["retry_after"].as_u64().unwrap();
    assert!(
        (290..=300).contains(&wait),
        "one post each 300 s: {refused}"
    );
    // A delay, not a kick: the connection goes on.
    let ok = ask(&mut ws, 7, "ping", json!({})).await;
    assert!(ok.get("ok").is_some(), "{ok}");
}

/// Past its request limit an ng session is answered `rate_limited`
/// with how long to wait, and after that wait it is served again.
#[tokio::test]
async fn the_request_limit_answers_rate_limited_then_recovers() {
    let td = tempfile::tempdir().unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\n\
         ng_requests = 4\nng_request_seconds = 12",
    )
    .await;
    let (mut ws, _) = ng_guest(server.ng, "asker").await;
    // Sent together, and a token earned back only every three seconds,
    // so the fifth finds the bucket empty however slowly the first four
    // are served.
    let mut burst = Vec::new();
    for id in 2..=6 {
        burst.push(json!({ "id": id, "req": "ping" }).to_string());
    }
    for text in burst {
        ws.send(Message::Text(text)).await.unwrap();
    }
    for id in 2..=5 {
        let ok = next_reply(&mut ws, id).await;
        assert!(ok.get("ok").is_some(), "{ok}");
    }
    let refused = next_reply(&mut ws, 6).await;
    assert_eq!(refused["error"]["code"], "rate_limited", "{refused}");
    let wait = refused["error"]["retry_after"].as_u64().unwrap();
    assert!((1..=3).contains(&wait), "{refused}");
    tokio::time::sleep(Duration::from_secs(wait)).await;
    let ok = ask(&mut ws, 7, "ping", json!({})).await;
    assert!(ok.get("ok").is_some(), "served again after the wait: {ok}");
}

/// The request limit is the session's, not the connection's: a client
/// that spends it, drops its socket and resumes finds it as it left it,
/// rather than a full one bought by reconnecting.
#[tokio::test]
async fn the_request_limit_survives_a_resume() {
    let td = tempfile::tempdir().unwrap();
    let accounts = td.path().join("accounts");
    std::fs::create_dir_all(&accounts).unwrap();
    hxd::put_account(
        accounts.join("asker.toml"),
        "name = \"asker\"\npassword = \"pw\"\n[access]\nsend_chat = true\n",
    )
    .unwrap();
    let server = start(
        td.path(),
        "connections_per_addr = 0\nreconnect_seconds = 0\n\
         ng_requests = 4\nng_request_seconds = 60",
    )
    .await;
    let mut ws = ng(server.ng).await.expect("admitted");
    let login = ask(
        &mut ws,
        1,
        "login",
        json!({ "login": "asker", "password": "pw" }),
    )
    .await;
    let hello = login["ok"].clone();
    assert!(hello["detach"].is_object(), "it may detach: {login}");
    let (session, token) = (hello["session"].clone(), hello["token"].clone());
    for id in 2..=5 {
        let ok = ask(&mut ws, id, "ping", json!({})).await;
        assert!(ok.get("ok").is_some(), "{ok}");
    }
    let refused = ask(&mut ws, 6, "ping", json!({})).await;
    assert_eq!(refused["error"]["code"], "rate_limited", "{refused}");
    drop(ws);

    let mut ws = ng(server.ng).await.expect("admitted");
    let resumed = ask(
        &mut ws,
        1,
        "resume",
        json!({ "session": session, "token": token, "last_seq": 0 }),
    )
    .await;
    assert!(resumed.get("ok").is_some(), "{resumed}");
    let refused = ask(&mut ws, 2, "ping", json!({})).await;
    assert_eq!(
        refused["error"]["code"], "rate_limited",
        "a resume starts no fresh bucket: {refused}"
    );
    let wait = refused["error"]["retry_after"].as_u64().unwrap();
    assert!((1..=15).contains(&wait), "{refused}");
}

/// The per-address bound on requests is kept under a secret the server
/// keeps beside its inbox, so a restart neither forgets what an address
/// has sent nor lets another account behind it start again.
#[tokio::test]
async fn requests_per_address_outlasts_a_restart() {
    let td = tempfile::tempdir().unwrap();
    let accounts = td.path().join("accounts");
    std::fs::create_dir_all(&accounts).unwrap();
    for login in ["alice", "bob", "dave", "erin"] {
        hxd::put_account(
            accounts.join(format!("{login}.toml")),
            format!(
                "name = \"{login}\"\npassword = \"pw\"\n[access]\nsend_msgs = true\n\
                 messaging = true\n"
            ),
        )
        .unwrap();
    }
    let d = td.path().display();
    let limits = format!(
        "connections_per_addr = 0\nreconnect_seconds = 0\nrequests_per_address = 1\n\
         [inbox]\ndb = \"{d}/hx.db\"\n[messaging]\nenabled = true"
    );
    let ask_friend = |addr: SocketAddr, login: &'static str, to: &'static str| async move {
        let mut ws = ng(addr).await.expect("admitted");
        let hello = ask(
            &mut ws,
            1,
            "login",
            json!({ "login": login, "password": "pw", "messaging": true }),
        )
        .await;
        assert!(hello.get("ok").is_some(), "{hello}");
        ask(&mut ws, 2, "friend_add", json!({ "login": to })).await
    };

    let first = start(td.path(), &limits).await;
    let asked = ask_friend(first.ng, "alice", "dave").await;
    assert_eq!(asked["ok"]["state"], "pending_out", "{asked}");
    first.stop().await;

    let second = start(td.path(), &limits).await;
    let refused = ask_friend(second.ng, "bob", "erin").await;
    assert_eq!(refused["error"]["code"], "quota_exceeded", "{refused}");
}

/// Get Emoji (714) is rationed per session: a burst a client opening a
/// busy chat fetches at once, then two a second, refused `RateLimited`
/// past it and never charged spam points, which at mhxd's price would
/// ban the client a tenth of the way through its burst.
#[tokio::test]
async fn get_emoji_is_held_to_its_burst_and_then_its_rate() {
    use hxd_core::emoji::{EmojiStore, NewEmojiName};
    use hxd_session::emoji::{DATA_EMOJI_ID, DATA_EMOJI_IMAGE, GET_CATALOG, GET_EMOJI};
    use hxd_session::structured::DATA_CHAT_REASON;
    let td = tempfile::tempdir().unwrap();
    let d = td.path().display();
    let server = start(
        td.path(),
        &format!(
            "connections_per_addr = 0\nreconnect_seconds = 0\n\
             spam_points = 100\nspam_seconds = 60\n\
             [inbox]\ndb = \"{d}/hx.db\"\n[emoji]\nenabled = true"
        ),
    )
    .await;
    let store = hxd_store_sqlite::SqliteStore::open(
        td.path().join("hx.db"),
        hxd_store_sqlite::Synchronous::Normal,
    )
    .unwrap();
    let party = NewEmojiName::parse("party").unwrap();
    let image = hxd_core::emoji::conformance::image(2);
    store
        .add(&party, &image, std::time::SystemTime::now(), 10)
        .unwrap();
    server.core.emoji_reload().unwrap();
    let login = legacy::Login {
        caps: Some(1 << 20 | 1 << 1),
        ..legacy::Login::guest("fetcher")
    };
    let mut c = legacy::Client::login_at(server.legacy, &login)
        .await
        .unwrap();
    let fetch = [(DATA_EMOJI_ID, 1u32.to_be_bytes().to_vec())];
    let mut sent = Vec::new();
    // Past the burst by more than the rate could refill while they are
    // answered.
    for _ in 0..110 {
        sent.push(c.send(GET_EMOJI, &fetch).await.unwrap());
    }
    for _ in 0..30 {
        sent.push(c.send(GET_CATALOG, &[]).await.unwrap());
    }
    let mut answered = Vec::new();
    for trans in sent {
        answered.push(c.reply(trans).await.expect("never kicked for it"));
    }
    let fetched = |f: &legacy::Frame| !f.is_error() && f.chunk(DATA_EMOJI_IMAGE).is_some();
    assert!(answered[..100].iter().all(fetched), "the burst");
    let past = &answered[100..110];
    let refused: Vec<_> = past.iter().filter(|f| f.is_error()).collect();
    assert!(refused.len() > past.len() / 2, "then refused");
    assert!(
        refused.iter().all(|f| f.uint(DATA_CHAT_REASON) == Some(6)),
        "RateLimited"
    );
    assert!(
        answered[110..].iter().all(|f| !f.is_error()),
        "713 unrationed"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    let again = c.call(GET_EMOJI, &fetch).await;
    assert!(again.as_ref().is_ok_and(fetched), "and then the rate");
}
