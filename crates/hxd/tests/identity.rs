//! Identity end-to-end (`docs/hotline-ng-auth.md` §5–§8): the
//! HTTP endpoints on the ng listener, a transport token redeemed at
//! upgrade on both WebSocket paths, and what the roster then shows.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, Stream, StreamExt};
use hl_identity::{
    cert, Card, DeviceCert, DeviceKey, IdentityKey, LoginProof, ServerChallenge, ServerKey,
};
use hxd_core::push::PushStore;
use hxd_core::Core;
use hxd_ng_session::{IdentityConfig, IdentityState, NgConfig, NgCtx, Registry, TunnelSink};
use hxd_session::frame::{pack_frame, Frame};
use hxd_session::{ServerConfig, ServerCtx};
use hxproto::messages::tag;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

thread_local! {
    /// The switches of the next server started on this thread, if it is
    /// to have a backend a test steers.
    static BACKEND: std::cell::RefCell<Option<Arc<Switches>>> =
        const { std::cell::RefCell::new(None) };
}

type Change = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Switches {
    /// Whether every read fails.
    down: std::sync::atomic::AtomicBool,
    /// Run once a login has next read its account by its password, or by
    /// its key where the first says so.
    after_read: std::sync::Mutex<Option<(bool, Change)>>,
}

/// The store's accounts, steered by `switches`.
struct Flaky {
    inner: Arc<hxd_core::accounts::Accounts>,
    switches: Arc<Switches>,
}

impl Flaky {
    fn check(&self) -> Result<(), hxd_core::AuthError> {
        match self
            .switches
            .down
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            true => Err(hxd_core::AuthError::Backend("the backend is down".into())),
            false => Ok(()),
        }
    }

    fn after_read(&self, by_key: bool) {
        let mut armed = self.switches.after_read.lock().unwrap();
        if let Some((_, then)) = armed.take_if(|(key, _)| *key == by_key) {
            then();
        }
    }
}

impl hxd_core::AuthBackend for Flaky {
    fn authenticate(
        &self,
        login: &str,
        proof: hxd_core::Proof<'_>,
    ) -> Result<hxd_core::Account, hxd_core::AuthError> {
        self.check()?;
        self.inner.authenticate(login, proof)
    }
    fn authenticate_stamped(
        &self,
        login: &str,
        proof: hxd_core::Proof<'_>,
    ) -> Result<hxd_core::StampedAccount, hxd_core::AuthError> {
        self.check()?;
        let read = self.inner.authenticate_stamped(login, proof);
        self.after_read(false);
        read
    }
    fn logins(&self) -> Result<Vec<String>, hxd_core::AuthError> {
        self.check()?;
        self.inner.logins()
    }
    fn lookup(&self, login: &str) -> Result<hxd_core::Account, hxd_core::AuthError> {
        self.check()?;
        self.inner.lookup(login)
    }
    fn find_by_fingerprint(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<hxd_core::Account>, hxd_core::AuthError> {
        self.check()?;
        self.inner.find_by_fingerprint(fingerprint)
    }
    fn find_by_fingerprint_stamped(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<hxd_core::StampedAccount>, hxd_core::AuthError> {
        self.check()?;
        let read = self.inner.find_by_fingerprint_stamped(fingerprint);
        self.after_read(true);
        read
    }
    fn link_identity(
        &self,
        login: &str,
        fingerprint: &[u8; 32],
        check: hxd_core::LinkCheck<'_>,
    ) -> Result<hxd_core::LinkOutcome, hxd_core::AuthError> {
        self.inner.link_identity(login, fingerprint, check)
    }
    fn unlink_identity(
        &self,
        fingerprint: &[u8; 32],
        check: hxd_core::LinkCheck<'_>,
    ) -> Result<hxd_core::UnlinkOutcome, hxd_core::AuthError> {
        self.inner.unlink_identity(fingerprint, check)
    }
    fn find_or_create_linked(
        &self,
        proposed: &str,
        name: &str,
        fingerprint: &[u8; 32],
        access: hxd_core::AccessBits,
        check: hxd_core::LinkCheck<'_>,
    ) -> Result<(hxd_core::Account, bool), hxd_core::AuthError> {
        self.inner
            .find_or_create_linked(proposed, name, fingerprint, access, check)
    }
    fn reserved_by(&self, name: &str) -> Result<Option<String>, hxd_core::AuthError> {
        self.check()?;
        self.inner.reserved_by(name)
    }
}

/// `login` as the server started in `dir` holds it.
fn held(dir: &tempfile::TempDir, login: &str) -> hxd_core::Account {
    hxd::account_at(dir.path().join("accounts"), login).unwrap()
}

/// The file `login` would have as the server holds it now: its name,
/// access bits as they resolve, roles and link, with `password` and
/// `identity` (the keys of `[identity]` beside the link) as given. What
/// it leaves out is the account's `[extra]` and its bits' own-or-role
/// origin, so use it on accounts that have none of either.
fn refile(dir: &tempfile::TempDir, login: &str, password: Option<&str>, identity: &str) -> String {
    let a = held(dir, login);
    let (names, raw) = hxd_core::access::names_of(a.access);
    let mut text = format!("name = {:?}\n", a.name);
    if !a.roles.is_empty() {
        text += &format!("roles = {:?}\n", a.roles);
    }
    if let Some(p) = password {
        text += &format!("password = {p:?}\n");
    }
    text += "[access]\n";
    for n in names {
        text += &format!("{n} = true\n");
    }
    if !raw.is_empty() {
        text += &format!("raw_bits = {raw:?}\n");
    }
    text += "[identity]\n";
    if let Some(fp) = a.identity.fingerprint {
        text += &format!("fingerprint = \"{}\"\n", hl_identity::Fingerprint(fp));
    }
    text + identity
}

/// The identity `login` links in the server started in `dir`.
fn linked_to(dir: &tempfile::TempDir, login: &str) -> Option<[u8; 32]> {
    held(dir, login).identity.fingerprint
}

const REQ_LOGIN: u32 = 0x6b;
const HDR_TASK: u32 = 0x0001_0000;
const HDR_SELFINFO: u32 = 0x162;

async fn start_server(dir: &Path) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_with(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
    )
    .await
}

async fn start_server_with(
    dir: &Path,
    cfg: IdentityConfig,
    trtp_login: hxd_session::TrtpLogin,
) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_full(dir, cfg, trtp_login, &[]).await
}

/// Same, with `[ng] trusted_proxies` set — the mTLS binding (§5.3).
async fn start_server_with_proxies(
    dir: &Path,
    cfg: IdentityConfig,
    proxies: &[&str],
) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_full(dir, cfg, hxd_session::TrtpLogin::Verify, proxies).await
}

/// Same, for a deployment whose proxy writes RFC 7239 `Forwarded`.
async fn start_server_forwarded(dir: &Path, proxies: &[&str]) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        proxies,
        false,
        hxd_ng_session::ForwardedHeader::Forwarded,
        Some(Default::default()),
        None,
        None,
        None,
        None,
    )
    .await
}

/// Same, with a durable inbox, so the obligations a link carries
/// (`docs/private-messages.md` §4) have something to act on.
async fn start_server_with_inbox(dir: &Path) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        true,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        None,
        None,
    )
    .await
}

/// `[identity] enroll = false`: identity is on, the mailbox is not.
async fn start_server_without_mailbox(dir: &Path) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        None,
        None,
        None,
        None,
        None,
    )
    .await
}

/// A server that advertises a web client, which is what makes `hlid`
/// draw a QR code and therefore draw a pairing secret (§5.6).
async fn start_server_with_web_client(dir: &Path) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        Some("http://{ng}/app/"),
        None,
        None,
        None,
    )
    .await
}

/// A mailbox with the ceilings turned down, so the bounded-table
/// behaviour is reachable without opening hundreds of sessions.
async fn start_server_with_small_mailbox(
    dir: &Path,
    cfg: hxd_ng_session::enroll::MailboxConfig,
) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(cfg),
        None,
        None,
        None,
        None,
    )
    .await
}

async fn start_server_full(
    dir: &Path,
    cfg: IdentityConfig,
    trtp_login: hxd_session::TrtpLogin,
    proxies: &[&str],
) -> (SocketAddr, SocketAddr, NgCtx) {
    start_server_inner(
        dir,
        cfg,
        trtp_login,
        proxies,
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        None,
        None,
    )
    .await
}

/// A device registry, and how to make the gateway sending to it, from
/// the registry as the core hands a gateway it, if there is one.
type Push = (
    Arc<hxd_core::push::MemoryDevices>,
    Option<Box<dyn FnOnce(Arc<dyn PushStore>) -> Arc<dyn hxd_core::notify::NotificationGateway>>>,
);

#[allow(clippy::too_many_arguments)]
async fn start_server_inner(
    dir: &Path,
    cfg: IdentityConfig,
    trtp_login: hxd_session::TrtpLogin,
    proxies: &[&str],
    inbox: bool,
    forwarded_header: hxd_ng_session::ForwardedHeader,
    enroll: Option<hxd_ng_session::enroll::MailboxConfig>,
    web_client: Option<&str>,
    push: Option<Push>,
    banner: Option<Arc<hxd_session::Banner>>,
    login_limits: Option<hxd_core::LoginLimits>,
) -> (SocketAddr, SocketAddr, NgCtx) {
    let accounts = dir.join("accounts");
    hxd_auth_file::FileAuth::bootstrap(&accounts).unwrap();
    std::fs::write(
        accounts.join("bob.toml"),
        "# hand-maintained\nname = \"Bob\"\npassword = \"s3cret\"\n[access]\nread_chat = true\nsend_chat = true\nsend_msgs = true\nuse_any_name = true\ndisconnect_users = true\n",
    )
    .unwrap();
    std::fs::write(
        accounts.join("locked.toml"),
        "name = \"Locked\"\npassword = \"pw\"\n[identity]\nallow_self_link = false\n",
    )
    .unwrap();
    std::fs::write(
        accounts.join("alice.toml"),
        "name = \"Alice\"\npassword = \"pw\"\n[access]\nread_chat = true\nsend_chat = true\nsend_msgs = true\nuse_any_name = true\n",
    )
    .unwrap();
    let store = hxd::accounts_on_store(dir, &accounts, None).unwrap();
    let auth: Arc<dyn hxd_core::AuthBackend> = match BACKEND.take() {
        Some(switches) => Arc::new(Flaky {
            inner: store.clone(),
            switches,
        }),
        None => store.clone(),
    };
    let directory: Arc<dyn hxd_core::AccountDirectory> = store.clone();
    let core = if inbox {
        let mail = hxd_store_sqlite::SqliteStore::open(dir.join("core.db"), Default::default());
        Core::new().with_inbox(
            Arc::new(mail.unwrap()),
            directory,
            hxd_core::InboxPolicy::default(),
        )
    } else {
        Core::new()
    };
    let has_push = push.is_some();
    let core = match push {
        Some((devices, None)) => core.with_devices(devices),
        Some((devices, Some(gateway))) => {
            let core = core.with_devices(devices);
            let store = core.push_store().unwrap();
            core.with_notifications(gateway(store))
        }
        None => core,
    };
    // Failed logins are counted by address and login, and loopback is
    // exempt from that by default — so a case that counts them takes
    // loopback off the list, and holds it to nothing else.
    let core = match login_limits {
        Some(l) => core
            .with_conn_limits(hxd_core::ConnLimits {
                per_addr: 0,
                per_v6_48: 0,
                reconnect: Duration::ZERO,
                per_account: 0,
                exempt: hxd_core::AddrSet::default(),
            })
            .with_login_limits(l),
        None => core,
    };
    let core = Arc::new(core.with_admin(store));
    hxd::serve_accounts(&accounts, &core);
    let legacy_ctx = ServerCtx {
        core: core.clone(),
        auth: auth.clone(),
        cfg: Arc::new(ServerConfig {
            name: "idtest".into(),
            version: 185,
            agreement: None,
            login_timeout: Duration::from_secs(5),
            ban_time: Duration::from_secs(60),
            caps: hxd_session::Caps::empty(),
            hope: None,
            mark_cleartext: true,
            stamp_queued: true,
            trtp_login,
            news: Default::default(),
        }),
        files: None,
        banner,
        device_proof: None,
    };
    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (legacy_addr, ng_addr) = (l1.local_addr().unwrap(), l2.local_addr().unwrap());
    // `{ng}` in a web-client URL is the ng listener's own address, which
    // is only knowable once it is bound. An operator's web client is
    // normally on the server's own origin, and since `hlid enroll` draws
    // a QR only for one that is, the harness has to be able to say so.
    let web_client = web_client.map(|w| w.replace("{ng}", &ng_addr.to_string()));
    // The name the tests reach the server by, which is likewise only
    // known now: a server with no names takes no `v = 2` proof. A test
    // that names hosts of its own keeps just those.
    let mut cfg = cfg;
    if cfg.hosts.is_empty() {
        cfg.hosts.push(ng_addr.to_string());
    }

    let identity = IdentityState::new(
        ServerKey::from_seed(&[0x55; 32]),
        cfg,
        auth.clone(),
        core.clone(),
    );
    let tunnel: Arc<dyn TunnelSink> = Arc::new(hxd::LegacyTunnel(legacy_ctx.clone()));
    let ng_ctx = NgCtx {
        core,
        auth,
        cfg: Arc::new(NgConfig {
            server_name: "idtest".into(),
            agreement: None,
            login_timeout: Duration::from_secs(5),
            grace: Duration::from_secs(300),
            max_detached_per_addr: 2,
            caps: Vec::new(),
            trusted_proxies: hxd_ng_session::TrustedProxies::parse(proxies).unwrap(),
            forwarded_header,
            web_client,
            ..Default::default()
        }),
        registry: Arc::new(Registry::new()),
        identity: Some(Arc::new(identity)),
        tunnel: Some(tunnel),
        enroll: enroll.map(|c| Arc::new(hxd_ng_session::enroll::Mailbox::new(c))),
        files: None,
        registrar: None,
        push: has_push.then(|| {
            Arc::new(hxd_ng_session::push::PushInfo {
                vapid: "BEl6…".into(),
                content: "sender".into(),
            })
        }),
        banner: None,
        metrics: None,
    };
    tokio::spawn(hxd_session::serve(l1, legacy_ctx));
    tokio::spawn(hxd_ng_session::serve(l2, ng_ctx.clone()));
    (legacy_addr, ng_addr, ng_ctx)
}

// --- A minimal HTTP/1.1 client, enough for JSON and CBOR bodies ----------

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|_| panic!("not JSON: {:?}", String::from_utf8_lossy(&self.body)))
    }
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> HttpReply {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if !extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    // A server may answer and close before it has read the whole body, so
    // the answer is read while that is sent, and a connection reset after
    // the whole of it is no failure.
    let (mut from, mut to) = s.split();
    let mut raw = Vec::new();
    let sent = async { drop(to.write_all(body).await) };
    let read = from.read_to_end(&mut raw);
    let (_, read) = timeout(Duration::from_secs(5), async { tokio::join!(sent, read) })
        .await
        .unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("no header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    let reply = HttpReply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    };
    if let Err(e) = read {
        let whole = reply.header("content-length").map(str::parse);
        assert_eq!(whole, Some(Ok(reply.body.len())), "cut short: {e}");
    }
    reply
}

fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A user with an identity, a device, a card and a certificate.
struct Person {
    id: IdentityKey,
    dev: DeviceKey,
    card: Vec<u8>,
    cert: Vec<u8>,
}

fn person(seed: u8, name: &str) -> Person {
    let id = IdentityKey::from_seed(&[seed; 32]);
    let dev = DeviceKey::from_seed(&[seed + 100; 32]);
    let card = Card::new(&id, name, now()).sign(&id, vec![]).unwrap();
    let cert = DeviceCert::for_device(&id, &dev, now() - 5, cert::RECOMMENDED_LIFETIME)
        .unwrap()
        .sign(&id);
    Person {
        id,
        dev,
        card,
        cert,
    }
}

/// The challenge binding, start to finish: returns the auth reply.
async fn authenticate(ng: SocketAddr, p: &Person) -> Value {
    let r = try_authenticate(ng, p, json!({})).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    r.json()
}

/// Same, with extra JSON fields (`login`/`password`) and no status check.
async fn try_authenticate(ng: SocketAddr, p: &Person, extra: Value) -> HttpReply {
    let ch = http(ng, "POST", "/identity/challenge", &[], b"").await;
    assert_eq!(ch.status, 200);
    let ch = ch.json();
    let challenge: [u8; 32] = unb64(ch["challenge"].as_str().unwrap()).try_into().unwrap();
    let server_key: [u8; 32] = unb64(ch["server_key"].as_str().unwrap())
        .try_into()
        .unwrap();
    let proof = LoginProof::sign(&p.dev, &challenge, &server_key, &ng.to_string(), now()).unwrap();
    let mut body =
        json!({ "card": b64(&p.card), "device_cert": b64(&p.cert), "proof": b64(&proof) });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    http(
        ng,
        "POST",
        "/identity/auth",
        &[("Content-Type", "application/json")],
        body.to_string().as_bytes(),
    )
    .await
}

/// An ordinary password login on the ng port — no identity involved.
async fn ng_password_login(ng: SocketAddr, login: &str) -> (Ng, Value) {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c
        .request("login", json!({ "login": login, "password": "pw" }))
        .await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let ok = ok["ok"].clone();
    (c, ok)
}

async fn ng_login(ng: SocketAddr, token: &str, nick: &str) -> (Ng, Value) {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": nick })).await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let ok = ok["ok"].clone();
    (c, ok)
}

// --- ng JSON client (trimmed from tests/ng.rs) ----------------------------

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

struct Ng {
    ws: Ws,
    next_id: u64,
    events: Vec<Value>,
}

impl Ng {
    async fn from_ws(ws: Ws) -> Ng {
        Ng {
            ws,
            next_id: 1,
            events: Vec::new(),
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.ws
            .send(Message::Text(
                json!({ "id": id, "req": method, "params": params }).to_string(),
            ))
            .await
            .unwrap();
        loop {
            let v = self.recv_json().await;
            if v.get("reply").and_then(Value::as_u64) == Some(id) {
                return v;
            }
            self.events.push(v);
        }
    }

    async fn recv_json(&mut self) -> Value {
        loop {
            let msg = timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("ng: timed out")
                .expect("ng: closed")
                .unwrap();
            if let Message::Text(t) = msg {
                return serde_json::from_str(&t).unwrap();
            }
        }
    }

    async fn event(&mut self, ev: &str) -> Value {
        if let Some(i) = self.events.iter().position(|v| v["ev"] == ev) {
            return self.events.remove(i);
        }
        loop {
            let v = self.recv_json().await;
            if v["ev"] == ev {
                return v;
            }
            self.events.push(v);
        }
    }
}

// --- Tests ----------------------------------------------------------------

#[tokio::test]
async fn discovery_challenge_auth_and_authenticated_json_login() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    let disc = http(ng, "GET", "/.well-known/hotline", &[], b"").await;
    assert_eq!(disc.status, 200);
    let disc = disc.json();
    assert_eq!(disc["identity"]["enabled"], true);
    assert_eq!(disc["identity"]["association"], "server");
    assert_eq!(disc["ng"]["ws"], "/ng");
    assert_eq!(disc["ng"]["trtp"], "/trtp");
    assert_eq!(disc["identity"]["bindings"], json!(["challenge"]));

    let p = person(1, "Bob");
    let auth = authenticate(ng, &p).await;
    assert_eq!(auth["outcome"], "unattested_guest");
    assert_eq!(auth["fingerprint"], p.id.fingerprint().to_string());
    assert!(auth["handle"].is_null());
    let token = auth["token"].as_str().unwrap().to_owned();

    // The card was cached byte-exactly and is public.
    let card = http(
        ng,
        "GET",
        &format!("/identity/card/{}", p.id.fingerprint()),
        &[],
        b"",
    )
    .await;
    assert_eq!(card.status, 200);
    assert_eq!(card.header("content-type"), Some("application/cbor"));
    assert_eq!(card.body, p.card);

    // Browser path: token in the query string.
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut me = Ng::from_ws(ws).await;
    let ok = me.request("login", json!({ "nick": "Bob" })).await;
    let ok = &ok["ok"];
    assert_eq!(
        ok["self"]["identity"]["fingerprint"],
        p.id.fingerprint().to_string(),
        "{ok}"
    );
    assert_eq!(ok["self"]["identity"]["outcome"], "unattested_guest");
    assert_eq!(ok["self"]["transport"], "encrypted");
    assert!(ok["caps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "identity"));

    // The token was single-use.
    let refused = http(
        ng,
        "GET",
        &format!("/ng?token={token}"),
        &[
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        b"",
    )
    .await;
    assert_eq!(refused.status, 401);

    // A second, unauthenticated user sees the identity on the roster row
    // but not the private parts.
    let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut other = Ng::from_ws(ws2).await;
    let ok2 = other.request("login", json!({ "nick": "guest" })).await;
    let row = ok2["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["nick"] == "Bob")
        .unwrap()
        .clone();
    assert_eq!(
        row["identity"]["fingerprint"],
        p.id.fingerprint().to_string()
    );
    assert!(row["identity"].get("outcome").is_none());
    assert!(row["identity"].get("age").is_none());
    assert_eq!(row["transport"], "encrypted");
    assert!(ok2["ok"]["self"].get("identity").is_none());
}

/// A challenge asked for under `host`: the challenge, the server key, and
/// the server's signature over them if it gave one.
async fn challenge_as(ng: SocketAddr, host: &str) -> ([u8; 32], [u8; 32], Option<Vec<u8>>) {
    let ch = http(ng, "POST", "/identity/challenge", &[("Host", host)], b"").await;
    assert_eq!(ch.status, 200);
    let ch = ch.json();
    (
        unb64(ch["challenge"].as_str().unwrap()).try_into().unwrap(),
        unb64(ch["server_key"].as_str().unwrap())
            .try_into()
            .unwrap(),
        ch["server_challenge"].as_str().map(unb64),
    )
}

/// `auth` with `proof`, sent under `host`.
async fn auth_as(ng: SocketAddr, host: &str, p: &Person, proof: &[u8]) -> HttpReply {
    let body = json!({ "card": b64(&p.card), "device_cert": b64(&p.cert), "proof": b64(proof) });
    http(
        ng,
        "POST",
        "/identity/auth",
        &[("Host", host)],
        body.to_string().as_bytes(),
    )
    .await
}

#[tokio::test]
async fn a_login_proof_is_bound_to_the_host_it_was_sent_to() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(2, "Alice");
    let here = ng.to_string();

    // The server vouches for its key under the name it was asked by.
    let (challenge, server_key, signed) = challenge_as(ng, &here).await;
    let sc = ServerChallenge::parse(&signed.expect("a signed challenge")).unwrap();
    assert_eq!(sc.check(&challenge, &server_key, &here, now(), 0), Ok(()));
    assert_eq!(
        sc.check(&challenge, &server_key, "b.example", now(), 0),
        Err(hl_identity::Error::HostMismatch)
    );

    // A relay: b.example handed this server's challenge to its own user,
    // who signed for b.example, and posts the answer here under this
    // server's name.
    let proof = LoginProof::sign(&p.dev, &challenge, &server_key, "b.example", now()).unwrap();
    let r = auth_as(ng, &here, &p, &proof).await;
    assert_eq!(r.status, 421, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "wrong_host");

    let (challenge, server_key, _) = challenge_as(ng, &here).await;
    let proof = LoginProof::sign(&p.dev, &challenge, &server_key, &here, now()).unwrap();
    assert_eq!(auth_as(ng, &here, &p, &proof).await.status, 200);
}

#[tokio::test]
async fn a_server_with_hosts_answers_as_them_alone() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        hosts: vec!["hl.example".into()],
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let p = person(2, "Alice");

    // Reached under another name, as a relay that sends its own `Host`
    // on to a server that answers any would: nothing is vouched for, and
    // a proof made for that name is refused.
    let (challenge, server_key, signed) = challenge_as(ng, "b.example").await;
    assert_eq!(signed, None);
    let proof = LoginProof::sign(&p.dev, &challenge, &server_key, "b.example", now()).unwrap();
    let r = auth_as(ng, "b.example", &p, &proof).await;
    assert_eq!(r.status, 421, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "wrong_host");

    // Its own name, in whatever case and with the default port.
    let (challenge, server_key, signed) = challenge_as(ng, "HL.example:443").await;
    let sc = ServerChallenge::parse(&signed.expect("a signed challenge")).unwrap();
    assert_eq!(sc.host, "hl.example");
    let proof = LoginProof::sign(&p.dev, &challenge, &server_key, "hl.example", now()).unwrap();
    let r = auth_as(ng, "hl.example", &p, &proof).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

#[tokio::test]
async fn a_v1_proof_is_accepted_only_while_login_proof_v1_is_on() {
    for (accept, status, error) in [(true, 200, None), (false, 401, Some("unsupported_proof"))] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = IdentityConfig {
            login_proof_v1: accept,
            ..Default::default()
        };
        let (_legacy, ng, _ctx) =
            start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
        let p = person(2, "Alice");
        let here = ng.to_string();
        let (challenge, server_key, _) = challenge_as(ng, &here).await;
        let proof = LoginProof::sign_v1(&p.dev, &challenge, &server_key, now());
        let r = auth_as(ng, &here, &p, &proof).await;
        assert_eq!(r.status, status, "login_proof_v1 = {accept}");
        assert_eq!(
            r.json()["error"].as_str(),
            error,
            "login_proof_v1 = {accept}"
        );
    }
}

#[tokio::test]
async fn bad_proof_and_stale_challenge_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(2, "Eve");

    // A proof for a challenge the server never issued.
    let bogus = [9u8; 32];
    let sk = ServerKey::from_seed(&[0x55; 32]).public();
    let proof = LoginProof::sign(&p.dev, &bogus, &sk, &ng.to_string(), now()).unwrap();
    let body = json!({ "card": b64(&p.card), "device_cert": b64(&p.cert), "proof": b64(&proof) })
        .to_string();
    let r = http(ng, "POST", "/identity/auth", &[], body.as_bytes()).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "unknown_challenge");

    // A real challenge, wrong device signing the proof.
    let ch = http(ng, "POST", "/identity/challenge", &[], b"")
        .await
        .json();
    let challenge: [u8; 32] = unb64(ch["challenge"].as_str().unwrap()).try_into().unwrap();
    let stranger = DeviceKey::from_seed(&[77; 32]);
    let proof = LoginProof::sign(&stranger, &challenge, &sk, &ng.to_string(), now()).unwrap();
    let body = json!({ "card": b64(&p.card), "device_cert": b64(&p.cert), "proof": b64(&proof) })
        .to_string();
    let r = http(ng, "POST", "/identity/auth", &[], body.as_bytes()).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "bad_proof");

    // And the challenge was burned by the failed attempt.
    let proof = LoginProof::sign(&p.dev, &challenge, &sk, &ng.to_string(), now()).unwrap();
    let body = json!({ "card": b64(&p.card), "device_cert": b64(&p.cert), "proof": b64(&proof) })
        .to_string();
    let r = http(ng, "POST", "/identity/auth", &[], body.as_bytes()).await;
    assert_eq!(r.json()["error"], "unknown_challenge");

    // A made-up token at upgrade is a 401, not a guest.
    let r = http(
        ng,
        "GET",
        "/ng?token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &[
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Version", "13"),
            ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ],
        b"",
    )
    .await;
    assert_eq!(r.status, 401);
}

/// The read half of a tunnel as `AsyncRead`, so the legacy frame reader
/// can be used unchanged on the client side of the test.
struct TunnelRead {
    rx: futures_util::stream::SplitStream<Ws>,
    buf: Vec<u8>,
    at: usize,
}

impl tokio::io::AsyncRead for TunnelRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        loop {
            if self.at < self.buf.len() {
                let n = (self.buf.len() - self.at).min(out.remaining());
                let at = self.at;
                out.put_slice(&self.buf[at..at + n]);
                self.at += n;
                return Poll::Ready(Ok(()));
            }
            match futures_util::ready!(std::pin::Pin::new(&mut self.rx).poll_next(cx)) {
                Some(Ok(Message::Binary(b))) => {
                    self.buf = b;
                    self.at = 0;
                }
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(std::io::Error::other(e))),
            }
        }
    }
}

/// Bytes over a TRTP-over-WebSocket tunnel, the way a tunnel would send
/// them: the legacy framing packed into binary frames.
struct Tunnel {
    tx: futures_util::stream::SplitSink<Ws, Message>,
    rd: TunnelRead,
    trans: u32,
}

impl Tunnel {
    fn new(ws: Ws) -> Tunnel {
        let (tx, rx) = ws.split();
        Tunnel {
            tx,
            rd: TunnelRead {
                rx,
                buf: Vec::new(),
                at: 0,
            },
            trans: 0,
        }
    }

    async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        timeout(Duration::from_secs(5), self.rd.read_exact(&mut v))
            .await
            .expect("tunnel: timed out")
            .unwrap();
        v
    }

    async fn recv_type(&mut self, ty: u32) -> Frame {
        for _ in 0..16 {
            let f = timeout(
                Duration::from_secs(5),
                hxd_session::frame::read_frame(&mut self.rd),
            )
            .await
            .expect("tunnel: timed out")
            .expect("tunnel: closed");
            if f.ty == ty {
                return f;
            }
        }
        panic!("tunnel: frame {ty:#x} never arrived");
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.tx.send(Message::Binary(bytes.to_vec())).await.unwrap();
    }

    async fn send(&mut self, ty: u32, chunks: &[(u16, Vec<u8>)]) {
        self.trans += 1;
        let bytes = pack_frame(ty, self.trans, 0, chunks);
        // Split across two frames to prove boundaries don't matter.
        let (a, b) = bytes.split_at(bytes.len() / 2);
        self.send_raw(a).await;
        self.send_raw(b).await;
    }
}

/// A classic login through `/trtp` as `p`: the session, or the text of
/// the error reply that refused it.
async fn tunnel_login(
    ng: SocketAddr,
    p: &Person,
    login: &[u8],
    password: &[u8],
) -> Result<Tunnel, String> {
    login_over(tunnel_open(ng, p).await, login, password).await
}

/// A `/trtp` tunnel as `p`, through the TRTP handshake.
async fn tunnel_open(ng: SocketAddr, p: &Person) -> Tunnel {
    let token = authenticate(ng, p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut t = Tunnel::new(ws);
    t.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    t.read_exact(8).await;
    t
}

/// A classic login over `t`: the session, or the text of the error
/// reply that refused it.
async fn login_over(mut t: Tunnel, login: &[u8], password: &[u8]) -> Result<Tunnel, String> {
    let xor: Vec<u8> = password.iter().map(|b| b ^ 0xff).collect();
    let xlogin: Vec<u8> = login.iter().map(|b| b ^ 0xff).collect();
    t.send(
        REQ_LOGIN,
        &[
            (tag::LOGIN, xlogin),
            (tag::PASSWORD, xor),
            (tag::NAME, b"n".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    let reply = t.recv_type(HDR_TASK).await;
    if reply.flag != 0 {
        let text = reply
            .chunks()
            .find(|c| c.tag == tag::TASK_ERROR)
            .map(|c| String::from_utf8_lossy(c.data).into_owned())
            .unwrap_or_default();
        return Err(text);
    }
    t.recv_type(HDR_SELFINFO).await;
    Ok(t)
}

#[tokio::test]
async fn trtp_tunnel_gives_a_legacy_client_an_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(3, "Tunnelled");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Native-client path: bearer header on the upgrade.
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut t = Tunnel::new(ws);

    // The classic handshake, inside the tunnel.
    t.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    let hello = t.read_exact(8).await;
    assert_eq!(&hello[..4], b"TRTP");
    t.send(
        REQ_LOGIN,
        &[
            (tag::NAME, b"Tunnelled".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    t.recv_type(HDR_TASK).await;
    let selfinfo = t.recv_type(HDR_SELFINFO).await;
    let row = selfinfo
        .chunks()
        .find(|c| c.tag == tag::USER_LIST)
        .unwrap()
        .data
        .to_vec();
    let color = u16::from_be_bytes([row[4], row[5]]);
    assert_eq!(color & 16, 0, "a tunnelled session is not marked cleartext");

    // An ng observer sees the tunnelled legacy user with an identity and
    // an encrypted transport.
    let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut obs = Ng::from_ws(ws2).await;
    let ok = obs.request("login", json!({ "nick": "obs" })).await;
    let row = ok["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["nick"] == "Tunnelled")
        .unwrap()
        .clone();
    assert_eq!(row["transport"], "encrypted");
    assert_eq!(
        row["identity"]["fingerprint"],
        p.id.fingerprint().to_string()
    );

    // Closing the tunnel parts the session.
    t.tx.close().await.unwrap();
    let parted = obs.event("user_parted").await;
    assert_eq!(parted["data"]["uid"], row["uid"]);
}

#[tokio::test]
async fn plain_tcp_legacy_session_is_marked_cleartext_on_both_wires() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, _ctx) = start_server(dir.path()).await;

    let mut s = TcpStream::connect(legacy).await.unwrap();
    s.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.unwrap();
    let mut reply = [0u8; 8];
    s.read_exact(&mut reply).await.unwrap();
    s.write_all(&pack_frame(
        REQ_LOGIN,
        1,
        0,
        &[
            (tag::NAME, b"oldmac".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    ))
    .await
    .unwrap();
    let selfinfo = loop {
        let f = timeout(
            Duration::from_secs(5),
            hxd_session::frame::read_frame(&mut s),
        )
        .await
        .unwrap()
        .unwrap();
        if f.ty == HDR_SELFINFO {
            break f;
        }
    };
    let row = selfinfo
        .chunks()
        .find(|c| c.tag == tag::USER_LIST)
        .unwrap()
        .data
        .to_vec();
    assert_eq!(
        u16::from_be_bytes([row[4], row[5]]) & 16,
        16,
        "mark_cleartext sets bit 4"
    );

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut obs = Ng::from_ws(ws).await;
    let ok = obs.request("login", json!({ "nick": "obs" })).await;
    let row = ok["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["nick"] == "oldmac")
        .unwrap()
        .clone();
    assert_eq!(row["transport"], "cleartext");
    assert!(row.get("identity").is_none());
}

/// A link and an unlink each end the account's sessions, whoever holds
/// them: an ng client is told `relinked` and closed with it, a detached one
/// finds its session expired, a classic connection closes, and each is let
/// back in at once, under the account as it is linked now.
#[tokio::test]
async fn a_link_and_an_unlink_end_the_accounts_sessions_which_log_in_again() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, ctx) = start_server(dir.path()).await;
    let p = person(4, "Bob");
    let on = || async {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
            .await
            .unwrap();
        let mut c = Ng::from_ws(ws).await;
        let login = json!({ "login": "bob", "password": "s3cret" });
        let ok = c.request("login", login).await;
        assert!(ok.get("ok").is_some(), "{ok}");
        (c, ok["ok"].clone())
    };
    for change in ["link", "unlink"] {
        let (mut here, _) = on().await;
        let before = ctx.core.census().detached;
        let (away, theirs) = on().await;
        drop(away);
        // One logged in with the key, where the account links it.
        let by_key = match change {
            "link" => None,
            _ => {
                let auth = authenticate(ng, &p).await;
                Some(ng_login(ng, auth["token"].as_str().unwrap(), "Bob").await)
            }
        };
        let by_key = by_key.map(|(_dropped, theirs)| theirs);
        let away = before + 1 + usize::from(by_key.is_some());
        let mut classic = hxd_testclient::legacy::Client::connect(legacy)
            .await
            .unwrap();
        let login = hxd_testclient::legacy::Login::account("bob", "bob", "s3cret");
        classic.login(&login).await.unwrap();
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        while ctx.core.census().detached < away {
            assert!(tokio::time::Instant::now() < until, "never detached");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let auth = authenticate(ng, &p).await;
        let bearer = format!("Bearer {}", auth["token"].as_str().unwrap());
        let body = json!({ "login": "bob", "password": "s3cret" }).to_string();
        let r = http(
            ng,
            "POST",
            &format!("/identity/{change}"),
            &[("Authorization", &bearer)],
            body.as_bytes(),
        )
        .await;
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

        here.event("relinked").await;
        let closed = timeout(Duration::from_secs(5), here.ws.next()).await;
        let Ok(Some(Ok(Message::Close(Some(frame))))) = closed else {
            panic!("{change}: {closed:?}");
        };
        assert_eq!(frame.reason, "relinked", "{change}");
        let gone = loop {
            if let Err(e) = classic.recv().await {
                break e;
            }
        };
        assert!(
            matches!(gone, hxd_testclient::Error::Closed),
            "{change}: {gone:?}"
        );

        let told = [(Some(theirs), "session_expired"), (by_key, "kicked")];
        for (theirs, code) in told {
            let Some(theirs) = theirs else { continue };
            let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
                .await
                .unwrap();
            let resume = json!({
                "session": theirs["session"], "token": theirs["token"], "last_seq": 0
            });
            let back = Ng::from_ws(ws).await.request("resume", resume).await;
            assert_eq!(back["error"]["code"], code, "{change}: {back}");
        }
        let (mut again, _) = on().await;
        again.request("logout", json!({})).await;
        assert_eq!(linked_to(&dir, "bob").is_some(), change == "link");
    }
}

/// A device token stands in for a password at an ng login alone: a login
/// by a key is given none, and where a password authorizes a change of
/// the account's link, a token is no password.
#[tokio::test]
async fn a_device_token_is_for_a_password_login_and_changes_no_link() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(4, "Bob");
    let plain = || async {
        let url = format!("ws://{ng}/ng");
        Ng::from_ws(tokio_tungstenite::connect_async(url).await.unwrap().0).await
    };
    let ask = json!({ "login": "bob", "password": "s3cret", "remember": true });
    let ok = plain().await.request("login", ask).await;
    let token = ok["ok"]["device_token"].as_str().expect("a token");

    let bearer = authenticate(ng, &p).await;
    let bearer = format!("Bearer {}", bearer["token"].as_str().unwrap());
    for credentials in [
        json!({ "login": "bob", "device_token": token }),
        json!({ "login": "bob", "password": token }),
    ] {
        try_authenticate(ng, &p, credentials.clone()).await;
        let body = credentials.to_string();
        let auth = [("Authorization", bearer.as_str())];
        let r = http(ng, "POST", "/identity/link", &auth, body.as_bytes()).await;
        assert!(r.status >= 400, "{credentials}: {}", r.status);
        assert_eq!(linked_to(&dir, "bob"), None, "{credentials}");
    }

    let classic = json!({ "login": "bob", "password": "s3cret" });
    let auth = try_authenticate(ng, &p, classic).await.json();
    assert!(linked_to(&dir, "bob").is_some());
    let url = format!("ws://{ng}/ng?token={}", auth["token"].as_str().unwrap());
    let mut keyed = Ng::from_ws(tokio_tungstenite::connect_async(url).await.unwrap().0).await;
    let ok = keyed.request("login", json!({ "remember": true })).await;
    assert_eq!(ok["ok"]["self"]["identity"]["account"], "bob", "{ok}");
    assert!(ok["ok"].get("device_token").is_none(), "{ok}");
}

#[tokio::test]
async fn linking_at_auth_lands_on_the_account_and_survives_unlink_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(4, "Bob");

    // Wrong password: refused, nothing written.
    let r = try_authenticate(ng, &p, json!({ "login": "bob", "password": "wrong" })).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "login_failed");
    assert_eq!(linked_to(&dir, "bob"), None);

    // Right password: linked in the same step.
    let r = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let auth = r.json();
    assert_eq!(auth["outcome"], "linked");
    assert_eq!(auth["account"], "bob");
    assert_eq!(linked_to(&dir, "bob"), Some(p.id.fingerprint().0));

    // The JSON login lands on the account: admin bit, account name.
    let (_c, ok) = ng_login(ng, auth["token"].as_str().unwrap(), "whatever").await;
    assert_eq!(ok["self"]["identity"]["account"], "bob");
    assert_eq!(ok["self"]["identity"]["outcome"], "linked");
    assert_eq!(ok["self"]["admin"], true);

    // From now on, no credentials needed.
    let auth2 = authenticate(ng, &p).await;
    assert_eq!(auth2["outcome"], "linked");

    // Another identity can't take bob: pending, and link() is refused.
    let q = person(5, "Impostor");
    let r = try_authenticate(ng, &q, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(r.status, 200);
    let qa = r.json();
    assert_eq!(qa["outcome"], "classic_pending_link");
    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[(
            "Authorization",
            &format!("Bearer {}", qa["token"].as_str().unwrap()),
        )],
        json!({ "login": "bob", "password": "s3cret" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "denied");

    // Self-linking can be switched off per account.
    let r = try_authenticate(ng, &q, json!({ "login": "locked", "password": "pw" })).await;
    assert_eq!(r.json()["outcome"], "classic_pending_link");

    // Unlink needs a fresh token (single use) and the manage bit; the
    // account has a password, so it's allowed.
    let auth3 = authenticate(ng, &p).await;
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[(
            "Authorization",
            &format!("Bearer {}", auth3["token"].as_str().unwrap()),
        )],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["unlinked"], "bob");
    let auth4 = authenticate(ng, &p).await;
    assert_eq!(auth4["outcome"], "unattested_guest");

    // A web-capped device can't manage the link.
    let mut web = person(6, "Web");
    let mut c =
        DeviceCert::for_device(&web.id, &web.dev, now() - 5, cert::RECOMMENDED_LIFETIME).unwrap();
    c.caps = Some(hl_identity::caps::WEB);
    web.cert = c.sign(&web.id);
    let wa = authenticate(ng, &web).await;
    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[(
            "Authorization",
            &format!("Bearer {}", wa["token"].as_str().unwrap()),
        )],
        json!({ "login": "bob", "password": "s3cret" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "no_manage");
}

#[tokio::test]
async fn new_accounts_create_writes_an_account_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        ..Default::default()
    };
    let reg = ServerKey::from_seed(&[0x33; 32]);
    cfg.registrar_keys.insert("hl.example".into(), reg.public());
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;

    let mut p = person(7, "Bob N");
    let att = hl_identity::Attestation {
        identity: p.id.public(),
        registrar: "hl.example".into(),
        registrar_key: reg.public(),
        handle: "bob".into(),
        registered: now() - 86_400,
        issued: now() - 5,
        expires: now() + 86_400,
        level: None,
    };
    p.card = Card::new(&p.id, "Bob N", now())
        .sign(&p.id, vec![att.signed_value(&reg)])
        .unwrap();

    let auth = authenticate(ng, &p).await;
    assert_eq!(auth["outcome"], "created");
    assert_eq!(auth["handle"], "bob@hl.example");
    // `bob` is taken by the fixture, so the handle's local part got a suffix.
    assert_eq!(auth["account"], "bob-2");
    assert!(hxd::account_at(dir.path().join("accounts"), "bob-2").is_ok());
    let (_c, ok) = ng_login(ng, auth["token"].as_str().unwrap(), "x").await;
    assert_eq!(ok["self"]["identity"]["account"], "bob-2");
    assert_eq!(ok["self"]["identity"]["outcome"], "created");
    // Guest access was the template, so no admin bit.
    assert_eq!(ok["self"]["admin"], false);

    // Second time round it's simply linked.
    assert_eq!(authenticate(ng, &p).await["outcome"], "linked");
}

/// A banned person is refused before anything is written for them: no
/// account is created for a banned identity or one whose registrar is
/// banned, and a banned account gains no identity through the tunnel.
#[tokio::test]
async fn a_banned_person_is_neither_given_an_account_nor_linked() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        ..Default::default()
    };
    let reg = ServerKey::from_seed(&[0x33; 32]);
    cfg.registrar_keys.insert("hl.example".into(), reg.public());
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let attested = |seed: u8, handle: &str| {
        let mut p = person(seed, handle);
        let att = hl_identity::Attestation {
            identity: p.id.public(),
            registrar: "hl.example".into(),
            registrar_key: reg.public(),
            handle: handle.into(),
            registered: now() - 86_400,
            issued: now() - 5,
            expires: now() + 86_400,
            level: None,
        };
        p.card = Card::new(&p.id, handle, now())
            .sign(&p.id, vec![att.signed_value(&reg)])
            .unwrap();
        p
    };
    let ban = |target| {
        ctx.core
            .place_ban(
                hxd_core::Actor::Operator,
                hxd_core::ban::NewBan {
                    target,
                    reason: "flood".into(),
                    note: None,
                    expires_at: None,
                    source: hxd_core::ban::BanSource::Cli,
                },
            )
            .unwrap()
    };
    let accounts = || {
        let mut names = ctx.auth.logins().unwrap();
        names.sort();
        names
    };
    let before = accounts();

    let carol = attested(20, "carol");
    ban(hxd_core::ban::BanTarget::Identity(carol.id.fingerprint().0));
    let r = try_authenticate(ng, &carol, json!({})).await;
    assert_eq!((r.status, &r.json()["error"]), (403, &json!("banned")));
    let r = try_authenticate(ng, &carol, json!({ "login": "alice", "password": "pw" })).await;
    assert_eq!(r.status, 403, "nor linked by the credentials it brings");

    ban(hxd_core::ban::BanTarget::registrar("hl.example").unwrap());
    let r = try_authenticate(ng, &attested(21, "dave"), json!({})).await;
    assert_eq!((r.status, &r.json()["error"]), (403, &json!("banned")));
    assert_eq!(accounts(), before, "no account was created");

    // A banned account gains no identity: not by the credentials an
    // identity no ban names brings to /identity/auth, nor by
    // /identity/link once that identity holds a token.
    ban(hxd_core::ban::BanTarget::login("alice").unwrap());
    let alice_linked = || linked_to(&dir, "alice").is_some();
    let frank = person(23, "Frank");
    let r = try_authenticate(ng, &frank, json!({ "login": "alice", "password": "pw" })).await;
    assert_eq!((r.status, &r.json()["error"]), (403, &json!("banned")));
    assert!(!alice_linked());
    let token = authenticate(ng, &frank).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[("Authorization", &format!("Bearer {token}"))],
        json!({ "login": "alice", "password": "pw" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!((r.status, &r.json()["error"]), (403, &json!("banned")));
    assert!(!alice_linked());

    // Nor through the tunnel with its password: refused with the ban's
    // reason.
    let erin = person(22, "Erin");
    assert_eq!(
        tunnel_login(ng, &erin, b"alice", b"pw")
            .await
            .err()
            .as_deref(),
        Some("You are banned from this server: flood"),
    );
    assert_eq!(linked_to(&dir, "alice"), None);
    assert!(
        ctx.core
            .person_banned(None, Some(&erin.id.fingerprint().0), None)
            .is_none(),
        "the identity itself was never banned: only the link was refused"
    );
}

#[tokio::test]
async fn tunnelled_classic_login_links_under_verify_and_refuses_strangers() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    // A tunnelled classic login with the password links the account.
    let p = person(8, "Bob");
    let t = tunnel_login(ng, &p, b"bob", b"s3cret")
        .await
        .expect("login with password");
    assert_eq!(linked_to(&dir, "bob"), Some(p.id.fingerprint().0));
    drop(t);

    // A stranger naming the now-linked account, with the right password,
    // is refused: verify mode never lets an identity borrow someone
    // else's account.
    let q = person(9, "Stranger");
    assert!(tunnel_login(ng, &q, b"bob", b"s3cret").await.is_err());

    // The owner logging in as guest through the tunnel lands on the
    // linked account (admin bit shows on the roster).
    let t = tunnel_login(ng, &p, b"", b"").await.expect("guest login");
    let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut obs = Ng::from_ws(ws2).await;
    let ok = obs.request("login", json!({ "nick": "obs" })).await;
    let row = ok["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["identity"]["fingerprint"] == p.id.fingerprint().to_string())
        .unwrap()
        .clone();
    assert_eq!(row["admin"], true, "{row}");
    drop(t);

    // Deleting `guest.toml` is how an operator turns guests off, and it
    // used to refuse this login while the JSON wire admitted the same
    // identity on the link alone. Naming no account asks about the
    // identity; the guest account isn't what answers.
    hxd::delete_account_at(dir.path().join("accounts"), "guest").unwrap();
    let t = tunnel_login(ng, &p, b"", b"")
        .await
        .expect("a linked identity's guest login survives guests being off");
    drop(t);
    // An identity with no link still doesn't get in that way.
    assert!(tunnel_login(ng, &q, b"", b"").await.is_err());
}

#[tokio::test]
async fn a_tunnelled_login_below_its_identitys_floor_links_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let p = person(8, "Bob");
    let t = tunnel_open(ng, &p).await;
    ctx.core.set_published_revocations(hxd_core::Published {
        floors: [(p.id.fingerprint().0, 1)].into(),
        ..Default::default()
    });
    assert_eq!(
        login_over(t, b"bob", b"s3cret").await.err().as_deref(),
        Some("This key is revoked on this server.")
    );
    assert_eq!(linked_to(&dir, "bob"), None);
}

#[tokio::test]
async fn a_tunnelled_login_refused_by_identity_policy_is_not_a_failed_login() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_inner(
        dir.path(),
        Default::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        None,
        Some(hxd_core::LoginLimits {
            failures: 2,
            failures_per_addr: 0,
            every: Duration::from_secs(600),
        }),
    )
    .await;
    let owner = person(8, "Bob");
    let stranger = person(9, "Stranger");
    drop(
        tunnel_login(ng, &owner, b"bob", b"s3cret")
            .await
            .expect("the owner links the account"),
    );

    // The right password each time, refused because this identity may
    // not have the account: one linked to someone else, and one that
    // refuses self-linking. The client hears what a wrong password gets,
    // but nothing was guessed, and as many again as the address may
    // fail leave it free to log in.
    for _ in 0..3 {
        let refused = tunnel_login(ng, &stranger, b"bob", b"s3cret").await.err();
        assert_eq!(refused.as_deref(), Some("Login failed."));
        let refused = tunnel_login(ng, &stranger, b"locked", b"pw").await.err();
        assert_eq!(refused.as_deref(), Some("Login failed."));
    }
    drop(
        tunnel_login(ng, &owner, b"bob", b"s3cret")
            .await
            .expect("policy refusals did not lock the address out"),
    );

    // A wrong password through the same tunnel is a guess, and counts:
    // past the limit even the right one is refused unchecked.
    for _ in 0..2 {
        let refused = tunnel_login(ng, &owner, b"bob", b"wrong").await.err();
        assert_eq!(refused.as_deref(), Some("Login failed."));
    }
    let refused = tunnel_login(ng, &owner, b"bob", b"s3cret")
        .await
        .err()
        .expect("locked out after wrong passwords");
    assert!(refused.starts_with("Too many failed logins."), "{refused}");
}

#[tokio::test]
async fn a_linked_identitys_guest_login_with_a_password_is_not_a_failed_login() {
    // With guests off, a tunnelled login naming the guest account names
    // no account, and the linked identity is what admits it. It checked
    // a password against nothing and went on to succeed: a login that
    // succeeds is not a failure, however many times it is made.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_inner(
        dir.path(),
        Default::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        None,
        Some(hxd_core::LoginLimits {
            failures: 2,
            failures_per_addr: 0,
            every: Duration::from_secs(600),
        }),
    )
    .await;
    let owner = person(14, "Bob");
    drop(
        tunnel_login(ng, &owner, b"bob", b"s3cret")
            .await
            .expect("the owner links the account"),
    );
    hxd::delete_account_at(dir.path().join("accounts"), "guest").unwrap();
    for _ in 0..3 {
        drop(
            tunnel_login(ng, &owner, b"guest", b"typed anyway")
                .await
                .expect("the linked identity admits a guest-named login"),
        );
    }
    drop(
        tunnel_login(ng, &owner, b"bob", b"s3cret")
            .await
            .expect("the guest-named logins did not lock the address out"),
    );
}

#[tokio::test]
async fn an_identity_trust_admits_is_not_held_to_the_failed_login_count() {
    // `trtp_login = trust` admits a linked identity without reading the
    // password it sent: no password is checked, so an address that has
    // guessed wrong as often as it may does not refuse it (hotline-ng.md
    // §9).
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_inner(
        dir.path(),
        Default::default(),
        hxd_session::TrtpLogin::Trust,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        None,
        Some(hxd_core::LoginLimits {
            failures: 1,
            failures_per_addr: 0,
            every: Duration::from_secs(600),
        }),
    )
    .await;
    let owner = person(12, "Bob");
    let stranger = person(13, "Stranger");
    drop(
        tunnel_login(ng, &owner, b"bob", b"s3cret")
            .await
            .expect("the owner links the account"),
    );
    let refused = tunnel_login(ng, &stranger, b"alice", b"wrong").await.err();
    assert_eq!(refused.as_deref(), Some("Login failed."));
    let refused = tunnel_login(ng, &stranger, b"alice", b"pw")
        .await
        .err()
        .expect("the address is locked out");
    assert!(refused.starts_with("Too many failed logins."), "{refused}");
    drop(
        tunnel_login(ng, &owner, b"bob", b"anything")
            .await
            .expect("trust reads no password, so the lockout does not apply"),
    );
}

#[tokio::test]
async fn card_etag_successor_commitment_and_downstream_cleartext() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(10, "Anchor");
    authenticate(ng, &p).await;

    // ETag is entity-tag syntax and If-None-Match yields 304.
    let path = format!("/identity/card/{}", p.id.fingerprint());
    let r = http(ng, "GET", &path, &[], b"").await;
    let etag = r.header("etag").unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
    let r = http(ng, "GET", &path, &[("If-None-Match", &etag)], b"").await;
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());

    // A card that sets a successor commitment is accepted once...
    let mut committed = Card::new(&p.id, "Anchor", now() + 1);
    committed.successor = Some([0x77; 32]);
    let committed = committed.sign(&p.id, vec![]).unwrap();
    let q = Person {
        id: IdentityKey::from_seed(&[10; 32]),
        dev: DeviceKey::from_seed(&[110; 32]),
        card: committed,
        cert: p.cert.clone(),
    };
    assert_eq!(
        authenticate(ng, &q).await["fingerprint"],
        p.id.fingerprint().to_string()
    );
    // ...and a later card that changes or drops it is refused, even
    // though it is validly signed and newer: the anchor is the point.
    let mut moved = Card::new(&p.id, "Anchor", now() + 2);
    moved.successor = Some([0x78; 32]);
    let moved = Person {
        card: moved.sign(&p.id, vec![]).unwrap(),
        ..Person {
            id: IdentityKey::from_seed(&[10; 32]),
            dev: DeviceKey::from_seed(&[110; 32]),
            card: vec![],
            cert: p.cert.clone(),
        }
    };
    let r = try_authenticate(ng, &moved, json!({})).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "bad_card");
    let dropped = Person {
        card: Card::new(&p.id, "Anchor", now() + 3)
            .sign(&p.id, vec![])
            .unwrap(),
        ..Person {
            id: IdentityKey::from_seed(&[10; 32]),
            dev: DeviceKey::from_seed(&[110; 32]),
            card: vec![],
            cert: p.cert.clone(),
        }
    };
    let r = try_authenticate(ng, &dropped, json!({})).await;
    assert_eq!(r.json()["error"], "bad_card");
    // Re-presenting the same commitment is fine.
    let same = Person {
        card: {
            let mut c = Card::new(&p.id, "Anchor", now() + 4);
            c.successor = Some([0x77; 32]);
            c.sign(&p.id, vec![]).unwrap()
        },
        ..Person {
            id: IdentityKey::from_seed(&[10; 32]),
            dev: DeviceKey::from_seed(&[110; 32]),
            card: vec![],
            cert: p.cert.clone(),
        }
    };
    assert_eq!(try_authenticate(ng, &same, json!({})).await.status, 200);

    // A tunnel that declares a cleartext hop behind it gets a session
    // marked cleartext on the roster, TLS notwithstanding.
    let t = person(11, "Remote");
    let r = try_authenticate(ng, &t, json!({ "downstream": "cleartext" })).await;
    assert_eq!(r.status, 200);
    let token = r.json()["token"].as_str().unwrap().to_owned();
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut tun = Tunnel::new(ws);
    tun.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    tun.read_exact(8).await;
    tun.send(
        REQ_LOGIN,
        &[
            (tag::NAME, b"Remote".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    tun.recv_type(HDR_SELFINFO).await;
    let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut obs = Ng::from_ws(ws2).await;
    let ok = obs.request("login", json!({ "nick": "obs" })).await;
    let row = ok["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["nick"] == "Remote")
        .unwrap()
        .clone();
    assert_eq!(row["transport"], "cleartext", "{row}");
    assert_eq!(
        row["identity"]["fingerprint"],
        t.id.fingerprint().to_string()
    );
    let r = try_authenticate(ng, &t, json!({ "downstream": "wat" })).await;
    assert_eq!(r.status, 400);
    // Not a string at all is the same mistake, not a quiet `local`.
    for bad in [json!(null), json!(1), json!(true)] {
        let r = try_authenticate(ng, &t, json!({ "downstream": bad })).await;
        assert_eq!(r.status, 400, "downstream {bad}");
    }
}

// --- The mTLS binding (§5.3) ---------------------------------------------

/// A self-signed X.509 skeleton carrying `key` in its SubjectPublicKeyInfo
/// and `planted` inside its subject. Enough of a certificate for the
/// header contract; the server examines nothing else.
fn client_cert_der(key: &[u8; 32], planted: Option<&[u8; 32]>) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = body.len();
        if n < 0x80 {
            out.push(n as u8);
        } else {
            let b = n.to_be_bytes();
            let start = b.iter().position(|x| *x != 0).unwrap();
            out.push(0x80 | (b.len() - start) as u8);
            out.extend_from_slice(&b[start..]);
        }
        out.extend_from_slice(body);
        out
    }
    let ed = || tlv(0x06, &[0x2b, 0x65, 0x70]);
    let spki = {
        let mut bits = vec![0x00];
        bits.extend_from_slice(key);
        let mut body = tlv(0x30, &ed());
        body.extend_from_slice(&tlv(0x03, &bits));
        tlv(0x30, &body)
    };
    let subject = match planted {
        // Exactly the byte pattern RFC 8410 fixes, in a field the
        // requester chooses: a naive scan finds this, not the SPKI.
        Some(victim) => {
            let mut v = vec![0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
            v.extend_from_slice(victim);
            tlv(0x30, &tlv(0x13, &v))
        }
        None => tlv(0x30, &[]),
    };
    let mut tbs = tlv(0xa0, &tlv(0x02, &[0x02]));
    tbs.extend_from_slice(&tlv(0x02, &[0x01]));
    tbs.extend_from_slice(&tlv(0x30, &ed()));
    tbs.extend_from_slice(&tlv(0x30, &[]));
    tbs.extend_from_slice(&tlv(0x30, &[]));
    tbs.extend_from_slice(&subject);
    tbs.extend_from_slice(&spki);
    let mut outer = tlv(0x30, &tbs);
    outer.extend_from_slice(&tlv(0x30, &ed()));
    outer.extend_from_slice(&tlv(0x03, &[0x00; 65]));
    tlv(0x30, &outer)
}

fn cert_header(key: &[u8; 32], planted: Option<&[u8; 32]>) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(client_cert_der(key, planted))
}

#[tokio::test]
async fn mtls_header_is_ignored_from_an_untrusted_peer() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(20, "Certified");
    // No trusted_proxies: the header carries no weight, so an auth with
    // no proof is a 400 rather than an authentication.
    let hdr = cert_header(&p.dev.public(), None);
    let r = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
        ],
        json!({ "card": b64(&p.card), "device_cert": b64(&p.cert) })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    // And an upgrade offering it is an ordinary unauthenticated socket.
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "nobody" })).await;
    assert!(ok["ok"]["self"].get("identity").is_none(), "{ok}");
}

#[tokio::test]
async fn a_client_certificate_is_not_a_credential_a_page_may_ride() {
    // The identity routes answer `Access-Control-Allow-Origin: *`,
    // which is safe exactly as long as nothing on them is *ambient*. A
    // proxy-forwarded TLS client certificate is: the browser attaches it
    // to whatever a page fetches, including a hostile page's
    // cross-origin POST, which could then read the token back out of the
    // wildcard-CORS response. So on a request that carries `Origin`, the
    // certificate no longer stands in for `proof`.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig::default();
    let (_legacy, ng, _ctx) = start_server_with_proxies(dir.path(), cfg, &["127.0.0.1"]).await;

    let p = person(23, "Certified");
    authenticate(ng, &p).await;
    let hdr = cert_header(&p.dev.public(), None);
    let body = json!({ "card": b64(&p.card), "device_cert": b64(&p.cert) }).to_string();

    let from_page = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
            ("Origin", "https://evil.example"),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(
        from_page.status,
        400,
        "a page rode the client certificate: {}",
        String::from_utf8_lossy(&from_page.body)
    );

    // A same-origin page gets the same answer, and for the same reason:
    // a browser never *chose* to present the certificate, so there is no
    // origin for which riding it is intended. Signing a proof still
    // works, from any origin.
    let same_origin = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
            ("Origin", &format!("http://{ng}")),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(same_origin.status, 400);

    // And a native client — no `Origin` — keeps the mTLS binding.
    let native = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
        ],
        body.as_bytes(),
    )
    .await;
    assert_eq!(
        native.status,
        200,
        "the mTLS binding broke for the callers it is for: {}",
        String::from_utf8_lossy(&native.body)
    );
}

#[tokio::test]
async fn mtls_takes_the_key_from_the_spki_not_from_the_subject() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig::default();
    let (_legacy, ng, _ctx) = start_server_with_proxies(dir.path(), cfg, &["127.0.0.1"]).await;

    let victim = person(21, "Victim");
    let attacker = person(22, "Attacker");
    // The victim's device is on file; the attacker's is not.
    authenticate(ng, &victim).await;

    // A certificate the proxy would accept — its own SPKI is the
    // attacker's key — with the victim's device key planted in the
    // subject. A scan for the RFC 8410 pattern finds the victim.
    let hdr = cert_header(&attacker.dev.public(), Some(&victim.dev.public()));
    let r = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
        ],
        json!({ "card": b64(&victim.card), "device_cert": b64(&victim.cert) })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(
        r.status,
        401,
        "the attacker must not authenticate as the victim: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(r.json()["error"], "bad_proof");

    // The victim's own certificate still works — this is the mTLS
    // binding, not a blanket refusal.
    let hdr = cert_header(&victim.dev.public(), None);
    let r = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", &hdr),
        ],
        json!({ "card": b64(&victim.card), "device_cert": b64(&victim.cert) })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["fingerprint"], victim.id.fingerprint().to_string());

    // And "the connection is the credential": an upgrade with the same
    // header and no token lands an authenticated session.
    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("X-Hotline-Client-Cert", hdr.parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "v" })).await;
    assert_eq!(
        ok["ok"]["self"]["identity"]["fingerprint"],
        victim.id.fingerprint().to_string(),
        "{ok}"
    );
}

#[tokio::test]
async fn a_token_survives_an_upgrade_the_server_refuses_to_parse() {
    // §6.1 spends the token on the upgrade. Spending it before the
    // handshake was checked meant one malformed request cost the client
    // the whole challenge dance.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(25, "Fumbling");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer = format!("Bearer {token}");
    // An upgrade request with no `Sec-WebSocket-Key`.
    let r = http(
        ng,
        "GET",
        "/ng",
        &[
            ("Connection", "Upgrade"),
            ("Upgrade", "websocket"),
            ("Authorization", &bearer),
        ],
        b"",
    )
    .await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    // The token is still good.
    let (_c, ok) = ng_login(ng, &token, "f").await;
    assert_eq!(
        ok["self"]["identity"]["fingerprint"],
        p.id.fingerprint().to_string()
    );
}

#[tokio::test]
async fn a_token_survives_an_upgrade_refused_for_its_addresss_limit() {
    // The address's connection count is asked before the token is
    // redeemed, so a client refused 429 keeps the token to retry with
    // rather than running the challenge dance again.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) =
        start_server_with_proxies(dir.path(), IdentityConfig::default(), &["127.0.0.1"]).await;
    // A forwarded address, since loopback is exempt from `[limits]`.
    async fn from(ng: SocketAddr, query: &str) -> Result<Ws, u16> {
        let mut req = format!("ws://{ng}/ng{query}")
            .into_client_request()
            .unwrap();
        req.headers_mut()
            .insert("X-Forwarded-For", "203.0.113.50".parse().unwrap());
        match tokio_tungstenite::connect_async(req).await {
            Ok((ws, _)) => Ok(ws),
            Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
            Err(e) => panic!("ng: {e}"),
        }
    }
    let mut held = Vec::new();
    for _ in 0..hxd_core::limits::CONNECTIONS_PER_ADDR {
        held.push(from(ng, "").await.expect("within the limit"));
    }
    let p = person(26, "Patient");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let query = format!("?token={token}");
    assert_eq!(from(ng, &query).await.err(), Some(429));
    // A place freed, and the next new connection earned: the same token
    // is still good.
    held.pop();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let ws = loop {
        match from(ng, &query).await {
            Ok(ws) => break ws,
            Err(429) => {
                assert!(tokio::time::Instant::now() < deadline, "never admitted");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(status) => panic!("refused {status}: the token was spent"),
        }
    };
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "p" })).await;
    assert_eq!(
        ok["ok"]["self"]["identity"]["fingerprint"],
        p.id.fingerprint().to_string(),
        "{ok}"
    );
}

#[tokio::test]
async fn a_tunnel_refused_for_its_addresss_limit_keeps_its_token_and_counts_once() {
    // `/trtp` carries a session, so it counts against its address like
    // `/ng`, and is asked at the same point: before the token is spent,
    // answered 429 rather than a socket that opens and closes. The place
    // taken at the upgrade is the one the tunnelled session holds; asked
    // for a second inside, a tunnel arriving at an address's last place
    // would be refused after its upgrade succeeded.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) =
        start_server_with_proxies(dir.path(), IdentityConfig::default(), &["127.0.0.1"]).await;
    // A forwarded address, since loopback is exempt from `[limits]`.
    async fn from(ng: SocketAddr, path: &str) -> Result<Ws, u16> {
        let mut req = format!("ws://{ng}{path}").into_client_request().unwrap();
        req.headers_mut()
            .insert("X-Forwarded-For", "203.0.113.51".parse().unwrap());
        match tokio_tungstenite::connect_async(req).await {
            Ok((ws, _)) => Ok(ws),
            Err(tokio_tungstenite::tungstenite::Error::Http(r)) => Err(r.status().as_u16()),
            Err(e) => panic!("{path}: {e}"),
        }
    }
    let mut held = Vec::new();
    for _ in 0..hxd_core::limits::CONNECTIONS_PER_ADDR {
        held.push(from(ng, "/ng").await.expect("within the limit"));
    }
    let p = person(27, "Tunnelling");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = format!("/trtp?token={token}");
    assert_eq!(from(ng, &path).await.err(), Some(429));
    // One place freed, and the next new connection earned: the tunnel
    // takes the address's last place with the same token.
    held.pop();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let ws = loop {
        match from(ng, &path).await {
            Ok(ws) => break ws,
            Err(429) => {
                assert!(tokio::time::Instant::now() < deadline, "never admitted");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(status) => panic!("refused {status}: the token was spent"),
        }
    };
    // And the classic session inside it runs in that place rather than
    // being refused for a second one.
    let mut t = Tunnel::new(ws);
    t.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    let hello = t.read_exact(8).await;
    assert_eq!(&hello[..4], b"TRTP");
    t.send(
        REQ_LOGIN,
        &[
            (tag::NAME, b"Tunnelling".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    t.recv_type(HDR_TASK).await;
    t.recv_type(HDR_SELFINFO).await;
    // Every place is held again, the tunnel's among them. The tunnel
    // spent the address's last new connection, so a probe now would be
    // refused as too fast whether or not the tunnel holds a place; one
    // made after the address has earned another is refused only because
    // every place is taken.
    tokio::time::sleep(hxd_core::limits::RECONNECT_EVERY + Duration::from_millis(250)).await;
    assert_eq!(from(ng, "/ng").await.err(), Some(429));
}

#[tokio::test]
async fn an_authorization_header_that_is_not_a_bearer_token_is_a_401() {
    // §6.1: a token that doesn't work is never a silent downgrade to an
    // unauthenticated request — and neither is a scheme we don't speak.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    for header in ["Basic dXNlcjpwdw==", "Bearer", "bearer"] {
        let r = http(
            ng,
            "POST",
            "/identity/unlink",
            &[("Authorization", header)],
            b"",
        )
        .await;
        assert_eq!(r.status, 401, "{header:?}");
    }
    // The scheme itself is case-insensitive (RFC 7235), so this one is a
    // real token and gets as far as the unlink.
    let p = person(26, "Cased");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let header = format!("bearer {token}");
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[("Authorization", &header)],
        b"",
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "not_linked");
}

#[tokio::test]
async fn an_empty_cert_header_from_a_trusted_proxy_is_no_certificate() {
    // HAProxy's `%[ssl_c_der,base64]` is empty when the client offered
    // none. Treating that as an undecodable certificate made every plain
    // upgrade through the proxy a 400 and a log line.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) =
        start_server_with_proxies(dir.path(), IdentityConfig::default(), &["127.0.0.1"]).await;
    let r = http(
        ng,
        "GET",
        "/.well-known/hotline",
        &[("X-Hotline-Client-Cert", "")],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("X-Hotline-Client-Cert", "".parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "plain" })).await;
    assert!(ok["ok"]["self"].get("identity").is_none(), "{ok}");

    // A template that interpolated nothing between two spaces says the
    // same thing, and answering it with a 400 and a warning per request
    // is the log flood the empty case was fixed for.
    let r = http(
        ng,
        "GET",
        "/.well-known/hotline",
        &[("X-Hotline-Client-Cert", "   ")],
        b"",
    )
    .await;
    assert_eq!(r.status, 200);
    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("X-Hotline-Client-Cert", "   ".parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req)
        .await
        .expect("whitespace is emptiness, not a broken certificate");
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "plain" })).await;
    assert!(ok["ok"]["self"].get("identity").is_none(), "{ok}");
}

#[tokio::test]
async fn deny_is_re_decided_when_a_device_on_file_comes_back() {
    // §8.1 `deny`, and §13's "read-only admission": re-admitting a
    // cached device honours an existing link, but the policy is decided
    // again. It used to be skipped, so a device cached while its account
    // was linked was let back in as a guest on every upgrade after the
    // operator removed the link — for the life of its certificate, which
    // the spec recommends be 90 days. `deny` was then no lockout at all.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Deny,
        ..Default::default()
    };
    let (_legacy, ng, _ctx) = start_server_with_proxies(dir.path(), cfg, &["127.0.0.1"]).await;
    let p = person(23, "Returning");

    // Link the classic account at auth; this is also what puts the
    // device on file.
    let r = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let auth = r.json();
    assert_eq!(auth["outcome"], "linked");
    let token = auth["token"].as_str().unwrap().to_owned();

    // The operator changes their mind: unlink.
    let bearer = format!("Bearer {token}");
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[("Authorization", &bearer)],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    // The device is still on file and its certificate still valid, so
    // the upgrade needs no token — and must be refused.
    let hdr = cert_header(&p.dev.public(), None);
    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("X-Hotline-Client-Cert", hdr.parse().unwrap());
    assert!(
        tokio_tungstenite::connect_async(req).await.is_err(),
        "a cached device must not walk around new_accounts = deny"
    );

    // As is a fresh authentication.
    let r = try_authenticate(ng, &person(24, "Stranger"), json!({})).await;
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "denied");

    // And so is the token minted while the account *was* linked. It
    // lives a minute; the unlink happened inside that, and the login
    // behind it used to find no account and fall through to a guest —
    // the same hole one indirection along.
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let reply = c.request("login", json!({ "nick": "returning" })).await;
    // §8.1's word for a policy refusal. Not `login_failed`: this socket
    // sent no credentials, so nothing about a login failed, and a client
    // told otherwise retries with a password it does not have.
    assert_eq!(reply["error"]["code"], "denied", "{reply}");
}

#[tokio::test]
async fn an_undecodable_cert_header_from_a_trusted_proxy_is_a_400() {
    // nginx's `$ssl_client_escaped_cert` is URL-encoded PEM. Falling
    // through would admit the request as an unauthenticated guest, and
    // the operator would see "mTLS silently isn't working".
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) =
        start_server_with_proxies(dir.path(), IdentityConfig::default(), &["127.0.0.1"]).await;
    let escaped = "-----BEGIN%20CERTIFICATE-----%0AMIIB...%0A-----END%20CERTIFICATE-----%0A";
    let r = http(
        ng,
        "GET",
        "/.well-known/hotline",
        &[("X-Hotline-Client-Cert", escaped)],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "discovery doesn't read the header");
    let r = http(
        ng,
        "POST",
        "/identity/auth",
        &[
            ("Content-Type", "application/json"),
            ("X-Hotline-Client-Cert", escaped),
        ],
        json!({ "card": "", "device_cert": "" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 400);
    assert!(
        String::from_utf8_lossy(&r.body).contains("base64 DER"),
        "{}",
        String::from_utf8_lossy(&r.body)
    );
}

// --- Bounds and refusals -------------------------------------------------

#[tokio::test]
async fn a_token_expires_and_an_oversized_body_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(23, "Bounded");

    // A token is single-use at upgrade.
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_c, _ok) = ng_login(ng, &token, "once").await;
    let r = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}")).await;
    assert!(r.is_err(), "a spent token must not open a second socket");

    // A garbage token is a 401, never a silent downgrade to guest.
    let r = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token=AAAA")).await;
    assert!(r.is_err());

    // Bodies are capped well below what a card storm would need.
    let big = vec![b'x'; 128 * 1024];
    let r = http(
        ng,
        "PUT",
        "/identity/card",
        &[("Content-Type", "application/cbor")],
        &big,
    )
    .await;
    assert!(r.status == 401 || r.status == 400, "status {}", r.status);
}

#[tokio::test]
async fn a_request_head_that_never_arrives_is_dropped() {
    // hyper's header timeout is inert without a timer, and the move to
    // hyper took away the accept timeout the port used to have.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let mut s = TcpStream::connect(ng).await.unwrap();
    s.write_all(b"GET /ng HTTP/1.1\r\nHost: x\r\n")
        .await
        .unwrap();
    // `login_timeout` in the fixture is 5s; the server must close on its
    // own rather than hold the task for as long as we care to wait.
    let mut buf = Vec::new();
    let closed = timeout(Duration::from_secs(15), s.read_to_end(&mut buf)).await;
    assert!(closed.is_ok(), "the connection was never closed");
}

#[tokio::test]
async fn identity_login_false_denies_and_a_created_account_refuses_the_legacy_port() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        unattested: hxd_ng_session::Unattested::Allow,
        ..Default::default()
    };
    let (legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;

    let p = person(24, "Newcomer");
    let auth = authenticate(ng, &p).await;
    assert_eq!(auth["outcome"], "created");
    let login = auth["account"].as_str().unwrap().to_owned();
    let token = auth["token"].as_str().unwrap().to_owned();
    assert!(hxd::account_at(dir.path().join("accounts"), &login).is_ok());

    // The whole point of §8.3: the account has no password, and an empty
    // one is not a way in. Without this every created account is open to
    // anyone who types its login on :5500.
    let mut s = TcpStream::connect(legacy).await.unwrap();
    s.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.unwrap();
    let mut hello = [0u8; 8];
    s.read_exact(&mut hello).await.unwrap();
    s.write_all(&pack_frame(
        REQ_LOGIN,
        1,
        0,
        &[
            (tag::LOGIN, login.bytes().map(|b| b ^ 0xff).collect()),
            (tag::PASSWORD, Vec::new()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    ))
    .await
    .unwrap();
    let f = timeout(
        Duration::from_secs(5),
        hxd_session::frame::read_frame(&mut s),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(f.flag, 1, "the login must be refused");

    // `login = false` on an account with no password would leave nobody
    // able to reach it, so it is read as true: the key still works.
    let text = refile(&dir, &login, None, "login = false\n");
    hxd::replace_account(dir.path().join("accounts"), &login, &text).unwrap();
    let r = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["outcome"], "linked");

    // With a password to fall back on, the flag is the account's own, and
    // it denies the identity path.
    let text = refile(&dir, &login, Some("pw"), "login = false\n");
    hxd::replace_account(dir.path().join("accounts"), &login, &text).unwrap();
    let r = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "denied");

    // A token minted before the policy edit is re-decided at application
    // login; it must not turn the same identity into a guest session.
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let reply = c.request("login", json!({})).await;
    assert_eq!(reply["error"]["code"], "denied", "{reply}");
}

#[tokio::test]
async fn an_identity_login_reports_an_account_backend_failure_as_server_error() {
    let dir = tempfile::tempdir().unwrap();
    let switches = Arc::new(Switches::default());
    BACKEND.set(Some(switches.clone()));
    let down = &switches.down;
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(59, "Backend Error");
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    let token = auth.json()["token"].as_str().unwrap().to_owned();
    down.store(true, std::sync::atomic::Ordering::Relaxed);

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let reply = c.request("login", json!({})).await;
    down.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(reply["error"]["code"], "server_error", "{reply}");
}

/// A password changed between a login's read of its account and its attach
/// refuses it, by password or by key and on either wire, with nobody on
/// the roster; the same login after it is admitted.
#[tokio::test]
async fn a_login_whose_accounts_password_changes_as_it_attaches_is_refused() {
    for policy in [
        hxd_session::TrtpLogin::Verify,
        hxd_session::TrtpLogin::Trust,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let switches = Arc::new(Switches::default());
        BACKEND.set(Some(switches.clone()));
        let (_legacy, ng, ctx) =
            start_server_with(dir.path(), IdentityConfig::default(), policy).await;
        let p = person(61, "Racer");
        let link = json!({ "login": "bob", "password": "s3cret" });
        assert_eq!(try_authenticate(ng, &p, link).await.status, 200);
        let mut password = "s3cret".to_owned();
        for how in ["ng password", "ng key", "tunnel"] {
            for races in [true, false] {
                let what = format!("{policy:?}, {how}, races {races}");
                let next = format!("{password}+");
                let by_key =
                    how == "ng key" || (how == "tunnel" && policy == hxd_session::TrtpLogin::Trust);
                let arm = || {
                    if !races {
                        return;
                    }
                    let (core, next) = (ctx.core.clone(), next.clone());
                    let change = move || {
                        core.operator_account_update("bob", |a| {
                            Ok(hxd_core::AccountEdit {
                                login: a.login.clone(),
                                password: Some(next),
                                ..Default::default()
                            })
                        })
                        .unwrap();
                    };
                    *switches.after_read.lock().unwrap() = Some((by_key, Box::new(change)));
                };
                let refused = match how {
                    "tunnel" => {
                        let tunnel = tunnel_open(ng, &p).await;
                        arm();
                        let login = login_over(tunnel, b"bob", password.as_bytes()).await;
                        login
                            .err()
                            .inspect(|e| assert_eq!(e, "Login failed.", "{what}"))
                    }
                    _ => {
                        let (query, params) = match how {
                            "ng key" => {
                                let auth = authenticate(ng, &p).await;
                                let token = auth["token"].as_str().unwrap();
                                (format!("?token={token}"), json!({}))
                            }
                            _ => (
                                String::new(),
                                json!({ "login": "bob", "password": password }),
                            ),
                        };
                        let url = format!("ws://{ng}/ng{query}");
                        let (ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
                        let mut c = Ng::from_ws(ws).await;
                        arm();
                        let reply = c.request("login", params).await;
                        let code = reply["error"]["code"].as_str().map(str::to_owned);
                        code.inspect(|e| assert_eq!(e, "login_failed", "{what}"))
                    }
                };
                assert_eq!(refused.is_some(), races, "{what}");
                assert!(switches.after_read.lock().unwrap().is_none(), "{what}");
                if races {
                    assert!(ctx.core.snapshot().is_empty(), "{what}");
                    password = next;
                }
                for user in ctx.core.snapshot() {
                    ctx.core.end_session(user.uid);
                }
            }
        }
    }
}

#[tokio::test]
async fn deny_outranks_a_pending_classic_link_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Deny,
        unattested: hxd_ng_session::Unattested::Allow,
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let p = person(60, "Pending");
    let auth = try_authenticate(ng, &p, json!({ "login": "locked", "password": "pw" })).await;
    assert_eq!(auth.status, 403, "{}", String::from_utf8_lossy(&auth.body));
    assert_eq!(auth.json()["error"], "denied");
}

#[tokio::test]
async fn create_does_not_make_link_unreachable() {
    // With `create`, the first token-only auth used to make an account,
    // after which `/identity/link` could only ever say `already_linked`.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        unattested: hxd_ng_session::Unattested::Allow,
        ..Default::default()
    };
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;

    let p = person(25, "Linker");
    let auth = try_authenticate(ng, &p, json!({ "create": false })).await;
    assert_eq!(auth.status, 200);
    let auth = auth.json();
    assert_eq!(auth["outcome"], "guest");
    assert!(auth["account"].is_null());

    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[(
            "Authorization",
            &format!("Bearer {}", auth["token"].as_str().unwrap()),
        )],
        json!({ "login": "bob", "password": "s3cret" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["linked"], "bob");
    // Credentials on the auth itself imply the same thing.
    let q = person(26, "Direct");
    let auth = try_authenticate(ng, &q, json!({ "login": "locked", "password": "pw" })).await;
    assert_eq!(auth.status, 200);
    // `locked` forbids self-linking, so this is a pending link — not a
    // brand-new account made behind the user's back.
    assert_eq!(auth.json()["outcome"], "classic_pending_link");
    let made = ctx.auth.find_by_fingerprint(&q.id.fingerprint().0).unwrap();
    assert_eq!(made, None);
}

#[tokio::test]
async fn a_management_token_still_opens_a_socket() {
    // `/identity/link` used to spend the single-use token, so a client
    // had to re-run challenge/auth to use what it had just linked.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(27, "Manager");
    let auth = authenticate(ng, &p).await;
    let token = auth["token"].as_str().unwrap().to_owned();
    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[("Authorization", &format!("Bearer {token}"))],
        json!({ "login": "bob", "password": "s3cret" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (_c, ok) = ng_login(ng, &token, "m").await;
    assert_eq!(ok["self"]["identity"]["account"], "bob");
}

#[tokio::test]
async fn a_put_card_replaces_the_served_bytes_only_when_it_is_newer() {
    // §7: the cached bytes are what `GET /identity/card` serves, and a
    // card of equal `updated` must not change them.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(27, "Editing");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let bearer = format!("Bearer {token}");
    let at = now() + 60;
    let newer = Card::new(&p.id, "Edited", at).sign(&p.id, vec![]).unwrap();
    let same_stamp = Card::new(&p.id, "Edited Again", at)
        .sign(&p.id, vec![])
        .unwrap();
    let older = Card::new(&p.id, "Stale", at - 1)
        .sign(&p.id, vec![])
        .unwrap();

    async fn put(ng: SocketAddr, bearer: &str, body: &[u8]) -> HttpReply {
        http(
            ng,
            "PUT",
            "/identity/card",
            &[
                ("Authorization", bearer),
                ("Content-Type", "application/cbor"),
            ],
            body,
        )
        .await
    }
    let r = put(ng, &bearer, &newer).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["updated"], true);
    assert_eq!(put(ng, &bearer, &older).await.json()["updated"], false);
    assert_eq!(put(ng, &bearer, &same_stamp).await.json()["updated"], false);

    let path = format!("/identity/card/{}", p.id.fingerprint());
    let r = http(ng, "GET", &path, &[], b"").await;
    assert_eq!(r.body, newer, "the served bytes are the newest card");
    let etag = r.header("etag").unwrap();
    assert!(etag.starts_with(&format!("\"{at}-")), "{etag}");

    // Someone else's card, over this identity's token.
    let q = person(28, "Interloper");
    let r = put(ng, &bearer, &q.card).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "bad_card");
}

#[tokio::test]
async fn an_account_with_no_password_cannot_be_unlinked_into_nothing() {
    // §8.4 `would_orphan`: `create` writes an account whose only way in
    // is the key, so clearing the link would strand it.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        unattested: hxd_ng_session::Unattested::Allow,
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let p = person(29, "Fresh");
    let auth = authenticate(ng, &p).await;
    assert_eq!(auth["outcome"], "created");
    let login = auth["account"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {}", auth["token"].as_str().unwrap());
    let hdr = [("Authorization", bearer.as_str())];
    let r = http(ng, "POST", "/identity/unlink", &hdr, b"").await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "would_orphan");

    // With a password on the account there is another way in, so it goes.
    let text = refile(&dir, &login, Some("pw"), "");
    hxd::put_account(dir.path().join(format!("accounts/{login}.toml")), text).unwrap();
    let r = http(ng, "POST", "/identity/unlink", &hdr, b"").await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["unlinked"], login);
}

#[tokio::test]
async fn past_the_creation_ceiling_an_identity_is_a_guest() {
    // §12: `create` writes a file per never-seen key, so the ceiling is
    // what keeps a flood from filling the disk. Past it the feature
    // degrades; the server doesn't.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Create,
        unattested: hxd_ng_session::Unattested::Allow,
        max_new_accounts_per_hour: Some(1),
        ..Default::default()
    };
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let before = ctx.auth.logins().unwrap();
    let first = authenticate(ng, &person(41, "First")).await;
    assert_eq!(first["outcome"], "created");
    let second = authenticate(ng, &person(42, "Second")).await;
    assert_eq!(second["outcome"], "guest");
    assert!(second["account"].is_null());
    // The one that was refused a file gets one on a later hour, not a
    // half-written account: nothing was charged for it.
    let created = (ctx.auth.logins().unwrap().iter())
        .filter(|l| !before.contains(l))
        .count();
    assert_eq!(created, 1, "the second identity got no account");
}

#[tokio::test]
async fn trtp_login_trust_uses_the_linked_account_whatever_the_client_types() {
    // §8.3 `trust`: the identity is the credential, so a 1.5 login box
    // can hold anything. `identity_login = false` is still not overridden.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with(
        dir.path(),
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Trust,
    )
    .await;
    let p = person(43, "Trusted");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let r = http(
        ng,
        "POST",
        "/identity/link",
        &[
            ("Authorization", &format!("Bearer {token}")),
            ("Content-Type", "application/json"),
        ],
        json!({ "login": "bob", "password": "s3cret" })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    // Now a tunnelled login with a name and password that mean nothing.
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut t = Tunnel::new(ws);
    t.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    t.read_exact(8).await;
    let xor = |b: &[u8]| b.iter().map(|x| x ^ 0xff).collect::<Vec<u8>>();
    t.send(
        REQ_LOGIN,
        &[
            (tag::LOGIN, xor(b"whoever")),
            (tag::PASSWORD, xor(b"whatever")),
            (tag::NAME, b"n".to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    let reply = t.recv_type(HDR_TASK).await;
    assert_eq!(reply.flag, 0, "trust admits on the identity alone");
    t.recv_type(HDR_SELFINFO).await;

    // On the roster it is bob, admin bit and all.
    let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut obs = Ng::from_ws(ws2).await;
    let ok = obs.request("login", json!({ "nick": "obs" })).await;
    let row = ok["ok"]["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["identity"]["fingerprint"] == p.id.fingerprint().to_string())
        .unwrap()
        .clone();
    assert_eq!(row["admin"], true, "{row}");
}

/// Whether the server holds a successor commitment of `p`'s.
fn anchored(ctx: &NgCtx, p: &Person) -> bool {
    let accounts = ctx.core.accounts().unwrap();
    accounts.anchor(&p.id.fingerprint().0).is_some()
}

#[tokio::test]
async fn a_successor_commitment_survives_a_restart() {
    // A commitment only this process remembers hands the attacker
    // "restart the server" as the way to move it.
    let dir = tempfile::tempdir().unwrap();
    // `create`, so the identity has an account here and therefore the
    // standing an anchor asks for (§3.4, §13).
    let cfg = || IdentityConfig {
        anchors: true,
        new_accounts: hxd_ng_session::NewAccounts::Create,
        unattested: hxd_ng_session::Unattested::Allow,
        ..Default::default()
    };
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg(), hxd_session::TrtpLogin::Verify).await;
    let id = IdentityKey::from_seed(&[28; 32]);
    let dev = DeviceKey::from_seed(&[128; 32]);
    let cert = DeviceCert::for_device(&id, &dev, now() - 5, cert::RECOMMENDED_LIFETIME)
        .unwrap()
        .sign(&id);
    let card = |successor: Option<[u8; 32]>, at: u64| {
        let mut c = Card::new(&id, "Anchored", at);
        c.successor = successor;
        c.sign(&id, vec![]).unwrap()
    };
    let p = Person {
        id: IdentityKey::from_seed(&[28; 32]),
        dev: DeviceKey::from_seed(&[128; 32]),
        card: card(Some([0x99; 32]), now()),
        cert: cert.clone(),
    };
    let a = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    assert_eq!(a.json()["outcome"], "created");
    assert!(anchored(&ctx, &p), "the commitment is taken");

    // A second server on what the first has on disk: a restart, in effect.
    let dir2 = tempfile::tempdir().unwrap();
    let db = rusqlite::Connection::open(dir.path().join("core.db")).unwrap();
    let copy = dir2.path().join("core.db");
    db.execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let (_l2, ng2, _c2) =
        start_server_with(dir2.path(), cfg(), hxd_session::TrtpLogin::Verify).await;
    let moved = Person {
        id: IdentityKey::from_seed(&[28; 32]),
        dev: DeviceKey::from_seed(&[128; 32]),
        card: card(Some([0x9a; 32]), now() + 1),
        cert,
    };
    let r = try_authenticate(ng2, &moved, json!({})).await;
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["error"], "bad_card");
}

#[tokio::test]
async fn an_identity_with_no_standing_here_is_not_anchored() {
    // §13 bounds every table an unauthenticated caller can grow. With
    // `unattested = guest` any fresh key reaches `/identity/auth`, so
    // "anchor every card that carries a successor" was a durable line
    // per key, forever. An anchor protects a relationship; a key with
    // no account and no attestation here has none yet.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        anchors: true,
        ..Default::default()
    };
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let id = IdentityKey::from_seed(&[31; 32]);
    let dev = DeviceKey::from_seed(&[131; 32]);
    let mut c = Card::new(&id, "Passer-by", now());
    c.successor = Some([0x71; 32]);
    let p = Person {
        card: c.sign(&id, vec![]).unwrap(),
        cert: DeviceCert::for_device(&id, &dev, now() - 5, cert::RECOMMENDED_LIFETIME)
            .unwrap()
            .sign(&id),
        id,
        dev,
    };
    let auth = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    assert_eq!(auth.json()["outcome"], "unattested_guest");
    assert!(!anchored(&ctx, &p), "a guest key must not write an anchor");

    // The commitment still holds for this run, from the card cache.
    let mut moved = Card::new(&p.id, "Passer-by", now() + 1);
    moved.successor = Some([0x72; 32]);
    let moved = Person {
        id: IdentityKey::from_seed(&[31; 32]),
        dev: DeviceKey::from_seed(&[131; 32]),
        card: moved.sign(&p.id, vec![]).unwrap(),
        cert: p.cert.clone(),
    };
    let r = try_authenticate(ng, &moved, json!({})).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "bad_card");
}

#[tokio::test]
async fn a_handle_too_young_for_the_policy_is_not_anchored() {
    // Standing is the *accepted* attestation, `min_attestation_age` and
    // all — the same test the policy in §8.1 applies. A registrar that
    // registers freely would otherwise let throwaway handles fill the
    // anchor table, after which the identities the commitment is for
    // stop being anchored.
    let dir = tempfile::tempdir().unwrap();
    let reg = ServerKey::from_seed(&[0x37; 32]);
    let mut cfg = IdentityConfig {
        anchors: true,
        min_attestation_age: 86_400,
        unattested: hxd_ng_session::Unattested::Guest,
        ..Default::default()
    };
    cfg.registrar_keys.insert("hl.example".into(), reg.public());
    let (_legacy, ng, ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;

    let mut p = person(37, "Registered This Morning");
    let att = |registered: u64| hl_identity::Attestation {
        identity: p.id.public(),
        registrar: "hl.example".into(),
        registrar_key: reg.public(),
        handle: "fresh".into(),
        registered,
        issued: now() - 5,
        expires: now() + 86_400,
        level: None,
    };
    let mut c = Card::new(&p.id, "Registered This Morning", now());
    c.successor = Some([0x73; 32]);
    p.card = c
        .sign(&p.id, vec![att(now() - 60).signed_value(&reg)])
        .unwrap();

    let auth = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    // The handle verified, so it is reported — but it doesn't count.
    assert_eq!(auth.json()["handle"], "fresh@hl.example");
    assert_eq!(auth.json()["outcome"], "unattested_guest");
    assert!(
        !anchored(&ctx, &p),
        "a handle below the age floor is not standing"
    );

    // The same identity with a registration old enough to count does
    // anchor, which is what makes the assertion above about the floor
    // rather than about attestations in general.
    let mut old = person(38, "Registered Last Year");
    let att = hl_identity::Attestation {
        identity: old.id.public(),
        registrar: "hl.example".into(),
        registrar_key: reg.public(),
        handle: "settled".into(),
        registered: now() - 86_400 * 365,
        issued: now() - 5,
        expires: now() + 86_400,
        level: None,
    };
    let mut c = Card::new(&old.id, "Registered Last Year", now());
    c.successor = Some([0x74; 32]);
    old.card = c.sign(&old.id, vec![att.signed_value(&reg)]).unwrap();
    let auth = try_authenticate(ng, &old, json!({})).await;
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    assert_eq!(auth.json()["outcome"], "guest");
    assert!(anchored(&ctx, &old), "an accepted attestation is standing");
}

#[tokio::test]
async fn a_client_behind_a_proxy_does_not_choose_its_own_address() {
    // §5.3: the forwarded address is the *rightmost* element that isn't
    // a trusted proxy. Reading the first element instead let the client
    // pick: nginx's `$proxy_add_x_forwarded_for` and HAProxy's `option
    // forwardfor` append what they see to whatever the client sent, so
    // everything left of the proxy's own entry is the client's own text.
    // A banned user got a fresh address per connection, and anyone could
    // be made to inherit someone else's ban.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server_with_proxies(
        dir.path(),
        IdentityConfig::default(),
        &["127.0.0.1", "10.0.0.0/8"],
    )
    .await;

    /// A `/ng` socket with a forwarded-for header, or `None` if the
    /// server refused the upgrade.
    async fn as_addr(ng: SocketAddr, xff: &str) -> Option<Ng> {
        let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
        req.headers_mut()
            .insert("X-Forwarded-For", xff.parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(req).await.ok()?;
        Some(Ng::from_ws(ws).await)
    }
    /// A `/ng` socket that must be admitted: one refused 429 for its
    /// address's reconnect rate (`[limits]`) waits for the next
    /// connection it earns, so this test does not depend on how many
    /// the default burst allows.
    async fn admitted(ng: SocketAddr, xff: &str) -> Ng {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
            req.headers_mut()
                .insert("X-Forwarded-For", xff.parse().unwrap());
            match tokio_tungstenite::connect_async(req).await {
                Ok((ws, _)) => return Ng::from_ws(ws).await,
                Err(tokio_tungstenite::tungstenite::Error::Http(r))
                    if r.status().as_u16() == 429 =>
                {
                    assert!(tokio::time::Instant::now() < deadline, "never admitted");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(e) => panic!("{xff}: refused: {e}"),
            }
        }
    }
    async fn login(c: &mut Ng) -> Value {
        let ok = c
            .request(
                "login",
                json!({ "login": "bob", "password": "s3cret", "nick": "Bob" }),
            )
            .await;
        assert!(ok.get("ok").is_some(), "{ok}");
        ok["ok"].clone()
    }

    // One connection through the proxy, banned by uid: a guest's, so
    // what the kick bans is its address alone, and bob stays welcome.
    let mut c = as_addr(ng, "203.0.113.7, 10.0.0.7")
        .await
        .expect("a fresh address behind two trusted proxy hops");
    let ok = c.request("login", json!({ "nick": "guest" })).await;
    let uid = ok["ok"]["self"]["uid"].as_u64().unwrap() as u16;
    ctx.core.kick(uid, Some(Duration::from_secs(60))).unwrap();
    drop(c);

    // Coming back, whatever the client puts in front of what the proxy
    // appends.
    assert!(
        as_addr(ng, "203.0.113.7, 10.0.0.7").await.is_none(),
        "the banned address must be refused"
    );
    assert!(
        as_addr(ng, "198.51.100.1, 203.0.113.7, 10.0.0.7")
            .await
            .is_none(),
        "a client-supplied first element must not shed the ban"
    );
    // And nobody can hand someone else's ban to a stranger by naming it
    // in the part of the header they control.
    let mut c = as_addr(ng, "203.0.113.7, 198.51.100.1, 10.0.0.7")
        .await
        .expect("the rightmost element is who the proxy saw");
    login(&mut c).await;
    drop(c);

    // The per-address detach cap counts the same address, however many
    // different values the client writes ahead of it. Every connection
    // here is one address's, so each is closed before the next opens.
    let mut parked = Vec::new();
    for i in 0..3 {
        let mut c = admitted(ng, &format!("203.0.113.{i}, 198.51.100.9, 10.0.0.7")).await;
        let ok = login(&mut c).await;
        parked.push((
            ok["session"].as_str().unwrap().to_owned(),
            ok["token"].as_str().unwrap().to_owned(),
        ));
        // Drop the socket without logging out: the session detaches.
        drop(c);
        // Serialised so "oldest first" is unambiguous.
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (session, token) = parked[0].clone();
    let mut c = admitted(ng, "198.51.100.9, 10.0.0.7").await;
    let reply = c
        .request(
            "resume",
            json!({ "session": session, "token": token, "last_seq": 0 }),
        )
        .await;
    assert!(
        reply.get("error").is_some(),
        "max_detached_per_addr = 2 must have ended the oldest: {reply}"
    );
    drop(c);
    // The newest two are still there.
    let (session, token) = parked[2].clone();
    let mut c = admitted(ng, "198.51.100.9, 10.0.0.7").await;
    let reply = c
        .request(
            "resume",
            json!({ "session": session, "token": token, "last_seq": 0 }),
        )
        .await;
    assert!(reply.get("ok").is_some(), "{reply}");
}

#[tokio::test]
async fn the_rfc_7239_header_is_read_only_where_the_operator_says_so() {
    // `forwarded_header` is a declaration about the proxy, and the two
    // halves of it both matter end to end: the named header is walked
    // like the other one, and the header that was *not* named is
    // ignored however plausible it looks — nginx forwards a
    // client-supplied `Forwarded:` untouched, so believing it on a
    // deployment that writes `X-Forwarded-For` would undo the walk.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server_forwarded(dir.path(), &["127.0.0.1", "10.0.0.0/8"]).await;

    async fn login_from(ng: SocketAddr, header: &str, value: &str) -> Option<u64> {
        let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
        req.headers_mut().insert(
            tokio_tungstenite::tungstenite::http::header::HeaderName::from_bytes(header.as_bytes())
                .unwrap(),
            value.parse().unwrap(),
        );
        let (ws, _) = tokio_tungstenite::connect_async(req).await.ok()?;
        let mut c = Ng::from_ws(ws).await;
        // A guest, whom a kick-with-ban bans by address alone.
        let ok = c.request("login", json!({ "nick": "guest" })).await;
        ok["ok"]["self"]["uid"].as_u64()
    }

    // The rightmost element that isn't ours, over two of our own hops.
    let uid = login_from(
        ng,
        "forwarded",
        "for=203.0.113.9, for=198.51.100.4;proto=https, for=10.0.0.7",
    )
    .await
    .expect("a fresh address");
    ctx.core
        .kick(uid as u16, Some(Duration::from_secs(60)))
        .unwrap();
    assert!(
        login_from(ng, "forwarded", "for=198.51.100.4")
            .await
            .is_none(),
        "the ban is about the element the walk chose"
    );

    // `X-Forwarded-For` is not this deployment's header, so a client
    // that writes one is naming nobody: it lands on the proxy's own
    // address, which is not banned.
    assert!(
        login_from(ng, "x-forwarded-for", "198.51.100.4")
            .await
            .is_some(),
        "the header the operator did not name carries no weight"
    );
}

#[tokio::test]
async fn identity_without_ng_is_reported_rather_than_ignored() {
    // `[identity]` is only read when `[ng]` is present, and a config that
    // sets one without the other looks like it works.
    let toml = r#"
[server]
bind = "127.0.0.1:0"
[identity]
new_accounts = "create"
"#;
    let config: hxd::Config = toml::from_str(toml).unwrap();
    let err = hxd::check_config(&config).unwrap_err();
    assert!(err.contains("[ng]"), "{err}");
}

/// §8.3 `verify`: an identity socket may land on the account linked to
/// it, or on an unlinked account it is allowed to link — nothing else.
/// §8.1: a link the operator disabled is a refusal, not a fallback.
#[tokio::test]
async fn a_tunnel_may_not_use_an_account_that_refuses_association() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    // `locked` has a password and `allow_self_link = false`.
    let p = person(50, "Tunneller");
    let auth = authenticate(ng, &p).await;
    let token = auth["token"].as_str().unwrap().to_owned();
    assert_eq!(
        tunnel_login_flag(ng, &token, "locked", "pw").await,
        1,
        "an account that refuses self-linking must not be reachable from \
         an identity socket, even with its password"
    );

    // And a self-linkable account still works, and gets linked.
    let auth = authenticate(ng, &p).await;
    let token = auth["token"].as_str().unwrap().to_owned();
    assert_eq!(
        tunnel_login_flag(ng, &token, "bob", "s3cret").await,
        0,
        "an unlinked, self-linkable account links and logs in"
    );
    assert_eq!(
        authenticate(ng, &p).await["outcome"],
        "linked",
        "and the link stuck"
    );
}

#[tokio::test]
async fn identity_login_false_denies_a_tunnelled_guest_rather_than_guesting_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(51, "Refused");

    // Link, then the operator turns identity login off for the account.
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.json()["outcome"], "linked");
    let text = refile(&dir, "bob", Some("s3cret"), "login = false\n");
    hxd::replace_account(dir.path().join("accounts"), "bob", &text).unwrap();

    // ng denies it (`account_for` → Denied → login_failed).
    let auth = try_authenticate(ng, &p, json!({})).await;
    assert_eq!(auth.status, 403, "{}", String::from_utf8_lossy(&auth.body));

    // Naming the account with its password is refused at the endpoint
    // for the same reason.
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.status, 403, "{}", String::from_utf8_lossy(&auth.body));

    // And so must the tunnel — which needs a token, so this uses one
    // minted *before* the operator turned identity login off. A guest
    // login on that socket used to fall through to an ordinary guest
    // session, which answers a question nobody asked.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(52, "Refused Too");
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.json()["outcome"], "linked");
    let token = auth.json()["token"].as_str().unwrap().to_owned();
    let text = refile(&dir, "bob", Some("s3cret"), "login = false\n");
    hxd::replace_account(dir.path().join("accounts"), "bob", &text).unwrap();
    assert_ne!(
        tunnel_login_flag(ng, &token, "", "").await,
        0,
        "a guest login on an identity socket the account refuses must fail"
    );
}

#[tokio::test]
async fn deny_reaches_the_tunnel_inside_the_token_window() {
    // §8.1 `deny` on the wire that cannot read `[identity]`. A token
    // lives a minute; unlink inside that window, open `/trtp` with it
    // and log in as guest, and the tunnelled login used to find no
    // account and hand out a guest session — the JSON wire's hole, one
    // wire over.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        new_accounts: hxd_ng_session::NewAccounts::Deny,
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let p = person(53, "Tunnelled");

    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    let auth = auth.json();
    assert_eq!(auth["outcome"], "linked");
    let token = auth["token"].as_str().unwrap().to_owned();

    // While that token is still good, the link goes away.
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[("Authorization", &format!("Bearer {token}"))],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));

    assert_ne!(
        tunnel_login_flag(ng, &token, "", "").await,
        0,
        "deny leaves no guest for a tunnelled identity to fall back to"
    );
}

/// A tunnelled classic login; returns the login reply's error flag.
async fn tunnel_login_flag(ng: SocketAddr, token: &str, login: &str, password: &str) -> u32 {
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut tun = Tunnel::new(ws);
    tun.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    tun.read_exact(8).await;
    tun.send(
        REQ_LOGIN,
        &[
            (tag::LOGIN, login.bytes().map(|b| b ^ 0xff).collect()),
            (tag::PASSWORD, password.bytes().map(|b| b ^ 0xff).collect()),
            (tag::NAME, login.as_bytes().to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ],
    )
    .await;
    tun.recv_type(HDR_TASK).await.flag
}

/// A token is a 401 on a server with identity off, not a silent guest.
#[tokio::test]
async fn a_token_offered_to_a_server_without_identity_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(Core::new());
    let auth: Arc<dyn hxd_core::AuthBackend> = hxd::test_accounts(dir.path());
    let ng_ctx = NgCtx {
        core,
        auth,
        cfg: Arc::new(NgConfig::default()),
        registry: Arc::new(Registry::new()),
        identity: None,
        tunnel: None,
        enroll: None,
        files: None,
        registrar: None,
        push: None,
        banner: None,
        metrics: None,
    };
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = l.local_addr().unwrap();
    tokio::spawn(hxd_ng_session::serve(l, ng_ctx));

    assert!(
        tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token=AAAA"))
            .await
            .is_err(),
        "a client that believes it authenticated must not be quietly guested"
    );
    // Without a token it is an ordinary anonymous socket, as before.
    assert!(tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .is_ok());
}

/// A `login`/`password` of the wrong JSON type is a client bug, not an
/// absence: reading it as "no credentials" answered 200 with a guest or
/// created outcome for a request that asked to link.
#[tokio::test]
async fn malformed_classic_credentials_are_a_400() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(52, "Typed");
    for body in [
        json!({ "login": 7, "password": 7 }),
        json!({ "login": "bob", "password": ["s3cret"] }),
        json!({ "login": { "name": "bob" }, "password": "s3cret" }),
    ] {
        let r = try_authenticate(ng, &p, body.clone()).await;
        assert_eq!(
            r.status,
            400,
            "{body}: {}",
            String::from_utf8_lossy(&r.body)
        );
    }
    // A null is an absence, which is what a JSON encoder emits for None.
    let r = try_authenticate(ng, &p, json!({ "login": null, "password": null })).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

/// §4 of `docs/private-messages.md`: linking an identity must claim the
/// account's existing mail, or the mailbox key changes under it and
/// everything already queued is stranded in a mailbox nobody can open.
#[tokio::test]
async fn linking_an_identity_takes_the_accounts_mail_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server_with_inbox(dir.path()).await;

    // Alice writes to bob while bob is offline and unlinked, so the
    // mail is keyed by the bare login.
    let (mut alice, _) = ng_password_login(ng, "alice").await;
    let ok = alice
        .request(
            "msg",
            json!({ "to_login": "bob", "text": "before you linked" }),
        )
        .await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let bare = hxd_core::inbox::Mailbox::login("bob");
    assert_eq!(ctx.core.inbox_counts_of(&bare).total, 1);

    // Bob links an identity to that account.
    let p = person(40, "Bob");
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.status, 200, "{}", String::from_utf8_lossy(&auth.body));
    assert_eq!(auth.json()["outcome"], "linked");

    // The mailbox moved with the link; nothing is left under the login.
    let linked = hxd_core::inbox::Mailbox::identified("bob", p.id.fingerprint().0);
    assert_eq!(
        ctx.core.inbox_counts_of(&linked).total,
        1,
        "the mail followed the identity"
    );
    assert_eq!(
        ctx.core.inbox_counts_of(&bare).total,
        0,
        "and none was left where the next holder of `bob` would find it"
    );

    // And bob reads it, on the identity-authenticated socket.
    let token = auth.json()["token"].as_str().unwrap().to_owned();
    let (mut bob, hello) = ng_login(ng, &token, "Bob").await;
    assert_eq!(hello["inbox"]["unread"], 1, "{hello}");
    let m = bob.event("msg").await;
    assert_eq!(m["data"]["text"], "before you linked", "{m}");
    assert_eq!(m["data"]["queued"], true, "it had been waiting");
}

/// An account that unlinks reads its bare login's mailbox again, which
/// counts on past every cursor the identity's showed it, so a client
/// that keeps them never meets one twice (`docs/private-messages.md` §5).
#[tokio::test]
async fn an_unlinked_account_is_never_shown_a_cursor_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with_inbox(dir.path()).await;
    let (mut alice, _) = ng_password_login(ng, "alice").await;
    let p = person(53, "Bob");
    let auth = try_authenticate(ng, &p, json!({ "login": "bob", "password": "s3cret" })).await;
    assert_eq!(auth.json()["outcome"], "linked");
    let token = auth.json()["token"].as_str().unwrap().to_owned();
    let (mut linked, _) = ng_login(ng, &token, "Bob").await;
    for text in ["one", "two"] {
        let ok = alice
            .request("msg", json!({ "to_login": "bob", "text": text }))
            .await;
        assert!(ok.get("ok").is_some(), "{ok}");
    }
    let mut seen = Vec::new();
    for _ in 0..2 {
        seen.push(linked.event("msg").await["data"]["id"].as_u64().unwrap());
    }

    let fresh = authenticate(ng, &p).await;
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[(
            "Authorization",
            &format!("Bearer {}", fresh["token"].as_str().unwrap()),
        )],
        b"",
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut bare = Ng::from_ws(ws).await;
    let ok = bare
        .request("login", json!({ "login": "bob", "password": "s3cret" }))
        .await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let ok = alice
        .request("msg", json!({ "to_login": "bob", "text": "after" }))
        .await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let after = bare.event("msg").await["data"]["id"].as_u64().unwrap();
    assert!(
        seen.iter().all(|c| after > *c),
        "{after} counts on past {seen:?}"
    );
}

/// An identity admitted as a guest may leave mail, and has no inbox of
/// its own: its reply names the message by its reference, as any
/// sender's does, and never by the recipient's cursor.
#[tokio::test]
async fn an_identity_guest_is_told_its_queued_messages_reference_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with_inbox(dir.path()).await;
    let p = person(41, "Drifter");
    let auth = authenticate(ng, &p).await;
    assert_eq!(auth["outcome"], "unattested_guest");
    let (mut drifter, _) = ng_login(ng, auth["token"].as_str().unwrap(), "Drifter").await;
    let ok = drifter
        .request("msg", json!({ "to_login": "alice", "text": "hello" }))
        .await;
    assert_eq!(ok["ok"]["queued"], true, "{ok}");
    assert!(ok["ok"]["ref"].is_string(), "{ok}");
    assert!(ok["ok"].get("id").is_none(), "{ok}");
}

#[tokio::test]
async fn the_identity_routes_answer_cors_so_a_page_elsewhere_can_read_them() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    // The preflight `PUT /identity/card` triggers by sending
    // `application/cbor`, which is not a safelisted content type.
    let pre = http(
        ng,
        "OPTIONS",
        "/identity/card",
        &[
            ("Origin", "https://elsewhere.example"),
            ("Access-Control-Request-Method", "PUT"),
            ("Access-Control-Request-Headers", "content-type"),
        ],
        b"",
    )
    .await;
    assert_eq!(pre.status, 204);
    assert_eq!(pre.header("access-control-allow-origin"), Some("*"));
    assert!(
        pre.header("access-control-allow-methods")
            .is_some_and(|m| m.contains("PUT")),
        "{:?}",
        pre.headers
    );
    assert!(
        pre.header("access-control-allow-headers")
            .is_some_and(|h| h.contains("content-type")),
        "{:?}",
        pre.headers
    );

    // And the real answers carry the origin header, or the browser
    // discards a body it already fetched.
    for (method, path) in [
        ("GET", "/.well-known/hotline"),
        ("POST", "/identity/challenge"),
    ] {
        let r = http(
            ng,
            method,
            path,
            &[("Origin", "https://elsewhere.example")],
            b"",
        )
        .await;
        assert_eq!(r.status, 200, "{method} {path}");
        assert_eq!(
            r.header("access-control-allow-origin"),
            Some("*"),
            "{method} {path}"
        );
    }

    // `ETag` and the file-range response headers have to be exposed by
    // name: cross-origin, a page cannot read a header that is not on this
    // list. Cards use ETag for revalidation and Files uses the others for
    // exact progress and resume accounting. `Retry-After` likewise, for
    // the upload routes' 429, and `Upload-Offset` for a file upload's
    // pieces.
    let card = http(ng, "GET", "/identity/card/nope", &[], b"").await;
    assert_eq!(
        card.header("access-control-expose-headers"),
        Some("ETag, Content-Length, Content-Range, Accept-Ranges, Retry-After, Upload-Offset"),
        "{:?}",
        card.headers
    );

    // The upgrade paths are not part of this: CORS does not govern a
    // WebSocket, and answering preflight there would only be confusing.
    // Nor does their 404 carry the headers — saying a WebSocket path is
    // cross-origin-readable means nothing this layer intends.
    for path in ["/ng", "/nothing-here"] {
        let other = http(
            ng,
            "OPTIONS",
            path,
            &[("Origin", "https://elsewhere.example")],
            b"",
        )
        .await;
        assert_eq!(other.status, 404, "{path}");
        assert_eq!(
            other.header("access-control-allow-origin"),
            None,
            "{path} should not be labelled cross-origin-readable"
        );
    }
}

#[tokio::test]
async fn a_client_certificate_is_not_a_credential_on_a_request_that_carries_origin() {
    // These routes answer `Access-Control-Allow-Origin: *`, so whatever
    // authenticates them is readable cross-origin. A proxy-forwarded TLS
    // client certificate is ambient — the browser attaches it to whatever
    // a page fetches — so a hostile page could drive `/identity/unlink`
    // with the victim's certificate and read the answer.
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig::default();
    let (_legacy, ng, _ctx) = start_server_with_proxies(dir.path(), cfg, &["127.0.0.1"]).await;

    let p = person(60, "Certified");
    authenticate(ng, &p).await;
    let hdr = cert_header(&p.dev.public(), None);

    // The certificate alone still authenticates: this is the mTLS
    // binding for native callers, and it is not being withdrawn.
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[("X-Hotline-Client-Cert", &hdr)],
        b"",
    )
    .await;
    assert_eq!(
        r.status,
        409,
        "the certificate should have authenticated: {}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(r.json()["error"], "not_linked");

    // The same request from a page is refused rather than silently
    // downgraded — a caller that presented a certificate believes it
    // authenticated, and 401 says otherwise out loud.
    let r = http(
        ng,
        "POST",
        "/identity/unlink",
        &[
            ("X-Hotline-Client-Cert", &hdr),
            ("Origin", "https://evil.example"),
        ],
        b"",
    )
    .await;
    assert_eq!(
        r.status,
        401,
        "a page must not ride the certificate: {}",
        String::from_utf8_lossy(&r.body)
    );

    // `PUT /identity/card` and the upgrade go through the same door.
    let r = http(
        ng,
        "PUT",
        "/identity/card",
        &[
            ("X-Hotline-Client-Cert", &hdr),
            ("Content-Type", "application/cbor"),
            ("Origin", "https://evil.example"),
        ],
        &p.card,
    )
    .await;
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.body));

    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("X-Hotline-Client-Cert", hdr.parse().unwrap());
    req.headers_mut()
        .insert("Origin", "https://evil.example".parse().unwrap());
    assert!(
        tokio_tungstenite::connect_async(req).await.is_err(),
        "a WebSocket upgrade is not subject to CORS and would ride it just as well"
    );

    // A page that presents no certificate is untouched: it was never
    // authenticated, and it still connects as an ordinary guest.
    let mut req = format!("ws://{ng}/ng").into_client_request().unwrap();
    req.headers_mut()
        .insert("Origin", "https://app.example".parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut c = Ng::from_ws(ws).await;
    let ok = c.request("login", json!({ "nick": "nobody" })).await;
    assert!(ok["ok"]["self"].get("identity").is_none(), "{ok}");
}

// --- The enrollment mailbox (`docs/identity-enrollment.md` §5) ---------
//
// These live here rather than in a file of their own because the mailbox
// is one of the identity endpoints, and the harness above — a real
// server per case, `person()`, the raw `http()` client — is what they
// need. Splitting them off would mean a second copy of all of it.

/// A signed enrollment request from a device nobody has certified.
fn enroll_request(seed: u8) -> Vec<u8> {
    let d = hl_identity::DeviceKey::from_seed(&[seed; 32]);
    hl_identity::EnrollRequest::new(&d, now()).sign(&d)
}

/// A renewal: the same, carrying a certificate `identity` signed.
fn enroll_renewal(seed: u8, identity: &hl_identity::IdentityKey) -> Vec<u8> {
    let d = hl_identity::DeviceKey::from_seed(&[seed; 32]);
    let prev = hl_identity::DeviceCert::for_device(identity, &d, now(), 86_400)
        .unwrap()
        .sign(identity);
    let mut r = hl_identity::EnrollRequest::new(&d, now());
    r.prev = Some(prev);
    r.sign(&d)
}

async fn open_session(ng: SocketAddr, body: Value) -> HttpReply {
    http(
        ng,
        "POST",
        "/identity/enroll/sessions",
        &[("Content-Type", "application/json")],
        body.to_string().as_bytes(),
    )
    .await
}

/// Open a session and claim `id` for it, which is what `hlid agent`
/// does: the fingerprint alone buys nothing now, so a test that wants
/// codeless renewal routing has to prove the key like the holder does.
async fn open_standing(ng: SocketAddr, id: &hl_identity::IdentityKey) -> String {
    let session = open_session(ng, json!({})).await.json()["session"]
        .as_str()
        .unwrap()
        .to_owned();
    let claim =
        hl_identity::SessionClaim::new(id.public(), hl_identity::enroll::session_key(&session))
            .sign(id);
    let r = claim_identity(ng, &session, json!({ "claim": b64(&claim) })).await;
    assert_eq!(r.status, 204, "{}", String::from_utf8_lossy(&r.body));
    session
}

async fn claim_identity(ng: SocketAddr, session: &str, body: Value) -> HttpReply {
    http(
        ng,
        "POST",
        &format!("/identity/enroll/sessions/{session}/identity"),
        &[("Content-Type", "application/json")],
        body.to_string().as_bytes(),
    )
    .await
}

async fn post_request(ng: SocketAddr, body: Value) -> HttpReply {
    http(
        ng,
        "POST",
        "/identity/enroll/requests",
        &[("Content-Type", "application/json")],
        body.to_string().as_bytes(),
    )
    .await
}

#[tokio::test]
async fn a_device_enrolls_through_the_mailbox_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    // The holder opens a session and shows the user a code.
    let opened = open_session(ng, json!({})).await;
    assert_eq!(
        opened.status,
        200,
        "{}",
        String::from_utf8_lossy(&opened.body)
    );
    let o = opened.json();
    let session = o["session"].as_str().unwrap().to_owned();
    let code = o["code"].as_str().unwrap().to_owned();
    assert_eq!(o["expires_in"], 600);
    // Eight characters and a display hyphen, from an alphabet with no
    // confusable letters in it.
    assert_eq!(code.len(), 9, "{code}");
    assert_eq!(&code[4..5], "-", "{code}");
    assert!(
        !code.contains(['I', 'L', 'O', 'U']),
        "{code} has a confusable"
    );

    // The device posts a request under that code.
    let request = enroll_request(2);
    let posted = post_request(ng, json!({ "code": code, "request": b64(&request) })).await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );
    let request_secret = posted.json()["request"].as_str().unwrap().to_owned();

    // The holder sees it, and gets back exactly the bytes that were
    // posted — the mailbox does not rewrite what it carries.
    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(polled.status, 200);
    let pending = polled.json();
    let entry = &pending["pending"][0];
    assert_eq!(unb64(entry["request"].as_str().unwrap()), request);
    let id = entry["id"].as_str().unwrap().to_owned();

    // It approves, and the device fetches the bundle.
    let answered = http(
        ng,
        "POST",
        &format!("/identity/enroll/sessions/{session}/answers"),
        &[("Content-Type", "application/json")],
        json!({ "id": id, "bundle": b64(b"a bundle") })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(
        answered.status,
        200,
        "{}",
        String::from_utf8_lossy(&answered.body)
    );

    let fetched = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{request_secret}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(fetched.status, 200);
    assert_eq!(
        unb64(fetched.json()["bundle"].as_str().unwrap()),
        b"a bundle"
    );

    // Fetched again by the same secret: a device whose connection died
    // after the mailbox answered its poll must find it on the next (§5.5).
    let again = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{request_secret}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(again.status, 200);
}

#[tokio::test]
async fn a_denial_comes_back_as_a_403_with_a_reason_for_the_ui() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    let o = open_session(ng, json!({})).await.json();
    let (session, code) = (
        o["session"].as_str().unwrap().to_owned(),
        o["code"].as_str().unwrap().to_owned(),
    );
    let posted = post_request(
        ng,
        json!({ "code": code, "request": b64(&enroll_request(2)) }),
    )
    .await;
    let secret = posted.json()["request"].as_str().unwrap().to_owned();

    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    let id = polled.json()["pending"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    http(
        ng,
        "POST",
        &format!("/identity/enroll/sessions/{session}/answers"),
        &[("Content-Type", "application/json")],
        json!({ "id": id, "denied": "not_mine" })
            .to_string()
            .as_bytes(),
    )
    .await;

    let fetched = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{secret}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(fetched.status, 403);
    assert_eq!(fetched.json()["denied"], "not_mine");
}

#[tokio::test]
async fn a_wrong_code_is_a_404_that_says_nothing_useful() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    open_session(ng, json!({})).await;

    let r = post_request(
        ng,
        json!({ "code": "AAAA-AAAA", "request": b64(&enroll_request(2)) }),
    )
    .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.json()["error"], "unknown_code");
    // The body says a code is not open. It does not say whether any
    // session exists, how many do, or how close the guess was.
    let text = r.json()["text"].as_str().unwrap().to_owned();
    assert!(!text.contains("AAAA"), "{text}");
}

#[tokio::test]
async fn a_renewal_finds_a_standing_session_with_no_code() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let id = hl_identity::IdentityKey::from_seed(&[1u8; 32]);

    // Without a standing session for that identity there is nowhere to
    // route it, and the browser is told so rather than left waiting.
    let orphan = post_request(ng, json!({ "request": b64(&enroll_renewal(2, &id)) })).await;
    assert_eq!(orphan.status, 404);
    assert_eq!(orphan.json()["error"], "no_holder");

    // With one — `hlid agent` — the request arrives without the user
    // typing anything.
    let session = open_standing(ng, &id).await;
    let posted = post_request(ng, json!({ "request": b64(&enroll_renewal(2, &id)) })).await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );

    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(polled.json()["pending"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_fingerprint_alone_no_longer_stands_by_for_an_identity() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let id = hl_identity::IdentityKey::from_seed(&[1u8; 32]);

    // The shape the mailbox used to accept. It is refused rather than
    // ignored, so a holder built against it learns its claim went
    // nowhere instead of waiting forever for a renewal that routes
    // somewhere else.
    let r = open_session(ng, json!({ "identity": id.fingerprint().to_string() })).await;
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));

    // An unclaimed session collects no renewals, however many sessions
    // are open.
    let session = open_session(ng, json!({})).await.json()["session"]
        .as_str()
        .unwrap()
        .to_owned();
    let orphan = post_request(ng, json!({ "request": b64(&enroll_renewal(2, &id)) })).await;
    assert_eq!(orphan.status, 404);
    assert_eq!(orphan.json()["error"], "no_holder");

    // A claim for a different session does not count as one for this.
    let elsewhere = hl_identity::SessionClaim::new(
        id.public(),
        hl_identity::enroll::session_key("some-other-session"),
    )
    .sign(&id);
    let r = claim_identity(ng, &session, json!({ "claim": b64(&elsewhere) })).await;
    assert_eq!(r.status, 400);
    assert_eq!(r.json()["error"], "bad_claim");

    // The real thing does.
    let claimed = open_standing(ng, &id).await;
    let posted = post_request(ng, json!({ "request": b64(&enroll_renewal(2, &id)) })).await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );
    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{claimed}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(polled.json()["pending"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_holder_can_hand_a_session_back_before_it_expires() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let id = hl_identity::IdentityKey::from_seed(&[1u8; 32]);
    let session = open_standing(ng, &id).await;

    let closed = http(
        ng,
        "DELETE",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(
        closed.status,
        204,
        "{}",
        String::from_utf8_lossy(&closed.body)
    );

    // Gone: it polls as unknown and stands by for nothing.
    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    assert_eq!(polled.status, 404);
    let orphan = post_request(ng, json!({ "request": b64(&enroll_renewal(2, &id)) })).await;
    assert_eq!(orphan.json()["error"], "no_holder");
}

#[tokio::test]
async fn only_the_session_secret_can_answer_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    let o = open_session(ng, json!({})).await.json();
    let (session, code) = (
        o["session"].as_str().unwrap().to_owned(),
        o["code"].as_str().unwrap().to_owned(),
    );
    post_request(
        ng,
        json!({ "code": code, "request": b64(&enroll_request(2)) }),
    )
    .await;
    let polled = http(
        ng,
        "GET",
        &format!("/identity/enroll/sessions/{session}"),
        &[],
        b"",
    )
    .await;
    let id = polled.json()["pending"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // The code was shown on a screen and typed into another machine. The
    // session secret never left the holder. Only one of them may sign
    // off on a certificate (§5.4).
    let by_code = http(
        ng,
        "POST",
        &format!("/identity/enroll/sessions/{code}/answers"),
        &[("Content-Type", "application/json")],
        json!({ "id": id, "bundle": b64(b"x") })
            .to_string()
            .as_bytes(),
    )
    .await;
    assert_eq!(by_code.status, 404);
}

#[tokio::test]
async fn the_mailbox_refuses_what_it_should_not_be_asked_to_hold() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with_small_mailbox(
        dir.path(),
        hxd_ng_session::enroll::MailboxConfig {
            max_sessions: 2,
            per_address: 2,
        },
    )
    .await;

    // An oversized request, refused on its size before anything parses it.
    let o = open_session(ng, json!({})).await.json();
    let code = o["code"].as_str().unwrap().to_owned();
    let huge = post_request(
        ng,
        json!({ "code": code, "request": b64(&vec![0u8; 8 * 1024 + 1]) }),
    )
    .await;
    assert_eq!(huge.status, 400);
    assert_eq!(huge.json()["error"], "request_too_large");
    // And it did not spend the code, since nothing was admitted.
    let ok = post_request(
        ng,
        json!({ "code": code, "request": b64(&enroll_request(2)) }),
    )
    .await;
    assert_eq!(ok.status, 201);

    // Sessions are capped. Everything on this test comes from loopback,
    // so the per-address limit is what bites.
    let second = open_session(ng, json!({})).await;
    assert_eq!(second.status, 200);
    let third = open_session(ng, json!({})).await;
    assert!(
        third.status == 429 || third.status == 503,
        "expected a limit, got {}",
        third.status
    );
}

#[tokio::test]
async fn with_no_mailbox_the_routes_are_absent_and_discovery_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_without_mailbox(dir.path()).await;

    // Discovery is how an enrollee decides whether to offer a code box
    // at all, so the endpoint must be absent rather than present and
    // broken (§3).
    let disco = http(ng, "GET", "/.well-known/hotline", &[], b"")
        .await
        .json();
    assert_eq!(disco["identity"]["enabled"], true);
    assert!(
        disco["identity"]["endpoints"]["enroll"].is_null(),
        "{}",
        disco["identity"]["endpoints"]
    );

    let r = open_session(ng, json!({})).await;
    assert_eq!(r.status, 404);
}

#[tokio::test]
async fn discovery_advertises_the_mailbox_when_it_is_served() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let disco = http(ng, "GET", "/.well-known/hotline", &[], b"")
        .await
        .json();
    assert_eq!(
        disco["identity"]["endpoints"]["enroll"], "/identity/enroll",
        "{}",
        disco["identity"]
    );
    // With no web client configured the key is absent, not null: a
    // reader should have one thing to test rather than two.
    assert!(
        !disco["identity"].as_object().unwrap().contains_key("web"),
        "{}",
        disco["identity"]
    );
}

#[tokio::test]
async fn opening_a_session_takes_an_empty_body_but_not_a_broken_one() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;

    // No body at all is how a holder that wants no standing session
    // opens one, so it has to work.
    let bare = http(ng, "POST", "/identity/enroll/sessions", &[], b"").await;
    assert_eq!(bare.status, 200, "{}", String::from_utf8_lossy(&bare.body));

    // Malformed is not the same as absent. Reading a parse failure as
    // "no fields" would accept this — and a body-read timeout — as a
    // request to open a session.
    for body in ["{{{", "[]not json", "\"a string\"x"] {
        let broken = http(
            ng,
            "POST",
            "/identity/enroll/sessions",
            &[("Content-Type", "application/json")],
            body.as_bytes(),
        )
        .await;
        assert_eq!(broken.status, 400, "accepted {body:?}");
    }

    // And a well-formed body naming something that is not a fingerprint
    // is still refused.
    let bad_fp = http(
        ng,
        "POST",
        "/identity/enroll/sessions",
        &[("Content-Type", "application/json")],
        br#"{"identity": "not-a-fingerprint"}"#,
    )
    .await;
    assert_eq!(bad_fp.status, 400);
}

// --- `hlid enroll` driven as a user would ------------------------------
//
// The mailbox tests above exercise the routes, and `hlid`'s own unit
// tests exercise the policy intersection and the prompt's wording. What
// neither covers is the holder's client: discovery finding the mailbox,
// the long poll, and a bundle that comes back and actually verifies.

/// The `hlid` binary. `CARGO_BIN_EXE_*` exists only for the crate that
/// declares the binary and this is not that crate, so the path is the one
/// cargo names for the build, which no layout of the target directory
/// can move.
///
/// The build always runs rather than only when the file is missing.
/// `cargo build` is a no-op the moment nothing has changed, and the
/// alternative is worse than slow: an `hlid` left over from an earlier
/// branch is *present*, so a missing-file check passes and the test
/// silently exercises code that is not the code under test. This cost
/// an afternoon before it was written down.
fn hlid_binary() -> std::path::PathBuf {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["build", "-p", "hlid", "--message-format=json"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .stderr(std::process::Stdio::inherit())
        .output()
        .expect("cargo build -p hlid");
    assert!(out.status.success(), "cargo build -p hlid failed");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|m| m["target"]["name"] == "hlid")
        .find_map(|m| m["executable"].as_str().map(std::path::PathBuf::from))
        .expect("cargo named no hlid executable")
}

/// The pairing code out of a line of `hlid`'s output — the same thing a
/// user's eye does with it.
fn code_in(line: &str) -> Option<String> {
    line.split_whitespace()
        .find(|t| {
            let b = t.as_bytes();
            b.len() == 9
                && b[4] == b'-'
                && b.iter()
                    .enumerate()
                    .all(|(i, c)| i == 4 || c.is_ascii_alphanumeric())
        })
        .map(str::to_owned)
}

/// `hlid auth --server http://{ng}` with the identity in `home`.
async fn hlid_auth(hlid: &Path, home: &Path, ng: SocketAddr) -> std::process::Output {
    let mut cmd = std::process::Command::new(hlid);
    cmd.env("HLID_HOME", home)
        .args(["auth", "--server", &format!("http://{ng}")]);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

#[tokio::test]
async fn hlid_auth_signs_for_the_host_it_addressed_and_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    let init = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();
    assert!(init.status.success());

    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let out = hlid_auth(&hlid, &home, ng).await;
    assert!(
        out.status.success(),
        "hlid auth: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(reply["token"].is_string(), "{reply}");

    // A server reached under a name it does not answer as vouches for
    // nothing, and hlid signs nothing for it.
    let elsewhere = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        hosts: vec!["hl.example".into()],
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(elsewhere.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    let out = hlid_auth(&hlid, &home, ng).await;
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("did not sign its challenge"), "{err}");
}

#[tokio::test]
async fn hlid_enroll_certifies_a_browser_that_it_never_holds_a_key_for() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");

    let init = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "hlid init: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // The device being enrolled. `hlid` is never given this key — only
    // the two public halves, inside the request — which is the whole
    // point of the flow.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);

    let mut child = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args([
            "enroll",
            "--server",
            &format!("http://{ng}"),
            "--days",
            "30",
        ])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // The answer goes in before the question is asked; it waits in the
    // pipe until `hlid` reaches its prompt, which is the only moment it
    // reads stdin.
    {
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"y\n").unwrap();
    }

    // Drain stderr on a thread, forwarding the code as soon as it
    // appears — waiting for the process to exit first would deadlock,
    // since it does not exit until a device asks.
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let stderr = child.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut all = String::new();
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if let Some(c) = code_in(&line) {
                let _ = tx.send(c);
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });

    let code = tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .expect("hlid should have shown a pairing code");

    // The browser asks for more than the holder gives, so the answer
    // proves the intersection happened rather than the request being
    // rubber-stamped.
    let mut request = hl_identity::EnrollRequest::new(&browser, now());
    request.name = Some("Firefox on the laptop".into());
    request.caps = Some(cert::caps::WEB | cert::caps::MANAGE);
    request.days = Some(3650);
    let posted = post_request(
        ng,
        json!({ "code": code, "request": b64(&request.sign(&browser)) }),
    )
    .await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );
    let secret = posted.json()["request"].as_str().unwrap().to_owned();

    let fetched = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{secret}"),
        &[],
        b"",
    )
    .await;
    let stderr = reader.join().unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "hlid enroll failed:\n{stderr}");
    assert_eq!(fetched.status, 200, "no bundle came back:\n{stderr}");

    // What came back is a bundle, and it verifies the way the browser
    // will verify it.
    let bundle = hl_identity::Bundle::parse(&unb64(fetched.json()["bundle"].as_str().unwrap()))
        .expect("a bundle");
    let (cert, card) = bundle.open().expect("both halves verify and agree");

    assert_eq!(cert.device, browser.public(), "certified the wrong device");
    assert_eq!(cert.device_enc, browser.public_enc());
    assert_eq!(card.name, "Alice");
    assert_eq!(cert.name.as_deref(), Some("Firefox on the laptop"));

    // The policy, not the request: `--caps` defaults to web, so `manage`
    // was asked for and not granted, and 3650 days was asked for and
    // capped at the --days 30 this holder was run with.
    assert_eq!(
        cert.caps,
        Some(cert::caps::WEB),
        "a request must not be able to widen what the holder gives"
    );
    let days = (cert.expires - cert.issued) / 86_400;
    assert_eq!(days, 30, "the lifetime is the holder's, not the request's");

    // And the human was shown the comparison the whole flow rests on.
    assert!(stderr.contains("enter code"), "{stderr}");
    assert!(
        stderr.contains("Compare the device fingerprint"),
        "the prompt must ask for the one check only a human can make:\n{stderr}"
    );
    assert!(
        stderr.contains(&hl_identity::Fingerprint::of(&browser.public()).short()),
        "the prompt must show the device fingerprint:\n{stderr}"
    );
}

/// The `#enroll=…&mailbox=…&identity=…&pair=…` fragment `--show-url`
/// prints.
///
/// Split on `&` and `=` and no more: none of the four fields can
/// currently contain a character that needs escaping — base64url, a
/// Crockford fingerprint, a code from a 32-symbol alphabet, and a
/// host:port — so there is nothing here to percent-decode. If that ever
/// stops being true this will read the escape as literal text, and the
/// assertions below are what will notice.
fn scan_fields(output: &str) -> std::collections::HashMap<String, String> {
    let url = output
        .lines()
        .find(|l| l.contains("#enroll="))
        .expect("hlid should have printed the scan URL");
    let (_, fragment) = url.trim().split_once('#').unwrap();
    fragment
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Run `hlid enroll --show-url` and hand back its code, its scan
/// fields, and a handle on the still-running process.
struct Holder {
    child: std::process::Child,
    reader: std::thread::JoinHandle<String>,
    fields: std::collections::HashMap<String, String>,
}

async fn start_holder(ng: SocketAddr, home: &Path, hlid: &Path, answer: &[u8]) -> Holder {
    let mut child = std::process::Command::new(hlid)
        .env("HLID_HOME", home)
        .args(["enroll", "--server", &format!("http://{ng}"), "--show-url"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        child.stdin.take().unwrap().write_all(answer).unwrap();
    }

    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let stderr = child.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut all = String::new();
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if line.contains("#enroll=") {
                let _ = tx.send(line.clone());
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });
    let url = match tokio::task::spawn_blocking(move || rx.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
    {
        Ok(u) => u,
        Err(e) => {
            let _ = child.kill();
            panic!(
                "hlid printed no scan URL ({e}); it said:\n{}",
                reader.join().unwrap()
            )
        }
    };

    Holder {
        child,
        reader,
        fields: scan_fields(&url),
    }
}

/// A long-running `hlid` whose codes arrive one after another, so a test
/// can watch it hand out a fresh one when the last is spent.
struct Agent {
    child: std::process::Child,
    reader: std::thread::JoinHandle<String>,
    codes: std::sync::mpsc::Receiver<String>,
}

impl Agent {
    async fn next_code(&mut self) -> String {
        // Polled rather than blocked on: `recv` would hold this thread,
        // and the runtime has the server on it. The bounded loop is the
        // timeout, so a code that never arrives fails here rather than
        // hanging.
        let rx = &self.codes;
        for _ in 0..300 {
            match rx.try_recv() {
                Ok(c) => return c,
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("hlid agent stopped: {e}"),
            }
        }
        panic!("hlid agent showed no further code");
    }
}

fn start_agent(ng: SocketAddr, home: &Path, hlid: &Path, extra: &[&str]) -> Agent {
    let mut child = std::process::Command::new(hlid)
        .env("HLID_HOME", home)
        .arg("agent")
        .args(["--server", &format!("http://{ng}")])
        .args(extra)
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        // Enough approvals for every prompt any of these tests will
        // produce; they wait in the pipe until each one is asked. Past
        // the end the pipe is at EOF, which `confirm` reads as "nobody
        // is there" and answers no — so an over-supply is safe and an
        // under-supply would look like a refusal.
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"y\n".repeat(16).as_slice())
            .unwrap();
    }

    let (tx, codes) = std::sync::mpsc::channel::<String>();
    let stderr = child.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut all = String::new();
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if line.contains("enter code") {
                if let Some(c) = code_in(&line) {
                    let _ = tx.send(c);
                }
            }
            all.push_str(&line);
            all.push('\n');
        }
        all
    });

    Agent {
        child,
        reader,
        codes,
    }
}

/// The identity `hlid init` wrote into a home, so a test can build
/// something addressed to the agent holding it.
fn identity_of(home: &Path) -> hl_identity::IdentityKey {
    let hex = std::fs::read_to_string(home.join("identity.key")).unwrap();
    let seed: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&hex.trim()[i * 2..i * 2 + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    hl_identity::IdentityKey::from_seed(&seed)
}

/// Post a request and collect the answer, which is what a browser does.
async fn enroll_through(ng: SocketAddr, code: Option<&str>, request: &[u8]) -> HttpReply {
    let mut body = json!({ "request": b64(request) });
    if let Some(c) = code {
        body["code"] = json!(c);
    }
    let posted = post_request(ng, body).await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );
    let handle = posted.json()["request"].as_str().unwrap().to_owned();
    http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{handle}"),
        &[],
        b"",
    )
    .await
}

#[tokio::test]
async fn hlid_agent_hands_out_a_fresh_code_and_renews_without_one() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    assert!(std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap()
        .status
        .success());

    let mut agent = start_agent(ng, &home, &hlid, &["--renew", "auto"]);
    let first_code = agent.next_code().await;

    // A browser enrolls with the code it was shown.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);
    let mut req = hl_identity::EnrollRequest::new(&browser, now());
    req.name = Some("Firefox".into());
    let answer = enroll_through(ng, Some(&first_code), &req.sign(&browser)).await;
    assert_eq!(answer.status, 200);
    let bundle =
        hl_identity::Bundle::parse(&unb64(answer.json()["bundle"].as_str().unwrap())).unwrap();
    let (cert, _) = bundle.open().unwrap();
    assert_eq!(cert.device, browser.public());

    // A code admits one request, so the agent must show another rather
    // than go on displaying one that no longer works.
    let second_code = agent.next_code().await;
    assert_ne!(second_code, first_code, "the agent reused a spent code");

    // And the renewal, which is the point of a standing session: no code
    // is typed anywhere. The mailbox routes it by the identity in `prev`.
    let mut renewal = hl_identity::EnrollRequest::new(&browser, now());
    renewal.prev = Some(bundle.cert.clone());
    renewal.name = Some("Firefox".into());
    let renewed = enroll_through(ng, None, &renewal.sign(&browser)).await;
    assert_eq!(
        renewed.status, 200,
        "a standing agent should have taken this without a code"
    );
    let fresh = hl_identity::Bundle::parse(&unb64(renewed.json()["bundle"].as_str().unwrap()))
        .unwrap()
        .open()
        .unwrap()
        .0;
    assert_eq!(fresh.device, browser.public());
    assert!(
        fresh.issued >= cert.issued,
        "the renewal should be a newer certificate"
    );

    let _ = agent.child.kill();
    let output = agent.reader.join().unwrap();
    let _ = agent.child.wait();
    assert!(
        output.contains("--renew auto"),
        "the renewal should say it was not asked about:\n{output}"
    );
}

#[tokio::test]
async fn a_request_the_agent_cannot_parse_is_refused_rather_than_left_pending() {
    // The wedge: a request that the mailbox routes but `EnrollRequest`
    // rejects. Answering it is what takes it out of `pending`, and a
    // request left pending is what the next long poll returns
    // *immediately* — so an agent that returned without answering span
    // at full tilt for the request's whole five minutes, refreshable by
    // anyone who could post.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    assert!(std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap()
        .status
        .success());
    let id = identity_of(&home);

    let mut agent = start_agent(ng, &home, &hlid, &["--renew", "auto"]);
    let code = agent.next_code().await;

    // Shaped just enough to route by identity — `prev` is a CBOR map
    // with an `identity` — and not a signed request at all.
    let junk = {
        use hl_identity::cbor::{encode, Value};
        let prev = encode(&Value::Map(vec![(
            Value::Text("identity".into()),
            Value::Bytes(id.public().to_vec()),
        )]));
        encode(&Value::Map(vec![
            (Value::Text("prev".into()), Value::Bytes(prev)),
            (Value::Text("sig".into()), Value::Bytes(vec![0u8; 64])),
            (Value::Text("v".into()), Value::Uint(1)),
        ]))
    };
    let refused = enroll_through(ng, None, &junk).await;
    assert_eq!(
        refused.status,
        403,
        "the agent should have answered, not ignored: {}",
        String::from_utf8_lossy(&refused.body)
    );
    assert_eq!(refused.json()["denied"], "bad_request");

    // Still standing, and still able to do its job.
    let browser = DeviceKey::from_seed(&[0x5b; 32]);
    let mut req = hl_identity::EnrollRequest::new(&browser, now());
    req.name = Some("Firefox".into());
    let answer = enroll_through(ng, Some(&code), &req.sign(&browser)).await;
    assert_eq!(
        answer.status,
        200,
        "one bad request took the agent down: {}",
        String::from_utf8_lossy(&answer.body)
    );

    let _ = agent.child.kill();
    let output = agent.reader.join().unwrap();
    let _ = agent.child.wait();
    assert!(
        output.contains("not a request"),
        "the refusal should be reported:\n{output}"
    );
}

#[tokio::test]
async fn an_agent_rotates_past_its_own_per_address_limit() {
    // `enroll_per_address` is 4 and a session lives ten minutes, so an
    // agent that abandons a session on every spent code used to spend
    // its whole allowance on sessions it had finished with, and exit
    // with a 429 on the fourth enrollment. Handing each one back is what
    // makes rotation unbounded.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    assert!(std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap()
        .status
        .success());

    let mut agent = start_agent(ng, &home, &hlid, &["--renew", "auto"]);
    let mut code = agent.next_code().await;
    // One more than `enroll_per_address`, which is where it used to
    // stop.
    for n in 0..6u8 {
        let browser = DeviceKey::from_seed(&[0x60 + n; 32]);
        let mut req = hl_identity::EnrollRequest::new(&browser, now());
        req.name = Some(format!("Browser {n}"));
        let answer = enroll_through(ng, Some(&code), &req.sign(&browser)).await;
        assert_eq!(
            answer.status,
            200,
            "enrollment {n} failed; the agent ran out of its own allowance: {}",
            String::from_utf8_lossy(&answer.body)
        );
        let next = agent.next_code().await;
        assert_ne!(next, code, "the agent reused a spent code");
        code = next;
    }

    let _ = agent.child.kill();
    let output = agent.reader.join().unwrap();
    let _ = agent.child.wait();
    // Matched as the refusal is printed, not as a bare "429": the
    // agent's output carries random enrollment codes, and one such as
    // S048-429G failed this test on a run that was never limited.
    assert!(
        !["rate_limited", "status code 429", "(429)"]
            .iter()
            .any(|refusal| output.contains(refusal)),
        "the agent rate-limited itself out of its own mailbox:\n{output}"
    );
}

#[tokio::test]
async fn a_renewal_posted_during_a_rotation_is_still_answered() {
    // A renewal posted the instant an enrollment completes, while the
    // agent is rotating to a fresh code.
    //
    // Honest about what this does and does not prove: it exercises the
    // rotation path end to end, but it cannot *force* the window the
    // ordering fix exists for — on loopback the agent has usually opened
    // the replacement before this test can post, so it passes with the
    // fix reverted too. What pins the ordering is
    // `opening_a_session_moves_the_standing_identity_at_once` in
    // hxd-ng-session, which tests the property the fix rests on.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    assert!(std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap()
        .status
        .success());

    let mut agent = start_agent(ng, &home, &hlid, &["--renew", "auto"]);
    let first_code = agent.next_code().await;

    // Enroll, which spends the code and starts the rotation.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);
    let req = hl_identity::EnrollRequest::new(&browser, now());
    let answer = enroll_through(ng, Some(&first_code), &req.sign(&browser)).await;
    assert_eq!(answer.status, 200);
    let bundle =
        hl_identity::Bundle::parse(&unb64(answer.json()["bundle"].as_str().unwrap())).unwrap();

    // Post the renewal immediately, without waiting to see the new code:
    // this is the window, and whichever session it lands on the agent
    // has to answer it.
    let mut renewal = hl_identity::EnrollRequest::new(&browser, now());
    renewal.prev = Some(bundle.cert.clone());
    let renewed = enroll_through(ng, None, &renewal.sign(&browser)).await;
    assert_eq!(
        renewed.status, 200,
        "a renewal posted during the rotation was stranded"
    );

    let _ = agent.child.kill();
    let _ = agent.reader.join();
    let _ = agent.child.wait();
}

#[tokio::test]
async fn renew_deny_holds_no_standing_session() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();

    let mut agent = start_agent(ng, &home, &hlid, &["--renew", "deny"]);
    let code = agent.next_code().await;

    // Enroll first, so there is a certificate to renew.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);
    let req = hl_identity::EnrollRequest::new(&browser, now());
    let answer = enroll_through(ng, Some(&code), &req.sign(&browser)).await;
    assert_eq!(answer.status, 200);
    let bundle =
        hl_identity::Bundle::parse(&unb64(answer.json()["bundle"].as_str().unwrap())).unwrap();
    agent.next_code().await; // it reopens, but still without an identity

    // A codeless renewal has nowhere to go: that is what `deny` means —
    // renewals come through a code like a first enrollment (§8).
    let mut renewal = hl_identity::EnrollRequest::new(&browser, now());
    renewal.prev = Some(bundle.cert.clone());
    let orphan = post_request(ng, json!({ "request": b64(&renewal.sign(&browser)) })).await;
    assert_eq!(orphan.status, 404);
    assert_eq!(orphan.json()["error"], "no_holder");

    let _ = agent.child.kill();
    let _ = agent.reader.join();
    let _ = agent.child.wait();
}

#[tokio::test]
async fn a_scanned_request_skips_the_comparison_the_typed_one_asks_for() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with_web_client(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    let init = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();
    assert!(init.status.success());

    let holder = start_holder(ng, &home, &hlid, b"y\n").await;
    let mut holder = holder;

    // The QR carries four things, and each does a different job (§5.6).
    let code = holder.fields.remove("enroll").expect("enroll=");
    let pair_b64 = holder.fields.remove("pair").expect("pair=");
    assert!(
        holder.fields.contains_key("mailbox"),
        "so the phone cannot pick the wrong server"
    );
    assert!(
        holder.fields.contains_key("identity"),
        "so the enrollee pins the fingerprint before it asks, not after"
    );
    let secret: [u8; 16] = unb64(&pair_b64).try_into().expect("16-byte pairing secret");

    // A phone that scanned the code folds the tag into its request.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);
    let mut request = hl_identity::EnrollRequest::new(&browser, now());
    request.name = Some("Safari on the phone".into());
    request.pair = Some(hl_identity::enroll::pair_tag(&secret, &browser.public()));

    let posted = post_request(
        ng,
        json!({ "code": code, "request": b64(&request.sign(&browser)) }),
    )
    .await;
    assert_eq!(
        posted.status,
        201,
        "{}",
        String::from_utf8_lossy(&posted.body)
    );
    let secret_handle = posted.json()["request"].as_str().unwrap().to_owned();

    let fetched = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{secret_handle}"),
        &[],
        b"",
    )
    .await;
    let stderr = holder.reader.join().unwrap();
    assert!(
        holder.child.wait().unwrap().success(),
        "hlid failed:\n{stderr}"
    );
    assert_eq!(fetched.status, 200, "no bundle came back:\n{stderr}");

    let bundle =
        hl_identity::Bundle::parse(&unb64(fetched.json()["bundle"].as_str().unwrap())).unwrap();
    let (cert, _) = bundle.open().unwrap();
    assert_eq!(cert.device, browser.public());

    // The whole point of the scanned path: the check the typed path asks
    // a human to make has already been made in software, so the prompt
    // stops asking for it.
    assert!(stderr.contains("(scanned)"), "{stderr}");
    assert!(
        !stderr.contains("Compare the device fingerprint"),
        "a scanned request should not ask for the comparison:\n{stderr}"
    );
}

#[tokio::test]
async fn a_pairing_proof_that_does_not_verify_is_never_shown_to_the_user() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_with_web_client(dir.path()).await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();

    // "y" on stdin, so that if the prompt were shown at all it would be
    // approved — the test would fail loudly rather than pass for the
    // wrong reason.
    let mut holder = start_holder(ng, &home, &hlid, b"y\n").await;
    let code = holder.fields.remove("enroll").expect("enroll=");

    // A guessed tag. The only way to produce a real one is to have seen
    // the QR code, and the mailbox never saw the secret either.
    let browser = DeviceKey::from_seed(&[0x5a; 32]);
    let mut request = hl_identity::EnrollRequest::new(&browser, now());
    request.pair = Some(hl_identity::enroll::pair_tag(
        &[0xff; 16],
        &browser.public(),
    ));

    let posted = post_request(
        ng,
        json!({ "code": code, "request": b64(&request.sign(&browser)) }),
    )
    .await;
    let handle = posted.json()["request"].as_str().unwrap().to_owned();

    let fetched = http(
        ng,
        "GET",
        &format!("/identity/enroll/requests/{handle}"),
        &[],
        b"",
    )
    .await;
    let stderr = holder.reader.join().unwrap();
    let _ = holder.child.wait();

    // Refused outright, and refused *without* asking: a guess is not
    // something to put in front of a user (§6).
    assert_eq!(fetched.status, 403, "{stderr}");
    assert_eq!(fetched.json()["denied"], "bad_pair");
    assert!(
        !stderr.contains("Certify?"),
        "the user should never have been asked:\n{stderr}"
    );
}

#[tokio::test]
async fn a_web_client_the_server_names_off_its_own_origin_gets_no_qr_code() {
    // Discovery is answered by the mailbox, and the QR's fragment carries
    // the pairing secret — so a mailbox free to point `web` anywhere
    // could send the phone to a page of its own, read the secret off the
    // fragment, and mint a `pair` for a device key it holds. That is the
    // substituted request §9 says a scanned enrollment cannot suffer.
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server_inner(
        dir.path(),
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        Some("https://evil.test/app/"),
        None,
        None,
        None,
    )
    .await;
    let hlid = hlid_binary();
    let home = dir.path().join("hlid");
    let init = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["init", "--name", "Alice"])
        .output()
        .unwrap();
    assert!(init.status.success());

    // The QR and the `--show-url` line are both printed before the
    // "enter code" line, so reading to that line has seen everything the
    // scan path would have emitted. Nothing sends a request here, so the
    // process is killed rather than waited on.
    let mut child = std::process::Command::new(&hlid)
        .env("HLID_HOME", &home)
        .args(["enroll", "--server", &format!("http://{ng}"), "--show-url"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let said = tokio::task::spawn_blocking(move || {
        use std::io::BufRead;
        let mut all = String::new();
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            all.push_str(&line);
            all.push('\n');
            if line.contains("enter code") {
                break;
            }
        }
        all
    })
    .await
    .unwrap();
    let _ = child.kill();
    let _ = child.wait();

    assert!(
        said.contains("enter code"),
        "the typed path is untouched and still shows a code:\n{said}"
    );
    assert!(
        !said.contains("#enroll="),
        "the pairing secret must not be drawn for an origin the server chose:\n{said}"
    );
    assert!(
        !said.contains("Scan this"),
        "and no QR code either:\n{said}"
    );
}

// --- Push devices on an identity session (docs/webpush-gateway.md §7) ----

/// A server with a mailbox and a device registry, and the registry.
async fn start_server_with_push(dir: &Path) -> (SocketAddr, Arc<hxd_core::push::MemoryDevices>) {
    let devices = Arc::new(hxd_core::push::MemoryDevices::new());
    let (_legacy, ng, _ctx) = start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        true,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        Some((devices.clone(), None)),
        None,
        None,
    )
    .await;
    (ng, devices)
}

/// A push service that takes every push, and remembers the endpoints
/// it was asked to deliver to.
#[cfg(feature = "push")]
#[derive(Default)]
struct PushService(std::sync::Mutex<Vec<String>>);

#[cfg(feature = "push")]
impl hxd_push_webpush::Transport for PushService {
    fn post(
        &self,
        push: hxd_push_webpush::Push,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = hxd_push_webpush::Outcome> + Send>>
    {
        self.0.lock().unwrap().push(push.endpoint);
        Box::pin(async { hxd_push_webpush::Outcome::Accepted })
    }
}

#[cfg(feature = "push")]
struct Pushing {
    ng: SocketAddr,
    ctx: NgCtx,
    sent: Arc<PushService>,
}

/// A server with a mailbox, a device registry and the in-process
/// gateway, sending to a [`PushService`].
#[cfg(feature = "push")]
async fn start_server_pushing(dir: &Path) -> Pushing {
    let devices = Arc::new(hxd_core::push::MemoryDevices::new());
    let sent = Arc::new(PushService::default());
    let vapid = hxd_push_webpush::Vapid::load_or_create(
        &dir.join("vapid.key"),
        "mailto:a@example.org",
        true,
    )
    .unwrap();
    let transport = sent.clone();
    let gateway = move |store| -> Arc<dyn hxd_core::notify::NotificationGateway> {
        Arc::new(hxd_push_webpush::WebPushGateway::new(
            store,
            Arc::new(vapid),
            Default::default(),
            transport,
        ))
    };
    let (_legacy, ng, ctx) = start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        true,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        Some((devices, Some(Box::new(gateway)))),
        None,
        None,
    )
    .await;
    Pushing { ng, ctx, sent }
}

/// A subscription, as a browser hands it to a client: the RFC 8291
/// example's keys, so they are a real point on the curve.
fn subscription(devid: &str) -> Value {
    json!({
        "type": "webpush",
        "endpoint": format!("https://push.example.net/v/{devid}"),
        "p256dh": "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        "auth": "BTBZMqHH6r4Tts7J_aSIgg",
        "devid": devid,
    })
}

/// The id an identity device is filed under: its own fingerprint.
fn device_id(p: &Person) -> String {
    hxd_core::push::DeviceId::of_device(&hl_identity::Fingerprint::of(&p.dev.public()).0)
        .as_str()
        .to_string()
}

/// Another device of `p`'s identity, whose certificate carries `caps`
/// and nothing else.
fn another_device(p: &Person, seed: u8, caps: u64) -> Person {
    let id = IdentityKey::from_seed(&p.id.seed());
    let dev = DeviceKey::from_seed(&[seed; 32]);
    let mut c = DeviceCert::for_device(&id, &dev, now() - 5, cert::RECOMMENDED_LIFETIME).unwrap();
    c.caps = Some(caps);
    Person {
        cert: c.sign(&id),
        card: p.card.clone(),
        id,
        dev,
    }
}

/// Link `p` to alice — which needs `manage`, so `p` is a full device —
/// and open an ng session as it.
async fn link_to_alice(ng: SocketAddr, p: &Person) -> (Ng, Value) {
    let r = try_authenticate(ng, p, json!({ "login": "alice", "password": "pw" })).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let auth = r.json();
    ng_login(ng, auth["token"].as_str().unwrap(), "Alice").await
}

/// Open an ng session as a device of an identity already linked.
async fn alices_device(ng: SocketAddr, p: &Person) -> (Ng, Value) {
    let auth = authenticate(ng, p).await;
    assert_eq!(auth["outcome"], "linked", "{auth}");
    ng_login(ng, auth["token"].as_str().unwrap(), "Alice").await
}

#[tokio::test]
async fn an_identity_device_names_itself_and_its_certificate_decides() {
    let dir = tempfile::tempdir().unwrap();
    let (ng, devices) = start_server_with_push(dir.path()).await;
    let phone = person(40, "Alice");
    let (mut c, ok) = link_to_alice(ng, &phone).await;
    assert!(ok["push"].is_object(), "{ok}");
    let mailbox = hxd_core::inbox::Mailbox::identified("alice", phone.id.fingerprint().0);

    // The client's own suggestion is ignored: the device is its key.
    let r = c
        .request("push_register", subscription("client-chosen"))
        .await;
    assert_eq!(r["ok"]["devid"], device_id(&phone), "{r}");
    let rows = devices
        .devices(&mailbox, std::time::SystemTime::now())
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].expires.is_some(),
        "and it lives as long as the certificate"
    );

    // Omitting devid on unregister is *this* device.
    let r = c.request("push_unregister", json!({})).await;
    assert!(r.get("ok").is_some(), "{r}");
    assert!(devices
        .devices(&mailbox, std::time::SystemTime::now())
        .unwrap()
        .is_empty());

    // A certificate for logging in alone is not trusted with messages.
    let kiosk = another_device(&phone, 141, hl_identity::caps::LOGIN);
    let (mut k, _) = alices_device(ng, &kiosk).await;
    let r = k
        .request("push_register", subscription("kiosk-device"))
        .await;
    assert_eq!(r["error"]["code"], "no_capability", "{r}");

    // A web certificate may register and turn itself off, and may not
    // silence the owner's phone or every device.
    c.request("push_register", subscription("x-x-x-x-x")).await;
    let web = another_device(&phone, 142, hl_identity::caps::WEB);
    let (mut w, _) = alices_device(ng, &web).await;
    let r = w.request("push_register", subscription("web-device")).await;
    assert_eq!(r["ok"]["devid"], device_id(&web), "{r}");
    for params in [
        json!({ "all": true }),
        json!({ "devid": device_id(&phone) }),
    ] {
        let r = w.request("push_unregister", params.clone()).await;
        assert_eq!(r["error"]["code"], "no_capability", "{params}: {r}");
    }
    let r = w.request("push_unregister", json!({})).await;
    assert!(r.get("ok").is_some(), "{r}");
    assert_eq!(
        devices
            .devices(&mailbox, std::time::SystemTime::now())
            .unwrap()
            .iter()
            .map(|d| d.devid.as_str().to_string())
            .collect::<Vec<_>>(),
        [device_id(&phone)],
        "the phone is still there"
    );

    // A password login on the linked account shares the mailbox, and
    // may not take the phone's row by naming its fingerprint.
    let (mut pw, _) = ng_password_login(ng, "alice").await;
    let r = pw
        .request("push_register", subscription(&device_id(&phone)))
        .await;
    assert_eq!(r["error"]["code"], "bad_request", "{r}");
    assert!(
        devices
            .devices(&mailbox, std::time::SystemTime::now())
            .unwrap()[0]
            .expires
            .is_some(),
        "and the phone keeps its expiry"
    );
}

/// The certificate is the session's, not the socket's: a session resumed
/// on a socket that presented none is still that device, with that
/// device's rights and nothing more.
#[tokio::test]
async fn a_resumed_session_is_still_the_device_it_logged_in_as() {
    let dir = tempfile::tempdir().unwrap();
    let (ng, devices) = start_server_with_push(dir.path()).await;
    let phone = person(44, "Alice");
    drop(link_to_alice(ng, &phone).await);
    let web = another_device(&phone, 143, hl_identity::caps::WEB);
    let (mut c, ok) = alices_device(ng, &web).await;
    let (session, token) = (
        ok["session"].as_str().unwrap().to_string(),
        ok["token"].as_str().unwrap().to_string(),
    );
    // Joining its person, a device may hear its row change: it resumes
    // past what it was sent.
    let mut last_seq = 0;
    while let Ok(ev) = timeout(Duration::from_millis(500), c.recv_json()).await {
        last_seq = ev["seq"].as_u64().unwrap_or(last_seq);
    }
    drop(c);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
        .await
        .unwrap();
    let mut r = Ng::from_ws(ws).await;
    let resumed = r
        .request(
            "resume",
            json!({ "session": session, "token": token, "last_seq": last_seq }),
        )
        .await;
    assert!(resumed.get("ok").is_some(), "{resumed}");

    let reply = r
        .request("push_register", subscription("client-chosen"))
        .await;
    assert_eq!(
        reply["ok"]["devid"],
        device_id(&web),
        "the device, not a client-chosen id: {reply}"
    );
    let rows = devices
        .devices(
            &hxd_core::inbox::Mailbox::identified("alice", web.id.fingerprint().0),
            std::time::SystemTime::now(),
        )
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].expires.is_some(), "bounded by its certificate");

    let reply = r.request("push_unregister", json!({ "all": true })).await;
    assert_eq!(
        reply["error"]["code"], "no_capability",
        "a web certificate is no more trusted for having dropped its socket: {reply}"
    );
}

/// A device its identity revoked at a registrar stops buzzing once the
/// server applies the revocation (push-notifications.md §5.1), and the
/// identity's other device does not.
#[cfg(feature = "push")]
#[tokio::test]
async fn a_revoked_device_is_sent_no_more_notifications() {
    let dir = tempfile::tempdir().unwrap();
    let s = start_server_pushing(dir.path()).await;
    let phone = person(46, "Alice");
    let (mut p, _) = link_to_alice(s.ng, &phone).await;
    let laptop = another_device(&phone, 147, hl_identity::caps::WEB);
    let (mut l, _) = alices_device(s.ng, &laptop).await;
    // Each endpoint named after its device, as the server files it.
    for (c, d) in [(&mut p, &phone), (&mut l, &laptop)] {
        let r = c
            .request("push_register", subscription(&device_id(d)))
            .await;
        assert!(r.get("ok").is_some(), "{r}");
    }

    s.ctx.core.set_published_revocations(hxd_core::Published {
        devices: [(phone.id.fingerprint().0, phone.dev.fingerprint().0)].into(),
        ..Default::default()
    });
    p.event("kicked").await;
    // Away, so a message to the account is one to be woken for.
    drop((p, l));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/ng", s.ng))
        .await
        .unwrap();
    let mut bob = Ng::from_ws(ws).await;
    let ok = bob
        .request("login", json!({ "login": "bob", "password": "s3cret" }))
        .await;
    assert!(ok.get("ok").is_some(), "{ok}");
    let r = bob
        .request(
            "msg",
            json!({ "to_login": "alice", "text": "are you there" }),
        )
        .await;
    assert!(r.get("ok").is_some(), "{r}");

    let endpoint = |p: &Person| format!("https://push.example.net/v/{}", device_id(p));
    let sent = || s.sent.0.lock().unwrap().clone();
    for _ in 0..100 {
        if !sent().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        sent(),
        [endpoint(&laptop)],
        "the laptop is woken and the revoked phone is not"
    );
}

// --- Server-local revocation (identity-registrar.md) ----------------------

fn revoking(identities: &[&IdentityKey], devices: &[&DeviceKey]) -> hxd_core::Revocations {
    hxd_core::Revocations {
        identities: identities.iter().map(|k| k.fingerprint().0).collect(),
        devices: devices.iter().map(|k| k.fingerprint().0).collect(),
    }
}

/// Log in over ng with a fresh `/identity/auth` token.
async fn ng_session(ng: SocketAddr, p: &Person) -> Ng {
    let token = authenticate(ng, p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;
    let reply = c.request("login", json!({})).await;
    assert!(reply.get("ok").is_some(), "{reply}");
    c
}

#[tokio::test]
async fn revoking_an_identity_ends_its_session_and_refuses_it_after() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let thief = person(61, "Stolen");
    let bystander = person(62, "Bystander");
    let mut stolen = ng_session(ng, &thief).await;
    let mut other = ng_session(ng, &bystander).await;

    // The key is revoked while its holder is connected: the session is
    // the thing the attacker has, so the session is what goes.
    let ended = ctx.core.set_revocations(revoking(&[&thief.id], &[]));
    assert_eq!(ended.len(), 1, "{ended:?}");
    stolen.event("kicked").await;

    // And the next attempt is refused by name, on every device.
    let r = try_authenticate(ng, &thief, json!({})).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "revoked");

    // Nobody else noticed anything but a departure.
    let v = other.request("ping", json!({})).await;
    assert!(v.get("ok").is_some(), "the bystander is still here: {v}");
    authenticate(ng, &bystander).await;
}

#[tokio::test]
async fn revoking_a_device_leaves_the_identitys_others_in() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let phone = person(63, "Two Devices");
    // The same identity on a second device.
    let laptop_key = DeviceKey::from_seed(&[213; 32]);
    let laptop = Person {
        id: IdentityKey::from_seed(&[63; 32]),
        cert: DeviceCert::for_device(
            &phone.id,
            &laptop_key,
            now() - 5,
            cert::RECOMMENDED_LIFETIME,
        )
        .unwrap()
        .sign(&phone.id),
        dev: laptop_key,
        card: phone.card.clone(),
    };

    ctx.core.set_revocations(revoking(&[], &[&phone.dev]));
    let r = try_authenticate(ng, &phone, json!({})).await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "revoked");
    authenticate(ng, &laptop).await;
}

#[tokio::test]
async fn a_token_minted_before_the_revocation_is_not_a_way_round_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let p = person(64, "Early Token");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let tunnel_token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();

    ctx.core.set_revocations(revoking(&[&p.id], &[]));

    // The ng upgrade redeems the token, and a revoked key's token no
    // longer redeems.
    assert!(
        tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
            .await
            .is_err(),
        "the upgrade is refused"
    );
    // Nor does the tunnel's.
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut().insert(
        "Authorization",
        format!("Bearer {tunnel_token}").parse().unwrap(),
    );
    assert!(tokio_tungstenite::connect_async(req).await.is_err());
}

#[tokio::test]
async fn a_socket_that_authenticated_first_cannot_log_in_after() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let p = person(65, "Upgraded Early");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng?token={token}"))
        .await
        .unwrap();
    let mut c = Ng::from_ws(ws).await;

    // Revoked between the upgrade and the login: the socket holds a
    // verified identity that is no longer good here.
    ctx.core.set_revocations(revoking(&[&p.id], &[]));
    let reply = c.request("login", json!({})).await;
    assert_eq!(reply["error"]["code"], "revoked", "{reply}");
}

#[tokio::test]
async fn a_session_detached_when_its_key_is_revoked_is_told_so_by_its_resume() {
    for identity in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (_legacy, ng, ctx) = start_server(dir.path()).await;
        let p = person(67, "Away");
        let (c, ok) = link_to_alice(ng, &p).await;
        let resume = json!({ "session": ok["session"], "token": ok["token"], "last_seq": 0 });
        drop(c);
        timeout(Duration::from_secs(5), async {
            while ctx.core.census().detached == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the session never detached");

        let list = if identity {
            revoking(&[&p.id], &[])
        } else {
            revoking(&[], &[&p.dev])
        };
        assert_eq!(ctx.core.set_revocations(list).len(), 1, "{identity}");
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{ng}/ng"))
            .await
            .unwrap();
        let reply = Ng::from_ws(ws).await.request("resume", resume).await;
        assert_eq!(reply["error"]["code"], "revoked", "{identity}: {reply}");
    }
}

#[tokio::test]
async fn a_reload_reads_the_lists_and_a_bad_one_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, ctx) = start_server(dir.path()).await;
    let p = person(66, "Reloaded");
    let mut s = ng_session(ng, &p).await;
    let path = dir.path().join("hxd-ng.toml");

    // A typo is refused, and the lists stay as they were.
    std::fs::write(
        &path,
        "[ng]\n[identity]\nrevoked_identities = [\"not-a-fingerprint\"]\n",
    )
    .unwrap();
    let err = hxd::reload_revocations(&ctx.core, &path).unwrap_err();
    assert!(err.contains("not a fingerprint"), "{err}");
    authenticate(ng, &p).await;

    std::fs::write(
        &path,
        format!(
            "[ng]\n[identity]\nrevoked_identities = [\"{}\"]\n",
            p.id.fingerprint()
        ),
    )
    .unwrap();
    let (listed, ended) = hxd::reload_revocations(&ctx.core, &path).unwrap();
    assert_eq!((listed, ended.len()), (1, 1));
    s.event("kicked").await;
    assert_eq!(try_authenticate(ng, &p, json!({})).await.status, 403);

    // Taking it out of the file and reloading lets the key back in.
    std::fs::write(&path, "[ng]\n[identity]\n").unwrap();
    assert_eq!(hxd::reload_revocations(&ctx.core, &path).unwrap().0, 0);
    authenticate(ng, &p).await;
}

// --- File transfers through the tunnel (hotline-ng-auth.md §7.4) --------

/// A server with a banner held here and the registry its transfers are
/// issued from: a tunnelled session's transfer has to cross `/htxf`.
async fn start_server_with_banner(dir: &Path, image: &[u8]) -> (SocketAddr, NgCtx) {
    let registry = Arc::new(hxd_files::TransferRegistry::new(
        Duration::from_secs(30),
        hxd_files::EntryLimits {
            total: 16,
            per_session: 4,
            per_account: 16,
        },
    ));
    let path = dir.join("banner.gif");
    std::fs::write(&path, image).unwrap();
    let banner = hxd_session::Banner::file(&path, None, registry).unwrap();
    let (_, ng, ctx) = start_server_inner(
        dir,
        IdentityConfig::default(),
        hxd_session::TrtpLogin::Verify,
        &[],
        false,
        hxd_ng_session::ForwardedHeader::default(),
        Some(Default::default()),
        None,
        None,
        Some(Arc::new(banner)),
        None,
    )
    .await;
    (ng, ctx)
}

/// Opens `/htxf` as `hlid tunnel` does for one connection on its port + 1,
/// sends the handshake a classic client sends for the banner, and reads
/// until the server closes the socket.
async fn htxf_fetch(ng: SocketAddr, token: &str, reference: u32, size: u32) -> Vec<u8> {
    let mut req = format!("ws://{ng}/htxf").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let preamble = hxfiles_xfer::htxf::Preamble {
        reference,
        transfer_len: u64::from(size),
        type_code: 2,
        flags: 0,
        resume_digest: None,
    };
    ws.send(Message::Binary(preamble.encode().unwrap()))
        .await
        .unwrap();
    let mut bytes = Vec::new();
    while let Ok(Some(Ok(msg))) = timeout(Duration::from_secs(5), ws.next()).await {
        match msg {
            Message::Binary(b) => bytes.extend_from_slice(&b),
            Message::Close(_) => break,
            _ => {}
        }
    }
    bytes
}

fn be_uint(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0, |n, b| (n << 8) | u32::from(*b))
}

#[tokio::test]
async fn a_tunnelled_client_fetches_the_banner_through_htxf() {
    let dir = tempfile::tempdir().unwrap();
    let mut image = b"GIF89a".to_vec();
    image.extend((0..2000u32).map(|n| n as u8));
    let (ng, _ctx) = start_server_with_banner(dir.path(), &image).await;

    let disc = http(ng, "GET", "/.well-known/hotline", &[], &[])
        .await
        .json();
    assert_eq!(disc["ng"]["htxf"], "/htxf");

    let p = person(9, "Tunnelled");
    let token = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
    req.headers_mut()
        .insert("Authorization", format!("Bearer {token}").parse().unwrap());
    let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let mut t = Tunnel::new(ws);
    t.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    t.read_exact(8).await;
    t.send(REQ_LOGIN, &[(tag::VERSION, 190u16.to_be_bytes().to_vec())])
        .await;
    t.recv_type(HDR_TASK).await;
    // The banner follows the agreement, as on the TCP port.
    t.send(0x79, &[(tag::NAME, b"Tunnelled".to_vec())]).await;
    let pushed = t.recv_type(0x7a).await;
    assert_eq!(
        pushed
            .chunks()
            .find(|c| c.tag == tag::BANNER_TYPE)
            .unwrap()
            .data,
        b"GIFf"
    );
    t.send(0xd4, &[]).await;
    let reply = t.recv_type(HDR_TASK).await;
    assert_eq!(reply.flag & 1, 0);
    let field = |tg| {
        reply
            .chunks()
            .find(|c| c.tag == tg)
            .map(|c| be_uint(c.data))
            .unwrap()
    };
    let (size, reference) = (field(tag::HTXF_SIZE), field(tag::HTXF_REF));

    // Someone else's identity cannot redeem it, and trying spends it.
    let stranger = person(10, "Stranger");
    let theirs = authenticate(ng, &stranger).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(htxf_fetch(ng, &theirs, reference, size).await.is_empty());
    let mine = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(htxf_fetch(ng, &mine, reference, size).await.is_empty());

    // A fresh download, redeemed under the session's own identity.
    let mut next = Tunnel::new({
        let token = authenticate(ng, &p).await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut req = format!("ws://{ng}/trtp").into_client_request().unwrap();
        req.headers_mut()
            .insert("Authorization", format!("Bearer {token}").parse().unwrap());
        tokio_tungstenite::connect_async(req).await.unwrap().0
    });
    next.send_raw(b"TRTPHOTL\x00\x01\x00\x02").await;
    next.read_exact(8).await;
    next.send(REQ_LOGIN, &[(tag::VERSION, 190u16.to_be_bytes().to_vec())])
        .await;
    next.recv_type(HDR_TASK).await;
    next.send(0x79, &[(tag::NAME, b"Again".to_vec())]).await;
    next.recv_type(0x7a).await;
    next.send(0xd4, &[]).await;
    let reply = next.recv_type(HDR_TASK).await;
    let reference = reply
        .chunks()
        .find(|c| c.tag == tag::HTXF_REF)
        .map(|c| be_uint(c.data))
        .unwrap();
    let mine = authenticate(ng, &p).await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(htxf_fetch(ng, &mine, reference, size).await, image);
}

#[tokio::test]
async fn htxf_needs_a_token_and_a_server_with_transfers() {
    let dir = tempfile::tempdir().unwrap();
    let (ng, _ctx) = start_server_with_banner(dir.path(), b"GIF89a-banner").await;
    let refused = tokio_tungstenite::connect_async(format!("ws://{ng}/htxf")).await;
    assert!(
        matches!(&refused, Err(tokio_tungstenite::tungstenite::Error::Http(r)) if r.status() == 401),
        "{refused:?}"
    );

    // A server with nothing to transfer does not offer the path.
    let dir = tempfile::tempdir().unwrap();
    let (_, ng, _) = start_server(dir.path()).await;
    let disc = http(ng, "GET", "/.well-known/hotline", &[], &[])
        .await
        .json();
    assert!(disc["ng"].get("htxf").is_none());
    let refused = tokio_tungstenite::connect_async(format!("ws://{ng}/htxf")).await;
    assert!(
        matches!(&refused, Err(tokio_tungstenite::tungstenite::Error::Http(r)) if r.status() == 404),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_tunnelled_newcomer_waits_and_one_that_links_its_account_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IdentityConfig {
        newcomer_delay: 120,
        ..Default::default()
    };
    let (_legacy, ng, _ctx) =
        start_server_with(dir.path(), cfg, hxd_session::TrtpLogin::Verify).await;
    const REQ_MSG: u32 = 0x6c;
    let msg = [
        (tag::UID, 1u16.to_be_bytes().to_vec()),
        (tag::BODY, b"hi".to_vec()),
    ];
    let error = |f: &Frame| {
        f.chunks()
            .find(|c| c.tag == tag::TASK_ERROR)
            .map(|c| String::from_utf8_lossy(c.data).into_owned())
            .unwrap_or_default()
    };

    // A key nobody here answers for, as a guest: told how long to wait.
    let mut t = tunnel_login(ng, &person(40, "New"), b"", b"")
        .await
        .expect("guest login");
    t.send(REQ_MSG, &msg).await;
    let refused = error(&t.recv_type(HDR_TASK).await);
    assert!(refused.contains("new here"), "{refused}");

    // A fresh key that links an account as it logs in is that account's.
    let mut t = tunnel_login(ng, &person(41, "Bobby"), b"bob", b"s3cret")
        .await
        .expect("bob");
    t.send(REQ_MSG, &msg).await;
    let answer = error(&t.recv_type(HDR_TASK).await);
    assert!(!answer.contains("new here"), "{answer}");
}

/// `docs/server-key-handover.md`: a config file in `dir` whose server
/// answers as each of `hosts`.
fn handover_config(dir: &Path, hosts: &[SocketAddr]) -> std::path::PathBuf {
    let d = dir.display();
    let hosts: Vec<String> = hosts.iter().map(|h| format!("\"{h}\"")).collect();
    let text = format!(
        "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n\
         [ng]\nbind = \"127.0.0.1:0\"\n\
         [identity]\nkey = \"{d}/server.key\"\nsuccessors = \"{d}/successors\"\n\
         next_key = \"{d}/server.next\"\nhandovers = \"{d}/server.handovers\"\n\
         enroll = false\nhosts = [{}]\n",
        hosts.join(", ")
    );
    let path = dir.join("hxd-ng.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// A server built the way `hxd` builds one from `path`, or why not.
fn build_from(path: &Path) -> Result<NgCtx, String> {
    let config = hxd::Config::load(path).unwrap();
    hxd::check_config(&config).unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    hxd::build_ng_ctx(&config, &ctx, None, None, None).map(Option::unwrap)
}

/// A client's view of the server at `ng`: the chain discovery serves and
/// the signed challenge, checked for the host it addressed.
async fn served(ng: SocketAddr) -> (Vec<Vec<u8>>, ServerChallenge) {
    let doc = http(ng, "GET", "/.well-known/hotline", &[], b"")
        .await
        .json();
    let chain = doc["server_handovers"]
        .as_array()
        .map(|a| a.iter().map(|h| unb64(h.as_str().unwrap())).collect())
        .unwrap_or_default();
    let host = ng.to_string();
    let (challenge, server_key, signed) = challenge_as(ng, &host).await;
    let sc = ServerChallenge::parse(&signed.unwrap()).unwrap();
    sc.check(&challenge, &server_key, &host, now(), 0).unwrap();
    assert_eq!(doc["server_key"], b64(&server_key));
    (chain, sc)
}

#[tokio::test]
async fn a_server_key_handed_over_is_followed_without_a_warning() {
    use hl_identity::handover::{self, commitment, Pinned, Verdict};
    let dir = tempfile::tempdir().unwrap();
    // Where the server cannot reach, as `identity successor` insists.
    let offline = tempfile::tempdir().unwrap();
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (ng1, ng2) = (first.local_addr().unwrap(), second.local_addr().unwrap());
    let path = handover_config(dir.path(), &[ng1, ng2]);
    let config = hxd::Config::load(&path).unwrap();
    let ctx = build_from(&path).unwrap();
    let old = ctx.identity.clone().unwrap();
    tokio::spawn(hxd_ng_session::serve(first, ctx));

    let (chain, sc) = served(ng1).await;
    assert!(chain.is_empty());
    assert_eq!(sc.next, None);

    let successor = offline.path().join("successor.key");
    let again = offline.path().join("again.key");
    let besides = dir.path().join("s.key");
    assert!(hxd::handover::successor(&config, &path, &besides, false, false).is_err());
    hxd::handover::successor(&config, &path, &successor, false, false).unwrap();
    assert!(
        hxd::handover::successor(&config, &path, &again, false, false).is_err(),
        "a commitment is replaced only on purpose"
    );
    assert_eq!(hxd::handover::reload(&old, &path), Ok((0, true)));
    let (chain, pinned) = served(ng1).await;
    let s1 = ServerKey::from_seed(&read_seed(&successor)).public();
    assert_eq!(pinned.next, Some(commitment(&s1)));
    assert!(handover::pin(&chain, &pinned, now()).is_empty());

    let stranger = offline.path().join("stranger.key");
    std::fs::write(&stranger, "07".repeat(32)).unwrap();
    let after = offline.path().join("after.key");
    assert!(
        hxd::handover::hand_over(&config, &path, &stranger, Some(&after)).is_err(),
        "only to the committed successor"
    );
    assert!(!after.exists());
    hxd::handover::hand_over(&config, &path, &successor, Some(&after)).unwrap();
    let kept = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().contains("server.key.old-"))
        .expect("the old key is kept aside, not deleted");

    // Cut short before the key was swapped: refused at startup, and
    // finished by running it again.
    let key = dir.path().join("server.key");
    let swapped = std::fs::read(&key).unwrap();
    std::fs::write(&key, std::fs::read(&kept).unwrap()).unwrap();
    let err = build_from(&path).err().expect("refused");
    assert!(err.contains("not to the server key"), "{err}");
    assert!(hxd::handover::hand_over(&config, &path, &stranger, Some(&after)).is_err());
    assert!(hxd::handover::hand_over(&config, &path, &successor, Some(&stranger)).is_err());
    hxd::handover::hand_over(&config, &path, &successor, Some(&after)).unwrap();
    assert_eq!(std::fs::read(&key).unwrap(), swapped);
    assert!(
        hxd::handover::reload(&old, &path).is_err(),
        "a running server keeps its key, so it serves no chain ending at another"
    );
    assert_eq!(served(ng1).await.1.next, pinned.next);

    let ctx = build_from(&path).unwrap();
    let new = ctx.identity.clone().unwrap();
    tokio::spawn(hxd_ng_session::serve(second, ctx));
    let (chain, sc) = served(ng2).await;
    assert_eq!(chain.len(), 1);
    assert_eq!(sc.server_key, s1);
    let s2 = ServerKey::from_seed(&read_seed(&after)).public();
    assert_eq!(sc.next, Some(commitment(&s2)));
    let me = Pinned {
        key: pinned.server_key,
        commitment: pinned.next,
        followed: &[],
        dismissed: &[],
    };
    match handover::check(&me, &chain, &sc, now()) {
        Verdict::Follow {
            key,
            commitment,
            followed,
        } => {
            assert_eq!((key, commitment), (s1, sc.next));
            assert_eq!(followed.len(), 1);
            assert!(followed[0].covers(&pinned.server_key, now()));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        handover::pin(&chain, &sc, now()).len(),
        1,
        "a first pin's alias"
    );

    // A lost commitment file, restored from the successor's own key,
    // keeps the chain that ends at it.
    std::fs::remove_file(dir.path().join("server.next")).unwrap();
    assert!(hxd::handover::reload(&new, &path).is_err());
    assert!(
        hxd::handover::successor(&config, &path, &again, false, false).is_err()
            && hxd::handover::successor(&config, &path, &stranger, true, false).is_err(),
        "the chain still commits to the successor"
    );
    hxd::handover::successor(&config, &path, &after, true, false).unwrap();
    assert_eq!(hxd::handover::reload(&new, &path), Ok((1, true)));

    // Committing to another moves the chain, which ends at the old one,
    // aside.
    let third = offline.path().join("third.key");
    hxd::handover::successor(&config, &path, &third, false, true).unwrap();
    assert_eq!(hxd::handover::reload(&new, &path), Ok((0, true)));
    let (chain, sc) = served(ng2).await;
    assert!(chain.is_empty());
    let s3 = ServerKey::from_seed(&read_seed(&third)).public();
    assert_eq!(sc.next, Some(commitment(&s3)));
}

fn read_seed(path: &Path) -> [u8; 32] {
    let hex = std::fs::read_to_string(path).unwrap();
    let hex = hex.trim();
    (0..32)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap()
}

#[tokio::test]
async fn a_chain_that_does_not_end_at_the_server_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = handover_config(dir.path(), &["127.0.0.1:5700".parse().unwrap()]);
    let (a, b) = (
        ServerKey::from_seed(&[1; 32]),
        ServerKey::from_seed(&[2; 32]),
    );
    let elsewhere = hl_identity::Handover {
        old: a.public(),
        new: b.public(),
        next: None,
        time: now(),
    }
    .sign(&a)
    .unwrap();
    std::fs::write(dir.path().join("server.handovers"), b64(&elsewhere)).unwrap();
    let err = build_from(&path).err().expect("refused");
    assert!(err.contains("not to the server key"), "{err}");
}

#[tokio::test]
async fn no_password_or_identity_reaches_a_bot_through_the_tunnel_or_the_identity_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, _ctx) = start_server(dir.path()).await;
    let p = person(31, "Stranger");
    // One with no password, which "" would open but for its being a bot,
    // and one written with a password, which the store drops: a bot holds
    // none, and the one it was written with opens nothing.
    for (login, text) in [
        ("open", String::new()),
        ("relay", "password = \"pw\"\n".into()),
    ] {
        hxd::put_account(
            dir.path().join(format!("accounts/{login}.toml")),
            format!("bot = true\n{text}"),
        )
        .unwrap();
    }
    assert!(
        !hxd::account_at(dir.path().join("accounts"), "relay")
            .unwrap()
            .has_password
    );
    for (login, password) in [("open", ""), ("relay", ""), ("relay", "pw")] {
        let tunnelled = tunnel_login(ng, &p, login.as_bytes(), password.as_bytes()).await;
        assert!(tunnelled.is_err(), "{login} {password:?}");
        let r = try_authenticate(ng, &p, json!({ "login": login, "password": password })).await;
        assert_eq!(r.status, 401, "{login} {password:?}: {:?}", r.json());
        let token = authenticate(ng, &p).await["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let r = http(
            ng,
            "POST",
            "/identity/link",
            &[("Authorization", &format!("Bearer {token}"))],
            json!({ "login": login, "password": password })
                .to_string()
                .as_bytes(),
        )
        .await;
        assert!(r.status >= 400, "{login} {password:?}: {:?}", r.json());
    }
    for login in ["open", "relay"] {
        assert_eq!(linked_to(&dir, login), None, "{login}");
    }
}
