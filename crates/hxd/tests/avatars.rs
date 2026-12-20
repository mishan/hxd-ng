//! Avatars end to end (`docs/avatars.md`): the GIF Icons extension on the
//! legacy wire, the `avatars` capability on the ng one, and one avatar
//! crossing between them — through the real codec and a real SQLite
//! store, against live loopback servers.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hxd_core::{AvatarPolicy, Core};
use hxd_ng_session::{NgConfig, NgCtx, Registry};
use hxd_session::frame::{pack_frame, read_frame, Frame};
use hxd_session::{ServerConfig, ServerCtx};
use hxd_store_sqlite::SqliteStore;
use hxproto::messages::tag;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

const TASK: u32 = 0x0001_0000;
const LOGIN: u32 = 0x6b;
const ICON_GETLIST: u32 = 0x745;
const ICON_SET: u32 = 0x746;
const ICON_GET: u32 = 0x747;
const ICON_CHANGE: u32 = 0x748;

struct Server {
    legacy: SocketAddr,
    ng: SocketAddr,
    core: Arc<Core>,
    serving: Vec<tokio::task::JoinHandle<()>>,
}

impl Server {
    /// Stop serving and let go of the store, as a process that exits
    /// would, so a restart is the only server on its file.
    async fn stop(self) {
        for task in self.serving {
            task.abort();
            assert!(task.await.is_err_and(|e| e.is_cancelled()));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while Arc::strong_count(&self.core) > 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the stopped server's core is let go");
    }
}

/// A server on `dir`, with avatars when `avatars` says so. The store is a
/// file in `dir`, so a second server on the same directory is the same
/// server restarted.
async fn start(dir: &Path, avatars: Option<AvatarPolicy>) -> Server {
    let accounts = dir.join("accounts");
    if !accounts.exists() {
        hxd_auth_file::FileAuth::bootstrap(&accounts).unwrap();
        for who in ["alice", "bob", "carol"] {
            std::fs::write(
                accounts.join(format!("{who}.toml")),
                format!(
                    "name = \"{who}\"\npassword = \"pw\"\n[access]\nread_chat = true\n\
                     send_chat = true\nuse_any_name = true\n"
                ),
            )
            .unwrap();
        }
    }
    let auth = hxd::test_accounts(dir);
    let core = match avatars {
        Some(policy) => Core::new().with_avatars(
            Arc::new(SqliteStore::open(dir.join("avatars.db"), Default::default()).unwrap()),
            Arc::new(hxd_media::Codec::new(Default::default())),
            policy,
        ),
        None => Core::new(),
    };
    let core = Arc::new(core.with_admin(auth.clone()));
    hxd::serve_accounts(&accounts, &core);
    let auth: Arc<dyn hxd_core::AuthBackend> = auth;
    let legacy_ctx = ServerCtx {
        core: core.clone(),
        auth: auth.clone(),
        cfg: Arc::new(ServerConfig {
            name: "avatars".into(),
            ..Default::default()
        }),
        files: None,
        banner: None,
        device_proof: None,
    };
    let ng_ctx = NgCtx {
        core: core.clone(),
        auth,
        cfg: Arc::new(NgConfig {
            server_name: "avatars".into(),
            ..Default::default()
        }),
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
    let legacy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (legacy_addr, ng_addr) = (legacy.local_addr().unwrap(), ng.local_addr().unwrap());
    let serving = vec![
        tokio::spawn(hxd_session::serve(legacy, legacy_ctx)),
        tokio::spawn(hxd_ng_session::serve(ng, ng_ctx)),
    ];
    Server {
        legacy: legacy_addr,
        ng: ng_addr,
        core,
        serving,
    }
}

/// Every change allowed at once: a test that sets twice is testing
/// something other than the throttle, which has a case of its own.
fn unthrottled() -> AvatarPolicy {
    AvatarPolicy {
        set_interval: Duration::ZERO,
        ..Default::default()
    }
}

fn png(w: u32, h: u32) -> Vec<u8> {
    use image::ImageEncoder;
    let img = image::RgbaImage::from_fn(w, h, |x, y| image::Rgba([x as u8, y as u8, 0x80, 0xff]));
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(&img, w, h, image::ExtendedColorType::Rgba8)
        .unwrap();
    out
}

fn gif(frames: u32, w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
        enc.set_repeat(image::codecs::gif::Repeat::Infinite)
            .unwrap();
        for n in 0..frames {
            let img = image::RgbaImage::from_fn(w, h, |x, y| {
                image::Rgba([(x + n * 40) as u8, y as u8, 0x20, 0xff])
            });
            enc.encode_frame(image::Frame::from_parts(
                img,
                0,
                0,
                image::Delay::from_numer_denom_ms(100, 1),
            ))
            .unwrap();
        }
    }
    out
}

fn xor(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| !b).collect()
}

fn field(frame: &Frame, wanted: u16) -> Option<Vec<u8>> {
    frame
        .chunks()
        .find(|c| c.tag == wanted)
        .map(|c| c.data.to_vec())
}

// --- The legacy wire ----------------------------------------------------

struct Legacy {
    stream: TcpStream,
    trans: u32,
    uid: u16,
}

impl Legacy {
    async fn login(addr: SocketAddr, login: &str) -> Self {
        Self::login_with(addr, login, "pw").await
    }

    /// The bootstrap guest, which has no password.
    async fn guest(addr: SocketAddr) -> Self {
        Self::login_with(addr, "guest", "").await
    }

    async fn login_with(addr: SocketAddr, login: &str, password: &str) -> Self {
        Self::login_as(addr, login, password, 190, None).await
    }

    /// The bootstrap guest, logging in as GtkHx does: `version`, and the
    /// capabilities a build with voice and video sends.
    async fn gtkhx_guest(addr: SocketAddr, version: u16) -> Self {
        Self::login_as(addr, "guest", "", version, Some(0x041f)).await
    }

    async fn login_as(
        addr: SocketAddr,
        login: &str,
        password: &str,
        version: u16,
        caps: Option<u16>,
    ) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.unwrap();
        let mut magic = [0; 8];
        stream.read_exact(&mut magic).await.unwrap();
        let mut chunks = vec![
            (tag::NAME, login.as_bytes().to_vec()),
            (tag::ICON, 128u16.to_be_bytes().to_vec()),
            (tag::VERSION, version.to_be_bytes().to_vec()),
            (tag::LOGIN, xor(login.as_bytes())),
            (tag::PASSWORD, xor(password.as_bytes())),
        ];
        if let Some(caps) = caps {
            chunks.push((tag::CAPABILITIES, caps.to_be_bytes().to_vec()));
        }
        stream
            .write_all(&pack_frame(LOGIN, 1, 0, &chunks))
            .await
            .unwrap();
        let mut client = Self {
            stream,
            trans: 1,
            uid: 0,
        };
        let (_, reply) = client.until_task(1).await;
        assert_eq!(reply.flag, 0, "login refused");
        client.uid = u16::from_be_bytes(field(&reply, tag::UID).unwrap().try_into().unwrap());
        client
    }

    async fn send(&mut self, ty: u32, chunks: &[(u16, Vec<u8>)]) -> u32 {
        self.trans += 1;
        self.stream
            .write_all(&pack_frame(ty, self.trans, 0, chunks))
            .await
            .unwrap();
        self.trans
    }

    async fn recv(&mut self) -> Frame {
        timeout(Duration::from_secs(5), read_frame(&mut self.stream))
            .await
            .expect("legacy timed out")
            .expect("legacy closed")
    }

    /// Everything before the reply to `trans`, and the reply.
    async fn until_task(&mut self, trans: u32) -> (Vec<Frame>, Frame) {
        let mut before = Vec::new();
        loop {
            let frame = self.recv().await;
            if frame.ty == TASK && frame.trans == trans {
                return (before, frame);
            }
            before.push(frame);
        }
    }

    async fn call(&mut self, ty: u32, chunks: &[(u16, Vec<u8>)]) -> Frame {
        let trans = self.send(ty, chunks).await;
        self.until_task(trans).await.1
    }

    /// Wait for `uid` to join (a user-change push naming it).
    async fn joined(&mut self, uid: u16) {
        for _ in 0..24 {
            let frame = self.recv().await;
            if frame.ty == 0x12d && field(&frame, tag::UID) == Some(uid.to_be_bytes().to_vec()) {
                return;
            }
        }
        panic!("{uid} never joined");
    }

    /// Wait for one Icon Change naming `uid`.
    async fn icon_change(&mut self, uid: u16) {
        for _ in 0..24 {
            let frame = self.recv().await;
            if frame.ty == ICON_CHANGE
                && field(&frame, tag::UID) == Some(uid.to_be_bytes().to_vec())
            {
                return;
            }
        }
        panic!("no Icon Change for {uid}");
    }

    async fn icon_of(&mut self, uid: u16) -> Vec<u8> {
        let reply = self
            .call(ICON_GET, &[(tag::UID, uid.to_be_bytes().to_vec())])
            .await;
        assert_eq!(reply.flag, 0, "Get Icon refused");
        assert_eq!(field(&reply, tag::UID), Some(uid.to_be_bytes().to_vec()));
        field(&reply, tag::ICON_GIF).expect("an icon field, empty or not")
    }

    async fn icon_list(&mut self) -> Vec<(u16, Vec<u8>)> {
        let reply = self.call(ICON_GETLIST, &[]).await;
        assert_eq!(reply.flag, 0, "Get Icon List refused");
        reply
            .chunks()
            .filter(|c| c.tag == tag::ICON_LIST)
            .map(|c| {
                let uid = u16::from_be_bytes([c.data[0], c.data[1]]);
                let len = u16::from_be_bytes([c.data[2], c.data[3]]) as usize;
                assert_eq!(c.data.len(), 4 + len, "entry length");
                (uid, c.data[4..].to_vec())
            })
            .collect()
    }
}

// --- The ng wire --------------------------------------------------------

struct Ng {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    next: u64,
    events: Vec<Value>,
    bearer: String,
    uid: u64,
}

impl Ng {
    async fn login(addr: SocketAddr, login: &str) -> (Self, Value) {
        Self::login_with(addr, login, "pw").await
    }

    async fn login_with(addr: SocketAddr, login: &str, password: &str) -> (Self, Value) {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let mut client = Self {
            ws,
            next: 1,
            events: Vec::new(),
            bearer: String::new(),
            uid: 0,
        };
        let reply = client
            .request("login", json!({ "login": login, "password": password }))
            .await;
        let ok = reply["ok"].clone();
        assert!(ok.is_object(), "{reply}");
        client.bearer = format!(
            "Bearer {}.{}",
            ok["session"].as_str().unwrap(),
            ok["token"].as_str().unwrap()
        );
        client.uid = ok["self"]["uid"].as_u64().unwrap();
        (client, ok)
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        let frame = json!({ "id": id, "req": method, "params": params }).to_string();
        self.ws.send(Message::Text(frame)).await.unwrap();
        loop {
            let value = self.recv().await;
            if value.get("reply") == Some(&json!(id)) {
                return value;
            }
            if value.get("ev").is_some() {
                self.events.push(value);
            }
        }
    }

    async fn recv(&mut self) -> Value {
        loop {
            let msg = timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("ng timed out")
                .expect("ng closed")
                .unwrap();
            if let Message::Text(text) = msg {
                return serde_json::from_str(&text).unwrap();
            }
        }
    }

    /// The next `user_changed` for `uid`, keeping everything else.
    async fn user_changed(&mut self, uid: u64) -> Value {
        let matches = |e: &Value| e["ev"] == "user_changed" && e["data"]["user"]["uid"] == uid;
        if let Some(pos) = self.events.iter().position(matches) {
            return self.events.remove(pos)["data"]["user"].clone();
        }
        for _ in 0..24 {
            let value = self.recv().await;
            if matches(&value) {
                return value["data"]["user"].clone();
            }
            if value.get("ev").is_some() {
                self.events.push(value);
            }
        }
        panic!("no user_changed for {uid}");
    }
}

// --- A minimal HTTP/1.1 client ------------------------------------------

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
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
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(10), s.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status = lines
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
    HttpReply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

async fn put_avatar(addr: SocketAddr, bearer: &str, bytes: &[u8]) -> HttpReply {
    http(addr, "PUT", "/avatar", &[("Authorization", bearer)], bytes).await
}

async fn get_avatar(addr: SocketAddr, bearer: &str, id: &str) -> HttpReply {
    http(
        addr,
        "GET",
        &format!("/avatars/{id}"),
        &[("Authorization", bearer)],
        b"",
    )
    .await
}

fn hex_sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// --- The tests ----------------------------------------------------------

#[tokio::test]
async fn an_ng_avatar_reaches_a_gif_icon_client_as_a_gif() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let mut bob = Legacy::login(server.legacy, "bob").await;
    // The probe GtkHx sends after login, and what makes bob aware.
    assert!(bob.icon_list().await.is_empty());

    let (mut alice, ok) = Ng::login(server.ng, "alice").await;
    assert!(ok["caps"].as_array().unwrap().contains(&json!("avatars")));
    assert_eq!(ok["avatars"]["max_dimension"], 128);
    assert!(ok["self"].get("avatar").is_none(), "no avatar yet");

    let put = put_avatar(server.ng, &alice.bearer, &png(300, 150)).await;
    assert_eq!(put.status, 200, "{:?}", String::from_utf8_lossy(&put.body));
    let avatar = put.json()["avatar"].clone();
    assert_eq!(avatar["type"], "image/png");
    assert_eq!(
        (avatar["width"].clone(), avatar["height"].clone()),
        (json!(128), json!(64))
    );
    let id = avatar["id"].as_str().unwrap().to_string();

    // The changer hears it on its own user object.
    assert_eq!(alice.user_changed(alice.uid).await["avatar"], avatar);

    // Bob hears which uid changed, and fetches a GIF.
    bob.icon_change(alice.uid as u16).await;
    let icon = bob.icon_of(alice.uid as u16).await;
    assert!(icon.starts_with(b"GIF89a"));
    assert!(icon.len() <= 32 * 1024);
    assert_eq!(bob.icon_list().await, vec![(alice.uid as u16, icon)]);

    // The ng bytes are the canonical PNG, named by their own hash.
    let got = get_avatar(server.ng, &alice.bearer, &id).await;
    assert_eq!(got.status, 200);
    assert_eq!(got.header("content-type"), Some("image/png"));
    assert_eq!(hex_sha256(&got.body), id);
    assert!(got.header("cache-control").unwrap().contains("immutable"));
    let etag = got.header("etag").unwrap().to_string();
    let again = http(
        server.ng,
        "GET",
        &format!("/avatars/{id}"),
        &[("Authorization", &alice.bearer), ("If-None-Match", &etag)],
        b"",
    )
    .await;
    assert_eq!(again.status, 304);
}

#[tokio::test]
async fn a_gif_icon_set_on_the_legacy_wire_is_an_ng_avatar() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let (mut alice, _) = Ng::login(server.ng, "alice").await;
    let mut bob = Legacy::login(server.legacy, "bob").await;

    // The extension's rule: a GIF or nothing.
    let refused = bob.call(ICON_SET, &[(tag::ICON_GIF, png(16, 16))]).await;
    assert_eq!(refused.flag, 1);

    let animated = gif(3, 48, 48);
    let set = bob.call(ICON_SET, &[(tag::ICON_GIF, animated)]).await;
    assert_eq!(set.flag, 0);
    let seen = alice.user_changed(u64::from(bob.uid)).await;
    assert_eq!(
        seen["avatar"]["type"], "image/gif",
        "an animation stays one"
    );
    let id = seen["avatar"]["id"].as_str().unwrap();
    let got = get_avatar(server.ng, &alice.bearer, id).await;
    assert_eq!(got.status, 200);
    assert!(got.body.starts_with(b"GIF89a"));
    // Bob's own copy is the server's re-encode, not the bytes he sent.
    assert_eq!(bob.icon_of(bob.uid).await, got.body);

    // An empty payload clears, and ng hears the key go.
    let clear = bob.call(ICON_SET, &[(tag::ICON_GIF, vec![])]).await;
    assert_eq!(clear.flag, 0);
    assert!(alice
        .user_changed(u64::from(bob.uid))
        .await
        .get("avatar")
        .is_none());
    assert!(bob.icon_of(bob.uid).await.is_empty());
}

#[tokio::test]
async fn a_classic_client_that_never_asked_is_never_told() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let mut carol = Legacy::login(server.legacy, "carol").await;
    let mut bob = Legacy::login(server.legacy, "bob").await;
    bob.icon_list().await;
    let (alice, _) = Ng::login(server.ng, "alice").await;
    assert_eq!(
        put_avatar(server.ng, &alice.bearer, &png(32, 32))
            .await
            .status,
        200
    );
    bob.icon_change(alice.uid as u16).await;

    // Carol asks only now, and then bob changes his. Events reach a
    // session in order, so had alice's change been sent to her, it would
    // be the first she sees.
    carol.icon_list().await;
    assert_eq!(
        bob.call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
            .await
            .flag,
        0
    );
    let first = loop {
        let frame = carol.recv().await;
        if frame.ty == ICON_CHANGE {
            break field(&frame, tag::UID).unwrap();
        }
    };
    assert_eq!(first, bob.uid.to_be_bytes().to_vec());
}

#[tokio::test]
async fn an_avatar_belongs_to_the_account_and_outlives_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let (mut alice, _) = Ng::login(server.ng, "alice").await;
    let put = put_avatar(server.ng, &alice.bearer, &png(64, 64)).await;
    let avatar = put.json()["avatar"].clone();
    assert_eq!(alice.request("logout", json!({})).await["ok"], json!({}));

    // The same account on the other wire joins with it, and a GIF-icon
    // client already here is told so: Icon Change is the only thing that
    // makes GtkHx fetch an icon after its first list.
    let mut bob = Legacy::login(server.legacy, "bob").await;
    assert!(bob.icon_list().await.is_empty());
    let alice_legacy = Legacy::login(server.legacy, "alice").await;
    bob.joined(alice_legacy.uid).await;
    bob.icon_change(alice_legacy.uid).await;
    assert!(bob.icon_of(alice_legacy.uid).await.starts_with(b"GIF89a"));
    drop(alice_legacy);
    // The same on a join from the ng wire.
    let (alice_ng, _) = Ng::login(server.ng, "alice").await;
    bob.icon_change(alice_ng.uid as u16).await;

    // A new process on the same database still has it, and a fetch by id
    // answers with nobody on the roster wearing it.
    drop((alice, bob, alice_ng));
    server.stop().await;
    let restarted = start(dir.path(), Some(unthrottled())).await;
    let (carol, _) = Ng::login(restarted.ng, "carol").await;
    let got = get_avatar(restarted.ng, &carol.bearer, avatar["id"].as_str().unwrap()).await;
    assert_eq!(got.status, 200);
    let (_, ok) = Ng::login(restarted.ng, "alice").await;
    assert_eq!(ok["self"]["avatar"], avatar);

    // Clearing is a request on the socket, and it sticks.
    let (mut again, _) = Ng::login(restarted.ng, "alice").await;
    assert_eq!(
        again.request("avatar_clear", json!({})).await["ok"],
        json!({})
    );
    let (_, ok) = Ng::login(restarted.ng, "alice").await;
    assert!(ok["self"].get("avatar").is_none());
}

#[tokio::test]
async fn refusals_come_back_as_statuses_and_task_errors() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(AvatarPolicy::default())).await;
    let (alice, _) = Ng::login(server.ng, "alice").await;
    assert_eq!(
        put_avatar(server.ng, "Bearer nope.nope", &png(8, 8))
            .await
            .status,
        401
    );
    let text = "not an image ".repeat(10);
    assert_eq!(
        put_avatar(server.ng, &alice.bearer, text.as_bytes())
            .await
            .status,
        415
    );
    // That refusal spent the turn: a change a decode was paid for, or
    // refused, is one change.
    let limited = put_avatar(server.ng, &alice.bearer, &png(8, 8)).await;
    assert_eq!(limited.status, 429);
    assert_eq!(limited.header("retry-after"), Some("10"), "set_interval");

    let unknown = "0".repeat(64);
    assert_eq!(
        get_avatar(server.ng, &alice.bearer, &unknown).await.status,
        404
    );
    assert_eq!(
        get_avatar(server.ng, &alice.bearer, "short").await.status,
        404
    );
    assert_eq!(get_avatar(server.ng, "", &unknown).await.status, 401);

    let mut bob = Legacy::login(server.legacy, "bob").await;
    let nobody = bob
        .call(ICON_GET, &[(tag::UID, 999u16.to_be_bytes().to_vec())])
        .await;
    assert_eq!(nobody.flag, 1);
}

#[tokio::test]
async fn without_avatars_neither_wire_offers_them() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), None).await;
    let mut bob = Legacy::login(server.legacy, "bob").await;
    // An error, which is how GtkHx's probe learns there is no support.
    assert_eq!(bob.call(ICON_GETLIST, &[]).await.flag, 1);
    let (mut alice, ok) = Ng::login(server.ng, "alice").await;
    assert!(!ok["caps"].as_array().unwrap().contains(&json!("avatars")));
    assert!(ok.get("avatars").is_none());
    assert_eq!(
        put_avatar(server.ng, &alice.bearer, &png(8, 8))
            .await
            .status,
        404
    );
    assert_eq!(
        alice.request("avatar_clear", json!({})).await["error"]["code"],
        "unknown_method"
    );
}

/// Let the bootstrap guest set an avatar, as an operator would: the
/// `[extra]` key, appended to the file first run wrote.
fn let_guests_set_avatars(dir: &Path) {
    let text = format!("{}\n[extra]\nset_avatar = true\n", hxd_auth_file::GUEST);
    hxd::put_account(dir.join("accounts/guest.toml"), text).unwrap();
}

fn error_text(frame: &Frame) -> String {
    String::from_utf8_lossy(&field(frame, tag::TASK_ERROR).unwrap_or_default()).into_owned()
}

#[tokio::test]
async fn a_guest_sets_no_avatar_on_either_wire_until_its_file_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let (mut alice, _) = Ng::login(server.ng, "alice").await;
    let mut bob = Legacy::login(server.legacy, "bob").await;
    assert!(bob.icon_list().await.is_empty());

    // The classic wire, from a login that looks like GtkHx 1.4.0 or
    // older: answered as a set is, so its re-send of the saved icon at
    // login shows no error — and not applied: the icon stays unset and
    // nobody is told anything changed.
    let mut guest = Legacy::gtkhx_guest(server.legacy, 185).await;
    assert!(guest.icon_list().await.is_empty());
    let quiet = guest
        .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
        .await;
    assert_eq!(quiet.flag, 0, "{}", error_text(&quiet));
    assert!(guest.icon_of(guest.uid).await.is_empty());
    assert!(bob.icon_of(guest.uid).await.is_empty());
    // Clearing is never refused.
    let clear = guest.call(ICON_SET, &[(tag::ICON_GIF, vec![])]).await;
    assert_eq!(clear.flag, 0);

    // Every other classic client is refused with readable text: one that
    // logs in as the official clients do, and GtkHx after 1.4.0, which
    // sends version 254.
    let official = Legacy::guest(server.legacy).await;
    let newer_gtkhx = Legacy::gtkhx_guest(server.legacy, 254).await;
    for mut refused in [official, newer_gtkhx] {
        let set = refused
            .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
            .await;
        assert_eq!(set.flag, 1);
        assert_eq!(error_text(&set), "You are not allowed to set an icon.");
        assert!(bob.icon_of(refused.uid).await.is_empty());
        let clear = refused.call(ICON_SET, &[(tag::ICON_GIF, vec![])]).await;
        assert_eq!(clear.flag, 0);
    }

    // The ng wire: 403, and `avatar_clear` still answers.
    let (mut ng_guest, ok) = Ng::login_with(server.ng, "guest", "").await;
    assert!(
        ok["caps"].as_array().unwrap().contains(&json!("avatars")),
        "a guest still sees everyone else's"
    );
    let put = put_avatar(server.ng, &ng_guest.bearer, &png(32, 32)).await;
    assert_eq!(put.status, 403);
    assert_eq!(put.json()["error"]["code"], "access_denied");
    assert_eq!(
        ng_guest.request("avatar_clear", json!({})).await["ok"],
        json!({})
    );

    // An account sets one as it always has, and it is the first change
    // alice hears about: neither refused set was announced.
    let set = put_avatar(server.ng, &alice.bearer, &png(32, 32)).await;
    assert_eq!(set.status, 200);
    let heard = alice.user_changed(alice.uid).await;
    assert_eq!(heard["avatar"], set.json()["avatar"]);
    assert!(
        !alice
            .events
            .iter()
            .any(|e| e["ev"] == "user_changed" && e["data"]["user"].get("avatar").is_some()),
        "no other avatar change"
    );
    // And the first Icon Change bob hears is alice's, not the guest's.
    let first = loop {
        let frame = bob.recv().await;
        if frame.ty == ICON_CHANGE {
            break field(&frame, tag::UID).unwrap();
        }
    };
    assert_eq!(first, (alice.uid as u16).to_be_bytes().to_vec());

    // The operator's `[extra] set_avatar` lets guests, at their next login.
    let_guests_set_avatars(dir.path());
    let mut allowed = Legacy::guest(server.legacy).await;
    let set = allowed
        .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
        .await;
    assert_eq!(set.flag, 0, "{}", error_text(&set));
    assert!(allowed.icon_of(allowed.uid).await.starts_with(b"GIF89a"));
}

#[tokio::test]
async fn the_interval_outlasts_a_reconnect() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(AvatarPolicy::default())).await;
    let_guests_set_avatars(dir.path());

    // A guest's turn is its address's, so logging in again buys nothing.
    let mut guest = Legacy::guest(server.legacy).await;
    let set = guest
        .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
        .await;
    assert_eq!(set.flag, 0, "{}", error_text(&set));
    drop(guest);
    let mut again = Legacy::guest(server.legacy).await;
    let limited = again
        .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 24, 24))])
        .await;
    assert_eq!(limited.flag, 1);
    assert_eq!(error_text(&limited), "Slow down");

    // An account's is its login's, from whichever wire.
    let (alice, _) = Ng::login(server.ng, "alice").await;
    assert_eq!(
        put_avatar(server.ng, &alice.bearer, &png(32, 32))
            .await
            .status,
        200
    );
    drop(alice);
    let mut alice = Legacy::login(server.legacy, "alice").await;
    let limited = alice
        .call(ICON_SET, &[(tag::ICON_GIF, gif(1, 16, 16))])
        .await;
    assert_eq!(limited.flag, 1);
    assert_eq!(error_text(&limited), "Slow down");
}

#[tokio::test]
async fn a_client_asking_for_the_icon_list_in_a_loop_is_slowed() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(dir.path(), Some(unthrottled())).await;
    let mut bob = Legacy::login(server.legacy, "bob").await;
    // The probe, and a few refreshes after it, are answered.
    for _ in 0..4 {
        assert!(bob.icon_list().await.is_empty());
    }
    let refused = bob.call(ICON_GETLIST, &[]).await;
    assert_eq!(refused.flag, 1);
    assert_eq!(error_text(&refused), "Slow down");
    // Only the list: a single icon is still fetched.
    assert!(bob.icon_of(bob.uid).await.is_empty());
    // And a new session probes as GtkHx does at every login.
    let mut carol = Legacy::login(server.legacy, "carol").await;
    assert!(carol.icon_list().await.is_empty());
}

#[tokio::test]
async fn an_identitys_avatar_is_pruned_from_the_database_once_it_stops_coming_back() {
    use hxd_core::avatar::{AvatarOwner, AvatarStore};
    use hxd_core::roster::{AttachInfo, Transport};
    use std::time::SystemTime;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("avatars.db");
    let store = Arc::new(SqliteStore::open(&path, Default::default()).unwrap());
    let core = Core::new().with_avatars(
        store.clone(),
        Arc::new(hxd_media::Codec::new(Default::default())),
        unthrottled(),
    );
    let fp = [0x5a; 32];
    let join = |login: &str, is_person: bool, identity: Option<[u8; 32]>| {
        let (uid, _rx) = core
            .attach(AttachInfo {
                account: None,
                nick: login.into(),
                icon: 1,
                admin: false,
                access: hxd_core::AccessBits::empty(),
                login: login.into(),
                addr: Some("192.0.2.9".parse().unwrap()),
                can_detach: false,
                transport: Transport::default(),
                has_inbox: false,
                attach_news: false,
                set_avatar: true,
                moderate: false,
                can_spam: false,
                manage_rooms: false,
                set_subject: false,
                is_person,
                reads_on_delivery: false,
                identity,
                system: false,
            })
            .unwrap();
        core.restore_avatar(uid);
        core.announce(uid);
        uid
    };
    let keyed = join("guest", false, Some(fp));
    core.set_avatar(keyed, &png(40, 40)).unwrap();
    let alice = join("alice", true, None);
    core.set_avatar(alice, &png(20, 20)).unwrap();
    core.end_session(keyed);
    core.end_session(alice);

    let day = Duration::from_secs(24 * 3600);
    assert_eq!(core.prune_avatars(SystemTime::now()), 0, "seen today");
    // Coming back is what keeps it: a login is a sighting.
    let back = join("guest", false, Some(fp));
    assert!(core.avatar_of(back).is_some());
    core.end_session(back);
    assert_eq!(
        core.prune_avatars(SystemTime::now() + AvatarPolicy::default().identity_retention + day),
        1
    );

    // Gone from the file, where the account's is not.
    let reopened = SqliteStore::open(&path, Default::default()).unwrap();
    assert_eq!(reopened.load(&AvatarOwner::Identity(fp)).unwrap(), None);
    assert!(reopened
        .load(&AvatarOwner::Account("alice".into()))
        .unwrap()
        .is_some());
    drop(store);
}
