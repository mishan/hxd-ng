//! Threaded news end to end: the ng wire against a real server on a real
//! loopback port, with the real SQLite store underneath and a classic
//! client in the room to prove the legacy wire is untouched by it.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures_util::{SinkExt, StreamExt};
use hxd_core::inbox::{Mailbox, StoreError};
use hxd_core::news::{
    Article, ArticleId, ArticlePage, FeedId, FeedListing, FeedPoll, FeedState, Listed, NewNode,
    NewPost, NewsError, NewsStore, NewsUsage, Node, NodeId, Posted, Reference, SearchPage,
    SearchQuery, SeenItem, SubScope, Subscriber, Subscription, ThreadPage, ThreadQuery,
    TimelinePage, TimelineQuery, Writer,
};
use hxd_core::{AttachmentPolicy, Core, MarkdownMode, NewsPolicy, NotifyPolicy, RequestLimits};
use hxd_ng_session::{NgConfig, NgCtx, Registry, TrustedProxies};
use hxd_session::caps::{cap, Caps};
use hxd_session::frame::{pack_frame, read_frame, Frame};
use hxd_session::{FlatNews, FlatReply, LegacyNews, ServerConfig, ServerCtx};
use hxd_store_sqlite::{SqliteStore, Synchronous};
use hxproto::messages::tag;
use serde_json::{json, Value};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;

const EVERY_NEWS_BIT: &str = "read_news = true\npost_news = true\ndelete_articles = true\n\
    create_categories = true\ndelete_categories = true\ncreate_news_bundles = true\n\
    delete_news_bundles = true\nsend_media = true\n";

fn account(name: &str, access: &str) -> String {
    format!("name = \"{name}\"\npassword = \"pw\"\n[access]\nread_chat = true\nsend_chat = true\n{access}")
}

/// A server with news (or without, when `news` is `None`), and the two
/// addresses its wires listen on.
async fn start_server(dir: &Path, news: Option<NewsPolicy>) -> (SocketAddr, SocketAddr) {
    let (legacy, ng, _) = start_server_core(dir, news).await;
    (legacy, ng)
}

/// [`start_server`], keeping its `Core` for a test that does what the
/// binary's timers would.
async fn start_server_core(
    dir: &Path,
    news: Option<NewsPolicy>,
) -> (SocketAddr, SocketAddr, Arc<Core>) {
    start_server_with(dir, news, LegacyNews::default()).await
}

/// [`start_server_core`], with the legacy wire's `[news]` keys as well.
async fn start_server_with(
    dir: &Path,
    news: Option<NewsPolicy>,
    legacy_news: LegacyNews,
) -> (SocketAddr, SocketAddr, Arc<Core>) {
    start_server_wrapped(dir, news, legacy_news, |store| store as Arc<dyn NewsStore>).await
}

/// [`start_server_with`], with the news store as `wrap` hands it back.
async fn start_server_wrapped(
    dir: &Path,
    news: Option<NewsPolicy>,
    legacy_news: LegacyNews,
    wrap: impl FnOnce(Arc<SqliteStore>) -> Arc<dyn NewsStore>,
) -> (SocketAddr, SocketAddr, Arc<Core>) {
    start_server_limited(dir, news, legacy_news, wrap, RequestLimits::default()).await
}

/// [`start_server_wrapped`], holding sessions to `limits` — a hand-built
/// `Core` has none. The ng port believes loopback as a proxy, so a test
/// can present a client from any address with `X-Forwarded-For`
/// ([`Ng::login_from`]); without the header a client is loopback, as
/// ever.
async fn start_server_limited(
    dir: &Path,
    news: Option<NewsPolicy>,
    legacy_news: LegacyNews,
    wrap: impl FnOnce(Arc<SqliteStore>) -> Arc<dyn NewsStore>,
    limits: RequestLimits,
) -> (SocketAddr, SocketAddr, Arc<Core>) {
    let accounts = dir.join("accounts");
    hxd_auth_file::FileAuth::bootstrap(&accounts).unwrap();
    for (login, access) in [
        ("admin", EVERY_NEWS_BIT),
        (
            "alice",
            "read_news = true\npost_news = true\nsend_media = true\n",
        ),
        (
            "bob",
            "read_news = true\npost_news = true\nsend_media = true\n",
        ),
        ("lurker", "read_news = true\n"),
        ("outsider", ""),
        // Unkickable, which the moderation ladder protects (§8).
        (
            "boss",
            "read_news = true\npost_news = true\ncant_be_disconnected = true\n",
        ),
    ] {
        std::fs::write(
            accounts.join(format!("{login}.toml")),
            account(login, access),
        )
        .unwrap();
    }
    let files = hxd::test_accounts(dir);
    let core = match news {
        // The accounts as well, as `hxd` wires them: who a post may
        // notify is a question about accounts nobody is logged into.
        Some(policy) => {
            let store = Arc::new(
                SqliteStore::open(dir.join("server.sqlite"), Synchronous::Normal).unwrap(),
            );
            let mut core = Core::new()
                .with_news(wrap(store.clone()), policy)
                .with_accounts(files.clone())
                .with_relationships(store);
            if policy.attach.is_some() {
                let blobs = hxd_store_sqlite::FileBlobStore::open(dir.join("news-blobs")).unwrap();
                core = core.with_news_attachments(
                    Arc::new(blobs),
                    Arc::new(hxd_media::Codec::new(Default::default())),
                );
            }
            // The parser `render` asks for, as `hxd` gives it one.
            if policy.markdown == MarkdownMode::Render {
                core.with_body_renderer(Arc::new(hxd_markdown::Markdown))
            } else {
                core
            }
        }
        None => Core::new(),
    };
    let core = Arc::new(core.with_request_limits(limits).with_admin(files.clone()));
    hxd::serve_accounts(&accounts, &core);
    let auth: Arc<dyn hxd_core::AuthBackend> = files;
    let legacy_ctx = ServerCtx {
        core: core.clone(),
        auth: auth.clone(),
        cfg: Arc::new(ServerConfig {
            name: "news-test".into(),
            version: 185,
            agreement: None,
            login_timeout: Duration::from_secs(5),
            ban_time: Duration::from_secs(60),
            stamp_queued: true,
            // Offered, so a client that asks reads and writes UTF-8; one
            // that does not is Mac Roman, as ever.
            caps: Caps::empty().with(cap::TEXT_ENCODING),
            hope: None,
            mark_cleartext: false,
            trtp_login: hxd_session::TrtpLogin::Verify,
            news: legacy_news,
        }),
        files: None,
        banner: None,
        device_proof: None,
    };
    let ng_ctx = NgCtx {
        core: core.clone(),
        auth,
        cfg: Arc::new(NgConfig {
            server_name: "news-test".into(),
            agreement: None,
            login_timeout: Duration::from_secs(5),
            grace: Duration::from_secs(60),
            max_detached_per_addr: 8,
            caps: Vec::new(),
            trusted_proxies: TrustedProxies::parse(&["127.0.0.1"]).unwrap(),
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
    let addresses = (legacy.local_addr().unwrap(), ng.local_addr().unwrap());
    tokio::spawn(hxd_session::serve(legacy, legacy_ctx));
    tokio::spawn(hxd_ng_session::serve(ng, ng_ctx));
    (addresses.0, addresses.1, core)
}

fn news_server() -> NewsPolicy {
    NewsPolicy {
        max_depth: 3,
        notify: Some(NotifyPolicy::default()),
        markdown: MarkdownMode::Render,
        ..NewsPolicy::default()
    }
}

struct Ng {
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    next: u64,
    events: Vec<Value>,
    bearer: String,
}

impl Ng {
    async fn login(addr: SocketAddr, login: &str) -> (Self, Value) {
        Self::login_with(addr, login, "pw").await
    }

    async fn login_with(addr: SocketAddr, login: &str, password: &str) -> (Self, Value) {
        Self::login_via(addr, login, password, None).await
    }

    /// A login from `from`, as the proxy the test server believes names
    /// it in `X-Forwarded-For`.
    async fn login_from(addr: SocketAddr, login: &str, password: &str, from: &str) -> Self {
        Self::login_via(addr, login, password, Some(from)).await.0
    }

    async fn login_via(
        addr: SocketAddr,
        login: &str,
        password: &str,
        from: Option<&str>,
    ) -> (Self, Value) {
        let mut req = format!("ws://{addr}").into_client_request().unwrap();
        if let Some(from) = from {
            req.headers_mut()
                .insert("X-Forwarded-For", from.parse().unwrap());
        }
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let mut client = Self {
            ws,
            next: 1,
            events: Vec::new(),
            bearer: String::new(),
        };
        let reply = client
            .request("login", json!({ "login": login, "password": password }))
            .await;
        assert!(reply.get("ok").is_some(), "{reply}");
        let ok = reply["ok"].clone();
        client.bearer = format!(
            "Bearer {}.{}",
            ok["session"].as_str().unwrap(),
            ok["token"].as_str().unwrap()
        );
        (client, ok)
    }

    /// Come back to a detached session on a fresh socket.
    async fn resume(addr: SocketAddr, session: &str, token: &str, last_seq: u64) -> Self {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}"))
            .await
            .unwrap();
        let mut client = Self {
            ws,
            next: 1,
            events: Vec::new(),
            bearer: format!("Bearer {session}.{token}"),
        };
        client
            .ok(
                "resume",
                json!({ "session": session, "token": token, "last_seq": last_seq }),
            )
            .await;
        client
    }

    async fn frame(&mut self) -> Value {
        loop {
            let message = timeout(Duration::from_secs(5), self.ws.next())
                .await
                .expect("ng timed out")
                .expect("ng closed")
                .expect("ng socket error");
            if let Message::Text(text) = message {
                return serde_json::from_str(&text).unwrap();
            }
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.ws
            .send(Message::Text(
                json!({ "id": id, "req": method, "params": params }).to_string(),
            ))
            .await
            .unwrap();
        loop {
            let value = self.frame().await;
            if value["reply"] == id {
                return value;
            }
            if value.get("seq").is_some() {
                self.events.push(value);
            }
        }
    }

    /// The `ok` of a request that must succeed.
    async fn ok(&mut self, method: &str, params: Value) -> Value {
        let reply = self.request(method, params).await;
        assert!(reply.get("ok").is_some(), "{method}: {reply}");
        reply["ok"].clone()
    }

    /// The error code of a request that must fail.
    async fn refused(&mut self, method: &str, params: Value) -> String {
        let reply = self.request(method, params).await;
        reply["error"]["code"]
            .as_str()
            .unwrap_or_else(|| panic!("{method} was not refused: {reply}"))
            .to_string()
    }

    /// Wait for an event matching `pred`, looking first at what has
    /// already arrived. A predicate rather than a name, because a poster
    /// hears its own `news_posted` too.
    async fn event(&mut self, kind: &str, pred: impl Fn(&Value) -> bool) -> Value {
        if let Some(i) = self
            .events
            .iter()
            .position(|e| e["ev"] == kind && pred(&e["data"]))
        {
            return self.events.remove(i);
        }
        loop {
            let value = self.frame().await;
            if value["ev"] == kind && pred(&value["data"]) {
                return value;
            }
            if value.get("seq").is_some() {
                self.events.push(value);
            }
        }
    }

    /// Nothing named `kind` arrives: a ping round trip is the fence, since
    /// replies never overtake events the session was handed first.
    async fn no_event(&mut self, kind: &str) {
        self.request("ping", json!({})).await;
        assert!(
            !self.events.iter().any(|e| e["ev"] == kind),
            "unexpected {kind}: {:?}",
            self.events
        );
    }
}

/// Make a category (and the bundle above it, when there is one) and hand
/// back its id.
async fn category(admin: &mut Ng, parent: Option<u64>, name: &str) -> u64 {
    let ok = admin
        .ok(
            "news_node_create",
            json!({ "parent": parent, "kind": "category", "name": name }),
        )
        .await;
    ok["node"]["id"].as_u64().unwrap()
}

async fn post(
    client: &mut Ng,
    category: u64,
    parent: Option<u64>,
    subject: &str,
    body: &str,
) -> u64 {
    let ok = client
        .ok(
            "news_post",
            json!({ "category": category, "parent": parent, "subject": subject, "body": body }),
        )
        .await;
    ok["id"].as_u64().unwrap()
}

fn ids(list: &Value, key: &str) -> Vec<u64> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| {
            if key.is_empty() {
                v["id"].as_u64().unwrap()
            } else {
                v[key]["id"].as_u64().unwrap()
            }
        })
        .collect()
}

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
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("no HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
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
        .filter_map(|line| {
            line.split_once(':')
                .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        })
        .collect();
    HttpReply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn png(width: u32, height: u32) -> Vec<u8> {
    use image::{DynamicImage, ImageEncoder, RgbaImage};
    let mut image = RgbaImage::new(width, height);
    for (x, y, pixel) in image.enumerate_pixels_mut() {
        *pixel = image::Rgba([(x * 5 % 256) as u8, (y * 3 % 256) as u8, 0x30, 0xff]);
    }
    let image = DynamicImage::ImageRgba8(image);
    let mut bytes = Vec::new();
    image::codecs::png::PngEncoder::new(std::io::Cursor::new(&mut bytes))
        .write_image(image.as_bytes(), width, height, image.color().into())
        .unwrap();
    bytes
}

fn file_count(root: &Path) -> usize {
    std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| {
            if path.is_dir() {
                file_count(&path)
            } else {
                usize::from(path.is_file())
            }
        })
        .sum()
}

#[tokio::test]
async fn the_login_reply_says_what_this_session_may_do() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (_alice, hello) = Ng::login(ng, "alice").await;
    assert!(hello["caps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "news"));
    let news = &hello["news"];
    assert_eq!(news["post"], true);
    assert_eq!(news["attach"], false);
    assert_eq!(news["max_body"], 65_535);
    assert_eq!(news["max_subject"], 255);
    assert_eq!(news["max_depth"], 3);
    assert_eq!(news["markdown"], "render");
    assert_eq!(news["body_types"], json!(["text/plain", "text/markdown"]));
    assert_eq!(news["search"], true);
    assert_eq!(news["search_max_results"], 500);

    let (_lurker, hello) = Ng::login(ng, "lurker").await;
    assert_eq!(
        hello["news"]["post"], false,
        "a reader who may not post is told so"
    );
}

#[tokio::test]
async fn a_staged_attachment_becomes_durable_news_for_every_reader() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = news_server();
    policy.attach = Some(AttachmentPolicy {
        max_bytes: 16 * 1024,
        max_count: 2,
        max_total_bytes: 1024 * 1024,
        stage_ttl: Duration::from_secs(30 * 60),
        per_hour: 20,
        legacy_derivative: true,
    });
    let (_legacy, ng) = start_server(dir.path(), Some(policy)).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    assert_eq!(hello["news"]["attach"], true);
    assert_eq!(hello["news"]["max_attachments"], 2);
    assert_eq!(hello["news"]["max_attachment_bytes"], 16 * 1024);
    assert_eq!(
        hello["news"]["types"],
        json!(["image/jpeg", "image/png", "image/gif"])
    );

    let sent = png(20, 10);
    let staged = http(
        ng,
        "POST",
        "/news/blob",
        &[
            ("Authorization", &alice.bearer),
            ("Content-Type", "image/png"),
            ("X-Attachment-Name", "diagram.png"),
        ],
        &sent,
    )
    .await;
    assert_eq!(staged.status, 201, "{:?}", staged.json());
    assert_eq!(staged.header("access-control-allow-origin"), Some("*"));
    let blob = staged.json()["blob"].clone();
    let handle = blob["id"].as_str().unwrap().to_owned();
    assert_eq!(blob["type"], "image/png");
    assert_eq!(blob["width"], 20);
    assert_eq!(blob["height"], 10);
    assert_eq!(blob["name"], "diagram.png");

    let private = http(
        ng,
        "GET",
        &format!("/news/blob/{handle}"),
        &[("Authorization", &bob.bearer)],
        b"",
    )
    .await;
    assert_eq!(
        private.status, 404,
        "a staged handle belongs only to its uploader"
    );

    let cat = category(&mut admin, None, "General").await;
    assert_eq!(
        bob.refused(
            "news_post",
            json!({
                "category": cat,
                "subject": "Not Bob's",
                "body": "No borrowing.",
                "attach": [&handle],
            }),
        )
        .await,
        "no_such_media"
    );
    let article = alice
        .ok(
            "news_post",
            json!({
                "category": cat,
                "subject": "With a diagram",
                "body": "The durable copy.",
                "attach": [&handle],
            }),
        )
        .await["id"]
        .as_u64()
        .unwrap();

    let fetched = http(
        ng,
        "GET",
        &format!("/news/blob/{handle}"),
        &[("Authorization", &bob.bearer)],
        b"",
    )
    .await;
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.header("content-type"), Some("image/png"));
    assert_eq!(fetched.header("x-content-type-options"), Some("nosniff"));
    assert!(fetched.header("etag").is_some());
    assert!(fetched.body.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(file_count(&dir.path().join("news-blobs")) > 0);

    let article_json = bob.ok("news_article", json!({ "id": article })).await["article"].clone();
    let mut attached = blob;
    attached.as_object_mut().unwrap().remove("expires_in");
    assert_eq!(article_json["attachments"], json!([attached]));

    admin.ok("news_delete", json!({ "id": article })).await;
    let removed = http(
        ng,
        "GET",
        &format!("/news/blob/{handle}"),
        &[("Authorization", &bob.bearer)],
        b"",
    )
    .await;
    assert_eq!(removed.status, 404, "a tombstone stops attachment access");
    assert_eq!(file_count(&dir.path().join("news-blobs")), 0);
}

fn attach_policy() -> AttachmentPolicy {
    AttachmentPolicy {
        max_bytes: 16 * 1024,
        max_count: 2,
        max_total_bytes: 1024 * 1024,
        stage_ttl: Duration::from_secs(30 * 60),
        per_hour: 20,
        legacy_derivative: true,
    }
}

fn attaching(attach: AttachmentPolicy) -> NewsPolicy {
    NewsPolicy {
        attach: Some(attach),
        ..news_server()
    }
}

async fn stage(ng: SocketAddr, who: &Ng, image: &[u8], name: &str) -> HttpReply {
    http(
        ng,
        "POST",
        "/news/blob",
        &[
            ("Authorization", &who.bearer),
            ("Content-Type", "image/png"),
            ("X-Attachment-Name", name),
        ],
        image,
    )
    .await
}

/// A request whose body is promised and never sent: the status and
/// headers, which arrive only if the server answers without reading it.
async fn unsent_body(
    addr: SocketAddr,
    path: &str,
    extra: &[(&str, &str)],
    promised: usize,
) -> (u16, Vec<(String, String)>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {promised}\r\n");
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), s.read(&mut buf))
            .await
            .expect("the server waited for a body it was going to refuse")
            .unwrap();
        assert!(n > 0, "closed unanswered");
        raw.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&raw).to_string();
    let mut lines = head.lines();
    let status = lines.next().unwrap().split_whitespace().nth(1).unwrap();
    let headers = lines
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status.parse().unwrap(), headers)
}

async fn fetch_blob(ng: SocketAddr, who: &Ng, path: &str) -> HttpReply {
    http(
        ng,
        "GET",
        &format!("/news/blob/{path}"),
        &[("Authorization", &who.bearer)],
        b"",
    )
    .await
}

fn staged_id(reply: &HttpReply) -> String {
    assert_eq!(reply.status, 201, "{:?}", reply.json());
    reply.json()["blob"]["id"].as_str().unwrap().to_owned()
}

fn refusal(reply: &HttpReply) -> (u16, String) {
    let code = reply.json()["error"]["code"].as_str().unwrap().to_owned();
    (reply.status, code)
}

#[tokio::test]
async fn news_images_are_staged_and_fetched_within_their_allowances() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        dir.path(),
        Some(attaching(AttachmentPolicy {
            per_hour: 1,
            ..attach_policy()
        })),
    )
    .await;
    let (alice, _) = Ng::login(ng, "alice").await;
    let handle = staged_id(&stage(ng, &alice, &png(8, 8), "one.png").await);

    // The hour's one staging is spent, and the next is refused before its
    // body is read: it promises one it never sends.
    let (status, headers) = unsent_body(
        ng,
        "/news/blob",
        &[
            ("Authorization", &alice.bearer),
            ("Content-Type", "image/png"),
        ],
        10_000,
    )
    .await;
    assert_eq!(status, 429);
    assert!(headers.iter().any(|(k, _)| k == "retry-after"));

    // A fetch is an image fetched by a session, and draws on the
    // allowance `/media` downloads do: with no `[media]`, its default,
    // a minute's worth at once and then no more.
    let per_minute = hxd_core::MediaConfig::default().download_per_minute;
    for n in 0..per_minute {
        let got = fetch_blob(ng, &alice, &handle).await;
        assert_eq!(got.status, 200, "fetch {n}");
    }
    let refused = fetch_blob(ng, &alice, &handle).await;
    assert_eq!(refusal(&refused), (429, "rate_limited".to_owned()));
    assert!(refused.header("retry-after").is_some());
}

#[tokio::test]
async fn an_attachment_refusal_says_what_would_fix_it() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        dir.path(),
        Some(attaching(AttachmentPolicy {
            max_count: 1,
            per_hour: 4,
            ..attach_policy()
        })),
    )
    .await;
    let accounts = dir.path().join("accounts");
    // Every news bit but send-media; and every bit on a login that no one
    // person is behind.
    hxd::put_account(
        accounts.join("carol.toml"),
        account("carol", "read_news = true\npost_news = true\n"),
    )
    .unwrap();
    hxd::put_account(
        accounts.join("guest.toml"),
        "name = \"Guest\"\n[access]\nread_news = true\npost_news = true\nsend_media = true\n",
    )
    .unwrap();
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    let (carol, carol_hello) = Ng::login(ng, "carol").await;
    let (guest, guest_hello) = Ng::login_with(ng, "guest", "").await;
    assert_eq!(hello["news"]["attach"], true);
    assert_eq!(carol_hello["news"]["attach"], false);
    assert_eq!(
        guest_hello["news"]["attach"], false,
        "a shared login is nobody's to stage under, whatever its bits"
    );
    assert_eq!(
        refusal(&stage(ng, &carol, &png(20, 10), "a.png").await),
        (403, "access_denied".into())
    );
    assert_eq!(
        refusal(&stage(ng, &guest, &png(20, 10), "a.png").await),
        (403, "no_mailbox".into())
    );

    // Refused before the body is read, and before the allowance is spent.
    assert_eq!(
        refusal(&stage(ng, &alice, &vec![0; 16 * 1024 + 1], "big.png").await),
        (413, "media_too_large".into())
    );
    // The allowance: one spent on bytes that are not an image, two on
    // the pictures below, and one on the blocked re-upload. Words, and
    // enough of them to clear the pipeline's floor, so what refuses them
    // is the sniff rather than the size.
    let prose = "Not an image, only words. ".repeat(64);
    assert_eq!(
        refusal(&stage(ng, &alice, prose.as_bytes(), "a.png").await),
        (415, "unsupported_media".into())
    );
    let first = staged_id(&stage(ng, &alice, &png(20, 10), "first.png").await);
    let second = staged_id(&stage(ng, &alice, &png(30, 10), "second.png").await);

    let cat = category(&mut admin, None, "General").await;
    let post = |attach: Vec<&String>| json!({ "category": cat, "subject": "Pictures", "body": "Two.", "attach": attach });
    assert_eq!(
        alice
            .refused("news_post", post(vec![&first, &second]))
            .await,
        "attachments_full"
    );
    alice.ok("news_post", post(vec![&first])).await;

    let canonical = fetch_blob(ng, &alice, &first).await;
    assert_eq!(canonical.header("content-type"), Some("image/png"));
    let legacy = fetch_blob(ng, &alice, &format!("{first}?size=legacy")).await;
    assert_eq!(legacy.status, 200);
    assert_eq!(
        legacy.header("content-type"),
        Some("image/jpeg"),
        "an opaque image's derivative is a JPEG"
    );
    assert!(legacy.body.starts_with(&[0xff, 0xd8]));
    assert!(legacy.body.len() <= 60_000);

    // A moderator's block, in the table W8 will write, is the answer chat
    // media gives a blocked hash: refused, and not told why.
    let hash: [u8; 32] = sha2::Sha256::digest(&canonical.body).into();
    rusqlite::Connection::open(dir.path().join("server.sqlite"))
        .unwrap()
        .execute(
            "INSERT INTO media_block (hash, at, by) VALUES (?1, 0, 'moderator')",
            [hash.as_slice()],
        )
        .unwrap();
    assert_eq!(
        refusal(&stage(ng, &alice, &png(20, 10), "again.png").await),
        (400, "media_rejected".into())
    );

    let limited = stage(ng, &alice, &png(40, 10), "one-more.png").await;
    assert_eq!(refusal(&limited), (429, "rate_limited".into()));
    assert!(limited.header("retry-after").is_some());
}

#[tokio::test]
async fn a_full_archive_refuses_rather_than_evicts() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        dir.path(),
        Some(attaching(AttachmentPolicy {
            max_total_bytes: 100,
            ..attach_policy()
        })),
    )
    .await;
    let (alice, _) = Ng::login(ng, "alice").await;
    assert_eq!(
        refusal(&stage(ng, &alice, &png(20, 10), "a.png").await),
        (507, "news_full".into())
    );
    assert_eq!(file_count(&dir.path().join("news-blobs")), 0);
}

#[tokio::test]
async fn the_sweep_takes_abandoned_stages_and_files_nothing_keeps() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng, core) = start_server_core(dir.path(), Some(attaching(attach_policy()))).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (bob, _) = Ng::login(ng, "bob").await;
    let kept = staged_id(&stage(ng, &alice, &png(20, 10), "kept.png").await);
    let abandoned = staged_id(&stage(ng, &alice, &png(30, 10), "abandoned.png").await);
    let cat = category(&mut admin, None, "General").await;
    alice
        .ok(
            "news_post",
            json!({ "category": cat, "subject": "Kept", "body": "This one.", "attach": [&kept] }),
        )
        .await;

    // What a crash leaves behind: bytes no row names, where their hash
    // puts them, and a write that was never renamed into place.
    let blobs = dir.path().join("news-blobs");
    let stray = blobs.join("ab").join("ab");
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(stray.join("ab".repeat(32)), b"orphan").unwrap();
    std::fs::write(stray.join(".stage-0-0"), b"half a write").unwrap();

    // The pruner's view an hour and a half from now: past the stage TTL.
    let swept = core
        .news_expire_attachments(SystemTime::now() + Duration::from_secs(90 * 60))
        .unwrap();
    assert_eq!(swept, 2, "the orphan and the unfinished write");
    assert_eq!(
        file_count(&blobs),
        2,
        "the posted image and its derivative, and nothing of the abandoned one"
    );
    assert_eq!(fetch_blob(ng, &alice, &abandoned).await.status, 404);
    assert_eq!(fetch_blob(ng, &bob, &kept).await.status, 200);
}

#[tokio::test]
async fn an_answer_reaches_whoever_asked_and_nobody_else() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    assert_eq!(hello["news"]["subscribe"], true);
    assert_eq!(hello["news"]["auto_subscribe"], "participated");
    assert_eq!(hello["news"]["unread"], 0);
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;

    let cat = category(&mut admin, None, "General").await;
    let root = post(&mut alice, cat, None, "A question", "Does it ring?").await;
    // Asking followed the thread, with nothing to click.
    let subs = alice.ok("news_subs", json!({})).await;
    assert_eq!(
        subs["subs"],
        json!([{
            "scope": "thread", "target": root, "category": cat, "subject": "A question",
            "auto": true, "muted": false, "unread": 0, "last_seen": root,
        }])
    );

    let answer = post(&mut bob, cat, Some(root), "Re: A question", "It rings.").await;
    let notice = alice.event("news_notify", |d| d["article"] == answer).await;
    let d = &notice["data"];
    assert_eq!(d["reason"], "reply");
    assert_eq!(
        (d["scope"].clone(), d["target"].clone()),
        (json!("thread"), json!(root))
    );
    assert_eq!(
        (d["root"].clone(), d["category"].clone()),
        (json!(root), json!(cat))
    );
    assert_eq!(d["from"]["login"], "bob");
    assert_eq!(d["excerpt"], "It rings.");
    assert_eq!(d["unread"], 1);

    // Every reader hears that the category changed; only the asker hears
    // that the answer is hers, and the answerer is not news to himself.
    lurker.event("news_posted", |d| d["id"] == answer).await;
    lurker.no_event("news_notify").await;
    bob.no_event("news_notify").await;

    // A second answer is still hers, and the badge climbs.
    let again = post(&mut bob, cat, Some(root), "Re: A question", "Twice.").await;
    let notice = alice.event("news_notify", |d| d["article"] == again).await;
    assert_eq!(notice["data"]["unread"], 2);
    let (_, hello) = Ng::login(ng, "alice").await;
    assert_eq!(hello["news"]["unread"], 2, "the badge on the first frame");

    // Saying so is what clears it, and an id from the future is the
    // newest there is.
    let seen = alice
        .ok("news_seen", json!({ "thread": root, "up_to": u32::MAX }))
        .await;
    assert_eq!(seen["unread"], 0);
    assert_eq!(
        alice.ok("news_subs", json!({})).await["subs"][0]["last_seen"],
        again
    );
}

#[tokio::test]
async fn a_category_hears_new_threads_and_a_mute_says_never() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let cat = category(&mut admin, None, "General").await;

    let followed = lurker
        .ok("news_subscribe", json!({ "category": cat }))
        .await;
    assert_eq!(followed["unread"], 0);
    let root = post(&mut alice, cat, None, "Something new", "Start here.").await;
    let notice = lurker.event("news_notify", |d| d["article"] == root).await;
    assert_eq!(notice["data"]["reason"], "subscription");
    assert_eq!(notice["data"]["scope"], "category");
    assert_eq!(notice["data"]["target"], cat);

    let reply = post(&mut bob, cat, Some(root), "Re: Something new", "Here.").await;
    alice.event("news_notify", |d| d["article"] == reply).await;
    lurker.event("news_posted", |d| d["id"] == reply).await;
    lurker.no_event("news_notify").await;

    // Muted: the row stays, and nothing in the thread rings.
    alice
        .ok("news_mute", json!({ "thread": root, "muted": true }))
        .await;
    let quiet = post(&mut bob, cat, Some(root), "Re: Something new", "Hello?").await;
    alice.event("news_posted", |d| d["id"] == quiet).await;
    alice.no_event("news_notify").await;
    let subs = alice.ok("news_subs", json!({})).await;
    assert_eq!(subs["subs"][0]["muted"], true);
    assert_eq!(
        subs["subs"][0]["unread"], 2,
        "a cursor without a doorbell still counts"
    );

    // Unfollowing is idempotent, and leaves nothing to list.
    for _ in 0..2 {
        lurker
            .ok("news_unsubscribe", json!({ "category": cat }))
            .await;
    }
    assert_eq!(lurker.ok("news_subs", json!({})).await["subs"], json!([]));
}

#[tokio::test]
async fn subscribing_says_why_not() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    guests_post(dir.path());
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut guest, _) = Ng::login_with(ng, "guest", "").await;
    let (mut outsider, hello) = Ng::login(ng, "outsider").await;
    assert_eq!(hello["news"]["subscribe"], false);
    assert!(hello["news"].get("unread").is_none());
    let cat = category(&mut admin, None, "General").await;
    let root = post(&mut alice, cat, None, "Root", "body").await;
    let reply = post(&mut alice, cat, Some(root), "Re: Root", "reply").await;

    for (method, params, code) in [
        ("news_subscribe", json!({}), "bad_request"),
        (
            "news_subscribe",
            json!({ "thread": root, "category": cat }),
            "bad_request",
        ),
        (
            "news_subscribe",
            json!({ "thread": reply }),
            "no_such_article",
        ),
        ("news_subscribe", json!({ "category": 999 }), "no_such_node"),
        // The requests that make no row refuse a scope that names
        // nothing as well.
        (
            "news_unsubscribe",
            json!({ "thread": reply }),
            "no_such_article",
        ),
        (
            "news_unsubscribe",
            json!({ "category": 999 }),
            "no_such_node",
        ),
        (
            "news_mute",
            json!({ "category": 999, "muted": false }),
            "no_such_node",
        ),
        (
            "news_seen",
            json!({ "thread": reply, "up_to": reply }),
            "no_such_article",
        ),
        ("news_mute", json!({ "thread": root }), "bad_request"),
        ("news_seen", json!({ "thread": root }), "bad_request"),
        ("news_subscribe", json!({ "thread": "one" }), "bad_request"),
        (
            "news_seen",
            json!({ "timeline": true, "category": cat, "from": 0, "up_to": root }),
            "bad_request",
        ),
        (
            "news_seen",
            json!({ "timeline": true, "from": root + 1, "up_to": root }),
            "bad_request",
        ),
        (
            "news_seen",
            json!({ "timeline": true, "up_to": root }),
            "bad_request",
        ),
        (
            "news_subscribe",
            json!({ "timeline": true, "category": cat }),
            "bad_request",
        ),
        ("news_timeline", json!({ "limit": 0 }), "bad_request"),
    ] {
        assert_eq!(
            alice.refused(method, params.clone()).await,
            code,
            "{method} {params}"
        );
    }
    for (method, params) in [
        ("news_subscribe", json!({ "category": cat })),
        ("news_timeline", json!({})),
        (
            "news_seen",
            json!({ "timeline": true, "from": 0, "up_to": root }),
        ),
    ] {
        assert_eq!(
            outsider.refused(method, params).await,
            "access_denied",
            "{method}"
        );
    }
    assert_eq!(
        alice
            .ok("news_seen", json!({ "category": cat, "up_to": root }))
            .await["unread"],
        0,
        "seeing what you do not follow is nothing to refuse"
    );
    assert_eq!(
        alice.ok("news_timeline", json!({})).await,
        json!({ "threads": [], "has_more": false }),
        "a followed thread is not a followed category"
    );
    for (method, params) in [
        ("news_timeline", json!({})),
        (
            "news_seen",
            json!({ "timeline": true, "from": 0, "up_to": root }),
        ),
    ] {
        assert_eq!(
            guest.refused(method, params).await,
            "no_mailbox",
            "{method}"
        );
    }
    // Nor is leaving what you never followed, so long as it is there.
    alice
        .ok("news_unsubscribe", json!({ "category": cat }))
        .await;
    alice
        .ok("news_mute", json!({ "category": cat, "muted": false }))
        .await;

    // A server that keeps no subscriptions says so, and offers none.
    let quiet = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        quiet.path(),
        Some(NewsPolicy {
            notify: None,
            ..news_server()
        }),
    )
    .await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    assert_eq!(hello["news"]["subscribe"], false);
    assert!(hello["news"].get("auto_subscribe").is_none());
    assert_eq!(alice.refused("news_subs", json!({})).await, "not_available");
    for (method, params) in [
        ("news_timeline", json!({})),
        (
            "news_seen",
            json!({ "timeline": true, "from": 0, "up_to": 1 }),
        ),
    ] {
        assert_eq!(
            alice.refused(method, params).await,
            "not_available",
            "{method}"
        );
    }
}

/// The `unread` marks of a timeline page, by starter id.
fn marks(page: &Value) -> Vec<(u64, bool)> {
    page["threads"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["article"]["id"].as_u64().unwrap(),
                t["unread"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// A reader following two categories reads one stream of the threads
/// started in both, by an ng client and a period one alike, and saying
/// it saw a page does not mark seen an older thread the page never
/// showed. The reader's own period client hears none of it.
#[tokio::test]
async fn the_timeline_merges_what_a_reader_follows_and_sees_what_was_shown() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let quiet = category(&mut admin, None, "Quiet").await;
    let busy = category(&mut admin, None, "Busy").await;
    let elsewhere = category(&mut admin, None, "Elsewhere").await;
    for cat in [quiet, busy] {
        lurker
            .ok("news_subscribe", json!({ "category": cat }))
            .await;
    }

    let q1 = post(&mut alice, quiet, None, "Quiet news", "Rarely.").await;
    post(&mut alice, elsewhere, None, "Not followed", "Unseen.").await;
    let mut bob = Period::login(legacy, "bob").await;
    let mut busy_threads = Vec::new();
    for subject in ["One", "Two"] {
        bob.ok(
            POST_THREAD,
            vec![
                news_path(&[b"Busy"]),
                (tag::NEWSSUBJECT, subject.as_bytes().to_vec()),
                (tag::NEWSDATA, b"from 1996".to_vec()),
                id_field(tag::THREADID, 0),
            ],
        )
        .await;
        let posted = lurker
            .event("news_posted", |d| d["subject"] == subject)
            .await;
        busy_threads.push(posted["data"]["id"].as_u64().unwrap());
    }
    let [b1, b2] = busy_threads[..] else {
        unreachable!()
    };
    let replied = post(&mut alice, busy, Some(b1), "Re: One", "A reply.").await;
    let mut period = Period::login(legacy, "lurker").await;
    period.ok(LIST_DIR, vec![]).await;
    period.pushed.clear();

    let page = lurker.ok("news_timeline", json!({ "limit": 2 })).await;
    assert_eq!(marks(&page), [(b2, true), (b1, true)]);
    assert_eq!(page["has_more"], true);
    let one = &page["threads"][1];
    assert_eq!(one["article"]["category"], busy);
    assert_eq!(one["article"]["subject"], "One");
    assert_eq!(one["replies"], 1);
    assert_eq!(one["last_id"], replied);

    // Quiet's thread is older than anything on the page, so it stays
    // unread however far the page reached.
    let seen = lurker
        .ok(
            "news_seen",
            json!({ "timeline": true, "from": b1, "up_to": b2 }),
        )
        .await;
    assert_eq!(seen["unread"], 1);
    let page = lurker.ok("news_timeline", json!({ "limit": 2 })).await;
    assert_eq!(marks(&page), [(b2, false), (b1, false)]);
    let older = lurker
        .ok("news_timeline", json!({ "before": b1, "limit": 2 }))
        .await;
    assert_eq!(marks(&older), [(q1, true)]);
    assert_eq!(older["has_more"], false);

    // The run shown reached the end of the timeline.
    let seen = lurker
        .ok(
            "news_seen",
            json!({ "timeline": true, "from": 0, "up_to": b2 }),
        )
        .await;
    assert_eq!(seen["unread"], 0);
    let subs = lurker.ok("news_subs", json!({})).await;
    assert!(
        subs["subs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["unread"] == 0),
        "{subs}"
    );

    let fresh = post(&mut alice, quiet, None, "Quiet again", "Twice.").await;
    lurker.event("news_posted", |d| d["id"] == fresh).await;
    period.ok(LIST_DIR, vec![]).await;
    let heard: Vec<u32> = period.pushed.iter().map(|f| f.ty).collect();
    assert!(
        heard.is_empty(),
        "the reader's period client heard {heard:x?}"
    );
    let newer = lurker.ok("news_timeline", json!({ "after": b2 })).await;
    assert_eq!(marks(&newer), [(fresh, true)]);
}

/// The starter ids of a timeline page, newest first.
fn starters(page: &Value) -> Vec<u64> {
    marks(page).into_iter().map(|(id, _)| id).collect()
}

/// Walked down with `before` and up with `after`, the timeline is every
/// thread started in a followed category exactly once, whatever is
/// posted while it is walked: a `before` walk never sees what arrived
/// after it began, and an `after` walk reaches it.
#[tokio::test]
async fn the_timeline_pages_both_ways_without_gap_or_overlap() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let cats = [
        category(&mut admin, None, "A").await,
        category(&mut admin, None, "B").await,
        category(&mut admin, None, "C").await,
    ];
    for cat in &cats[..2] {
        lurker
            .ok("news_subscribe", json!({ "category": cat }))
            .await;
    }
    let mut followed = Vec::new();
    for i in 0..10 {
        let cat = cats[i % 3];
        let id = post(&mut alice, cat, None, &format!("Thread {i}"), "b").await;
        if cat != cats[2] {
            followed.push(id);
        }
        if i == 4 {
            post(&mut alice, cat, Some(id), "Re", "a reply is no thread").await;
        }
    }
    let mut late: Vec<u64> = Vec::new();

    let mut walked: Vec<u64> = Vec::new();
    let mut before: Option<u64> = None;
    // Bounded, so a cursor that goes nowhere fails rather than spins.
    for _ in 0..followed.len() {
        let page = lurker
            .ok("news_timeline", json!({ "before": before, "limit": 3 }))
            .await;
        let ids = starters(&page);
        walked.extend(&ids);
        if walked.len() == 3 {
            late.push(post(&mut alice, cats[0], None, "Late", "b").await);
        }
        let left = followed
            .iter()
            .filter(|id| **id < *ids.last().unwrap())
            .count();
        assert_eq!(page["has_more"], left > 0, "{page}");
        if left == 0 {
            break;
        }
        before = ids.last().copied();
    }
    let mut newest_first = followed.clone();
    newest_first.reverse();
    assert_eq!(walked, newest_first, "the post made mid-walk is above it");

    let mut climbed: Vec<u64> = Vec::new();
    let mut after = 0;
    for _ in 0..followed.len() {
        let page = lurker
            .ok("news_timeline", json!({ "after": after, "limit": 3 }))
            .await;
        let ids = starters(&page);
        assert!(ids.windows(2).all(|w| w[0] > w[1]), "{page}");
        climbed.extend(ids.iter().rev());
        if climbed.len() == 3 {
            late.push(post(&mut alice, cats[1], None, "Later", "b").await);
        }
        after = ids[0];
        let everything = followed.len() + late.len();
        assert_eq!(page["has_more"], climbed.len() < everything, "{page}");
        if climbed.len() == everything {
            break;
        }
    }
    assert_eq!(climbed, [followed.clone(), late].concat());

    // Both at once: the window between them, the nearest `after` first,
    // as an `after` page reads.
    let (low, high) = (followed[1], followed[6]);
    let f = &followed;
    for (limit, ids, more) in [
        (2, vec![f[3], f[2]], true),
        (10, vec![f[5], f[4], f[3], f[2]], false),
    ] {
        let page = lurker
            .ok(
                "news_timeline",
                json!({ "before": high, "after": low, "limit": limit }),
            )
            .await;
        assert_eq!(starters(&page), ids, "limit {limit}");
        assert_eq!(page["has_more"], more, "limit {limit}");
    }
}

/// A page is 50 threads unless asked otherwise, and never more than
/// `max_page`, however many are asked for.
#[tokio::test]
async fn a_timeline_page_is_as_long_as_asked_within_max_page() {
    let dir = tempfile::tempdir().unwrap();
    let policy = NewsPolicy {
        max_page: 60,
        ..news_server()
    };
    let (_legacy, ng) = start_server(dir.path(), Some(policy)).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let cat = category(&mut admin, None, "General").await;
    lurker
        .ok("news_subscribe", json!({ "category": cat }))
        .await;
    for i in 0..61 {
        post(&mut alice, cat, None, &format!("Thread {i}"), "b").await;
    }
    for (limit, len) in [(None, 50), (Some(10), 10), (Some(100), 60)] {
        let page = lurker.ok("news_timeline", json!({ "limit": limit })).await;
        assert_eq!(starters(&page).len(), len, "limit {limit:?}");
        assert_eq!(page["has_more"], true, "limit {limit:?}");
    }
}

/// The timeline is the categories this account follows and has not
/// muted, and nothing else it or anyone holds a row for. A tombstoned
/// starter is listed while a reply lives and is never unread, a thread
/// with nothing live is not, the reader's own thread is listed and not
/// unread, a blocked author's is listed, a feed's item is listed, and a
/// category deleted between pages is gone from the next.
#[tokio::test]
async fn the_timeline_lists_only_what_the_reader_follows() {
    let dir = tempfile::tempdir().unwrap();
    let kept = Arc::new(std::sync::Mutex::new(None));
    let keep = kept.clone();
    let (_legacy, ng, core) = start_server_wrapped(
        dir.path(),
        Some(news_server()),
        LegacyNews::default(),
        move |store| {
            *keep.lock().unwrap() = Some(store.clone());
            store as Arc<dyn NewsStore>
        },
    )
    .await;
    let store = kept.lock().unwrap().take().unwrap();
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let (mut boss, _) = Ng::login(ng, "boss").await;
    let [followed, gone, muted, threads_only, bobs] = [
        category(&mut admin, None, "Followed").await,
        category(&mut admin, None, "Gone").await,
        category(&mut admin, None, "Muted").await,
        category(&mut admin, None, "Threads").await,
        category(&mut admin, None, "Bob's").await,
    ];
    let feed = core
        .news_feeds_open(&[hxd_core::news::FeedSpec {
            name: "mobius".into(),
            url: "https://example.com/mobius.atom".into(),
            category: vec!["Releases".into()],
            keep: 100,
            first_import: 100,
            author: None,
            replies: false,
        }])
        .unwrap()
        .remove(0);
    for cat in [followed, gone, muted, feed.category] {
        alice.ok("news_subscribe", json!({ "category": cat })).await;
    }
    alice
        .ok("news_mute", json!({ "category": muted, "muted": true }))
        .await;
    bob.ok("news_subscribe", json!({ "category": bobs })).await;
    let followed_thread = post(&mut bob, threads_only, None, "Thread", "b").await;
    alice
        .ok("news_subscribe", json!({ "thread": followed_thread }))
        .await;
    // Blocked in the store, as the inbox's `block` would: this server
    // keeps no inbox to ask it with.
    hxd_core::relationships::RelationshipStore::set_blocked(
        &*store,
        &Mailbox::login("alice"),
        &Mailbox::login("boss"),
        true,
        SystemTime::now(),
    )
    .unwrap();

    let g1 = post(&mut bob, gone, None, "Gone soon", "b").await;
    post(&mut bob, muted, None, "Muted", "b").await;
    post(&mut bob, bobs, None, "Bob's own follow", "b").await;
    let tomb = post(&mut bob, followed, None, "Deleted", "b").await;
    post(
        &mut alice,
        followed,
        Some(tomb),
        "Re: Deleted",
        "still here",
    )
    .await;
    bob.ok("news_delete", json!({ "id": tomb })).await;
    let empty = post(&mut bob, followed, None, "Nothing left", "b").await;
    bob.ok("news_delete", json!({ "id": empty })).await;
    let own = post(&mut alice, followed, None, "Mine", "b").await;
    let control = post(&mut bob, followed, None, "Not blocked", "b").await;
    alice
        .event("news_notify", |d| d["article"] == control)
        .await;
    let blocked = post(&mut boss, followed, None, "Blocked", "b").await;
    alice.event("news_posted", |d| d["id"] == blocked).await;
    alice.events.clear();
    alice.no_event("news_notify").await;
    core.news_feed_import(
        &feed,
        vec![hxd_core::news::FeedItem {
            key: [1; 32],
            subject: "Mobius 1.0".into(),
            author: Some("Jeff".into()),
            at: SystemTime::now(),
            body: "Release notes.".into(),
            markdown: false,
        }],
    )
    .unwrap();

    let page = alice.ok("news_timeline", json!({ "limit": 3 })).await;
    let release = &page["threads"][0]["article"];
    assert_eq!(release["from"]["feed"], "mobius", "{page}");
    let release = release["id"].as_u64().unwrap();
    assert_eq!(
        marks(&page),
        [(release, true), (blocked, true), (control, true)]
    );
    assert_eq!(page["has_more"], true);
    let rest = json!({ "before": control, "limit": 3 });
    let before = alice.ok("news_timeline", rest.clone()).await;
    assert_eq!(marks(&before), [(own, false), (tomb, false), (g1, true)]);
    assert_eq!(before["threads"][1]["article"]["deleted"], true);
    assert_eq!(before["threads"][1]["replies"], 1);

    admin.ok("news_node_delete", json!({ "id": gone })).await;
    let after = alice.ok("news_timeline", rest).await;
    assert_eq!(marks(&after), [(own, false), (tomb, false)]);
    assert_eq!(after["has_more"], false);
    let marked = [&page, &after]
        .iter()
        .flat_map(|p| marks(p))
        .filter(|(_, unread)| *unread)
        .count() as u64;
    assert_eq!(marked, followed_unread(&mut alice).await.0);
}

/// The unread of each category row this account follows and has not
/// muted, summed: the timeline's own badge.
async fn followed_unread(reader: &mut Ng) -> (u64, Value) {
    let subs = reader.ok("news_subs", json!({})).await;
    let sum = subs["subs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["scope"] == "category" && s["muted"] == false)
        .map(|s| s["unread"].as_u64().unwrap())
        .sum();
    (sum, subs)
}

/// Seeing the timeline answers what is left of its badge, moves no muted
/// row, and said twice changes nothing the second time.
#[tokio::test]
async fn seeing_the_timeline_moves_what_was_shown_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let everything = json!({ "timeline": true, "from": 0, "up_to": u32::MAX });
    assert_eq!(
        lurker.ok("news_seen", everything.clone()).await,
        json!({ "unread": 0 }),
        "nothing followed"
    );
    let [one, two, muted] = [
        category(&mut admin, None, "One").await,
        category(&mut admin, None, "Two").await,
        category(&mut admin, None, "Muted").await,
    ];
    for cat in [one, two, muted] {
        lurker
            .ok("news_subscribe", json!({ "category": cat }))
            .await;
    }
    lurker
        .ok("news_mute", json!({ "category": muted, "muted": true }))
        .await;
    let other = category(&mut admin, None, "Other").await;
    let thread = post(&mut bob, other, None, "Followed alone", "b").await;
    lurker
        .ok("news_subscribe", json!({ "thread": thread }))
        .await;
    post(&mut bob, other, Some(thread), "Re", "unread, but not here").await;
    let f1 = post(&mut bob, one, None, "One, first", "b").await;
    post(&mut bob, muted, None, "Muted", "b").await;
    let f2 = post(&mut bob, two, None, "Two", "b").await;
    let f3 = post(&mut bob, one, None, "One, second", "b").await;
    let (_, before) = followed_unread(&mut lurker).await;

    // Shown: f3 and f2. One's cursor stays below f1, which was not.
    let shown = json!({ "timeline": true, "from": f2, "up_to": f3 });
    let seen = lurker.ok("news_seen", shown.clone()).await;
    assert_eq!(seen["unread"], 2);
    let (left, after) = followed_unread(&mut lurker).await;
    assert_eq!(seen["unread"], left, "{after}");
    let (_, hello) = Ng::login(ng, "lurker").await;
    assert_eq!(
        hello["news"]["unread"], 3,
        "the login badge counts the thread too"
    );
    let muted_row = |subs: &Value| {
        subs["subs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["target"] == muted)
            .unwrap()
            .clone()
    };
    assert_eq!(muted_row(&after), muted_row(&before));
    assert_eq!(muted_row(&after)["unread"], 1);
    let page = lurker.ok("news_timeline", json!({})).await;
    assert_eq!(marks(&page), [(f3, true), (f2, false), (f1, true)]);

    assert_eq!(lurker.ok("news_seen", shown).await, seen);
    assert_eq!(followed_unread(&mut lurker).await.1, after);

    assert_eq!(lurker.ok("news_seen", everything).await["unread"], 0);
    assert_eq!(
        muted_row(&followed_unread(&mut lurker).await.1)["unread"],
        1
    );
}

/// The timeline and its seen form each cost 4, a search's price, since
/// each reads every followed category: either one spends a bucket of 4.
#[tokio::test]
async fn the_timeline_is_priced_by_what_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let limits = RequestLimits {
        requests: 4,
        requests_per: Duration::from_secs(3600),
        ..RequestLimits::default()
    };
    let (_, ng, _) = start_server_limited(
        dir.path(),
        Some(news_server()),
        LegacyNews::default(),
        |store| store as Arc<dyn NewsStore>,
        limits,
    )
    .await;
    for (method, params) in [
        ("news_timeline", json!({})),
        (
            "news_seen",
            json!({ "timeline": true, "from": 0, "up_to": 0 }),
        ),
    ] {
        let (mut lurker, _) = Ng::login(ng, "lurker").await;
        lurker.ok(method, params).await;
        let refused = lurker.request("ping", json!({})).await;
        assert_eq!(
            refused["error"]["code"], "rate_limited",
            "{method}: {refused}"
        );
        // A bucket of 4 an hour earns a token back each 900 seconds.
        let wait = refused["error"]["retry_after"].as_u64().unwrap();
        assert!((899..=900).contains(&wait), "{method}: {refused}");
    }
}

#[tokio::test]
async fn a_markdown_article_is_kept_as_written_and_read_as_text() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let cat = category(&mut admin, None, "General").await;
    let sizes = post(&mut bob, cat, None, "Sizes", "The numbers.").await;
    let other = post(&mut bob, cat, None, "Other", "More numbers.").await;
    let quoted = post(&mut bob, cat, None, "Quoted", "Only ever in code.").await;

    let body = format!(
        "# Settled\n\nIn [the sizes thread](news:{sizes}) and **#{other}**, \
         not `#{quoted}`:\n\n```\n#{quoted}\n```\n"
    );
    let summary = alice
        .ok(
            "news_post",
            json!({ "category": cat, "parent": sizes, "subject": "Re: Sizes",
                    "body": body, "mime": "text/markdown" }),
        )
        .await["id"]
        .as_u64()
        .unwrap();

    let article = alice.ok("news_article", json!({ "id": summary })).await["article"].clone();
    assert_eq!(article["mime"], "text/markdown");
    assert_eq!(article["body"], body, "kept exactly as typed");
    assert_eq!(
        ids(&article["refs"], ""),
        [sizes, other],
        "a news: link and the shorthand, and nothing quoted as code"
    );

    // What the replied-to author is told is text, not syntax.
    let notice = bob.event("news_notify", |d| d["article"] == summary).await;
    let excerpt = notice["data"]["excerpt"].as_str().unwrap().to_string();
    assert!(
        excerpt.starts_with(&format!(
            "Settled In the sizes thread (news #{sizes}) and #{other}"
        )),
        "{excerpt}"
    );
    assert!(!excerpt.contains("**"), "{excerpt}");

    // And what search reads is the downgrade: found by its words, and
    // snipped without its asterisks.
    let found = alice
        .ok("news_search", json!({ "q": "settled", "order": "recent" }))
        .await;
    assert_eq!(ids(&found["hits"], ""), [summary]);
    let snippet = found["hits"][0]["snippet"].as_str().unwrap();
    assert!(
        !snippet.contains("**") && !snippet.contains("# "),
        "{snippet}"
    );

    // A reference definition cited over and over repeats its destination
    // each time, so this downgrade runs past what a body may be. Search
    // still reads all of it; cutting it to size is the legacy edge's job.
    let url = format!("https://hl.example/{}", "a".repeat(1_000));
    let long = format!("{} farthest\n\n[r]: {url}\n", "[r] ".repeat(100));
    assert!(long.len() < 65_535 && 100 * url.len() > 65_535);
    let expanded = alice
        .ok(
            "news_post",
            json!({ "category": cat, "subject": "Long", "body": long, "mime": "text/markdown" }),
        )
        .await["id"]
        .as_u64()
        .unwrap();
    let found = alice
        .ok("news_search", json!({ "q": "farthest", "order": "recent" }))
        .await;
    assert_eq!(ids(&found["hits"], ""), [expanded]);

    // A body nested past what a parse can afford is refused before it is
    // parsed, however small it is.
    let deep = format!("{}a\n{}", "- ".repeat(1_000), "\n".repeat(1_000));
    assert_eq!(
        alice
            .refused(
                "news_post",
                json!({ "category": cat, "subject": "Deep", "body": deep, "mime": "text/markdown" }),
            )
            .await,
        "bad_request"
    );

    // A server that takes plain text only says so up front and refuses
    // the rest.
    let plain = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        plain.path(),
        Some(NewsPolicy {
            markdown: MarkdownMode::Off,
            ..news_server()
        }),
    )
    .await;
    let (mut admin, hello) = Ng::login(ng, "admin").await;
    assert_eq!(hello["news"]["markdown"], "off");
    assert_eq!(hello["news"]["body_types"], json!(["text/plain"]));
    let cat = category(&mut admin, None, "General").await;
    assert_eq!(
        admin
            .refused(
                "news_post",
                json!({ "category": cat, "subject": "s", "body": "**x**", "mime": "text/markdown" }),
            )
            .await,
        "bad_body_type"
    );
}

#[tokio::test]
async fn a_server_without_news_answers_no_news() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), None).await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    assert!(!hello["caps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "news"));
    assert!(hello.get("news").is_none());
    assert_eq!(alice.refused("news_tree", json!({})).await, "no_news");
    assert_eq!(
        alice.refused("news_post", json!({ "garbage": true })).await,
        "no_news",
        "about the server, before anything about the request"
    );
}

#[tokio::test]
async fn a_thread_comes_back_in_the_order_it_reads() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;

    let bundle = admin
        .ok(
            "news_node_create",
            json!({ "kind": "bundle", "name": "Projects" }),
        )
        .await["node"]["id"]
        .as_u64()
        .unwrap();
    let cat = category(&mut admin, Some(bundle), "hxd-ng").await;

    let root = post(&mut alice, cat, None, "Phase 4 is open", "News, finally.").await;
    let first = post(
        &mut bob,
        cat,
        Some(root),
        "Re: Phase 4 is open",
        "About time.",
    )
    .await;
    let second = post(
        &mut alice,
        cat,
        Some(root),
        "Re: Phase 4 is open",
        "Attachments?",
    )
    .await;
    let late = post(
        &mut alice,
        cat,
        Some(first),
        "Re: Re: Phase 4 is open",
        "Ha.",
    )
    .await;

    let thread = alice.ok("news_thread", json!({ "root": root })).await;
    assert_eq!(ids(&thread["articles"], ""), [root, first, late, second]);
    assert_eq!(thread["has_more"], false);
    let starter = &thread["articles"][0];
    assert_eq!(starter["parent"], Value::Null);
    assert_eq!(starter["root"], root);
    assert_eq!(starter["depth"], 0);
    assert_eq!(starter["category"], cat);
    assert_eq!(starter["from"]["nick"], "alice");
    assert_eq!(starter["from"]["login"], "alice");
    assert!(
        starter["from"].get("fingerprint").is_none(),
        "no identity, no key"
    );
    assert_eq!(starter["subject"], "Phase 4 is open");
    assert_eq!(starter["body"], "News, finally.");
    assert_eq!(starter["mime"], "text/plain");
    assert_eq!(starter["deleted"], false);
    assert_eq!(starter["attachments"], json!([]));
    assert!(starter["at"].as_u64().unwrap() > 1_700_000_000);
    assert_eq!(thread["articles"][2]["depth"], 2);
    assert_eq!(thread["articles"][2]["parent"], first);

    let listing = bob.ok("news_threads", json!({ "category": cat })).await;
    let head = &listing["threads"][0];
    assert_eq!(head["article"]["id"], root);
    assert_eq!(
        head["article"]["body"], "News, finally.",
        "the starter comes whole"
    );
    assert_eq!(head["replies"], 3);
    assert_eq!(head["last_id"], late);

    let tree = bob.ok("news_tree", json!({ "depth": 2 })).await;
    assert_eq!(tree["nodes"][0]["name"], "Projects");
    assert_eq!(tree["nodes"][0]["kind"], "bundle");
    assert_eq!(tree["nodes"][0]["count"], 1);
    let inner = &tree["nodes"][0]["children"][0];
    assert_eq!(inner["name"], "hxd-ng");
    assert_eq!(inner["count"], 4);
    assert!(
        inner.get("children").is_none(),
        "a category holds articles, not nodes"
    );

    let one = bob.ok("news_article", json!({ "id": late })).await;
    assert_eq!(one["article"]["body"], "Ha.");
    assert_eq!(
        bob.refused("news_article", json!({ "id": 99_999 })).await,
        "no_such_article"
    );
    assert_eq!(
        bob.refused("news_thread", json!({ "root": first })).await,
        "no_such_article",
        "a reply is not a thread"
    );
}

#[tokio::test]
async fn pages_move_both_ways() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let cat = category(&mut admin, None, "General").await;
    let mut threads = Vec::new();
    for n in 1..=5 {
        threads.push(post(&mut admin, cat, None, &format!("thread {n}"), "body").await);
    }
    let [t1, t2, t3, t4, t5] = threads[..] else {
        unreachable!()
    };

    let newest = admin
        .ok("news_threads", json!({ "category": cat, "limit": 2 }))
        .await;
    assert_eq!(ids(&newest["threads"], "article"), [t5, t4]);
    assert_eq!(newest["has_more"], true);
    let older = admin
        .ok(
            "news_threads",
            json!({ "category": cat, "before": t4, "limit": 2 }),
        )
        .await;
    assert_eq!(ids(&older["threads"], "article"), [t3, t2]);
    let newer = admin
        .ok(
            "news_threads",
            json!({ "category": cat, "after": t1, "limit": 2 }),
        )
        .await;
    assert_eq!(ids(&newer["threads"], "article"), [t3, t2]);
    assert_eq!(newer["has_more"], true);

    let r1 = post(&mut admin, cat, Some(t1), "re", "1").await;
    let r2 = post(&mut admin, cat, Some(r1), "re", "2").await;
    let r3 = post(&mut admin, cat, Some(t1), "re", "3").await;
    let r4 = post(&mut admin, cat, Some(r3), "re", "4").await;
    let page = admin
        .ok("news_thread", json!({ "root": t1, "limit": 2 }))
        .await;
    assert_eq!(ids(&page["articles"], ""), [t1, r1]);
    assert_eq!(page["has_more"], true);
    let snapshot = page["snapshot"].as_u64().unwrap();
    assert_eq!(snapshot, r4);
    let late = post(&mut admin, cat, Some(r1), "re", "late").await;
    assert_eq!(
        admin
            .refused("news_thread", json!({ "root": t1, "after": r1 }))
            .await,
        "bad_request"
    );
    let rest = admin
        .ok(
            "news_thread",
            json!({ "root": t1, "after": r1, "snapshot": snapshot, "limit": 10 }),
        )
        .await;
    assert_eq!(ids(&rest["articles"], ""), [r2, r3, r4]);
    assert_eq!(rest["has_more"], false);
    assert_eq!(rest["snapshot"], snapshot);
    let fresh = admin
        .ok("news_thread", json!({ "root": t1, "limit": 10 }))
        .await;
    assert_eq!(ids(&fresh["articles"], ""), [t1, r1, r2, late, r3, r4]);
}

#[tokio::test]
async fn readers_hear_that_the_news_changed_and_nobody_else_does() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut lurker, _) = Ng::login(ng, "lurker").await;
    let (mut outsider, _) = Ng::login(ng, "outsider").await;
    // A 1.5 client in the same room, on a server with no 1.2 view: the
    // period wire has no push for threaded news, so nothing here reaches
    // it.
    let mut classic = Classic::login(legacy, "classic").await;

    let cat = category(&mut admin, None, "General").await;
    let node = lurker.event("news_node", |d| d["node"]["id"] == cat).await;
    assert_eq!(node["data"]["node"]["kind"], "category");

    let root = post(&mut admin, cat, None, "Hello", "first").await;
    let heard = lurker.event("news_posted", |d| d["id"] == root).await;
    assert_eq!(
        heard["data"],
        json!({
            "id": root,
            "category": cat,
            "root": root,
            "parent": null,
            "subject": "Hello",
            "from": { "nick": "admin" },
            "at": heard["data"]["at"],
            "attachments": 0,
        })
    );
    assert!(heard["seq"].as_u64().is_some());
    admin.event("news_posted", |d| d["id"] == root).await;

    admin.ok("news_delete", json!({ "id": root })).await;
    lurker
        .event("news_deleted", |d| d["id"] == root && d["category"] == cat)
        .await;

    outsider.no_event("news_posted").await;
    outsider.no_event("news_node").await;
    assert_eq!(
        outsider.refused("news_tree", json!({})).await,
        "access_denied"
    );
    assert_eq!(
        outsider
            .refused("news_threads", json!({ "category": cat }))
            .await,
        "access_denied"
    );

    // The echo is the fence: the classic client's writer sends in order,
    // so anything the news had made it send is already passed over.
    classic.chat(b"still here").await;
    // The agreement and access bits that follow a login, and the user
    // list: nothing else.
    let about_the_room = [0x006d, 0x0162, 0x012d, 0x012e];
    assert!(
        classic.passed.iter().all(|ty| about_the_room.contains(ty)),
        "the legacy wire heard something besides the room: {:#x?}",
        classic.passed
    );
}

#[tokio::test]
async fn a_detached_reader_hears_the_news_on_resume_with_no_gap() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    // The classic client is the fence: it sees the reader arrive, and
    // then go away.
    let mut classic = Classic::login(legacy, "classic").await;
    let (lurker, hello) = Ng::login(ng, "lurker").await;
    let session = hello["session"].as_str().unwrap().to_string();
    let token = hello["token"].as_str().unwrap().to_string();
    let last_seq = hello["seq"].as_u64().unwrap();
    classic.recv(0x012d).await;

    // An account with a password detaches rather than leaving, so the
    // news goes on into its outbox while nobody is reading it. Only once
    // the server has noticed, though: until then an event is handed to
    // the dead socket, and a resume rightly calls that a gap.
    drop(lurker);
    classic.recv(0x012d).await;
    let cat = category(&mut admin, None, "General").await;
    let root = post(&mut admin, cat, None, "While you were out", "hello").await;

    let mut lurker = Ng::resume(ng, &session, &token, last_seq).await;
    let node = lurker.event("news_node", |d| d["node"]["id"] == cat).await;
    let posted = lurker.event("news_posted", |d| d["id"] == root).await;
    lurker.request("ping", json!({})).await;
    // Everything replayed, the news and whatever else there was, is one
    // unbroken run of seqs from where the reader left off.
    let mut seqs: Vec<u64> = [&node, &posted]
        .into_iter()
        .chain(&lurker.events)
        .map(|e| e["seq"].as_u64().unwrap())
        .collect();
    seqs.sort_unstable();
    let run: Vec<u64> = (last_seq + 1..).take(seqs.len()).collect();
    assert_eq!(seqs, run);
}

#[tokio::test]
async fn a_reference_resolves_once_and_reports_its_target_now() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let cat = category(&mut admin, None, "General").await;
    let elsewhere = category(&mut admin, None, "Elsewhere").await;

    let cited = post(&mut alice, elsewhere, None, "Attachment sizes", "Numbers.").await;
    let citing = post(
        &mut bob,
        cat,
        None,
        "Sizes",
        &format!("Settled in #{cited}, and #99999 names nothing."),
    )
    .await;

    let article = bob.ok("news_article", json!({ "id": citing })).await["article"].clone();
    assert_eq!(
        article["refs"],
        json!([{
            "id": cited,
            "subject": "Attachment sizes",
            "from": "alice",
            "at": article["refs"][0]["at"],
            "deleted": false,
        }])
    );
    assert_eq!(
        article["body"],
        format!("Settled in #{cited}, and #99999 names nothing."),
        "the body is stored exactly as typed"
    );
    let target = bob.ok("news_article", json!({ "id": cited })).await;
    assert_eq!(target["article"]["referenced_by"], 1);
    let back = bob.ok("news_refs", json!({ "id": cited })).await;
    assert_eq!(ids(&back["referenced_by"], ""), [citing]);

    alice.ok("news_delete", json!({ "id": cited })).await;
    let article = bob.ok("news_article", json!({ "id": citing })).await["article"].clone();
    assert_eq!(article["refs"][0]["id"], cited);
    assert_eq!(
        article["refs"][0]["deleted"], true,
        "the link says its target is gone"
    );
    assert!(article["refs"][0].get("subject").is_none());
}

#[tokio::test]
async fn deleting_leaves_a_tombstone_and_asks_whose_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let cat = category(&mut admin, None, "General").await;
    let root = post(&mut alice, cat, None, "Mine", "alice wrote this").await;
    let reply = post(&mut bob, cat, Some(root), "Re: Mine", "bob answered").await;

    assert_eq!(
        bob.refused("news_delete", json!({ "id": root })).await,
        "access_denied"
    );
    alice.ok("news_delete", json!({ "id": root })).await;
    assert_eq!(
        alice.refused("news_delete", json!({ "id": root })).await,
        "no_such_article"
    );

    let thread = bob.ok("news_thread", json!({ "root": root })).await;
    assert_eq!(
        ids(&thread["articles"], ""),
        [root, reply],
        "the reply stays put"
    );
    let stone = &thread["articles"][0];
    assert_eq!(stone["deleted"], true);
    assert_eq!(stone["subject"], "");
    assert_eq!(stone["body"], "");
    assert_eq!(stone["from"], json!({ "nick": "" }));
    assert_eq!(thread["articles"][1]["body"], "bob answered");

    // A moderator's bit reaches anyone's.
    admin.ok("news_delete", json!({ "id": reply })).await;
    let listing = bob.ok("news_threads", json!({ "category": cat })).await;
    assert!(
        listing["threads"].as_array().unwrap().is_empty(),
        "a thread of nothing but tombstones is not listed"
    );
}

#[tokio::test]
async fn the_tree_keeps_the_legacy_wires_rules() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;

    let bundle = admin
        .ok(
            "news_node_create",
            json!({ "kind": "bundle", "name": "Bundle" }),
        )
        .await["node"]["id"]
        .as_u64()
        .unwrap();
    let cat = category(&mut admin, Some(bundle), "Inside").await;
    let other = category(&mut admin, None, "Other").await;

    assert_eq!(
        admin
            .refused(
                "news_node_create",
                json!({ "kind": "category", "name": "Other" })
            )
            .await,
        "name_taken"
    );
    assert_eq!(
        admin
            .refused(
                "news_node_create",
                json!({ "parent": cat, "kind": "category", "name": "Nested" })
            )
            .await,
        "not_a_category"
    );
    assert_eq!(
        admin
            .refused(
                "news_post",
                json!({ "category": bundle, "subject": "s", "body": "b" })
            )
            .await,
        "not_a_category"
    );
    assert_eq!(
        admin
            .refused(
                "news_post",
                json!({ "category": 99_999, "subject": "s", "body": "b" })
            )
            .await,
        "no_such_node"
    );

    let root = post(&mut alice, cat, None, "Deep", "0").await;
    let mut parent = root;
    for n in 1..=3 {
        parent = post(&mut alice, cat, Some(parent), "Re", &n.to_string()).await;
    }
    assert_eq!(
        alice
            .refused(
                "news_post",
                json!({ "category": cat, "parent": parent, "subject": "Re", "body": "4" })
            )
            .await,
        "too_deep"
    );
    assert_eq!(
        alice
            .refused(
                "news_post",
                json!({ "category": other, "parent": root, "subject": "Re", "body": "x" })
            )
            .await,
        "wrong_category"
    );

    assert_eq!(
        alice
            .refused(
                "news_node_create",
                json!({ "kind": "category", "name": "Mine" })
            )
            .await,
        "access_denied"
    );
    admin
        .ok(
            "news_node_rename",
            json!({ "id": other, "name": "Renamed" }),
        )
        .await;
    assert_eq!(
        admin
            .refused(
                "news_node_rename",
                json!({ "id": bundle, "name": "Renamed" })
            )
            .await,
        "name_taken",
        "unique among siblings"
    );
    // One level down is a different address, so the same name is free.
    admin
        .ok("news_node_rename", json!({ "id": cat, "name": "Renamed" }))
        .await;

    assert_eq!(
        admin
            .refused("news_node_delete", json!({ "id": bundle }))
            .await,
        "not_empty"
    );
    let gone = admin.ok("news_node_delete", json!({ "id": cat })).await;
    assert_eq!(gone["articles"], 4);
    admin.ok("news_node_delete", json!({ "id": bundle })).await;
}

#[tokio::test]
async fn malformed_requests_are_answered_not_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let cat = category(&mut admin, None, "General").await;

    let cases = [
        (
            "news_post",
            json!({ "category": cat, "body": "no subject" }),
            "bad_request",
        ),
        (
            "news_post",
            json!({ "category": cat, "subject": " ", "body": "x" }),
            "bad_request",
        ),
        (
            "news_post",
            json!({ "category": cat, "subject": "s", "body": "x", "mime": "text/html" }),
            "bad_request",
        ),
        (
            "news_post",
            json!({ "category": cat, "subject": "s", "body": "x", "attach": ["abc"] }),
            "no_such_media",
        ),
        (
            "news_post",
            json!({ "category": cat, "subject": "s".repeat(256), "body": "x" }),
            "bad_request",
        ),
        (
            "news_post",
            json!({ "category": cat, "subject": "s", "body": "x".repeat(65_536) }),
            "bad_request",
        ),
        ("news_tree", json!({ "depth": 5 }), "bad_request"),
        (
            "news_threads",
            json!({ "category": cat, "limit": 0 }),
            "bad_request",
        ),
        (
            "news_threads",
            json!({ "category": cat, "order": "recent" }),
            "bad_request",
        ),
        (
            "news_node_create",
            json!({ "kind": "folder", "name": "x" }),
            "bad_request",
        ),
        (
            "news_node_create",
            json!({ "kind": "category", "name": "a\nb" }),
            "bad_request",
        ),
        ("news_whatever", json!({}), "unknown_method"),
    ];
    for (method, params, code) in cases {
        assert_eq!(
            admin.refused(method, params.clone()).await,
            code,
            "{method} {params}"
        );
    }
}

/// The text a mark covers, sliced the way a JSON client slices: in UTF-16
/// code units, which is what the wire promises the offsets are.
fn marked(hit: &Value) -> Vec<String> {
    let units: Vec<u16> = hit["snippet"].as_str().unwrap().encode_utf16().collect();
    hit["marks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let (a, b) = (
                m[0].as_u64().unwrap() as usize,
                m[1].as_u64().unwrap() as usize,
            );
            String::from_utf16(&units[a..b]).unwrap()
        })
        .collect()
}

#[tokio::test]
async fn a_search_finds_what_was_posted_and_says_where() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let bundle = admin
        .ok(
            "news_node_create",
            json!({ "kind": "bundle", "name": "Projects" }),
        )
        .await["node"]["id"]
        .as_u64()
        .unwrap();
    let inside = category(&mut admin, Some(bundle), "hxd-ng").await;
    let outside = category(&mut admin, None, "Elsewhere").await;

    let sizes = post(
        &mut alice,
        inside,
        None,
        "Attachment sizes",
        "Ünïcødé 🎈 first: the derivative is a u16.",
    )
    .await;
    let reply = post(
        &mut bob,
        inside,
        Some(sizes),
        "Re: Attachment sizes",
        "A derivative of a derivative.",
    )
    .await;
    let away = post(&mut bob, outside, None, "Derivative works", "Licensing.").await;

    let page = bob.ok("news_search", json!({ "q": "derivative" })).await;
    assert_eq!(page["total"], 3);
    assert_eq!(page["capped"], false);
    assert_eq!(
        ids(&page["hits"], "").first(),
        Some(&away),
        "a match in the subject outranks one in the body"
    );
    let hit = page["hits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == sizes)
        .unwrap()
        .clone();
    assert_eq!(hit["root"], sizes);
    assert_eq!(hit["category"], inside);
    assert_eq!(hit["subject"], "Attachment sizes");
    assert_eq!(hit["from"], "alice");
    assert!(hit["at"].as_u64().is_some());
    assert_eq!(
        marked(&hit),
        ["derivative"],
        "marks are UTF-16 offsets, past the accents and the balloon"
    );
    let the_reply = page["hits"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == reply)
        .unwrap()
        .clone();
    assert_eq!(the_reply["root"], sizes, "a hit says which thread to open");

    let scoped = bob
        .ok(
            "news_search",
            json!({ "q": "derivative", "category": bundle }),
        )
        .await;
    let mut in_bundle = ids(&scoped["hits"], "");
    in_bundle.sort_unstable();
    assert_eq!(
        in_bundle,
        [sizes, reply],
        "a bundle is every category under it"
    );
    let by = bob
        .ok("news_search", json!({ "q": "", "from": "alice" }))
        .await;
    assert_eq!(ids(&by["hits"], ""), [sizes]);
    let recent = bob
        .ok(
            "news_search",
            json!({ "q": "derivative", "order": "recent", "limit": 2 }),
        )
        .await;
    assert_eq!(ids(&recent["hits"], ""), [away, reply]);
    let next = bob
        .ok(
            "news_search",
            json!({ "q": "derivative", "order": "recent", "limit": 2, "offset": 2 }),
        )
        .await;
    assert_eq!(ids(&next["hits"], ""), [sizes]);

    // Nothing anyone types is an error.
    for q in ["\"", "(OR", "-", "subject:", "NEAR/3 *", "💥"] {
        bob.ok("news_search", json!({ "q": q })).await;
    }

    alice.ok("news_delete", json!({ "id": sizes })).await;
    let after = bob.ok("news_search", json!({ "q": "u16" })).await;
    assert_eq!(
        after["total"], 0,
        "a deleted article cannot be found by its words"
    );
}

#[tokio::test]
async fn search_is_rationed_and_can_be_off() {
    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        dir.path(),
        Some(NewsPolicy {
            search_per_minute: 2,
            ..news_server()
        }),
    )
    .await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    alice.ok("news_search", json!({ "q": "x" })).await;
    alice.ok("news_search", json!({ "q": "x" })).await;
    assert_eq!(
        alice.refused("news_search", json!({ "q": "x" })).await,
        "rate_limited"
    );
    assert_eq!(
        alice
            .refused("news_search", json!({ "q": "x", "order": "sideways" }))
            .await,
        "bad_request"
    );
    assert_eq!(
        alice
            .refused("news_search", json!({ "q": "x", "limit": 0 }))
            .await,
        "bad_request"
    );
    assert_eq!(alice.refused("news_search", json!({})).await, "bad_request");
    // A date past what the clock can hold is answered, and the session
    // is still there to ask again.
    for field in ["before", "after"] {
        let mut params = json!({ "q": "x" });
        params[field] = json!(u64::MAX);
        assert_eq!(
            alice.refused("news_search", params).await,
            "bad_request",
            "{field}"
        );
    }
    alice.request("ping", json!({})).await;

    let dir = tempfile::tempdir().unwrap();
    let (_legacy, ng) = start_server(
        dir.path(),
        Some(NewsPolicy {
            search: false,
            ..news_server()
        }),
    )
    .await;
    let (mut alice, hello) = Ng::login(ng, "alice").await;
    assert_eq!(hello["news"]["search"], false);
    assert_eq!(
        alice.refused("news_search", json!({ "q": "x" })).await,
        "not_available"
    );
}

/// Just enough of a 1.5 client to be in the room.
struct Classic {
    stream: TcpStream,
    trans: u32,
    /// The type of every frame `recv` passed over on its way to the one
    /// it was waiting for, so a test can say what else arrived.
    passed: Vec<u32>,
}

impl Classic {
    async fn login(addr: SocketAddr, nick: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.unwrap();
        let mut magic = [0; 8];
        stream.read_exact(&mut magic).await.unwrap();
        let chunks = vec![
            (tag::NAME, nick.as_bytes().to_vec()),
            (tag::ICON, 128u16.to_be_bytes().to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ];
        stream
            .write_all(&pack_frame(0x6b, 1, 0, &chunks))
            .await
            .unwrap();
        let mut client = Self {
            stream,
            trans: 1,
            passed: Vec::new(),
        };
        let reply = client.recv(0x0001_0000).await;
        assert_eq!(reply.flag, 0);
        client
    }

    async fn recv(&mut self, ty: u32) -> Frame {
        for _ in 0..64 {
            let frame = timeout(Duration::from_secs(5), read_frame(&mut self.stream))
                .await
                .expect("legacy timed out")
                .expect("legacy closed");
            if frame.ty == ty {
                return frame;
            }
            self.passed.push(frame.ty);
        }
        panic!("legacy frame {ty:#x} did not arrive");
    }

    async fn chat(&mut self, text: &[u8]) {
        self.trans += 1;
        self.stream
            .write_all(&pack_frame(
                0x69,
                self.trans,
                0,
                &[(tag::BODY, text.to_vec())],
            ))
            .await
            .unwrap();
        let echo = self.recv(0x6a).await;
        assert!(echo.chunks().any(|c| c.tag == tag::BODY));
    }
}

// --- The legacy binding (docs/news.md §12) --------------------------------

/// A 1.5 client logged into an account, speaking the news transactions
/// the way GtkHx does.
struct Period {
    stream: TcpStream,
    trans: u32,
    /// Server-initiated frames that arrived while a reply was awaited.
    pushed: Vec<Frame>,
    /// Flat-news entries [`Self::entry`] read.
    seen: Vec<String>,
}

impl Period {
    async fn login(addr: SocketAddr, login: &str) -> Self {
        Self::login_as(addr, login, false).await
    }

    /// [`Self::login`], negotiating UTF-8 (capability bit 1) when `utf8`.
    async fn login_as(addr: SocketAddr, login: &str, utf8: bool) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(b"TRTPHOTL\x00\x01\x00\x02").await.unwrap();
        let mut magic = [0; 8];
        stream.read_exact(&mut magic).await.unwrap();
        let obfuscate = |s: &str| s.bytes().map(|b| !b).collect::<Vec<u8>>();
        // Every account here has the password `pw` but the guest, which
        // is a guest by having none.
        let password = if login == "guest" { "" } else { "pw" };
        let mut chunks = vec![
            (tag::LOGIN, obfuscate(login)),
            (tag::PASSWORD, obfuscate(password)),
            (tag::NAME, login.as_bytes().to_vec()),
            (tag::ICON, 128u16.to_be_bytes().to_vec()),
            (tag::VERSION, 150u16.to_be_bytes().to_vec()),
        ];
        if utf8 {
            chunks.push((
                tag::CAPABILITIES,
                Caps::empty().with(cap::TEXT_ENCODING).to_wire(),
            ));
        }
        stream
            .write_all(&pack_frame(0x6b, 1, 0, &chunks))
            .await
            .unwrap();
        let mut client = Self {
            stream,
            trans: 1,
            pushed: Vec::new(),
            seen: Vec::new(),
        };
        let reply = client.reply(1).await;
        assert_eq!(reply.flag, 0, "{login} logs in");
        client
    }

    async fn read(&mut self) -> Frame {
        timeout(Duration::from_secs(5), read_frame(&mut self.stream))
            .await
            .expect("legacy timed out")
            .expect("legacy closed")
    }

    async fn reply(&mut self, trans: u32) -> Frame {
        loop {
            let frame = self.read().await;
            if frame.ty == 0x0001_0000 && frame.trans == trans {
                return frame;
            }
            self.pushed.push(frame);
        }
    }

    async fn request(&mut self, ty: u32, chunks: Vec<(u16, Vec<u8>)>) -> Frame {
        self.trans += 1;
        self.stream
            .write_all(&pack_frame(ty, self.trans, 0, &chunks))
            .await
            .unwrap();
        self.reply(self.trans).await
    }

    async fn ok(&mut self, ty: u32, chunks: Vec<(u16, Vec<u8>)>) -> Frame {
        let reply = self.request(ty, chunks).await;
        assert_eq!(
            reply.flag,
            0,
            "{ty:#x} was refused: {:?}",
            String::from_utf8_lossy(&field(&reply, tag::TASK_ERROR))
        );
        reply
    }

    async fn refused(&mut self, ty: u32, chunks: Vec<(u16, Vec<u8>)>) -> String {
        let reply = self.request(ty, chunks).await;
        assert_eq!(reply.flag, 1, "{ty:#x} was not refused");
        String::from_utf8(field(&reply, tag::TASK_ERROR)).unwrap()
    }

    /// The next server push of type `ty`, looking first at what arrived
    /// while replies were awaited.
    async fn pushed(&mut self, ty: u32) -> Frame {
        if let Some(i) = self.pushed.iter().position(|f| f.ty == ty) {
            return self.pushed.remove(i);
        }
        loop {
            let frame = self.read().await;
            if frame.ty == ty {
                return frame;
            }
            self.pushed.push(frame);
        }
    }

    /// The flat-news push carrying article `id`'s entry. Every push read
    /// on the way is kept in `seen`, so a test can say what else arrived.
    async fn entry(&mut self, id: u64) -> String {
        loop {
            let entry = news_text(&self.pushed(NEWSFILE_PUSH).await);
            self.seen.push(entry.clone());
            if entry.contains(&format!("]  #{id}\r")) {
                return entry;
            }
        }
    }
}

/// A `NEWSPATH`: the file area's encoding of a list of names.
fn news_path(names: &[&[u8]]) -> (u16, Vec<u8>) {
    let mut v = (names.len() as u16).to_be_bytes().to_vec();
    for name in names {
        v.extend_from_slice(&[0, 0, name.len() as u8]);
        v.extend_from_slice(name);
    }
    (tag::NEWSPATH, v)
}

fn field(frame: &Frame, t: u16) -> Vec<u8> {
    frame
        .chunks()
        .find(|c| c.tag == t)
        .map(|c| c.data.to_vec())
        .unwrap_or_default()
}

fn u32_field(frame: &Frame, t: u16) -> u32 {
    u32::from_be_bytes(field(frame, t).try_into().expect("a u32 field"))
}

fn id_field(t: u16, id: u64) -> (u16, Vec<u8>) {
    (t, (id as u32).to_be_bytes().to_vec())
}

/// A reply's chunks as the whole message hxproto's parsers walk.
fn repacked(frame: &Frame) -> Vec<u8> {
    let chunks: Vec<(u16, Vec<u8>)> = frame.chunks().map(|c| (c.tag, c.data.to_vec())).collect();
    pack_frame(frame.ty, frame.trans, frame.flag, &chunks)
}

fn dir_names(frame: &Frame) -> Vec<(bool, Vec<u8>)> {
    let bytes = repacked(frame);
    hxproto::parse::parse_dirlist(&bytes, bytes.len())
        .entries
        .into_iter()
        .map(|e| (e.kind == hxproto::parse::NewsDirKind::Folder, e.name))
        .collect()
}

fn catlist(frame: &Frame) -> Vec<hxproto::parse::CatPost> {
    let bytes = repacked(frame);
    hxproto::parse::parse_catlist(&bytes, bytes.len())
        .expect("a CATLIST a client parses")
        .posts
}

const LIST_DIR: u32 = 0x172;
const LIST_CATEGORY: u32 = 0x173;
const NEWS_DELETE: u32 = 0x17c;
const MKDIR: u32 = 0x17d;
const MKCATEGORY: u32 = 0x17e;
const GET_THREAD: u32 = 0x190;
const POST_THREAD: u32 = 0x19a;
const DELETE_THREAD: u32 = 0x19b;
const NEWSFILE_GET: u32 = 0x65;
const NEWSFILE_POST: u32 = 0x67;
const NEWSFILE_PUSH: u32 = 0x66;

#[tokio::test]
async fn a_period_client_reads_the_tree_an_ng_client_built() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let projects = admin
        .ok(
            "news_node_create",
            json!({ "kind": "bundle", "name": "Projects" }),
        )
        .await["node"]["id"]
        .as_u64()
        .unwrap();
    category(&mut admin, Some(projects), "hxd-ng").await;
    let general = category(&mut admin, None, "General").await;
    let source = "**Bold** words\n\nand a caf\u{e9}";
    let article = alice
        .ok(
            "news_post",
            json!({ "category": general, "subject": "Caf\u{e9} news", "body": source,
                    "mime": "text/markdown" }),
        )
        .await["id"]
        .as_u64()
        .unwrap();
    let reply = post(
        &mut alice,
        general,
        Some(article),
        "Re: news",
        "Plain reply.",
    )
    .await;
    let nick = alice.ok("news_article", json!({ "id": article })).await["article"]["from"]["nick"]
        .as_str()
        .unwrap()
        .to_string();

    let mut period = Period::login(legacy, "lurker").await;
    let top = period.ok(LIST_DIR, vec![]).await;
    assert_eq!(
        dir_names(&top),
        [(false, b"General".to_vec()), (true, b"Projects".to_vec())],
        "the root, by name, a bundle as a folder"
    );
    let inside = period.ok(LIST_DIR, vec![news_path(&[b"Projects"])]).await;
    assert_eq!(dir_names(&inside), [(false, b"hxd-ng".to_vec())]);
    assert_eq!(
        period
            .refused(LIST_DIR, vec![news_path(&[b"Nowhere"])])
            .await,
        "No such news bundle or category."
    );

    let listing = period
        .ok(LIST_CATEGORY, vec![news_path(&[b"General"])])
        .await;
    let posts = catlist(&listing);
    assert_eq!(posts.len(), 2);
    let (first, second) = (&posts[0], &posts[1]);
    assert_eq!((first.postid, first.parentid), (article as u32, 0));
    assert_eq!(
        (second.postid, second.parentid),
        (reply as u32, article as u32)
    );
    assert_eq!(first.subject, b"Caf\x8e news", "Mac Roman on this wire");
    assert_eq!(first.sender, nick.as_bytes());
    let parts: Vec<&[u8]> = first.parts.iter().map(|p| p.mime_type.as_slice()).collect();
    assert_eq!(parts, [&b"text/plain"[..], b"text/markdown"]);
    assert_eq!(second.parts.len(), 1, "a plain body is one part");

    let plain = period
        .ok(
            GET_THREAD,
            vec![
                news_path(&[b"General"]),
                id_field(tag::THREADID, article),
                (tag::NEWSTYPE, b"text/plain".to_vec()),
            ],
        )
        .await;
    let text = field(&plain, tag::NEWSDATA);
    assert!(!text.windows(2).any(|w| w == b"**"), "{text:?}");
    assert!(text.windows(4).any(|w| w == b"caf\x8e"), "{text:?}");
    assert!(!text.contains(&b'\n'), "CR line endings: {text:?}");
    assert_eq!(field(&plain, tag::NEWSTYPE), b"text/plain");
    assert_eq!(
        first.parts[0].size as usize,
        text.len(),
        "the listing's size"
    );
    assert_eq!(field(&plain, tag::NEWSSUBJECT), b"Caf\x8e news");
    assert_eq!(u32_field(&plain, tag::PARENTTHREADID), 0);

    let marked = period
        .ok(
            GET_THREAD,
            vec![
                news_path(&[b"General"]),
                id_field(tag::THREADID, article),
                (tag::NEWSTYPE, b"text/markdown".to_vec()),
            ],
        )
        .await;
    let source = field(&marked, tag::NEWSDATA);
    assert_eq!(source, b"**Bold** words\r\rand a caf\x8e");
    assert_eq!(first.parts[1].size as usize, source.len());
    let answer = period
        .ok(
            GET_THREAD,
            vec![
                news_path(&[b"General"]),
                id_field(tag::THREADID, reply),
                (tag::NEWSTYPE, b"text/plain".to_vec()),
            ],
        )
        .await;
    assert_eq!(field(&answer, tag::NEWSDATA), b"Plain reply.");
    assert_eq!(u32_field(&answer, tag::PARENTTHREADID), article as u32);

    // An article is found where it is, and only there.
    assert_eq!(
        period
            .refused(
                GET_THREAD,
                vec![
                    news_path(&[b"Projects", b"hxd-ng"]),
                    id_field(tag::THREADID, article),
                ],
            )
            .await,
        "No such article."
    );
    assert_eq!(
        period
            .refused(LIST_CATEGORY, vec![news_path(&[b"Projects"])])
            .await,
        "That is not a news category."
    );

    // A deletion keeps its place in the listing, with nothing in it.
    alice.ok("news_delete", json!({ "id": article })).await;
    let posts = catlist(
        &period
            .ok(LIST_CATEGORY, vec![news_path(&[b"General"])])
            .await,
    );
    assert_eq!(posts[0].postid, article as u32);
    assert_eq!((posts[0].subject.len(), posts[0].sender.len()), (0, 0));
    assert_eq!(posts[0].parts.len(), 1);
    assert_eq!(posts[0].parts[0].size, 0);
    assert_eq!(
        posts[1].parentid, article as u32,
        "its reply stays under it"
    );
}

#[tokio::test]
async fn a_period_post_is_a_threaded_article_on_ng() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let general = category(&mut admin, None, "General").await;
    let question = post(&mut alice, general, None, "Question", "Anyone?").await;

    let mut bob = Period::login(legacy, "bob").await;
    bob.ok(
        POST_THREAD,
        vec![
            news_path(&[b"General"]),
            (tag::NEWSFLAGS, 0u32.to_be_bytes().to_vec()),
            (tag::NEWSTYPE, b"text/plain".to_vec()),
            (tag::NEWSSUBJECT, b"Re: Caf\x8e".to_vec()),
            (
                tag::NEWSDATA,
                format!("see #{question}\rsecond line").into_bytes(),
            ),
            id_field(tag::THREADID, question),
        ],
    )
    .await;

    let posted = alice
        .event("news_posted", |d| d["parent"] == question)
        .await;
    let id = posted["data"]["id"].as_u64().unwrap();
    assert_eq!(posted["data"]["subject"], "Re: Caf\u{e9}");
    let article = alice.ok("news_article", json!({ "id": id })).await["article"].clone();
    assert_eq!(article["body"], format!("see #{question}\nsecond line"));
    assert_eq!(
        ids(&article["refs"], ""),
        [question],
        "the shorthand typed in a 1996 client is a link on ng"
    );
    // And the person asked hears that it is theirs.
    alice.event("news_notify", |d| d["article"] == id).await;

    // A starter, from `THREADID` 0, and no subject is not a refusal.
    bob.ok(
        POST_THREAD,
        vec![
            news_path(&[b"General"]),
            (tag::NEWSSUBJECT, Vec::new()),
            (tag::NEWSDATA, b"A thought of my own\rwith more".to_vec()),
            id_field(tag::THREADID, 0),
        ],
    )
    .await;
    let started = alice
        .event("news_posted", |d| {
            d["parent"].is_null() && d["id"] != question
        })
        .await;
    assert_eq!(started["data"]["subject"], "A thought of my own");

    let mut lurker = Period::login(legacy, "lurker").await;
    assert_eq!(
        lurker
            .refused(
                POST_THREAD,
                vec![
                    news_path(&[b"General"]),
                    (tag::NEWSSUBJECT, b"s".to_vec()),
                    (tag::NEWSDATA, b"b".to_vec()),
                ],
            )
            .await,
        "You are not allowed to do that."
    );
    assert_eq!(
        bob.refused(
            POST_THREAD,
            vec![
                news_path(&[b"General"]),
                (tag::NEWSSUBJECT, b"s".to_vec()),
                (tag::NEWSDATA, b"b".to_vec()),
                id_field(tag::THREADID, 99_999),
            ],
        )
        .await,
        "No such article."
    );
}

#[tokio::test]
async fn a_period_subject_or_name_is_cut_to_fit_not_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    category(&mut admin, None, "General").await;
    let mut mac = Period::login(legacy, "admin").await;
    let mut utf8 = Period::login_as(legacy, "admin", true).await;

    // A full pstring of accents is 255 characters in Mac Roman and twice
    // that in UTF-8; the most kana a UTF-8 client can send runs past
    // 255 bytes at the 86th. Each is cut at a character, not refused.
    let accented = "\u{e9}".repeat(127);
    let kana = "\u{3042}".repeat(85);
    let posting = |subject: Vec<u8>| {
        vec![
            news_path(&[b"General"]),
            (tag::NEWSSUBJECT, subject),
            (tag::NEWSDATA, b"body".to_vec()),
        ]
    };
    mac.ok(POST_THREAD, posting(vec![0x8e; 255])).await;
    let posted = alice
        .event("news_posted", |d| {
            d["subject"]
                .as_str()
                .is_some_and(|s| s.starts_with('\u{e9}'))
        })
        .await;
    assert_eq!(posted["data"]["subject"], accented.as_str());
    utf8.ok(POST_THREAD, posting("\u{3042}".repeat(100).into_bytes()))
        .await;
    let posted = alice
        .event("news_posted", |d| {
            d["subject"]
                .as_str()
                .is_some_and(|s| s.starts_with('\u{3042}'))
        })
        .await;
    assert_eq!(posted["data"]["subject"], kana.as_str());

    mac.ok(MKCATEGORY, vec![(tag::CATEGORY, vec![0x8e; 255])])
        .await;
    utf8.ok(
        MKDIR,
        vec![(tag::FILE_NAME, "\u{3042}".repeat(100).into_bytes())],
    )
    .await;
    let tree = alice.ok("news_tree", json!({})).await;
    let names: Vec<&str> = tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&accented.as_str()), "{names:?}");
    assert!(names.contains(&kana.as_str()), "{names:?}");

    // A markdown post with no subject takes one from what it reads as.
    mac.ok(
        POST_THREAD,
        vec![
            news_path(&[b"General"]),
            (tag::NEWSTYPE, b"text/markdown".to_vec()),
            (tag::NEWSSUBJECT, Vec::new()),
            (tag::NEWSDATA, b"# Release **notes**\r\rThe body.".to_vec()),
        ],
    )
    .await;
    alice
        .event("news_posted", |d| d["subject"] == "Release notes")
        .await;
}

/// A thread delete that cannot be done whole is not done at all: a
/// reply by a protected author refuses the request before the parent or
/// any other reply has gone (§8's ladder on the legacy wire).
#[tokio::test]
async fn a_thread_with_a_protected_reply_is_refused_whole() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut boss, _) = Ng::login(ng, "boss").await;
    let (mut ng_admin, _) = Ng::login(ng, "admin").await;
    let general = category(&mut ng_admin, None, "General").await;
    let root = post(&mut alice, general, None, "Thread", "start").await;
    let first = post(&mut alice, general, Some(root), "r", "first").await;
    let protected = post(&mut boss, general, Some(root), "r", "the boss").await;
    let last = post(&mut alice, general, Some(root), "r", "last").await;

    let mut admin = Period::login(legacy, "admin").await;
    assert_eq!(
        admin
            .refused(
                DELETE_THREAD,
                vec![
                    news_path(&[b"General"]),
                    id_field(tag::THREADID, root),
                    (tag::DELETEREPLIES, 1u32.to_be_bytes().to_vec()),
                ],
            )
            .await,
        "That author's articles are protected."
    );
    for id in [root, first, protected, last] {
        assert_eq!(
            alice.ok("news_article", json!({ "id": id })).await["article"]["deleted"],
            false,
            "{id} is untouched"
        );
    }
}

#[tokio::test]
async fn a_period_client_keeps_house() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng) = start_server(dir.path(), Some(news_server())).await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let mut admin = Period::login(legacy, "admin").await;

    admin
        .ok(
            MKDIR,
            vec![news_path(&[]), (tag::FILE_NAME, b"Projects".to_vec())],
        )
        .await;
    admin
        .ok(
            MKCATEGORY,
            vec![
                news_path(&[b"Projects"]),
                (tag::CATEGORY, b"hxd-ng".to_vec()),
            ],
        )
        .await;
    admin
        .ok(MKCATEGORY, vec![(tag::CATEGORY, b"General".to_vec())])
        .await;
    let tree = alice.ok("news_tree", json!({ "depth": 2 })).await;
    let names: Vec<&str> = tree["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["General", "Projects"]);
    assert_eq!(tree["nodes"][1]["children"][0]["name"], "hxd-ng");
    assert_eq!(
        admin
            .refused(
                MKCATEGORY,
                vec![news_path(&[b"General"]), (tag::CATEGORY, b"Inner".to_vec())],
            )
            .await,
        "A category holds only articles."
    );
    assert_eq!(
        admin
            .refused(MKDIR, vec![(tag::FILE_NAME, b"General".to_vec())])
            .await,
        "That name is already in use there."
    );

    let general = tree["nodes"][0]["id"].as_u64().unwrap();
    let root = post(&mut alice, general, None, "Thread", "start").await;
    let first = post(&mut alice, general, Some(root), "r", "first").await;
    let deep = post(&mut alice, general, Some(first), "r", "deep").await;
    let beside = post(&mut alice, general, Some(root), "r", "beside").await;
    let other = post(&mut alice, general, None, "Other", "alone").await;

    // Replies are anyone's, so asking for them takes the bit, and a
    // request that cannot be done whole is not done at all.
    let mut bob = Period::login(legacy, "bob").await;
    let delete = |id: u64, replies: u32| {
        vec![
            news_path(&[b"General"]),
            id_field(tag::THREADID, id),
            (tag::DELETEREPLIES, replies.to_be_bytes().to_vec()),
        ]
    };
    assert_eq!(
        bob.refused(DELETE_THREAD, delete(first, 1)).await,
        "You are not allowed to do that."
    );
    assert_eq!(
        alice.ok("news_article", json!({ "id": deep })).await["article"]["deleted"],
        false
    );
    admin.ok(DELETE_THREAD, delete(first, 1)).await;
    for (id, gone) in [(root, false), (first, true), (deep, true), (beside, false)] {
        assert_eq!(
            alice.ok("news_article", json!({ "id": id })).await["article"]["deleted"],
            gone,
            "{id}"
        );
    }
    // An author deletes their own over this wire as over any other.
    let mut alice_period = Period::login(legacy, "alice").await;
    alice_period.ok(DELETE_THREAD, delete(other, 0)).await;
    assert_eq!(
        alice_period.refused(DELETE_THREAD, delete(other, 0)).await,
        "No such article."
    );
    // A tombstone is not deleted twice, but what still hangs under it is
    // cleared in one request.
    alice_period.ok(DELETE_THREAD, delete(root, 0)).await;
    assert_eq!(
        admin.refused(DELETE_THREAD, delete(root, 0)).await,
        "No such article."
    );
    admin.ok(DELETE_THREAD, delete(root, 1)).await;
    assert_eq!(
        alice.ok("news_article", json!({ "id": beside })).await["article"]["deleted"],
        true
    );

    assert_eq!(
        admin
            .refused(NEWS_DELETE, vec![news_path(&[b"Projects"])])
            .await,
        "That bundle is not empty."
    );
    admin
        .ok(NEWS_DELETE, vec![news_path(&[b"Projects", b"hxd-ng"])])
        .await;
    admin.ok(NEWS_DELETE, vec![news_path(&[b"Projects"])]).await;
    assert_eq!(
        bob.refused(NEWS_DELETE, vec![news_path(&[b"General"])])
            .await,
        "You are not allowed to do that."
    );
    let tree = alice.ok("news_tree", json!({})).await;
    assert_eq!(tree["nodes"].as_array().unwrap().len(), 1);
}

fn flat_general() -> LegacyNews {
    LegacyNews {
        flat: Some(FlatNews {
            category: vec!["General".into()],
            articles: 100,
            reply: FlatReply::NewestThread,
            masthead: None,
            pushes: Default::default(),
        }),
        ..LegacyNews::default()
    }
}

fn news_text(frame: &Frame) -> String {
    hxproto::text::to_utf8(&field(frame, tag::NEWS))
}

#[tokio::test]
async fn a_1_2_client_reads_one_category_and_posts_into_it() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, _) = start_server_with(dir.path(), Some(news_server()), flat_general()).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let general = category(&mut admin, None, "General").await;
    let elsewhere = category(&mut admin, None, "Elsewhere").await;
    let welcome = alice
        .ok(
            "news_post",
            json!({ "category": general, "subject": "Welcome", "body": "**Hello** world",
                    "mime": "text/markdown" }),
        )
        .await["id"]
        .as_u64()
        .unwrap();

    let mut bob = Period::login(legacy, "bob").await;
    let doc = news_text(&bob.ok(NEWSFILE_GET, vec![]).await);
    assert!(doc.starts_with("News from \"General\""), "{doc}");
    assert!(
        doc.contains(&format!("]  #{welcome}\rSubject: Welcome\r\rHello world\r")),
        "{doc}"
    );
    assert!(
        !doc.contains("**"),
        "the downgrade, never the source: {doc}"
    );

    // A header block sets the subject and the parent, and is not body.
    bob.ok(
        NEWSFILE_POST,
        vec![(
            tag::BODY,
            format!("Subject: Thanks\rRe: #{welcome}\r\rGlad to be here.").into_bytes(),
        )],
    )
    .await;
    let thanks = alice
        .event("news_posted", |d| d["subject"] == "Thanks")
        .await["data"]
        .clone();
    assert_eq!(thanks["parent"], welcome);
    let thanks_id = thanks["id"].as_u64().unwrap();
    let body =
        alice.ok("news_article", json!({ "id": thanks_id })).await["article"]["body"].clone();
    assert_eq!(body, "Glad to be here.");
    // The poster hears it too, as mhxd pushes it, rendered as the
    // document renders it.
    let entry = bob.entry(thanks_id).await;
    assert!(entry.starts_with("From bob - bob\r["), "{entry}");
    assert!(
        entry.contains(&format!(
            "#{thanks_id}\rSubject: Thanks\rRe: #{welcome}\r\rGlad to be here.\r"
        )),
        "{entry}"
    );

    // No headers: a subject from the first line, and a reply to the
    // newest thread's root — depth 1, never deeper.
    bob.ok(
        NEWSFILE_POST,
        vec![(tag::BODY, b"Just chatting\rmore".to_vec())],
    )
    .await;
    let chat = alice
        .event("news_posted", |d| d["subject"] == "Just chatting")
        .await;
    assert_eq!(chat["data"]["parent"], welcome);
    // A `Re:` naming nothing falls back, and keeps its line as prose.
    bob.ok(
        NEWSFILE_POST,
        vec![(tag::BODY, b"Re: #99999\rlost".to_vec())],
    )
    .await;
    let lost = alice.event("news_posted", |d| d["subject"] == "lost").await;
    assert_eq!(lost["data"]["parent"], welcome);
    let lost_id = lost["data"]["id"].as_u64().unwrap();
    assert_eq!(
        alice.ok("news_article", json!({ "id": lost_id })).await["article"]["body"],
        "Re: #99999\nlost"
    );

    // A post from the phone grows the 1996 pane; one elsewhere does not.
    // Pushes of bob's own posts may still be arriving, so each wait reads
    // past what it is not waiting for; and since one session's events are
    // delivered in order, a later flat post is the fence that says the
    // one elsewhere was passed over.
    let news = post(&mut alice, general, None, "From the phone", "Hello, pane.").await;
    let entry = bob.entry(news).await;
    assert!(
        entry.contains("Subject: From the phone\r\rHello, pane.\r"),
        "{entry}"
    );
    post(&mut alice, elsewhere, None, "Not flat", "Not here.").await;
    let fence = post(&mut alice, general, None, "Fence", "After it.").await;
    bob.entry(fence).await;
    assert!(
        !bob.seen.iter().any(|e| e.contains("Not here.")),
        "{:?}",
        bob.seen
    );

    // Newest first.
    let doc = news_text(&bob.ok(NEWSFILE_GET, vec![]).await);
    let at = |id: u64| doc.find(&format!("]  #{id}\r")).unwrap();
    assert!(at(news) < at(lost_id) && at(lost_id) < at(thanks_id) && at(thanks_id) < at(welcome));
    assert!(!doc.contains("Not here."));
}

#[tokio::test]
async fn a_1_2_subject_past_the_limit_is_cut_not_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, _) = start_server_with(dir.path(), Some(news_server()), flat_general()).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    category(&mut admin, None, "General").await;

    // Three hundred accents are 600 bytes of UTF-8 and the domain keeps
    // 255: the subject is cut at a character, and the post goes in.
    let mut bob = Period::login(legacy, "bob").await;
    let mut body = b"Subject: ".to_vec();
    body.extend([0x8e; 300]);
    body.extend(b"\r\rAll accents.");
    bob.ok(NEWSFILE_POST, vec![(tag::BODY, body)]).await;
    let posted = alice
        .event("news_posted", |d| {
            d["subject"]
                .as_str()
                .is_some_and(|s| s.starts_with('\u{e9}'))
        })
        .await;
    assert_eq!(posted["data"]["subject"], "\u{e9}".repeat(127).as_str());
    let id = posted["data"]["id"].as_u64().unwrap();
    assert_eq!(
        alice.ok("news_article", json!({ "id": id })).await["article"]["body"],
        "All accents."
    );
}

#[tokio::test]
async fn a_1_2_client_is_told_what_this_server_has() {
    // Threaded news and no flat view: a document saying so, not an error.
    let dir = tempfile::tempdir().unwrap();
    let (legacy, _) = start_server(dir.path(), Some(news_server())).await;
    let mut bob = Period::login(legacy, "bob").await;
    let doc = news_text(&bob.ok(NEWSFILE_GET, vec![]).await);
    assert!(doc.contains("threaded"), "{doc}");
    assert!(bob
        .refused(NEWSFILE_POST, vec![(tag::BODY, b"hello".to_vec())])
        .await
        .contains("threaded"));
    let mut outsider = Period::login(legacy, "outsider").await;
    assert_eq!(
        outsider.refused(NEWSFILE_GET, vec![]).await,
        "You are not allowed to do that."
    );

    // A flat category that does not exist yet reads the same way.
    let missing = tempfile::tempdir().unwrap();
    let (legacy, _, _) =
        start_server_with(missing.path(), Some(news_server()), flat_general()).await;
    let mut bob = Period::login(legacy, "bob").await;
    assert!(news_text(&bob.ok(NEWSFILE_GET, vec![]).await).contains("threaded"));

    // No news at all is the error.
    let none = tempfile::tempdir().unwrap();
    let (legacy, _) = start_server(none.path(), None).await;
    let mut bob = Period::login(legacy, "bob").await;
    for ty in [NEWSFILE_GET, LIST_DIR] {
        assert_eq!(
            bob.refused(ty, vec![]).await,
            "News is not available on this server."
        );
    }
}

/// The SQLite store, counting the reads a flat push makes — the category
/// walk and the article — so a test can say how many a post costs.
struct CountingNews {
    inner: Arc<SqliteStore>,
    reads: AtomicUsize,
}

impl NewsStore for CountingNews {
    fn nodes(&self, parent: Option<NodeId>) -> Result<Vec<Node>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.nodes(parent)
    }

    fn node(&self, id: NodeId) -> Result<Option<Node>, StoreError> {
        self.inner.node(id)
    }

    fn create_node(&self, n: &NewNode, max_depth: u16) -> Result<Node, NewsError> {
        self.inner.create_node(n, max_depth)
    }

    fn rename_node(&self, id: NodeId, name: &str) -> Result<Node, NewsError> {
        self.inner.rename_node(id, name)
    }

    fn delete_node(&self, id: NodeId) -> Result<u64, NewsError> {
        self.inner.delete_node(id)
    }

    fn post(&self, p: &NewPost, max_depth: u16, max_refs: usize) -> Result<Posted, NewsError> {
        self.inner.post(p, max_depth, max_refs)
    }

    fn article(&self, id: ArticleId) -> Result<Option<Article>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.article(id)
    }

    fn find_signed(
        &self,
        signer: &[u8; 32],
        id: &[u8; 16],
    ) -> Result<Option<(ArticleId, [u8; 32])>, StoreError> {
        self.inner.find_signed(signer, id)
    }

    fn threads(&self, q: &ThreadQuery) -> Result<ThreadPage, NewsError> {
        self.inner.threads(q)
    }

    fn thread(
        &self,
        root: ArticleId,
        after: Option<ArticleId>,
        snapshot: Option<ArticleId>,
        limit: usize,
    ) -> Result<ArticlePage, NewsError> {
        self.inner.thread(root, after, snapshot, limit)
    }

    fn tombstone(
        &self,
        id: ArticleId,
        by: &str,
        at: SystemTime,
    ) -> Result<Option<Article>, StoreError> {
        self.inner.tombstone(id, by, at)
    }

    fn articles_by(&self, who: &Mailbox, since: SystemTime) -> Result<Vec<ArticleId>, StoreError> {
        self.inner.articles_by(who, since)
    }

    fn refs_to(&self, id: ArticleId, limit: usize) -> Result<Vec<Reference>, StoreError> {
        self.inner.refs_to(id, limit)
    }

    fn usage(&self) -> Result<NewsUsage, StoreError> {
        self.inner.usage()
    }

    fn written_by(&self, who: &Writer) -> Result<u64, StoreError> {
        self.inner.written_by(who)
    }

    fn prune(&self, max_age: Duration, now: SystemTime) -> Result<u64, StoreError> {
        self.inner.prune(max_age, now)
    }

    fn search(&self, q: &SearchQuery) -> Result<SearchPage, StoreError> {
        self.inner.search(q)
    }

    fn reindex(&self) -> Result<u64, StoreError> {
        self.inner.reindex()
    }

    fn listing(&self, category: NodeId, limit: usize) -> Result<Vec<Listed>, NewsError> {
        self.inner.listing(category, limit)
    }

    fn recent(&self, category: NodeId, limit: usize) -> Result<Vec<Article>, NewsError> {
        self.inner.recent(category, limit)
    }

    fn subscribe(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<usize, NewsError> {
        self.inner.subscribe(owner, scope, max_subs, at)
    }

    fn unsubscribe(&self, owner: &Mailbox, scope: SubScope) -> Result<bool, StoreError> {
        self.inner.unsubscribe(owner, scope)
    }

    fn mute(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        muted: bool,
        max_subs: usize,
        at: SystemTime,
    ) -> Result<(), NewsError> {
        self.inner.mute(owner, scope, muted, max_subs, at)
    }

    fn subscriptions(&self, owner: &Mailbox) -> Result<Vec<Subscription>, StoreError> {
        self.inner.subscriptions(owner)
    }

    fn seen(
        &self,
        owner: &Mailbox,
        scope: SubScope,
        up_to: ArticleId,
    ) -> Result<Option<usize>, StoreError> {
        self.inner.seen(owner, scope, up_to)
    }

    fn subscribers(
        &self,
        root: ArticleId,
        category: Option<NodeId>,
        article: ArticleId,
    ) -> Result<Vec<Subscriber>, StoreError> {
        self.inner.subscribers(root, category, article)
    }

    fn timeline(&self, owner: &Mailbox, q: &TimelineQuery) -> Result<TimelinePage, NewsError> {
        self.inner.timeline(owner, q)
    }

    fn seen_timeline(
        &self,
        owner: &Mailbox,
        from: ArticleId,
        up_to: ArticleId,
    ) -> Result<usize, StoreError> {
        self.inner.seen_timeline(owner, from, up_to)
    }

    fn unread_total(&self, owner: &Mailbox) -> Result<usize, StoreError> {
        self.inner.unread_total(owner)
    }

    fn subs_claim(&self, login: &str, fingerprint: &[u8; 32]) -> Result<usize, StoreError> {
        self.inner.subs_claim(login, fingerprint)
    }

    fn subs_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError> {
        self.inner.subs_rotate(from, to)
    }

    fn authors_rotate(&self, from: &[u8; 32], to: &[u8; 32]) -> Result<usize, StoreError> {
        self.inner.authors_rotate(from, to)
    }

    fn subs_purge(&self, of: &[Mailbox]) -> Result<usize, StoreError> {
        self.inner.subs_purge(of)
    }

    fn feed_open(&self, name: &str, url: &str) -> Result<FeedState, StoreError> {
        self.inner.feed_open(name, url)
    }

    fn feed_seen(
        &self,
        feed: FeedId,
        keys: &[[u8; 32]],
        now: SystemTime,
    ) -> Result<std::collections::HashMap<[u8; 32], SeenItem>, StoreError> {
        self.inner.feed_seen(feed, keys, now)
    }

    fn feed_skip(
        &self,
        feed: FeedId,
        items: &[([u8; 32], [u8; 32])],
        now: SystemTime,
    ) -> Result<(), StoreError> {
        self.inner.feed_skip(feed, items, now)
    }

    fn feed_revise(
        &self,
        article: ArticleId,
        post: &NewPost,
    ) -> Result<Option<NodeId>, StoreError> {
        self.inner.feed_revise(article, post)
    }

    fn feeds(&self) -> Result<Vec<FeedListing>, StoreError> {
        self.inner.feeds()
    }

    fn feed_prune(&self, feed: FeedId, keep: usize) -> Result<u64, StoreError> {
        self.inner.feed_prune(feed, keep)
    }

    fn feed_polled(&self, feed: FeedId, poll: &FeedPoll, at: SystemTime) -> Result<(), StoreError> {
        self.inner.feed_polled(feed, poll, at)
    }

    fn feed_forget(&self, before: SystemTime) -> Result<u64, StoreError> {
        self.inner.feed_forget(before)
    }
}

/// However many classic connections hear a post, the flat push reads the
/// store for it once (§12.5): the first connection resolves the category
/// and reads the article, and the rest are handed its entry.
#[tokio::test]
async fn a_post_reads_the_store_once_for_every_classic_reader() {
    let dir = tempfile::tempdir().unwrap();
    let counting = Arc::new(std::sync::OnceLock::<Arc<CountingNews>>::new());
    let keep = counting.clone();
    // No subscriptions, whose audience is worked out from a read of its
    // own: every read counted is the flat push's.
    let policy = NewsPolicy {
        notify: None,
        ..news_server()
    };
    let (legacy, ng, _) =
        start_server_wrapped(dir.path(), Some(policy), flat_general(), move |inner| {
            let store = Arc::new(CountingNews {
                inner,
                reads: AtomicUsize::new(0),
            });
            keep.set(store.clone()).ok().unwrap();
            store as Arc<dyn NewsStore>
        })
        .await;
    let reads = || counting.get().unwrap().reads.load(Ordering::SeqCst);
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let general = category(&mut admin, None, "General").await;
    let mut readers = Vec::new();
    for login in ["bob", "lurker", "admin", "boss", "bob", "lurker"] {
        readers.push(Period::login(legacy, login).await);
    }
    // One period client in UTF-8 among the Mac Roman ones: the entry is
    // shared, and each converts it for its own wire.
    let mut utf8 = Period::login_as(legacy, "bob", true).await;

    let before = reads();
    let id = post(&mut alice, general, None, "Caf\u{e9}", "One read.").await;
    for reader in &mut readers {
        let entry = reader.entry(id).await;
        assert!(
            entry.contains("Subject: Caf\u{e9}\r\rOne read.\r"),
            "{entry}"
        );
    }
    let entry = field(&utf8.pushed(NEWSFILE_PUSH).await, tag::NEWS);
    let entry = String::from_utf8(entry).unwrap();
    assert!(
        entry.contains("Subject: Caf\u{e9}\n\nOne read.\n"),
        "{entry}"
    );
    assert_eq!(
        reads() - before,
        2,
        "the flat category's walk and the article, once for everyone"
    );
}

/// The news ceilings refuse a post on both wires, the author's before
/// the server's, and a delete makes room again. The guests from one
/// address share one author's allowance — here every guest is loopback,
/// on either wire — and the refusal says so to a guest who has posted
/// nothing.
#[tokio::test]
async fn a_full_news_refuses_a_post_on_both_wires() {
    let dir = tempfile::tempdir().unwrap();
    let policy = NewsPolicy {
        max_articles: 5,
        max_per_author: 2,
        ..news_server()
    };
    let (legacy, ng, _) = start_server_with(dir.path(), Some(policy), flat_general()).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let (mut bob, _) = Ng::login(ng, "bob").await;
    let general = category(&mut admin, None, "General").await;
    let first = post(&mut alice, general, None, "One", "first").await;
    post(&mut alice, general, None, "Two", "second").await;
    let third = json!({ "category": general, "subject": "Three", "body": "third" });
    assert_eq!(
        alice.refused("news_post", third.clone()).await,
        "too_many_articles"
    );
    let mut alice_period = Period::login(legacy, "alice").await;
    let flat_post = |body: &str| vec![(tag::BODY, body.as_bytes().to_vec())];
    assert_eq!(
        alice_period
            .refused(NEWSFILE_POST, flat_post("third"))
            .await,
        "You have as many articles here as this server allows. Delete one first."
    );

    hxd::put_account(
        dir.path().join("accounts").join("guest.toml"),
        "name = \"Guest\"\n[access]\nread_news = true\npost_news = true\n",
    )
    .unwrap();
    let (mut guest, _) = Ng::login_with(ng, "guest", "").await;
    post(&mut guest, general, None, "G1", "a guest's").await;
    post(&mut guest, general, None, "G2", "another guest's").await;
    let (mut next_guest, _) = Ng::login_with(ng, "guest", "").await;
    let reply = next_guest
        .request(
            "news_post",
            json!({ "category": general, "subject": "G3", "body": "mine?" }),
        )
        .await;
    assert_eq!(reply["error"]["code"], "too_many_articles");
    assert_eq!(
        reply["error"]["text"],
        "Guests from your address have as many articles here as this server allows."
    );
    let mut guest_period = Period::login(legacy, "guest").await;
    assert_eq!(
        guest_period
            .refused(NEWSFILE_POST, flat_post("mine?"))
            .await,
        "Guests from your address have as many articles here as this server allows.",
        "a guest who posted nothing is not told the articles are theirs"
    );

    post(&mut bob, general, None, "Bob's", "the last place").await;
    assert_eq!(bob.refused("news_post", third).await, "news_full");
    let mut bob_period = Period::login(legacy, "bob").await;
    assert_eq!(
        bob_period
            .refused(NEWSFILE_POST, flat_post("one more"))
            .await,
        "This server's news is full."
    );

    // A tombstone holds nothing, so a delete is room.
    admin.ok("news_delete", json!({ "id": first })).await;
    bob_period.ok(NEWSFILE_POST, flat_post("one more")).await;
}

/// Allow guests to read and post news, in the accounts directory a test
/// server was started on.
fn guests_post(dir: &Path) {
    hxd::put_account(
        dir.join("accounts").join("guest.toml"),
        "name = \"Guest\"\n[access]\nread_news = true\npost_news = true\n",
    )
    .unwrap();
}

/// A guest's share of the articles is its address's, IPv6 by the /64:
/// guests from one address share one, whichever of them posted, and a
/// guest from anywhere else has its own — so one guest cannot fill the
/// news for every guest, and logging in again is not a fresh share. A
/// classic guest is counted by its address too.
#[tokio::test]
async fn guests_share_the_articles_of_their_address_and_no_one_elses() {
    let dir = tempfile::tempdir().unwrap();
    let policy = NewsPolicy {
        max_per_author: 2,
        ..news_server()
    };
    let (legacy, ng, _) = start_server_with(dir.path(), Some(policy), flat_general()).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let general = category(&mut admin, None, "General").await;
    guests_post(dir.path());
    let full = "Guests from your address have as many articles here as this server allows.";
    let one_more = json!({ "category": general, "subject": "More", "body": "one more" });

    let mut here = Ng::login_from(ng, "guest", "", "203.0.113.7").await;
    let h1 = post(&mut here, general, None, "H1", "from here").await;
    post(&mut here, general, None, "H2", "from here again").await;
    let reply = here.request("news_post", one_more.clone()).await;
    assert_eq!(reply["error"]["code"], "too_many_articles", "{reply}");
    assert_eq!(reply["error"]["text"], full);
    let mut here_again = Ng::login_from(ng, "guest", "", "203.0.113.7").await;
    assert_eq!(
        here_again.refused("news_post", one_more.clone()).await,
        "too_many_articles",
        "a second guest from that address shares its share"
    );

    let mut there = Ng::login_from(ng, "guest", "", "198.51.100.9").await;
    post(&mut there, general, None, "T1", "from there").await;
    post(&mut there, general, None, "T2", "from there too").await;
    assert_eq!(
        there.refused("news_post", one_more.clone()).await,
        "too_many_articles"
    );

    let mut six = Ng::login_from(ng, "guest", "", "2001:db8:1:2::a").await;
    post(&mut six, general, None, "S1", "a /64").await;
    let mut neighbor = Ng::login_from(ng, "guest", "", "2001:db8:1:2:ffff::b").await;
    post(&mut neighbor, general, None, "S2", "the same /64").await;
    assert_eq!(
        six.refused("news_post", one_more.clone()).await,
        "too_many_articles",
        "an IPv6 guest's share is its /64's"
    );
    let mut next_door = Ng::login_from(ng, "guest", "", "2001:db8:1:3::a").await;
    post(&mut next_door, general, None, "S3", "the next /64").await;

    // A classic guest is loopback here, which nobody above spent from.
    let mut period = Period::login(legacy, "guest").await;
    let flat_post = |body: &str| vec![(tag::BODY, body.as_bytes().to_vec())];
    period.ok(NEWSFILE_POST, flat_post("from home")).await;
    period.ok(NEWSFILE_POST, flat_post("and again")).await;
    assert_eq!(
        period.refused(NEWSFILE_POST, flat_post("once more")).await,
        full
    );

    // Deleting one of an address's articles is room for that address.
    admin.ok("news_delete", json!({ "id": h1 })).await;
    post(&mut here_again, general, None, "H3", "room again").await;
}

/// A guest's news-post rate is its address's too: logging in again does
/// not refill it, another address has its own, and a person's is theirs
/// whoever else is posting.
#[tokio::test]
async fn a_guest_logging_in_again_finds_its_address_post_rate_spent() {
    let dir = tempfile::tempdir().unwrap();
    let limits = RequestLimits {
        news_posts: 2,
        news_posts_per: Duration::from_secs(600),
        ..RequestLimits::default()
    };
    let (_, ng, _) = start_server_limited(
        dir.path(),
        Some(news_server()),
        flat_general(),
        |store| store as Arc<dyn NewsStore>,
        limits,
    )
    .await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let general = category(&mut admin, None, "General").await;
    guests_post(dir.path());
    let one_more = json!({ "category": general, "subject": "More", "body": "one more" });

    let mut first = Ng::login_from(ng, "guest", "", "203.0.113.20").await;
    post(&mut first, general, None, "A", "first").await;
    post(&mut first, general, None, "B", "second").await;
    let refused = first.request("news_post", one_more.clone()).await;
    assert_eq!(refused["error"]["code"], "rate_limited", "{refused}");
    first.ok("logout", json!({})).await;

    let mut again = Ng::login_from(ng, "guest", "", "203.0.113.20").await;
    let refused = again.request("news_post", one_more.clone()).await;
    assert_eq!(
        refused["error"]["code"], "rate_limited",
        "a fresh login is not a fresh bucket: {refused}"
    );
    assert!(refused["error"]["retry_after"].as_u64().unwrap() > 0);

    let mut elsewhere = Ng::login_from(ng, "guest", "", "198.51.100.20").await;
    post(&mut elsewhere, general, None, "C", "another address").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    post(&mut alice, general, None, "D", "a person").await;
}

/// A category a feed fills is read on both wires and posted to on
/// neither: an ng post or reply, a 1.5 thread and a 1.2 flat post are
/// each refused, and a moderator's delete is not undone by the next
/// poll (`docs/news-feeds.md` §3).
#[tokio::test]
async fn a_feed_category_is_read_only_on_both_wires() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, core) =
        start_server_with(dir.path(), Some(news_server()), flat_general()).await;
    let feed = core
        .news_feeds_open(&[hxd_core::news::FeedSpec {
            name: "mobius".into(),
            url: "https://example.com/mobius.atom".into(),
            category: vec!["General".into()],
            keep: 100,
            first_import: 100,
            author: None,
            replies: false,
        }])
        .unwrap()
        .remove(0);
    let item = hxd_core::news::FeedItem {
        key: [1; 32],
        subject: "Mobius 1.0".into(),
        author: Some("Jeff".into()),
        at: SystemTime::now(),
        body: "Release notes.".into(),
        markdown: false,
    };
    core.news_feed_import(&feed, vec![item.clone()]).unwrap();
    let general = feed.category;

    let (mut alice, _) = Ng::login(ng, "alice").await;
    let threads = alice
        .ok("news_threads", json!({ "category": general }))
        .await;
    let release = &threads["threads"][0]["article"];
    assert_eq!(release["subject"], "Mobius 1.0");
    assert_eq!(release["from"]["nick"], "Jeff");
    let release = release["id"].as_u64().unwrap();
    for parent in [None, Some(release)] {
        let request = json!({ "category": general, "parent": parent, "subject": "s", "body": "b" });
        assert_eq!(alice.refused("news_post", request).await, "read_only");
    }

    let refusal = "A feed fills that category; it cannot be posted to or changed.";
    let mut bob = Period::login(legacy, "bob").await;
    assert_eq!(
        bob.refused(
            POST_THREAD,
            vec![
                news_path(&[b"General"]),
                (tag::NEWSSUBJECT, b"s".to_vec()),
                (tag::NEWSDATA, b"b".to_vec()),
                id_field(tag::THREADID, release),
            ],
        )
        .await,
        refusal
    );
    assert_eq!(
        bob.refused(NEWSFILE_POST, vec![(tag::BODY, b"flat".to_vec())])
            .await,
        refusal
    );

    let (mut admin, _) = Ng::login(ng, "admin").await;
    admin.ok("news_delete", json!({ "id": release })).await;
    assert_eq!(core.news_feed_import(&feed, vec![item]).unwrap().posted, 0);
}

/// `hxd news feeds` reads the database a config names, running server or
/// not: each feed, what it holds, and why it is failing.
#[test]
fn the_operator_lists_the_feeds() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("news.sqlite");
    let config = dir.path().join("hxd-ng.toml");
    std::fs::write(&config, format!("[news]\ndb = \"{}\"\n", db.display())).unwrap();
    let config = hxd::Config::load(&config).unwrap();
    assert!(hxd::news_feeds(&config).is_err(), "no database yet");

    let store = SqliteStore::open(&db, Synchronous::Normal).unwrap();
    assert_eq!(hxd::news_feeds(&config).unwrap(), "no feeds");
    let feed = store
        .feed_open("mobius", "https://example.com/mobius.atom")
        .unwrap()
        .id;
    store
        .feed_open("quiet", "https://example.com/quiet.atom")
        .unwrap();
    store
        .feed_skip(
            feed,
            &[([1; 32], [0; 32]), ([2; 32], [0; 32])],
            SystemTime::now(),
        )
        .unwrap();
    let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    store.feed_polled(feed, &FeedPoll::NotModified, at).unwrap();
    store
        .feed_polled(feed, &FeedPoll::Failed("timed out".into()), at)
        .unwrap();
    assert_eq!(
        hxd::news_feeds(&config).unwrap(),
        "mobius https://example.com/mobius.atom\n  \
         0 articles, 2 items seen, last fetched 1790000000\n  \
         failing: 1 in a row, last: timed out\n\
         quiet https://example.com/quiet.atom\n  \
         0 articles, 0 items seen, never fetched"
    );
}

/// A feed served over HTTP on loopback, which is the local network and
/// so fetched as configured: its `ETag` answers a conditional request
/// with a 304, and `items` is what it lists now.
struct FeedServer {
    url: String,
    items: Arc<std::sync::Mutex<String>>,
    requests: Arc<AtomicUsize>,
    not_modified: Arc<AtomicUsize>,
}

impl FeedServer {
    async fn start() -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/releases.xml", listener.local_addr().unwrap());
        let items = Arc::new(std::sync::Mutex::new(String::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let not_modified = Arc::new(AtomicUsize::new(0));
        let (served, counted, unchanged) = (items.clone(), requests.clone(), not_modified.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && sock.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                counted.fetch_add(1, Ordering::SeqCst);
                let body = format!(
                    "<rss version=\"2.0\"><channel><title>Mobius</title>{}</channel></rss>",
                    served.lock().unwrap()
                );
                let etag = format!("\"{}\"", body.len());
                let head = String::from_utf8_lossy(&head).to_lowercase();
                let reply = if head.contains(&format!("if-none-match: {etag}")) {
                    unchanged.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nETag: {etag}\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        FeedServer {
            url,
            items,
            requests,
            not_modified,
        }
    }

    fn list(&self, items: &[(&str, &str, &str)]) {
        *self.items.lock().unwrap() = items
            .iter()
            .map(|(guid, title, notes)| {
                format!(
                    "<item><guid>{guid}</guid><title>{title}</title>\
                     <author>jeff@example.org (Jeff)</author>\
                     <description>&lt;p&gt;{notes}&lt;/p&gt;</description></item>"
                )
            })
            .collect();
    }
}

/// A feed polled over HTTP becomes articles both wires read: ng sees
/// the category and each article as the feed's, a 1.2 client reads them
/// in its flat view, a poll with nothing new is a 304, and an item edited
/// upstream edits its article and says so (`docs/news-feeds.md` §4, §5).
#[tokio::test]
async fn a_polled_feed_is_read_on_both_wires_and_follows_its_edits() {
    let dir = tempfile::tempdir().unwrap();
    let (legacy, ng, core) =
        start_server_with(dir.path(), Some(news_server()), flat_general()).await;
    let server = FeedServer::start().await;
    server.list(&[
        ("v2", "Mobius 2.0", "Faster."),
        ("v1", "Mobius 1.0", "First."),
    ]);
    let feed = core
        .news_feeds_open(&[hxd_core::news::FeedSpec {
            name: "mobius".into(),
            url: server.url.clone(),
            category: vec!["General".into()],
            keep: 100,
            first_import: 20,
            author: None,
            replies: false,
        }])
        .unwrap()
        .remove(0);
    let fetch = hxd_feeds::FetchConfig {
        timeout: Duration::from_secs(5),
        max_bytes: 1 << 20,
        proxy: None,
        user_agent: "hxd-ng-test".into(),
        accept: hxd_feeds::FEED_ACCEPT,
        name: None,
    };
    let done = hxd::feeds::poll_once(&core, &feed, &fetch).await.unwrap();
    assert_eq!(done.posted, 2);

    let (mut alice, _) = Ng::login(ng, "alice").await;
    let tree = alice.ok("news_tree", json!({})).await;
    assert_eq!(
        tree["nodes"][0]["feed"],
        json!({ "name": "mobius", "replies": false }),
        "{tree}"
    );
    let threads = alice
        .ok("news_threads", json!({ "category": feed.category }))
        .await;
    let newest = &threads["threads"][0]["article"];
    assert_eq!(newest["subject"], "Mobius 2.0");
    assert_eq!(newest["from"], json!({ "nick": "Jeff", "feed": "mobius" }));
    let first = threads["threads"][1]["article"]["id"].as_u64().unwrap();

    let mut bob = Period::login(legacy, "bob").await;
    let doc = news_text(&bob.ok(NEWSFILE_GET, vec![]).await);
    assert!(
        doc.contains("Mobius 1.0") && doc.contains("Mobius 2.0"),
        "{doc}"
    );

    let done = hxd::feeds::poll_once(&core, &feed, &fetch).await.unwrap();
    assert_eq!((done.posted, done.revised), (0, 0));
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        server.not_modified.load(Ordering::SeqCst),
        1,
        "the second poll was conditional"
    );

    server.list(&[
        ("v3", "Mobius 3.0", "Newer."),
        ("v2", "Mobius 2.0", "Faster."),
        ("v1", "Mobius 1.0", "First, corrected."),
    ]);
    let done = hxd::feeds::poll_once(&core, &feed, &fetch).await.unwrap();
    assert_eq!((done.posted, done.revised), (1, 1));
    alice.event("news_edited", |d| d["id"] == first).await;
    let edited = alice.ok("news_article", json!({ "id": first })).await;
    assert_eq!(edited["article"]["mime"], "text/markdown");
    assert!(
        edited["article"]["body"]
            .as_str()
            .unwrap()
            .starts_with("First, corrected"),
        "{edited}"
    );
}

#[tokio::test]
async fn a_period_client_is_served_an_image_as_its_legacy_derivative() {
    let dir = tempfile::tempdir().unwrap();
    let mut policy = news_server();
    policy.attach = Some(AttachmentPolicy {
        max_bytes: 16 * 1024,
        max_count: 2,
        max_total_bytes: 1024 * 1024,
        stage_ttl: Duration::from_secs(30 * 60),
        per_hour: 20,
        legacy_derivative: true,
    });
    let (legacy, ng) = start_server(dir.path(), Some(policy)).await;
    let (mut admin, _) = Ng::login(ng, "admin").await;
    let (mut alice, _) = Ng::login(ng, "alice").await;
    let staged = http(
        ng,
        "POST",
        "/news/blob",
        &[
            ("Authorization", &alice.bearer),
            ("Content-Type", "image/png"),
        ],
        &png(20, 10),
    )
    .await;
    let handle = staged.json()["blob"]["id"].as_str().unwrap().to_owned();
    let general = category(&mut admin, None, "General").await;
    let article = alice
        .ok(
            "news_post",
            json!({ "category": general, "subject": "Shot", "body": "Look.",
                    "attach": [&handle] }),
        )
        .await["id"]
        .as_u64()
        .unwrap();

    // The text, then the picture as the derivative a 1.5 client can be
    // given: a type of its own and a size a u16 can spell.
    let mut period = Period::login(legacy, "lurker").await;
    let listing = period
        .ok(LIST_CATEGORY, vec![news_path(&[b"General"])])
        .await;
    let posts = catlist(&listing);
    let [post] = &posts[..] else {
        panic!("one post: {posts:?}");
    };
    let [text, image] = &post.parts[..] else {
        panic!("two parts: {:?}", post.parts);
    };
    assert_eq!(text.mime_type, b"text/plain");
    let mime = image.mime_type.clone();
    assert!(mime == b"image/jpeg" || mime == b"image/png", "{mime:?}");

    let got = period
        .ok(
            GET_THREAD,
            vec![
                news_path(&[b"General"]),
                id_field(tag::THREADID, article),
                (tag::NEWSTYPE, mime.clone()),
            ],
        )
        .await;
    assert_eq!(field(&got, tag::NEWSTYPE), mime);
    let bytes = field(&got, tag::NEWSDATA);
    assert_eq!(bytes.len(), image.size as usize, "the listing's size");
    let magic: &[u8] = if mime == b"image/png" {
        b"\x89PNG"
    } else {
        b"\xff\xd8\xff"
    };
    assert!(bytes.starts_with(magic), "{:?}", &bytes[..8]);

    // The text is still the text.
    let plain = period
        .ok(
            GET_THREAD,
            vec![
                news_path(&[b"General"]),
                id_field(tag::THREADID, article),
                (tag::NEWSTYPE, b"text/plain".to_vec()),
            ],
        )
        .await;
    assert_eq!(field(&plain, tag::NEWSDATA), b"Look.");
}
