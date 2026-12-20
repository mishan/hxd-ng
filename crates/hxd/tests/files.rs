//! Files across both frontends and the HTXF data channel.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use hxd_core::{Core, DenyMask, FileSource};
use hxd_files::{
    DownloadTokens, EntryLimits, FileService, HttpManifestSource, HtxfTimeouts, LocalFileSource,
    LocalLimits, ManifestLimits, TransferRegistry,
};
use hxd_ng_session::{NgConfig, NgCtx, Registry};
use hxd_session::frame::{pack_frame, read_frame, Frame};
use hxd_session::{cap, Caps, ServerConfig, ServerCtx};
use hxfiles_xfer::{ffo, folder, htxf, rflt};
use hxproto::messages::tag;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

const TASK: u32 = 0x0001_0000;
const LOGIN: u32 = 0x006b;
const FILE_LIST: u32 = 0x00c8;
const FILE_GET_INFO: u32 = 0x00ce;
const FILE_GET: u32 = 0x00ca;
const FILE_PUT: u32 = 0x00cb;
const FILE_GET_FOLDER: u32 = 0x00d2;
const FILE_PUT_FOLDER: u32 = 0x00d5;
const LIST_ENTRY: u16 = 0x00c8;
const HUGE_SIZE: u64 = u32::MAX as u64 + 6;

struct Running {
    legacy: SocketAddr,
    ng: SocketAddr,
    htxf: SocketAddr,
    _temp: tempfile::TempDir,
}

const IDLE: Duration = Duration::from_secs(5);
const LIMITS: EntryLimits = EntryLimits {
    total: 64,
    per_session: 16,
    per_account: 64,
};

fn transfers() -> Arc<TransferRegistry> {
    Arc::new(TransferRegistry::new(Duration::from_secs(30), LIMITS))
}

fn downloads() -> Arc<DownloadTokens> {
    Arc::new(DownloadTokens::new(Duration::from_secs(30), LIMITS))
}

async fn start() -> Running {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = origin.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut byte = [0; 1];
                while request.len() < 16 * 1024 {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    request.push(byte[0]);
                    if request.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let request = String::from_utf8(request).unwrap();
                let first = request.lines().next().unwrap_or_default();
                let range = request
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("range")
                            .then(|| value.trim().strip_prefix("bytes="))
                            .flatten()
                    })
                    .and_then(|value| value.strip_suffix('-'))
                    .and_then(|value| value.parse::<u64>().ok());
                let (size, full) = if first.contains("/hello.txt ") || first.contains("/fixed.txt ")
                {
                    (11, b"hello world".as_slice())
                } else {
                    (HUGE_SIZE, &[][..])
                };
                let (status, body, content_range) = match range {
                    Some(6) if size == 11 => (
                        "206 Partial Content",
                        b"world".as_slice(),
                        Some("bytes 6-10/11".to_string()),
                    ),
                    Some(start) if size == HUGE_SIZE && start == HUGE_SIZE - 5 => (
                        "206 Partial Content",
                        b"world".as_slice(),
                        Some(format!("bytes {start}-{}/{}", HUGE_SIZE - 1, HUGE_SIZE)),
                    ),
                    None if size == 11 => ("200 OK", full, None),
                    _ => ("416 Range Not Satisfiable", &[][..], None),
                };
                let mut response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                if let Some(value) = content_range {
                    response.push_str(&format!("Content-Range: {value}\r\n"));
                }
                response.push_str("\r\n");
                // The server may hang up once it has what it asked for.
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });

    let manifest = format!(
        r#"{{"version":1,"files":[
          {{"path":"hello.txt","size":"11","media_type":"text/plain","ranges":true}},
          {{"path":"fixed.txt","size":"11","ranges":false}},
          {{"path":"huge.bin","size":"{HUGE_SIZE}","ranges":true}},
          {{"path":"docs/guide.txt","size":"5","comment":"inside a folder"}}
        ]}}"#
    );
    let source = HttpManifestSource::from_json(
        &format!("http://{origin_addr}/"),
        manifest.as_bytes(),
        ManifestLimits::default(),
    )
    .unwrap();
    let service = Arc::new(FileService::new(
        Arc::new(source),
        None,
        transfers(),
        downloads(),
        IDLE,
    ));

    run_service(
        service,
        "download_files = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await
}

async fn start_local() -> (Running, tempfile::TempDir, Arc<LocalFileSource>) {
    start_local_with(
        "download_files = true\nupload_files = true\nupload_anywhere = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await
}

async fn start_local_with(access: &str) -> (Running, tempfile::TempDir, Arc<LocalFileSource>) {
    let temp = tempfile::tempdir().unwrap();
    let source = Arc::new(LocalFileSource::open(temp.path(), LocalLimits::default()).unwrap());
    let service = Arc::new(FileService::new(
        source.clone(),
        Some(source.clone()),
        transfers(),
        downloads(),
        IDLE,
    ));
    let running = run_service(service, access).await;
    (running, temp, source)
}

/// A two-fork object as mhxd's client sends one: INFO and DATA, and no MACR
/// header when there is no resource fork.
fn two_fork_object(data: &[u8]) -> Vec<u8> {
    let encoded = ffo::encode(
        &ffo::Metadata {
            name: b"ignored",
            type_code: *b"TEXT",
            creator: *b"ttxt",
            comment: b"",
            create_time: 0,
            modify_time: 0,
        },
        ffo::Forks {
            data_len: data.len() as u64,
            data_offset: 0,
            resource_len: 0,
            resource_offset: 0,
        },
        false,
    )
    .unwrap();
    let mut object = encoded.prefix;
    object[22..24].copy_from_slice(&2u16.to_be_bytes());
    object.extend_from_slice(data);
    object
}

/// Sends a classic upload's handshake, declaring `declared` bytes, and then
/// `object`, and waits for the server to close.
async fn upload(address: SocketAddr, reference: u32, declared: usize, object: &[u8]) {
    let mut transfer = TcpStream::connect(address).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: declared as u64,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    // The server may refuse, and hang up, part way through.
    let _ = transfer.write_all(object).await;
    let mut ignored = Vec::new();
    let _ = timeout(Duration::from_secs(5), transfer.read_to_end(&mut ignored))
        .await
        .unwrap();
}

fn reference_of(reply: &Frame) -> u32 {
    u32::from_be_bytes(field(reply, tag::HTXF_REF).unwrap().try_into().unwrap())
}

#[tokio::test]
async fn classic_uploads_follow_mhxd_for_access_shape_and_session() {
    let (server, root, _source) = start_local_with(
        "download_files = true\nupload_files = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    for folder in ["Uploads", "Drop Box", "plain"] {
        std::fs::create_dir(root.path().join(folder)).unwrap();
    }
    let mut classic = Legacy::login(server.legacy, false).await;

    // Without upload-anywhere, only upload folders and drop boxes take one.
    for folder in [None, Some(b"plain".as_slice())] {
        let mut chunks = vec![(tag::FILE_NAME, b"refused.txt".to_vec())];
        if let Some(folder) = folder {
            chunks.push((tag::DIR, dir(folder)));
        }
        let put = classic.request(FILE_PUT, &chunks).await;
        assert_ne!(put.flag & 1, 0, "{folder:?}");
    }

    // mhxd's client sends a name and a folder and nothing else.
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"hx.txt".to_vec()),
                (tag::DIR, dir(b"Uploads")),
            ],
        )
        .await;
    assert_eq!(put.flag & 1, 0, "no size field is needed");
    let object = two_fork_object(b"from hx");
    upload(server.htxf, reference_of(&put), object.len(), &object).await;
    assert_eq!(
        std::fs::read(root.path().join("Uploads/hx.txt")).unwrap(),
        b"from hx"
    );

    // A zero resume option of any width asks for no resume.
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"wide.txt".to_vec()),
                (tag::DIR, dir(b"Drop Box")),
                (tag::FILE_PREVIEW, vec![0, 0, 0, 0]),
            ],
        )
        .await;
    assert_eq!(put.flag & 1, 0);
    let object = two_fork_object(b"dropped");
    upload(server.htxf, reference_of(&put), object.len(), &object).await;
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/wide.txt")).unwrap(),
        b"dropped"
    );
    let listing = classic
        .request(FILE_LIST, &[(tag::DIR, dir(b"Drop Box"))])
        .await;
    assert_ne!(
        listing.flag & 1,
        0,
        "a drop box is not listed to an account that may not view drop boxes"
    );

    // A fork cannot claim more than the handshake declared.
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"liar.bin".to_vec()),
                (tag::DIR, dir(b"Uploads")),
            ],
        )
        .await;
    let object = two_fork_object(b"0123456789");
    upload(server.htxf, reference_of(&put), object.len() - 8, &object).await;
    assert!(!root.path().join("Uploads/liar.bin").exists());
    let partials = root.path().join(".hxd-state/partials");
    assert!(
        std::fs::read_dir(&partials).unwrap().next().is_none(),
        "nothing was written, and the empty partial went with its transfer"
    );

    // An upload ends with its session, as a download does.
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"orphan.bin".to_vec()),
                (tag::DIR, dir(b"Uploads")),
            ],
        )
        .await;
    let object = two_fork_object(&vec![b'x'; 256 * 1024]);
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&put),
                transfer_len: object.len() as u64,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    let half = object.len() / 2;
    transfer.write_all(&object[..half]).await.unwrap();
    drop(classic);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = transfer.write_all(&object[half..]).await;
    let mut ignored = Vec::new();
    let _ = timeout(Duration::from_secs(5), transfer.read_to_end(&mut ignored))
        .await
        .unwrap();
    assert!(!root.path().join("Uploads/orphan.bin").exists());
}

/// GtkHx negotiates large files and still sends an upload below 4 GiB as a
/// classic FILP, with LARGE_FILE off, to keep its type, creator and comment.
#[tokio::test]
async fn a_large_file_session_uploads_and_resumes_a_classic_filp() {
    let (server, root, _source) = start_local().await;
    let mut capable = Legacy::login(server.legacy, true).await;
    let sizes = |len: usize| {
        [
            (tag::HTXF_SIZE, (len as u32).to_be_bytes().to_vec()),
            (tag::XFERSIZE64, (len as u64).to_be_bytes().to_vec()),
        ]
    };

    let data = vec![0x5a; 3 << 20];
    let object = two_fork_object(&data);
    let mut chunks = vec![(tag::FILE_NAME, b"movie.mov".to_vec())];
    chunks.extend(sizes(object.len()));
    let put = capable.request(FILE_PUT, &chunks).await;
    assert_eq!(put.flag & 1, 0);
    upload(server.htxf, reference_of(&put), object.len(), &object).await;
    assert_eq!(std::fs::read(root.path().join("movie.mov")).unwrap(), data);

    // A raw large-file upload interrupted after "hello" leaves a partial,
    // and its resume quote, made in large-file mode, is taken up by a
    // classic FILP of what is left.
    let mut chunks = vec![(tag::FILE_NAME, b"resumed.bin".to_vec())];
    chunks.extend(sizes(11));
    let first = capable.request(FILE_PUT, &chunks).await;
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&first),
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"hello").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();

    let full = two_fork_object(b"hello world").len();
    let mut chunks = vec![
        (tag::FILE_NAME, b"resumed.bin".to_vec()),
        (tag::FILE_PREVIEW, vec![0, 1]),
    ];
    chunks.extend(sizes(full));
    let resume = capable.request(FILE_PUT, &chunks).await;
    assert_eq!(resume.flag & 1, 0);
    assert!(
        field(&resume, tag::PARTIAL_DIGEST).is_some(),
        "a large-file quote"
    );
    let rest = two_fork_object(b" world");
    assert_eq!(rest.len(), full - 5);
    upload(server.htxf, reference_of(&resume), rest.len(), &rest).await;
    assert_eq!(
        std::fs::read(root.path().join("resumed.bin")).unwrap(),
        b"hello world"
    );
}

#[tokio::test]
async fn an_ng_upload_starts_over_a_classic_partial_with_a_resource_fork() {
    let (server, root, _source) = start_local().await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let encoded = ffo::encode(
        &ffo::Metadata {
            name: b"ignored",
            type_code: *b"BINA",
            creator: *b"TEST",
            comment: b"",
            create_time: 0,
            modify_time: 0,
        },
        ffo::Forks {
            data_len: 3,
            data_offset: 0,
            resource_len: 4,
            resource_offset: 0,
        },
        false,
    )
    .unwrap();
    let put = classic
        .request(FILE_PUT, &[(tag::FILE_NAME, b"forked.bin".to_vec())])
        .await;
    let mut interrupted = encoded.prefix;
    interrupted.extend_from_slice(b"abc");
    interrupted.extend_from_slice(&encoded.resource_header);
    interrupted.extend_from_slice(b"rs");
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&put),
                transfer_len: encoded.transfer_len,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    transfer.write_all(&interrupted).await.unwrap();
    transfer.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    transfer.read_to_end(&mut ignored).await.unwrap();

    // The partial has no digest for this wire to resume it by.
    let mut ws = ng_login(server.ng, json!({"nick": "up"})).await;
    let begun = ng_request(
        &mut ws,
        2,
        "files_upload",
        json!({"path": "forked.bin", "size": "10"}),
    )
    .await;
    assert_eq!(begun["ok"]["offset"], "0", "{begun}");
    let url = begun["ok"]["url"].as_str().unwrap();
    let sent = put_piece(
        server.ng,
        url,
        Some("bytes 0-9/10".into()),
        None,
        b"0123456789",
    )
    .await;
    assert!(sent.starts_with("http/1.1 201"), "{sent}");
    assert_eq!(
        std::fs::read(root.path().join("forked.bin")).unwrap(),
        b"0123456789"
    );
}

#[tokio::test]
async fn a_drop_box_takes_uploads_without_telling_what_it_holds() {
    let (server, root, _source) =
        start_local_with("upload_files = true\nread_chat = true\nuse_any_name = true\n").await;
    std::fs::create_dir_all(root.path().join("Drop Box/sub")).unwrap();
    std::fs::write(root.path().join("Drop Box/report.txt"), b"theirs").unwrap();
    let mut guest = Legacy::login(server.legacy, false).await;
    let refusal = |frame: &Frame| {
        assert_ne!(frame.flag & 1, 0, "refused");
        field(frame, tag::TASK_ERROR).unwrap()
    };
    let put_in = |folder: &[&[u8]], name: &[u8]| {
        vec![
            (tag::FILE_NAME, name.to_vec()),
            (tag::DIR, dir_path(folder)),
            (tag::FILE_PREVIEW, vec![1]),
        ]
    };
    let drop_box: &[&[u8]] = &[b"Drop Box"];

    // A folder inside a drop box is not somewhere it can upload: it is
    // not found, as a folder that is not there is not.
    let inside = guest
        .request(FILE_PUT, &put_in(&[b"Drop Box", b"sub"], b"x.txt"))
        .await;
    for absent in [&[b"Drop Box".as_slice(), b"absent"][..], &[b"Uploads"]] {
        let answer = guest.request(FILE_PUT, &put_in(absent, b"x.txt")).await;
        assert_eq!(refusal(&inside), refusal(&answer), "{absent:?}");
    }
    assert!(!root.path().join("Drop Box/sub/x.txt").exists());

    // Into the drop box itself it may, and a name that is taken there is
    // answered as a free one is, with no resume offered, and stored under
    // a free name rather than refused or put in its place.
    let taken = guest
        .request(FILE_PUT, &put_in(drop_box, b"report.txt"))
        .await;
    let free = guest
        .request(FILE_PUT, &put_in(drop_box, b"fresh.txt"))
        .await;
    let tags = |frame: &Frame| {
        assert_eq!(
            frame.flag & 1,
            0,
            "accepted, not refused with {:?}",
            field(frame, tag::TASK_ERROR).map(|text| String::from_utf8_lossy(&text).into_owned())
        );
        frame.chunks().map(|chunk| chunk.tag).collect::<Vec<_>>()
    };
    assert_eq!(tags(&taken), tags(&free));
    assert!(field(&taken, tag::RFLT).is_none());
    let object = two_fork_object(b"mine");
    upload(server.htxf, reference_of(&taken), object.len(), &object).await;
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/report.txt")).unwrap(),
        b"theirs"
    );
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/report 2.txt")).unwrap(),
        b"mine"
    );

    // An upload cut short leaves nothing behind for the next guest, who
    // shares the account, to be offered.
    let half = guest
        .request(FILE_PUT, &put_in(drop_box, b"half.txt"))
        .await;
    let object = two_fork_object(&vec![b'x'; 64 * 1024]);
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&half),
                transfer_len: object.len() as u64,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    transfer
        .write_all(&object[..object.len() / 2])
        .await
        .unwrap();
    drop(transfer);
    let partials = root.path().join(".hxd-state/partials");
    timeout(Duration::from_secs(5), async {
        while std::fs::read_dir(&partials).unwrap().next().is_some() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the cut-short upload's partial is discarded");
    let mut other = Legacy::login(server.legacy, false).await;
    let again = other
        .request(FILE_PUT, &put_in(drop_box, b"half.txt"))
        .await;
    assert_eq!(tags(&again), tags(&free));
    assert!(!root.path().join("Drop Box/half.txt").exists());

    // An account that may view drop boxes uploads into a folder inside
    // one, and is told, as anywhere, that a name is taken.
    let mut viewer = Legacy::login_as(server.legacy, "viewer", "pw").await;
    let into_sub = viewer
        .request(FILE_PUT, &put_in(&[b"Drop Box", b"sub"], b"x.txt"))
        .await;
    let object = two_fork_object(b"seen");
    upload(server.htxf, reference_of(&into_sub), object.len(), &object).await;
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/sub/x.txt")).unwrap(),
        b"seen"
    );
    let taken = viewer
        .request(FILE_PUT, &put_in(drop_box, b"report.txt"))
        .await;
    refusal(&taken);
}

async fn run_service(service: Arc<FileService>, access: &str) -> Running {
    run_service_with(service, access, Arc::new(Core::new())).await
}

async fn run_service_with(service: Arc<FileService>, access: &str, core: Arc<Core>) -> Running {
    let temp = tempfile::tempdir().unwrap();
    let accounts = temp.path().join("accounts");
    std::fs::create_dir(&accounts).unwrap();
    std::fs::write(
        accounts.join("guest.toml"),
        format!("name = \"guest\"\n[access]\n{access}"),
    )
    .unwrap();
    // An account that may look but not download.
    std::fs::write(
        accounts.join("browser.toml"),
        "name = \"Browser\"\npassword = \"pw\"\n[access]\nread_chat = true\n",
    )
    .unwrap();
    // An account that may view drop boxes and upload only where an
    // account without upload-anywhere may.
    std::fs::write(
        accounts.join("viewer.toml"),
        "password = \"pw\"\n[access]\nupload_files = true\nview_drop_boxes = true\n\
         read_chat = true\n",
    )
    .unwrap();
    // Accounts that may download, but not list, and not get info.
    for (login, extra) in [("nolist", "file_list"), ("noinfo", "file_getinfo")] {
        std::fs::write(
            accounts.join(format!("{login}.toml")),
            format!(
                "password = \"pw\"\n[access]\ndownload_files = true\nread_chat = true\n\
                 [extra]\n{extra} = false\n"
            ),
        )
        .unwrap();
    }
    let auth: Arc<dyn hxd_core::AuthBackend> =
        hxd::accounts_on_store(temp.path(), &accounts, None).unwrap();
    let legacy_ctx = ServerCtx {
        core: core.clone(),
        auth: auth.clone(),
        cfg: Arc::new(ServerConfig {
            name: "files".into(),
            version: 185,
            agreement: None,
            login_timeout: Duration::from_secs(5),
            ban_time: Duration::from_secs(60),
            caps: Caps::empty()
                .with(cap::LARGE_FILES)
                .with(cap::TEXT_ENCODING),
            hope: None,
            mark_cleartext: false,
            trtp_login: hxd_session::TrtpLogin::Verify,
            stamp_queued: true,
            news: Default::default(),
        }),
        files: Some(service.clone()),
        banner: None,
        device_proof: None,
    };
    let ng_ctx = NgCtx {
        core: core.clone(),
        auth,
        cfg: Arc::new(NgConfig {
            server_name: "files".into(),
            caps: vec!["files".into()],
            ..Default::default()
        }),
        registry: Arc::new(Registry::new()),
        identity: None,
        tunnel: None,
        enroll: None,
        files: Some(service.clone()),
        registrar: None,
        push: None,
        banner: None,
        metrics: None,
    };
    let legacy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let transfer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = Running {
        legacy: legacy.local_addr().unwrap(),
        ng: ng.local_addr().unwrap(),
        htxf: transfer.local_addr().unwrap(),
        _temp: temp,
    };
    tokio::spawn(hxd_session::serve(legacy, legacy_ctx));
    tokio::spawn(hxd_ng_session::serve(ng, ng_ctx));
    tokio::spawn(hxd_files::serve_htxf(
        transfer,
        service.transfers.clone(),
        core,
        HtxfTimeouts {
            handshake: Duration::from_secs(5),
            idle: service.idle_timeout,
        },
    ));
    running
}

struct Legacy {
    stream: TcpStream,
    trans: u32,
}

fn xor(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|byte| !byte).collect()
}

impl Legacy {
    async fn login(address: SocketAddr, large: bool) -> Self {
        let mut chunks = vec![(tag::VERSION, 195u16.to_be_bytes().to_vec())];
        if large {
            chunks.push((
                tag::CAPABILITIES,
                Caps::empty().with(cap::LARGE_FILES).to_wire(),
            ));
        }
        Self::connect(address, chunks).await
    }

    async fn login_as(address: SocketAddr, login: &str, password: &str) -> Self {
        Self::connect(
            address,
            vec![
                (tag::VERSION, 195u16.to_be_bytes().to_vec()),
                (tag::LOGIN, xor(login.as_bytes())),
                (tag::PASSWORD, xor(password.as_bytes())),
            ],
        )
        .await
    }

    async fn connect(address: SocketAddr, chunks: Vec<(u16, Vec<u8>)>) -> Self {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(b"TRTPHOTL\0\x01\0\x02").await.unwrap();
        let mut magic = [0; 8];
        stream.read_exact(&mut magic).await.unwrap();
        stream
            .write_all(&pack_frame(LOGIN, 1, 0, &chunks))
            .await
            .unwrap();
        let mut client = Legacy { stream, trans: 1 };
        let reply = client.task(1).await;
        assert_eq!(reply.flag & 1, 0, "login succeeds");
        client
    }

    async fn request(&mut self, ty: u32, chunks: &[(u16, Vec<u8>)]) -> Frame {
        self.trans += 1;
        let trans = self.trans;
        self.stream
            .write_all(&pack_frame(ty, trans, 0, chunks))
            .await
            .unwrap();
        self.task(trans).await
    }

    /// The next frame of type `ty` the server sends unasked.
    async fn pushed(&mut self, ty: u32) -> Frame {
        loop {
            let frame = timeout(Duration::from_secs(5), read_frame(&mut self.stream))
                .await
                .unwrap()
                .unwrap();
            if frame.ty == ty {
                return frame;
            }
        }
    }

    async fn task(&mut self, trans: u32) -> Frame {
        loop {
            let frame = timeout(Duration::from_secs(5), read_frame(&mut self.stream))
                .await
                .unwrap()
                .unwrap();
            if frame.ty == TASK && frame.trans == trans {
                return frame;
            }
        }
    }
}

fn field(frame: &Frame, wanted: u16) -> Option<Vec<u8>> {
    frame
        .chunks()
        .find(|chunk| chunk.tag == wanted)
        .map(|chunk| chunk.data.to_vec())
}

fn listed_names(listing: &Frame) -> Vec<Vec<u8>> {
    listing
        .chunks()
        .filter(|chunk| chunk.tag == LIST_ENTRY)
        .map(|chunk| chunk.data[20..].to_vec())
        .collect()
}

/// A DIR field naming the folders `path` spells, below the root.
fn dir_path(path: &[&[u8]]) -> Vec<u8> {
    let mut out = (path.len() as u16).to_be_bytes().to_vec();
    for name in path {
        out.extend_from_slice(&[0, 0, name.len() as u8]);
        out.extend_from_slice(name);
    }
    out
}

/// A DIR field naming one folder below the root.
fn dir(name: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 1, 0, 0, name.len() as u8];
    out.extend_from_slice(name);
    out
}

/// Opens a transfer connection, sends the handshake, and reads until the
/// server closes it.
async fn transfer(address: SocketAddr, preamble: htxf::Preamble) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&preamble.encode().unwrap()).await.unwrap();
    let mut bytes = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    bytes
}

/// The handshake a classic client sends for a download: the protocol puts
/// 0 in its Data size.
fn classic_download(reference: u32) -> htxf::Preamble {
    htxf::Preamble {
        reference,
        transfer_len: 0,
        type_code: 0,
        flags: 0,
        resume_digest: None,
    }
}

#[tokio::test]
async fn classic_hides_oversized_files_while_large_file_resume_is_exact() {
    let server = start().await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let denied = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"denied".to_vec()),
                (tag::HTXF_SIZE, 1u32.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_ne!(denied.flag & 1, 0);
    let listing = classic.request(FILE_LIST, &[]).await;
    assert_eq!(
        listed_names(&listing),
        [
            b"docs".to_vec(),
            b"fixed.txt".to_vec(),
            b"hello.txt".to_vec()
        ]
    );
    assert!(listing.chunks().all(|chunk| chunk.tag != tag::FILESIZE64));
    let ordinary = classic
        .request(FILE_GET, &[(tag::FILE_NAME, b"hello.txt".to_vec())])
        .await;
    assert!(ordinary.chunks().all(|chunk| chunk.tag != tag::XFERSIZE64));
    let reference =
        u32::from_be_bytes(field(&ordinary, tag::HTXF_REF).unwrap().try_into().unwrap());
    let transfer_len = u32::from_be_bytes(
        field(&ordinary, tag::HTXF_SIZE)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bytes = transfer(server.htxf, classic_download(reference)).await;
    assert!(bytes.windows(11).any(|window| window == b"hello world"));
    assert_eq!(bytes.len(), transfer_len as usize);

    // A reference is single-use.
    assert!(transfer(server.htxf, classic_download(reference))
        .await
        .is_empty());

    // mhxd's own client echoes the transfer size in the handshake instead.
    let again = classic
        .request(FILE_GET, &[(tag::FILE_NAME, b"hello.txt".to_vec())])
        .await;
    let reference = u32::from_be_bytes(field(&again, tag::HTXF_REF).unwrap().try_into().unwrap());
    let bytes = transfer(
        server.htxf,
        htxf::Preamble {
            transfer_len: u64::from(transfer_len),
            ..classic_download(reference)
        },
    )
    .await;
    assert!(bytes.windows(11).any(|window| window == b"hello world"));

    let guessed = classic
        .request(FILE_GET, &[(tag::FILE_NAME, b"huge.bin".to_vec())])
        .await;
    assert_ne!(
        guessed.flag & 1,
        0,
        "an invisible large file stays inaccessible"
    );

    let mut capable = Legacy::login(server.legacy, true).await;
    // Large files negotiated, a handshake without LARGE_FILE still
    // downloads what 32 bits can carry, as GtkHx sends it, and nothing
    // larger.
    for (name, served) in [(&b"hello.txt"[..], true), (b"huge.bin", false)] {
        let get = capable
            .request(FILE_GET, &[(tag::FILE_NAME, name.to_vec())])
            .await;
        let reference = u32::from_be_bytes(field(&get, tag::HTXF_REF).unwrap().try_into().unwrap());
        let bytes = transfer(server.htxf, classic_download(reference)).await;
        assert_eq!(bytes.windows(11).any(|w| w == b"hello world"), served);
        assert_eq!(bytes.is_empty(), !served);
    }
    let listing = capable.request(FILE_LIST, &[]).await;
    let chunks: Vec<_> = listing.chunks().collect();
    let huge = chunks
        .windows(2)
        .find(|pair| pair[0].tag == LIST_ENTRY && pair[0].data[20..] == *b"huge.bin")
        .expect("large entry and adjacent companion");
    assert_eq!(huge[1].tag, tag::FILESIZE64);
    assert_eq!(
        u64::from_be_bytes(huge[1].data.try_into().unwrap()),
        HUGE_SIZE
    );

    let info = capable
        .request(FILE_GET_INFO, &[(tag::FILE_NAME, b"huge.bin".to_vec())])
        .await;
    let info_chunks: Vec<_> = info.chunks().collect();
    let sizes = info_chunks
        .windows(2)
        .find(|pair| pair[0].tag == tag::FILE_SIZE)
        .expect("clamped file size and adjacent exact companion");
    assert_eq!(sizes[0].as_uint(), u32::MAX);
    assert_eq!(sizes[1].tag, tag::FILESIZE64);
    assert_eq!(
        u64::from_be_bytes(sizes[1].data.try_into().unwrap()),
        HUGE_SIZE
    );

    // Resuming at the very end is a finished download asking again: the
    // transfer carries the headers and nothing else.
    let eof_resume = capable
        .request(
            FILE_GET,
            &[
                (tag::FILE_NAME, b"huge.bin".to_vec()),
                (tag::OFFSET64, HUGE_SIZE.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(eof_resume.flag & 1, 0);
    let reference = u32::from_be_bytes(
        field(&eof_resume, tag::HTXF_REF)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let headers_only = u64::from_be_bytes(
        field(&eof_resume, tag::XFERSIZE64)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bytes = transfer(
        server.htxf,
        htxf::Preamble {
            flags: htxf::FLAG_LARGE_FILE,
            ..classic_download(reference)
        },
    )
    .await;
    assert_eq!(bytes.len() as u64, headers_only);
    assert_eq!(&bytes[bytes.len() - 16..bytes.len() - 12], b"MACR");

    let offset = HUGE_SIZE - 5;
    let get = capable
        .request(
            FILE_GET,
            &[
                (tag::FILE_NAME, b"huge.bin".to_vec()),
                (tag::OFFSET64, offset.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(get.flag & 1, 0);
    let reference = u32::from_be_bytes(field(&get, tag::HTXF_REF).unwrap().try_into().unwrap());
    assert_eq!(
        field(&get, tag::OFFSET64).map(|data| u64::from_be_bytes(data.try_into().unwrap())),
        Some(offset)
    );
    let bytes = transfer(
        server.htxf,
        htxf::Preamble {
            flags: htxf::FLAG_LARGE_FILE,
            ..classic_download(reference)
        },
    )
    .await;
    assert!(bytes.windows(5).any(|window| window == b"world"));
    assert_eq!(&bytes[bytes.len() - 16..bytes.len() - 12], b"MACR");
}

#[tokio::test]
async fn classic_resume_folders_and_get_info_follow_the_reference() {
    let server = start().await;
    let mut classic = Legacy::login(server.legacy, false).await;

    let resume = rflt::encode(rflt::Resume {
        data: 6,
        resource: 0,
    })
    .to_vec();
    let get = classic
        .request(
            FILE_GET,
            &[
                (tag::FILE_NAME, b"hello.txt".to_vec()),
                (tag::RFLT, resume.clone()),
            ],
        )
        .await;
    assert_eq!(get.flag & 1, 0);
    let reference = u32::from_be_bytes(field(&get, tag::HTXF_REF).unwrap().try_into().unwrap());
    let bytes = transfer(server.htxf, classic_download(reference)).await;
    // The name rides in the INFO fork, so look for the whole file instead.
    assert!(bytes.windows(5).any(|window| window == b"world"));
    assert!(!bytes.windows(11).any(|window| window == b"hello world"));

    let refused = classic
        .request(
            FILE_GET,
            &[(tag::FILE_NAME, b"fixed.txt".to_vec()), (tag::RFLT, resume)],
        )
        .await;
    assert_ne!(
        refused.flag & 1,
        0,
        "a file that cannot start mid-way refuses the resume in its reply"
    );

    let listing = classic.request(FILE_LIST, &[]).await;
    let folder = listing
        .chunks()
        .find(|chunk| chunk.tag == LIST_ENTRY && chunk.data[20..] == *b"docs")
        .expect("the folder is listed");
    assert_eq!(&folder.data[..4], b"fldr");
    assert_eq!(
        u32::from_be_bytes(folder.data[8..12].try_into().unwrap()),
        1,
        "a folder's size is its child count"
    );
    let inside = classic
        .request(FILE_LIST, &[(tag::DIR, dir(b"docs"))])
        .await;
    assert_eq!(listed_names(&inside), [b"guide.txt".to_vec()]);
    let nested = classic
        .request(
            FILE_GET_INFO,
            &[
                (tag::FILE_NAME, b"guide.txt".to_vec()),
                (tag::DIR, dir(b"docs")),
            ],
        )
        .await;
    assert_eq!(
        field(&nested, tag::FILE_COMMENT).as_deref(),
        Some(b"inside a folder".as_slice())
    );

    let folder_info = classic
        .request(FILE_GET_INFO, &[(tag::FILE_NAME, b"docs".to_vec())])
        .await;
    assert_eq!(folder_info.flag & 1, 0, "Get Info answers for a folder");
    assert_eq!(
        field(&folder_info, tag::FILE_TYPE).as_deref(),
        Some(b"fldr".as_slice())
    );
    assert_eq!(
        field(&folder_info, tag::FILE_CREATOR).as_deref(),
        Some(b"n/a ".as_slice())
    );
    assert_eq!(
        field(&folder_info, tag::FILE_ICON).as_deref(),
        Some(b"fldr".as_slice())
    );
    assert_eq!(
        field(&folder_info, tag::FILE_SIZE).as_deref(),
        Some(1u32.to_be_bytes().as_slice())
    );

    let file_info = classic
        .request(FILE_GET_INFO, &[(tag::FILE_NAME, b"hello.txt".to_vec())])
        .await;
    assert_eq!(
        field(&file_info, tag::FILE_ICON).as_deref(),
        Some(b"TEXT".as_slice())
    );
    assert!(
        file_info.chunks().all(|chunk| chunk.tag != tag::FILESIZE64),
        "a classic client gets no 64-bit companion"
    );
}

#[tokio::test]
async fn the_transfer_option_alone_makes_a_download_a_preview() {
    let server = start().await;
    let option = |value: u16| (tag::FILE_PREVIEW, value.to_be_bytes().to_vec());
    let resume = |data: u32| {
        let record = rflt::encode(rflt::Resume { data, resource: 0 });
        (tag::RFLT, record.to_vec())
    };
    // Hotline's own client previews with 2 and mhxd's with 1, which it
    // resumes with an RFLT; a resume without the option is a flattened
    // object, from 0 if the RFLT says so.
    for (large, asked, framed, data) in [
        (false, vec![option(2)], false, b"hello world".as_slice()),
        (false, vec![option(1), resume(6)], false, b"world"),
        (false, vec![option(2), resume(6)], false, b"world"),
        (
            true,
            vec![option(2), (tag::OFFSET64, 6u64.to_be_bytes().to_vec())],
            false,
            b"world",
        ),
        (false, vec![resume(0)], true, b"hello world"),
    ] {
        let mut classic = Legacy::login(server.legacy, large).await;
        let mut chunks = vec![(tag::FILE_NAME, b"hello.txt".to_vec())];
        chunks.extend(asked);
        let get = classic.request(FILE_GET, &chunks).await;
        assert_eq!(get.flag & 1, 0);
        let bytes = transfer(server.htxf, classic_download(reference_of(&get))).await;
        assert_eq!(
            field(&get, tag::HTXF_SIZE).as_deref(),
            Some((bytes.len() as u32).to_be_bytes().as_slice())
        );
        if framed {
            assert!(bytes.starts_with(b"FILP"));
            assert!(bytes.windows(data.len()).any(|window| window == data));
        } else {
            assert_eq!(bytes, data);
        }
    }
}

#[tokio::test]
async fn browsing_needs_no_access_bit_but_downloading_does() {
    let server = start().await;
    let mut browser = Legacy::login_as(server.legacy, "browser", "pw").await;
    let listing = browser.request(FILE_LIST, &[]).await;
    assert_eq!(listing.flag & 1, 0);
    assert!(!listed_names(&listing).is_empty());
    let info = browser
        .request(FILE_GET_INFO, &[(tag::FILE_NAME, b"hello.txt".to_vec())])
        .await;
    assert_eq!(info.flag & 1, 0);
    let get = browser
        .request(FILE_GET, &[(tag::FILE_NAME, b"hello.txt".to_vec())])
        .await;
    assert_ne!(get.flag & 1, 0);

    let mut ws = ng_login(
        server.ng,
        json!({"login": "browser", "password": "pw", "nick": "Browser"}),
    )
    .await;
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert!(listed["ok"]["entries"].is_array());
    let info = ng_request(&mut ws, 3, "files_info", json!({"path": "hello.txt"})).await;
    assert_eq!(info["ok"]["size"], "11");
    let download = ng_request(&mut ws, 4, "files_download", json!({"path": "hello.txt"})).await;
    assert_eq!(download["error"]["code"], "access_denied");
}

#[tokio::test]
async fn listing_and_get_info_are_separate_extras() {
    let server = start().await;
    let hello = [(tag::FILE_NAME, b"hello.txt".to_vec())];

    let mut nolist = Legacy::login_as(server.legacy, "nolist", "pw").await;
    assert_ne!(nolist.request(FILE_LIST, &[]).await.flag & 1, 0);
    assert_eq!(nolist.request(FILE_GET_INFO, &hello).await.flag & 1, 0);
    let mut noinfo = Legacy::login_as(server.legacy, "noinfo", "pw").await;
    assert_eq!(noinfo.request(FILE_LIST, &[]).await.flag & 1, 0);
    assert_ne!(noinfo.request(FILE_GET_INFO, &hello).await.flag & 1, 0);
    assert_eq!(
        noinfo.request(FILE_GET, &hello).await.flag & 1,
        0,
        "downloading is its own question"
    );

    for (login, list, info) in [("nolist", false, true), ("noinfo", true, false)] {
        let mut ws = ng_login(
            server.ng,
            json!({"login": login, "password": "pw", "nick": login}),
        )
        .await;
        let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
        assert_eq!(listed.get("ok").is_some(), list, "{login}: {listed}");
        let answer = ng_request(&mut ws, 3, "files_info", json!({"path": "hello.txt"})).await;
        assert_eq!(answer.get("ok").is_some(), info, "{login}: {answer}");
    }

    // The roster does not carry the extras, so a resumed session reads
    // them again from its account.
    let url = format!("ws://{}/", server.ng);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let login = ng_request(
        &mut ws,
        1,
        "login",
        json!({"login": "nolist", "password": "pw", "nick": "nolist"}),
    )
    .await;
    let (session, token) = (
        login["ok"]["session"].as_str().unwrap().to_owned(),
        login["ok"]["token"].as_str().unwrap().to_owned(),
    );
    drop(ws);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let resumed = ng_request(
        &mut ws,
        1,
        "resume",
        json!({"session": session, "token": token, "last_seq": 0}),
    )
    .await;
    assert!(resumed.get("ok").is_some(), "{resumed}");
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert_eq!(listed["error"]["code"], "access_denied");
    let answer = ng_request(&mut ws, 3, "files_info", json!({"path": "hello.txt"})).await;
    assert!(answer.get("ok").is_some(), "{answer}");
}

#[tokio::test]
async fn a_resumed_session_reads_its_extras_again_under_its_mask() {
    let temp = tempfile::tempdir().unwrap();
    let source = Arc::new(LocalFileSource::open(temp.path(), LocalLimits::default()).unwrap());
    let service = Arc::new(FileService::new(
        source.clone(),
        Some(source),
        transfers(),
        downloads(),
        IDLE,
    ));
    let core = Arc::new(Core::new());
    let server = run_service_with(service, "read_chat = true\n", core.clone()).await;
    let url = format!("ws://{}/", server.ng);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let login = ng_request(
        &mut ws,
        1,
        "login",
        json!({"login": "browser", "password": "pw", "nick": "Browser"}),
    )
    .await;
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert!(listed.get("ok").is_some(), "{listed}");
    let uid = login["ok"]["self"]["uid"].as_u64().unwrap() as u16;
    let mut mask = DenyMask::default();
    mask.extra.file_list = true;
    assert!(core.set_session_mask(uid, mask));
    let (session, token) = (
        login["ok"]["session"].as_str().unwrap().to_owned(),
        login["ok"]["token"].as_str().unwrap().to_owned(),
    );
    drop(ws);
    // From before the mask's account_changed, so nothing is replayed and
    // only the resume's own read of the account can refuse.
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let resumed = ng_request(
        &mut ws,
        1,
        "resume",
        json!({"session": session, "token": token, "last_seq": 0}),
    )
    .await;
    assert_eq!(resumed["error"]["code"], "resync_required", "{resumed}");
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert_eq!(listed["error"]["code"], "access_denied", "{listed}");
}

#[tokio::test]
async fn ng_lists_decimal_sizes_and_proxies_full_and_ranged_downloads() {
    let server = start().await;
    let mut ws = ng_login(server.ng, json!({"nick": "reader"})).await;
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    let entries = listed["ok"]["entries"].as_array().unwrap();
    let huge = entries
        .iter()
        .find(|entry| entry["name"] == "huge.bin")
        .unwrap();
    assert_eq!(huge["size"], HUGE_SIZE.to_string());
    let docs = entries
        .iter()
        .find(|entry| entry["name"] == "docs")
        .unwrap();
    assert_eq!(docs["kind"], "folder");
    assert_eq!(docs["size"], "1");

    let prepared = ng_request(&mut ws, 3, "files_download", json!({"path": "hello.txt"})).await;
    assert_eq!(prepared["ok"]["size"], "11");
    let path = prepared["ok"]["url"].as_str().unwrap();
    let full = http_get(server.ng, path, None).await;
    assert!(full.starts_with("HTTP/1.1 200 OK"));
    assert!(full.contains("accept-ranges: bytes"));
    assert!(full.contains(
        "content-disposition: attachment; filename=\"hello.txt\"; filename*=UTF-8''hello.txt"
    ));
    assert!(full.ends_with("hello world"));

    let open_ended = http_get(server.ng, path, Some("bytes=6-")).await;
    assert!(open_ended.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(open_ended.contains("content-range: bytes 6-10/11"));
    assert!(open_ended.ends_with("\r\n\r\nworld"));
    let suffix = http_get(server.ng, path, Some("bytes=-5")).await;
    assert!(suffix.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(suffix.contains("content-range: bytes 6-10/11"));
    assert!(suffix.ends_with("\r\n\r\nworld"));
    let bounded = http_get(server.ng, path, Some("bytes=0-4")).await;
    assert!(bounded.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(bounded.contains("content-range: bytes 0-4/11"));
    assert!(bounded.contains("content-length: 5"));
    assert!(bounded.ends_with("\r\n\r\nhello"));
    let past_the_end = http_get(server.ng, path, Some("bytes=11-")).await;
    assert!(past_the_end.starts_with("HTTP/1.1 416 Range Not Satisfiable"));
    assert!(past_the_end.contains("content-range: bytes */11"));

    // Anything else is ignored, and the whole file comes back.
    for headers in [
        "Range: bytes=0-\r\nRange: bytes=6-\r\n",
        "Range: bytes=0-1,4-5\r\n",
        "Range: bytes=+5-\r\n",
        "Range: pages=1-\r\n",
    ] {
        let ignored = http_get_headers(server.ng, path, headers).await;
        assert!(ignored.starts_with("HTTP/1.1 200 OK"), "{headers}");
        assert!(ignored.ends_with("hello world"), "{headers}");
    }

    let fixed = ng_request(&mut ws, 4, "files_download", json!({"path": "fixed.txt"})).await;
    let fixed_path = fixed["ok"]["url"].as_str().unwrap();
    let fixed_full = http_get(server.ng, fixed_path, None).await;
    assert!(!fixed_full.contains("accept-ranges:"));
    let fixed_range = http_get(server.ng, fixed_path, Some("bytes=6-")).await;
    assert!(
        fixed_range.starts_with("HTTP/1.1 200 OK"),
        "a file without ranges ignores the header"
    );
    assert!(fixed_range.ends_with("hello world"));

    ng_request(&mut ws, 5, "logout", json!({})).await;
    let stale = http_get(server.ng, path, None).await;
    assert!(stale.starts_with("HTTP/1.1 404 Not Found"));
}

#[tokio::test]
async fn ng_previews_are_drawn_again_or_decoded_text() {
    let root = tempfile::tempdir().unwrap();
    let mut photo = image::RgbImage::new(2048, 1024);
    for (x, y, pixel) in photo.enumerate_pixels_mut() {
        *pixel = image::Rgb([(x % 256) as u8, (y % 256) as u8, 0x30]);
    }
    photo.save(root.path().join("photo.png")).unwrap();
    let notes = "line\r\n".repeat(50_000);
    std::fs::write(root.path().join("notes.txt"), &notes).unwrap();
    std::fs::write(root.path().join("blob.bin"), b"\x00\x01binary").unwrap();
    std::fs::create_dir(root.path().join("folder")).unwrap();
    std::fs::create_dir(root.path().join("Drop Box")).unwrap();
    std::fs::write(root.path().join("Drop Box/inside.txt"), b"private").unwrap();
    let mut mp4 = b"\0\0\0\x18ftypisom\0\0\x02\0isomiso2".to_vec();
    mp4.resize(4096, 0);
    std::fs::write(root.path().join("clip.mp4"), &mp4).unwrap();
    let mut webm = b"\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\x82\x84webm".to_vec();
    webm.resize(4096, 0);
    std::fs::write(root.path().join("clip.bin"), &webm).unwrap();
    let source = Arc::new(LocalFileSource::open(root.path(), LocalLimits::default()).unwrap());
    let mut service = FileService::new(source, None, transfers(), downloads(), IDLE);
    service.image_previews = Some(hxd_files::ImagePreviews::new(
        Arc::new(hxd_media::Codec::new(hxd_core::CodecLimits {
            max_bytes: 16 << 20,
            max_pixels: 2048 * 1024,
            ..Default::default()
        })),
        16 << 20,
        1024,
        2,
    ));
    let server = run_service(
        Arc::new(service),
        "download_files = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/", server.ng))
        .await
        .unwrap();
    let login = ng_request(&mut ws, 1, "login", json!({"nick": "reader"})).await;
    assert_eq!(
        login["ok"]["files"]["previews"],
        json!(["image", "text", "video"])
    );

    let image = ng_request(&mut ws, 2, "files_preview", json!({"path": "photo.png"})).await;
    assert_eq!(image["ok"]["kind"], "image", "{image}");
    assert_eq!(image["ok"]["media_type"], "image/png");
    assert_eq!(
        (image["ok"]["width"].clone(), image["ok"]["height"].clone()),
        (json!(1024), json!(512))
    );
    let served = http_get_bytes(server.ng, image["ok"]["url"].as_str().unwrap(), "").await;
    let split = served.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&served[..split]).to_lowercase();
    assert!(head.contains("content-type: image/png"), "{head}");
    assert!(head.contains("x-content-type-options: nosniff"), "{head}");
    let drawn = image::load_from_memory(&served[split + 4..]).unwrap();
    assert_eq!((drawn.width(), drawn.height()), (1024, 512));

    let text = ng_request(&mut ws, 3, "files_preview", json!({"path": "notes.txt"})).await;
    assert_eq!(text["ok"]["kind"], "text", "{text}");
    assert_eq!(text["ok"]["truncated"], true);
    assert_eq!(text["ok"]["size"], notes.len().to_string());
    let served = http_get(server.ng, text["ok"]["url"].as_str().unwrap(), None).await;
    let (head, body) = served.split_once("\r\n\r\n").unwrap();
    assert!(
        head.contains("content-type: text/plain; charset=utf-8"),
        "{head}"
    );
    assert!(body.starts_with("line\nline\n") && !body.contains('\r'));
    assert!(body.len() < hxd_files::TEXT_BYTES as usize);

    // A video is the file itself, as its container says it is and in
    // ranges, whatever its name.
    for (id, path, media_type) in [(6, "clip.mp4", "video/mp4"), (7, "clip.bin", "video/webm")] {
        let video = ng_request(&mut ws, id, "files_preview", json!({"path": path})).await;
        assert_eq!(video["ok"]["kind"], "video", "{video}");
        assert_eq!(video["ok"]["media_type"], media_type);
        let url = video["ok"]["url"].as_str().unwrap();
        let served = http_get_bytes(server.ng, url, "Range: bytes=0-3\r\n").await;
        let split = served.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&served[..split]).to_lowercase();
        assert!(head.starts_with("http/1.1 206"), "{head}");
        assert!(
            head.contains(&format!("content-type: {media_type}")),
            "{head}"
        );
        assert_eq!(
            served[split + 4..],
            *if id == 6 { &mp4[..4] } else { &webm[..4] }
        );
    }

    for (id, path, code) in [
        (4, "blob.bin", "unsupported"),
        (5, "folder", "not_file"),
        (8, "Drop Box/inside.txt", "access_denied"),
    ] {
        let refused = ng_request(&mut ws, id, "files_preview", json!({"path": path})).await;
        assert_eq!(refused["error"]["code"], code, "{refused}");
    }
    let mut browser = ng_login(
        server.ng,
        json!({"login": "browser", "password": "pw", "nick": "Browser"}),
    )
    .await;
    let refused = ng_request(
        &mut browser,
        2,
        "files_preview",
        json!({"path": "notes.txt"}),
    )
    .await;
    assert_eq!(refused["error"]["code"], "access_denied", "{refused}");

    // A preview's token ends with the session that asked for it.
    let url = text["ok"]["url"].as_str().unwrap().to_owned();
    ng_request(&mut ws, 9, "logout", json!({})).await;
    assert!(http_get(server.ng, &url, None)
        .await
        .starts_with("HTTP/1.1 404"));
}

/// One piece of an ng upload: the response's head and body.
async fn put_piece(
    address: SocketAddr,
    url: &str,
    range: Option<String>,
    digest: Option<&str>,
    body: &[u8],
) -> String {
    let mut headers = format!("Content-Length: {}\r\n", body.len());
    if let Some(range) = range {
        headers.push_str(&format!("Content-Range: {range}\r\n"));
    }
    if let Some(digest) = digest {
        headers.push_str(&format!("Upload-Digest: {digest}\r\n"));
    }
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("PUT {url} HTTP/1.1\r\nHost: {address}\r\n{headers}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    stream.write_all(body).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8(response).unwrap().to_lowercase()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn an_ng_upload_arrives_in_pieces_and_resumes_on_a_new_session() {
    let (server, root, _source) = start_local().await;
    let data: Vec<u8> = (0..300u32).map(|i| (i * 7) as u8).collect();
    let mut ws = ng_login(server.ng, json!({"nick": "up"})).await;
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert_eq!(listed["ok"]["uploadable"], true, "{listed}");

    let begun = ng_request(
        &mut ws,
        3,
        "files_upload",
        json!({"path": "a.bin", "size": "300"}),
    )
    .await;
    assert_eq!(begun["ok"]["offset"], "0", "{begun}");
    assert_eq!(begun["ok"]["piece"], hxd_files::PIECE.to_string());
    let url = begun["ok"]["url"].as_str().unwrap().to_owned();
    let piece = |a: usize, b: usize| {
        (
            Some(format!("bytes {a}-{}/300", b - 1)),
            data[a..b].to_vec(),
        )
    };
    let (range, body) = piece(0, 100);
    let sent = put_piece(server.ng, &url, range, None, &body).await;
    assert!(
        sent.starts_with("http/1.1 204") && sent.contains("upload-offset: 100"),
        "{sent}"
    );
    // Not where the partial is: told where it is.
    let (range, body) = piece(50, 150);
    let sent = put_piece(server.ng, &url, range, None, &body).await;
    assert!(
        sent.starts_with("http/1.1 409") && sent.contains("upload-offset: 100"),
        "{sent}"
    );
    let (range, body) = piece(100, 200);
    assert!(put_piece(server.ng, &url, range, None, &body)
        .await
        .starts_with("http/1.1 204"));
    assert!(
        !root.path().join("a.bin").exists(),
        "nothing is published before the last piece"
    );

    // The session ends, and its upload with it; the partial stays.
    ng_request(&mut ws, 4, "logout", json!({})).await;
    let (range, body) = piece(200, 300);
    assert!(put_piece(server.ng, &url, range, None, &body)
        .await
        .starts_with("http/1.1 404"));

    let mut ws = ng_login(server.ng, json!({"nick": "up"})).await;
    let quoted = ng_request(
        &mut ws,
        2,
        "files_upload",
        json!({"path": "a.bin", "size": "300"}),
    )
    .await;
    assert_eq!(quoted["ok"]["offset"], "200", "{quoted}");
    let digest = hxfiles_xfer::resume_digest::encode(200, &data[..200]).unwrap();
    assert_eq!(quoted["ok"]["digest"], hex(&digest));
    let url = quoted["ok"]["url"].as_str().unwrap().to_owned();
    // A first piece must echo the digest it was quoted.
    let other = hxfiles_xfer::resume_digest::encode(200, &[0; 200]).unwrap();
    let (range, body) = piece(200, 300);
    let sent = put_piece(server.ng, &url, range.clone(), Some(&hex(&other)), &body).await;
    assert!(sent.starts_with("http/1.1 409"), "{sent}");
    let sent = put_piece(server.ng, &url, range, Some(&hex(&digest)), &body).await;
    assert!(
        sent.starts_with("http/1.1 201") && sent.contains(r#""path":"a.bin""#),
        "{sent}"
    );
    assert_eq!(std::fs::read(root.path().join("a.bin")).unwrap(), data);

    let again = ng_request(
        &mut ws,
        3,
        "files_upload",
        json!({"path": "a.bin", "size": "300"}),
    )
    .await;
    assert_eq!(again["error"]["code"], "already_exists", "{again}");
    let empty = ng_request(
        &mut ws,
        4,
        "files_upload",
        json!({"path": "empty.txt", "size": "0", "comment": "nothing"}),
    )
    .await;
    let url = empty["ok"]["url"].as_str().unwrap();
    assert!(put_piece(server.ng, url, None, None, b"")
        .await
        .starts_with("http/1.1 201"));
    let info = ng_request(&mut ws, 5, "files_info", json!({"path": "empty.txt"})).await;
    assert_eq!(
        (info["ok"]["size"].as_str(), info["ok"]["comment"].as_str()),
        (Some("0"), Some("nothing"))
    );

    // Asked to start over, it is quoted nothing; and a file past the
    // area's limit is refused before anything is reserved.
    let b = ng_request(
        &mut ws,
        6,
        "files_upload",
        json!({"path": "b.bin", "size": "300"}),
    )
    .await;
    let url = b["ok"]["url"].as_str().unwrap().to_owned();
    let (range, body) = piece(0, 100);
    assert!(put_piece(server.ng, &url, range, None, &body)
        .await
        .starts_with("http/1.1 204"));
    let quoted = ng_request(
        &mut ws,
        7,
        "files_upload",
        json!({"path": "b.bin", "size": "300"}),
    )
    .await;
    assert_eq!(quoted["ok"]["offset"], "100", "{quoted}");
    let fresh = ng_request(
        &mut ws,
        8,
        "files_upload",
        json!({"path": "b.bin", "size": "300", "fresh": true}),
    )
    .await;
    assert_eq!(fresh["ok"]["offset"], "0", "{fresh}");
    let huge = ng_request(
        &mut ws,
        9,
        "files_upload",
        json!({"path": "c.bin", "size": u64::MAX.to_string()}),
    )
    .await;
    assert_eq!(huge["error"]["code"], "too_large", "{huge}");
}

#[tokio::test]
async fn a_classic_upload_is_finished_over_the_ng_wire() {
    let (server, root, _source) = start_local().await;
    let mut capable = Legacy::login(server.legacy, true).await;
    let put = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"both.bin".to_vec()),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&put),
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"hello").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();

    // One account's partial, whichever wire began it.
    let mut ws = ng_login(server.ng, json!({"nick": "up"})).await;
    let quoted = ng_request(
        &mut ws,
        2,
        "files_upload",
        json!({"path": "both.bin", "size": "11"}),
    )
    .await;
    assert_eq!(quoted["ok"]["offset"], "5", "{quoted}");
    let digest = hxfiles_xfer::resume_digest::encode(5, b"hello").unwrap();
    let url = quoted["ok"]["url"].as_str().unwrap();
    let sent = put_piece(
        server.ng,
        url,
        Some("bytes 5-10/11".into()),
        Some(&hex(&digest)),
        b" world",
    )
    .await;
    assert!(sent.starts_with("http/1.1 201"), "{sent}");
    assert_eq!(
        std::fs::read(root.path().join("both.bin")).unwrap(),
        b"hello world"
    );
}

#[tokio::test]
async fn an_ng_upload_follows_fileputs_rules_for_drop_boxes_and_bits() {
    let (server, root, _source) =
        start_local_with("upload_files = true\nread_chat = true\nuse_any_name = true\n").await;
    std::fs::create_dir_all(root.path().join("Drop Box/inner")).unwrap();
    std::fs::write(root.path().join("Drop Box/x.txt"), b"old").unwrap();
    let mut ws = ng_login(server.ng, json!({"nick": "guest"})).await;
    let listed = ng_request(&mut ws, 2, "files_list", json!({})).await;
    assert_eq!(
        listed["ok"]["uploadable"], false,
        "only upload folders without upload_anywhere"
    );

    // Blind: one piece, never quoted, published under a free name.
    let blind = ng_request(
        &mut ws,
        3,
        "files_upload",
        json!({"path": "Drop Box/x.txt", "size": "3"}),
    )
    .await;
    assert_eq!(
        (
            blind["ok"]["offset"].as_str(),
            blind["ok"]["piece"].as_str()
        ),
        (Some("0"), Some("3")),
        "{blind}"
    );
    let url = blind["ok"]["url"].as_str().unwrap();
    let sent = put_piece(server.ng, url, Some("bytes 0-2/3".into()), None, b"new").await;
    assert!(sent.contains(r#""path":"drop box/x 2.txt""#), "{sent}");
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/x 2.txt")).unwrap(),
        b"new"
    );
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/x.txt")).unwrap(),
        b"old"
    );

    for (id, path, code) in [
        (4, "Drop Box/inner/y.txt", "not_found"),
        (5, "y.txt", "access_denied"),
        (6, "Missing Uploads/y.txt", "not_found"),
    ] {
        let refused = ng_request(
            &mut ws,
            id,
            "files_upload",
            json!({"path": path, "size": "1"}),
        )
        .await;
        assert_eq!(refused["error"]["code"], code, "{path}: {refused}");
    }
    let mut browser = ng_login(
        server.ng,
        json!({"login": "browser", "password": "pw", "nick": "Browser"}),
    )
    .await;
    let refused = ng_request(
        &mut browser,
        2,
        "files_upload",
        json!({"path": "Drop Box/z.txt", "size": "1"}),
    )
    .await;
    assert_eq!(refused["error"]["code"], "access_denied", "{refused}");
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn ng_login(address: SocketAddr, params: Value) -> Ws {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{address}/"))
        .await
        .unwrap();
    let login = ng_request(&mut ws, 1, "login", params).await;
    assert!(login.get("ok").is_some(), "{login}");
    ws
}

async fn ng_request(ws: &mut Ws, id: u64, req: &str, params: Value) -> Value {
    ws.send(Message::Text(
        json!({"id": id, "req": req, "params": params}).to_string(),
    ))
    .await
    .unwrap();
    reply(ws, id).await
}

#[tokio::test]
async fn an_upload_comment_is_stored_the_same_from_either_encoding() {
    let (server, _root, source) = start_local().await;
    let classic = Legacy::login(server.legacy, false).await;
    let utf8 = Legacy::connect(
        server.legacy,
        vec![
            (tag::VERSION, 195u16.to_be_bytes().to_vec()),
            (
                tag::CAPABILITIES,
                Caps::empty().with(cap::TEXT_ENCODING).to_wire(),
            ),
        ],
    )
    .await;
    // The same comment, each in its own client's bytes. The sidecar is
    // Mac Roman, so the cup, which it cannot spell, is stored as `?`.
    let comment = "caf\u{e9} \u{2615}";
    for (mut client, name, bytes) in [
        (classic, "classic.txt", hxproto::text::from_utf8(comment)),
        (utf8, "utf8.txt", comment.as_bytes().to_vec()),
    ] {
        let encoded = ffo::encode(
            &ffo::Metadata {
                name: b"ignored",
                type_code: *b"TEXT",
                creator: *b"ttxt",
                comment: &bytes,
                create_time: 0,
                modify_time: 0,
            },
            ffo::Forks {
                data_len: 2,
                data_offset: 0,
                resource_len: 0,
                resource_offset: 0,
            },
            false,
        )
        .unwrap();
        let mut object = encoded.prefix;
        object.extend_from_slice(b"hi");
        let put = client
            .request(
                FILE_PUT,
                &[
                    (tag::FILE_NAME, name.as_bytes().to_vec()),
                    (tag::HTXF_SIZE, (object.len() as u32).to_be_bytes().to_vec()),
                ],
            )
            .await;
        assert_eq!(put.flag & 1, 0);
        upload(server.htxf, reference_of(&put), object.len(), &object).await;
        let info = source
            .info(&hxd_core::FilePath::parse(name).unwrap())
            .await
            .unwrap();
        assert_eq!(info.comment.as_deref(), Some("caf\u{e9} ?"), "{name}");
    }
}

#[tokio::test]
async fn an_info_fork_may_end_after_the_name() {
    let (server, root, source) = start_local().await;
    let mut classic = Legacy::login(server.legacy, false).await;
    // The Nostalgia client and hlservd leave an empty comment's length out,
    // so 72 bytes, an empty name's fork, is the least taken.
    // (stored as, name in the INFO fork, bytes cut from its end, stored)
    for (name, wire_name, cut, stored) in [
        ("one.txt", &b"c"[..], 2, true),
        ("empty.txt", b"", 2, true),
        ("short.txt", b"", 3, false),
    ] {
        let encoded = ffo::encode(
            &ffo::Metadata {
                name: wire_name,
                type_code: *b"ZZZZ",
                creator: *b"zzzz",
                comment: b"",
                create_time: 0,
                modify_time: 0,
            },
            ffo::Forks {
                data_len: 2,
                data_offset: 0,
                resource_len: 0,
                resource_offset: 0,
            },
            false,
        )
        .unwrap();
        let mut object = encoded.prefix;
        let info_len = ffo::INFO_FIXED_LEN + wire_name.len() - cut;
        object.drain(40 + info_len..40 + info_len + cut);
        object[36..40].copy_from_slice(&(info_len as u32).to_be_bytes());
        object.extend_from_slice(b"hi");
        let put = classic
            .request(FILE_PUT, &[(tag::FILE_NAME, name.as_bytes().to_vec())])
            .await;
        assert_eq!(put.flag & 1, 0);
        upload(server.htxf, reference_of(&put), object.len(), &object).await;
        assert_eq!(root.path().join(name).exists(), stored, "{name}");
        if stored {
            let info = source
                .info(&hxd_core::FilePath::parse(name).unwrap())
                .await
                .unwrap();
            // Codes no extension maps to: the short fork was read.
            assert_eq!(info.type_code, Some(*b"ZZZZ"), "{name}");
            assert_eq!(info.creator_code, Some(*b"zzzz"), "{name}");
            assert_eq!(info.comment, None, "{name}");
        }
    }
}

#[tokio::test]
async fn local_file_put_preserves_forks_refuses_escape_and_resumes_large_raw_data() {
    let (server, root, source) = start_local().await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let encoded = ffo::encode(
        &ffo::Metadata {
            name: b"ignored-client-name",
            type_code: *b"BINA",
            creator: *b"TEST",
            comment: b"metadata",
            create_time: 5,
            modify_time: 7,
        },
        ffo::Forks {
            data_len: 5,
            data_offset: 0,
            resource_len: 4,
            resource_offset: 0,
        },
        false,
    )
    .unwrap();
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"upload.bin".to_vec()),
                (
                    tag::HTXF_SIZE,
                    (encoded.transfer_len as u32).to_be_bytes().to_vec(),
                ),
            ],
        )
        .await;
    assert_eq!(put.flag & 1, 0);
    let reference = put
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: encoded.transfer_len,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    transfer.write_all(&encoded.prefix).await.unwrap();
    transfer.write_all(b"hello").await.unwrap();
    transfer.write_all(&encoded.resource_header).await.unwrap();
    transfer.write_all(b"fork").await.unwrap();
    let mut ignored = Vec::new();
    transfer.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("upload.bin")).unwrap(),
        b"hello"
    );
    let info = source
        .info(&hxd_core::FilePath::parse("upload.bin").unwrap())
        .await
        .unwrap();
    assert_eq!(info.type_code, Some(*b"BINA"));
    assert_eq!(info.creator_code, Some(*b"TEST"));
    assert_eq!(info.resource_size, 4);
    assert_eq!(info.created, Some(5));
    assert_eq!(info.modified, Some(7));
    assert_eq!(info.comment.as_deref(), Some("metadata"));

    let data_only = ffo::encode(
        &ffo::Metadata {
            name: b"ignored",
            type_code: *b"BINA",
            creator: *b"TEST",
            comment: b"",
            create_time: 0,
            modify_time: 0,
        },
        ffo::Forks {
            data_len: 4,
            data_offset: 0,
            resource_len: 0,
            resource_offset: 0,
        },
        false,
    )
    .unwrap();
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"plain.bin".to_vec()),
                (
                    tag::HTXF_SIZE,
                    (data_only.transfer_len as u32).to_be_bytes().to_vec(),
                ),
            ],
        )
        .await;
    let reference = put
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: data_only.transfer_len,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    transfer.write_all(&data_only.prefix).await.unwrap();
    transfer.write_all(b"data").await.unwrap();
    transfer
        .write_all(&data_only.resource_header)
        .await
        .unwrap();
    let mut ignored = Vec::new();
    transfer.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("plain.bin")).unwrap(),
        b"data"
    );

    let get = classic
        .request(FILE_GET, &[(tag::FILE_NAME, b"upload.bin".to_vec())])
        .await;
    let reference = get
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let transfer_len = u64::from(
        get.chunks()
            .find(|chunk| chunk.tag == tag::HTXF_SIZE)
            .unwrap()
            .as_uint(),
    );
    let mut download = TcpStream::connect(server.htxf).await.unwrap();
    download
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    let mut downloaded = Vec::new();
    download.read_to_end(&mut downloaded).await.unwrap();
    assert!(downloaded.windows(5).any(|window| window == b"hello"));
    assert!(downloaded.ends_with(b"fork"));
    let rflt = hxfiles_xfer::rflt::encode(hxfiles_xfer::rflt::Resume {
        data: 5,
        resource: 2,
    });
    let resumed_get = classic
        .request(
            FILE_GET,
            &[
                (tag::FILE_NAME, b"upload.bin".to_vec()),
                (tag::RFLT, rflt.to_vec()),
            ],
        )
        .await;
    let reference = resumed_get
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let transfer_len = u64::from(
        resumed_get
            .chunks()
            .find(|chunk| chunk.tag == tag::HTXF_SIZE)
            .unwrap()
            .as_uint(),
    );
    let mut download = TcpStream::connect(server.htxf).await.unwrap();
    download
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len,
                type_code: 0,
                flags: 0,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    let mut downloaded = Vec::new();
    download.read_to_end(&mut downloaded).await.unwrap();
    assert!(downloaded.ends_with(b"rk"));

    let overwrite = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"upload.bin".to_vec()),
                (tag::HTXF_SIZE, 1u32.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_ne!(overwrite.flag & 1, 0);
    let escape = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"../escape".to_vec()),
                (tag::HTXF_SIZE, 1u32.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_ne!(escape.flag & 1, 0);
    assert!(!root.path().join("escape").exists());

    let mut capable = Legacy::login(server.legacy, true).await;
    let first = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"large.bin".to_vec()),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let reference = first
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"hello").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();
    assert!(!root.path().join("large.bin").exists());

    let resume = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"large.bin".to_vec()),
                (tag::FILE_PREVIEW, vec![0, 2]),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(resume.flag & 1, 0);
    assert_eq!(
        resume
            .chunks()
            .find(|chunk| chunk.tag == tag::OFFSET64)
            .map(|chunk| u64::from_be_bytes(chunk.data.try_into().unwrap())),
        Some(5)
    );
    let reference = resume
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    assert!(
        resume
            .chunks()
            .any(|chunk| chunk.tag == tag::PARTIAL_DIGEST),
        "a large-file resume quote carries its digest"
    );
    let flags = htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64 | htxf::FLAG_RESUME;
    let mut rejected = TcpStream::connect(server.htxf).await.unwrap();
    rejected
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 6,
                type_code: 0,
                flags,
                resume_digest: Some([0; htxf::RESUME_DIGEST_LEN]),
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    let mut ignored = Vec::new();
    rejected.read_to_end(&mut ignored).await.unwrap();
    assert!(!root.path().join("large.bin").exists());

    // The wrong digest spent that reference, so the client asks again.
    let resume = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"large.bin".to_vec()),
                (tag::FILE_PREVIEW, vec![0, 2]),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(resume.flag & 1, 0);
    let reference = resume
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let digest: [u8; htxf::RESUME_DIGEST_LEN] = resume
        .chunks()
        .find(|chunk| chunk.tag == tag::PARTIAL_DIGEST)
        .unwrap()
        .data
        .try_into()
        .unwrap();
    let mut resumed = TcpStream::connect(server.htxf).await.unwrap();
    resumed
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 6,
                type_code: 0,
                flags,
                resume_digest: Some(digest),
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    resumed.write_all(b" world").await.unwrap();
    let mut ignored = Vec::new();
    resumed.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("large.bin")).unwrap(),
        b"hello world"
    );

    // A large-file client may leave the 64-bit length off FILE_PUT and the
    // handshake alike when 32 bits carry it.
    let small = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"small.bin".to_vec()),
                (tag::HTXF_SIZE, 3u32.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert_eq!(small.flag & 1, 0);
    let reference = small
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut transfer = TcpStream::connect(server.htxf).await.unwrap();
    transfer
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 3,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    transfer.write_all(b"abc").await.unwrap();
    let mut ignored = Vec::new();
    transfer.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("small.bin")).unwrap(),
        b"abc"
    );

    // A client that turns a resume quote down sends the whole file, which
    // replaces the partial instead of extending it.
    let first = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"declined.bin".to_vec()),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let reference = first
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"stale").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();
    assert!(!root.path().join("declined.bin").exists());

    let quoted = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"declined.bin".to_vec()),
                (tag::FILE_PREVIEW, vec![0, 2]),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    assert!(quoted
        .chunks()
        .any(|chunk| chunk.tag == tag::PARTIAL_DIGEST));
    let reference = quoted
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut whole = TcpStream::connect(server.htxf).await.unwrap();
    whole
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    whole.write_all(b"fresh bytes").await.unwrap();
    let mut ignored = Vec::new();
    whole.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("declined.bin")).unwrap(),
        b"fresh bytes"
    );

    // A resume request may leave the size out. The reply then echoes no
    // remainder, and the handshake states what is left to send.
    let first = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"unsized.bin".to_vec()),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let reference = first
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"hello").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();

    let quoted = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"unsized.bin".to_vec()),
                (tag::FILE_PREVIEW, vec![0, 2]),
            ],
        )
        .await;
    assert_eq!(quoted.flag & 1, 0);
    assert!(!quoted.chunks().any(|chunk| chunk.tag == tag::HTXF_SIZE));
    assert_eq!(
        quoted
            .chunks()
            .find(|chunk| chunk.tag == tag::OFFSET64)
            .map(|chunk| u64::from_be_bytes(chunk.data.try_into().unwrap())),
        Some(5)
    );
    let digest: [u8; htxf::RESUME_DIGEST_LEN] = quoted
        .chunks()
        .find(|chunk| chunk.tag == tag::PARTIAL_DIGEST)
        .unwrap()
        .data
        .try_into()
        .unwrap();
    let reference = quoted
        .chunks()
        .find(|chunk| chunk.tag == tag::HTXF_REF)
        .unwrap()
        .as_uint();
    let mut resumed = TcpStream::connect(server.htxf).await.unwrap();
    resumed
        .write_all(
            &htxf::Preamble {
                reference,
                transfer_len: 6,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64 | htxf::FLAG_RESUME,
                resume_digest: Some(digest),
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    resumed.write_all(b" world").await.unwrap();
    let mut ignored = Vec::new();
    resumed.read_to_end(&mut ignored).await.unwrap();
    assert_eq!(
        std::fs::read(root.path().join("unsized.bin")).unwrap(),
        b"hello world"
    );
}

async fn reply(ws: &mut Ws, id: u64) -> Value {
    loop {
        let message = timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Text(text) = message {
            let value: Value = serde_json::from_str(&text).unwrap();
            if value["reply"] == id {
                return value;
            }
        }
    }
}

async fn http_get(address: SocketAddr, path: &str, range: Option<&str>) -> String {
    let range = range.map_or(String::new(), |value| format!("Range: {value}\r\n"));
    http_get_headers(address, path, &range).await
}

async fn http_get_headers(address: SocketAddr, path: &str, headers: &str) -> String {
    String::from_utf8(http_get_bytes(address, path, headers).await).unwrap()
}

async fn http_get_bytes(address: SocketAddr, path: &str, headers: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\n{headers}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    bytes
}

/// One folder download's connection, driven as a client drives it.
struct FolderDownload(TcpStream);

impl FolderDownload {
    async fn open(address: SocketAddr, reference: u32, type_code: u16) -> Self {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let preamble = htxf::Preamble {
            reference,
            transfer_len: 0,
            type_code,
            flags: 0,
            resume_digest: None,
        };
        stream.write_all(&preamble.encode().unwrap()).await.unwrap();
        FolderDownload(stream)
    }

    /// NEXT, and the header it is answered with, or `None` when the server
    /// closes instead.
    async fn next(&mut self) -> Option<folder::Item> {
        self.0
            .write_all(&folder::ACTION_NEXT.to_be_bytes())
            .await
            .unwrap();
        let mut len = [0; 2];
        match timeout(IDLE, self.0.read_exact(&mut len)).await.unwrap() {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("{e}"),
        }
        let mut body = vec![0; usize::from(u16::from_be_bytes(len))];
        self.0.read_exact(&mut body).await.unwrap();
        Some(folder::Item::parse(&body).unwrap())
    }

    /// SEND, or RESUME from `data` bytes in, and the object that follows
    /// behind its size.
    async fn fetch(&mut self, data: u32) -> Vec<u8> {
        if data == 0 {
            self.0
                .write_all(&folder::ACTION_SEND.to_be_bytes())
                .await
                .unwrap();
        } else {
            let record = rflt::encode(rflt::Resume { data, resource: 0 });
            let mut action = folder::ACTION_RESUME.to_be_bytes().to_vec();
            action.extend_from_slice(&(record.len() as u16).to_be_bytes());
            action.extend_from_slice(&record);
            self.0.write_all(&action).await.unwrap();
        }
        let mut size = [0; 4];
        self.0.read_exact(&mut size).await.unwrap();
        let mut object = vec![0; u32::from_be_bytes(size) as usize];
        timeout(IDLE, self.0.read_exact(&mut object))
            .await
            .unwrap()
            .unwrap();
        object
    }
}

#[tokio::test]
async fn a_partial_past_32_bits_is_quoted_with_its_rflt_clamped() {
    let (server, root, _source) = start_local().await;
    let mut capable = Legacy::login(server.legacy, true).await;
    let first = capable
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"large.bin".to_vec()),
                (tag::HTXF_SIZE, 11u32.to_be_bytes().to_vec()),
                (tag::XFERSIZE64, 11u64.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let mut interrupted = TcpStream::connect(server.htxf).await.unwrap();
    interrupted
        .write_all(
            &htxf::Preamble {
                reference: reference_of(&first),
                transfer_len: 11,
                type_code: 0,
                flags: htxf::FLAG_LARGE_FILE | htxf::FLAG_SIZE64,
                resume_digest: None,
            }
            .encode()
            .unwrap(),
        )
        .await
        .unwrap();
    interrupted.write_all(b"hello").await.unwrap();
    interrupted.shutdown().await.unwrap();
    let mut ignored = Vec::new();
    interrupted.read_to_end(&mut ignored).await.unwrap();

    let held: u64 = 5 << 30;
    let partials = root.path().join(".hxd-state/partials");
    let data = std::fs::read_dir(&partials)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "data"))
        .unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(data)
        .unwrap()
        .set_len(held)
        .unwrap();

    // Any non-zero option asks to resume; hx and the OpenLine client send 1.
    for option in [1u16, 2, 0x100] {
        let resume = capable
            .request(
                FILE_PUT,
                &[
                    (tag::FILE_NAME, b"large.bin".to_vec()),
                    (tag::FILE_PREVIEW, option.to_be_bytes().to_vec()),
                ],
            )
            .await;
        assert_eq!(resume.flag & 1, 0, "{option}");
        assert_eq!(
            field(&resume, tag::OFFSET64),
            Some(held.to_be_bytes().to_vec())
        );
        let quoted = rflt::parse_compatible(&field(&resume, tag::RFLT).unwrap());
        assert_eq!((quoted.data, quoted.resource), (u32::MAX, 0));
    }
}

#[tokio::test]
async fn a_folder_downloads_item_by_item_as_the_client_asks() {
    let (server, root, _source) = start_local_with(
        "download_files = true\ndownload_folders = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    let pkg = root.path().join("pkg");
    std::fs::create_dir_all(pkg.join("sub")).unwrap();
    std::fs::create_dir_all(pkg.join("Drop Box")).unwrap();
    std::fs::write(pkg.join("b.txt"), "bee").unwrap();
    std::fs::write(pkg.join("a.txt"), "hello world").unwrap();
    std::fs::write(pkg.join("sub/c.txt"), "sea").unwrap();
    std::fs::write(pkg.join("Drop Box/secret.txt"), "hidden").unwrap();
    let mut classic = Legacy::login(server.legacy, false).await;

    // Depth first, each folder before what it holds, in name order, and a
    // drop box this account may not view sent empty. GtkHx names type 1.
    let reply = classic
        .request(FILE_GET_FOLDER, &[(tag::FILE_NAME, b"pkg".to_vec())])
        .await;
    assert_eq!(reply.flag & 1, 0);
    let count = u32::from_be_bytes(field(&reply, tag::FILE_NFILES).unwrap().try_into().unwrap());
    // A walked folder is held until it is fetched, one at a time.
    let again = classic
        .request(FILE_GET_FOLDER, &[(tag::FILE_NAME, b"pkg".to_vec())])
        .await;
    assert_ne!(again.flag & 1, 0);
    let mut download = FolderDownload::open(server.htxf, reference_of(&reply), 1).await;
    let mut seen = Vec::new();
    while let Some(item) = download.next().await {
        let path: Vec<_> = item
            .path
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        let path = path.join("/");
        if !item.folder {
            // A resume asks for the rest of a file.
            let resumed = path == "a.txt";
            let object = download.fetch(if resumed { 6 } else { 0 }).await;
            let body = match path.as_str() {
                "a.txt" => "world",
                "b.txt" => "bee",
                _ => "sea",
            };
            assert!(object.windows(body.len()).any(|w| w == body.as_bytes()));
            assert!(!object.windows(5).any(|w| w == b"hello"));
        }
        seen.push((path, item.folder));
    }
    let expected = [
        ("Drop Box", true),
        ("a.txt", false),
        ("b.txt", false),
        ("sub", true),
        ("sub/c.txt", false),
    ];
    assert_eq!(
        seen,
        expected.map(|(path, folder)| (path.to_string(), folder))
    );
    assert_eq!(count as usize, expected.len());

    // The size announced is what the files' objects come to. GtkHx's own
    // test names type 0, and is served all the same.
    let reply = classic
        .request(FILE_GET_FOLDER, &[(tag::FILE_NAME, b"pkg".to_vec())])
        .await;
    let announced = u32::from_be_bytes(field(&reply, tag::HTXF_SIZE).unwrap().try_into().unwrap());
    let mut download = FolderDownload::open(server.htxf, reference_of(&reply), 0).await;
    let mut total = 0;
    while let Some(item) = download.next().await {
        if !item.folder {
            total += download.fetch(0).await.len();
        }
    }
    assert_eq!(total, announced as usize);

    // An account without the bit is refused.
    let (server, root, _source) = start_local().await;
    std::fs::create_dir(root.path().join("pkg")).unwrap();
    let refused = Legacy::login(server.legacy, false)
        .await
        .request(FILE_GET_FOLDER, &[(tag::FILE_NAME, b"pkg".to_vec())])
        .await;
    assert_ne!(refused.flag & 1, 0);
}

/// One folder upload's connection, driven as GtkHx drives it, and the
/// data offset the server last resumed a file from.
struct FolderUpload(TcpStream, usize);

impl FolderUpload {
    async fn open(address: SocketAddr, reference: u32) -> Self {
        let mut stream = TcpStream::connect(address).await.unwrap();
        let preamble = htxf::Preamble {
            reference,
            transfer_len: 0,
            type_code: 1,
            flags: 0,
            resume_digest: None,
        };
        stream.write_all(&preamble.encode().unwrap()).await.unwrap();
        FolderUpload(stream, 0)
    }

    async fn action(&mut self) -> u16 {
        let mut action = [0; 2];
        timeout(IDLE, self.0.read_exact(&mut action))
            .await
            .unwrap()
            .unwrap();
        u16::from_be_bytes(action)
    }

    /// Announces `path`, a folder or a file holding `body`, and sends what
    /// the server asks for: the whole object, or its rest from a resume.
    /// Returns the server's answer to a file.
    async fn item(&mut self, path: &[&str], body: Option<&[u8]>) -> Option<u16> {
        assert_eq!(self.action().await, folder::ACTION_NEXT);
        let item = folder::Item {
            folder: body.is_none(),
            path: path.iter().map(|name| name.as_bytes().to_vec()).collect(),
        };
        self.0.write_all(&item.encode().unwrap()).await.unwrap();
        let body = body?;
        let (answer, object) = self.answer(body).await;
        self.0.write_all(&object.concat()).await.unwrap();
        Some(answer)
    }

    /// Announces the file `path` holding `body`, sends `sent` bytes of it,
    /// and hangs up: an upload interrupted part way through a file.
    async fn interrupt(mut self, path: &[&str], body: &[u8], sent: usize) {
        assert_eq!(self.action().await, folder::ACTION_NEXT);
        let item = folder::Item {
            folder: false,
            path: path.iter().map(|name| name.as_bytes().to_vec()).collect(),
        };
        self.0.write_all(&item.encode().unwrap()).await.unwrap();
        let (answer, [head, _]) = self.answer(body).await;
        assert_eq!(answer, folder::ACTION_SEND);
        let cut = head.len() - (body.len() - sent);
        self.0.write_all(&head[..cut]).await.unwrap();
        self.0.shutdown().await.unwrap();
        let mut rest = Vec::new();
        timeout(IDLE, self.0.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
    }

    /// The server's answer to a file holding `body`, and what that asks to
    /// be sent, the whole object or its rest from a resume: everything up
    /// to the end of the data fork, then the resource fork's header.
    async fn answer(&mut self, body: &[u8]) -> (u16, [Vec<u8>; 2]) {
        let answer = self.action().await;
        let from = if answer == folder::ACTION_RESUME {
            let mut len = [0; 2];
            self.0.read_exact(&mut len).await.unwrap();
            let mut record = vec![0; usize::from(u16::from_be_bytes(len))];
            self.0.read_exact(&mut record).await.unwrap();
            rflt::parse_compatible(&record).data as usize
        } else {
            0
        };
        self.1 = from;
        let encoded = ffo::encode(
            &ffo::Metadata {
                name: b"hxd",
                type_code: *b"TEXT",
                creator: *b"ttxt",
                comment: b"",
                create_time: 0,
                modify_time: 0,
            },
            ffo::Forks {
                data_len: body.len() as u64,
                data_offset: from as u64,
                resource_len: 0,
                resource_offset: 0,
            },
            false,
        )
        .unwrap();
        let mut object = (encoded.transfer_len as u32).to_be_bytes().to_vec();
        object.extend_from_slice(&encoded.prefix);
        object.extend_from_slice(&body[from..]);
        (answer, [object, encoded.resource_header.to_vec()])
    }

    /// Whether the server has hung up rather than ask for more.
    async fn ended(&mut self) -> bool {
        let mut action = [0; 2];
        timeout(IDLE, self.0.read_exact(&mut action))
            .await
            .unwrap()
            .is_err()
    }

    /// The client closes after its last item, and the server after it.
    async fn finish(mut self) {
        assert_eq!(self.action().await, folder::ACTION_NEXT);
        self.0.shutdown().await.unwrap();
        let mut rest = Vec::new();
        timeout(IDLE, self.0.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn a_folder_uploads_item_by_item_and_resumes_into_what_is_there() {
    let (server, root, _source) = start_local_with(
        "download_files = true\nupload_files = true\nupload_folders = true\n\
         upload_anywhere = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    std::fs::create_dir(root.path().join("Drop Box")).unwrap();
    std::fs::create_dir(root.path().join("Drop Box/tree")).unwrap();
    std::fs::write(root.path().join("Drop Box/x.txt"), "secret").unwrap();
    let mut classic = Legacy::login(server.legacy, false).await;
    let put = |name: &str, resume: bool| {
        let mut chunks = vec![(tag::FILE_NAME, name.as_bytes().to_vec())];
        if resume {
            chunks.push((tag::FILE_PREVIEW, 1u16.to_be_bytes().to_vec()));
        }
        chunks
    };

    let reply = classic.request(FILE_PUT_FOLDER, &put("tree", false)).await;
    assert_eq!(reply.flag & 1, 0);
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    assert_eq!(
        upload.item(&["a.txt"], Some(b"alpha")).await,
        Some(folder::ACTION_SEND)
    );
    upload.item(&["sub"], None).await;
    upload.item(&["sub", "b.txt"], Some(b"beta")).await;
    upload.finish().await;
    let tree = root.path().join("tree");
    assert_eq!(std::fs::read(tree.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(tree.join("sub/b.txt")).unwrap(), b"beta");

    // A folder that is there is refused, unless the client asks to resume:
    // then what is there is kept, resumed from its end, and the rest sent.
    let refused = classic.request(FILE_PUT_FOLDER, &put("tree", false)).await;
    assert_ne!(refused.flag & 1, 0);
    let reply = classic.request(FILE_PUT_FOLDER, &put("tree", true)).await;
    assert_eq!(reply.flag & 1, 0);
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    assert_eq!(
        upload.item(&["a.txt"], Some(b"ALPHA")).await,
        Some(folder::ACTION_RESUME)
    );
    upload.item(&["sub"], None).await;
    assert_eq!(
        upload.item(&["c.txt"], Some(b"gamma")).await,
        Some(folder::ACTION_SEND)
    );
    upload.finish().await;
    assert_eq!(std::fs::read(tree.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(tree.join("c.txt")).unwrap(), b"gamma");

    // Into a drop box this account may not view, the folder is made under a
    // free name, refused for nothing that is there.
    let blind = [
        (tag::FILE_NAME, b"tree".to_vec()),
        (tag::DIR, dir(b"Drop Box")),
    ];
    let reply = classic.request(FILE_PUT_FOLDER, &blind).await;
    assert_eq!(reply.flag & 1, 0);
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.item(&["d.txt"], Some(b"delta")).await;
    upload.finish().await;
    let made = root.path().join("Drop Box/tree 2/d.txt");
    assert_eq!(std::fs::read(made).unwrap(), b"delta");

    // Asked to add to the drop box itself, it is made beside it instead,
    // and says nothing of what the drop box holds.
    let reply = classic
        .request(FILE_PUT_FOLDER, &put("Drop Box", true))
        .await;
    assert_eq!(reply.flag & 1, 0);
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    assert_eq!(
        upload.item(&["x.txt"], Some(b"mine")).await,
        Some(folder::ACTION_SEND)
    );
    upload.finish().await;
    assert_eq!(
        std::fs::read(root.path().join("Drop Box 2/x.txt")).unwrap(),
        b"mine"
    );
    assert_eq!(
        std::fs::read(root.path().join("Drop Box/x.txt")).unwrap(),
        b"secret"
    );

    // An item that names its way out ends the upload, and makes nothing.
    let reply = classic
        .request(FILE_PUT_FOLDER, &put("escape", false))
        .await;
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.item(&["..", "evil"], None).await;
    assert!(upload.ended().await);
    assert!(!root.path().join("evil").exists());

    // Without upload-anywhere, only where a file may go: an upload folder.
    let (server, root, _source) = start_local_with(
        "upload_files = true\nupload_folders = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    std::fs::create_dir(root.path().join("Uploads")).unwrap();
    let mut classic = Legacy::login(server.legacy, false).await;
    let refused = classic.request(FILE_PUT_FOLDER, &put("tree", false)).await;
    assert_ne!(refused.flag & 1, 0);
    let into = [
        (tag::FILE_NAME, b"tree".to_vec()),
        (tag::DIR, dir(b"Uploads")),
    ];
    assert_eq!(classic.request(FILE_PUT_FOLDER, &into).await.flag & 1, 0);

    // An account without the bit is refused.
    let (server, _root, _source) = start_local().await;
    let refused = Legacy::login(server.legacy, false)
        .await
        .request(FILE_PUT_FOLDER, &put("tree", false))
        .await;
    assert_ne!(refused.flag & 1, 0);
}

#[tokio::test]
async fn a_resumed_folder_upload_resumes_the_file_it_was_interrupted_in() {
    let (server, root, _source) = start_local_with(
        "upload_files = true\nupload_folders = true\nupload_anywhere = true\n\
         read_chat = true\nuse_any_name = true\n",
    )
    .await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let put = |resume: bool| {
        let mut chunks = vec![(tag::FILE_NAME, b"tree".to_vec())];
        if resume {
            chunks.push((tag::FILE_PREVIEW, 1u16.to_be_bytes().to_vec()));
        }
        chunks
    };
    let reply = classic.request(FILE_PUT_FOLDER, &put(false)).await;
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.item(&["a.txt"], Some(b"alpha")).await;
    upload.item(&["sub"], None).await;
    upload
        .interrupt(&["sub", "b.txt"], b"bravo, bravo", 5)
        .await;
    let tree = root.path().join("tree");
    assert!(!tree.join("sub/b.txt").exists());

    // Without asking to resume, the folder that is there is refused.
    let refused = classic.request(FILE_PUT_FOLDER, &put(false)).await;
    assert_ne!(refused.flag & 1, 0);

    // Resumed, the whole file is kept, the folder gone into, and the file
    // cut short finished from where it stopped.
    let reply = classic.request(FILE_PUT_FOLDER, &put(true)).await;
    assert_eq!(reply.flag & 1, 0);
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    assert_eq!(
        upload.item(&["a.txt"], Some(b"alpha")).await,
        Some(folder::ACTION_RESUME)
    );
    upload.item(&["sub"], None).await;
    assert_eq!(
        upload.item(&["sub", "b.txt"], Some(b"bravo, bravo")).await,
        Some(folder::ACTION_RESUME)
    );
    assert_eq!(upload.1, 5);
    assert_eq!(
        upload.item(&["sub", "c.txt"], Some(b"charlie")).await,
        Some(folder::ACTION_SEND)
    );
    upload.finish().await;
    assert_eq!(std::fs::read(tree.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(
        std::fs::read(tree.join("sub/b.txt")).unwrap(),
        b"bravo, bravo"
    );
    assert_eq!(std::fs::read(tree.join("sub/c.txt")).unwrap(), b"charlie");

    // A partial that cannot be resumed is sent again whole, and the
    // upload goes on.
    let reply = classic.request(FILE_PUT_FOLDER, &put(true)).await;
    let upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.interrupt(&["sub", "d.txt"], b"delta", 3).await;
    let partials = root.path().join(".hxd-state/partials");
    for entry in std::fs::read_dir(&partials).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "generation") {
            std::fs::remove_file(path).unwrap();
        }
    }
    let reply = classic.request(FILE_PUT_FOLDER, &put(true)).await;
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    assert_eq!(
        upload.item(&["sub", "d.txt"], Some(b"delta")).await,
        Some(folder::ACTION_SEND)
    );
    upload.finish().await;
    assert_eq!(std::fs::read(tree.join("sub/d.txt")).unwrap(), b"delta");
}

#[tokio::test]
async fn folders_made_are_held_to_the_accounts_budget() {
    const FILE_MKDIR: u32 = 0x00cd;
    let temp = tempfile::tempdir().unwrap();
    let source = Arc::new(LocalFileSource::open(temp.path(), LocalLimits::default()).unwrap());
    let service = Arc::new(FileService::new(
        source.clone(),
        Some(source),
        transfers(),
        downloads(),
        IDLE,
    ));
    let core = Arc::new(Core::new().with_request_limits(hxd_core::RequestLimits {
        folders: 3,
        folders_per: Duration::from_secs(3600),
        ..hxd_core::RequestLimits::default()
    }));
    let server = run_service_with(
        service,
        "upload_files = true\nupload_folders = true\nupload_anywhere = true\n\
         create_folders = true\nread_chat = true\nuse_any_name = true\n",
        core,
    )
    .await;
    let mut classic = Legacy::login(server.legacy, false).await;

    // The upload's own folder and two inside it spend the budget, and the
    // next one ends the upload, keeping what arrived.
    let reply = classic
        .request(FILE_PUT_FOLDER, &[(tag::FILE_NAME, b"tree".to_vec())])
        .await;
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.item(&["a"], None).await;
    upload.item(&["b"], None).await;
    upload.item(&["c"], None).await;
    assert!(upload.ended().await);
    let tree = temp.path().join("tree");
    assert!(tree.join("a").is_dir() && tree.join("b").is_dir());
    assert!(!tree.join("c").exists());

    // New Folder draws on the same budget.
    let refused = classic
        .request(FILE_MKDIR, &[(tag::FILE_NAME, b"more".to_vec())])
        .await;
    assert_eq!(
        field(&refused, tag::TASK_ERROR).as_deref(),
        Some(&b"You are making folders too fast. Try again in a little while."[..])
    );
    assert!(!temp.path().join("more").exists());

    // Resuming into the folders made so far costs nothing, so the upload
    // that stopped can go on to its files.
    let reply = classic
        .request(
            FILE_PUT_FOLDER,
            &[
                (tag::FILE_NAME, b"tree".to_vec()),
                (tag::FILE_PREVIEW, 1u16.to_be_bytes().to_vec()),
            ],
        )
        .await;
    let mut upload = FolderUpload::open(server.htxf, reference_of(&reply)).await;
    upload.item(&["a"], None).await;
    upload.item(&["a", "f.txt"], Some(b"file")).await;
    upload.finish().await;
    assert_eq!(std::fs::read(tree.join("a/f.txt")).unwrap(), b"file");
}

#[tokio::test]
async fn a_download_past_the_accounts_limit_waits_its_turn() {
    const QUEUE: u32 = 0x00d3;
    const KILL_DOWNLOAD: u32 = 0x00d6;
    let temp = tempfile::tempdir().unwrap();
    for (name, body) in [("a.txt", "first"), ("b.txt", "second"), ("c.txt", "third")] {
        std::fs::write(temp.path().join(name), body).unwrap();
    }
    let source = Arc::new(LocalFileSource::open(temp.path(), LocalLimits::default()).unwrap());
    let core = Arc::new(Core::new());
    let registry = TransferRegistry::new(Duration::from_secs(30), LIMITS).with_transfer_limits(
        hxd_files::TransferLimits {
            downloads_per_account: 1,
            ..hxd_files::TransferLimits::default()
        },
    );
    let told = core.clone();
    registry.on_queue(Arc::new(move |who, reference, position| {
        told.transfer_queued(who.uid, who.serial, reference, position)
    }));
    let service = Arc::new(FileService::new(
        source.clone(),
        Some(source),
        Arc::new(registry),
        downloads(),
        IDLE,
    ));
    let server = run_service_with(
        service,
        "download_files = true\nread_chat = true\nuse_any_name = true\n",
        core,
    )
    .await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let get = |name: &str| [(tag::FILE_NAME, name.as_bytes().to_vec())];
    let queue_of =
        |frame: &Frame| field(frame, tag::QUEUE).map(|q| u16::from_be_bytes(q.try_into().unwrap()));

    let first = classic.request(FILE_GET, &get("a.txt")).await;
    assert_eq!(queue_of(&first), None);
    // Another session of the same person, a guest at the same address,
    // shares the one download.
    let mut again = Legacy::login(server.legacy, false).await;
    let second = again.request(FILE_GET, &get("b.txt")).await;
    assert_eq!(queue_of(&second), Some(1), "past the person's one");

    // A client that dials before its turn is held until then, not refused.
    let early = tokio::spawn(transfer(
        server.htxf,
        classic_download(reference_of(&second)),
    ));
    let bytes = transfer(server.htxf, classic_download(reference_of(&first))).await;
    assert!(bytes.windows(5).any(|w| w == b"first"));
    let go = again.pushed(QUEUE).await;
    assert_eq!(
        field(&go, tag::HTXF_REF),
        Some(reference_of(&second).to_be_bytes().to_vec())
    );
    assert_eq!(queue_of(&go), Some(0));
    let bytes = early.await.unwrap();
    assert!(bytes.windows(6).any(|w| w == b"second"));

    // Kill Download takes a reference back, and its place with it.
    let third = classic.request(FILE_GET, &get("c.txt")).await;
    let reference = reference_of(&third).to_be_bytes().to_vec();
    let killed = classic
        .request(KILL_DOWNLOAD, &[(tag::HTXF_REF, reference)])
        .await;
    assert_eq!(killed.flag & 1, 0);
    assert!(
        transfer(server.htxf, classic_download(reference_of(&third)))
            .await
            .is_empty()
    );
    let fourth = classic.request(FILE_GET, &get("c.txt")).await;
    assert_eq!(queue_of(&fourth), None, "its place was given back");
}

#[tokio::test]
async fn a_finished_upload_gives_its_place_to_the_next() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir(temp.path().join("Uploads")).unwrap();
    let source = Arc::new(LocalFileSource::open(temp.path(), LocalLimits::default()).unwrap());
    let registry = TransferRegistry::new(Duration::from_secs(30), LIMITS).with_transfer_limits(
        hxd_files::TransferLimits {
            uploads_per_account: 1,
            ..hxd_files::TransferLimits::default()
        },
    );
    let service = Arc::new(FileService::new(
        source.clone(),
        Some(source),
        Arc::new(registry),
        downloads(),
        IDLE,
    ));
    let server = run_service(
        service,
        "upload_files = true\nread_chat = true\nuse_any_name = true\n",
    )
    .await;
    let mut classic = Legacy::login(server.legacy, false).await;
    let object = two_fork_object(b"queued upload");
    for n in 0..3 {
        let put = classic
            .request(
                FILE_PUT,
                &[
                    (tag::FILE_NAME, format!("f{n}").into_bytes()),
                    (tag::DIR, dir(b"Uploads")),
                    (tag::HTXF_SIZE, (object.len() as u32).to_be_bytes().to_vec()),
                ],
            )
            .await;
        assert_eq!(put.flag & 1, 0, "upload {n}");
        upload(server.htxf, reference_of(&put), object.len(), &object).await;
    }
}

#[tokio::test]
async fn an_upload_with_gtkhxs_trailing_marker_closes_cleanly() {
    let (server, root, _source) = start_local().await;
    std::fs::create_dir(root.path().join("Uploads")).unwrap();
    let mut classic = Legacy::login(server.legacy, false).await;
    let object = two_fork_object(b"marked");
    let put = classic
        .request(
            FILE_PUT,
            &[
                (tag::FILE_NAME, b"marked.txt".to_vec()),
                (tag::DIR, dir(b"Uploads")),
                (tag::HTXF_SIZE, (object.len() as u32).to_be_bytes().to_vec()),
            ],
        )
        .await;
    // GtkHx declares the object without the empty MACR header it then
    // sends anyway, and half-closes.
    let mut stream = TcpStream::connect(server.htxf).await.unwrap();
    let preamble = htxf::Preamble {
        reference: reference_of(&put),
        transfer_len: object.len() as u64,
        type_code: 0,
        flags: 0,
        resume_digest: None,
    };
    stream.write_all(&preamble.encode().unwrap()).await.unwrap();
    stream.write_all(&object).await.unwrap();
    stream
        .write_all(b"MACR\0\0\0\0\0\0\0\0\0\0\0\0")
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(IDLE, stream.read_to_end(&mut rest))
        .await
        .unwrap()
        .expect("closed, not reset");
    assert_eq!(
        std::fs::read(root.path().join("Uploads/marked.txt")).unwrap(),
        b"marked"
    );
}
