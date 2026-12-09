//! Account administration on both wires and from the command line,
//! against one accounts directory: the 1.5 user editor's New, Delete,
//! Open and Set User, the ng `accounts` family, and `hxd account`, with
//! a change reaching the account's sessions on both wires while they are
//! logged in — at once from a wire, on SIGHUP from the command line.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hxd_core::access::bit;
use hxd_core::{AccessBits, Core, DenyMask};
use hxd_ng_session::{NgConfig, NgCtx, Registry};
use hxd_session::{Caps, ServerConfig, ServerCtx};
use hxd_testclient::legacy::{self, push, xor, Login};
use hxd_testclient::{ng, Error};
use hxproto::messages::{tag, ClientHdr};
use serde_json::json;
use tokio::net::TcpListener;

const ACCOUNT_CREATE: u32 = 0x015e;
const ACCOUNT_DELETE: u32 = 0x015f;
const ACCOUNT_READ: u32 = 0x0160;
const ACCOUNT_MODIFY: u32 = 0x0161;

const USERS: &str = "create_users = true\ndelete_users = true\nread_users = true\n\
    modify_users = true\n";

/// `admin` holds every bit here, and 41, which has no name; `deputy`
/// edits users but may not disconnect them; `lim` may disconnect but not
/// moderate; `editor` may only read and modify.
const ACCOUNTS: &[(&str, &str)] = &[
    (
        "admin",
        "read_chat = true\nsend_chat = true\nget_user_info = true\nuse_any_name = true\n\
         disconnect_users = true\ncreate_users = true\ndelete_users = true\n\
         read_users = true\nmodify_users = true\nraw_bits = [41]\n",
    ),
    ("deputy", USERS),
    // May disconnect, but the operator kept moderation from it, which the
    // kick bit would otherwise bring.
    (
        "lim",
        "read_users = true\ncreate_users = true\nmodify_users = true\ndelete_users = true\n\
         disconnect_users = true\n[extra]\nmoderate = false\n",
    ),
    ("editor", "read_users = true\nmodify_users = true\n"),
];

struct Running {
    legacy: SocketAddr,
    ng: SocketAddr,
    accounts: tempfile::TempDir,
    core: Arc<Core>,
    /// The accounts, where they are served from the store, and the roles
    /// file they were imported with.
    store: Option<(Arc<hxd_core::accounts::Accounts>, Option<String>)>,
}

impl Running {
    fn file(&self, login: &str) -> std::path::PathBuf {
        self.accounts.path().join(format!("{login}.toml"))
    }

    /// `login`'s account file written as an operator writes one before
    /// the account is used, or, on the store, imported as it would be.
    fn put(&self, login: &str, text: &str) {
        use hxd_auth_file::import::{import, Sources};
        use hxd_core::account_store::{password::Hasher, MemoryDb, TxPart};
        let Some((store, roles)) = &self.store else {
            return write(self.accounts.path(), login, text);
        };
        let src = tempfile::tempdir().unwrap();
        let (accounts, roles_file) = (src.path().join("accounts"), src.path().join("roles.toml"));
        std::fs::create_dir(&accounts).unwrap();
        write(&accounts, login, text);
        std::fs::write(&roles_file, roles.as_deref().unwrap_or_default()).unwrap();
        let src = Sources {
            accounts: &accounts,
            roles: Some(&roles_file),
            successors: None,
            reserved: None,
        };
        let found = import(&src, &*MemoryDb::new().relationships).unwrap();
        let now = std::time::SystemTime::now();
        let mut tx = found.tx(now, &Hasher::new().unwrap(), None).unwrap();
        tx.parts.retain(|p| !matches!(p, TxPart::PutRole(_)));
        store.commit(&tx).unwrap();
    }
}

thread_local! {
    /// Whether this thread's server serves its accounts from the store.
    static ON_STORE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The cases named, run again with the accounts served from the store.
macro_rules! on_store {
    ($($case:ident),* $(,)?) => {
        mod on_store {
            $(#[test]
            fn $case() {
                super::ON_STORE.set(true);
                super::$case()
            })*
        }
    };
}

on_store!(
    a_change_reaches_the_account_on_both_wires_at_once,
    a_masked_session_is_told_without_what_its_mask_denies_through_an_edit,
    a_role_is_given_only_by_someone_holding_what_it_grants,
);

async fn start() -> Running {
    start_with(None).await
}

/// With `roles`, accounts resolve with that roles file, kept beside them,
/// and the system account takes commands.
async fn start_with(roles: Option<&str>) -> Running {
    start_bulk(roles, hxd_core::admin::BULK_ROWS).await
}

/// As [`start_with`], sending `user_changed` for at most `bulk_rows`
/// rows one change alters.
async fn start_bulk(roles: Option<&str>, bulk_rows: usize) -> Running {
    start_core(roles, bulk_rows, |core, _| core).await
}

/// As [`start_bulk`], the core made by `with` from the accounts.
async fn start_core(
    roles: Option<&str>,
    bulk_rows: usize,
    with: impl FnOnce(Core, Arc<dyn hxd_core::AccountDirectory>) -> Core,
) -> Running {
    let accounts = tempfile::tempdir().unwrap();
    // On the store, the files are imported from beside its core file.
    let on_store = ON_STORE.get();
    let dir = match on_store {
        true => accounts.path().join("accounts"),
        false => accounts.path().to_owned(),
    };
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("guest.toml"),
        "name = \"guest\"\n[access]\nread_chat = true\n",
    )
    .unwrap();
    for (login, access) in ACCOUNTS {
        write(
            &dir,
            login,
            &format!("password = \"pw\"\n[access]\n{access}"),
        );
    }
    let mut files = hxd_auth_file::FileAuth::new(&dir);
    let mut core = Core::new().with_bulk_rows(bulk_rows);
    let path = accounts.path().join("roles.toml");
    if let Some(roles) = roles {
        std::fs::write(&path, roles).unwrap();
        files = files.with_roles(&path).unwrap();
        core = core.with_system(hxd_core::SystemPolicy::default());
    }
    let store = on_store.then(|| {
        let roles = roles.map(|_| path.as_path());
        hxd::accounts_on_store(accounts.path(), &dir, roles).unwrap()
    });
    let (auth, admin, directory): (
        Arc<dyn hxd_core::AuthBackend>,
        Arc<dyn hxd_core::AccountAdmin>,
        Arc<dyn hxd_core::AccountDirectory>,
    ) = match &store {
        Some(a) => (a.clone(), a.clone(), a.clone()),
        None => {
            let a = Arc::new(files);
            (a.clone(), a.clone(), a)
        }
    };
    let core = Arc::new(with(core.with_admin(admin), directory));
    if roles.is_some() {
        core.start_system_session().unwrap();
    }
    let legacy_ctx = ServerCtx {
        core: core.clone(),
        auth: auth.clone(),
        cfg: Arc::new(ServerConfig {
            name: "accounts".into(),
            version: 185,
            agreement: None,
            login_timeout: Duration::from_secs(5),
            ban_time: Duration::from_secs(60),
            caps: Caps::empty(),
            hope: None,
            mark_cleartext: false,
            trtp_login: hxd_session::TrtpLogin::Verify,
            stamp_queued: true,
            news: Default::default(),
        }),
        files: None,
        banner: None,
        device_proof: None,
    };
    let ng_ctx = NgCtx {
        core: core.clone(),
        auth,
        cfg: Arc::new(NgConfig {
            server_name: "accounts".into(),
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
    let legacy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ng = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = Running {
        legacy: legacy.local_addr().unwrap(),
        ng: ng.local_addr().unwrap(),
        accounts,
        core,
        store: store.map(|a| (a, roles.map(str::to_owned))),
    };
    tokio::spawn(hxd_session::serve(legacy, legacy_ctx));
    tokio::spawn(hxd_ng_session::serve(ng, ng_ctx));
    running
}

fn write(dir: &Path, login: &str, text: &str) {
    hxd::put_account(dir.join(format!("{login}.toml")), text).unwrap();
}

async fn classic(server: &Running, login: &str, password: &str) -> legacy::Client {
    legacy::Client::login_at(server.legacy, &Login::account(login, login, password))
        .await
        .unwrap()
}

fn access(bits: &[u8]) -> AccessBits {
    bits.iter().fold(AccessBits::empty(), |a, b| a.with(*b))
}

/// Set User's or New User's fields. `password` is as typed; `None` sends
/// the single NUL that keeps the password the account has.
fn user(login: &str, password: Option<&str>, name: &str, bits: AccessBits) -> Vec<(u16, Vec<u8>)> {
    vec![
        (tag::LOGIN, xor(login.as_bytes())),
        (
            tag::PASSWORD,
            password.map_or(vec![0], |p| xor(p.as_bytes())),
        ),
        (tag::NAME, name.as_bytes().to_vec()),
        (tag::ACCESS, bits.to_wire().to_vec()),
    ]
}

fn refused(result: hxd_testclient::Result<legacy::Frame>) -> String {
    match result {
        Err(Error::Refused { text, .. }) => text,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn an_administrator_makes_reads_edits_and_deletes_an_account() {
    let server = start().await;
    let mut admin = classic(&server, "admin", "pw").await;
    let chatter = access(&[bit::READ_CHAT, bit::SEND_CHAT]);

    admin
        .call(ACCOUNT_CREATE, &user("Bob", Some("secret"), "Bob", chatter))
        .await
        .unwrap();
    assert_eq!(
        refused(
            admin
                .call(ACCOUNT_CREATE, &user("bob", Some("x"), "Bob", chatter))
                .await
        ),
        "That account already exists."
    );
    assert_eq!(
        refused(
            admin
                .call(ACCOUNT_CREATE, &user("@mods", None, "Mods", chatter))
                .await
        ),
        "A login is up to 31 letters, digits and _ - . @, not starting with a dot or @."
    );

    // Open User names its login in the clear, and its reply never
    // carries the password.
    let read = admin
        .call(ACCOUNT_READ, &[(tag::LOGIN, b"bob".to_vec())])
        .await
        .unwrap();
    assert_eq!(read.bytes(tag::NAME).unwrap(), b"Bob");
    assert_eq!(read.bytes(tag::LOGIN).unwrap(), xor(b"bob"));
    assert_eq!(read.bytes(tag::PASSWORD).unwrap(), [0]);
    // History was not named, so it follows read-chat.
    let read_access = access(&[bit::READ_CHAT, bit::SEND_CHAT, bit::CHAT_HISTORY]);
    assert_eq!(read.bytes(tag::ACCESS).unwrap(), read_access.to_wire());

    // Saving what was opened keeps the password; a new one replaces it.
    admin
        .call(ACCOUNT_MODIFY, &user("bob", None, "Robert", read_access))
        .await
        .unwrap();
    classic(&server, "bob", "secret").await;
    admin
        .call(
            ACCOUNT_MODIFY,
            &user("bob", Some("newer"), "Robert", read_access),
        )
        .await
        .unwrap();
    assert!(
        legacy::Client::login_at(server.legacy, &Login::account("b", "bob", "secret"))
            .await
            .is_err()
    );

    // Deleting the account disconnects whoever is logged in as it.
    let mut bob = classic(&server, "bob", "newer").await;
    admin
        .call(ACCOUNT_DELETE, &[(tag::LOGIN, xor(b"bob"))])
        .await
        .unwrap();
    let closed = loop {
        if let Err(e) = bob.recv().await {
            break e;
        }
    };
    assert!(matches!(closed, Error::Closed), "{closed:?}");
    assert!(!server.file("bob").exists());
    assert_eq!(
        refused(
            admin
                .call(ACCOUNT_DELETE, &[(tag::LOGIN, xor(b"bob"))])
                .await
        ),
        "There is no such account."
    );
}

#[tokio::test]
async fn an_edit_keeps_what_the_editor_does_not_show() {
    let server = start().await;
    write(
        server.accounts.path(),
        "carol",
        "# Carol runs the file area.\nname = \"Carol\"\npassword = \"pw\" # rotated in May\n\n\
         [access]\nread_chat = true\nsend_chat = false # muted\n\n\
         [extra]\ncan_detach = false\n",
    );
    let mut admin = classic(&server, "admin", "pw").await;
    let edited = access(&[bit::READ_CHAT, bit::SEND_CHAT, bit::CHAT_HISTORY]);
    admin
        .call(ACCOUNT_MODIFY, &user("carol", None, "Carol", edited))
        .await
        .unwrap();
    let text = std::fs::read_to_string(server.file("carol")).unwrap();
    for kept in [
        "# Carol runs the file area.",
        "password = \"pw\" # rotated in May",
        "send_chat = true # muted",
        "[extra]\ncan_detach = false",
    ] {
        assert!(text.contains(kept), "{kept:?} lost from:\n{text}");
    }
}

#[tokio::test]
async fn each_act_needs_its_bit_and_nobody_grants_what_they_do_not_hold() {
    let server = start().await;
    write(
        server.accounts.path(),
        "plain",
        "password = \"pw\"\n[access]\nread_chat = true\n",
    );
    let mut guest = legacy::Client::login_at(server.legacy, &Login::guest("g"))
        .await
        .unwrap();
    let plain = access(&[bit::READ_CHAT]);
    let not_allowed = "You are not allowed to do that.";
    for (ty, fields) in [
        (ACCOUNT_CREATE, user("new", Some("pw"), "New", plain)),
        (ACCOUNT_MODIFY, user("plain", None, "Plain", plain)),
        (ACCOUNT_READ, vec![(tag::LOGIN, b"plain".to_vec())]),
        (ACCOUNT_DELETE, vec![(tag::LOGIN, xor(b"plain"))]),
    ] {
        assert_eq!(
            refused(guest.call(ty, &fields).await),
            not_allowed,
            "{ty:#x}"
        );
    }

    // Set User makes a new account, as GtkHx asks it to, only for a
    // session that may make one.
    let mut editor = classic(&server, "editor", "pw").await;
    assert_eq!(
        refused(
            editor
                .call(ACCOUNT_MODIFY, &user("new", Some("pw"), "New", plain))
                .await
        ),
        not_allowed
    );
    let mut deputy = classic(&server, "deputy", "pw").await;
    deputy
        .call(
            ACCOUNT_MODIFY,
            &user("new", Some("pw"), "New", AccessBits::empty()),
        )
        .await
        .unwrap();
    assert!(server.file("new").exists());

    // The deputy cannot disconnect anyone, so may not make an account
    // that can, nor change or delete one, nor give away a bit it lacks.
    let outranked = "That account may do, or would be allowed to do, something you may not.";
    let kicker = access(&[bit::DISCONNECT_USERS]);
    for (ty, fields) in [
        (ACCOUNT_CREATE, user("kicker", Some("pw"), "K", kicker)),
        (ACCOUNT_MODIFY, user("new", None, "New", kicker)),
        (
            ACCOUNT_MODIFY,
            user("admin", None, "Admin", AccessBits::empty()),
        ),
        (ACCOUNT_DELETE, vec![(tag::LOGIN, xor(b"admin"))]),
    ] {
        assert_eq!(
            refused(deputy.call(ty, &fields).await),
            outranked,
            "{ty:#x}"
        );
    }
    assert!(!server.file("kicker").exists());
    assert!(server.file("admin").exists());

    // Nor is what an account file grants beside the bitmap given away, or
    // taken over: an account that may kick moderates unless it says not,
    // and `lim`'s says not.
    write(
        server.accounts.path(),
        "warden",
        "password = \"pw\"\n[extra]\nmoderate = true\n",
    );
    let mut lim = classic(&server, "lim", "pw").await;
    for (ty, fields) in [
        (ACCOUNT_CREATE, user("alt", Some("pw"), "Alt", kicker)),
        (
            ACCOUNT_MODIFY,
            user("warden", Some("mine"), "W", AccessBits::empty()),
        ),
        (ACCOUNT_DELETE, vec![(tag::LOGIN, xor(b"warden"))]),
    ] {
        assert_eq!(refused(lim.call(ty, &fields).await), outranked, "{ty:#x}");
    }
    assert!(!server.file("alt").exists());
    // Managing roles or rooms is such a grant, and no bit gives either:
    // not even `admin` may delete an account that may.
    let mut admin = classic(&server, "admin", "pw").await;
    for (login, key) in [("keeper", "manage_roles"), ("curator", "manage_rooms")] {
        write(
            server.accounts.path(),
            login,
            &format!("password = \"pw\"\n[extra]\n{key} = true\n"),
        );
        let fields = [(tag::LOGIN, xor(login.as_bytes()))];
        assert_eq!(
            refused(admin.call(ACCOUNT_DELETE, &fields).await),
            outranked,
            "{key}"
        );
        assert!(server.file(login).exists(), "{key}");
    }

    // An account deleting itself is not disconnected for it, and edits
    // nothing more: its file is what it is measured against.
    deputy
        .call(ACCOUNT_DELETE, &[(tag::LOGIN, xor(b"deputy"))])
        .await
        .unwrap();
    deputy.ping().await.unwrap();
    assert_eq!(
        refused(
            deputy
                .call(ACCOUNT_CREATE, &user("late", Some("pw"), "L", plain))
                .await
        ),
        not_allowed
    );

    // Having no password is not a privilege to keep from others: an
    // administrator without one may still give an account one.
    write(
        server.accounts.path(),
        "root",
        &format!("[access]\nread_chat = true\n{USERS}"),
    );
    let mut root = classic(&server, "root", "").await;
    root.call(ACCOUNT_CREATE, &user("pal", Some("pw"), "Pal", plain))
        .await
        .unwrap();
    classic(&server, "pal", "pw").await;
}

#[tokio::test]
async fn the_classic_editor_changes_only_what_it_can_say() {
    let server = start().await;
    write(
        server.accounts.path(),
        "dora",
        "password = \"pw\"\n[access]\nread_chat = true\nread_chat_history = false\n",
    );
    write(
        server.accounts.path(),
        "erin",
        "password = \"pw\"\n[access]\nread_chat = true\n",
    );
    let mut admin = classic(&server, "admin", "pw").await;
    let read = |login: &'static str| (tag::LOGIN, login.as_bytes().to_vec());

    // A period editor saves what it opened, less the password field it
    // leaves out once its box is emptied: the password goes, and history,
    // which it cannot show, stays as the account had it.
    let opened = admin.call(ACCOUNT_READ, &[read("dora")]).await.unwrap();
    let mut fields = user("dora", None, "Dora", AccessBits::empty());
    fields.retain(|(t, _)| *t != tag::PASSWORD);
    fields.retain(|(t, _)| *t != tag::ACCESS);
    fields.push((tag::ACCESS, opened.bytes(tag::ACCESS).unwrap()));
    admin.call(ACCOUNT_MODIFY, &fields).await.unwrap();
    classic(&server, "dora", "").await;
    let text = std::fs::read_to_string(server.file("dora")).unwrap();
    assert!(text.contains("read_chat_history = false"), "{text}");

    // History granted by number is the file's too.
    write(
        server.accounts.path(),
        "fay",
        "password = \"pw\"\n[access]\nraw_bits = [56]\n",
    );
    let opened = admin.call(ACCOUNT_READ, &[read("fay")]).await.unwrap();
    let mut fields = user("fay", None, "Fay", AccessBits::empty());
    fields.retain(|(t, _)| *t != tag::ACCESS);
    fields.push((tag::ACCESS, opened.bytes(tag::ACCESS).unwrap()));
    admin.call(ACCOUNT_MODIFY, &fields).await.unwrap();
    let opened = admin.call(ACCOUNT_READ, &[read("fay")]).await.unwrap();
    assert_eq!(
        opened.bytes(tag::ACCESS).unwrap(),
        access(&[bit::CHAT_HISTORY]).to_wire()
    );

    // Taking read-chat away takes the history that followed it.
    admin
        .call(
            ACCOUNT_MODIFY,
            &user("erin", None, "Erin", AccessBits::empty()),
        )
        .await
        .unwrap();
    let opened = admin.call(ACCOUNT_READ, &[read("erin")]).await.unwrap();
    assert_eq!(
        opened.bytes(tag::ACCESS).unwrap(),
        AccessBits::empty().to_wire()
    );
}

#[tokio::test]
async fn a_change_reaches_the_account_on_both_wires_at_once() {
    let server = start().await;
    server.put(
        "dana",
        "name = \"Dana\"\npassword = \"pw\"\n[access]\nread_chat = true\nsend_chat = true\n\
         get_user_info = true\nread_users = true\n",
    );
    let mut admin = classic(&server, "admin", "pw").await;
    let mut classic_dana = classic(&server, "dana", "pw").await;
    let (mut modern_dana, _) = ng::Client::account(server.ng, "dana", "pw", "dana-ng")
        .await
        .unwrap();
    let dana_uid = classic_dana.uid.unwrap();

    // Read-chat only, and no longer choosing a name: both of Dana's
    // sessions are renamed to the account's.
    let now = access(&[bit::READ_CHAT, bit::CHAT_HISTORY]);
    admin
        .call(ACCOUNT_MODIFY, &user("dana", None, "Dana", now))
        .await
        .unwrap();

    let told = classic_dana
        .recv_where(|f| {
            f.ty == push::SELFINFO && f.bytes(tag::ACCESS) == Some(now.to_wire().to_vec())
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
    let renamed = admin
        .recv_where(|f| {
            f.ty == push::USER_CHANGE
                && f.uint(tag::UID) == Some(u32::from(dana_uid))
                && f.bytes(tag::NAME).as_deref() == Some(b"Dana")
        })
        .await;
    assert!(renamed.is_ok(), "{renamed:?}");
    // Each wire refuses what the account no longer allows, whether the
    // check is the frontend's own or the domain's.
    let admin_uid = admin.uid.unwrap();
    assert!(refused(
        classic_dana
            .call(
                ClientHdr::UserGetInfo.as_u32(),
                &[(tag::UID, admin_uid.to_be_bytes().to_vec())],
            )
            .await
    )
    .contains("not allowed"));
    assert_eq!(
        refused(
            classic_dana
                .call(ACCOUNT_READ, &[(tag::LOGIN, b"admin".to_vec())])
                .await
        ),
        "You are not allowed to do that."
    );
    // Given the kick bit, Dana wears the administrator's color for all.
    admin
        .call(
            ACCOUNT_MODIFY,
            &user("dana", None, "Dana", now.with(bit::DISCONNECT_USERS)),
        )
        .await
        .unwrap();
    let colored = admin
        .recv_where(|f| {
            f.ty == push::USER_CHANGE
                && f.uint(tag::UID) == Some(u32::from(dana_uid))
                && f.uint(tag::COLOUR).is_some_and(|c| c & 2 != 0)
        })
        .await;
    assert!(colored.is_ok(), "{colored:?}");
    match modern_dana.chat("still here?").await {
        Err(Error::Refused { code, .. }) => assert_eq!(code, "access_denied"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_masked_session_is_told_without_what_its_mask_denies_through_an_edit() {
    let server = start().await;
    server.put(
        "dana",
        "password = \"pw\"\n[access]\nread_chat = true\nsend_chat = true\n",
    );
    let mut admin = classic(&server, "admin", "pw").await;
    let mut dana = classic(&server, "dana", "pw").await;
    let mask = DenyMask {
        access: access(&[bit::READ_CHAT]),
        ..Default::default()
    };
    assert!(server.core.set_session_mask(dana.uid.unwrap(), mask));
    // Bit 56 followed bit 9, so it goes with it.
    let left = access(&[bit::SEND_CHAT]);
    let told = dana
        .recv_where(|f| {
            f.ty == push::SELFINFO && f.bytes(tag::ACCESS) == Some(left.to_wire().to_vec())
        })
        .await;
    assert!(told.is_ok(), "{told:?}");

    let file = access(&[bit::READ_CHAT, bit::SEND_CHAT, bit::GET_USER_INFO]);
    admin
        .call(ACCOUNT_MODIFY, &user("dana", None, "dana", file))
        .await
        .unwrap();
    let left = left.with(bit::GET_USER_INFO);
    let told = dana
        .recv_where(|f| {
            f.ty == push::SELFINFO && f.bytes(tag::ACCESS) == Some(left.to_wire().to_vec())
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
}

/// A server keeping relationships in a SQLite file, `inbox.db` in the
/// directory answered beside it, with `eve` a friend of `editor`.
async fn befriended() -> (
    Running,
    Arc<hxd_store_sqlite::SqliteStore>,
    tempfile::TempDir,
) {
    use hxd_core::inbox::Mailbox;
    use hxd_core::RelationshipStore;
    let db = tempfile::tempdir().unwrap();
    let path = db.path().join("inbox.db");
    let store = Arc::new(hxd_store_sqlite::SqliteStore::open(&path, Default::default()).unwrap());
    let messaging = hxd_core::messaging::MessagingPolicy {
        enabled: true,
        ..Default::default()
    };
    let server = start_core(None, hxd_core::admin::BULK_ROWS, |core, files| {
        core.with_inbox(store.clone(), files, Default::default())
            .with_relationships(store.clone())
            .with_messaging(messaging)
    })
    .await;
    write(server.accounts.path(), "eve", "password = \"pw\"\n");
    let (eve, editor) = (Mailbox::login("eve"), Mailbox::login("editor"));
    store
        .befriend(&eve, &editor, std::time::SystemTime::now())
        .unwrap();
    (server, store, db)
}

fn befriending(store: &hxd_store_sqlite::SqliteStore) -> bool {
    use hxd_core::inbox::Mailbox;
    use hxd_core::RelationshipStore;
    let (eve, editor) = (Mailbox::login("eve"), Mailbox::login("editor"));
    let now = std::time::SystemTime::now();
    store.relationship(&editor, &eve, now).unwrap().is_some()
}

#[tokio::test]
async fn a_delete_whose_purge_cannot_be_made_is_made_and_finished_by_a_later_tick() {
    let (server, store, db) = befriended().await;
    let path = db.path().join("inbox.db");
    let aside = server.accounts.path().join("eve.toml.deleting");
    let mut classic_admin = classic(&server, "admin", "pw").await;
    let (mut ng_admin, _) = ng::Client::account(server.ng, "admin", "pw", "root")
        .await
        .unwrap();
    // Another writer holds the database past the purge's wait, which
    // the answers wait out.
    classic_admin.rx.timeout = Duration::from_secs(20);
    ng_admin.rx.timeout = Duration::from_secs(20);
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    let delete = [(tag::LOGIN, xor(b"eve"))];
    classic_admin.call(ACCOUNT_DELETE, &delete).await.unwrap();
    writer.execute_batch("ROLLBACK").unwrap();
    assert!(
        !server.file("eve").exists() && aside.exists(),
        "made, not finished"
    );
    assert!(befriending(&store), "its friendship not yet purged");
    assert!(
        legacy::Client::login_at(server.legacy, &Login::account("eve", "eve", "pw"))
            .await
            .is_err(),
        "nobody logs in to it"
    );
    let made = ng_admin.request("account_create", json!({ "login": "eve" }));
    assert_eq!(refused_ng(made.await), "server_error", "its login held");

    let core = server.core.clone();
    tokio::task::spawn_blocking(move || core.owed_tick())
        .await
        .unwrap();
    assert!(!befriending(&store), "purged by the tick");
    assert!(!aside.exists(), "finished");
    ng_admin
        .request("account_create", json!({ "login": "eve" }))
        .await
        .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn a_delete_whose_file_cannot_be_moved_is_refused_with_everything_kept() {
    use std::os::unix::fs::PermissionsExt;
    let (server, store, _db) = befriended().await;
    let mut admin = classic(&server, "admin", "pw").await;
    let dir = server.accounts.path();
    let mode = |m| std::fs::set_permissions(dir, std::fs::Permissions::from_mode(m)).unwrap();
    // Root writes whatever the mode says: there is nothing to deny it.
    let uid = std::process::Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        eprintln!("not run as root, whom no permission denies");
        return;
    }
    mode(0o555);
    let deleted = admin
        .call(ACCOUNT_DELETE, &[(tag::LOGIN, xor(b"eve"))])
        .await;
    mode(0o755);
    refused(deleted);
    assert!(server.file("eve").exists(), "the account stays");
    assert!(befriending(&store), "and its friendship");
}

#[tokio::test]
async fn a_delete_a_stop_left_after_the_account_went_is_finished_at_start() {
    use hxd_core::inbox::{Mailbox, MessageKind, NewMessage};
    use hxd_core::{AccountAdmin, MessageStore};
    let (server, store, _db) = befriended().await;
    let eve = Mailbox::login("eve");
    let mail = NewMessage {
        sender_proved: None,
        recipient: eve.clone(),
        sender: Some(Mailbox::login("editor")),
        sender_nick: "editor".into(),
        body: "waiting".into(),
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
    store.push(&mail, 10).unwrap();
    // The backend's step alone, as a stop right after it leaves it.
    let files = hxd_auth_file::FileAuth::new(server.accounts.path());
    files.delete_account("eve", &|_| Ok(())).unwrap();
    let aside = server.accounts.path().join("eve.toml.deleting");
    assert!(aside.exists(), "held until finished");
    let mut admin = classic(&server, "admin", "pw").await;
    let made = user("eve", Some("pw"), "Eve", AccessBits::empty());
    refused(admin.call(ACCOUNT_CREATE, &made).await);

    // As the binary starts.
    let core = server.core.clone();
    tokio::task::spawn_blocking(move || core.finish_deletes())
        .await
        .unwrap();
    assert!(!befriending(&store), "its relationships purged");
    assert_eq!(store.pending_count(&eve).unwrap(), 0, "its mail gone");
    assert!(!aside.exists(), "finished");
    admin.call(ACCOUNT_CREATE, &made).await.unwrap();
}

fn refused_ng(result: hxd_testclient::Result<serde_json::Value>) -> String {
    match result {
        Err(Error::Refused { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn an_ng_administrator_keeps_accounts_and_its_target_hears() {
    let server = start().await;
    let (mut admin, hello) = ng::Client::account(server.ng, "admin", "pw", "root")
        .await
        .unwrap();
    assert!(hello["caps"]
        .as_array()
        .unwrap()
        .contains(&json!("accounts")));
    assert!(hello["accounts"]["access"]
        .as_array()
        .unwrap()
        .contains(&json!("modify_users")));

    let made = admin
        .request(
            "account_create",
            json!({ "login": "Eve", "name": "Eve", "password": "pw",
                    "access": ["read_chat", "send_chat"], "raw_bits": [41] }),
        )
        .await
        .unwrap();
    // Exactly what was asked: history named off, since read-chat alone
    // would otherwise carry it, and all of it the account's own keys.
    assert_eq!(
        made["account"],
        json!({ "login": "eve", "name": "Eve", "password": true,
                "access": ["read_chat", "send_chat"], "raw_bits": [41], "roles": [],
                "grant": ["read_chat", "send_chat"], "raw_grant": [41],
                "deny": ["read_chat_history"], "raw_deny": [] })
    );
    assert_eq!(
        refused_ng(
            admin
                .request("account_create", json!({ "login": "eve" }))
                .await
        ),
        "already_exists"
    );
    let listed = admin.request("account_list", json!({})).await.unwrap();
    assert!(listed["accounts"]
        .as_array()
        .unwrap()
        .contains(&json!({ "login": "eve", "name": "Eve" })));

    // Eve, logged in, hears what she may now do.
    let (mut eve, eve_hello) = ng::Client::account(server.ng, "eve", "pw", "eve")
        .await
        .unwrap();
    admin
        .request(
            "account_update",
            json!({ "login": "eve", "access": ["read_chat"], "raw_bits": [41] }),
        )
        .await
        .unwrap();
    let told = eve.event("account_changed").await.unwrap();
    assert_eq!(
        told.data,
        json!({ "access": ["read_chat"], "raw_bits": [41] })
    );
    assert_eq!(refused_ng(eve.chat("hi").await), "access_denied");

    // A change made while Eve is away, past what a resume can replay, is
    // in the `sync` that recovers from it.
    drop(eve);
    let chatter = json!({ "access": ["read_chat", "send_chat"], "raw_bits": [41] });
    let mut update = chatter.clone();
    update["login"] = json!("eve");
    admin.request("account_update", update).await.unwrap();
    let mut eve = ng::Client::connect(server.ng).await.unwrap();
    let resume = json!({
        "session": eve_hello["session"],
        "token": eve_hello["token"],
        "last_seq": 0,
    });
    assert_eq!(
        refused_ng(eve.request("resume", resume).await),
        "resync_required"
    );
    let synced = eve.request("sync", json!({})).await.unwrap();
    assert_eq!(synced["accounts"], chatter);

    // A password cleared, and a field this server does not know ignored.
    let cleared = admin
        .request(
            "account_update",
            json!({ "login": "eve", "password": "", "identity": "not ours to set" }),
        )
        .await
        .unwrap();
    assert_eq!(cleared["account"]["password"], json!(false));

    // Update never makes an account, and every refusal has its code.
    for (req, params, code) in [
        (
            "account_update",
            json!({ "login": "nobody", "name": "N" }),
            "no_such_account",
        ),
        (
            "account_update",
            json!({ "login": "eve", "access": ["flying"] }),
            "bad_request",
        ),
        (
            "account_update",
            json!({ "login": "eve", "raw_bits": [41] }),
            "bad_request",
        ),
        (
            "account_update",
            json!({ "login": "eve", "password": "x".repeat(32) }),
            "bad_request",
        ),
        (
            "account_create",
            json!({ "login": "../etc" }),
            "invalid_login",
        ),
        (
            "account_create",
            json!({ "login": "@mods" }),
            "invalid_login",
        ),
        (
            "account_update",
            json!({ "login": "@mods", "name": "M" }),
            "invalid_login",
        ),
        (
            "account_get",
            json!({ "login": "nobody" }),
            "no_such_account",
        ),
    ] {
        assert_eq!(
            refused_ng(admin.request(req, params.clone()).await),
            code,
            "{req} {params}"
        );
    }
    assert!(!server.file("nobody").exists());

    // A session that may only modify is held to what it holds.
    let (mut editor, _) = ng::Client::account(server.ng, "editor", "pw", "ed")
        .await
        .unwrap();
    assert_eq!(
        refused_ng(
            editor
                .request("account_update", json!({ "login": "eve", "access": [] }))
                .await
        ),
        "outranked"
    );
    assert_eq!(
        refused_ng(
            editor
                .request("account_delete", json!({ "login": "eve" }))
                .await
        ),
        "access_denied"
    );

    admin
        .request("account_delete", json!({ "login": "eve" }))
        .await
        .unwrap();
    assert!(eve.event("kicked").await.is_ok());
    assert!(!server.file("eve").exists());
}

#[tokio::test]
#[cfg_attr(
    feature = "store-accounts",
    ignore = "SIGHUP's account reload, which the store does without: part 8 removes it, and this test with it"
)]
async fn the_command_line_keeps_accounts_and_a_reload_reaches_their_sessions() {
    let td = tempfile::tempdir().unwrap();
    let d = td.path().display();
    let path = td.path().join("hxd-ng.toml");
    std::fs::write(&path, format!("[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n")).unwrap();
    let config = hxd::Config::load(&path).unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let core = ctx.core.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(hxd_session::serve(listener, ctx));

    let secret = td.path().join("secret");
    std::fs::write(&secret, "first\n").unwrap();
    let password = hxd::accounts::Password::File(secret.clone());
    let added = hxd::accounts::add(
        &config,
        "frank",
        Some("Frank".into()),
        Some("guest"),
        None,
        &password,
        false,
    )
    .unwrap();
    assert!(added.contains("password: set"), "{added}");
    assert!(hxd::accounts::list(&config).unwrap().contains("frank"));
    assert!(hxd::accounts::add(&config, "frank", None, None, None, &password, false).is_err());
    assert!(hxd::accounts::add(&config, "@mods", None, None, None, &password, false).is_err());
    let none = hxd::accounts::Password::None;
    let relay = hxd::accounts::add(&config, "relay", None, None, None, &none, true).unwrap();
    assert!(relay.contains("password: none\n  bot: yes"), "{relay}");
    assert!(hxd::accounts::passwd(&config, "relay", &password).is_err());
    assert!(hxd::accounts::set_bot(&config, "frank", true, &none).is_err());
    hxd::accounts::set_bot(&config, "relay", false, &password).unwrap();
    let unbotted = hxd::accounts::show(&config, "relay").unwrap();
    assert!(
        unbotted.contains("password: set") && !unbotted.contains("bot:"),
        "{unbotted}"
    );

    std::fs::write(&secret, "second").unwrap();
    hxd::accounts::passwd(&config, "frank", &password).unwrap();
    let mut frank = legacy::Client::login_at(addr, &Login::account("f", "frank", "second"))
        .await
        .unwrap();

    // An edit made beside the running server reaches Frank on SIGHUP.
    let shown = hxd::accounts::set_access(
        &config,
        "frank",
        &["send_chat=off".into(), "read_chat_history=off".into()],
    )
    .unwrap();
    assert!(!shown.contains("send_chat"), "{shown}");
    assert!(!shown.contains("read_chat_history"), "{shown}");
    assert!(hxd::accounts::set_access(&config, "frank", &["flying=on".into()]).is_err());
    assert_eq!(core.reload_accounts(), (1, 0));
    let told = frank
        .recv_where(|f| {
            f.ty == push::SELFINFO
                && f.bytes(tag::ACCESS).is_some_and(|a| {
                    !AccessBits::from_wire(a.try_into().unwrap()).has(bit::SEND_CHAT)
                })
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
    // History that follows read-chat goes with it.
    std::fs::write(
        td.path().join("accounts/gus.toml"),
        "password = \"pw\"\n[access]\nread_chat = true\n",
    )
    .unwrap();
    let shown = hxd::accounts::set_access(&config, "gus", &["read_chat=off".into()]).unwrap();
    assert!(!shown.contains("read_chat"), "{shown}");
    // History set apart from read-chat stays apart unless named.
    std::fs::write(
        td.path().join("accounts/hal.toml"),
        "password = \"pw\"\n[access]\nread_chat = false\nread_chat_history = false\n",
    )
    .unwrap();
    let shown = hxd::accounts::set_access(&config, "hal", &["read_chat=on".into()]).unwrap();
    assert!(
        shown.contains("read_chat") && !shown.contains("read_chat_history"),
        "{shown}"
    );

    // An account with an identity is purged by its fingerprint, which
    // nothing can say once its file is gone.
    let fp = "6htgz65xb7yfs53dmhdanfmk7fgn995n1571rjnz8a36a1fks5z0";
    std::fs::write(
        td.path().join("accounts/ida.toml"),
        format!("password = \"pw\"\n[identity]\nfingerprint = \"{fp}\"\n"),
    )
    .unwrap();
    let said = hxd::accounts::remove(&config, "ida").unwrap();
    assert!(
        said.contains(&format!("hxd inbox purge ida --fingerprint {fp}")),
        "{said}"
    );

    hxd::accounts::remove(&config, "frank").unwrap();
    assert_eq!(core.reload_accounts(), (0, 1));
    let closed = loop {
        if let Err(e) = frank.recv().await {
            break e;
        }
    };
    assert!(matches!(closed, Error::Closed), "{closed:?}");
}

/// Does `f` carry self-info whose access has `b` as `on`?
fn self_access(f: &legacy::Frame, b: u8, on: bool) -> bool {
    f.ty == push::SELFINFO
        && f.bytes(tag::ACCESS)
            .is_some_and(|a| AccessBits::from_wire(a.try_into().unwrap()).has(b) == on)
}

#[tokio::test]
async fn a_role_grants_its_holders_and_an_edit_reaches_them_on_reload() {
    let td = tempfile::tempdir().unwrap();
    let d = td.path().display();
    let path = td.path().join("hxd-ng.toml");
    std::fs::write(
        &path,
        format!(
            "[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[roles]\nfile = \"{d}/roles.toml\"\n\
             [rooms]\nfile = \"{d}/rooms.toml\"\n"
        ),
    )
    .unwrap();
    let config = hxd::Config::load(&path).unwrap();
    std::fs::create_dir(td.path().join("accounts")).unwrap();
    write(
        &td.path().join("accounts"),
        "rita",
        "password = \"pw\"\nroles = [\"staff\"]\n[access]\nread_chat = true\n",
    );
    std::fs::write(
        td.path().join("roles.toml"),
        "[role.staff]\naccess = { get_user_info = true }\n",
    )
    .unwrap();
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let core = ctx.core.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(hxd_session::serve(listener, ctx));

    let mut rita = legacy::Client::login_at(addr, &Login::account("r", "rita", "pw"))
        .await
        .unwrap();
    let told = rita
        .recv_where(|f| self_access(f, bit::GET_USER_INFO, true))
        .await;
    assert!(told.is_ok(), "{told:?}");

    // SIGHUP's reload, which the store does without: part 8 removes it,
    // and what follows with it.
    if cfg!(feature = "store-accounts") {
        return;
    }
    hxd::roles::set_access(&config, "staff", &["send_chat=on".into()]).unwrap();
    assert_eq!(core.reload_accounts(), (1, 0));
    let told = rita
        .recv_where(|f| self_access(f, bit::SEND_CHAT, true))
        .await;
    assert!(told.is_ok(), "{told:?}");

    // The account's own `false` withholds what the role grants.
    hxd::accounts::set_access(&config, "rita", &["send_chat=off".into()]).unwrap();
    assert_eq!(core.reload_accounts(), (1, 0));
    let told = rita
        .recv_where(|f| self_access(f, bit::SEND_CHAT, false))
        .await;
    assert!(told.is_ok(), "{told:?}");

    // A key set by name is not outvoted by the same bit's number, and
    // the old name for history is renamed rather than doubled.
    write(
        &td.path().join("accounts"),
        "uma",
        "password = \"pw\"\n[access]\nchat_history = true\nraw_bits = [57]\n",
    );
    let shown = hxd::accounts::set_access(
        &config,
        "uma",
        &["send_media=off".into(), "read_chat_history=off".into()],
    )
    .unwrap();
    assert!(
        !shown.contains("send_media") && !shown.contains("history"),
        "{shown}"
    );
    let file = std::fs::read_to_string(td.path().join("accounts/uma.toml")).unwrap();
    assert!(
        !file.contains("raw_bits") && !file.contains("\nchat_history"),
        "{file}"
    );

    // A roles file broken meanwhile leaves the roles as they were.
    std::fs::write(td.path().join("roles.toml"), "[role.staff]\nkind = \"x\"\n").unwrap();
    assert!(hxd::build_ctx(&config, None, None, None, None).is_err());
    assert_eq!(core.reload_accounts(), (1, 0));
    let told = rita.recv_type(push::SELFINFO).await.unwrap();
    assert!(self_access(&told, bit::GET_USER_INFO, true));
    std::fs::write(td.path().join("roles.toml"), "").unwrap();
    hxd::roles::add(&config, "staff", None, None, None, Some("get_user_info")).unwrap();
    let password = hxd::accounts::Password::None;
    let added =
        hxd::accounts::add(&config, "sam", None, Some("rita"), None, &password, false).unwrap();
    assert!(added.contains("roles: staff"), "{added}");
    hxd::roles::add(&config, "bots", None, None, None, None).unwrap();
    let bot = hxd::accounts::add(&config, "relay2", None, None, None, &password, true).unwrap();
    assert!(bot.contains("roles: bots"), "{bot}");

    // Not while a room's gate names it; then taken out of the accounts
    // listing it, and with it what it granted.
    let rooms = td.path().join("rooms.toml");
    std::fs::write(&rooms, "[[room]]\nname = \"den\"\nread = [\"@staff\"]\n").unwrap();
    let refused = hxd::roles::remove(&config, "staff").unwrap_err();
    assert!(refused.contains("#den"), "{refused}");
    std::fs::write(&rooms, "").unwrap();
    let said = hxd::roles::remove(&config, "staff").unwrap();
    assert!(said.contains("2 accounts"), "{said}");
    assert!(
        !std::fs::read_to_string(td.path().join("accounts/rita.toml"))
            .unwrap()
            .contains("staff")
    );
    assert!(hxd::roles::remove(&config, "everyone").is_err());
    assert_eq!(core.reload_accounts(), (1, 0));
    let told = rita
        .recv_where(|f| self_access(f, bit::GET_USER_INFO, false))
        .await;
    assert!(told.is_ok(), "{told:?}");
    let shown = hxd::accounts::set_roles(&config, "rita", &[]).unwrap();
    assert!(!shown.contains("roles:"), "{shown}");
    assert!(hxd::accounts::set_roles(&config, "rita", &["+staff".into()]).is_err());
}

#[tokio::test]
async fn a_classic_save_keeps_the_bits_above_its_editor() {
    let td = tempfile::tempdir().unwrap();
    let d = td.path().display();
    let path = td.path().join("hxd-ng.toml");
    std::fs::write(
        &path,
        format!("[store]\npath = \"{d}/hx.db\"\n[hope]\nsecret_key = \"{d}/hope.key\"\n[paths]\naccounts = \"{d}/accounts\"\n[roles]\nfile = \"{d}/roles.toml\"\n"),
    )
    .unwrap();
    let config = hxd::Config::load(&path).unwrap();
    let dir = td.path().join("accounts");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        td.path().join("roles.toml"),
        "[role.staff]\naccess = { send_media = true }\n",
    )
    .unwrap();
    const HELD: &str = "read_chat = true\nsend_chat = true\nsend_msgs = true\n\
        voice_chat = true\nvideo_chat = true\nscreen_share = true\nraw_bits = [41]\n";
    write(
        &dir,
        "boss",
        &format!(
            "password = \"pw\"\nroles = [\"staff\"]\n[access]\n{HELD}\
             read_users = true\nmodify_users = true\n"
        ),
    );
    let tess = format!("password = \"pw\"\nroles = [\"staff\"]\n[access]\n{HELD}");
    let ctx = hxd::build_ctx(&config, None, None, None, None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(hxd_session::serve(listener, ctx));

    // 1.2 sends no version and shows bits to 31, 1.5 to 40, GLoarbLine to
    // 54. Each sends every bit it cannot show clear, and clears send-chat
    // and 41.
    for (version, tier) in [(0, 31), (150, 40), (197, 54)] {
        write(&dir, "tess", &tess);
        let login = Login {
            version,
            ..Login::account("boss", "boss", "pw")
        };
        let mut boss = legacy::Client::login_at(addr, &login).await.unwrap();
        let read = [(tag::LOGIN, b"tess".to_vec())];
        let opened = boss.call(ACCOUNT_READ, &read).await.unwrap();
        let opened = AccessBits::from_wire(opened.bytes(tag::ACCESS).unwrap().try_into().unwrap());
        assert!(opened.has(bit::SEND_MEDIA) && opened.has(bit::CHAT_HISTORY));
        let shown = AccessBits::from_raw(opened.raw() & u64::MAX << (63 - tier));
        let sent = shown.without(bit::SEND_CHAT).without(41);
        boss.call(ACCOUNT_MODIFY, &user("tess", None, "", sent))
            .await
            .unwrap();
        let mut expected = tess.replace("send_chat = true", "send_chat = false");
        let mut access = opened.without(bit::SEND_CHAT);
        if tier >= 41 {
            expected = expected.replace("raw_bits = [41]\n", "");
            access = access.without(41);
        }
        // The store keeps no text; the access read back below holds on both.
        if !cfg!(feature = "store-accounts") {
            let saved = std::fs::read_to_string(dir.join("tess.toml")).unwrap();
            assert_eq!(saved, expected, "version {version}");
        }
        let reread = boss.call(ACCOUNT_READ, &read).await.unwrap();
        assert_eq!(
            reread.bytes(tag::ACCESS).unwrap(),
            access.to_wire(),
            "version {version}"
        );
    }
}

/// `text` to the system account, and its answer.
async fn command(server: &Running, c: &mut legacy::Client, text: &str) -> String {
    let system = server.core.system_uid().unwrap();
    let trans = c
        .send(
            ClientHdr::Msg.as_u32(),
            &[
                (tag::UID, system.to_be_bytes().to_vec()),
                (tag::BODY, text.as_bytes().to_vec()),
            ],
        )
        .await
        .unwrap();
    assert!(!c.reply(trans).await.unwrap().is_error());
    let answer = c
        .recv_where(|f| f.ty == push::MSG && f.uint(tag::UID) == Some(u32::from(system)))
        .await
        .unwrap();
    hxproto::text::mac_roman_to_utf8(&answer.bytes(tag::BODY).unwrap())
}

const ROLES: &str = "[role.staff]\ntitle = \"Staff\"\nposition = 10\n\
    access = { get_user_info = true }\n\
    [role.editors]\ntitle = \"Editors\"\nposition = 20\naccess = { read_users = true }\n\
    [role.keepers]\nextra = { manage_rooms = true }\n";

#[tokio::test]
async fn a_role_is_given_only_by_someone_holding_what_it_grants() {
    let server = start_with(Some(ROLES)).await;
    server.put("tess", "password = \"pw\"\n");
    let mut tess = classic(&server, "tess", "pw").await;
    let (mut modern_tess, _) = ng::Client::account(server.ng, "tess", "pw", "tess-ng")
        .await
        .unwrap();
    let mut admin = classic(&server, "admin", "pw").await;
    let mut deputy = classic(&server, "deputy", "pw").await;

    // Who asks, what, and how the answer begins. In order: what tess
    // holds by then is part of the question.
    for (asker, text, answer) in [
        ("deputy", "/role add tess staff", "error: That account"),
        ("admin", "/role add tess staff", "ok: tess holds staff"),
        ("admin", "/role add tess keepers", "error: That account"),
        ("deputy", "/role add tess nobody", "error: There is no"),
        ("deputy", "/role add tess everyone", "error: There is no"),
        ("deputy", "/role remove tess staff", "error: That account"),
        ("admin", "/role add tess editors", "ok: tess holds editors"),
        ("tess", "/role add tess staff", "error: You are not"),
        ("admin", "/role remove tess keepers", "error: tess does not"),
    ] {
        let client = match asker {
            "admin" => &mut admin,
            "deputy" => &mut deputy,
            _ => &mut tess,
        };
        let said = command(&server, client, text).await;
        assert!(said.starts_with(answer), "{asker}: {text}: {said}");
    }
    assert_eq!(
        command(&server, &mut admin, "/role tess").await,
        "ok: tess \u{2014} roles staff editors; overrides none"
    );
    let listed = command(&server, &mut admin, "/roles").await;
    assert!(
        listed.contains("Editors (editors): 1\rStaff (staff): 1\reveryone: 6\r"),
        "{listed}"
    );

    // Both of tess's sessions hear what the roles gave.
    let told = tess
        .recv_where(|f| self_access(f, bit::GET_USER_INFO, true))
        .await;
    assert!(told.is_ok(), "{told:?}");
    let told = modern_tess
        .event_where("account_changed", |d| {
            d["access"].as_array().is_some_and(|a| {
                a.contains(&json!("get_user_info")) && a.contains(&json!("read_users"))
            })
        })
        .await;
    assert!(told.is_ok(), "{told:?}");

    // And Get User Info names them, highest first.
    let info = admin
        .call(
            ClientHdr::UserGetInfo.as_u32(),
            &[(tag::UID, tess.uid.unwrap().to_be_bytes().to_vec())],
        )
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&info.bytes(tag::BODY).unwrap()).into_owned();
    assert!(text.contains("\r   roles: Editors, Staff\r"), "{text:?}");
}

#[tokio::test]
async fn a_save_keeps_a_role_changed_while_the_editor_was_open() {
    let server = start_with(Some(ROLES)).await;
    write(
        server.accounts.path(),
        "tess",
        "password = \"pw\"\nroles = [\"staff\"]\n[access]\n",
    );
    let mut admin = classic(&server, "admin", "pw").await;
    let opened = admin
        .call(ACCOUNT_READ, &[(tag::LOGIN, b"tess".to_vec())])
        .await
        .unwrap();
    let shown = AccessBits::from_wire(opened.bytes(tag::ACCESS).unwrap().try_into().unwrap());
    assert!(shown.has(bit::GET_USER_INFO));

    // Staff stops granting it while the editor is open, and the save
    // changes only send-chat.
    std::fs::write(
        server.accounts.path().join("roles.toml"),
        ROLES.replace("get_user_info", "read_chat"),
    )
    .unwrap();
    server.core.reload_accounts();
    admin
        .call(
            ACCOUNT_MODIFY,
            &user("tess", None, "tess", shown.with(bit::SEND_CHAT)),
        )
        .await
        .unwrap();
    let file = std::fs::read_to_string(server.file("tess")).unwrap();
    // Neither what the role stopped granting nor what it started to.
    assert!(!file.contains("get_user_info"), "{file}");
    assert!(!file.contains("read_chat"), "{file}");
    assert!(file.contains("send_chat = true"), "{file}");
}

#[tokio::test]
async fn an_ng_client_reads_the_roles_and_who_holds_them() {
    let server = start_with(Some(ROLES)).await;
    write(
        server.accounts.path(),
        "tess",
        "password = \"pw\"\nroles = [\"staff\"]\n[access]\nsend_chat = false\nraw_bits = [41]\n",
    );
    write(
        server.accounts.path(),
        "boss",
        "password = \"pw\"\n[access]\nread_users = true\n[extra]\nmanage_roles = true\n",
    );
    let (mut tess, hello) = ng::Client::account(server.ng, "tess", "pw", "tess")
        .await
        .unwrap();
    assert!(hello["caps"].as_array().unwrap().contains(&json!("roles")));
    assert_eq!(
        hello["roles"]["list"][0],
        json!({ "name": "editors", "title": "Editors", "position": 20 })
    );
    assert!(hello["roles"].get("manage_roles").is_none(), "{hello}");
    assert_eq!(hello["self"]["roles"], json!(["staff"]));
    let (mut boss, hello) = ng::Client::account(server.ng, "boss", "pw", "boss")
        .await
        .unwrap();
    assert_eq!(hello["roles"]["manage_roles"], json!(true));

    assert_eq!(
        refused_ng(tess.request("role_list", json!({})).await),
        "access_denied"
    );
    let listed = boss.request("role_list", json!({})).await.unwrap();
    let staff = listed["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "staff")
        .unwrap();
    assert_eq!(staff["holder_count"], 1);
    assert_eq!(staff["access"], json!(["get_user_info"]));
    let got = boss
        .request("role_get", json!({ "name": "keepers" }))
        .await
        .unwrap();
    assert_eq!(got["role"]["extra"], json!(["manage_rooms"]));
    assert_eq!(got["holders"], json!([]));
    assert_eq!(
        refused_ng(boss.request("role_get", json!({ "name": "nobody" })).await),
        "no_such_role"
    );
    // The account as configured, and what its own file says over its roles.
    let tess_account = boss
        .request("account_get", json!({ "login": "tess" }))
        .await
        .unwrap();
    let a = &tess_account["account"];
    assert_eq!(a["roles"], json!(["staff"]));
    assert_eq!(a["grant"], json!([]));
    assert_eq!(a["raw_grant"], json!([41]));
    assert_eq!(a["deny"], json!(["send_chat"]));

    // A role given on the classic wire reaches the roster on this one.
    let mut admin = classic(&server, "admin", "pw").await;
    command(&server, &mut admin, "/role add tess editors").await;
    let tess_uid = tess.uid.unwrap();
    let told = boss
        .event_where("user_changed", |d| {
            d["user"]["uid"] == tess_uid && d["user"]["roles"] == json!(["staff", "editors"])
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
}

#[tokio::test]
async fn a_role_is_made_and_changed_only_within_what_its_editor_holds() {
    let server = start_with(Some(&format!("# kept across a server's edit\n{ROLES}"))).await;
    let dir = server.accounts.path();
    write(dir, "tess", "password = \"pw\"\nroles = [\"staff\"]\n");
    write(
        dir,
        "boss",
        "password = \"pw\"\n[access]\nread_users = true\nget_user_info = true\n\
         [extra]\nmanage_roles = true\n",
    );
    write(
        dir,
        "plain",
        "password = \"pw\"\n[access]\nread_users = true\n",
    );
    let mut tess = classic(&server, "tess", "pw").await;
    let (mut modern_tess, _) = ng::Client::account(server.ng, "tess", "pw", "tess-ng")
        .await
        .unwrap();
    let (mut boss, _) = ng::Client::account(server.ng, "boss", "pw", "boss")
        .await
        .unwrap();
    let (mut plain, _) = ng::Client::account(server.ng, "plain", "pw", "plain")
        .await
        .unwrap();
    // May kick, but the operator kept the flood exemption from lead,
    // which the kick bit would otherwise bring.
    write(
        dir,
        "lead",
        "password = \"pw\"\n[access]\nread_users = true\nget_user_info = true\n\
         disconnect_users = true\n[extra]\nmanage_roles = true\ncan_spam = false\n",
    );
    let (mut lead, _) = ng::Client::account(server.ng, "lead", "pw", "lead")
        .await
        .unwrap();

    // Who asks, what, and the refusal, if it is one. In order.
    for (asker, req, params, refusal) in [
        (
            "plain",
            "role_create",
            json!({ "name": "helpers" }),
            Some("access_denied"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "helpers", "access": ["disconnect_users"] }),
            Some("outranked"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "helpers", "title": "Helpers", "color": 0x11_2233,
                    "access": ["read_users"] }),
            None,
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "helpers" }),
            Some("already_exists"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "everyone" }),
            Some("already_exists"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "Bad Name" }),
            Some("bad_request"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "x", "extra": ["can_detach"] }),
            Some("bad_request"),
        ),
        (
            "boss",
            "role_create",
            json!({ "name": "x", "kind": "restriction" }),
            Some("bad_request"),
        ),
        (
            "boss",
            "role_update",
            json!({ "name": "nobody", "title": "N" }),
            Some("no_such_role"),
        ),
        // Keepers grants manage_rooms, which boss may not.
        (
            "boss",
            "role_update",
            json!({ "name": "keepers", "title": "K" }),
            Some("outranked"),
        ),
        (
            "boss",
            "role_update",
            json!({ "name": "staff", "access": ["get_user_info", "read_users"] }),
            None,
        ),
        (
            "boss",
            "role_delete",
            json!({ "name": "everyone" }),
            Some("bad_request"),
        ),
        (
            "boss",
            "role_update",
            json!({ "name": "helpers", "title": "" }),
            Some("bad_request"),
        ),
        // Every bit lead may give, but the kick bit would bring its
        // holder the flood exemption lead was kept from.
        (
            "lead",
            "role_update",
            json!({ "name": "staff",
                    "access": ["get_user_info", "read_users", "disconnect_users"] }),
            Some("outranked"),
        ),
    ] {
        let client = match asker {
            "boss" => &mut boss,
            "lead" => &mut lead,
            _ => &mut plain,
        };
        let said = client.request(req, params.clone()).await;
        match refusal {
            Some(code) => assert_eq!(refused_ng(said), code, "{req} {params}"),
            None => assert!(said.is_ok(), "{req} {params}: {said:?}"),
        }
    }
    let told = boss
        .event_where("roles_changed", |d| {
            d["list"].as_array().is_some_and(|l| {
                l.iter()
                    .any(|r| r["name"] == "helpers" && r["color"] == 0x11_2233)
            })
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
    // Staff's holder hears it on both wires.
    let told = tess
        .recv_where(|f| self_access(f, bit::READ_USERS, true))
        .await;
    assert!(told.is_ok(), "{told:?}");
    let told = modern_tess
        .event_where("account_changed", |d| {
            d["access"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("read_users")))
        })
        .await;
    assert!(told.is_ok(), "{told:?}");
    let roles = std::fs::read_to_string(dir.join("roles.toml")).unwrap();
    assert!(
        roles.starts_with("# kept across a server's edit\n"),
        "{roles}"
    );

    // A second change to how roles look so soon after the first waits,
    // and goes once it may.
    boss.request(
        "role_update",
        json!({ "name": "helpers", "title": "Aides" }),
    )
    .await
    .unwrap();
    server.core.clock().advance(Duration::from_secs(3));
    server.core.flush_roles_changed();
    let told = boss
        .event_where("roles_changed", |d| {
            d["list"]
                .as_array()
                .is_some_and(|l| l.iter().any(|r| r["title"] == "Aides"))
        })
        .await;
    assert!(told.is_ok(), "{told:?}");

    // A role written beside the server is there to the server's next
    // write, not made over.
    std::fs::write(dir.join("roles.toml"), format!("{roles}[role.beside]\n")).unwrap();
    assert_eq!(
        refused_ng(
            boss.request("role_create", json!({ "name": "beside" }))
                .await
        ),
        "already_exists"
    );

    // An administrator holds staff now, so boss may not touch it.
    let mut admin = classic(&server, "admin", "pw").await;
    assert!(command(&server, &mut admin, "/role add admin staff")
        .await
        .starts_with("ok"));
    assert_eq!(
        refused_ng(
            boss.request("role_update", json!({ "name": "staff", "title": "S" }))
                .await
        ),
        "outranked"
    );
    assert!(command(&server, &mut admin, "/role remove admin staff")
        .await
        .starts_with("ok"));

    // Deleted, it is taken from its holders and what it gave with it.
    boss.request("role_delete", json!({ "name": "staff" }))
        .await
        .unwrap();
    assert!(!std::fs::read_to_string(server.file("tess"))
        .unwrap()
        .contains("staff"));
    let told = tess
        .recv_where(|f| self_access(f, bit::GET_USER_INFO, false))
        .await;
    assert!(told.is_ok(), "{told:?}");
    assert_eq!(
        refused_ng(boss.request("role_get", json!({ "name": "staff" })).await),
        "no_such_role"
    );
}

#[tokio::test]
async fn an_ng_editor_gives_roles_and_writes_the_overrides_as_given() {
    let server = start_with(Some(ROLES)).await;
    let (mut admin, _) = ng::Client::account(server.ng, "admin", "pw", "root")
        .await
        .unwrap();

    // Made with a role and nothing of its own, it has what the role grants.
    let made = admin
        .request(
            "account_create",
            json!({ "login": "nia", "password": "pw", "roles": ["staff"] }),
        )
        .await
        .unwrap();
    assert_eq!(made["account"]["access"], json!(["get_user_info"]));
    assert_eq!(made["account"]["roles"], json!(["staff"]));
    assert_eq!(made["account"]["grant"], json!([]));
    assert_eq!(made["account"]["deny"], json!([]));
    assert!(!std::fs::read_to_string(server.file("nia"))
        .unwrap()
        .contains("get_user_info"));

    write(
        server.accounts.path(),
        "tess",
        "password = \"pw\"\nroles = [\"gone\"]\n[access]\nread_chat = true\n\
         send_chat = true # said by hand\n",
    );
    let (mut tess, _) = ng::Client::account(server.ng, "tess", "pw", "tess")
        .await
        .unwrap();
    // The list replaced, a name no role has kept because the file had it,
    // and the account's own keys exactly as sent.
    let updated = admin
        .request(
            "account_update",
            json!({ "login": "tess", "roles": ["gone", "staff", "editors"],
                    "grant": ["send_chat"], "deny": ["get_user_info"] }),
        )
        .await
        .unwrap();
    let a = &updated["account"];
    assert_eq!(a["roles"], json!(["gone", "staff", "editors"]));
    assert_eq!(a["access"], json!(["send_chat", "read_users"]));
    assert_eq!(
        (&a["grant"], &a["deny"], &a["raw_grant"], &a["raw_deny"]),
        (
            &json!(["send_chat"]),
            &json!(["get_user_info"]),
            &json!([]),
            &json!([])
        )
    );
    let file = std::fs::read_to_string(server.file("tess")).unwrap();
    assert!(file.contains("send_chat = true # said by hand"), "{file}");
    assert!(file.contains("get_user_info = false"), "{file}");
    assert!(!file.contains("read_chat"), "{file}");
    let told = tess
        .event_where("account_changed", |d| {
            d["access"] == json!(["send_chat", "read_users"])
        })
        .await;
    assert!(told.is_ok(), "{told:?}");

    // Roles alone leave the account's own keys as they are.
    admin
        .request(
            "account_update",
            json!({ "login": "tess", "roles": ["editors"] }),
        )
        .await
        .unwrap();
    let file = std::fs::read_to_string(server.file("tess")).unwrap();
    assert!(file.contains("get_user_info = false"), "{file}");

    for (params, code) in [
        (
            json!({ "login": "tess", "access": ["read_chat"], "grant": ["read_chat"] }),
            "bad_request",
        ),
        (
            json!({ "login": "tess", "grant": ["read_chat"], "deny": ["read_chat"] }),
            "bad_request",
        ),
        (json!({ "login": "tess", "raw_deny": [64] }), "bad_request"),
        (
            json!({ "login": "tess", "roles": ["nobody"] }),
            "no_such_role",
        ),
        (
            json!({ "login": "tess", "roles": ["everyone"] }),
            "no_such_role",
        ),
        // Keepers grants manage_rooms, which the administrator may not.
        (
            json!({ "login": "tess", "roles": ["keepers"] }),
            "outranked",
        ),
    ] {
        assert_eq!(
            refused_ng(admin.request("account_update", params.clone()).await),
            code,
            "{params}"
        );
    }
}

#[tokio::test]
async fn past_bulk_rows_an_ng_client_syncs_and_a_classic_one_hears_each_row() {
    let server = start_bulk(None, 1).await;
    let dir = server.accounts.path();
    for login in ["ann", "ben"] {
        write(
            dir,
            login,
            "password = \"pw\"\n[access]\nread_chat = true\n",
        );
    }
    let mut watcher = classic(&server, "deputy", "pw").await;
    let (mut ng_watcher, _) = ng::Client::account(server.ng, "editor", "pw", "ed")
        .await
        .unwrap();
    let ann = classic(&server, "ann", "pw").await;
    let ben = classic(&server, "ben", "pw").await;
    let uids = [ann.uid.unwrap(), ben.uid.unwrap()];

    for login in ["ann", "ben"] {
        write(
            dir,
            login,
            "password = \"pw\"\n[access]\nread_chat = true\ndisconnect_users = true\n",
        );
    }
    server.core.reload_accounts();
    for uid in uids {
        let told = watcher
            .recv_where(|f| f.ty == push::USER_CHANGE && f.uint(tag::UID) == Some(uid.into()))
            .await;
        assert!(told.is_ok(), "{told:?}");
    }
    assert!(ng_watcher.event("roster_stale").await.is_ok());
    let synced = ng_watcher.request("sync", json!({})).await.unwrap();
    for uid in uids {
        let row = synced["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["uid"] == uid)
            .unwrap();
        assert_eq!(row["admin"], json!(true), "{row}");
    }
}

#[tokio::test]
async fn neither_editor_gives_a_bot_a_password() {
    let server = start().await;
    write(
        server.accounts.path(),
        "relay",
        "bot = true\n[access]\nread_chat = true\n",
    );
    let chatter = access(&[bit::READ_CHAT]);
    let mut admin = classic(&server, "admin", "pw").await;
    assert_eq!(
        refused(
            admin
                .call(ACCOUNT_MODIFY, &user("relay", Some("pw"), "Relay", chatter))
                .await
        ),
        "A bot account has no password."
    );
    // A save that keeps what it has, which is none, is not refused.
    admin
        .call(ACCOUNT_MODIFY, &user("relay", None, "Relay", chatter))
        .await
        .unwrap();

    let (mut ng_admin, _) = ng::Client::account(server.ng, "admin", "pw", "root")
        .await
        .unwrap();
    let update = json!({ "login": "relay", "password": "pw" });
    match ng_admin.request("account_update", update).await {
        Err(Error::Refused { code, text }) => assert_eq!(
            (code.as_str(), text.as_str()),
            ("bad_request", "A bot account has no password.")
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
    let read = ng_admin
        .request("account_get", json!({ "login": "relay" }))
        .await
        .unwrap();
    assert_eq!(
        (&read["account"]["bot"], &read["account"]["password"]),
        (&json!(true), &json!(false))
    );
    let file = std::fs::read_to_string(server.file("relay")).unwrap();
    assert!(
        file.starts_with("bot = true\n") && !file.contains("password"),
        "{file}"
    );
}
