//! The core file (`docs/proposals/account-store.md` §4.1), as the binary
//! resolves it from a real config file: made beside the accounts on a
//! server whose config names no database, and a start refused when core
//! data sits in a file that config no longer makes the core.

use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use hxd_testclient::ng;
use tokio::net::TcpStream;

/// Killed when the test ends, however it ends.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `hxd` in `dir` with `config` after an ng-only server's own sections.
fn spawn(dir: &Path, ng: SocketAddr, config: &str, stderr: Stdio) -> Child {
    std::fs::write(
        dir.join("hxd-ng.toml"),
        format!("[server]\nclassic = false\n[ng]\nbind = \"{ng}\"\n{config}"),
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_hxd"))
        .args(["--config", "hxd-ng.toml"])
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap()
}

fn free_port() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

#[tokio::test]
#[cfg_attr(
    feature = "store-accounts",
    ignore = "the core file found with none named, which the store refuses: part 8 makes [store] path required, and rewrites this test"
)]
async fn a_server_naming_no_database_keeps_its_core_file_beside_the_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let _server = serve(dir.path(), "").unwrap();
    let text = std::fs::read_to_string(dir.path().join("hxd-ng.toml")).unwrap();
    let ng: SocketAddr = (text.lines())
        .find_map(|l| l.strip_prefix("bind = \""))
        .and_then(|l| l.strip_suffix('"'))
        .unwrap()
        .parse()
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(ng).await.is_err() {
        assert!(tokio::time::Instant::now() < deadline, "hxd never listened");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ng::Client::guest(ng, "Probe").await.unwrap();
    let meta = hxd_store_sqlite::peek(&dir.path().join("hxd-ng.db"))
        .unwrap()
        .meta;
    assert_eq!(meta.get("core_origin").map(String::as_str), Some("created"));
}

#[tokio::test]
async fn a_start_is_refused_while_core_data_is_in_another_file() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("hxd-ng.db");
    hxd_store_sqlite::SqliteStore::open(&old, hxd_store_sqlite::Synchronous::Normal).unwrap();
    rusqlite::Connection::open(&old)
        .unwrap()
        .execute_batch("INSERT INTO media_block VALUES (x'00', 0, 'op');")
        .unwrap();
    let config = "[inbox]\ndb = \"mail.db\"\n";
    let mut server = Server(spawn(dir.path(), free_port(), config, Stdio::piped()));
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            break status;
        }
        assert!(std::time::Instant::now() < deadline, "hxd started");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    server
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();
    assert!(!status.success(), "{said}");
    assert!(
        said.contains("hxd-ng.db holds core data") && said.contains("mail.db"),
        "{said}"
    );
    assert!(!dir.path().join("mail.db").exists(), "nothing made");
}

/// A core whose only rows are its own record, as a first start with no
/// section leaves it, is still the core: a section naming a file later
/// does not make that file the core in its place.
#[test]
#[cfg_attr(
    feature = "store-accounts",
    ignore = "the core file found with none named, which the store refuses: part 8 makes [store] path required, and rewrites this test"
)]
fn a_core_holding_only_its_record_is_not_moved_by_a_section_naming_a_file() {
    let dir = tempfile::tempdir().unwrap();
    start(dir.path(), "").unwrap();
    assert!(meta(dir.path(), CORE).contains_key("core_origin"));
    refused(
        start(dir.path(), "[news]\ndb = \"@/news.db\"\n"),
        &["hxd-ng.db holds core data", "news.db"],
    );
    assert!(!dir.path().join("news.db").exists(), "nothing made");
}

// --- A store that is not what it was (§4.4) ------------------------------

use std::collections::BTreeMap;
use std::path::PathBuf;

use hxd::store::Stamp;

const CORE: &str = "hxd-ng.db";
const HISTORY: &str = "hxd-ng-history.db";
const H: &str = "[history]\n";
const HN: &str = "[history]\n[news]\n";

/// A config for a server in `dir` whose files are named absolutely, so a
/// start run in this process finds what the binary would.
fn write_config(dir: &Path, sections: &str) {
    let d = dir.display();
    // The store requires the core file named: the one the sections name;
    // and a server from before had an accounts directory to import.
    if cfg!(feature = "store-accounts") && !dir.join("accounts.imported").exists() {
        std::fs::create_dir_all(dir.join("accounts")).unwrap();
    }
    let sections = match (
        cfg!(feature = "store-accounts"),
        sections.contains("[store]"),
    ) {
        (true, false) => {
            let inbox = (sections.split_once("[inbox]\ndb = "))
                .and_then(|(_, rest)| rest.lines().next())
                .unwrap_or("\"@/hxd-ng.db\"");
            format!("[store]\npath = {inbox}\n{sections}")
        }
        _ => sections.to_owned(),
    };
    std::fs::write(
        dir.join("hxd-ng.toml"),
        format!(
            "[server]\nclassic = false\n[ng]\nbind = \"{}\"\n[paths]\naccounts = \"{d}/accounts\"\n\
             {}",
            free_port(),
            sections.replace('@', &d.to_string())
        ),
    )
    .unwrap();
}

/// Start `hxd` with `sections`: `Ok` once it says its ng port is bound,
/// which it says after its stores are open, killed then; the refusal it exited
/// with otherwise.
fn start(dir: &Path, sections: &str) -> Result<(), String> {
    serve(dir, sections).map(drop)
}

/// [`start`], the server left running until it is dropped.
fn serve(dir: &Path, sections: &str) -> Result<Server, String> {
    // The port is free when chosen and may be taken before it is bound.
    for _ in 0..4 {
        match serve_once(dir, sections) {
            Err(e) if e.contains("Address already in use") => continue,
            got => return got,
        }
    }
    panic!("no free port held long enough to bind");
}

fn serve_once(dir: &Path, sections: &str) -> Result<Server, String> {
    use std::io::BufRead;
    write_config(dir, sections);
    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_hxd"))
            .args(["--config", "hxd-ng.toml"])
            .current_dir(dir)
            .env_remove("RUST_LOG")
            .env_remove("HXD_DEBUG")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let (tx, rx) = std::sync::mpsc::channel();
    let err = std::io::BufReader::new(server.0.stderr.take().unwrap());
    std::thread::spawn(move || {
        for line in err.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut said = String::new();
    loop {
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(line) if line.contains("hotline-ng WebSocket on") => return Ok(server),
            Ok(line) => said += &(line + "\n"),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(said),
            Err(_) => panic!("hxd neither served nor exited: {said}"),
        }
    }
}

/// A start with `sections` that stops after `stamp`, as a crash there
/// would leave it.
fn crash(dir: &Path, sections: &str, stamp: Stamp) {
    write_config(dir, sections);
    let config = hxd::Config::load(&dir.join("hxd-ng.toml")).unwrap();
    hxd::start_stores(&config, stamp).unwrap();
}

/// `hxd` run as an operator command in `dir`.
fn hxd(dir: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(env!("CARGO_BIN_EXE_hxd"))
        .args(["--config", "hxd-ng.toml"])
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        Ok(said)
    } else {
        Err(said)
    }
}

fn exec(dir: &Path, file: &str, sql: &str) {
    rusqlite::Connection::open(dir.join(file))
        .unwrap()
        .execute_batch(sql)
        .unwrap();
}

fn meta(dir: &Path, file: &str) -> BTreeMap<String, String> {
    hxd_store_sqlite::peek(&dir.join(file)).unwrap().meta
}

fn sequence(dir: &Path, file: &str, table: &str) -> i64 {
    hxd_store_sqlite::peek(&dir.join(file))
        .unwrap()
        .sequences
        .get(table)
        .copied()
        .unwrap_or(0)
}

fn count(dir: &Path, file: &str, sql: &str) -> i64 {
    rusqlite::Connection::open(dir.join(file))
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// A copy of a database file as a backup takes it, its log included.
#[derive(Clone)]
struct Backup(Vec<u8>, Option<Vec<u8>>);

fn save(dir: &Path, file: &str) -> Backup {
    let path = dir.join(file);
    Backup(
        std::fs::read(&path).unwrap(),
        std::fs::read(sidecar(&path, "-wal")).ok(),
    )
}

fn restore(dir: &Path, file: &str, copy: &Backup) {
    let path = dir.join(file);
    std::fs::write(&path, &copy.0).unwrap();
    let _ = std::fs::remove_file(sidecar(&path, "-shm"));
    match &copy.1 {
        Some(wal) => std::fs::write(sidecar(&path, "-wal"), wal).unwrap(),
        None => {
            let _ = std::fs::remove_file(sidecar(&path, "-wal"));
        }
    }
}

fn remove(dir: &Path, file: &str) {
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(sidecar(&dir.join(file), suffix));
    }
}

fn refused(got: Result<(), String>, why: &[&str]) {
    let said = got.expect_err("started");
    for w in why {
        assert!(said.contains(w), "{w:?} not in {said}");
    }
}

const RESTORE: &str = "copied at one moment";

/// Each history the lineage check is given, as a run of starts, crashes,
/// copies and restores: whether each start is accepted is the case.
#[test]
fn the_lineage_check_accepts_one_history_and_refuses_two() {
    #[derive(Clone, Copy)]
    enum Step {
        Start(&'static str),
        Refuse(&'static str),
        Crash(&'static str, Stamp),
        /// Copies of the core, the history store, or both.
        Save(&'static str, &'static [&'static str]),
        Restore(&'static str),
        Hxd(&'static [&'static str]),
    }
    use Step::*;
    const BOTH: &[&str] = &[CORE, HISTORY];
    let cases: &[(&str, &[Step])] = &[
        (
            "a core and its store from one moment",
            &[Start(H), Save("b", BOTH), Start(H), Restore("b"), Start(H)],
        ),
        (
            "a core from before a start that stamped the store",
            &[
                Start(H),
                Save("c", &[CORE]),
                Start(H),
                Restore("c"),
                Refuse(H),
            ],
        ),
        (
            "matching copies restored and run, then the first history's store",
            &[
                Start(H),
                Save("b", BOTH),
                Start(H),
                Save("first", &[HISTORY]),
                Restore("b"),
                Start(H),
                Restore("first"),
                Refuse(H),
            ],
        ),
        (
            "a crash after the log",
            &[Start(H), Crash(H, Stamp::Logged), Start(H)],
        ),
        (
            "a crash after the stamps",
            &[Start(H), Crash(H, Stamp::Stores), Start(H)],
        ),
        (
            "a crash between two stores' stamps",
            &[
                Start(HN),
                Crash(HN, Stamp::FirstStore),
                Start(HN),
                Crash(HN, Stamp::FirstStore),
                Crash(HN, Stamp::FirstStore),
                Start(HN),
            ],
        ),
        (
            "a first start crashing after the stamps",
            &[Crash(H, Stamp::Stores), Start(H)],
        ),
        (
            "two interrupted starts, one with the section off",
            &[
                Start(H),
                Crash(H, Stamp::Stores),
                Crash("", Stamp::Logged),
                Crash(H, Stamp::Logged),
                Start(H),
            ],
        ),
        (
            "a store placed by a start that crashed before stamping it",
            &[Crash(H, Stamp::None), Start(H)],
        ),
        (
            "a section off and on again",
            &[Start(H), Start(""), Start(H)],
        ),
        (
            "a section off and on again with the core from before its stamp",
            &[
                Start(H),
                Save("c", &[CORE]),
                Start(H),
                Start(""),
                Restore("c"),
                Refuse(H),
            ],
        ),
        (
            "a store with no id once stamped, then kept",
            &[
                Crash(H, Stamp::None),
                Save("unstamped", &[HISTORY]),
                Start(H),
                Restore("unstamped"),
                Refuse(H),
                Hxd(&["store", "recreate", "history", "--keep"]),
                Start(H),
            ],
        ),
        (
            "a core restored alone, its store recreated",
            &[
                Start(H),
                Save("c", &[CORE]),
                Start(H),
                Restore("c"),
                Refuse(H),
                Hxd(&["store", "recreate", "history", "--yes"]),
                Start(H),
                Start(H),
            ],
        ),
    ];
    for (case, steps) in cases {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let mut copies: BTreeMap<&str, Vec<(&str, Backup)>> = BTreeMap::new();
        for (i, step) in steps.iter().enumerate() {
            let at = format!("{case}, step {i}");
            match *step {
                Start(s) => start(dir, s).unwrap_or_else(|e| panic!("{at}: {e}")),
                Refuse(s) => {
                    let said = start(dir, s).expect_err(&at);
                    for w in ["history store's run id", HISTORY, RESTORE] {
                        assert!(said.contains(w), "{at}: {w:?} not in {said}");
                    }
                }
                Crash(s, stamp) => crash(dir, s, stamp),
                Save(name, files) => {
                    let saved = files.iter().map(|f| (*f, save(dir, f))).collect();
                    copies.insert(name, saved);
                }
                Restore(name) => {
                    for (f, c) in &copies[name] {
                        restore(dir, f, c);
                    }
                }
                Hxd(args) => {
                    hxd(dir, args).unwrap_or_else(|e| panic!("{at}: {e}"));
                }
            }
        }
    }
}

/// A store moved to a file of its own keeps its run id, so it is the
/// store it was; without it, once stamped, it is not.
#[test]
fn a_store_moved_out_with_its_run_id_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    // A server from before, its chat in its one file.
    hxd_store_sqlite::SqliteStore::open(dir.join("hx.db"), hxd_store_sqlite::Synchronous::Normal)
        .unwrap();
    exec(
        dir,
        "hx.db",
        "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'hi', 0);",
    );
    let shared = "[store]\npath = \"@/hx.db\"\n[history]\n";
    start(dir, shared).unwrap();
    exec(
        dir,
        "hx.db",
        &format!(
            "VACUUM INTO '{}';
             UPDATE store_meta SET value = 'h.db' WHERE key = 'placed:history';",
            dir.join("h.db").display()
        ),
    );
    exec(
        dir,
        "h.db",
        "DELETE FROM run_log; DELETE FROM store_meta WHERE key <> 'core_id'
         AND key NOT LIKE 'applied_through:%' AND key NOT LIKE 'run_id:%';
         DELETE FROM account_role; DELETE FROM account_access; DELETE FROM account_extra;
         DELETE FROM hope_secret; DELETE FROM account; DELETE FROM role_access;
         DELETE FROM role_extra; DELETE FROM role; DELETE FROM owed_job;",
    );
    let own = "[store]\npath = \"@/hx.db\"\n[history]\ndb = \"@/h.db\"\n";
    start(dir, own).unwrap();
    exec(
        dir,
        "h.db",
        "DELETE FROM store_meta WHERE key = 'run_id:history';",
    );
    refused(start(dir, own), &["history store's run id is none"]);
}

/// An operator command against a store from another history refuses as
/// a start would, and stamps nothing.
#[test]
fn a_direct_command_refuses_a_mismatch_and_writes_no_id() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    let redact = ["history", "redact", "1", "--reason", "spam"];
    let said = hxd(dir, &redact).unwrap_err();
    assert!(
        !said.contains("run id"),
        "one history goes on to its answer: {said}"
    );
    let old = save(dir, CORE);
    start(dir, H).unwrap();
    restore(dir, CORE, &old);
    let (id, logged) = (
        meta(dir, HISTORY)["run_id:history"].clone(),
        count(dir, CORE, "SELECT count(*) FROM run_log"),
    );
    let said = hxd(dir, &redact).unwrap_err();
    assert!(said.contains("history store's run id"), "{said}");
    assert_eq!(meta(dir, HISTORY)["run_id:history"], id);
    assert_eq!(count(dir, CORE, "SELECT count(*) FROM run_log"), logged);
}

/// A store's file gone is a refusal naming it, never a new file, until
/// the operator recreates it, owing nothing and above the core's ids.
#[test]
fn a_missing_store_refuses_until_recreated_above_the_cores_ids() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    exec(
        dir,
        CORE,
        "INSERT INTO report (kind, target_line, reason, at) VALUES (0, 50, 'spam', 0);
         INSERT INTO owed_job (store, kind, login, created_at) VALUES ('history', 0, 'a', 0);",
    );
    remove(dir, HISTORY);
    refused(
        start(dir, H),
        &["history", HISTORY, "missing", "store recreate history"],
    );
    assert!(!dir.join(HISTORY).exists(), "nothing made");
    hxd(dir, &["store", "recreate", "history"]).unwrap();
    let made = meta(dir, HISTORY);
    assert_eq!(made["core_id"], meta(dir, CORE)["core_id"]);
    assert_eq!(made["applied_through:history"], "1");
    assert_eq!(sequence(dir, HISTORY, "chat_line"), 50);
    start(dir, H).unwrap();
}

/// A history file from before a line the core reports refuses, and is
/// kept on the operator's word with its ids raised above it.
#[test]
fn a_store_issuing_ids_the_core_names_refuses_until_kept() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    let before = save(dir, HISTORY);
    exec(
        dir,
        HISTORY,
        "INSERT INTO chat_line (nick, body, at) VALUES ('a', '1', 0), ('a', '2', 0), ('a', '3', 0);",
    );
    exec(
        dir,
        CORE,
        "INSERT INTO report (kind, target_line, reason, at) VALUES (0, 3, 'spam', 0);",
    );
    restore(dir, HISTORY, &before);
    refused(
        start(dir, H),
        &[HISTORY, "chat_line ids from 1", "up to 3", "--keep"],
    );
    hxd(dir, &["store", "recreate", "history", "--keep"]).unwrap();
    assert_eq!(sequence(dir, HISTORY, "chat_line"), 3);
    start(dir, H).unwrap();
}

/// The marker and core id checks, each from a file set by hand as a
/// restore would leave it.
#[test]
fn a_store_ahead_of_the_core_or_behind_its_floor_or_another_cores_refuses() {
    let cases: &[(&str, &str, &str)] = &[
        (
            HISTORY,
            "INSERT OR REPLACE INTO store_meta VALUES ('applied_through:history', '7');",
            "issued jobs only up to 0",
        ),
        (
            CORE,
            "INSERT INTO store_meta VALUES ('compacted_through:history', '5');",
            "jobs up to 5 were compacted away",
        ),
        (
            HISTORY,
            "UPDATE store_meta SET value = '00' WHERE key = 'core_id';",
            "belongs to another server's core file",
        ),
    ];
    for (file, sql, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, H).unwrap();
        exec(dir, file, sql);
        refused(start(dir, H), &[HISTORY, why]);
    }
    // A store file from before core ids is this core's.
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    exec(
        dir,
        HISTORY,
        "DELETE FROM store_meta WHERE key = 'core_id';",
    );
    start(dir, H).unwrap();
    assert_eq!(meta(dir, HISTORY)["core_id"], meta(dir, CORE)["core_id"]);
}

const LINE_AND_REACTION: &str = "
    INSERT INTO chat_line (nick, body, at) VALUES ('alice', 'hi', 0);
    INSERT INTO chat_reaction (line, key, reactor, nick, at)
      VALUES (last_insert_rowid(), x'01', 'l:alice', 'alice', 0);";
const PURGE_ALICE: &str =
    "INSERT INTO owed_job (store, kind, login, created_at) VALUES ('history', 0, 'alice', 0);";
const REACTIONS: &str = "SELECT count(*) FROM chat_reaction";

/// A store restored from an older copy of this history is accepted and
/// brought forward by the jobs since.
#[test]
fn a_store_from_an_older_copy_is_replayed_forward() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    exec(dir, HISTORY, LINE_AND_REACTION);
    let older = save(dir, HISTORY);
    start(dir, H).unwrap();
    exec(dir, CORE, PURGE_ALICE);
    start(dir, H).unwrap();
    assert_eq!(count(dir, HISTORY, REACTIONS), 0);
    restore(dir, HISTORY, &older);
    assert_eq!(count(dir, HISTORY, REACTIONS), 1);
    start(dir, H).unwrap();
    assert_eq!(count(dir, HISTORY, REACTIONS), 0);
    assert_eq!(meta(dir, HISTORY)["applied_through:history"], "1");
}

/// A section absent marks its jobs done; added later, a file of its own
/// owes none of them, and the shared file it went to before owes them
/// all.
#[test]
fn a_section_added_later_owes_what_its_file_missed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, "").unwrap();
    exec(dir, CORE, &PURGE_ALICE.repeat(2));
    start(dir, "").unwrap();
    let pending = "SELECT count(*) FROM owed_job WHERE done_at IS NULL";
    assert_eq!(
        count(dir, CORE, pending),
        0,
        "done with nothing to apply them to"
    );
    // What a file of its own starts above: a line the core names, and a
    // job compacted away.
    exec(
        dir,
        CORE,
        "INSERT INTO report (kind, target_line, reason, at) VALUES (0, 9, 'spam', 0);
         INSERT INTO store_meta VALUES ('compacted_through:history', '1');",
    );
    start(dir, H).unwrap();
    assert_eq!(meta(dir, HISTORY)["applied_through:history"], "2");
    assert_eq!(sequence(dir, HISTORY, "chat_line"), 9);

    // A server from before, whose chat is in its one file.
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    hxd_store_sqlite::SqliteStore::open(dir.join("hx.db"), hxd_store_sqlite::Synchronous::Normal)
        .unwrap();
    exec(dir, "hx.db", LINE_AND_REACTION);
    let inbox = "[inbox]\ndb = \"@/hx.db\"\n";
    start(dir, inbox).unwrap();
    exec(dir, "hx.db", PURGE_ALICE);
    start(dir, inbox).unwrap();
    assert_eq!(count(dir, "hx.db", REACTIONS), 1);
    start(dir, &format!("{inbox}{H}")).unwrap();
    assert_eq!(count(dir, "hx.db", REACTIONS), 0);
    assert_eq!(meta(dir, "hx.db")["applied_through:history"], "1");
}

/// `recreate` is refused beside a running server, and asks, saying what
/// is lost, before it replaces a file.
#[test]
fn recreate_asks_first_and_never_beside_a_running_server() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let server = serve(dir, H).unwrap();
    let recreate = ["store", "recreate", "history", "--yes"];
    let said = hxd(dir, &recreate).unwrap_err();
    assert!(said.contains("stop it first"), "{said}");
    drop(server);
    let id = meta(dir, HISTORY)["run_id:history"].clone();
    let said = hxd(dir, &recreate[..3]).unwrap_err();
    for w in [
        "is replaced by an empty file",
        "signing marks",
        "nothing changed",
    ] {
        assert!(said.contains(w), "{w:?} not in {said}");
    }
    assert_eq!(meta(dir, HISTORY)["run_id:history"], id, "unchanged");
    hxd(dir, &recreate).unwrap();
    start(dir, H).unwrap();
}

/// What a start leaves that a later start reads: each database file in
/// the directory, its `store_meta`, its sequences, its schema version,
/// and the run ids and jobs it holds and which of those are done.
type State = BTreeMap<
    String,
    (
        BTreeMap<String, String>,
        BTreeMap<String, i64>,
        i64,
        Vec<String>,
    ),
>;

/// Each row of `sql`'s answer as text, none where the table is not there.
fn rows(conn: &rusqlite::Connection, sql: &str) -> Vec<String> {
    let Ok(mut stmt) = conn.prepare(sql) else {
        return Vec::new();
    };
    stmt.query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

fn state(dir: &Path) -> State {
    let mut out = State::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        // A link to nowhere is no file.
        if !name.ends_with(".db") || !path.exists() {
            continue;
        }
        let peek = hxd_store_sqlite::peek(&path).unwrap();
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let mut logged = rows(
            &conn,
            "SELECT store || ' ' || run_id FROM run_log ORDER BY rowid",
        );
        logged.extend(rows(
            &conn,
            "SELECT id || ' ' || (done_at IS NOT NULL) FROM owed_job ORDER BY id",
        ));
        out.insert(name, (peek.meta, peek.sequences, peek.version, logged));
    }
    out
}

/// Whatever refuses a start, or fails it before its checks pass, leaves
/// every separate store's file as it found it (the core, and a store
/// kept in it, may already be migrated and its origin and core_id
/// recorded), so the start after the cause is put right
/// goes on as if it had never run: a new store's file is made and placed
/// then, not before. One that fails making a new file may leave another
/// it made, whole and unplaced, which the next start takes as found; a
/// start interrupted after its checks is finished by the next (the
/// lineage table's crashes).
#[test]
fn a_start_that_fails_changes_nothing_a_later_start_reads() {
    type Act = fn(&Path);
    let cases: &[(&str, &str, Act, &str)] = &[
        ("missing", HISTORY, |d| remove(d, HISTORY), "missing"),
        (
            "another core's",
            HISTORY,
            |d| {
                exec(
                    d,
                    HISTORY,
                    "UPDATE store_meta SET value = '00' WHERE key = 'core_id';",
                )
            },
            "another server's core",
        ),
        (
            "ids the core names",
            CORE,
            |d| {
                exec(
                    d,
                    CORE,
                    "INSERT INTO report (kind, target_line, reason, at) VALUES (0, 5, 'x', 0);",
                )
            },
            "names ids up to 5",
        ),
        (
            "jobs the core never issued",
            HISTORY,
            |d| {
                exec(
                    d,
                    HISTORY,
                    "INSERT OR REPLACE INTO store_meta VALUES ('applied_through:history', '7');",
                )
            },
            "issued jobs only up to",
        ),
        (
            "below the compacted floor",
            CORE,
            |d| {
                exec(
                    d,
                    CORE,
                    "INSERT INTO store_meta VALUES ('compacted_through:history', '5');",
                )
            },
            "compacted away",
        ),
        (
            "another history",
            HISTORY,
            |d| {
                exec(
                    d,
                    HISTORY,
                    "UPDATE store_meta SET value = 'ff' WHERE key = 'run_id:history';",
                )
            },
            "never logged",
        ),
        (
            "a newer hxd's",
            HISTORY,
            |d| {
                let newer = hxd_store_sqlite::SCHEMA_VERSION + 1;
                exec(d, HISTORY, &format!("PRAGMA user_version = {newer};"))
            },
            "newer hxd",
        ),
    ];
    // Each with a new store beside it, which a refused start must not make.
    let both = "[history]\n[news]\n";
    for (case, file, broken, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, H).unwrap();
        let good = save(dir, file);
        broken(dir);
        let before = state(dir);
        refused(start(dir, both), &[why]);
        assert_eq!(state(dir), before, "{case}");
        restore(dir, file, &good);
        start(dir, both).unwrap();
        assert_eq!(meta(dir, CORE)["placed:news"], "hxd-ng-news.db", "{case}");
    }

    // A new store's file that cannot be made: a link to nowhere, which
    // no create may follow, whoever runs it.
    #[cfg(unix)]
    for history_new in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, if history_new { "" } else { H }).unwrap();
        exec(dir, CORE, PURGE_ALICE);
        std::os::unix::fs::symlink(dir.join("nowhere/n.db"), dir.join("n.db")).unwrap();
        let before = state(dir);
        // `[store] path` named, or `[news] db` would be the core.
        let unmakeable = "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[news]\ndb = \"@/n.db\"\n";
        refused(start(dir, unmakeable), &["n.db"]);
        let after = state(dir);
        if history_new {
            // A file made before the one that failed stays, whole and
            // unplaced, and the next start takes it as found.
            let made = &after[HISTORY].0;
            assert_eq!(made["core_id"], meta(dir, CORE)["core_id"]);
            assert_eq!(made["applied_through:history"], "1");
            assert!(!meta(dir, CORE).contains_key("placed:history"));
            let mut without = after.clone();
            without.remove(HISTORY);
            assert_eq!(without, before, "an open that fails, beside a file made");
        } else {
            assert_eq!(after, before, "an open that fails");
        }
        std::fs::remove_file(dir.join("n.db")).unwrap();
        start(dir, unmakeable).unwrap();
        assert_eq!(meta(dir, CORE)["placed:news"], "n.db");
        assert_eq!(meta(dir, CORE)["placed:history"], HISTORY);
        assert_eq!(meta(dir, HISTORY)["applied_through:history"], "1");
    }
}

/// The operator commands that open the separate stores refuse a store
/// whose file is missing, as a start would, rather than report that they
/// took nothing from it.
#[test]
fn a_direct_command_refuses_a_missing_store() {
    let commands: &[&[&str]] = &[
        &["purge", "alice", "--reason", "spam"],
        &["purge", "alice", "--reason", "spam", "--dry-run"],
        &["inbox", "purge", "alice"],
    ];
    for args in commands {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, H).unwrap();
        remove(dir, HISTORY);
        let said = hxd(dir, args).unwrap_err();
        assert!(said.contains("missing"), "{args:?}: {said}");
    }
}

/// `--keep` on a core with no id yet leaves the file's as it is.
#[test]
fn keeping_a_store_never_takes_its_core_id() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    let id = meta(dir, HISTORY)["core_id"].clone();
    exec(dir, CORE, "DELETE FROM store_meta WHERE key = 'core_id';");
    hxd(dir, &["store", "recreate", "history", "--keep"]).unwrap();
    assert_eq!(meta(dir, HISTORY)["core_id"], id);
}

/// What `recreate` says it replaces includes the rows a store never
/// placed left in the file.
#[test]
fn recreate_names_the_rows_of_a_store_never_placed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    hxd_store_sqlite::SqliteStore::open(dir.join("h.db"), hxd_store_sqlite::Synchronous::Normal)
        .unwrap();
    exec(
        dir,
        "h.db",
        "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'hi', 0);",
    );
    start(
        dir,
        "[store]\npath = \"@/s.db\"\n[history]\ndb = \"@/h.db\"\n",
    )
    .unwrap();
    let said = hxd(dir, &["store", "recreate", "history"]).unwrap_err();
    assert!(
        said.contains("the rows an earlier run of the news and avatars and push store"),
        "{said}"
    );
}

/// `--dry-run` is no flag of `store`: refused, not dropped.
#[test]
fn a_dry_run_of_recreate_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    let id = meta(dir, HISTORY)["run_id:history"].clone();
    let said = hxd(dir, &["--dry-run", "store", "recreate", "history", "--yes"]).unwrap_err();
    assert!(said.contains("--dry-run"), "{said}");
    assert_eq!(meta(dir, HISTORY)["run_id:history"], id);
}

/// `--keep` takes a file whose jobs the core cannot bring forward for
/// nothing: it refuses, and leaves the file as it was.
#[test]
fn keeping_a_store_the_jobs_cannot_bring_forward_is_refused() {
    let cases: &[(&str, &str, &str)] = &[
        (
            HISTORY,
            "INSERT OR REPLACE INTO store_meta VALUES ('applied_through:history', '7');",
            "issued jobs only up to",
        ),
        (
            CORE,
            "INSERT INTO store_meta VALUES ('compacted_through:history', '5');",
            "compacted away",
        ),
    ];
    for (file, sql, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, H).unwrap();
        exec(dir, file, sql);
        let before = state(dir);
        let said = hxd(dir, &["store", "recreate", "history", "--keep"]).unwrap_err();
        assert!(said.contains(why), "{said}");
        assert_eq!(state(dir), before, "{why}");
    }
}

/// However far `recreate` gets before it stops, as a crash would stop
/// it: the store's path holds the old store or the new one, whole, which
/// a start takes; files beside it that are not the store's are left as
/// they were; and a run again finishes the job, mode and all.
#[test]
fn recreate_stopped_anywhere_leaves_a_store_and_a_rerun_finishes() {
    use hxd::store::Halt;
    let strangers = [".new", ".old", ".recreate", ".new-wal"];
    for halt in [
        Halt::Staged,
        Halt::Built,
        Halt::Folded,
        Halt::Moved,
        Halt::Swept,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        start(dir, H).unwrap();
        exec(
            dir,
            HISTORY,
            "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'old', 0);",
        );
        for s in strangers {
            std::fs::write(dir.join(format!("{HISTORY}{s}")), "not the store's").unwrap();
        }
        let config = hxd::Config::load(&dir.join("hxd-ng.toml")).unwrap();
        hxd::store::recreate_until(&config, "history", false, |_| true, Some(halt)).unwrap_err();
        // Left as a crash leaves it, and nobody else's to write in.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let stage = (std::fs::read_dir(dir).unwrap())
                .map(|e| e.unwrap().path())
                .find(|p| p.to_string_lossy().contains(".recreate-"))
                .expect("a halt leaves its stage");
            let mode = std::fs::metadata(&stage).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{halt:?}");
        }
        let lines = count(dir, HISTORY, "SELECT count(*) FROM chat_line");
        let replaced = matches!(halt, Halt::Moved | Halt::Swept);
        assert_eq!(lines, if replaced { 0 } else { 1 }, "{halt:?}");
        for s in strangers {
            let kept = std::fs::read_to_string(dir.join(format!("{HISTORY}{s}"))).unwrap();
            assert_eq!(kept, "not the store's", "{halt:?}: {s}");
        }
        start(dir, H).unwrap_or_else(|e| panic!("{halt:?}: {e}"));
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;
        #[cfg(unix)]
        std::fs::set_permissions(dir.join(HISTORY), std::fs::Permissions::from_mode(0o640))
            .unwrap();
        hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap();
        assert_eq!(count(dir, HISTORY, "SELECT count(*) FROM chat_line"), 0);
        #[cfg(unix)]
        assert_eq!(
            std::fs::metadata(dir.join(HISTORY))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640,
            "{halt:?}: the replacement keeps the file's mode"
        );
        start(dir, H).unwrap();
    }
}

/// A log whose store file is gone is refused, and nothing is made.
#[test]
fn recreate_refuses_a_log_without_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    std::fs::remove_file(dir.join(HISTORY)).unwrap();
    std::fs::write(sidecar(&dir.join(HISTORY), "-wal"), "a log").unwrap();
    let said = hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap_err();
    assert!(said.contains("a log left without its store file"), "{said}");
    assert!(!dir.join(HISTORY).exists(), "nothing made");
    assert_eq!(
        std::fs::read_to_string(sidecar(&dir.join(HISTORY), "-wal")).unwrap(),
        "a log"
    );
}

/// A core named by a link to it is held by one lock, whichever name.
#[cfg(unix)]
#[test]
fn a_core_named_by_a_link_shares_its_lock() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let real = "[store]\npath = \"@/core.db\"\n[history]\n";
    start(dir, real).unwrap();
    std::os::unix::fs::symlink(dir.join("core.db"), dir.join("alias.db")).unwrap();
    let _server = serve(dir, "[store]\npath = \"@/alias.db\"\n[history]\n").unwrap();
    write_config(dir, real);
    let said = hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap_err();
    assert!(said.contains("stop it first"), "{said}");
}

/// Whatever stops `recreate` with an error, it takes its stage with it,
/// and the store's file is as it was.
#[test]
fn recreate_that_fails_leaves_no_stage() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    exec(
        dir,
        HISTORY,
        "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'old', 0);",
    );
    let wal = sidecar(&dir.join(HISTORY), "-wal");
    let _ = std::fs::remove_file(&wal);
    // A log that is a directory: no file can be folded or swept there.
    std::fs::create_dir(&wal).unwrap();
    hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap_err();
    let staged = (std::fs::read_dir(dir).unwrap())
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".recreate-"))
        .count();
    assert_eq!(staged, 0);
    std::fs::remove_dir(&wal).unwrap();
    assert_eq!(count(dir, HISTORY, "SELECT count(*) FROM chat_line"), 1);
}

/// A store file that is no database is replaced like any other: its rows
/// are what is being discarded.
#[test]
fn recreate_replaces_a_file_that_is_no_database() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    remove(dir, HISTORY);
    std::fs::write(dir.join(HISTORY), "not a database at all").unwrap();
    std::fs::write(sidecar(&dir.join(HISTORY), "-wal"), "nor this").unwrap();
    hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap();
    assert!(!sidecar(&dir.join(HISTORY), "-wal").exists());
    start(dir, H).unwrap();
}

/// A store file that cannot be read is refused, before anyone is asked to
/// give it up, its log kept: only a file read and found to be no
/// database has its log swept.
#[test]
fn recreate_refuses_a_file_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    remove(dir, HISTORY);
    // A directory opens, and every read of it fails, whoever runs this.
    std::fs::create_dir(dir.join(HISTORY)).unwrap();
    std::fs::write(sidecar(&dir.join(HISTORY), "-wal"), "frames").unwrap();
    // Refused before the confirmation, which a closed stdin would refuse.
    let e = hxd(dir, &["store", "recreate", "history"]).unwrap_err();
    assert!(e.contains("cannot read"), "{e}");
    let wal = std::fs::read(sidecar(&dir.join(HISTORY), "-wal")).unwrap();
    assert_eq!(wal, b"frames", "the log kept");
}

/// A store reached through a link is the file it links to that is
/// replaced; the link stays.
#[cfg(unix)]
#[test]
fn recreate_replaces_the_file_a_link_names() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    start(dir, H).unwrap();
    exec(
        dir,
        HISTORY,
        "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'old', 0);",
    );
    std::fs::create_dir(dir.join("disk")).unwrap();
    std::fs::rename(dir.join(HISTORY), dir.join("disk/h.db")).unwrap();
    std::os::unix::fs::symlink(dir.join("disk/h.db"), dir.join(HISTORY)).unwrap();
    hxd(dir, &["store", "recreate", "history", "--yes"]).unwrap();
    let link = std::fs::symlink_metadata(dir.join(HISTORY)).unwrap();
    assert!(link.file_type().is_symlink(), "the link kept");
    assert_eq!(count(dir, "disk/h.db", "SELECT count(*) FROM chat_line"), 0);
    start(dir, H).unwrap();
}

/// A store no longer configured, whose placement's directory is gone, does
/// not stop a start: only a file that exists can be a HOPE key's clash.
#[test]
fn a_dropped_section_whose_directory_is_gone_does_not_stop_a_start() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let with = "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[news]\ndb = \"@/gone/n.db\"\n";
    std::fs::create_dir(dir.join("gone")).unwrap();
    start(dir, with).unwrap();
    std::fs::remove_dir_all(dir.join("gone")).unwrap();
    start(dir, "[store]\npath = \"@/hxd-ng.db\"\n[history]\n").unwrap();
}

/// A HOPE key naming where a dropped section's file was is refused even
/// while that file's directory is gone: it could come back before a clear
/// writes the key there.
#[test]
fn a_hope_key_naming_a_dropped_sections_file_is_refused_while_it_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let with = "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[news]\ndb = \"@/gone/n.db\"\n";
    std::fs::create_dir(dir.join("gone")).unwrap();
    start(dir, with).unwrap();
    std::fs::remove_dir_all(dir.join("gone")).unwrap();
    let e = start(
        dir,
        "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[hope]\nsecret_key = \"@/gone/n.db\"\n",
    )
    .unwrap_err();
    assert!(e.contains("would write over"), "{e}");
}

/// A HOPE key that only an alias makes a dropped section's file, while
/// that file's directory is gone, is refused by `hxd hope clear` if the
/// directory comes back before the clear writes: it checks again once
/// confirmed.
#[cfg(unix)]
#[test]
fn hope_clear_checks_the_key_again_once_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let with = "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[news]\ndb = \"@/real/gone/n.db\"\n";
    std::fs::create_dir_all(dir.join("real/gone")).unwrap();
    start(dir, with).unwrap();
    std::fs::remove_dir_all(dir.join("real/gone")).unwrap();
    std::os::unix::fs::symlink(dir.join("real"), dir.join("alias")).unwrap();
    write_config(
        dir,
        "[store]\npath = \"@/hxd-ng.db\"\n[history]\n[hope]\nsecret_key = \"@/alias/gone/n.db\"\n",
    );
    let config = hxd::Config::load(&dir.join("hxd-ng.toml")).unwrap();
    let e = hxd::hope::clear(&config, |_| {
        std::fs::create_dir(dir.join("real/gone")).unwrap();
        true
    })
    .unwrap_err();
    assert!(e.contains("would write over"), "{e}");
}
