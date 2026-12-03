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
async fn a_server_naming_no_database_keeps_its_core_file_beside_the_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let ng = free_port();
    let mut server = Server(spawn(dir.path(), ng, "", Stdio::null()));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(ng).await.is_err() {
        assert!(server.0.try_wait().unwrap().is_none(), "hxd exited");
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
