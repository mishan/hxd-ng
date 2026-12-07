use std::sync::{Arc, Mutex};

use hxd_core::account::resolve::AccountRow;
use hxd_core::account_store::password::Hasher;
use hxd_core::account_store::TxPart;
use hxd_store_sqlite::SqliteStore;

use super::*;

const PASSWORDS: [(&str, &str); 2] = [("alice", "correct horse"), ("bob", "battery staple")];

fn config(dir: &Path) -> Config {
    let d = dir.display();
    let text = format!(
        "[paths]\naccounts = \"{d}/accounts\"\n[store]\npath = \"{d}/core.db\"\n\
         [hope]\nsecret_key = \"{d}/hope.key\"\n"
    );
    toml::from_str(&text).unwrap()
}

fn id_of(path: &Path) -> Vec<u8> {
    match read(path).unwrap() {
        Found::Key(key) => key.id().to_vec(),
        _ => panic!("no key at {}", path.display()),
    }
}

fn core(config: &Config) -> Arc<SqliteStore> {
    Layout::resolve(config).unwrap().open_core(true).unwrap()
}

fn ready(config: &Config, core: &dyn AccountStore) -> HopeSecrets {
    match open(&config.hope.secret_key, core).unwrap() {
        Key::Ready(secrets) => secrets,
        Key::Lost => panic!("the key is lost"),
    }
}

/// The accounts of [`PASSWORDS`], each password sealed: the key's id.
fn seed(config: &Config) -> Vec<u8> {
    let core = core(config);
    let secrets = ready(config, &*core);
    let hasher = Hasher::new().unwrap();
    let mut parts = Vec::new();
    for (login, p) in PASSWORDS {
        let row = AccountRow {
            login: login.into(),
            ..AccountRow::default()
        };
        parts.push(TxPart::CreateAccount(row, std::time::UNIX_EPOCH));
        parts.push(password::set(login, p, &hasher, Some(&secrets)).unwrap());
    }
    core.commit(&StoreTx {
        expect: vec![],
        parts,
    })
    .unwrap();
    secrets.key_id().to_vec()
}

/// What a start then finds: every secret opening to its password under
/// the key it adopts, which is the one they were sealed under, or none
/// left and a key that is not that one. Whether they were cleared.
fn start_finds(config: &Config, old: &[u8]) -> bool {
    let core = core(config);
    let secrets = ready(config, &*core);
    let snap = core.load().unwrap();
    assert_eq!(
        snap.meta.get(HOPE_KEY_ID).map(Vec::as_slice),
        Some(secrets.key_id())
    );
    assert!(
        !next_of(&config.hope.secret_key).exists(),
        "no key left staged"
    );
    let left: Vec<_> = (snap.accounts.values())
        .filter_map(|a| Some((&a.row.login, a.hope.as_ref()?)))
        .collect();
    if left.is_empty() {
        assert_ne!(secrets.key_id(), old, "a clear never leaves the old key");
        return true;
    }
    assert_eq!(secrets.key_id(), old);
    assert_eq!(left.len(), PASSWORDS.len(), "all or none");
    for (login, sealed) in left {
        let want = PASSWORDS.iter().find(|(l, _)| l == login).unwrap().1;
        assert_eq!(
            secrets.check(login, Some(sealed), &|p| p == want),
            Ok(true),
            "{login}"
        );
    }
    false
}

/// However a clear stops, the next start finds every secret openable by
/// the key it adopts, or none left and a new key.
#[test]
fn a_clear_cut_short_anywhere_leaves_all_secrets_and_their_key_or_none() {
    type Setup = fn(&Config);
    let nothing: Setup = |_| {};
    let cases: [(&str, Setup, Option<Halt>, bool, bool); 6] = [
        ("refused", nothing, None, false, false),
        (
            "its new key cannot be staged",
            |c| {
                std::fs::create_dir(next_of(&c.hope.secret_key)).unwrap();
            },
            None,
            true,
            false,
        ),
        (
            "halted once its new key is staged",
            nothing,
            Some(Halt::Staged),
            true,
            false,
        ),
        (
            "halted after its commit",
            nothing,
            Some(Halt::Committed),
            true,
            true,
        ),
        ("a server running", nothing, None, true, false),
        ("done", nothing, None, true, true),
    ];
    for (what, setup, halt, confirmed, cleared) in cases {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let old = seed(&config);
        setup(&config);
        let held =
            (what == "a server running").then(|| lock(&core_path(&config)).unwrap().unwrap());
        let out = clear_until(&config, |_| confirmed, halt);
        drop(held);
        assert_eq!(out.is_ok(), what == "done", "{what}: {out:?}");
        if what == "its new key cannot be staged" {
            std::fs::remove_dir(next_of(&config.hope.secret_key)).unwrap();
        }
        assert_eq!(start_finds(&config, &old), cleared, "{what}");
    }
}

/// A start adopts no key file the secrets were not sealed under, and
/// makes a new key only when nothing is sealed.
#[test]
fn a_start_adopts_only_the_key_the_secrets_were_sealed_under() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let path = &config.hope.secret_key;
    seed(&config);
    let other = HopeKey::generate().unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(matches!(open(path, &*core(&config)).unwrap(), Key::Lost));
    assert!(!path.exists(), "no key is made while secrets need another");
    write(path, &other).unwrap();
    assert!(matches!(open(path, &*core(&config)).unwrap(), Key::Lost));
    assert_eq!(id_of(path), other.id(), "left as it was");

    let core = core(&config);
    let tx = StoreTx {
        expect: vec![],
        parts: vec![password::clear_all(&HopeKey::generate().unwrap())],
    };
    core.commit(&tx).unwrap();
    let made = ready(&config, &*core);
    assert_ne!(made.key_id(), other.id());
    assert_eq!(id_of(path), made.key_id());
    let recorded = core.load().unwrap().meta[HOPE_KEY_ID].clone();
    assert_eq!(recorded, made.key_id());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

/// Neither the log nor what `hxd hope clear` says holds a key or a
/// password.
#[test]
fn nothing_logged_or_said_holds_a_key_or_a_password() {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let path = &config.hope.secret_key;
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let (keys, said) = tracing::subscriber::with_default(subscriber, || {
        // Another test's subscriber, set on its own thread meanwhile, can
        // leave a callsite cached as wanted by nobody; this one's events
        // are asked about again, so the scan below has them to read.
        tracing::callsite::rebuild_interest_cache();
        seed(&config);
        let old = std::fs::read_to_string(path).unwrap();
        let mut said = String::new();
        let out = clear(&config, |lost| {
            said += lost;
            true
        });
        said += &out.unwrap();
        (vec![old, std::fs::read_to_string(path).unwrap()], said)
    });
    let logged = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(said.contains("deleted 2 HOPE secrets"), "{said}");
    for text in [logged, said] {
        for secret in keys
            .iter()
            .map(String::as_str)
            .chain(PASSWORDS.map(|(_, p)| p))
        {
            assert!(!text.contains(secret.trim()), "{text}");
        }
    }
}

/// A key file that cannot be read is replaced while nothing is sealed and
/// lost while something is; one readable beyond its owner is lost either
/// way, and left as it was for the operator.
#[test]
fn a_key_file_that_cannot_be_trusted_is_never_used() {
    type Spoil = fn(&Path);
    let corrupt: Spoil = |p| std::fs::write(p, "not hex at all").unwrap();
    let truncated: Spoil = |p| {
        let text = std::fs::read_to_string(p).unwrap();
        std::fs::write(p, &text[..20]).unwrap();
    };
    #[cfg(unix)]
    let loose: Spoil = |p| {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    let mut cases = vec![("corrupt", corrupt, false), ("truncated", truncated, false)];
    #[cfg(unix)]
    cases.push(("readable by others", loose, true));
    for (what, spoil, lost_anyway) in cases {
        for sealed in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let config = config(dir.path());
            let path = &config.hope.secret_key;
            let core = core(&config);
            drop(ready(&config, &*core));
            if sealed {
                drop(core);
                seed(&config);
            }
            spoil(path);
            let before = std::fs::read(path).unwrap();
            let core = self::core(&config);
            match open(path, &*core).unwrap() {
                Key::Lost => {
                    assert!(sealed || lost_anyway, "{what}, sealed {sealed}: lost");
                    assert_eq!(
                        std::fs::read(path).unwrap(),
                        before,
                        "{what}: left as it was"
                    );
                }
                Key::Ready(made) => {
                    assert!(!sealed && !lost_anyway, "{what}, sealed {sealed}: used");
                    assert_eq!(id_of(path), made.key_id(), "{what}: replaced");
                }
            }
        }
    }
}

/// A key file the server cannot read at all is lost while secrets need
/// it, as one that is not a key is, rather than stopping the start.
#[test]
fn a_key_file_that_cannot_be_read_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    let path = &config.hope.secret_key;
    seed(&config);
    std::fs::remove_file(path).unwrap();
    std::fs::create_dir(path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert!(matches!(open(path, &*core(&config)).unwrap(), Key::Lost));
    assert!(path.is_dir(), "left as it was");
}
