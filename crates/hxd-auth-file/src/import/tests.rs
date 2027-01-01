use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use hl_identity::Fingerprint;
use hxd_core::account_store::failing::Failing;
use hxd_core::account_store::password::{Hasher, HopeKey, HopeSecrets, PasswordHash, SealedSecret};
use hxd_core::account_store::{AccountStore, MemoryDb, Snapshot};
use hxd_core::accounts::Accounts;
use hxd_core::inbox::Mailbox;
use hxd_core::outbox::{JobSpec, StoreName};
use hxd_core::relationships::{Part, RelationshipStore, Report};
use hxd_core::{
    AccessBits, Account, AccountAdmin, AccountEdit, AdminError, AuthBackend, AuthError,
    LinkOutcome, Proof, RoleEdit, RoleView, UnlinkOutcome,
};
use hxd_store_sqlite::SqliteStore;
use proptest::prelude::*;

use super::differential::check;
use super::{Import, Refused, Sources};
use crate::successors::b64;

const SECRET: &str = "hunter2";
/// A password as a number, which a parser's message would quote.
const NUMBER: &str = "123456";

fn fp(n: u8) -> String {
    Fingerprint([n; 32]).to_string()
}

/// A server's sources: `accounts/`, `roles.toml` and `successors` under
/// one directory.
struct Tree(tempfile::TempDir);

impl Tree {
    fn new(files: &[(&str, &[u8])]) -> Tree {
        let tree = Tree(tempfile::tempdir().unwrap());
        if !files.iter().any(|(name, _)| *name == "accounts") {
            std::fs::create_dir(tree.path("accounts")).unwrap();
        }
        for (name, body) in files {
            let path = tree.path(name);
            match body.strip_prefix(b"\0dir") {
                Some(_) => std::fs::create_dir_all(&path).unwrap(),
                None => {
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(&path, body).unwrap();
                }
            }
        }
        tree
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
}

/// The same import into a memory store and an SQLite one, each held to
/// `FileAuth`'s answers and to the other's rows; the store's rotation
/// records seeded first with `kept`.
fn both(tree: &Tree, kept: &[([u8; 32], [u8; 32])]) -> Result<Import, Refused> {
    let (accounts, roles, successors) = (
        tree.path("accounts"),
        tree.path("roles.toml"),
        tree.path("successors"),
    );
    let src = Sources {
        accounts: &accounts,
        roles: Some(&roles),
        successors: Some(&successors),
        reserved: Some("system"),
    };
    let memory = MemoryDb::new();
    let sqlite = Arc::new(SqliteStore::in_memory().unwrap());
    let cores: [(&dyn AccountStore, &dyn RelationshipStore); 2] =
        [(&memory, &*memory.relationships), (&*sqlite, &*sqlite)];
    let mut results = Vec::new();
    for (store, core) in cores {
        for (from, to) in kept {
            core.keep_rotation(from, to, b"kept").unwrap();
        }
        results.push(check(&src, store, core));
    }
    let rows = |s: &Snapshot| {
        let mut s = s.clone();
        // Each store's import salted its hashes, and sealed its secrets
        // under a key and nonces, afresh.
        for a in s.accounts.values_mut() {
            a.password = a
                .password
                .take()
                .map(|_| PasswordHash::from_stored(String::new()));
            a.hope = (a.hope.take()).map(|_| SealedSecret::from_stored(vec![], vec![], vec![]));
        }
        (s.accounts, s.roles, s.anchors, s.rotations)
    };
    match (results.pop().unwrap(), results.pop().unwrap()) {
        (Ok((_, sqlite)), Ok((import, memory))) => {
            assert_eq!(rows(&memory), rows(&sqlite), "the two stores' rows");
            Ok(import)
        }
        (Err(a), Err(b)) => {
            assert_eq!(a, b);
            Err(b)
        }
        (a, b) => panic!("the stores parted: {:?} and {:?}", a.is_ok(), b.is_ok()),
    }
}

/// A §11.2 row: what it is, the files, the rotation records the store
/// keeps already, and what it leads to.
type Case = (
    &'static str,
    Vec<(&'static str, Vec<u8>)>,
    &'static [([u8; 32], [u8; 32])],
    Then,
);

/// What a §11.2 row leads to.
#[derive(Debug)]
enum Then {
    /// Refused, naming the file that ends so, and why.
    Refused(&'static str, &'static str),
    /// Imported, reported for the file that ends so, and why.
    Reported(&'static str, &'static str),
    /// Imported with nothing to say.
    Clean,
}

#[test]
fn every_row_of_section_11_2_refuses_drops_or_skips_and_says_where_and_why() {
    let (k1, k2, k3) = (fp(1), fp(2), fp(3));
    let folds = folds();
    // A spelling of the zero key that only parses.
    let crockford = format!("o{}", &fp(0)[1..]);
    let dir = &b"\0dir"[..];
    let anchor = format!("{k1} = {}\n", b64(&[9; 32]));
    let two_into_one = format!("{k1} => {k3}\n{k2} => {k3} moved\n");
    let rotation = format!("{k1} => {k2}\n");
    let pw = format!("password = \"{SECRET}\"\n");
    let linked = |k: &str| format!("{pw}[identity]\nfingerprint = \"{k}\"\n");
    let bare = |k: &str| format!("[identity]\nfingerprint = \"{k}\"\n");
    let roles = "[role.mods]\naccess = { send_chat = true }\n";
    #[rustfmt::skip]
    let cases: Vec<Case> = vec![
        ("a file that does not parse",
            vec![("accounts/alice.toml", format!("{pw}name = \n").into())], &[],
            Then::Refused("accounts/alice.toml", "")),
        ("a file that is not text",
            vec![("accounts/alice.toml", vec![0xff, 0xfe])], &[],
            Then::Refused("accounts/alice.toml", "UTF-8")),

        ("a roles file that does not parse",
            vec![("roles.toml", b"[role.mods]\nnope = 1\n".to_vec())], &[],
            Then::Refused("roles.toml", "nope")),
        ("an accounts directory that does not read",
            vec![("accounts", b"not a directory".to_vec())], &[],
            Then::Refused("accounts", "")),
        ("two files whose logins lowercase alike",
            vec![("accounts/alice.toml", pw.clone().into()), ("accounts/Alice.toml", pw.clone().into())], &[],
            // One file where the filesystem folds case.
            if folds { Then::Clean } else { Then::Refused("accounts/Alice.toml", "names the same login") }),
        ("two accounts naming one key",
            vec![("accounts/alice.toml", linked(&k1).into()), ("accounts/bob.toml", linked(&k1).into())], &[],
            Then::Refused("accounts/bob.toml", "alice.toml links")),
        ("an account's key named by a file no login reaches",
            vec![("accounts/alice.toml", linked(&k1).into()), ("accounts/Carol.toml", bare(&k1).into())], &[],
            Then::Refused("accounts/Carol.toml", "alice.toml links")),
        ("a bot with a key",
            vec![("accounts/robot.toml", format!("bot = true\n{}", bare(&k1)).into())], &[],
            Then::Refused("accounts/robot.toml", "no linked identity")),
        ("the guest as a bot",
            vec![("accounts/guest.toml", b"bot = true\n".to_vec())], &[],
            Then::Refused("accounts/guest.toml", "cannot be a bot")),
        ("no password and a key that is no key",
            vec![("accounts/alice.toml", bare("zzz").into())], &[],
            Then::Refused("accounts/alice.toml", "no password")),
        ("no password and an empty key",
            vec![("accounts/alice.toml", bare("").into())], &[],
            Then::Refused("accounts/alice.toml", "no password")),
        ("no password and a key spelled other than canonically",
            vec![("accounts/alice.toml", bare(&crockford).into())], &[],
            Then::Refused("accounts/alice.toml", "rewrite it as")),
        ("a delete that does not read",
            vec![("accounts/erin.toml.deleting", b"name = \n".to_vec())], &[],
            Then::Refused("accounts/erin.toml.deleting", "")),
        ("a delete beside a live file of its login",
            vec![("accounts/erin.toml.deleting", b"".to_vec()), ("accounts/erin.toml", pw.clone().into())], &[],
            Then::Refused("accounts/erin.toml.deleting", "beside a live file")),
        ("a successors file that cannot be read",
            vec![("successors", dir.to_vec())], &[],
            Then::Refused("successors", "")),
        ("a key that is no key, with a password",
            vec![("accounts/alice.toml", linked("zzz").into())], &[],
            Then::Reported("accounts/alice.toml", "identity.fingerprint")),
        ("a key spelled other than canonically, with a password",
            vec![("accounts/alice.toml", linked(&crockford).into())], &[],
            Then::Refused("accounts/alice.toml", "rewrite it as")),
        ("a password under a quoted key that is no string",
            vec![("accounts/alice.toml", format!("\"password\" = {NUMBER}\n").into())], &[],
            Then::Refused("accounts/alice.toml", "password is not a string")),
        ("an extension not lowercase",
            vec![("accounts/alice.TOML", pw.clone().into())], &[],
            if folds { Then::Refused("accounts/alice.TOML", "rename") } else { Then::Reported("accounts/alice.TOML", "skipped") }),
        ("a delete of a login that ends like a delete",
            vec![("accounts/x.toml.deleting.toml.deleting", bare(&k1).into()), ("accounts/x.toml", pw.clone().into())], &[],
            Then::Clean),
        ("a held rotation beside its own kept record",
            vec![("successors", format!("{k1} => {k2} held\n").into())], &[([1; 32], [2; 32])],
            Then::Refused("successors", "a held rotation never has")),
        ("a password that is no string",
            vec![("accounts/alice.toml", format!("password = {NUMBER}\n").into())], &[],
            Then::Refused("accounts/alice.toml", "password")),
        ("a delete whose key a live account links",
            vec![("accounts/erin.toml.deleting", bare(&k1).into()), ("accounts/alice.toml", linked(&k1).into())], &[],
            Then::Refused("accounts/erin.toml.deleting", "alice.toml links")),
        ("a key in capitals, which is the key",
            vec![("accounts/alice.toml", linked(&k1.to_ascii_uppercase()).into())], &[],
            Then::Clean),
        ("an unknown access key",
            vec![("accounts/alice.toml", format!("{pw}[access]\nsend_chatt = true\n").into())], &[],
            Then::Reported("accounts/alice.toml", "send_chatt")),
        ("pronouns the rule rejects",
            vec![("accounts/alice.toml", format!("{pw}[profile]\npronouns = \" she \"\n").into())], &[],
            Then::Reported("accounts/alice.toml", "pronouns")),
        ("a bot with a password",
            vec![("accounts/robot.toml", format!("bot = true\n{pw}").into())], &[],
            Then::Reported("accounts/robot.toml", "a bot's password")),
        ("a listed role with no role behind it",
            vec![("accounts/alice.toml", format!("roles = [\"ghosts\"]\n{pw}").into())], &[],
            Then::Reported("accounts/alice.toml", "no role \"ghosts\"")),
        ("a role listed twice",
            vec![("roles.toml", roles.into()), ("accounts/alice.toml", format!("roles = [\"mods\", \"mods\"]\n{pw}").into())], &[],
            Then::Reported("accounts/alice.toml", "listed again")),
        ("raw bits past 63",
            vec![("accounts/alice.toml", format!("{pw}[access]\nraw_bits = [64]\nraw_deny = [70]\n").into())], &[],
            Then::Reported("accounts/alice.toml", "bit 64")),
        ("the reserved system login's file",
            vec![("accounts/system.toml", pw.clone().into())], &[],
            Then::Reported("accounts/system.toml", "reserved")),
        ("personal where it is ignored, and identity.login = false with no password",
            vec![("accounts/guest.toml", b"[extra]\npersonal = true\n".to_vec()),
                 ("accounts/alice.toml", format!("{}login = false\n", bare(&k1)).into())], &[],
            Then::Clean),
        ("an @-login, and what is no account",
            vec![("accounts/@ops.toml", pw.clone().into()), ("accounts/notes.txt", b"x".to_vec()),
                 ("accounts/a b.toml", pw.clone().into()), ("accounts/dir.toml/x", b"".to_vec())], &[],
            Then::Clean),
        ("a delete that reads",
            vec![("accounts/erin.toml.deleting", bare(&k1).into())], &[],
            Then::Clean),
        ("a malformed successors line",
            vec![("successors", format!("{anchor}garbage\n").into())], &[],
            Then::Reported("successors", "malformed")),
        ("a successors file not UTF-8",
            vec![("successors", [anchor.as_bytes(), &[0xff, b'\n']].concat())], &[],
            Then::Refused("successors", "not UTF-8")),
        ("two rotations into one key",
            vec![("successors", two_into_one.clone().into())], &[],
            Then::Reported("successors", "a second rotation")),
        ("a rotation whose kept record names another successor",
            vec![("successors", rotation.clone().into())], &[([1; 32], [7; 32])],
            Then::Refused("successors", "fix the successors file")),
        ("a held rotation beside a kept record naming another successor",
            vec![("successors", format!("{k1} => {k2} held\n").into())], &[([1; 32], [7; 32])],
            Then::Refused("successors", "fix the successors file")),
        ("a second rotation into one key beside its own kept record",
            vec![("successors", two_into_one.clone().into())], &[([2; 32], [3; 32])],
            Then::Refused("successors", "move its line")),
        ("a rotation beside its own kept record",
            vec![("successors", rotation.into())], &[([1; 32], [2; 32])],
            Then::Clean),
    ];
    let mut failed = Vec::new();
    for (what, files, kept, then) in cases {
        let run = std::panic::AssertUnwindSafe(|| {
            let files: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
            let tree = Tree::new(&files);
            let result = both(&tree, kept);
            let said: Vec<String> = match &result {
                Ok(i) => i.report.iter().map(ToString::to_string).collect(),
                Err(r) => r.0.iter().map(ToString::to_string).collect(),
            };
            let secret = |s: &String| s.contains(SECRET) || s.contains(NUMBER);
            assert!(!said.iter().any(secret), "{what}: {said:?}");
            let found = |findings: &[super::Finding], file: &str, why: &str| {
                findings
                    .iter()
                    .any(|f| f.file.to_string_lossy().ends_with(file) && f.reason.contains(why))
            };
            match (&then, &result) {
                (Then::Refused(file, why), Err(r)) => {
                    assert!(found(&r.0, file, why), "{what}: {said:?}")
                }
                (Then::Reported(file, why), Ok(i)) => {
                    assert!(found(&i.report, file, why), "{what}: {said:?}")
                }
                (Then::Clean, Ok(i)) => assert!(i.report.is_empty(), "{what}: {said:?}"),
                _ => panic!("{what}: {then:?}, but {said:?}"),
            }
        });
        if std::panic::catch_unwind(run).is_err() {
            failed.push(what);
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// Every line that is not text is named, by the number an editor gives it.
#[test]
fn each_successors_line_that_is_not_text_is_named() {
    let text = [
        b"# ok\r\n\xff\n",
        format!("{} => {}\n", fp(1), fp(2)).as_bytes(),
        b"\xc3",
    ]
    .concat();
    let read = crate::successors::read(&text);
    assert_eq!(read.not_text, [2, 4]);
    assert_eq!(read.order.len(), 1);
}

/// A rotation's successor is anchored by that rotation's `next` alone. An
/// older build anchored the first card the successor key showed, which a
/// thief of that key could have shown, and took two rotations into one key,
/// of which neither can be told to have brought the `next`.
#[test]
fn a_successors_anchor_on_file_is_its_rotations_next_or_none() {
    let [f0, f1, f2] = [1, 2, 3].map(fp);
    let [next, thief] = [8, 9].map(|n| b64(&[n; 32]));
    let (into, card) = (format!("{f0} => {f1} moved\n"), format!("{f1} = {thief}\n"));
    let brought = format!("{f1} = next {next}\n");
    for (case, text, want) in [
        ("a card's", format!("{into}{card}"), None),
        (
            "a card's before its next",
            format!("{into}{card}{brought}"),
            Some([8; 32]),
        ),
        (
            "two rotations'",
            format!("{into}{f2} => {f1}\n{brought}"),
            None,
        ),
        (
            "a held one's",
            format!("{f0} => {f1} held\n{card}"),
            Some([9; 32]),
        ),
    ] {
        let read = crate::successors::read(text.as_bytes());
        let of = Fingerprint([2; 32]);
        assert_eq!(read.anchors.get(&of).copied(), want, "{case}");
    }
}

/// An older build wrote a rotation's record, then the rotation, in one
/// write: cut short anywhere, it never reads as the rotation without its
/// record, nor as a record that is not whole; and a record whose rotation
/// never landed is not another rotation's.
#[test]
fn a_write_cut_short_never_reads_as_a_rotation_without_its_whole_record() {
    use hl_identity::IdentityKey;
    let [k0, k1, k2] = [1u8, 2, 3].map(|s| IdentityKey::from_seed(&[s; 32]));
    let signed = |to: &IdentityKey| {
        let r = hl_identity::Rotation {
            identity: k0.public(),
            successor: to.public(),
            time: 1,
            next: None,
        };
        r.sign(&k0, to).unwrap()
    };
    let (f0, f1, f2) = (k0.fingerprint(), k1.fingerprint(), k2.fingerprint());
    let record = signed(&k1);
    let whole = format!("{f0} => record {f1} {}\n{f0} => {f1}\n", b64(&record));
    let mut rotated = 0;
    for cut in 0..=whole.len() {
        let read = crate::successors::read(&whole.as_bytes()[..cut]);
        let held = read.records.get(&f0);
        assert!(held.is_none_or(|r| *r == record), "cut at {cut}");
        assert_eq!(
            read.rotated.contains_key(&f0),
            held.is_some(),
            "cut at {cut}"
        );
        rotated += held.is_some() as usize;
    }
    assert!(rotated > 0);
    let noted = format!("{whole}{f0} => record {f1} kept\n");
    assert!(crate::successors::read(noted.as_bytes()).records.is_empty());
    let (first, _) = whole.split_once('\n').unwrap();
    for other in [
        first.to_owned(),
        first.replace(&f1.to_string(), &f2.to_string()),
    ] {
        let read = crate::successors::read(format!("{other}\n{f0} => {f2}\n").as_bytes());
        assert_eq!(read.rotated[&f0].0, f2);
        assert!(read.records.is_empty());
    }
}

/// Whether the filesystem the tests write to folds case.
fn folds() -> bool {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("A"), b"").unwrap();
    dir.path().join("a").exists()
}

#[test]
fn an_imported_password_is_kept_hashed_and_sealed_and_checks_as_it_was_written() {
    let tree = Tree::new(&[(
        "accounts/alice.toml",
        format!("password = \"{SECRET}\"\n").as_bytes(),
    )]);
    let accounts = tree.path("accounts");
    let src = Sources {
        accounts: &accounts,
        roles: None,
        successors: None,
        reserved: None,
    };
    let store = MemoryDb::new();
    let import = super::import(&src, &*store.relationships).unwrap();
    let hasher = Hasher::cheap();
    let hope = HopeSecrets::new(HopeKey::generate().unwrap()).unwrap();
    store
        .commit(&import.tx(UNIX_EPOCH, &hasher, Some(&hope)).unwrap())
        .unwrap();
    let alice = store.load().unwrap().accounts["alice"].clone();
    let stored = alice.password;
    assert!(!stored.as_ref().unwrap().phc().contains(SECRET));
    assert_eq!(hasher.check(stored.as_ref(), SECRET.as_bytes()), Ok(true));
    assert_eq!(hasher.check(stored.as_ref(), b"hunter3"), Ok(false));
    let sealed = alice.hope.expect("sealed while HOPE is on");
    let holds = |p: &str| p == SECRET;
    assert_eq!(hope.check("alice", Some(&sealed), &holds), Ok(true));
}

#[test]
fn the_reserved_login_is_skipped_however_it_is_configured() {
    let tree = Tree::new(&[(
        "accounts/system.toml",
        format!("password = \"{SECRET}\"\n").as_bytes(),
    )]);
    let accounts = tree.path("accounts");
    let src = Sources {
        accounts: &accounts,
        roles: None,
        successors: None,
        reserved: Some("System"),
    };
    let store = MemoryDb::new();
    let (import, _) = check(&src, &store, &*store.relationships).unwrap();
    assert!(import.accounts.is_empty(), "{import:?}");
}

#[test]
fn a_purge_follows_a_rotation_past_a_key_only_an_unreachable_file_names() {
    let tree = Tree::new(&[
        (
            "accounts/erin.toml.deleting",
            format!("[identity]\nfingerprint = \"{}\"\n", fp(1)).as_bytes(),
        ),
        (
            "accounts/Carol.toml",
            format!(
                "password = \"{SECRET}\"\n[identity]\nfingerprint = \"{}\"\n",
                fp(2)
            )
            .as_bytes(),
        ),
    ]);
    if folds() {
        return;
    }
    let accounts = tree.path("accounts");
    let src = Sources {
        accounts: &accounts,
        roles: None,
        successors: None,
        reserved: None,
    };
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let moved = Mailbox::identified("erin", [2; 32]);
    let store = MemoryDb::new();
    let rotate = hxd_core::account_store::TxPart::RotateRows {
        from: [1; 32],
        to: [2; 32],
        now: at,
        report: Report::none(),
        owe: Vec::new(),
    };
    store
        .commit(&hxd_core::account_store::StoreTx {
            expect: Vec::new(),
            parts: vec![rotate],
        })
        .unwrap();
    let core = &*store.relationships;
    core.write(
        &[Part::SetBlocked(
            moved.clone(),
            Mailbox::login("bob"),
            true,
            at,
        )],
        &Report::none(),
    )
    .unwrap();
    assert_eq!(core.moved(&[1; 32]).unwrap(), [2; 32]);
    check(&src, &store, core).unwrap();
    assert!(core.relationships(&moved, at).unwrap().is_empty());
}

#[test]
fn every_refusal_is_listed_at_once_with_its_line() {
    let tree = Tree::new(&[
        (
            "accounts/alice.toml",
            format!("password = \"{SECRET}\"\nname = \n").as_bytes(),
        ),
        ("accounts/guest.toml", b"bot = true\n"),
    ]);
    let refused = both(&tree, &[]).unwrap_err().0;
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert_eq!(refused[0].line, Some(2));
}

#[test]
fn a_name_not_lowercase_is_imported_where_a_lookup_reaches_it_and_skipped_where_none_does() {
    let tree = Tree::new(&[(
        "accounts/Alice.toml",
        format!("password = \"{SECRET}\"\n").as_bytes(),
    )]);
    let folds = tree.path("accounts/alice.toml").exists();
    let import = both(&tree, &[]).unwrap();
    let logins: Vec<_> = import
        .accounts
        .iter()
        .map(|a| a.row.login.as_str())
        .collect();
    match folds {
        true => assert_eq!(logins, ["alice"]),
        false => assert!(logins.is_empty() && import.report[0].reason.contains("skipped")),
    }
}

#[test]
fn an_unfinished_delete_purges_its_mailboxes_in_the_core_and_owes_each_separate_store() {
    let k1 = fp(1);
    let tree = Tree::new(&[(
        "accounts/erin.toml.deleting",
        format!("[identity]\nfingerprint = \"{k1}\"\n").as_bytes(),
    )]);
    let (accounts, successors) = (tree.path("accounts"), tree.path("successors"));
    let src = Sources {
        accounts: &accounts,
        roles: None,
        successors: Some(&successors),
        reserved: None,
    };
    let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let erin = Mailbox::identified("erin", [1; 32]);
    let other = Mailbox::login("bob");
    let memory = MemoryDb::new();
    let sqlite = Arc::new(SqliteStore::in_memory().unwrap());
    let cores: [(&dyn AccountStore, &dyn RelationshipStore); 2] =
        [(&memory, &*memory.relationships), (&*sqlite, &*sqlite)];
    for (store, core) in cores {
        let blocks = [erin.clone(), Mailbox::login("erin")]
            .map(|m| Part::SetBlocked(m, other.clone(), true, at));
        core.write(&blocks, &Report::none()).unwrap();
        check(&src, store, core).unwrap();
        for m in [&erin, &Mailbox::login("erin")] {
            assert!(core.relationships(m, at).unwrap().is_empty(), "{m:?}");
        }
        for s in StoreName::ALL {
            let jobs: Vec<_> = store.jobs(s, 0).unwrap();
            let specs: Vec<_> = jobs.into_iter().map(|j| j.job.spec).collect();
            assert_eq!(specs, [JobSpec::purge(s, &erin)]);
        }
    }
}

/// Account files drawn from a few logins, keys and values, each field
/// either way, so the rules meet each other.
fn account_file() -> impl Strategy<Value = String> {
    let key = prop::sample::select(vec![
        fp(1),
        fp(2),
        fp(1).to_ascii_uppercase(),
        format!("o{}", &fp(0)[1..]),
        "zzz".into(),
    ]);
    (
        prop::option::of(prop::sample::select(vec!["Alice", "", "B"])),
        prop::option::of(prop::sample::select(vec![SECRET, "", "pw2"])),
        prop::bool::weighted(0.15),
        prop::collection::vec(prop::sample::select(vec!["mods", "ghosts", "everyone"]), 0..3),
        prop::collection::btree_map(
            prop::sample::select(vec!["send_chat", "read_chat", "chat_history", "bogus", "disconnect_users"]),
            any::<bool>(),
            0..3,
        ),
        prop::collection::vec(prop::sample::select(vec![3u8, 55, 64]), 0..2),
        prop::collection::btree_map(
            prop::sample::select(vec!["can_detach", "inbox", "personal", "moderate"]),
            any::<bool>(),
            0..2,
        ),
        prop::option::of(key),
        prop::option::of(any::<bool>()),
        prop::option::of(any::<bool>()),
        prop::option::of(prop::sample::select(vec!["\"she/her\"", "\" x \"", "7"])),
    )
        .prop_map(|(name, pw, bot, roles, access, raw, extra, key, login, reserve, pronouns)| {
            let mut t = String::new();
            if let Some(n) = name {
                t += &format!("name = \"{n}\"\n");
            }
            if let Some(p) = pw {
                t += &format!("password = \"{p}\"\n");
            }
            t += &format!("bot = {bot}\nroles = {roles:?}\n[access]\nraw_deny = [9]\nraw_bits = {raw:?}\n");
            for (k, v) in access {
                t += &format!("{k} = {v}\n");
            }
            t += "[extra]\n";
            for (k, v) in extra {
                t += &format!("{k} = {v}\n");
            }
            t += "[identity]\n";
            if let Some(k) = key {
                t += &format!("fingerprint = \"{k}\"\n");
            }
            if let Some(l) = login {
                t += &format!("login = {l}\n");
            }
            if let Some(r) = reserve {
                t += &format!("reserve_name = {r}\n");
            }
            if let Some(p) = pronouns {
                t += &format!("[profile]\npronouns = {p}\n");
            }
            t
        })
}

/// Successors lines over a few keys: anchors, `next` anchors and
/// rotations in each state, and a line that is none of them.
fn successors_file() -> impl Strategy<Value = String> {
    let line = (1u8..5, 1u8..5, 0u8..6).prop_map(|(a, b, kind)| match kind {
        0 => format!("{} = {}\n", fp(a), b64(&[b; 32])),
        1 => format!("{} = next {}\n", fp(a), b64(&[b; 32])),
        2 => format!("{} => {}\n", fp(a), fp(b)),
        3 => format!("{} => {} moved\n", fp(a), fp(b)),
        4 => format!("{} => {} held\n", fp(a), fp(b)),
        _ => "nonsense\n".into(),
    });
    prop::collection::vec(line, 0..6).prop_map(|l| l.concat())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever the sources, both stores agree with each other and with
    /// `FileAuth`, or the import refuses and names where.
    #[test]
    fn an_import_answers_every_read_as_the_files_did(
        files in prop::collection::btree_map(
            prop::sample::select(vec!["alice", "bob", "carol", "Carol", "guest", "@ops", "system"]),
            account_file(),
            0..5,
        ),
        tombstone in prop::option::of(account_file()),
        roles in prop::sample::select(vec![
            "",
            "[role.mods]\naccess = { send_chat = true }\nextra = { moderate = true }\n",
            "[role.mods]\nposition = 2\ncolor = 255\n[role.admins]\naccess = { raw_bits = [55] }\n",
        ]),
        successors in successors_file(),
    ) {
        let mut owned: Vec<(String, Vec<u8>)> = (files.into_iter())
            .map(|(login, body)| (format!("accounts/{login}.toml"), body.into_bytes()))
            .collect();
        owned.extend(tombstone.map(|t| ("accounts/erin.toml.deleting".into(), t.into_bytes())));
        owned.push(("roles.toml".into(), roles.into()));
        owned.push(("successors".into(), successors.into_bytes()));
        let files: Vec<(&str, &[u8])> = owned.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
        let _ = both(&Tree::new(&files), &[]);
    }
}

#[test]
fn the_fuzz_targets_body_holds_over_its_seeds() {
    for seed in super::differential::seeds() {
        super::differential::fuzz_one(tempfile::tempdir().unwrap().path(), &seed);
    }
}

/// An install as `FileAuth` leaves one: roles, a password account
/// holding one, a linked account with a password and one without, a
/// bot, and the reserved login's file.
const INSTALL: &[(&str, &str)] = &[
    (
        "roles.toml",
        "[role.mods]\ntitle = \"Mods\"\nposition = 2\naccess = { disconnect_users = true }\n\
         extra = { moderate = true }\n[role.staff]\naccess = { send_chat = true }\n",
    ),
    ("accounts/guest.toml", "[access]\nread_chat = true\n"),
    (
        "accounts/alice.toml",
        "password = \"pw\"\nroles = [\"mods\"]\n[access]\nread_chat = true\n",
    ),
    (
        "accounts/bob.toml",
        "password = \"pw\"\n[identity]\nfingerprint = \"KEY1\"\n",
    ),
    (
        "accounts/carol.toml",
        "[identity]\nfingerprint = \"KEY2\"\n",
    ),
    ("accounts/dave.toml", "bot = true\nroles = [\"staff\"]\n"),
    ("accounts/system.toml", "password = \"sys\"\n"),
    // A delete a stop left unfinished.
    (
        "accounts/erin.toml.deleting",
        "password = \"pw\"\n[identity]\nfingerprint = \"KEY3\"\n",
    ),
];

fn bits() -> impl Strategy<Value = hxd_core::AccessBits> {
    use hxd_core::access::bit;
    let sets: Vec<&[u8]> = vec![
        &[],
        &[bit::READ_CHAT, bit::SEND_CHAT],
        &[bit::DISCONNECT_USERS, 41],
        &[bit::CHAT_HISTORY],
        &[bit::MESSAGING, bit::SEND_CHAT],
    ];
    prop::sample::select(sets)
        .prop_map(|s| (s.iter()).fold(hxd_core::AccessBits::empty(), |a, b| a.with(*b)))
}

fn key() -> impl Strategy<Value = [u8; 32]> {
    (1u8..5).prop_map(|n| [n; 32])
}

fn write() -> impl Strategy<Value = Write> {
    use hxd_core::RoleChange;
    let login = || {
        prop::sample::select(vec![
            "alice", "Bob", "carol", "dave", "eve", "erin", "guest", "system", "@ops",
        ])
    };
    let role = || prop::sample::select(vec!["mods", "staff", "everyone", "ghost", "Bad"]);
    let change = prop_oneof![
        role().prop_map(|r| RoleChange::Add(r.into())),
        role().prop_map(|r| RoleChange::Remove(r.into())),
        prop::collection::vec(role(), 0..3)
            .prop_map(|r| RoleChange::Set(r.into_iter().map(String::from).collect())),
    ];
    let edit = (
        login(),
        prop::option::of(prop::sample::select(vec!["Al", ""])),
        prop::option::of(prop::sample::select(vec!["", "pw2"])),
        prop::option::of(any::<bool>()),
        prop::option::of(bits()),
        prop::option::of(prop::sample::select(vec![31u8, 41])),
        prop::option::of(bits()),
        prop::option::of((bits(), bits())),
        prop::collection::vec(change, 0..2),
    )
        .prop_map(
            |(login, name, password, bot, access, tier, shown, overrides, roles)| {
                Write::Account(AccountEdit {
                    login: login.into(),
                    name: name.map(String::from),
                    password: password.map(String::from),
                    bot,
                    access,
                    editor_tier: tier,
                    shown,
                    // A wire refuses a bit both granted and denied.
                    overrides: overrides
                        .map(|(g, d)| (g, hxd_core::AccessBits::from_raw(d.raw() & !g.raw()))),
                    roles,
                    extra: Vec::new(),
                })
            },
        );
    let role_edit = (
        role(),
        prop::option::of(prop::sample::select(vec!["T", ""])),
        prop::option::of(prop::option::of(prop::sample::select(vec![
            0xffu32, 0x100_0000,
        ]))),
        prop::option::of(0i64..3),
        prop::option::of(any::<bool>()),
        prop::option::of(bits()),
        prop::option::of(prop::sample::select(vec![
            vec!["moderate"],
            vec!["inbox"],
            vec![],
        ])),
        any::<bool>(),
    )
        .prop_map(
            |(name, title, color, position, mentionable, access, extra, create)| {
                let edit = RoleEdit {
                    name: name.into(),
                    title: title.map(String::from),
                    color,
                    position,
                    mentionable,
                    access,
                    extra: extra.map(|x| x.into_iter().map(String::from).collect()),
                };
                Write::Role(edit, create)
            },
        );
    prop_oneof![
        3 => edit,
        2 => role_edit,
        1 => role().prop_map(|r| Write::DeleteRole(r.into())),
        1 => (login(), prop::option::of(prop::sample::select(vec!["she/her", "x"])))
            .prop_map(|(l, p)| Write::Pronouns(l.into(), p.map(String::from))),
        1 => (login(), key()).prop_map(|(l, k)| Write::Link(l.into(), k)),
        1 => key().prop_map(Write::Unlink),
        1 => (prop::sample::select(vec!["alice", "new", "", "-x"]), key(), bits())
            .prop_map(|(p, k, a)| Write::CreateLinked(p.into(), k, a)),
        2 => login().prop_map(|l| Write::Delete(l.into())),
    ]
}

/// An account write a server makes.
#[derive(Debug, Clone)]
enum Write {
    Account(AccountEdit),
    Pronouns(String, Option<String>),
    Role(RoleEdit, bool),
    DeleteRole(String),
    Link(String, [u8; 32]),
    Unlink([u8; 32]),
    CreateLinked(String, [u8; 32], AccessBits),
    Delete(String),
}

/// What a write was answered, its failure's text aside, and what its
/// check was asked.
type Asked = (Result<String, String>, Vec<String>);

/// `write` made through `backend`, its check refusing it if `refuse`.
fn make(backend: &Accounts, write: &Write, refuse: bool) -> Asked {
    let asked = std::cell::RefCell::new(Vec::new());
    let shown = |a: &Account| format!("{a:?}");
    let listed = |all: &[Account]| {
        let mut all: Vec<String> = all.iter().map(shown).collect();
        all.sort();
        all
    };
    let write_check = |before: Option<&Account>, after: &Account| {
        asked
            .borrow_mut()
            .push(format!("{:?} {}", before.map(shown), shown(after)));
        if refuse {
            return Err(AdminError::NotAllowed);
        }
        Ok(())
    };
    let role_check =
        |before: Option<&RoleView>, after: Option<&RoleView>, now: &[Account], then: &[Account]| {
            let (now, then) = (listed(now), listed(then));
            asked
                .borrow_mut()
                .push(format!("{before:?} {after:?} {now:?} {then:?}"));
            if refuse {
                return Err(AdminError::NotAllowed);
            }
            Ok(())
        };
    let delete_check = |account: &Account| {
        asked
            .borrow_mut()
            .push(format!("delete {}", shown(account)));
        if refuse {
            return Err(AdminError::NotAllowed);
        }
        Ok(Vec::new())
    };
    let link_check = || {
        asked.borrow_mut().push("link".into());
        if refuse {
            return Err(AuthError::BadProof);
        }
        Ok(())
    };
    fn text(e: impl std::fmt::Debug) -> String {
        let e = format!("{e:?}");
        match e.split_once("Backend(") {
            Some((kind, _)) => format!("{kind}Backend"),
            None => e,
        }
    }
    let answer = match write {
        Write::Account(edit) => (backend.write_account(edit, &write_check, &|| {}))
            .map(|a| shown(&a))
            .map_err(text),
        Write::Pronouns(login, p) => (backend.write_pronouns(login, p.as_deref()))
            .map(|a| shown(&a))
            .map_err(text),
        Write::Role(edit, create) => (backend.write_role(edit, *create, &role_check))
            .map(|r| format!("{r:?}"))
            .map_err(text),
        Write::DeleteRole(name) => (backend.delete_role(name, &role_check))
            .map(|()| String::new())
            .map_err(text),
        Write::Link(login, fp) => (backend.link_identity(login, fp, &link_check))
            .map(|o| match o {
                LinkOutcome::Linked(a) => format!("Linked {}", shown(&a)),
                LinkOutcome::Already(a) => format!("Already {}", shown(&a)),
                LinkOutcome::Taken(a) => format!("Taken {}", shown(&a)),
                LinkOutcome::Refused(a) => format!("Refused {}", shown(&a)),
            })
            .map_err(text),
        Write::Unlink(fp) => (backend.unlink_identity(fp, &link_check))
            .map(|o| match o {
                UnlinkOutcome::Unlinked(a) => format!("Unlinked {}", shown(&a)),
                UnlinkOutcome::WouldOrphan(a) => format!("WouldOrphan {}", shown(&a)),
                UnlinkOutcome::NotLinked => "NotLinked".into(),
            })
            .map_err(text),
        Write::CreateLinked(proposed, fp, access) => {
            (backend.find_or_create_linked(proposed, "Made", fp, *access, &link_check))
                .map(|(a, made)| format!("{} {made}", shown(&a)))
                .map_err(text)
        }
        Write::Delete(login) => (backend.delete_account(login, &delete_check, &|_| {}))
            .map(|a| shown(&a))
            .map_err(text),
    };
    (answer, asked.into_inner())
}

/// What `write`, answered `answer`, asked for reads back from `view`.
fn landed(view: &Accounts, write: &Write, answer: &str) {
    let what = format!("{write:?} answered {answer}");
    let holder = |k: &[u8; 32]| view.find_by_fingerprint(k).unwrap().map(|a| a.login);
    match write {
        Write::Account(edit) => {
            let a = view.read_account(&edit.login).unwrap();
            if let Some(name) = edit.name.as_deref().filter(|n| !n.is_empty()) {
                assert_eq!(a.name, name, "{what}");
            }
            if let Some(bot) = edit.bot {
                assert_eq!(a.is_bot(), bot, "{what}");
            }
            match edit.password.as_deref() {
                Some("") => assert!(!a.has_password, "{what}"),
                Some(p) => {
                    let proof = Proof::Plain(p.as_bytes());
                    assert!(view.authenticate(&a.login, proof).is_ok(), "{what}");
                }
                None => {}
            }
        }
        Write::Pronouns(login, p) => {
            let a = view.read_account(login).unwrap();
            assert_eq!(&a.pronouns, p, "{what}");
        }
        Write::Role(edit, _) => {
            let all = view.roles();
            let r = all.iter().find(|r| r.name == edit.name).expect(&what);
            let as_asked = edit.title.as_ref().is_none_or(|t| *t == r.title)
                && edit.color.is_none_or(|c| c == r.color)
                && edit.position.is_none_or(|p| p == r.position)
                && edit.mentionable.is_none_or(|m| m == r.mentionable)
                && edit.access.is_none_or(|a| a == r.access)
                && edit.extra.as_ref().is_none_or(|x| *x == r.extra);
            assert!(as_asked, "{what}: {r:?}");
        }
        Write::DeleteRole(name) => assert!(view.roles().iter().all(|r| r.name != *name), "{what}"),
        Write::Link(login, k) => {
            assert_eq!(holder(k), Some(login.to_ascii_lowercase()), "{what}");
        }
        Write::Unlink(k) => assert_eq!(holder(k), None, "{what}"),
        Write::CreateLinked(_, k, _) => assert!(holder(k).is_some(), "{what}"),
        Write::Delete(login) => {
            let gone = view.read_account(login);
            assert_eq!(gone.unwrap_err(), AdminError::NoSuchAccount, "{what}");
        }
    }
}

/// A write, whether its check refuses it, and whether its commit fails.
type Step = (Write, bool, bool);

/// [`INSTALL`] imported into each store, memory and SQLite, then each step
/// made on both: answered alike, its check asked alike, read back as it
/// was asked, the same on both, and the view what a fresh load builds. One
/// not made leaves the view, the store and its jobs as they were.
fn writes(steps: &[Step]) {
    let owned: Vec<(&str, String)> = (INSTALL.iter())
        .map(|(name, body)| {
            let body = body.replace("KEY1", &fp(1)).replace("KEY2", &fp(2));
            (*name, body.replace("KEY3", &fp(3)))
        })
        .collect();
    let files: Vec<(&str, &[u8])> = owned.iter().map(|(n, b)| (*n, b.as_bytes())).collect();
    let memory = Arc::new(MemoryDb::new());
    let sqlite = Arc::new(SqliteStore::in_memory().unwrap());
    let stores: [(Arc<dyn AccountStore>, &dyn RelationshipStore); 2] = [
        (memory.clone(), &*memory.relationships),
        (sqlite.clone(), &*sqlite),
    ];
    let tree = Tree::new(&files);
    let (accounts, roles) = (tree.path("accounts"), tree.path("roles.toml"));
    let src = Sources {
        accounts: &accounts,
        roles: Some(&roles),
        successors: None,
        reserved: Some("system"),
    };
    let served = stores.map(|(store, core)| {
        let hasher = Arc::new(Hasher::cheap());
        let import = super::import(&src, core).expect("the sources import");
        (store.commit(&import.tx(UNIX_EPOCH, &hasher, None).unwrap())).unwrap();
        let failing = Arc::new(Failing::new(store.clone()));
        let view = Accounts::open(failing.clone(), hasher, 1, 0, None, src.reserved).unwrap();
        (store, failing, view)
    });
    for (n, (write, refuse, fail)) in steps.iter().enumerate() {
        let answers = [0, 1].map(|i| {
            let (store, failing, view) = &served[i];
            let state = || {
                let jobs = StoreName::ALL.map(|n| store.jobs(n, 0).unwrap());
                (
                    view.list_accounts().unwrap(),
                    view.roles(),
                    store.load().unwrap(),
                    jobs,
                )
            };
            let before = state();
            failing.fail.store(u32::from(*fail), Ordering::SeqCst);
            let answer = make(view, write, *refuse);
            let failed = failing.fail.swap(0, Ordering::SeqCst) == 0 && *fail;
            assert!(
                !failed || answer.0.is_err(),
                "step {n}: {write:?} answered {answer:?}"
            );
            let not_made = ["Already", "Taken", "Refused", "WouldOrphan", "NotLinked"];
            match &answer.0 {
                Ok(a) if !not_made.iter().any(|o| a.starts_with(o)) => {
                    // Pronouns ask no check, nor does a key's account found.
                    let asks = match write {
                        Write::Pronouns(..) => false,
                        Write::CreateLinked(..) => a.ends_with(" true"),
                        _ => true,
                    };
                    let passed = answer.1.len() == 1 && !refuse;
                    assert!(passed || !asks, "step {n}: {write:?} made unasked");
                    landed(view, write, a);
                }
                _ => assert_eq!(state(), before, "step {n}: {write:?} changed something"),
            }
            assert!(view.view_is_loaded(), "step {n}: {write:?}");
            (answer, view.list_accounts().unwrap(), view.roles())
        });
        assert_eq!(answers[0], answers[1], "step {n}: {write:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, ..ProptestConfig::default() })]

    /// Whatever writes an administrator or a login makes, deletes and what
    /// is then made or linked in a deleted account's place among them,
    /// both stores answer each alike, and one refused or failed changes
    /// nothing.
    #[test]
    fn both_stores_answer_every_write_alike(
        steps in prop::collection::vec((write(), prop::bool::weighted(0.1), prop::bool::weighted(0.15)), 1..12),
    ) {
        writes(&steps);
    }
}

/// With every login an identity's account could be made under taken,
/// up to the last tried, none is made.
#[test]
fn an_account_for_an_identity_is_not_made_with_every_login_taken() {
    let tree = Tree::new(&[]);
    let accounts = tree.path("accounts");
    for login in std::iter::once("base".to_owned()).chain((2..=1000).map(|n| format!("base-{n}"))) {
        std::fs::write(accounts.join(format!("{login}.toml")), "").unwrap();
    }
    let src = Sources {
        accounts: &accounts,
        roles: None,
        successors: None,
        reserved: None,
    };
    let store = Arc::new(MemoryDb::new());
    let hasher = Hasher::cheap();
    let import = super::import(&src, &*store.relationships).unwrap();
    store
        .commit(&import.tx(UNIX_EPOCH, &hasher, None).unwrap())
        .unwrap();
    let view = Accounts::open(store, Arc::new(hasher), 1, 0, None, None).unwrap();
    let none = AccessBits::empty();
    let made = view.find_or_create_linked("base", "Base", &[9; 32], none, &|| Ok(()));
    assert!(matches!(made, Err(AuthError::Backend(_))), "{made:?}");
}

/// The hashing runs on as many threads as it is given, never more, and
/// answers in the order asked: the first of them wait until all are in
/// at once, which one thread alone never reaches, and every item is
/// hashed on one of that many threads.
#[test]
fn the_hashing_runs_on_its_threads_and_no_more() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    for threads in [1, 2, 4] {
        let (active, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let on = std::sync::Mutex::new(std::collections::HashSet::new());
        let items: Vec<usize> = (0..threads * 8).collect();
        let out = super::bounded(&items, threads, |&i| -> Result<_, ()> {
            on.lock().unwrap().insert(std::thread::current().id());
            let now = active.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while i < threads && most.load(Ordering::SeqCst) < threads {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{threads}: never all at once"
                );
                std::thread::yield_now();
            }
            active.fetch_sub(1, Ordering::SeqCst);
            Ok(i * 2)
        });
        assert_eq!(out, Ok(items.iter().map(|i| i * 2).collect()));
        assert_eq!(most.load(Ordering::SeqCst), threads, "{threads}");
        assert_eq!(on.lock().unwrap().len(), threads, "{threads}: threads used");
    }
}

/// No item is begun once one has failed, and the failure is the answer.
#[test]
fn the_hashing_stops_at_a_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let begun = AtomicUsize::new(0);
    let items: Vec<usize> = (0..100).collect();
    let out = super::bounded(&items, 1, |&i| {
        begun.fetch_add(1, Ordering::SeqCst);
        match i {
            3 => Err(i),
            _ => Ok(i),
        }
    });
    assert_eq!(out, Err(3));
    assert_eq!(begun.load(Ordering::SeqCst), 4);
}

/// Progress is told each time its interval passes, however steadily the
/// results arrive: a clock that moves past it at every look tells it at
/// every result.
#[test]
fn the_hashing_tells_its_progress_while_it_moves() {
    let start = std::time::Instant::now();
    let looks = std::sync::atomic::AtomicU32::new(0);
    let clock = || {
        start + 10 * super::PROGRESS_EVERY * looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    };
    let mut told = Vec::new();
    let items: Vec<usize> = (0..8).collect();
    let out = super::bounded_with(&items, 1, |&i| Ok::<_, ()>(i), &clock, &mut |got| {
        told.push(got)
    });
    assert_eq!(out, Ok(items.clone()));
    assert!(told.len() >= items.len(), "told {told:?}");
    assert!(told.windows(2).all(|w| w[0] <= w[1]), "told {told:?}");
}
