//! Accounts written in files, imported, and then written as a server
//! writes them: what each write answers, and what it leaves.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use hxd_core::access::{bit, AccessBits};
use hxd_core::account::resolve::AccountRow;
use hxd_core::account_store::password::Hasher;
use hxd_core::account_store::{AccountStore, MemoryDb, Snapshot};
use hxd_core::accounts::Accounts;
use hxd_core::inbox::Mailbox;
use hxd_core::{
    AccountAdmin, AccountDirectory, AccountEdit, AdminError, AuthBackend, AuthError, LinkOutcome,
    RoleEdit, UnlinkOutcome,
};

use crate::codec::AccountFile;
use crate::import::{import, Sources};

const NONE: AccessBits = AccessBits::empty();

struct Served {
    store: Arc<MemoryDb>,
    accounts: Arc<Accounts>,
}

impl Served {
    /// Each login's file in `files`, under the roles of `roles`.
    fn new(files: &[(&str, &str)], roles: &str) -> Served {
        let td = tempfile::tempdir().unwrap();
        let (dir, roles_file) = (td.path().join("accounts"), td.path().join("roles.toml"));
        std::fs::create_dir(&dir).unwrap();
        for (login, text) in files {
            std::fs::write(dir.join(format!("{login}.toml")), text).unwrap();
        }
        std::fs::write(&roles_file, roles).unwrap();
        let src = Sources {
            accounts: &dir,
            roles: Some(&roles_file),
            successors: None,
            reserved: Some("server"),
        };
        let (store, hasher) = (Arc::new(MemoryDb::new()), Hasher::cheap());
        let found = import(&src, &*store.relationships).unwrap();
        (store.commit(&found.tx(UNIX_EPOCH, &hasher, None).unwrap())).unwrap();
        let accounts =
            Accounts::open(store.clone(), Arc::new(hasher), 1, 0, None, Some("server")).unwrap();
        Served {
            store,
            accounts: Arc::new(accounts),
        }
    }

    fn rows(&self) -> Snapshot {
        self.store.load().unwrap()
    }

    fn row(&self, login: &str) -> AccountRow {
        self.rows().accounts[login].row.clone()
    }

    fn save(&self, edit: &AccountEdit) -> Result<hxd_core::Account, AdminError> {
        self.accounts.write_account(edit, &|_, _| Ok(()), &|| {})
    }

    fn link(&self, login: &str, fp: u8) -> LinkOutcome {
        (self.accounts)
            .link_identity(login, &[fp; 32], &|| Ok(()))
            .unwrap()
    }

    fn unlink(&self, fp: u8) -> UnlinkOutcome {
        self.accounts
            .unlink_identity(&[fp; 32], &|| Ok(()))
            .unwrap()
    }

    fn create(&self, proposed: &str, fp: u8, access: AccessBits) -> (hxd_core::Account, bool) {
        (self.accounts)
            .find_or_create_linked(proposed, "Made", &[fp; 32], access, &|| Ok(()))
            .unwrap()
    }

    fn holder(&self, fp: u8) -> Option<String> {
        let found = self.accounts.find_by_fingerprint(&[fp; 32]).unwrap();
        found.map(|a| a.login)
    }
}

fn linked(fp: u8) -> String {
    format!(
        "[identity]\nfingerprint = \"{}\"\n",
        hl_identity::Fingerprint([fp; 32])
    )
}

fn bits(b: &[u8]) -> AccessBits {
    b.iter().fold(NONE, |a, b| a.with(*b))
}

/// The bits an account file's text names.
fn own(text: &str) -> BTreeMap<u8, bool> {
    let file: AccountFile = toml::from_str(text).unwrap();
    file.row("al").access
}

#[test]
fn a_link_is_made_found_and_undone() {
    let s = Served::new(&[("alice", "password = \"pw\"\n")], "");
    assert_eq!(s.holder(7), None);
    assert!(matches!(s.link("alice", 7), LinkOutcome::Linked(_)));
    assert_eq!(s.holder(7).as_deref(), Some("alice"));
    let a = s.accounts.lookup("Alice").unwrap();
    assert_eq!(a.identity.fingerprint, Some([7; 32]));
    assert!(a.identity.identity_login && a.identity.allow_self_link && !a.identity.reserve_name);
    assert!(a.has_password);
    assert!(matches!(s.link("alice", 7), LinkOutcome::Already(_)));
    assert!(matches!(s.unlink(7), UnlinkOutcome::Unlinked(_)));
    assert_eq!(s.holder(7), None);
    assert_eq!(s.unlink(7), UnlinkOutcome::NotLinked);
    let nobody = s.accounts.link_identity("nobody", &[7; 32], &|| Ok(()));
    assert_eq!(nobody.unwrap_err(), AuthError::NoSuchAccount);
}

/// A link, an unlink and a creation each call their check once they are
/// decided, and a check that fails refuses the write.
#[test]
fn a_failing_check_refuses_the_link_it_was_called_for() {
    let s = Served::new(&[("alice", "password = \"pw\"\n")], "");
    let refused = || Err(AuthError::Backend("refused".into()));
    let before = s.rows();
    let link = s.accounts.link_identity("alice", &[1; 32], &refused);
    assert_eq!(link.unwrap_err(), AuthError::Backend("refused".into()));
    let made = (s.accounts).find_or_create_linked("bob", "Bob", &[2; 32], NONE, &refused);
    assert!(made.is_err());
    assert_eq!(s.rows(), before, "neither written");

    let called = std::cell::Cell::new(0);
    let count = || {
        called.set(called.get() + 1);
        Ok(())
    };
    (s.accounts.link_identity("alice", &[1; 32], &count)).unwrap();
    (s.accounts.link_identity("alice", &[1; 32], &count)).unwrap();
    assert_eq!(called.get(), 1, "a link already made is not decided again");
    let before = s.rows();
    assert!(s.accounts.unlink_identity(&[1; 32], &refused).is_err());
    assert_eq!(s.rows(), before, "the unlink not written");
    (s.accounts.unlink_identity(&[1; 32], &count)).unwrap();
    assert_eq!((called.get(), s.holder(1)), (2, None));
}

#[test]
fn linking_enforces_one_account_per_identity() {
    let s = Served::new(
        &[
            ("alice", "password = \"pw\"\n"),
            ("other", "password = \"pw\"\n"),
            (
                "closed",
                "password = \"pw\"\n[identity]\nallow_self_link = false\n",
            ),
            // The empty password verifies for anyone, so a link of such an
            // account would hand it to whoever asked.
            ("kiosk", ""),
        ],
        "",
    );
    assert!(matches!(s.link("alice", 1), LinkOutcome::Linked(_)));
    match s.link("other", 1) {
        LinkOutcome::Taken(a) => assert_eq!(a.login, "alice"),
        other => panic!("{other:?}"),
    }
    for login in ["closed", "alice", "kiosk"] {
        let refused = s.link(login, 2);
        assert!(matches!(refused, LinkOutcome::Refused(_)), "{refused:?}");
    }
    assert_eq!(s.holder(2), None);
    let edit = AccountEdit {
        login: "kiosk".into(),
        password: Some("pw".into()),
        ..Default::default()
    };
    s.save(&edit).unwrap();
    assert!(matches!(s.link("kiosk", 2), LinkOutcome::Linked(_)));
}

#[test]
fn unlink_refuses_to_orphan_a_password_less_account() {
    let s = Served::new(&[("created", &linked(4))], "");
    match s.unlink(4) {
        UnlinkOutcome::WouldOrphan(a) => assert_eq!(a.login, "created"),
        other => panic!("{other:?}"),
    }
    assert_eq!(s.holder(4).as_deref(), Some("created"));
}

/// An account made for an identity takes the first login free of the one
/// proposed: never `guest`, which an empty login means, nor the server's
/// own, nor one that reads as a role's.
#[test]
fn an_identitys_account_is_made_under_a_free_login() {
    let s = Served::new(&[("alice", "")], "");
    for (n, (proposed, login)) in [
        ("alice", "alice-2"),
        ("guest", "guest-2"),
        ("server", "server-2"),
        ("@mods", "mods"),
        ("../../etc", "etc"),
    ]
    .into_iter()
    .enumerate()
    {
        let fp = 10 + n as u8;
        let access = bits(&[bit::READ_CHAT, bit::SEND_CHAT]);
        let (a, made) = s.create(proposed, fp, access);
        assert!(made, "{proposed}");
        assert_eq!((a.login.as_str(), a.name.as_str()), (login, "Made"));
        assert_eq!(a.identity.fingerprint, Some([fp; 32]));
        assert!(!a.has_password && a.can_detach && a.set_avatar, "a person");
        assert!(a.access.has(bit::SEND_CHAT) && !a.access.has(bit::DELETE_FILES));
        // Asked again for the identity, it is found and not made.
        let (again, made) = s.create(proposed, fp, access);
        assert_eq!((again.login.as_str(), made), (login, false));
    }
    assert!(s.create("", 9, NONE).0.login.starts_with("id-"));
}

#[test]
fn no_editor_writes_a_login_kept_for_roles_or_the_server() {
    let s = Served::new(&[("@old", "password = \"pw\"\n")], "");
    let before = s.rows();
    for login in ["@mods", "@old", "server"] {
        let edit = AccountEdit {
            login: login.into(),
            ..Default::default()
        };
        assert_eq!(s.save(&edit), Err(AdminError::InvalidLogin), "{login}");
    }
    assert_eq!(s.rows(), before);
}

/// Bits with no name are the template's too, and `everyone`'s are left to
/// `everyone`.
#[test]
fn an_identitys_account_has_the_access_given_and_follows_everyone() {
    let roles = "[role.everyone]\naccess = { read_news = true }\n";
    let s = Served::new(&[], roles);
    let access = bits(&[bit::READ_NEWS, bit::SEND_CHAT, 61, 62]);
    let (a, _) = s.create("newbie", 5, access);
    assert_eq!(a.access, access);
    assert_eq!(s.accounts.lookup(&a.login).unwrap().access, access);
    let own = s.row(&a.login).access;
    assert_eq!(own.get(&bit::SEND_CHAT), Some(&true));
    assert!(!own.contains_key(&bit::READ_NEWS), "{own:?}");
}

#[test]
fn a_new_account_sent_no_access_has_what_everyone_grants() {
    let s = Served::new(&[], "[role.everyone]\naccess = { read_chat = true }\n");
    let edit = AccountEdit {
        login: "al".into(),
        ..Default::default()
    };
    assert!(s.save(&edit).unwrap().access.has(bit::READ_CHAT));
    assert_eq!(s.row("al").access, BTreeMap::new());
}

/// `act` for each of `logins`, all begun together.
fn at_once<R: Send>(logins: &[String], act: impl Fn(&str) -> R + Sync) -> Vec<R> {
    let go = std::sync::Barrier::new(logins.len());
    let begin = |login: &str| {
        go.wait();
        act(login)
    };
    std::thread::scope(|t| {
        let threads: Vec<_> = (logins.iter()).map(|l| t.spawn(|| begin(l))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn concurrent_links_and_creates_settle_on_one_account() {
    let logins: Vec<String> = (0..8).map(|n| format!("a{n}")).collect();
    let files: Vec<_> = (logins.iter())
        .map(|l| (l.as_str(), "password = \"pw\"\n"))
        .collect();
    let s = Served::new(&files, "");
    let linked = at_once(&logins, |l| matches!(s.link(l, 1), LinkOutcome::Linked(_)));
    assert_eq!(linked.iter().filter(|l| **l).count(), 1);
    let made = at_once(&logins, |_| s.create("newbie", 2, NONE));
    let all = s.accounts.list_accounts().unwrap();
    for fp in [1, 2] {
        let holds = |a: &&hxd_core::Account| a.identity.fingerprint == Some([fp; 32]);
        assert_eq!(all.iter().filter(holds).count(), 1, "key {fp}");
    }
    assert_eq!(made.iter().filter(|(_, made)| *made).count(), 1);
    assert!(made.iter().all(|(a, _)| a.login == "newbie"));
}

#[test]
fn a_login_keyed_mailbox_is_nobody_once_its_account_has_linked() {
    let file = "password = \"pw\"\n[extra]\ninbox = true\n";
    let s = Served::new(&[("alice", file)], "");
    let by_login = Mailbox::login("alice");
    assert!(s.accounts.mailbox_access(&by_login).is_some());
    s.link("alice", 3);
    assert!(s.accounts.mailbox_access(&by_login).is_none());
    let by_key = Mailbox::identified("alice", [3; 32]);
    assert!(s.accounts.mailbox_access(&by_key).is_some());
}

#[test]
fn own_keys_are_written_as_sent() {
    use bit::{CHAT_HISTORY as HISTORY, READ_CHAT as READ, SEND_CHAT as SEND};
    // The file, and what is granted and denied over its roles.
    let rows: [(&str, &[u8], &[u8]); 4] = [
        (
            "[access]\nread_chat = true\nsend_chat = true\nraw_bits = [41]\nraw_deny = [42]\n",
            &[READ, 43],
            &[44],
        ),
        ("[access]\nchat_history = false\n", &[], &[HISTORY]),
        ("", &[SEND, 41], &[42]),
        ("access = { read_chat = true }\n", &[], &[READ]),
    ];
    for (before, grant, deny) in rows {
        let s = Served::new(&[("al", before)], "");
        let edit = AccountEdit {
            login: "al".into(),
            overrides: Some((bits(grant), bits(deny))),
            ..Default::default()
        };
        s.save(&edit).unwrap();
        let sent = (grant.iter().map(|b| (*b, true))).chain(deny.iter().map(|b| (*b, false)));
        assert_eq!(s.row("al").access, sent.collect(), "{before}");
        let config = s.accounts.read_account("al").unwrap().config;
        assert_eq!((config.grant, config.deny), (bits(grant), bits(deny)));
    }
}

#[test]
fn a_save_writes_only_where_the_editor_parts_from_the_roles() {
    const ROLES: &str =
        "[role.r]\naccess = { send_media = true, read_chat_history = true, raw_bits = [61] }\n";
    const HELD: &str = "roles = [\"r\"]\n[access]\nread_chat = true\n";
    const PLAIN: &str =
        "[access]\nread_chat = true\nsend_chat = true\nraw_bits = [41]\nraw_deny = [42]\n";
    const UNREAD: &str = "roles = [\"r\"]\n[access]\nread_chat = false\n";
    use bit::{CHAT_HISTORY as HISTORY, READ_CHAT as READ, SEND_MEDIA as MEDIA};
    let held = |more: &str| format!("{HELD}{more}\n");
    let (no_media, no_61) = (held("send_media = false"), held("raw_deny = [61]"));
    let no_history = held("read_chat_history = false");
    let neither = format!("{UNREAD}read_chat_history = false\n");
    // The account as a file, the bits the editor flips from what it
    // opened, the highest bit it can show, and the file that says what the
    // save leaves.
    type Row<'a> = (&'a str, &'a [(u8, bool)], Option<u8>, &'a str);
    let rows: &[Row] = &[
        (HELD, &[], Some(40), HELD),
        (HELD, &[], None, HELD),
        (PLAIN, &[], Some(40), PLAIN),
        (HELD, &[(MEDIA, false)], None, &no_media),
        (&no_media, &[(MEDIA, true)], None, HELD),
        (HELD, &[(61, false)], None, &no_61),
        (&no_61, &[(61, true)], None, HELD),
        // Bit 56 a role gives is the role's on the ng editor too, whatever
        // read-chat does.
        (HELD, &[(HISTORY, false)], None, &no_history),
        (&no_history, &[(HISTORY, true)], None, HELD),
        (HELD, &[(READ, false)], None, UNREAD),
        (HELD, &[(READ, false), (HISTORY, false)], None, &neither),
    ];
    for (before, flips, tier, after) in rows {
        let s = Served::new(&[("al", before)], ROLES);
        let opened = s.accounts.read_account("al").unwrap().access;
        let access = flips.iter().fold(opened, |a, (b, on)| match on {
            true => a.with(*b),
            false => a.without(*b),
        });
        let edit = AccountEdit {
            login: "al".into(),
            access: Some(access),
            editor_tier: *tier,
            ..Default::default()
        };
        s.save(&edit).unwrap();
        let what = format!("{before:?} with {flips:?}, tier {tier:?}");
        assert_eq!(s.row("al").access, own(after), "{what}");
        assert_eq!(s.accounts.read_account("al").unwrap().access, access);
    }

    // A bit the save left the role's goes when the role's does.
    let s = Served::new(&[("al", HELD)], ROLES);
    let edit = AccountEdit {
        login: "al".into(),
        access: Some(s.accounts.read_account("al").unwrap().access),
        ..Default::default()
    };
    s.save(&edit).unwrap();
    let role = RoleEdit {
        name: "r".into(),
        access: Some(NONE),
        ..Default::default()
    };
    (s.accounts.write_role(&role, false, &|_, _, _, _| Ok(()))).unwrap();
    let access = s.accounts.read_account("al").unwrap().access;
    assert!(!access.has(MEDIA) && !access.has(61));
}

#[test]
fn a_save_keeps_the_bits_above_its_editor_as_they_were() {
    const ROLES: &str = "[role.r]\naccess = { send_media = true, raw_bits = [62] }\n";
    const FILE: &str = "roles = [\"r\"]\n[access]\nread_chat = true\n\
        can_broadcast = true\nsend_msgs = true\nvoice_chat = true\nvideo_chat = false\n\
        raw_bits = [41, 61]\nraw_deny = [62]\n";
    let unsent = FILE.replace("send_msgs = true", "send_msgs = false");
    let unraw = FILE.replace("raw_bits = [41, 61]", "raw_bits = [61]");
    // The highest bit the editor shows, a bit it clears, and the file that
    // says what the save leaves. It sends every bit above its tier clear.
    let rows: &[(u8, Option<u8>, &str)] = &[
        (31, None, FILE),
        (40, None, FILE),
        (54, None, FILE),
        (31, Some(bit::SEND_MSGS), FILE),
        (40, Some(bit::SEND_MSGS), &unsent),
        (40, Some(41), FILE),
        (54, Some(41), &unraw),
        (63, Some(bit::SEND_MSGS), &unsent),
    ];
    for (tier, clear, after) in rows {
        let s = Served::new(&[("al", FILE)], ROLES);
        let opened = s.accounts.read_account("al").unwrap().access;
        let shown = AccessBits::from_raw(opened.raw() & u64::MAX << (63 - tier));
        let edit = AccountEdit {
            login: "al".into(),
            access: Some(clear.map_or(shown, |b| shown.without(b))),
            editor_tier: Some(*tier),
            ..Default::default()
        };
        s.save(&edit).unwrap();
        let what = format!("tier {tier}, clearing {clear:?}");
        assert_eq!(s.row("al").access, own(after), "{what}");
        let expected = match clear {
            Some(b) if b <= tier => opened.without(*b),
            _ => opened,
        };
        let access = s.accounts.read_account("al").unwrap().access;
        assert_eq!(access, expected, "{what}");
    }
}

#[test]
fn a_bot_is_given_no_password() {
    let s = Served::new(
        &[("alice", "password = \"pw\"\n"), ("carol", &linked(4))],
        "",
    );
    let edit = |login: &str, bot, password: Option<&str>| AccountEdit {
        login: login.into(),
        bot,
        password: password.map(Into::into),
        ..Default::default()
    };
    assert!(s.save(&edit("relay", Some(true), None)).unwrap().is_bot());
    let before = s.rows();
    for refused in [
        edit("relay", None, Some("pw")),
        edit("alice", Some(true), None),
        edit("alice", Some(true), Some("other")),
        edit("carol", Some(true), None),
        edit("guest", Some(true), None),
    ] {
        let answer = s.save(&refused);
        assert!(matches!(answer, Err(AdminError::BadBot(_))), "{refused:?}");
    }
    assert_eq!(s.rows(), before);
    assert!(!s.save(&edit("relay", None, None)).unwrap().has_password);
    let alice = s.save(&edit("alice", Some(true), Some(""))).unwrap();
    assert!(alice.is_bot() && !alice.has_password);
    let alice = s.save(&edit("alice", Some(false), Some("pw"))).unwrap();
    assert!(!alice.is_bot() && alice.has_password);
}

/// An editor saving what it was shown of a bot leaves its own messaging
/// bit alone.
#[test]
fn a_bot_takes_no_part_in_messaging_and_has_it_back_as_a_person() {
    let file = "bot = true\n[access]\nmessaging = true\n";
    let s = Served::new(&[("relay", file)], "");
    let relay = s.accounts.lookup("relay").unwrap();
    assert!(!relay.access.has(bit::MESSAGING));
    let shown = AccountEdit {
        login: "relay".into(),
        access: Some(relay.access),
        shown: Some(relay.access),
        ..Default::default()
    };
    assert!(!s.save(&shown).unwrap().access.has(bit::MESSAGING));
    let person = AccountEdit {
        login: "relay".into(),
        bot: Some(false),
        ..Default::default()
    };
    assert!(s.save(&person).unwrap().access.has(bit::MESSAGING));
}

#[test]
fn pronouns_are_set_and_cleared() {
    let s = Served::new(&[("alice", "password = \"pw\"\n")], "");
    for set in [Some("she/her"), Some("they/them"), None] {
        let answered = s.accounts.write_pronouns("alice", set).unwrap();
        assert_eq!(answered.pronouns.as_deref(), set);
        assert_eq!(s.accounts.lookup("alice").unwrap(), answered);
        assert_eq!(s.row("alice").pronouns.as_deref(), set);
    }
}
