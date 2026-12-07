use std::cell::Cell;

use super::super::{clear_all, set, Hasher, TxPart};
use super::*;

const PASSWORD: &str = "correct horse battery staple";

fn sealed_by(secrets: &HopeSecrets, login: &str) -> (TxPart, SealedSecret) {
    let part = set(login, PASSWORD, &Hasher::cheap(), Some(secrets)).unwrap();
    let TxPart::Password(p) = &part else {
        panic!("{part:?}")
    };
    let sealed = p.hope().cloned().expect("sealed while HOPE is on");
    (part, sealed)
}

fn secrets() -> HopeSecrets {
    HopeSecrets::new(HopeKey::generate().unwrap()).unwrap()
}

/// What a check hands its proof, and how often.
fn checked(
    secrets: &HopeSecrets,
    login: &str,
    stored: Option<&SealedSecret>,
) -> (Result<bool, Unopened>, Vec<String>) {
    let given = std::cell::RefCell::new(Vec::new());
    let answer = secrets.check(login, stored, &|p| {
        given.borrow_mut().push(p.to_owned());
        p == PASSWORD
    });
    (answer, given.into_inner())
}

#[test]
fn a_secret_opens_for_its_login_under_its_key_alone() {
    let secrets = secrets();
    let (_, sealed) = sealed_by(&secrets, "alice");
    let (_, again) = sealed_by(&secrets, "alice");
    assert_ne!(
        sealed.nonce(),
        again.nonce(),
        "a nonce of its own each time"
    );
    assert_eq!(sealed.key_id(), secrets.key_id());
    assert_eq!(
        checked(&secrets, "alice", Some(&sealed)),
        (Ok(true), vec![PASSWORD.to_owned()])
    );
    let mut tampered = sealed.sealed().to_vec();
    tampered[0] ^= 1;
    let tampered =
        SealedSecret::from_stored(sealed.key_id().into(), sealed.nonce().into(), tampered);
    let short =
        SealedSecret::from_stored(sealed.key_id().into(), vec![0; 4], sealed.sealed().into());
    for (what, secrets, login, stored) in [
        ("moved to another login", &secrets, "bob", &sealed),
        (
            "opened under another key",
            &self::secrets(),
            "alice",
            &sealed,
        ),
        ("tampered with", &secrets, "alice", &tampered),
        ("a nonce cut short", &secrets, "alice", &short),
    ] {
        let (answer, given) = checked(secrets, login, Some(stored));
        assert_eq!(answer, Err(Unopened), "{what}");
        assert!(!given.contains(&PASSWORD.to_owned()), "{what}");
    }
    let unsealed = set("alice", PASSWORD, &Hasher::cheap(), None).unwrap();
    assert!(matches!(&unsealed, TxPart::Password(p) if p.hope().is_none()));
}

/// Whatever a check meets, it opens one secret and checks one password,
/// and answers true only for the password sealed for that login.
#[test]
fn every_check_opens_once_and_checks_once() {
    let secrets = secrets();
    let (_, alice) = sealed_by(&secrets, "alice");
    let wrong = {
        let part = set("carol", "hunter2", &Hasher::cheap(), Some(&secrets)).unwrap();
        let TxPart::Password(p) = part else { panic!() };
        p.hope().cloned().unwrap()
    };
    let foreign = sealed_by(&self::secrets(), "alice").1;
    let cases = [
        ("the password", "alice", Some(&alice), Ok(true)),
        ("a wrong password", "carol", Some(&wrong), Ok(false)),
        ("no secret", "dave", None, Ok(false)),
        ("another's secret", "bob", Some(&alice), Err(Unopened)),
        ("another key's", "alice", Some(&foreign), Err(Unopened)),
    ];
    for (what, login, stored, want) in cases {
        let opens = secrets.opens();
        let calls = Cell::new(0);
        let answer = secrets.check(login, stored, &|p| {
            calls.set(calls.get() + 1);
            p == PASSWORD
        });
        assert_eq!(answer, want, "{what}");
        assert_eq!(secrets.opens() - opens, 1, "{what}: one open");
        assert_eq!(calls.get(), 1, "{what}: one check");
    }
}

#[test]
fn nothing_shows_the_key_or_a_secret() {
    let key = HopeKey::generate().unwrap();
    let hex_key = key.to_hex().to_string();
    let next = HopeKey::generate().unwrap();
    let secrets = HopeSecrets::new(key).unwrap();
    let (part, sealed) = sealed_by(&secrets, "alice");
    let hex_password: String = PASSWORD.bytes().map(|b| format!("{b:02x}")).collect();
    for text in [
        format!("{secrets:?}"),
        format!("{part:?}"),
        format!("{sealed:?}"),
        format!("{next:?}"),
        format!("{:?}", clear_all(&next)),
        format!("{:?}", Unopened),
    ] {
        for secret in [hex_key.as_str(), &next.to_hex(), PASSWORD, &hex_password] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
