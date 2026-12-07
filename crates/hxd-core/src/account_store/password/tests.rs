use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;

const PASSWORD: &str = "correct horse battery staple";

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
        .block_on(f)
}

fn hash_of(part: TxPart) -> PasswordHash {
    match part {
        TxPart::Password(p) => p.hash().cloned().unwrap(),
        other => panic!("{other:?}"),
    }
}

/// A PHC string for argon2id asking `m` KiB, otherwise well formed.
fn asking(m: u32) -> PasswordHash {
    PasswordHash(format!(
        "$argon2id$v=19$m={m},t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
    ))
}

#[test]
fn a_set_password_verifies_and_no_other_does() {
    let hasher = Arc::new(Hasher::cheap());
    let verifier = Verifier::new(hasher.clone(), 2, 0);
    let stored = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    let again = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    assert_ne!(stored, again, "each hash is salted afresh");
    block_on(async {
        for (given, want) in [(PASSWORD, true), ("correct horse", false), ("", false)] {
            let got = verifier.verify(Some(stored.clone()), given.into()).await;
            assert_eq!(got, Ok(want), "{given:?}");
        }
    });
}

#[test]
fn a_hash_says_whether_it_was_made_at_the_parameters_in_use() {
    let cheap = Hasher::cheap();
    let made = hash_of(set("alice", PASSWORD, &cheap, None).unwrap());
    assert!(cheap.is_current(&made));
    let real = Hasher::new().unwrap();
    assert!(!real.is_current(&made));
    assert!(real.is_current(&hash_of(set("alice", PASSWORD, &real, None).unwrap())));
    assert!(!real.is_current(&PasswordHash("not a hash".into())));
}

/// §14.5: a wrong password to an account and any password to no account
/// answer alike, each after one verify, in about the same time. Timed at
/// the real parameters, the cases interleaved so a loaded machine slows
/// them alike, and compared by median with a wide margin: an answer that
/// skipped argon2 would be orders of magnitude faster.
#[test]
fn an_unknown_login_and_a_wrong_password_answer_alike() {
    let hasher = Arc::new(Hasher::new().unwrap());
    let verifier = Verifier::new(hasher.clone(), 1, 0);
    let stored = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    let cases: [(&str, Option<PasswordHash>); 3] = [
        ("a wrong password", Some(stored)),
        ("no account", None),
        ("a hash past the ceiling", Some(asking(CEILING.0 + 1024))),
    ];
    let mut times = vec![Vec::new(); cases.len()];
    block_on(async {
        for round in 0..9 {
            for (i, (what, stored)) in cases.iter().enumerate() {
                let given = format!("guess {round}").into_bytes();
                let runs = hasher.runs();
                let started = Instant::now();
                let answer = verifier.verify(stored.clone(), given).await;
                times[i].push(started.elapsed());
                assert_eq!(hasher.runs(), runs + 1, "{what}: one verify");
                match i {
                    2 => assert_eq!(answer, Err(VerifyError::Unreadable), "{what}"),
                    _ => assert_eq!(answer, Ok(false), "{what}"),
                }
            }
        }
    });
    let median = |t: &mut Vec<Duration>| {
        t.sort();
        t[t.len() / 2]
    };
    let wrong = median(&mut times[0]);
    for (i, (what, _)) in cases.iter().enumerate().skip(1) {
        let t = median(&mut times[i]);
        assert!(
            t * 2 > wrong && t < wrong * 2,
            "{what} took {t:?} where a wrong password took {wrong:?}"
        );
    }
}

/// Every way a hash or a verify fails leaves the verifier as it was (no
/// place in its bound kept, a real hash still verified) and says nothing
/// of the password, nor of a hash, in its error or any Debug.
#[test]
fn a_failure_changes_nothing_and_shows_no_secret() {
    let hasher = Arc::new(Hasher::cheap());
    let verifier = Verifier::new(hasher.clone(), 2, 1);
    let stored = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    let shown = |text: String| {
        assert!(!text.contains(PASSWORD), "{text}");
        assert!(!text.contains("$argon2"), "{text}");
    };
    let failures: Vec<(&str, String)> = block_on(async {
        let mut failures = Vec::new();
        let e = set("alice", "", &hasher, None).unwrap_err();
        assert_eq!(e, HashError::Empty);
        failures.push(("an empty password", format!("{e} {e:?}")));
        for (what, bad) in [
            (
                "a hash that is not one",
                PasswordHash(format!("{PASSWORD}$argon2id")),
            ),
            ("a hash past the ceiling", asking(CEILING.0 + 1024)),
            // Parsed whole, yet nothing to verify against: argon2 would
            // refuse it without running, which would time it apart.
            (
                "a hash with no salt or output",
                PasswordHash("$argon2id$v=19$m=19456,t=2,p=1".into()),
            ),
            ("a hash with no output", without_output(&stored)),
            (
                "a hash with a salt too short",
                PasswordHash("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaGhhc2hoYXNoaGFzaA".into()),
            ),
        ] {
            let e = verifier
                .verify(Some(bad), PASSWORD.into())
                .await
                .unwrap_err();
            assert_eq!(e, VerifyError::Unreadable, "{what}");
            failures.push((what, format!("{e} {e:?}")));
        }
        let all = verifier
            .admitted
            .clone()
            .acquire_many_owned(3)
            .await
            .unwrap();
        let e = (verifier.verify(Some(stored.clone()), PASSWORD.into()).await).unwrap_err();
        assert_eq!(e, VerifyError::Busy);
        failures.push(("busy", format!("{e} {e:?}")));
        drop(all);
        failures
    });
    for (what, text) in failures {
        shown(text);
        assert_eq!(verifier.admitted.available_permits(), 3, "{what}");
        assert_eq!(verifier.running.available_permits(), 2, "{what}");
    }
    let verified = block_on(verifier.verify(Some(stored.clone()), PASSWORD.into()));
    assert_eq!(verified, Ok(true));
    let part = set("alice", PASSWORD, &hasher, None).unwrap();
    for debug in [
        format!("{hasher:?}"),
        format!("{verifier:?}"),
        format!("{stored:?}"),
        format!("{part:?}"),
    ] {
        shown(debug);
    }
}

/// No more verifies run at once than the bound, the rest wait their turn
/// up to the waiting room, and one past that is refused busy at once.
#[test]
fn verifies_past_the_bound_wait_and_past_the_waiting_are_busy() {
    let hasher = Arc::new(Hasher::cheap());
    let verifier = Arc::new(Verifier::new(hasher.clone(), 1, 1));
    let stored = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    block_on(async {
        let runner = verifier.running.clone().acquire_owned().await.unwrap();
        let held = verifier.admitted.clone().acquire_owned().await.unwrap();
        let waiting = tokio::spawn({
            let (verifier, stored) = (verifier.clone(), stored.clone());
            async move { verifier.verify(Some(stored), PASSWORD.into()).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(hasher.runs(), 0, "a verify past the bound waits");
        let busy = verifier.verify(Some(stored.clone()), PASSWORD.into());
        let busy = tokio::time::timeout(Duration::from_secs(5), busy).await;
        assert_eq!(busy, Ok(Err(VerifyError::Busy)), "refused at once");
        drop((runner, held));
        assert_eq!(waiting.await.unwrap(), Ok(true));
        assert_eq!(hasher.runs(), 1);
    });
}

/// `hash` with its output cut off.
fn without_output(hash: &PasswordHash) -> PasswordHash {
    let s = &hash.0;
    PasswordHash(s[..s.rfind('$').unwrap()].to_string())
}

/// A verifier that could run none would leave every verify waiting.
#[test]
#[should_panic(expected = "wait forever")]
fn a_verifier_that_runs_none_is_refused() {
    Verifier::new(Arc::new(Hasher::cheap()), 0, 4);
}

/// A rehash takes a place among the verifies running only where one is
/// free at once, so a login never waits on it.
#[test]
fn a_rehash_with_no_free_place_is_left_for_a_later_login() {
    let hasher = Arc::new(Hasher::cheap());
    let verifier = Verifier::new(hasher.clone(), 1, 1);
    let stored = hash_of(set("alice", PASSWORD, &hasher, None).unwrap());
    let runner = verifier.running.try_acquire().unwrap();
    let skipped = verifier.rehash_blocking("alice", PASSWORD.as_bytes(), &stored);
    assert!(matches!(skipped, Ok(None)), "{skipped:?}");
    drop(runner);
    let made = verifier.rehash_blocking("alice", PASSWORD.as_bytes(), &stored);
    assert!(matches!(made, Ok(Some(TxPart::Rehash(_)))), "{made:?}");
}
