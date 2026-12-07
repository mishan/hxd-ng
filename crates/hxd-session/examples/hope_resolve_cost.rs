//! What HOPE's `resolve` costs a login at the account counts the store's
//! view allows (`docs/proposals/account-store.md` §6.2, §8): step 2 names
//! its login only as a MAC, so the server computes one per account it
//! might be, and an unknown login walks them all.
//!
//! `cargo run --release -p hxd-session --example hope_resolve_cost`

use std::time::Instant;

use hxhope::{client, server, Mac};

fn main() {
    let policy = server::Policy {
        macs: Mac::ALL.to_vec(),
        ciphers: vec![],
        compressions: vec![],
        require_cipher: false,
    };
    for mac in Mac::ALL {
        let offer = client::Offer {
            macs: vec![mac],
            ..client::Offer::new(*b"TEST")
        };
        let step1 = client::step1(&offer, 1).unwrap();
        let (srv, reply) = server::answer(&policy, &step1, [7; 64], 1).unwrap();
        let who = client::Login {
            login: b"nobody here",
            password: b"x",
            name: b"n",
            icon: 1,
            version: 150,
            caps: 0,
        };
        let random: hxhope::Random = Box::new(|b: &mut [u8]| b.fill(1));
        let step2 = client::step2(&offer, &reply, &who, 2, random).unwrap();
        let step2 = srv.step2(&step2.step2).unwrap();
        for n in [100usize, 1_000, 10_000, 100_000] {
            let logins: Vec<Vec<u8>> = (0..n).map(|i| format!("user{i:06}").into_bytes()).collect();
            let started = Instant::now();
            let runs = 5;
            for _ in 0..runs {
                assert!(!logins.iter().any(|l| step2.names(&srv, l)));
            }
            let each = started.elapsed() / runs;
            println!("{mac:?}: {n} accounts, {each:?} per unknown login");
        }
    }
}
