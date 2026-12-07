//! What a password costs at this build's argon2 parameters
//! (`docs/proposals/account-store.md` §6.1): a hash and a verify alone,
//! then verifies many at a time through the [`Verifier`] at its bound,
//! with the process's peak memory around each.
//!
//! `cargo run --release -p hxd-core --example password_cost [running]`;
//! `running` defaults to the available parallelism.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hxd_core::account_store::password::{self, Hasher, PasswordHash, Verifier};
use hxd_core::account_store::TxPart;

const ROUNDS: usize = 20;

fn peak_rss_mib() -> f64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kib = (status.lines())
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<f64>().ok());
    kib.unwrap_or(f64::NAN) / 1024.0
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn quantile(times: &mut [Duration], q: f64) -> f64 {
    times.sort();
    ms(times[((times.len() - 1) as f64 * q).round() as usize])
}

fn main() {
    let running = (std::env::args().nth(1).and_then(|a| a.parse().ok()))
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    assert!(running > 0, "running at once must be at least 1");
    let hasher = Arc::new(Hasher::new().unwrap());
    println!("{hasher:?}, running {running}");
    let rss = peak_rss_mib();

    let mut hashes = Vec::new();
    let mut stored = None;
    for _ in 0..ROUNDS {
        let started = Instant::now();
        let part = password::set("alice", "correct horse battery staple", &hasher, None).unwrap();
        hashes.push(started.elapsed());
        if let TxPart::Password(p) = part {
            stored = p.hash().cloned();
        }
    }
    let stored: PasswordHash = stored.unwrap();
    let mut verifies: Vec<Duration> = (0..ROUNDS)
        .map(|_| {
            let started = Instant::now();
            hasher.check(Some(&stored), b"a wrong guess").unwrap();
            started.elapsed()
        })
        .collect();
    println!(
        "alone: hash p50 {:.1} ms, verify p50 {:.1} ms p99 {:.1} ms, peak RSS {:.1} MiB (from {rss:.1})",
        quantile(&mut hashes, 0.5),
        quantile(&mut verifies, 0.5),
        quantile(&mut verifies, 0.99),
        peak_rss_mib(),
    );

    let verifier = Arc::new(Verifier::new(hasher.clone(), running, usize::MAX >> 4));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for many in [running, running * 4] {
        let started = Instant::now();
        let mut times = runtime.block_on(async {
            let tasks: Vec<_> = (0..many)
                .map(|i| {
                    let (verifier, stored) = (verifier.clone(), stored.clone());
                    tokio::spawn(async move {
                        let asked = Instant::now();
                        let guess = format!("guess {i}").into_bytes();
                        verifier.verify(Some(stored), guess).await.unwrap();
                        asked.elapsed()
                    })
                })
                .collect();
            let mut times = Vec::new();
            for t in tasks {
                times.push(t.await.unwrap());
            }
            times
        });
        let wall = started.elapsed();
        println!(
            "{many} at once: wall {:.1} ms, {:.0} verifies/s, latency p50 {:.1} ms p99 {:.1} ms, peak RSS {:.1} MiB",
            ms(wall),
            many as f64 / wall.as_secs_f64(),
            quantile(&mut times, 0.5),
            quantile(&mut times, 0.99),
            peak_rss_mib(),
        );
    }
}
