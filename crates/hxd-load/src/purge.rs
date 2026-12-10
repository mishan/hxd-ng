//! P-1: an account with a large mailbox deleted while others send
//! (`docs/load-testing.md`, `docs/proposals/account-store.md` §9). The
//! delete purges the mailbox inside the commit that holds the
//! friendships' and the inbox's locks, so every private message sent
//! while it runs waits for it; how long, and how that grows with the
//! mailbox, is what this measures.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::member::{Conn, Member, Wire};
use crate::storm::{drain_until, send};
use crate::Ctx;

pub async fn run(ctx: &Arc<Ctx>) -> Result<Value, String> {
    let p = &ctx.scenario.purge;
    let admin = ctx
        .scenario
        .target
        .admin
        .as_ref()
        .expect("checked by the scenario");
    let accounts = ctx
        .scenario
        .target
        .accounts
        .as_ref()
        .expect("checked by the scenario");
    let victim = accounts.login(0);
    let creds = Some((admin.login.clone(), admin.password.clone()));
    let mut senders = Vec::new();
    for k in 0..p.senders {
        let m = Member::join_as(ctx, Wire::Ng, ctx.nick('P', k), creds.clone()).await;
        senders.push(m.map_err(|e| format!("sender {k} could not join: {e}"))?);
    }

    // The mailbox, filled before the clock starts.
    let filled = std::time::Instant::now();
    let fills = senders.into_iter().enumerate().map(|(k, mut m)| {
        let (ctx, n) = (ctx.clone(), p.senders);
        tokio::spawn(async move {
            for i in (k..ctx.scenario.purge.mail).step_by(n) {
                send(&ctx, &mut m, 0, &format!("{} mail {i}", ctx.run)).await?;
            }
            Ok::<_, String>(m)
        })
    });
    let mut senders = Vec::new();
    for f in fills.collect::<Vec<_>>() {
        senders.push(f.await.expect("a filling task does not panic")?);
    }
    eprintln!(
        "purge: {} messages waiting for {victim}, sent in {:.1}s",
        p.mail,
        filled.elapsed().as_secs_f64()
    );

    // Joined once the mailbox is full, which can take minutes: one idle
    // that long would be dropped for not answering the server's pings.
    let mut deleter = (Member::join_as(ctx, Wire::Ng, ctx.nick('D', 0), creds).await)
        .map_err(|e| format!("the deleter could not join: {e}"))?;

    // Sends to the other accounts throughout, each timed from when it was
    // due; and the delete, at its time.
    let start = ctx.t0.elapsed() + Duration::from_millis(100);
    let end = start + ctx.duration();
    let n = senders.len();
    let tasks: Vec<_> = senders
        .into_iter()
        .enumerate()
        .map(|(k, mut m)| {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let rate = ctx.scenario.purge.msg_rate;
                let count = ctx.scenario.target.accounts.as_ref().map_or(2, |a| a.count);
                let mut sent = Vec::new();
                for seq in 0.. {
                    let offset = (seq * n + k) as f64 / rate;
                    if offset >= (end - start).as_secs_f64() {
                        break;
                    }
                    let due = start + Duration::from_secs_f64(offset);
                    if let Err(e) = drain_until(&mut m, ctx.t0 + due).await {
                        ctx.stats.error("purge.sent", &e.to_string());
                        break;
                    }
                    let to = 1 + (ctx.random() * (count - 1) as f64) as usize;
                    match send(&ctx, &mut m, to, &format!("live {seq}")).await {
                        Ok(()) => sent.push((due, ctx.t0.elapsed().saturating_sub(due))),
                        Err(e) => ctx.stats.error("purge.sent", &e),
                    }
                }
                (m, sent)
            })
        })
        .collect();
    let at = start + Duration::from_secs_f64(p.delete_at);
    // Read meanwhile, as a client does, or past the server's ping
    // deadline it would be dropped before its turn.
    drain_until(&mut deleter, ctx.t0 + at)
        .await
        .map_err(|e| format!("the deleter: {e}"))?;
    let Conn::Ng(c) = &mut deleter.conn else {
        unreachable!("the deleter is ng");
    };
    let began = ctx.t0.elapsed();
    let deleted = c
        .request("account_delete", json!({ "login": victim }))
        .await;
    let ended = ctx.t0.elapsed();
    match &deleted {
        Ok(_) => ctx.stats.record("purge.delete", ended - began),
        Err(e) => ctx.stats.error("purge.delete", &e.to_string()),
    }
    // Answered, and gone: its login no longer logs in.
    let ng = ctx.scenario.target.ng.expect("checked by the scenario");
    let nick = ctx.nick('V', 0);
    // A login answered as failed, not one that never got an answer.
    let probe = crate::member::retry_busy(ctx, || {
        hxd_testclient::ng::Client::account(ng, &victim, &accounts.password, &nick)
    })
    .await;
    let gone = crate::storm::unknown_refused(probe.map(drop));
    ctx.checks
        .check("purge.deleted", deleted.is_ok() && gone.is_ok(), || {
            format!("answered {deleted:?}; its login after: {gone:?}")
        });
    // Gone before the senders are waited for, which can take longer than
    // the server waits for an unread session's pong.
    if let Err(e) = deleter.leave().await {
        ctx.stats.error("leave", &e.to_string());
    }

    for t in tasks {
        let (m, sent) = t.await.expect("a sending task does not panic");
        for (due, took) in sent {
            let label = match due < ended && due + took > began {
                true => "purge.sent_during",
                false => "purge.sent",
            };
            ctx.stats.record(label, took);
        }
        if let Err(e) = m.leave().await {
            ctx.stats.error("leave", &e.to_string());
        }
    }
    Ok(json!({ "mail": p.mail, "delete_ms": (ended - began).as_secs_f64() * 1000.0 }))
}
