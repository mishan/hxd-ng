//! A whole classic connection from its first byte: the TRTP hello, the
//! login, and every transaction after it dispatched against a real core.
#![no_main]

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::UNIX_EPOCH;

use hxd_core::access::bit;
use hxd_core::account_store::{link, password, MemoryDb, TxPart};
use hxd_core::accounts::{row_granting, Accounts};
use hxd_core::{
    AccessBits, AttachInfo, Core, HistoryPolicy, InboxPolicy, MemoryLog, ReactionPolicy, Transport,
};
use hxd_session::{cap, run_session, Caps, ServerConfig, ServerCtx};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Env {
    rt: tokio::runtime::Runtime,
    cfg: Arc<ServerConfig>,
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| Env {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap(),
        cfg: Arc::new(ServerConfig {
            agreement: Some("agreement".into()),
            caps: Caps::empty()
                .with(cap::TEXT_ENCODING)
                .with(cap::CHAT_HISTORY)
                .with(cap::STRUCTURED_CHAT)
                .with(cap::REPLIES)
                .with(cap::REACTIONS),
            ..ServerConfig::default()
        }),
    })
}

/// A guest, and an account that may react and answer mail, which a guest
/// may not, linked to an identity so its sessions are one person's.
fn accounts(db: Arc<MemoryDb>) -> Arc<Accounts> {
    let (guest, member) = (
        AccessBits::empty(),
        AccessBits::empty()
            .with(bit::READ_CHAT)
            .with(bit::SEND_CHAT)
            .with(bit::SEND_MSGS),
    );
    let accounts = Accounts::for_test(db);
    accounts.put(vec![
        TxPart::CreateAccount(row_granting("guest", guest), UNIX_EPOCH),
        TxPart::CreateAccount(row_granting("fuzz", member), UNIX_EPOCH),
        password::set("fuzz", "fuzz", &password::Hasher::cheap(), None).unwrap(),
        link::link("fuzz", [7; 32]),
    ]);
    accounts
}

/// Another device of the fuzzed login's person, there before it connects,
/// so every row, kick and room the input reaches is a person's.
fn other_device(core: &Core, accounts: &Accounts) -> hxd_core::Events {
    let read = accounts.stamped("fuzz");
    let account = &read.account;
    let (uid, events) = core
        .attach(AttachInfo {
            nick: "fuzz".into(),
            icon: 1,
            admin: false,
            access: account.access,
            login: "fuzz".into(),
            addr: None,
            can_detach: account.can_detach,
            transport: Transport::default(),
            has_inbox: account.has_inbox,
            attach_news: false,
            set_avatar: false,
            moderate: false,
            can_spam: false,
            manage_rooms: false,
            set_subject: false,
            is_person: account.is_person(),
            reads_on_delivery: false,
            identity: account.identity.fingerprint,
            system: false,
            account: Some(Box::new(read.clone())),
        })
        .unwrap();
    core.announce(uid);
    events
}

fuzz_target!(|data: &[u8]| {
    let env = env();
    env.rt.block_on(async {
        // A core per input, so no ban or flood count carries between them,
        // with a log for its lines to be reacted to on and an inbox for
        // its messages to be answered by.
        let db = Arc::new(MemoryDb::new());
        let accounts = accounts(db.clone());
        let core = Core::new()
            .with_admin(accounts.clone())
            .with_coalesce(true)
            .with_history(Arc::new(MemoryLog::default()), HistoryPolicy::default())
            .with_reactions(ReactionPolicy::default())
            .with_inbox(db.inbox.clone(), accounts.clone(), InboxPolicy::default());
        // Held for the input, so the device stays on while it runs.
        let _device = other_device(&core, &accounts);
        let ctx = ServerCtx {
            core: Arc::new(core),
            auth: accounts,
            cfg: env.cfg.clone(),
            files: None,
            banner: None,
            device_proof: None,
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 5500));
        let place = ctx.core.admit_connection(peer.ip()).unwrap();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let session = tokio::spawn(run_session(
            server,
            peer,
            ctx,
            Default::default(),
            Default::default(),
            place,
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let drain = tokio::spawn(async move { rd.read_to_end(&mut Vec::new()).await });
        let _ = wr.write_all(data).await;
        let _ = wr.shutdown().await;
        session.await.unwrap();
        let _ = drain.await.unwrap();
    });
});
