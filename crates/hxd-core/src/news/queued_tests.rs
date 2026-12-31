//! What a session writes to the news and reads of its own there, beside
//! the jobs its account's links and its delete owe the store.

use std::sync::atomic::Ordering::SeqCst;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::memory::MemoryNews;
use super::subs_tests::Recorder;
use super::*;
use crate::account_store::MemoryDb;
use crate::accounts::{account_parts, Accounts};
use crate::outbox::{JobStores, Marked};
use crate::roster::{drain, test_attach_info, AttachInfo};
use crate::rotation::testing::{serving, settle, Down};
use crate::{Events, InboxPolicy, LinkOutcome};

const K: [u8; 32] = [7; 32];

struct Server {
    core: Core,
    news: Arc<MemoryNews>,
    /// The store's jobs, failing while told to.
    down: Arc<Down>,
    general: SubScope,
    other: SubScope,
}

fn reads() -> AccessBits {
    (AccessBits::empty().with(bit::READ_NEWS)).with(bit::POST_NEWS)
}

/// Bob and carol, each with a password and no key, and the guest.
fn server() -> Server {
    let news = Arc::new(MemoryNews::new());
    let made = ["General", "Other"].map(|name| {
        let node = NewNode {
            parent: None,
            kind: NodeKind::Category,
            name: name.into(),
            guid: [name.len() as u8; 16],
            at: SystemTime::now(),
        };
        SubScope::Category(news.create_node(&node, 16).unwrap().id)
    });
    let db = Arc::new(MemoryDb::new());
    let accounts = Accounts::for_test(db.clone());
    for login in ["bob", "carol", "guest"] {
        accounts.put(account_parts(login, reads(), None));
    }
    let marked = Marked::new(news.clone() as Arc<dyn NewsStore>);
    let down = Arc::new(Down(Arc::new(marked), false.into()));
    let policy = NewsPolicy {
        notify: Some(NotifyPolicy::default()),
        ..NewsPolicy::default()
    };
    let core = (Core::new())
        .with_inbox(db.inbox.clone(), accounts, InboxPolicy::default())
        .with_relationships(db.relationships.clone())
        .with_news(news.clone(), policy);
    let stores = JobStores {
        news: Some(down.clone()),
        ..JobStores::default()
    };
    let core = serving(core, &db, stores);
    let served = core.accounts().unwrap();
    Server {
        core: core.with_accounts(served),
        news,
        down,
        general: made[0],
        other: made[1],
    }
}

impl Server {
    /// A login of `login`'s, announced where `shown`.
    fn login(&self, login: &str, shown: bool) -> (Uid, Events) {
        let read = self.core.accounts().unwrap().stamped(login);
        let info = AttachInfo {
            identity: read.account.identity.fingerprint,
            has_inbox: true,
            is_person: true,
            account: Some(Box::new(read)),
            ..test_attach_info(login, reads())
        };
        let (uid, rx) = self.core.attach(info).unwrap();
        if shown {
            self.core.announce(uid);
        }
        (uid, rx)
    }

    fn post(&self, uid: Uid, parent: Option<ArticleId>) -> Result<ArticleId, NewsError> {
        self.post_as(uid, parent, BodyType::Plain)
    }

    fn post_as(
        &self,
        uid: Uid,
        parent: Option<ArticleId>,
        mime: BodyType,
    ) -> Result<ArticleId, NewsError> {
        let SubScope::Category(category) = self.general else {
            unreachable!("a category")
        };
        self.core.news_post(
            uid,
            PostRequest {
                category,
                parent,
                subject: "hi".into(),
                body: "hi".into(),
                mime,
                attachments: Vec::new(),
                signed: None,
            },
        )
    }

    fn follows(&self, of: &Mailbox) -> Vec<SubScope> {
        let rows = self.news.subscriptions(of).unwrap();
        rows.iter().map(|r| r.scope).collect()
    }

    /// What of the news `uid` is refused, by name: every write under its
    /// mailbox, and every read of what is there.
    fn refused(&self, uid: Uid) -> Vec<(&'static str, NewsError)> {
        let (core, of) = (&self.core, self.general);
        let page = TimelineQuery {
            before: None,
            after: None,
            limit: 10,
        };
        [
            ("subscribe", core.news_subscribe(uid, of).err()),
            ("unsubscribe", core.news_unsubscribe(uid, of).err()),
            ("mute", core.news_mute(uid, of, true).err()),
            ("seen", core.news_seen(uid, of, 1).err()),
            ("seen timeline", core.news_seen_timeline(uid, 1, 1).err()),
            ("post", self.post(uid, None).err()),
            ("subs", core.news_subs(uid).err()),
            ("timeline", core.news_timeline(uid, page).err()),
        ]
        .into_iter()
        .filter_map(|(what, e)| Some((what, e?)))
        .collect()
    }
}

const ACTS: usize = 8;

/// A session logged in under no key and spared by the link its own proof
/// made writes under the key, and is told nothing of what it posts itself.
#[test]
fn what_a_session_writes_goes_where_its_account_stands() {
    let s = server();
    let (bare, keyed) = (Mailbox::login("bob"), Mailbox::identified("bob", K));
    let (uid, mut rx) = s.login("bob", false);
    let linked = s.core.account_link_proving("bob", &K, true, Some(uid));
    assert!(matches!(linked, Ok(LinkOutcome::Linked(_))));
    s.core.announce(uid);

    s.core.news_subscribe(uid, s.general).unwrap();
    let id = s.post(uid, None).unwrap();
    let mut now = s.follows(&keyed);
    now.sort_by_key(|s| s.key());
    let mut all = [s.general, SubScope::Thread(id)];
    all.sort_by_key(|s| s.key());
    assert_eq!((s.follows(&bare), now), (vec![], all.to_vec()));
    assert_eq!(s.core.news_subs(uid).unwrap().len(), 2);
    let author = s.news.article(id).unwrap().unwrap().author;
    assert_eq!(author.fingerprint, Some(K));
    let told = drain(&mut rx);
    assert!(told.iter().any(|e| matches!(e, Event::NewsPosted { .. })));
    assert!(!told.iter().any(|e| matches!(e, Event::NewsNotify(_))));
    s.core.news_delete(uid, id).expect("its own article");

    s.core.operator_account_delete("bob").unwrap();
    settle(&s.core);
    assert_eq!((s.follows(&bare), s.follows(&keyed)), (vec![], vec![]));
    let refused = s.refused(uid);
    assert_eq!(refused.len(), ACTS, "{refused:?}");
    assert!(refused.iter().all(|(_, e)| *e == NewsError::NoSession));
}

/// A renderer that says it was reached and waits to be let go.
struct Parked(Sender<()>, Mutex<Receiver<()>>);

impl BodyRenderer for Parked {
    fn render(&self, source: &str, _limit: usize) -> Rendered {
        self.0.send(()).unwrap();
        (self.1.lock().unwrap().recv_timeout(Duration::from_secs(5))).expect("let go");
        Rendered {
            plain: source.into(),
            refs: Vec::new(),
        }
    }
}

/// A post its account's link overtakes before it is queued is the key's:
/// its author, what it follows, and whom it is not told to.
#[test]
fn a_post_overtaken_by_a_link_is_the_keys() {
    let mut s = server();
    let ((reached, at), (go, wait)) = (channel(), channel());
    let pushed = Arc::new(Recorder::default());
    s.core.news_policy.markdown = MarkdownMode::Render;
    s.core = s
        .core
        .with_body_renderer(Arc::new(Parked(reached, Mutex::new(wait))))
        .with_notifications(pushed.clone());
    let (uid, mut rx) = s.login("bob", false);
    let (carol, mut hers) = s.login("carol", true);
    for of in [uid, carol] {
        s.core.news_subscribe(of, s.general).unwrap();
    }
    s.core.inbox_block(carol, "bob", true).unwrap();
    let id = std::thread::scope(|t| {
        let posting = t.spawn(|| s.post_as(uid, None, BodyType::Markdown));
        at.recv_timeout(Duration::from_secs(5)).expect("rendering");
        (s.core.account_link_proving("bob", &K, true, Some(uid))).unwrap();
        s.core.announce(uid);
        go.send(()).unwrap();
        posting.join().unwrap().unwrap()
    });
    settle(&s.core);

    assert_eq!(s.follows(&Mailbox::login("bob")), []);
    let follows = s.follows(&Mailbox::identified("bob", K));
    assert!(follows.contains(&SubScope::Thread(id)), "{follows:?}");
    let author = s.news.article(id).unwrap().unwrap().author;
    assert_eq!(author.fingerprint, Some(K));
    for (who, rx) in [("bob", &mut rx), ("carol", &mut hers)] {
        let told = drain(rx);
        assert!(told.iter().any(|e| matches!(e, Event::NewsPosted { .. })));
        let notified = told.iter().any(|e| matches!(e, Event::NewsNotify(_)));
        assert!(!notified, "{who} is notified");
    }
    assert_eq!(pushed.sent(), []);
}

/// A guest that came by an identity acts under that key, which no account
/// links, where the operator gave the guest an inbox and where not.
#[test]
fn an_identity_guest_posts_and_follows_as_its_key() {
    for has_inbox in [true, false] {
        let s = server();
        let read = s.core.accounts().unwrap().stamped("guest");
        let info = AttachInfo {
            identity: Some(K),
            has_inbox,
            account: Some(Box::new(read)),
            ..test_attach_info("guest", reads())
        };
        let (uid, _rx) = s.core.attach(info).unwrap();
        s.core.announce(uid);
        s.post(uid, None).unwrap();
        let followed = s.core.news_subscribe(uid, s.other);
        if !has_inbox {
            assert_eq!(followed, Err(NewsError::NoMailbox));
            continue;
        }
        followed.unwrap();
        assert!(s
            .follows(&Mailbox::identified("guest", K))
            .contains(&s.other));
        assert_eq!(s.core.news_subs(uid).unwrap().len(), 2);
    }
}

/// A read a link lands in the middle of is made again under the key.
#[test]
fn a_read_follows_a_link_made_during_it() {
    let s = server();
    let (uid, _rx) = s.login("bob", false);
    s.core.news_subscribe(uid, s.general).unwrap();
    let under = std::cell::RefCell::new(Vec::new());
    let read = s.core.news_read(uid, |store, of| {
        if under.borrow().is_empty() {
            (s.core.account_link_proving("bob", &K, true, Some(uid))).unwrap();
            settle(&s.core);
        }
        under.borrow_mut().push(of.fingerprint);
        Ok(store.subscriptions(of)?.len())
    });
    assert_eq!((read, under.take()), (Ok(1), vec![None, Some(K)]));
}

/// An act behind a claim that has failed is refused at once and made
/// neither then nor later, and nobody else's is.
#[test]
fn what_a_failed_claim_names_is_refused_until_it_lands() {
    let s = server();
    let keyed = Mailbox::identified("bob", K);
    let (uid, _rx) = s.login("bob", true);
    s.core.news_subscribe(uid, s.other).unwrap();
    s.down.1.store(true, SeqCst);
    s.core.account_link("bob", &K, true).unwrap();
    let (uid, _rx) = s.login("bob", true);
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while s.core.news_subs(uid).is_ok() {
        assert!(std::time::Instant::now() < until, "the job never failed");
    }

    let started = std::time::Instant::now();
    let refused = s.refused(uid);
    assert_eq!(refused.len(), ACTS, "{refused:?}");
    let stored = |e: &NewsError| matches!(e, NewsError::Store(_));
    assert!(refused.iter().all(|(_, e)| stored(e)), "{refused:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "made to wait");
    assert_eq!(s.core.news_unread(uid), Some(0), "a login goes on");

    let (carol, _rx) = s.login("carol", true);
    assert_eq!(s.refused(carol), []);

    s.down.1.store(false, SeqCst);
    settle(&s.core);
    assert_eq!(
        s.follows(&keyed),
        [s.other],
        "moved, and nothing refused made"
    );
    assert_eq!(s.refused(uid), []);
}

/// An account made again while the purge of the one before it is still owed
/// hears of nothing that one followed.
#[test]
fn nobody_is_notified_of_what_a_deleted_account_followed() {
    for (again, told) in [(false, 1), (true, 0)] {
        let s = server();
        let (uid, mut rx) = s.login("bob", true);
        s.core.news_subscribe(uid, s.general).unwrap();
        s.down.1.store(true, SeqCst);
        let (carol, _rx) = s.login("carol", true);
        if again {
            s.core.operator_account_delete("bob").unwrap();
            // The hold that refuses a login its purges are owed is passed by.
            let accounts = s.core.accounts().unwrap();
            accounts.put(account_parts("bob", reads(), None));
            rx = s.login("bob", true).1;
            assert_eq!(s.follows(&Mailbox::login("bob")), [s.general], "owed");
        }
        s.post(carol, None).unwrap();
        let heard = drain(&mut rx);
        let posted = |e: &&Event| matches!(e, Event::NewsPosted { .. });
        let notified = |e: &&Event| matches!(e, Event::NewsNotify(_));
        assert_eq!(heard.iter().filter(posted).count(), 1);
        assert_eq!(
            heard.iter().filter(notified).count(),
            told,
            "again: {again}"
        );
    }
}

/// A link and a delete each forget the push budget of the login they free,
/// and a delete its key's.
#[test]
fn a_link_and_a_delete_forget_the_push_budget() {
    let s = server();
    let spend = |of: &Mailbox| {
        let mut budgets = s.core.news_push.lock().unwrap();
        subs::spend(&mut budgets, subs::budget_key(of), 1);
        budgets.len()
    };
    let left = || s.core.news_push.lock().unwrap().len();
    let (bare, keyed) = (Mailbox::login("bob"), Mailbox::identified("bob", K));
    assert_eq!(spend(&bare), 1);
    s.core.account_link("bob", &K, true).unwrap();
    assert_eq!(left(), 0, "a link");
    spend(&bare);
    assert_eq!(spend(&keyed), 2);
    s.core.operator_account_delete("bob").unwrap();
    assert_eq!(left(), 0, "a delete");
}
