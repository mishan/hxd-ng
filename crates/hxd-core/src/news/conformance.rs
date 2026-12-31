//! A suite every [`NewsStore`] must pass.
//!
//! Two implementations, one set of answers: the in-memory store the
//! domain's tests run on and the SQLite one a server keeps its news in.
//! Where they could drift is in the corners — which error a doubly-wrong
//! request gets, whether a tombstone still holds its place, what a
//! reference to something deleted says — so the cases live here once.
//!
//! Public, like [`crate::inbox::conformance`], because the implementation
//! it most needs to check is in another crate. Times are whole seconds,
//! because the SQLite store keeps whole seconds, and never the wall
//! clock.

use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{
    ArticleId, ArticleSignature, Author, AutoFollow, BodyType, CompiledQuery, FeedId, FeedPoll,
    FeedPost, GuestKey, GuestKeyer, NewNode, NewPost, NewsError, NewsStore, NewsUsage, NodeId,
    NodeKind, Posted, SearchOrder, SearchQuery, SeenItem, SubScope, TextLen, ThreadQuery,
    TimelineQuery, Writer,
};
use crate::inbox::Mailbox;

/// Run every case against a freshly built store. `new_store` is called
/// once per case, so no case sees another's articles.
pub fn run(new_store: &dyn Fn() -> Box<dyn NewsStore>) {
    nodes_nest_and_list_by_name(&*new_store());
    a_name_is_unique_among_its_siblings_only(&*new_store());
    containment_is_the_legacy_wires(&*new_store());
    nodes_nest_no_deeper_than_allowed(&*new_store());
    a_guid_is_never_given_twice(&*new_store());
    a_signed_article_is_found_by_its_signer_until_it_is_deleted(&*new_store());
    an_article_round_trips_whole(&*new_store());
    a_thread_comes_back_in_preorder(&*new_store());
    a_reply_stays_in_its_parents_category_and_depth(&*new_store());
    threads_page_newest_first_in_both_directions(&*new_store());
    a_thread_pages_forward_through_its_replies(&*new_store());
    references_resolve_once_and_report_their_target_now(&*new_store());
    a_tombstone_keeps_its_place_and_loses_its_words(&*new_store());
    an_authors_articles_are_found_by_the_mailbox_rule(&*new_store());
    usage_follows_the_live_articles_whichever_way_they_go(&*new_store());
    guests_are_counted_by_the_address_they_wrote_from(&*new_store());
    a_thread_of_nothing_but_tombstones_is_not_listed(&*new_store());
    deleting_a_category_takes_its_articles_and_a_bundle_must_be_empty(&*new_store());
    pruning_takes_whole_threads_by_their_last_post(&*new_store());
    a_post_naming_an_unstaged_handle_posts_nothing(&*new_store());
    // Search: which articles a query finds. Never the order a relevance
    // search puts them in — the memory store does not rank — and never
    // snippets, which only an index can make well.
    search_follows_the_grammar(&*new_store());
    search_scopes_and_pages(&*new_store());
    search_never_finds_what_is_gone(&*new_store());
    a_long_query_finds_what_it_was_pasted_from(&*new_store());
    a_downgrade_is_what_search_reads(&*new_store());
    a_downgrade_is_indexed_whole(&*new_store());
    // Subscriptions: what unread counts, what a row may and may not be
    // made into, and the mailbox rule holding for them as for mail.
    a_subscription_starts_caught_up_and_counts_what_follows(&*new_store());
    a_subscription_needs_something_to_be_about(&*new_store());
    asking_is_explicit_and_posting_takes_nothing_back(&*new_store());
    posting_follows_its_thread_in_the_same_write(&*new_store());
    the_cap_counts_every_row(&*new_store());
    a_cursor_moves_forward_and_no_further_than_the_news(&*new_store());
    a_posts_audience_sees_muted_rows_too(&*new_store());
    an_audience_row_dates_what_it_has_not_read(&*new_store());
    the_two_kinds_of_mailbox_never_meet(&*new_store());
    linking_rotating_and_deleting_move_the_rows(&*new_store());
    a_rotated_identity_keeps_what_it_wrote(&*new_store());
    rows_go_with_what_they_follow(&*new_store());
    a_listing_is_newest_first_and_says_what_it_follows(&*new_store());
    // The timeline: every followed category's threads as one stream.
    a_timeline_merges_what_is_followed_newest_first(&*new_store());
    a_timelines_marks_are_what_its_badges_count(&*new_store());
    the_timeline_pages_without_gap_or_overlap_while_news_arrives(&*new_store());
    seeing_the_timeline_stops_short_of_what_was_not_shown(&*new_store());
    // The legacy wire: a category as one 1.5 listing, and as 1.2 news.
    a_legacy_listing_is_whole_threads_newest_first(&*new_store());
    a_legacy_listing_measures_rather_than_carries(&*new_store());
    the_flat_view_is_the_newest_articles_tombstones_and_all(&*new_store());
    // Feeds (news-feeds.md §6).
    a_feed_is_its_name_and_remembers_its_polls(&*new_store());
    a_feed_post_is_seen_in_its_own_write(&*new_store());
    pruning_a_feed_keeps_its_newest_and_their_items_seen(&*new_store());
    an_item_outlives_its_article_until_it_leaves_the_feed(&*new_store());
    pruning_spares_what_people_replied_to(&*new_store());
    an_item_is_remembered_from_its_poll_not_its_date(&*new_store());
    a_revised_item_rewrites_its_article_unless_it_was_deleted(&*new_store());
    the_operator_sees_every_feed(&*new_store());
}

/// The corpus the search cases share: two categories, three authors, and
/// words chosen so every row of the grammar tells something apart.
struct Corpus {
    general: NodeId,
    other: NodeId,
    open: ArticleId,
    sizes: ArticleId,
    reply: ArticleId,
    change: ArticleId,
}

fn corpus(s: &dyn NewsStore) -> Corpus {
    let general = category(s, "General");
    let other = category(s, "Other");
    let by = |nick: &str, login: &str| Author {
        nick: nick.into(),
        login: Some(login.into()),
        fingerprint: None,
    };
    let put = |category, parent, author, subject: &str, body: &str, at| {
        s.post(
            &NewPost {
                category,
                parent,
                author,
                subject: subject.into(),
                body: body.into(),
                mime: BodyType::Plain,
                plain: None,
                refs: Vec::new(),
                at: t(at),
                follow: None,
                attachments: Vec::new(),
                attachment_owner: None,
                guest: None,
                attachment_cutoff: t(0),
                feed: None,
                signed: None,
            },
            32,
            32,
        )
        .unwrap()
        .id
    };
    let open = put(
        general,
        None,
        by("Alice", "alice"),
        "Phase 4 is open",
        "News, finally. The legacy binding comes last.",
        100,
    );
    let sizes = put(
        general,
        None,
        by("Bob", "bob"),
        "Attachment sizes",
        "The derivative is a u16, phase one of 4.",
        200,
    );
    let reply = put(
        general,
        Some(sizes),
        by("Alice", "alice"),
        "Re: Attachment sizes",
        "Sizeable concerns about phase 4.",
        300,
    );
    let change = put(
        other,
        None,
        by("Carol", "carol"),
        "Unrelated",
        "Phase change materials.",
        400,
    );
    Corpus {
        general,
        other,
        open,
        sizes,
        reply,
        change,
    }
}

fn query(q: &str) -> SearchQuery {
    SearchQuery {
        terms: CompiledQuery::parse(q),
        categories: None,
        before: None,
        after: None,
        order: SearchOrder::Recent,
        offset: 0,
        limit: 50,
    }
}

fn found(s: &dyn NewsStore, q: &SearchQuery) -> Vec<ArticleId> {
    s.search(q)
        .unwrap_or_else(|e| panic!("searching {:?}: {e}", q.terms))
        .hits
        .iter()
        .map(|h| h.article)
        .collect()
}

fn search_follows_the_grammar(s: &dyn NewsStore) {
    let c = corpus(s);
    let find = |q: &str| found(s, &query(q));
    assert_eq!(find("phase"), [c.change, c.reply, c.sizes, c.open]);
    assert_eq!(
        find("Phase 4"),
        [c.reply, c.sizes, c.open],
        "both terms, anywhere"
    );
    assert_eq!(find("\"phase 4\""), [c.reply, c.open], "the words together");
    assert_eq!(find("phase -legacy"), [c.change, c.reply, c.sizes]);
    assert_eq!(
        find("subject:sizes"),
        [c.reply, c.sizes],
        "not the body's 'Sizeable'"
    );
    assert_eq!(find("siz*"), [c.reply, c.sizes]);
    assert_eq!(find("from:alice"), [c.reply, c.open]);
    assert_eq!(find("from:bob phase"), [c.sizes]);
    assert_eq!(
        find("alice"),
        [c.reply, c.open],
        "a bare word looks at the author too"
    );
    assert!(find("-phase").is_empty(), "exclusions alone find nothing");

    // Relevance finds the same articles; its order is the store's own.
    let mut relevant = found(
        s,
        &SearchQuery {
            order: SearchOrder::Relevance,
            ..query("phase")
        },
    );
    relevant.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(relevant, [c.change, c.reply, c.sizes, c.open]);

    // Nothing anyone can type is an error.
    for q in [
        "phase\" OR (NEAR -",
        "\"\"\"",
        "subject:\"",
        "* - :",
        "{subject}: x",
        "'; DROP TABLE news_article; --",
    ] {
        assert!(s.search(&query(q)).is_ok(), "{q:?}");
    }

    let hit = s.search(&query("sizeable")).unwrap().hits.remove(0);
    assert_eq!(hit.article, c.reply);
    assert_eq!(hit.root, c.sizes);
    assert_eq!(hit.category, c.general);
    assert_eq!(hit.subject, "Re: Attachment sizes");
    assert_eq!(hit.author_nick, "Alice");
    assert_eq!(hit.at, t(300));
}

fn search_scopes_and_pages(s: &dyn NewsStore) {
    let c = corpus(s);
    let scoped = |categories: Vec<NodeId>| {
        found(
            s,
            &SearchQuery {
                categories: Some(categories),
                ..query("phase")
            },
        )
    };
    assert_eq!(scoped(vec![c.other]), [c.change]);
    assert_eq!(scoped(vec![c.general, c.other]).len(), 4);
    assert!(scoped(vec![]).is_empty(), "no categories is nowhere");

    let dated = |before: Option<u64>, after: Option<u64>| {
        found(
            s,
            &SearchQuery {
                before: before.map(t),
                after: after.map(t),
                ..query("phase")
            },
        )
    };
    assert_eq!(dated(Some(250), None), [c.sizes, c.open]);
    assert_eq!(dated(None, Some(250)), [c.change, c.reply]);
    assert_eq!(dated(Some(350), Some(150)), [c.reply, c.sizes]);

    let page = |offset, limit| {
        s.search(&SearchQuery {
            offset,
            limit,
            ..query("phase")
        })
        .unwrap()
    };
    let first = page(0, 2);
    assert_eq!(
        first.hits.iter().map(|h| h.article).collect::<Vec<_>>(),
        [c.change, c.reply]
    );
    assert_eq!(first.total, 4, "the total is every match, not the page");
    let second = page(2, 2);
    assert_eq!(
        second.hits.iter().map(|h| h.article).collect::<Vec<_>>(),
        [c.sizes, c.open]
    );
    let beyond = page(10, 2);
    assert!(beyond.hits.is_empty());
    assert_eq!(beyond.total, 4);
    let counted = page(0, 0);
    assert!(counted.hits.is_empty(), "a limit of 0 is the count alone");
    assert_eq!(counted.total, 4);
}

fn search_never_finds_what_is_gone(s: &dyn NewsStore) {
    let c = corpus(s);
    s.tombstone(c.open, "moderator", t(500)).unwrap();
    assert!(
        found(s, &query("legacy")).is_empty(),
        "a tombstone is not found"
    );
    assert_eq!(found(s, &query("phase")), [c.change, c.reply, c.sizes]);

    s.delete_node(c.other).unwrap();
    assert!(
        found(s, &query("materials")).is_empty(),
        "nor a deleted category's"
    );

    s.prune(Duration::from_secs(1000), t(1250)).unwrap();
    assert_eq!(
        found(s, &query("phase")),
        [c.reply, c.sizes],
        "a thread with a post inside the window stays findable"
    );
    s.prune(Duration::from_secs(10), t(1250)).unwrap();
    assert!(
        found(s, &query("phase")).is_empty(),
        "nor a pruned thread's"
    );

    // A rebuild holds what the live index held: nothing is left, and
    // nothing comes back.
    assert_eq!(s.reindex().unwrap(), 0);
    let fresh = post(s, c.general, None, "phase anew", 2000);
    assert_eq!(s.reindex().unwrap(), 1);
    assert_eq!(found(s, &query("phase")), [fresh]);
}

fn a_long_query_finds_what_it_was_pasted_from(s: &dyn NewsStore) {
    // Longer than a term may be, so the grammar cuts it, inside a word
    // that then has to match as the prefix it now is.
    let cat = category(s, "General");
    let said = "the legacy binding comes last and then everything else follows it";
    let id = post(s, cat, None, &format!("{said}, eventually"), 100);
    assert_eq!(found(s, &query(&format!("\"{said}\""))), [id]);
}

fn bob_writing() -> Author {
    Author {
        nick: "Bob".into(),
        login: Some("bob".into()),
        fingerprint: None,
    }
}

/// Bob's mailbox: keyed by login, as an account with no identity is.
fn bob() -> Mailbox {
    Mailbox::login("bob")
}

/// Alice's: keyed by the fingerprint `alice()` writes with.
fn alice_mailbox() -> Mailbox {
    Mailbox::identified("alice", [7u8; 32])
}

fn post_by(
    s: &dyn NewsStore,
    author: Author,
    category: NodeId,
    parent: Option<ArticleId>,
    body: &str,
    at: u64,
) -> ArticleId {
    let mut p = new_post(category, parent, body, at);
    p.author = author;
    s.post(&p, 32, 32)
        .unwrap_or_else(|e| panic!("posting {body}: {e:?}"))
        .id
}

/// A post by bob that follows its thread, as posting does when
/// `auto_subscribe` says so.
fn bob_posting(
    category: NodeId,
    parent: Option<ArticleId>,
    body: &str,
    at: u64,
    max_subs: usize,
) -> NewPost {
    NewPost {
        author: bob_writing(),
        follow: Some(AutoFollow {
            owner: bob(),
            max_subs,
        }),
        ..new_post(category, parent, body, at)
    }
}

fn unread_of(s: &dyn NewsStore, owner: &Mailbox, scope: SubScope) -> usize {
    s.subscriptions(owner)
        .unwrap()
        .into_iter()
        .find(|sub| sub.scope == scope)
        .unwrap_or_else(|| panic!("{} follows nothing at {scope:?}", owner.login))
        .unread
}

fn a_subscription_starts_caught_up_and_counts_what_follows(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    post(s, cat, Some(root), "early reply", 101);
    let thread = SubScope::Thread(root);
    assert_eq!(
        s.subscribe(&bob(), thread, 10, t(102)).unwrap(),
        0,
        "a new row starts caught up, or the catch-up rule never rings it"
    );
    let reply = post(s, cat, Some(root), "a reply", 103);
    post_by(s, bob_writing(), cat, Some(root), "bob's own", 104);
    assert_eq!(
        unread_of(s, &bob(), thread),
        1,
        "what bob wrote is not news to bob"
    );
    s.tombstone(reply, "mod", t(105)).unwrap();
    assert_eq!(unread_of(s, &bob(), thread), 0, "nor is a tombstone");

    // A category counts new threads, not replies.
    let whole = SubScope::Category(cat);
    assert_eq!(s.subscribe(&bob(), whole, 10, t(106)).unwrap(), 0);
    post(s, cat, Some(root), "another reply", 107);
    assert_eq!(unread_of(s, &bob(), whole), 0);
    post(s, cat, None, "a new thread", 108);
    assert_eq!(unread_of(s, &bob(), whole), 1);
    assert_eq!(
        s.unread_total(&bob()).unwrap(),
        2,
        "the thread's one and the category's one"
    );
}

fn a_subscription_needs_something_to_be_about(s: &dyn NewsStore) {
    let bundle = node(s, None, NodeKind::Bundle, "Projects");
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let reply = post(s, cat, Some(root), "reply", 101);
    let refused = |scope| s.subscribe(&bob(), scope, 10, t(102));
    assert_eq!(
        refused(SubScope::Thread(reply)),
        Err(NewsError::NoSuchArticle),
        "a reply is not a thread"
    );
    assert_eq!(
        refused(SubScope::Thread(9999)),
        Err(NewsError::NoSuchArticle)
    );
    assert_eq!(
        refused(SubScope::Category(bundle)),
        Err(NewsError::NotACategory)
    );
    assert_eq!(
        refused(SubScope::Category(9999)),
        Err(NewsError::NoSuchNode)
    );
    assert_eq!(
        s.mute(&bob(), SubScope::Category(bundle), true, 10, t(102)),
        Err(NewsError::NotACategory)
    );
    assert!(s.subscriptions(&bob()).unwrap().is_empty());
}

fn asking_is_explicit_and_posting_takes_nothing_back(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    let row = |scope| {
        s.subscriptions(&bob())
            .unwrap()
            .into_iter()
            .find(|sub| sub.scope == scope)
    };

    s.post(&bob_posting(cat, Some(root), "an answer", 101, 10), 32, 32)
        .unwrap();
    let r = row(thread).unwrap();
    assert!(r.auto && !r.muted);
    s.subscribe(&bob(), thread, 10, t(102)).unwrap();
    assert!(!row(thread).unwrap().auto, "asking makes it explicit");
    s.mute(&bob(), thread, true, 10, t(103)).unwrap();
    s.post(&bob_posting(cat, Some(root), "again", 104, 10), 32, 32)
        .unwrap();
    assert!(
        row(thread).unwrap().muted,
        "posting again does not take back a mute"
    );
    s.subscribe(&bob(), thread, 10, t(105)).unwrap();
    assert!(
        !row(thread).unwrap().muted,
        "asking to follow is asking to hear about it"
    );

    // Muting what nobody followed makes a row an automatic subscribe
    // cannot touch: how a thread says "never".
    let other_id = post(s, cat, None, "other", 106);
    let other = SubScope::Thread(other_id);
    s.mute(&bob(), other, true, 10, t(107)).unwrap();
    s.post(&bob_posting(cat, Some(other_id), "never", 108, 10), 32, 32)
        .unwrap();
    let r = row(other).unwrap();
    assert!(r.muted && !r.auto);

    let third = SubScope::Thread(post(s, cat, None, "third", 109));
    s.mute(&bob(), third, false, 10, t(110)).unwrap();
    assert!(
        row(third).is_none(),
        "unmuting what is not followed is nothing"
    );

    assert!(s.unsubscribe(&bob(), thread).unwrap());
    assert!(!s.unsubscribe(&bob(), thread).unwrap());
    assert!(row(thread).is_none());
}

fn posting_follows_its_thread_in_the_same_write(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    let rows = |s: &dyn NewsStore| {
        s.subscriptions(&bob())
            .unwrap()
            .into_iter()
            .map(|r| (r.scope, r.auto, r.last_seen))
            .collect::<Vec<_>>()
    };

    // There when the post returns: on the thread rather than the reply,
    // automatic, and at the reply itself. Made later, a reply landing
    // in between would be counted against a row nobody told about it.
    let mine = s
        .post(&bob_posting(cat, Some(root), "an answer", 101, 10), 32, 32)
        .unwrap()
        .id;
    assert_eq!(rows(s), [(thread, true, mine)]);
    assert_eq!(unread_of(s, &bob(), thread), 0);

    // So the next reply is the first thing bob has not seen, and nothing
    // before it is unread: the catch-up rule rings it.
    let next = post(s, cat, Some(root), "a later answer", 102);
    let audience = s.subscribers(root, None, next).unwrap();
    let row = audience
        .iter()
        .find(|r| r.owner == bob())
        .expect("bob follows the thread he answered");
    assert_eq!((row.unread, row.earlier), (1, 0));

    // Posting again moves nothing: a row that exists keeps its cursor.
    s.post(&bob_posting(cat, Some(root), "again", 103, 10), 32, 32)
        .unwrap();
    assert_eq!(rows(s), [(thread, true, mine)]);
    assert_eq!(unread_of(s, &bob(), thread), 1);

    // A post the store refuses follows nothing, and at the cap the
    // article still posts, with no row.
    let other = category(s, "Other");
    assert_eq!(
        s.post(
            &bob_posting(other, Some(root), "misplaced", 104, 10),
            32,
            32
        ),
        Err(NewsError::WrongCategory)
    );
    let capped = s
        .post(&bob_posting(other, None, "at the cap", 105, 1), 32, 32)
        .expect("the subscription is a courtesy, never a reason to refuse");
    assert!(s.article(capped.id).unwrap().is_some());
    assert_eq!(rows(s), [(thread, true, mine)]);
}

/// The two columns the stale floor reads (§10.7): when the oldest and
/// the newest of the articles a subscriber has not read were posted. A
/// row that is caught up dates nothing, because the rule rings it
/// anyway.
fn an_audience_row_dates_what_it_has_not_read(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    s.subscribe(&bob(), thread, 10, t(101)).unwrap();
    let of = |article| {
        s.subscribers(root, None, article)
            .unwrap()
            .into_iter()
            .find(|r| r.owner == bob())
            .expect("bob follows the thread")
    };

    // Caught up: nothing older than the post is unread, and there is
    // nothing to date.
    let first = post(s, cat, Some(root), "one", 200);
    let row = of(first);
    assert_eq!(
        (row.earlier, row.earlier_oldest, row.earlier_newest),
        (0, None, None)
    );

    // Three unread now, spanning from the first of them to the last.
    post(s, cat, Some(root), "two", 300);
    let latest = post(s, cat, Some(root), "three", 400);
    let row = of(latest);
    assert_eq!(row.earlier, 2, "the two before this one");
    assert_eq!(
        (row.earlier_oldest, row.earlier_newest),
        (Some(t(200)), Some(t(300))),
        "the span of what is unread and older than the post"
    );

    // What bob wrote is not news to bob, and dates nothing; nor does a
    // tombstone.
    s.seen(&bob(), thread, latest).unwrap();
    post_by(s, bob_writing(), cat, Some(root), "bob's own", 500);
    let gone = post(s, cat, Some(root), "deleted", 600);
    s.tombstone(gone, "mod", t(601)).unwrap();
    let last = post(s, cat, Some(root), "and one more", 700);
    let row = of(last);
    assert_eq!(
        (row.earlier, row.earlier_oldest, row.earlier_newest),
        (0, None, None),
        "neither his own post nor a tombstone is something he has not read"
    );
}

fn the_cap_counts_every_row(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let [a, b, c] = ["a", "b", "c"].map(|body| SubScope::Thread(post(s, cat, None, body, 100)));
    s.subscribe(&bob(), a, 2, t(101)).unwrap();
    s.mute(&bob(), b, true, 2, t(102)).unwrap();
    assert_eq!(
        s.subscribe(&bob(), c, 2, t(103)),
        Err(NewsError::TooManySubs),
        "a muted row is a row"
    );
    assert_eq!(
        s.mute(&bob(), c, true, 2, t(103)),
        Err(NewsError::TooManySubs)
    );
    assert_eq!(
        s.subscribe(&bob(), a, 2, t(104)),
        Ok(0),
        "what is already held is not a new row"
    );
    assert_eq!(
        s.subscribe(&alice_mailbox(), c, 2, t(105)),
        Ok(0),
        "the cap is per mailbox"
    );
}

fn a_cursor_moves_forward_and_no_further_than_the_news(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    s.subscribe(&bob(), thread, 10, t(101)).unwrap();
    let first = post(s, cat, Some(root), "one", 102);
    let second = post(s, cat, Some(root), "two", 103);
    assert_eq!(s.seen(&bob(), thread, first).unwrap(), Some(1));
    assert_eq!(
        s.seen(&bob(), thread, root).unwrap(),
        Some(1),
        "never backwards"
    );
    assert_eq!(s.seen(&bob(), thread, ArticleId::MAX).unwrap(), Some(0));
    assert_eq!(s.subscriptions(&bob()).unwrap()[0].last_seen, second);
    post(s, cat, Some(root), "three", 104);
    assert_eq!(
        unread_of(s, &bob(), thread),
        1,
        "an id from the future marked nothing that came later"
    );
    assert_eq!(
        s.seen(&Mailbox::login("carol"), thread, second).unwrap(),
        None
    );
}

fn a_posts_audience_sees_muted_rows_too(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    let carol = Mailbox::login("carol");
    s.subscribe(&bob(), thread, 10, t(101)).unwrap();
    s.mute(&carol, thread, true, 10, t(102)).unwrap();
    s.subscribe(&Mailbox::login("dave"), SubScope::Category(cat), 10, t(103))
        .unwrap();
    let reply = post(s, cat, Some(root), "a reply", 104);

    let mut rows = s.subscribers(root, None, reply).unwrap();
    rows.sort_by(|a, b| a.owner.login.cmp(&b.owner.login));
    assert_eq!(
        rows.iter()
            .map(|r| (r.owner.login.as_str(), r.muted, r.unread, r.earlier))
            .collect::<Vec<_>>(),
        [("bob", false, 1, 0), ("carol", true, 1, 0)]
    );
    // Two replies landing together: asked about the later one, bob has one
    // unread from before it, so only the earlier one rings.
    let second = post(s, cat, Some(root), "another reply", 105);
    let rows = s.subscribers(root, None, second).unwrap();
    let bob_row = rows.iter().find(|r| r.owner.login == "bob").unwrap();
    assert_eq!((bob_row.unread, bob_row.earlier), (2, 1));
    let rows = s.subscribers(root, None, reply).unwrap();
    let bob_row = rows.iter().find(|r| r.owner.login == "bob").unwrap();
    assert_eq!(
        (bob_row.unread, bob_row.earlier),
        (2, 0),
        "and asked about the earlier one, nothing came before it"
    );
    let rows = s.subscribers(root, Some(cat), reply).unwrap();
    let dave = rows.iter().find(|r| r.owner.login == "dave").unwrap();
    assert_eq!(
        (dave.scope, dave.unread),
        (SubScope::Category(cat), 0),
        "a reply is no new thread"
    );
    assert_eq!(
        s.unread_total(&carol).unwrap(),
        0,
        "a muted row badges nothing"
    );
}

fn the_two_kinds_of_mailbox_never_meet(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    let thread = SubScope::Thread(root);
    let by_login = Mailbox::login("alice");
    s.subscribe(&by_login, thread, 10, t(101)).unwrap();
    assert!(
        s.subscriptions(&alice_mailbox()).unwrap().is_empty(),
        "an identity never picks up a login's rows"
    );
    s.subscribe(&alice_mailbox(), thread, 10, t(102)).unwrap();
    assert_eq!(s.subscriptions(&by_login).unwrap().len(), 1);
    assert_eq!(
        s.subscriptions(&Mailbox::identified("alicia", [7u8; 32]))
            .unwrap()
            .len(),
        1,
        "an identity is itself under any login"
    );
    // `alice()` writes with the fingerprint, so the article is the
    // identity's own and only the login-keyed mailbox counts it.
    post(s, cat, Some(root), "alice again", 103);
    assert_eq!(unread_of(s, &alice_mailbox(), thread), 0);
    assert_eq!(unread_of(s, &by_login, thread), 1);
}

fn linking_rotating_and_deleting_move_the_rows(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let a = SubScope::Thread(post(s, cat, None, "a", 100));
    let b = SubScope::Thread(post(s, cat, None, "b", 101));
    let (first, second) = ([1u8; 32], [2u8; 32]);
    let by_login = Mailbox::login("carol");
    let linked = Mailbox::identified("carol", first);
    s.subscribe(&by_login, a, 10, t(102)).unwrap();
    s.subscribe(&by_login, b, 10, t(103)).unwrap();
    // The identity already follows b, muted, which tells its row apart.
    s.mute(&linked, b, true, 10, t(104)).unwrap();

    assert_eq!(s.subs_claim("carol", &first).unwrap(), 2);
    assert!(s.subscriptions(&by_login).unwrap().is_empty());
    let rows = s.subscriptions(&linked).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().find(|r| r.scope == b).unwrap().muted,
        "where both followed one scope, the identity's row stands"
    );

    assert_eq!(s.subs_rotate(&first, &second).unwrap(), 2);
    assert!(s.subscriptions(&linked).unwrap().is_empty());
    let rotated = Mailbox::identified("carol", second);
    assert_eq!(s.subscriptions(&rotated).unwrap().len(), 2);

    assert_eq!(s.subs_purge(std::slice::from_ref(&rotated)).unwrap(), 2);
    assert!(s.subscriptions(&rotated).unwrap().is_empty());
}

fn a_rotated_identity_keeps_what_it_wrote(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let mine = post(s, cat, None, "mine", 100);
    let bob = Author {
        nick: "Bob".into(),
        login: Some("bob".into()),
        fingerprint: Some([9u8; 32]),
    };
    let theirs = post_by(s, bob, cat, None, "theirs", 101);
    s.authors_rotate(&[7u8; 32], &[8u8; 32]).unwrap();
    let by = |id| s.article(id).unwrap().unwrap().author.fingerprint;
    assert_eq!(by(mine), Some([8u8; 32]));
    assert_eq!(by(theirs), Some([9u8; 32]));
}

fn rows_go_with_what_they_follow(s: &dyn NewsStore) {
    let general = category(s, "General");
    let other = category(s, "Other");
    let old = post(s, general, None, "old", 100);
    let recent = post(s, other, None, "recent", 10_000);
    for scope in [
        SubScope::Thread(old),
        SubScope::Category(general),
        SubScope::Thread(recent),
        SubScope::Category(other),
    ] {
        s.subscribe(&bob(), scope, 10, t(10_001)).unwrap();
    }
    s.delete_node(general).unwrap();
    let scopes = |s: &dyn NewsStore| {
        let mut v: Vec<SubScope> = s
            .subscriptions(&bob())
            .unwrap()
            .into_iter()
            .map(|sub| sub.scope)
            .collect();
        v.sort_by_key(|scope| scope.key());
        v
    };
    assert_eq!(
        scopes(s),
        [SubScope::Category(other), SubScope::Thread(recent)]
    );
    s.prune(Duration::from_secs(10), t(20_000)).unwrap();
    assert_eq!(scopes(s), [SubScope::Category(other)]);
    assert_eq!(
        s.subscribe(&bob(), SubScope::Thread(recent), 2, t(20_001)),
        Err(NewsError::NoSuchArticle),
        "and the rows that went count against nothing"
    );
}

fn a_listing_is_newest_first_and_says_what_it_follows(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "question", 100);
    s.subscribe(&bob(), SubScope::Thread(root), 10, t(101))
        .unwrap();
    s.subscribe(&bob(), SubScope::Category(cat), 10, t(102))
        .unwrap();
    let rows = s.subscriptions(&bob()).unwrap();
    assert_eq!(
        rows.iter()
            .map(|r| (r.scope, r.category, r.label.as_str(), r.at))
            .collect::<Vec<_>>(),
        [
            (SubScope::Category(cat), cat, "General", t(102)),
            (SubScope::Thread(root), cat, "about question", t(101)),
        ]
    );
    s.tombstone(root, "mod", t(103)).unwrap();
    assert_eq!(
        s.subscriptions(&bob()).unwrap()[1].label,
        "",
        "a tombstone keeps its place and loses its words"
    );
}

fn timeline_query(
    before: Option<ArticleId>,
    after: Option<ArticleId>,
    limit: usize,
) -> TimelineQuery {
    TimelineQuery {
        before,
        after,
        limit,
    }
}

/// The starters on a page of `owner`'s timeline, and whether there is more.
fn timeline(
    s: &dyn NewsStore,
    owner: &Mailbox,
    before: Option<ArticleId>,
    after: Option<ArticleId>,
    limit: usize,
) -> (Vec<ArticleId>, bool) {
    let page = s
        .timeline(owner, &timeline_query(before, after, limit))
        .unwrap();
    let ids = page.threads.iter().map(|i| i.head.article.id).collect();
    (ids, page.has_more)
}

fn a_timeline_merges_what_is_followed_newest_first(s: &dyn NewsStore) {
    let a = category(s, "A");
    let b = category(s, "B");
    let muted = category(s, "Muted");
    let other = category(s, "Other");
    let releases = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    for c in [a, b, muted, releases] {
        s.subscribe(&bob(), SubScope::Category(c), 10, t(1))
            .unwrap();
    }
    s.mute(&bob(), SubScope::Category(muted), true, 10, t(1))
        .unwrap();
    s.subscribe(
        &Mailbox::login("carol"),
        SubScope::Category(other),
        10,
        t(1),
    )
    .unwrap();

    let a1 = post(s, a, None, "a1", 2);
    let b1 = post(s, b, None, "b1", 3);
    post(s, muted, None, "muted", 4);
    let followed_thread = post(s, other, None, "a thread bob follows", 5);
    s.subscribe(&bob(), SubScope::Thread(followed_thread), 10, t(5))
        .unwrap();
    let f1 = feed_post(s, releases, feed, 1, 6);
    let a2 = post(s, a, None, "a2", 7);
    post(s, a, Some(a1), "a reply is no new thread", 8);
    let b2 = post(s, b, None, "b2", 9);

    assert_eq!(
        timeline(s, &bob(), None, None, 10),
        (vec![b2, a2, f1, b1, a1], false),
        "followed categories alone, muted ones, threads and someone else's follows left out"
    );
    assert_eq!(timeline(s, &bob(), None, None, 2), (vec![b2, a2], true));
    assert_eq!(timeline(s, &bob(), Some(a2), None, 2), (vec![f1, b1], true));
    assert_eq!(timeline(s, &bob(), Some(b1), None, 2), (vec![a1], false));
    assert_eq!(
        timeline(s, &bob(), None, Some(a1), 2),
        (vec![f1, b1], true),
        "the threads nearest the cursor, newest first"
    );
    assert_eq!(
        timeline(s, &bob(), None, Some(f1), 5),
        (vec![b2, a2], false)
    );
    assert_eq!(
        timeline(s, &Mailbox::login("dave"), None, None, 10),
        (vec![], false)
    );

    let a1_page = s
        .timeline(&bob(), &timeline_query(Some(b1), None, 1))
        .unwrap();
    assert_eq!(a1_page.threads[0].head.replies, 1);
    assert_eq!(
        s.timeline(&bob(), &timeline_query(None, None, 0)),
        Err(NewsError::BadRequest("A page needs a limit of at least 1."))
    );
}

fn a_timelines_marks_are_what_its_badges_count(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let other = category(s, "Other");
    let fp = [3u8; 32];
    let by_login = Mailbox::login("carol");
    for c in [cat, other] {
        s.subscribe(&by_login, SubScope::Category(c), 10, t(1))
            .unwrap();
    }
    let carol = |fingerprint| Author {
        nick: "Carol".into(),
        login: Some("carol".into()),
        fingerprint,
    };
    let before_the_link = post_by(s, carol(None), cat, None, "before the link", 2);
    let theirs = post(s, cat, None, "theirs", 3);
    let deleted = post(s, other, None, "deleted", 4);
    post(s, other, Some(deleted), "a live reply keeps it listed", 5);
    s.tombstone(deleted, "m", t(6)).unwrap();
    let dead = post(s, other, None, "dead", 7);
    s.tombstone(dead, "m", t(8)).unwrap();
    s.subs_claim("carol", &fp).unwrap();
    let linked = Mailbox::identified("carol", fp);
    let own = post_by(s, carol(Some(fp)), cat, None, "after the link", 9);

    assert_eq!(timeline(s, &by_login, None, None, 10), (vec![], false));
    let page = s
        .timeline(&linked, &timeline_query(None, None, 10))
        .unwrap();
    let marks: Vec<(ArticleId, bool)> = page
        .threads
        .iter()
        .map(|i| (i.head.article.id, i.unread))
        .collect();
    assert_eq!(
        marks,
        [
            (own, false),
            (deleted, false),
            (theirs, true),
            // A link does not re-stamp authorship (§10.2), so the badge
            // counts it too.
            (before_the_link, true),
        ]
    );
    let badges: usize = s
        .subscriptions(&linked)
        .unwrap()
        .iter()
        .map(|r| r.unread)
        .sum();
    assert_eq!(marks.iter().filter(|(_, unread)| *unread).count(), badges);
}

fn the_timeline_pages_without_gap_or_overlap_while_news_arrives(s: &dyn NewsStore) {
    let cats: Vec<NodeId> = (0..4).map(|n| category(s, &format!("c{n}"))).collect();
    let followed = [cats[0], cats[1], cats[3]];
    for c in followed {
        s.subscribe(&bob(), SubScope::Category(c), 10, t(1))
            .unwrap();
    }
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut roll = move |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    // Every starter made, with its category, and whether a live article
    // keeps its thread listed.
    let mut starters: Vec<(ArticleId, NodeId, bool)> = Vec::new();
    let mut at = 1;
    let mut post_some =
        |s: &dyn NewsStore, count: usize, starters: &mut Vec<(ArticleId, NodeId, bool)>| {
            for _ in 0..count {
                at += 1;
                let c = cats[roll(4) as usize];
                let live: Vec<ArticleId> = starters
                    .iter()
                    .filter(|(_, sc, listed)| *sc == c && *listed)
                    .map(|(id, ..)| *id)
                    .collect();
                match roll(5) {
                    0 if !live.is_empty() => {
                        let parent = live[roll(live.len() as u64) as usize];
                        post(s, c, Some(parent), "reply", at);
                    }
                    1 => {
                        let id = post(s, c, None, "gone", at);
                        s.tombstone(id, "m", t(at)).unwrap();
                        starters.push((id, c, false));
                    }
                    _ => starters.push((post(s, c, None, "starter", at), c, true)),
                }
            }
        };
    let oracle = |starters: &[(ArticleId, NodeId, bool)], top: ArticleId| -> Vec<ArticleId> {
        let mut ids: Vec<ArticleId> = starters
            .iter()
            .filter(|(id, c, listed)| *listed && *id <= top && followed.contains(c))
            .map(|(id, ..)| *id)
            .collect();
        ids.sort_by_key(|id| std::cmp::Reverse(*id));
        ids
    };

    post_some(s, 60, &mut starters);
    let (mut walked, mut more) = timeline(s, &bob(), None, None, 7);
    let top = walked[0];
    while more {
        post_some(s, 5, &mut starters);
        let (page, has_more) = timeline(s, &bob(), walked.last().copied(), None, 7);
        walked.extend(page);
        more = has_more;
    }
    assert_eq!(
        walked,
        oracle(&starters, top),
        "older pages, while newer news lands"
    );

    let mut upward = Vec::new();
    let mut after = Some(0);
    loop {
        let (page, has_more) = timeline(s, &bob(), None, after, 7);
        after = page.first().copied().or(after);
        upward.splice(0..0, page);
        if !has_more {
            break;
        }
        post_some(s, 5, &mut starters);
    }
    assert_eq!(
        upward,
        oracle(&starters, ArticleId::MAX),
        "newer pages reach what landed meanwhile"
    );
}

fn seeing_the_timeline_stops_short_of_what_was_not_shown(s: &dyn NewsStore) {
    let busy = category(s, "Busy");
    let quiet = category(s, "Quiet");
    let muted = category(s, "Muted");
    let threads = category(s, "Threads");
    for c in [busy, quiet, muted] {
        s.subscribe(&bob(), SubScope::Category(c), 10, t(1))
            .unwrap();
    }
    s.mute(&bob(), SubScope::Category(muted), true, 10, t(1))
        .unwrap();
    let followed = post(s, threads, None, "followed", 2);
    s.subscribe(&bob(), SubScope::Thread(followed), 10, t(2))
        .unwrap();
    let own = post_by(s, bob_writing(), quiet, None, "bob's own", 3);
    let gone = post(s, quiet, None, "gone", 4);
    s.tombstone(gone, "m", t(4)).unwrap();
    let q: Vec<ArticleId> = (0..3)
        .map(|n| post(s, quiet, None, &format!("quiet {n}"), 5 + n))
        .collect();
    post(s, muted, None, "muted", 8);
    post(s, threads, Some(followed), "a reply", 9);
    let b: Vec<ArticleId> = (0..5)
        .map(|n| post(s, busy, None, &format!("busy {n}"), 10 + n))
        .collect();
    let cursor = |scope| {
        s.subscriptions(&bob())
            .unwrap()
            .into_iter()
            .find(|r| r.scope == scope)
            .unwrap()
            .last_seen
    };
    let untouched = [SubScope::Category(muted), SubScope::Thread(followed)].map(&cursor);
    // Busy's unread, then quiet's.
    let unread = || {
        (
            unread_of(s, &bob(), SubScope::Category(busy)),
            unread_of(s, &bob(), SubScope::Category(quiet)),
        )
    };

    let (page, _) = timeline(s, &bob(), None, None, 5);
    assert_eq!(page, [b[4], b[3], b[2], b[1], b[0]]);
    assert_eq!(
        s.seen_timeline(&bob(), b[0], b[3]).unwrap(),
        4,
        "a busy category filling the page does not mark the quiet one's threads seen"
    );
    assert_eq!(unread(), (1, 3), "nor anything newer than was shown");
    assert_eq!(
        cursor(SubScope::Category(quiet)),
        q[0] - 1,
        "stopped by the oldest unshown thread it counts, not by a tombstone or the reader's own"
    );
    let marks: Vec<(ArticleId, bool)> = s
        .timeline(&bob(), &timeline_query(None, None, 10))
        .unwrap()
        .threads
        .iter()
        .map(|i| (i.head.article.id, i.unread))
        .collect();
    assert_eq!(
        marks,
        [
            (b[4], true),
            (b[3], false),
            (b[2], false),
            (b[1], false),
            (b[0], false),
            (q[2], true),
            (q[1], true),
            (q[0], true),
            (own, false),
        ]
    );
    s.seen_timeline(&bob(), b[0], b[0]).unwrap();
    assert_eq!(unread(), (1, 3), "a cursor never moves back");

    assert_eq!(s.seen_timeline(&bob(), 0, b[4]).unwrap(), 0);
    assert_eq!(
        [SubScope::Category(muted), SubScope::Thread(followed)].map(&cursor),
        untouched,
        "a muted category and a thread are not the timeline's to mark"
    );

    let b5 = post(s, busy, None, "busy 5", 20);
    post(s, quiet, None, "quiet 3", 21);
    for n in 6..9 {
        post(s, busy, None, &format!("busy {n}"), 16 + n);
    }
    let (page, _) = timeline(s, &bob(), None, None, 5);
    assert_eq!(*page.last().unwrap(), b5);
    s.seen_timeline(&bob(), b5, page[0]).unwrap();
    assert_eq!(
        unread(),
        (0, 0),
        "what was seen before does not stop a cursor"
    );

    assert_eq!(s.seen_timeline(&bob(), 0, ArticleId::MAX).unwrap(), 0);
    post(s, quiet, None, "later", 30);
    assert_eq!(
        unread_of(s, &bob(), SubScope::Category(quiet)),
        1,
        "a cursor goes no further than the news"
    );
    assert_eq!(
        s.seen_timeline(&Mailbox::login("dave"), 0, ArticleId::MAX)
            .unwrap(),
        0
    );
}

fn t(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn alice() -> Author {
    Author {
        nick: "Alice".into(),
        login: Some("alice".into()),
        fingerprint: Some([7u8; 32]),
    }
}

/// A guid of its own for each name under each parent, as a store keeps
/// them: the parent's id, then the name's first bytes.
fn guid_of(parent: Option<NodeId>, name: &str) -> [u8; 16] {
    let mut guid = [0; 16];
    guid[..8].copy_from_slice(&parent.unwrap_or(u64::MAX).to_be_bytes());
    let name = &name.as_bytes()[..name.len().min(8)];
    guid[8..8 + name.len()].copy_from_slice(name);
    guid
}

fn node(s: &dyn NewsStore, parent: Option<NodeId>, kind: NodeKind, name: &str) -> NodeId {
    s.create_node(
        &NewNode {
            parent,
            kind,
            name: name.into(),
            guid: guid_of(parent, name),
            at: t(50),
        },
        16,
    )
    .unwrap_or_else(|e| panic!("creating {name}: {e:?}"))
    .id
}

fn category(s: &dyn NewsStore, name: &str) -> NodeId {
    node(s, None, NodeKind::Category, name)
}

fn new_post(category: NodeId, parent: Option<ArticleId>, body: &str, at: u64) -> NewPost {
    NewPost {
        category,
        parent,
        author: alice(),
        subject: format!("about {body}"),
        body: body.into(),
        mime: BodyType::Plain,
        plain: None,
        refs: Vec::new(),
        at: t(at),
        follow: None,
        attachments: Vec::new(),
        attachment_owner: None,
        guest: None,
        attachment_cutoff: t(0),
        feed: None,
        signed: None,
    }
}

fn a_downgrade_is_what_search_reads(s: &dyn NewsStore) {
    let cat = category(s, "General");
    // A subject of its own: `new_post` makes one from the body, and the
    // subject is searched too.
    let marked = NewPost {
        subject: "Findings".into(),
        mime: BodyType::Markdown,
        plain: Some("the words a reader sees".into()),
        ..new_post(
            cat,
            None,
            "**asterisks** and [a link](https://hl.example/path)",
            100,
        )
    };
    let id = s.post(&marked, 32, 32).unwrap().id;
    let stored = s.article(id).unwrap().unwrap();
    assert_eq!(
        stored.body, "**asterisks** and [a link](https://hl.example/path)",
        "the source is what is stored and served"
    );
    assert_eq!(
        stored.plain.as_deref(),
        Some("the words a reader sees"),
        "and the downgrade beside it, for the wire that reads text"
    );
    assert_eq!(found(s, &query("reader")), [id], "the downgrade is indexed");
    assert!(
        found(s, &query("asterisks")).is_empty(),
        "and the source is not, where there is a downgrade"
    );
    s.tombstone(id, "mod", t(101)).unwrap();
    assert!(
        found(s, &query("reader")).is_empty(),
        "a tombstone takes it too"
    );
}

/// A downgrade may be longer than any body (§5.4): the store keeps and
/// indexes all of it, and a word far past `max_body` is found.
fn a_downgrade_is_indexed_whole(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let long = NewPost {
        mime: BodyType::Markdown,
        plain: Some(format!("{}farthest", "filler ".repeat(30_000))),
        ..new_post(cat, None, "[r] [r] [r]\n\n[r]: https://hl.example/", 100)
    };
    assert!(long.plain.as_ref().unwrap().len() > 3 * 65_535);
    let id = s.post(&long, 32, 32).unwrap().id;
    assert_eq!(found(s, &query("farthest")), [id]);
}

fn post(
    s: &dyn NewsStore,
    category: NodeId,
    parent: Option<ArticleId>,
    body: &str,
    at: u64,
) -> ArticleId {
    s.post(&new_post(category, parent, body, at), 32, 32)
        .unwrap_or_else(|e| panic!("posting {body}: {e:?}"))
        .id
}

fn page(
    category: NodeId,
    before: Option<ArticleId>,
    after: Option<ArticleId>,
    limit: usize,
) -> ThreadQuery {
    ThreadQuery {
        category,
        before,
        after,
        limit,
    }
}

fn nodes_nest_and_list_by_name(s: &dyn NewsStore) {
    let projects = node(s, None, NodeKind::Bundle, "Projects");
    node(s, None, NodeKind::Category, "Announcements");
    let inner = node(s, Some(projects), NodeKind::Category, "hxd-ng");

    let root: Vec<String> = s.nodes(None).unwrap().into_iter().map(|n| n.name).collect();
    assert_eq!(root, ["Announcements", "Projects"], "listed by name");

    let p = s.node(projects).unwrap().unwrap();
    assert_eq!(p.kind, NodeKind::Bundle);
    assert_eq!(p.parent, None);
    assert_eq!(p.children, 1, "a bundle counts its sub-nodes");
    assert_eq!(
        p.guid,
        guid_of(None, "Projects"),
        "the guid is the one it was made with"
    );
    assert_eq!((p.add_sn, p.delete_sn), (1, 1));
    assert_eq!(p.created_at, t(50));

    let c = s.node(inner).unwrap().unwrap();
    assert_eq!(c.parent, Some(projects));
    assert_eq!(c.kind, NodeKind::Category);
    assert_eq!(s.nodes(Some(projects)).unwrap(), vec![c]);
    assert!(s.nodes(Some(inner)).unwrap().is_empty());
    assert!(s.node(9999).unwrap().is_none());
}

fn a_name_is_unique_among_its_siblings_only(s: &dyn NewsStore) {
    let general = node(s, None, NodeKind::Category, "General");
    let bundle = node(s, None, NodeKind::Bundle, "Bundle");
    let again = NewNode {
        parent: None,
        kind: NodeKind::Category,
        name: "General".into(),
        guid: [0; 16],
        at: t(1),
    };
    assert_eq!(s.create_node(&again, 16), Err(NewsError::NameTaken));
    // The same name one level down is a different address.
    node(s, Some(bundle), NodeKind::Category, "General");

    assert_eq!(s.rename_node(bundle, "General"), Err(NewsError::NameTaken));
    let renamed = s.rename_node(bundle, "Bee").unwrap();
    assert_eq!(renamed.name, "Bee");
    assert_eq!(renamed.id, bundle);
    assert_eq!(
        s.rename_node(general, "General").unwrap().name,
        "General",
        "renaming a node to its own name is not a collision"
    );
    assert_eq!(s.rename_node(9999, "x"), Err(NewsError::NoSuchNode));
}

fn containment_is_the_legacy_wires(s: &dyn NewsStore) {
    let bundle = node(s, None, NodeKind::Bundle, "Bundle");
    let cat = category(s, "Category");
    let under = |parent| NewNode {
        parent: Some(parent),
        kind: NodeKind::Category,
        name: "child".into(),
        guid: [0; 16],
        at: t(1),
    };
    assert_eq!(s.create_node(&under(cat), 16), Err(NewsError::NotACategory));
    assert_eq!(s.create_node(&under(9999), 16), Err(NewsError::NoSuchNode));

    let into = |category| s.post(&new_post(category, None, "x", 1), 32, 32);
    assert_eq!(into(bundle), Err(NewsError::NotACategory));
    assert_eq!(into(9999), Err(NewsError::NoSuchNode));
    assert_eq!(
        s.post(&new_post(9999, Some(9999), "x", 1), 32, 32),
        Err(NewsError::NoSuchNode),
        "the category is checked before the parent"
    );

    assert_eq!(
        s.threads(&page(bundle, None, None, 10)),
        Err(NewsError::NotACategory)
    );
    assert_eq!(
        s.threads(&page(9999, None, None, 10)),
        Err(NewsError::NoSuchNode)
    );
}

fn nodes_nest_no_deeper_than_allowed(s: &dyn NewsStore) {
    let deep = |parent, name: &str| {
        s.create_node(
            &NewNode {
                parent,
                kind: NodeKind::Bundle,
                name: name.into(),
                guid: guid_of(parent, name),
                at: t(1),
            },
            2,
        )
    };
    let one = deep(None, "one").unwrap();
    let two = deep(Some(one.id), "two").unwrap();
    assert_eq!(deep(Some(two.id), "three"), Err(NewsError::TooDeep));
}

/// A signed article names its category by guid
/// (`docs/e2e-messages.md` §4.10).
fn a_guid_is_never_given_twice(s: &dyn NewsStore) {
    let first = node(s, None, NodeKind::Category, "General");
    let guid = s.node(first).unwrap().unwrap().guid;
    let twin = NewNode {
        parent: None,
        kind: NodeKind::Category,
        name: "Other".into(),
        guid,
        at: t(1),
    };
    assert!(matches!(s.create_node(&twin, 16), Err(NewsError::Store(_))));
    assert_eq!(s.nodes(None).unwrap().len(), 1);
}

fn a_signed_article_is_found_by_its_signer_until_it_is_deleted(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let signature = ArticleSignature {
        form: vec![0xa8, 1, 2, 3],
        content: [9; 32],
        signer: [7; 32],
        id: [5; 16],
    };
    let id = s
        .post(
            &NewPost {
                signed: Some(signature.clone()),
                ..new_post(cat, None, "signed", 1)
            },
            32,
            32,
        )
        .unwrap()
        .id;
    s.post(&new_post(cat, None, "unsigned", 2), 32, 32).unwrap();
    assert_eq!(s.article(id).unwrap().unwrap().signed, Some(signature));
    assert_eq!(
        s.find_signed(&[7; 32], &[5; 16]).unwrap(),
        Some((id, [9; 32]))
    );
    assert_eq!(s.find_signed(&[8; 32], &[5; 16]).unwrap(), None);
    assert_eq!(s.find_signed(&[7; 32], &[6; 16]).unwrap(), None);
    s.tombstone(id, "mod", t(3)).unwrap();
    assert_eq!(s.article(id).unwrap().unwrap().signed, None);
    assert_eq!(s.find_signed(&[7; 32], &[5; 16]).unwrap(), None);
}

fn an_article_round_trips_whole(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let Posted { id, root } = s
        .post(&new_post(cat, None, "hello\nworld", 1_789_000_000), 32, 32)
        .unwrap();
    assert_eq!(root, id, "a starter is its own root");
    let a = s.article(id).unwrap().unwrap();
    assert_eq!(a.id, id);
    assert_eq!(a.category, cat);
    assert_eq!(a.parent, None);
    assert_eq!(a.root, id);
    assert_eq!(a.depth, 0);
    assert_eq!(a.author, alice());
    assert_eq!(a.subject, "about hello\nworld");
    assert_eq!(a.body, "hello\nworld");
    assert_eq!(a.mime, BodyType::Plain);
    assert_eq!(a.plain, None, "a plain body is its own plain text");
    assert_eq!(a.at, t(1_789_000_000));
    assert!(!a.deleted);
    assert!(a.refs.is_empty());
    assert_eq!(a.referenced_by, 0);

    let guest = NewPost {
        author: Author {
            nick: "guest".into(),
            login: None,
            fingerprint: None,
        },
        ..new_post(cat, Some(id), "a guest's reply", 2)
    };
    let reply = s.post(&guest, 32, 32).unwrap();
    assert_eq!(reply.root, id);
    assert_eq!(s.article(reply.id).unwrap().unwrap().author.login, None);

    let n = s.node(cat).unwrap().unwrap();
    assert_eq!(n.children, 2, "a category counts its articles");
    assert_eq!(n.add_sn, 3, "every post bumps the add serial");
    assert!(s.article(9999).unwrap().is_none());

    // A store keeps whole seconds, so a post's fraction of one is not in
    // what comes back — from either store, or a window ending on that
    // second would answer differently about it in each.
    let mut late = new_post(cat, None, "half past", 7);
    late.at += Duration::from_millis(500);
    let late = s.post(&late, 32, 32).unwrap().id;
    assert_eq!(s.article(late).unwrap().unwrap().at, t(7));
}

fn a_thread_comes_back_in_preorder(s: &dyn NewsStore) {
    // docs/news.md §2's tree, and one thing it does not show: a reply to
    // an early reply, posted last, which must still sit under its parent
    // rather than at the end.
    let cat = category(s, "hxd-ng");
    let starter = post(s, cat, None, "Phase 4 is open", 1);
    let other = post(s, cat, None, "Attachment sizes", 2);
    let first = post(s, cat, Some(starter), "first reply", 3);
    let second = post(s, cat, Some(starter), "second reply", 4);
    let deep = post(s, cat, Some(second), "reply to the second", 5);
    let late = post(s, cat, Some(first), "late reply to the first", 6);
    post(s, cat, Some(other), "elsewhere", 7);

    let page = s.thread(starter, None, None, 100).unwrap();
    assert!(!page.has_more);
    let order: Vec<(ArticleId, u16)> = page.articles.iter().map(|a| (a.id, a.depth)).collect();
    assert_eq!(
        order,
        [(starter, 0), (first, 1), (late, 2), (second, 1), (deep, 2)]
    );
    assert!(page.articles.iter().all(|a| a.root == starter));
    assert_eq!(page.articles[2].parent, Some(first));
}

fn a_reply_stays_in_its_parents_category_and_depth(s: &dyn NewsStore) {
    let here = category(s, "Here");
    let there = category(s, "There");
    let starter = post(s, here, None, "starter", 1);
    assert_eq!(
        s.post(&new_post(there, Some(starter), "x", 2), 32, 32),
        Err(NewsError::WrongCategory)
    );
    assert_eq!(
        s.post(&new_post(here, Some(9999), "x", 2), 32, 32),
        Err(NewsError::NoSuchArticle)
    );
    let one = s
        .post(&new_post(here, Some(starter), "1", 3), 2, 32)
        .unwrap();
    let two = s
        .post(&new_post(here, Some(one.id), "2", 4), 2, 32)
        .unwrap();
    assert_eq!(s.article(two.id).unwrap().unwrap().depth, 2);
    assert_eq!(
        s.post(&new_post(here, Some(two.id), "3", 5), 2, 32),
        Err(NewsError::TooDeep)
    );
}

fn threads_page_newest_first_in_both_directions(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let elsewhere = category(s, "Elsewhere");
    let ids: Vec<ArticleId> = (1..=5)
        .map(|n| post(s, cat, None, &format!("t{n}"), n))
        .collect();
    let [t1, t2, t3, t4, t5] = ids[..] else {
        unreachable!()
    };
    post(s, elsewhere, None, "not in this category", 6);
    post(s, cat, Some(t3), "a reply", 100);
    let last = post(s, cat, Some(t3), "another reply", 90);

    let ids_of = |p: &super::ThreadPage| p.threads.iter().map(|h| h.article.id).collect::<Vec<_>>();

    let newest = s.threads(&page(cat, None, None, 2)).unwrap();
    assert_eq!(ids_of(&newest), [t5, t4]);
    assert!(newest.has_more);
    let older = s.threads(&page(cat, Some(t4), None, 2)).unwrap();
    assert_eq!(ids_of(&older), [t3, t2]);
    assert!(older.has_more);
    let oldest = s.threads(&page(cat, Some(t2), None, 2)).unwrap();
    assert_eq!(ids_of(&oldest), [t1]);
    assert!(!oldest.has_more);

    let newer = s.threads(&page(cat, None, Some(t1), 2)).unwrap();
    assert_eq!(
        ids_of(&newer),
        [t3, t2],
        "the threads nearest the cursor, newest first"
    );
    assert!(newer.has_more);
    let newest_again = s.threads(&page(cat, None, Some(t3), 5)).unwrap();
    assert_eq!(ids_of(&newest_again), [t5, t4]);
    assert!(!newest_again.has_more);
    let between = s.threads(&page(cat, Some(t5), Some(t1), 5)).unwrap();
    assert_eq!(ids_of(&between), [t4, t3, t2]);
    assert!(!between.has_more);

    let head = &older.threads[0];
    assert_eq!(head.replies, 2);
    assert_eq!(head.last_at, t(100), "the latest time, not the latest id's");
    assert_eq!(head.last_id, last);
    assert_eq!(head.article.body, "t3", "the starter comes whole");
    let quiet = &older.threads[1];
    assert_eq!((quiet.replies, quiet.last_id, quiet.last_at), (0, t2, t(2)));
}

fn a_thread_pages_forward_through_its_replies(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let root = post(s, cat, None, "root", 1);
    let a = post(s, cat, Some(root), "a", 2);
    let b = post(s, cat, Some(a), "b", 3);
    let c = post(s, cat, Some(root), "c", 4);
    let d = post(s, cat, Some(c), "d", 5);
    let other = post(s, cat, None, "other", 6);

    let ids = |p: &super::ArticlePage| p.articles.iter().map(|a| a.id).collect::<Vec<_>>();
    let first = s.thread(root, None, None, 2).unwrap();
    assert_eq!(ids(&first), [root, a]);
    assert!(first.has_more);
    let snapshot = first.snapshot;
    assert_eq!(snapshot, d);
    let late = post(s, cat, Some(a), "late beneath an earlier reply", 7);
    let second = s.thread(root, Some(a), Some(snapshot), 2).unwrap();
    assert_eq!(ids(&second), [b, c]);
    assert!(second.has_more);
    assert_eq!(second.snapshot, snapshot);
    let third = s.thread(root, Some(c), Some(snapshot), 2).unwrap();
    assert_eq!(ids(&third), [d]);
    assert!(!third.has_more);
    assert_eq!(third.snapshot, snapshot);
    assert_eq!(
        ids(&s.thread(root, None, None, 10).unwrap()),
        [root, a, b, late, c, d],
        "a fresh traversal sees the reply that the earlier snapshot excludes"
    );

    assert_eq!(
        s.thread(root, Some(other), Some(snapshot), 2),
        Err(NewsError::NoSuchArticle),
        "a cursor from another thread is not a place in this one"
    );
    assert_eq!(
        s.thread(a, None, None, 2),
        Err(NewsError::NoSuchArticle),
        "a reply is not a thread"
    );
    assert_eq!(s.thread(9999, None, None, 2), Err(NewsError::NoSuchArticle));
}

fn references_resolve_once_and_report_their_target_now(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let other = category(s, "Other");
    let a = post(s, cat, None, "a", 1);
    let b = post(s, other, None, "b, in another category", 2);

    let citing = |refs: Vec<ArticleId>, max_refs| {
        let mut p = new_post(cat, None, "citing", 3);
        p.refs = refs;
        s.post(&p, 32, max_refs).unwrap().id
    };
    let c = citing(vec![b, a, 9999, b], 32);
    let got = s.article(c).unwrap().unwrap();
    assert_eq!(
        got.refs.iter().map(|r| r.id).collect::<Vec<_>>(),
        [b, a],
        "in order of appearance, once each, and only what exists"
    );
    assert_eq!(got.refs[0].subject, "about b, in another category");
    assert_eq!(got.refs[0].author_nick, "Alice");
    assert_eq!(got.refs[0].at, t(2));
    assert!(!got.refs[0].deleted);
    assert_eq!(s.article(a).unwrap().unwrap().referenced_by, 1);
    assert_eq!(
        s.refs_to(a, 10)
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        [c]
    );

    let capped = citing(vec![a, b, c], 2);
    assert_eq!(
        s.article(capped)
            .unwrap()
            .unwrap()
            .refs
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        [a, b]
    );
    assert_eq!(
        s.refs_to(a, 10)
            .unwrap()
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        [capped, c],
        "backlinks are newest first"
    );
    assert_eq!(s.refs_to(a, 1).unwrap().len(), 1);

    // An id that names nothing is the digits someone typed, and stays
    // that — even once an article with that id exists.
    let early = citing(vec![capped + 2], 32);
    let later = post(s, cat, None, "later", 4);
    assert_eq!(later, capped + 2);
    assert!(s.article(early).unwrap().unwrap().refs.is_empty());
    assert_eq!(s.article(later).unwrap().unwrap().referenced_by, 0);
}

fn a_tombstone_keeps_its_place_and_loses_its_words(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let cited = post(s, cat, None, "cited", 1);
    let root = post(s, cat, None, "root", 2);
    let mut middle = new_post(cat, Some(root), "middle", 3);
    middle.refs = vec![cited];
    let middle = s.post(&middle, 32, 32).unwrap().id;
    let below = post(s, cat, Some(middle), "below", 4);
    let mut pointer = new_post(cat, None, "points at the middle", 5);
    pointer.refs = vec![middle];
    let pointer = s.post(&pointer, 32, 32).unwrap().id;
    let before = s.node(cat).unwrap().unwrap();

    let was = s.tombstone(middle, "moderator", t(10)).unwrap().unwrap();
    assert_eq!(was.body, "middle", "the article as it was, for the record");
    assert_eq!(was.refs.len(), 1);

    let thread = s.thread(root, None, None, 10).unwrap();
    assert_eq!(
        thread.articles.iter().map(|a| a.id).collect::<Vec<_>>(),
        [root, middle, below],
        "its replies stay where they are"
    );
    let stone = &thread.articles[1];
    assert!(stone.deleted);
    assert_eq!(stone.subject, "");
    assert_eq!(stone.body, "");
    assert_eq!(stone.author.nick, "");
    assert_eq!(stone.author.login, None);
    assert_eq!(stone.author.fingerprint, None);
    assert_eq!((stone.parent, stone.at), (Some(root), t(3)));
    assert!(stone.refs.is_empty(), "its references went with its body");
    assert_eq!(s.article(cited).unwrap().unwrap().referenced_by, 0);
    assert!(s.refs_to(cited, 10).unwrap().is_empty());

    let inbound = &s.article(pointer).unwrap().unwrap().refs[0];
    assert_eq!(inbound.id, middle);
    assert!(inbound.deleted, "a pointer to it still says it is gone");
    assert_eq!(inbound.subject, "");

    let after = s.node(cat).unwrap().unwrap();
    assert_eq!(after.delete_sn, before.delete_sn + 1);
    assert_eq!(after.children, before.children - 1);
    assert!(s.tombstone(middle, "moderator", t(11)).unwrap().is_none());
    assert!(s.tombstone(9999, "moderator", t(11)).unwrap().is_none());
}

/// What a purge's news arm selects: live articles only, oldest first,
/// from the cutoff on, and matched as mail is — an identified author by
/// fingerprint, a bare one by login, and neither kind the other.
fn an_authors_articles_are_found_by_the_mailbox_rule(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let early = post(s, cat, None, "early", 100);
    let bobs = post_by(s, bob_writing(), cat, None, "bob's", 150);
    let reply = post(s, cat, Some(bobs), "late reply", 200);
    let gone = post(s, cat, None, "gone", 250);
    s.tombstone(gone, "mod", t(260)).unwrap();
    let anon = post_by(
        s,
        Author {
            nick: "Guest".into(),
            login: None,
            fingerprint: None,
        },
        cat,
        None,
        "a guest's",
        300,
    );
    let by = |who: &Mailbox, since| s.articles_by(who, t(since)).unwrap();
    assert_eq!(by(&alice_mailbox(), 0), [early, reply]);
    assert_eq!(by(&alice_mailbox(), 150), [reply]);
    // Renamed since: the fingerprint is what names her.
    assert_eq!(
        by(&Mailbox::identified("alicia", [7u8; 32]), 0),
        [early, reply]
    );
    assert_eq!(by(&bob(), 0), [bobs]);
    // A bare login never claims an identified author's work.
    assert!(by(&Mailbox::login("alice"), 0).is_empty());
    assert!(by(&Mailbox::login("guest"), 0).is_empty());
    let _ = anon;
}

/// What the news ceilings are checked against: the live articles and
/// the UTF-8 bytes of their bodies and downgrades, and one author's
/// share of them under the mailbox rule — kept right through a
/// tombstone, a prune and a category delete.
fn usage_follows_the_live_articles_whichever_way_they_go(s: &dyn NewsStore) {
    assert_eq!(s.usage().unwrap(), NewsUsage::default());
    let cat = category(s, "General");
    // Bytes, not characters: the é is two of them.
    let first = post(s, cat, None, "h\u{e9}llo", 100);
    let marked = NewPost {
        mime: BodyType::Markdown,
        plain: Some("plain".into()),
        ..new_post(cat, Some(first), "**md**", 101)
    };
    s.post(&marked, 32, 32).unwrap();
    let bobs = post_by(s, bob_writing(), cat, None, "bob", 102);
    let guest = Author {
        nick: "Guest".into(),
        login: None,
        fingerprint: None,
    };
    post_by(s, guest, cat, None, "anon", 103);
    let later = category(s, "Later");
    post(s, later, None, "kept", 2000);

    assert_eq!(
        s.usage().unwrap(),
        NewsUsage {
            articles: 5,
            bytes: 6 + 6 + 5 + 3 + 4 + 4,
        }
    );
    assert_eq!(s.written_by(&Writer::Account(alice_mailbox())).unwrap(), 3);
    assert_eq!(
        s.written_by(&Writer::Account(Mailbox::identified("alicia", [7u8; 32])))
            .unwrap(),
        3,
        "a rename is the same author"
    );
    assert_eq!(s.written_by(&Writer::Account(bob())).unwrap(), 1);
    assert_eq!(
        s.written_by(&Writer::Guest(None)).unwrap(),
        1,
        "the guests with no address, together"
    );
    assert_eq!(
        s.written_by(&Writer::Account(Mailbox::login("alice")))
            .unwrap(),
        0,
        "a bare login never claims an identified author's work"
    );

    s.tombstone(bobs, "mod", t(104)).unwrap();
    assert_eq!(
        s.usage().unwrap(),
        NewsUsage {
            articles: 4,
            bytes: 6 + 6 + 5 + 4 + 4,
        },
        "a tombstone holds nothing"
    );
    assert_eq!(s.written_by(&Writer::Account(bob())).unwrap(), 0);

    s.prune(Duration::from_secs(500), t(2100)).unwrap();
    assert_eq!(
        s.usage().unwrap(),
        NewsUsage {
            articles: 1,
            bytes: 4,
        },
        "retention gives back what it takes"
    );
    assert_eq!(s.written_by(&Writer::Guest(None)).unwrap(), 0);

    s.delete_node(later).unwrap();
    assert_eq!(s.usage().unwrap(), NewsUsage::default());
    assert_eq!(s.written_by(&Writer::Account(alice_mailbox())).unwrap(), 0);
}

/// A guest's share of the ceilings is its address's, by the key the
/// post carried: guests from one address share one, another address has
/// its own, the guests with none are a pool of their own, and an
/// account's article is never a guest's whatever key it came with. A
/// tombstone gives the place back.
fn guests_are_counted_by_the_address_they_wrote_from(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let keyer = GuestKeyer::new([1; super::GUEST_SECRET_LEN]);
    let key = |addr: &str| keyer.key(addr.parse().unwrap());
    let here = key("192.0.2.7");
    let there = key("2001:db8:1:2::");
    let guest = |key: Option<GuestKey>, body: &str, at: u64| NewPost {
        author: Author {
            nick: "Guest".into(),
            login: None,
            fingerprint: None,
        },
        guest: key,
        ..new_post(cat, None, body, at)
    };
    let first = s.post(&guest(Some(here), "one", 1), 32, 32).unwrap().id;
    s.post(&guest(Some(here), "two", 2), 32, 32).unwrap();
    s.post(&guest(Some(there), "three", 3), 32, 32).unwrap();
    s.post(&guest(None, "four", 4), 32, 32).unwrap();
    // An account's post handed a key anyway: its share is its login's.
    let alices = NewPost {
        guest: Some(here),
        ..new_post(cat, None, "five", 5)
    };
    s.post(&alices, 32, 32).unwrap();

    assert_eq!(s.written_by(&Writer::Guest(Some(here))).unwrap(), 2);
    assert_eq!(s.written_by(&Writer::Guest(Some(there))).unwrap(), 1);
    assert_eq!(
        s.written_by(&Writer::Guest(Some(key("192.0.2.8"))))
            .unwrap(),
        0,
        "a neighbor is not charged"
    );
    assert_eq!(
        s.written_by(&Writer::Guest(None)).unwrap(),
        1,
        "no address is a pool of its own, not everyone's"
    );
    assert_eq!(s.written_by(&Writer::Account(alice_mailbox())).unwrap(), 1);
    // The key is never part of what is read back.
    let a = s.article(first).unwrap().unwrap();
    assert_eq!(a.author.login, None);

    s.tombstone(first, "mod", t(6)).unwrap();
    assert_eq!(
        s.written_by(&Writer::Guest(Some(here))).unwrap(),
        1,
        "a tombstone holds no place"
    );
}

fn a_thread_of_nothing_but_tombstones_is_not_listed(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let alone = post(s, cat, None, "alone", 1);
    let busy = post(s, cat, None, "busy", 2);
    let reply = post(s, cat, Some(busy), "reply", 3);
    s.tombstone(alone, "m", t(4)).unwrap();
    s.tombstone(busy, "m", t(4)).unwrap();
    let listed = |s: &dyn NewsStore| {
        s.threads(&page(cat, None, None, 10))
            .unwrap()
            .threads
            .iter()
            .map(|h| h.article.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(s), [busy], "a live reply keeps its thread listed");
    s.tombstone(reply, "m", t(5)).unwrap();
    assert!(listed(s).is_empty());
}

fn a_legacy_listing_is_whole_threads_newest_first(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let elsewhere = category(s, "Elsewhere");
    let old = post(s, cat, None, "old", 1);
    let dead = post(s, cat, None, "dead", 2);
    let busy = post(s, cat, None, "busy", 3);
    let first = post(s, cat, Some(busy), "first", 4);
    let late = post(s, cat, Some(old), "late reply to old", 5);
    let deep = post(s, cat, Some(first), "deep", 6);
    let second = post(s, cat, Some(busy), "second", 7);
    post(s, elsewhere, None, "not here", 8);
    s.tombstone(dead, "m", t(9)).unwrap();
    s.tombstone(first, "m", t(9)).unwrap();

    let ids = |limit| {
        s.listing(cat, limit)
            .unwrap()
            .iter()
            .map(|l| l.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ids(100),
        [busy, first, deep, second, old, late],
        "newest thread first, each in preorder, a dead thread left out"
    );
    assert_eq!(
        ids(5),
        [busy, first, deep, second],
        "a thread that does not fit is left out whole"
    );
    assert_eq!(
        ids(2),
        [busy, first],
        "a first thread that cannot fit is cut in preorder"
    );

    let all = s.listing(cat, 100).unwrap();
    let stone = &all[1];
    assert!(stone.deleted);
    assert_eq!((stone.subject.as_str(), stone.nick.as_str()), ("", ""));
    assert_eq!(stone.body_len, TextLen::default());
    assert_eq!((stone.parent, stone.root), (Some(busy), busy));
    let reply = &all[2];
    assert_eq!(
        (reply.parent, reply.root, reply.at),
        (Some(first), busy, t(6))
    );
    assert_eq!(
        (reply.subject.as_str(), reply.nick.as_str()),
        ("about deep", "Alice")
    );

    assert!(s.listing(elsewhere, 100).unwrap().len() == 1);
    let bundle = node(s, None, NodeKind::Bundle, "Bundle");
    assert_eq!(s.listing(bundle, 10), Err(NewsError::NotACategory));
    assert_eq!(s.listing(9999, 10), Err(NewsError::NoSuchNode));
}

fn a_legacy_listing_measures_rather_than_carries(s: &dyn NewsStore) {
    let cat = category(s, "General");
    // Two-byte and three-byte characters, and a NUL, which is where a
    // count in SQL stops if nothing stops it stopping.
    let body = "caf\u{e9} \u{2014} a\0b";
    let plain_id = post(s, cat, None, body, 1);
    let marked = NewPost {
        mime: BodyType::Markdown,
        plain: Some("\u{3042}\u{3044}".into()),
        ..new_post(cat, None, "**bold**", 2)
    };
    let marked_id = s.post(&marked, 32, 32).unwrap().id;
    let listed = s.listing(cat, 10).unwrap();
    assert_eq!(listed[0].id, marked_id);
    assert_eq!(listed[0].mime, BodyType::Markdown);
    assert_eq!(listed[0].body_len, TextLen::of("**bold**"));
    assert_eq!(listed[0].plain_len, Some(TextLen { chars: 2, bytes: 6 }));
    assert_eq!(listed[1].id, plain_id);
    assert_eq!(listed[1].body_len, TextLen::of(body));
    assert_eq!(
        listed[1].body_len,
        TextLen {
            chars: 10,
            bytes: 13
        }
    );
    assert_eq!(listed[1].plain_len, None);
}

fn the_flat_view_is_the_newest_articles_tombstones_and_all(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let elsewhere = category(s, "Elsewhere");
    let root = post(s, cat, None, "root", 1);
    let reply = post(s, cat, Some(root), "reply", 2);
    post(s, elsewhere, None, "not here", 3);
    let other = post(s, cat, None, "other", 4);
    let marked = NewPost {
        mime: BodyType::Markdown,
        plain: Some("plainly".into()),
        ..new_post(cat, Some(other), "*marked*", 5)
    };
    let marked = s.post(&marked, 32, 32).unwrap().id;
    s.tombstone(reply, "m", t(6)).unwrap();

    let recent = s.recent(cat, 10).unwrap();
    let ids: Vec<ArticleId> = recent.iter().map(|a| a.id).collect();
    assert_eq!(ids, [marked, other, reply, root], "newest first, by id");
    assert_eq!(recent[0].plain.as_deref(), Some("plainly"));
    assert!(recent[2].deleted, "a deletion keeps its place");
    assert_eq!(recent[2].body, "");
    assert_eq!(
        s.recent(cat, 2)
            .unwrap()
            .iter()
            .map(|a| a.id)
            .collect::<Vec<_>>(),
        [marked, other]
    );
    let bundle = node(s, None, NodeKind::Bundle, "Bundle");
    assert_eq!(s.recent(bundle, 10), Err(NewsError::NotACategory));
    assert_eq!(s.recent(9999, 10), Err(NewsError::NoSuchNode));
}

fn deleting_a_category_takes_its_articles_and_a_bundle_must_be_empty(s: &dyn NewsStore) {
    let bundle = node(s, None, NodeKind::Bundle, "Bundle");
    let doomed = node(s, Some(bundle), NodeKind::Category, "Doomed");
    let kept = category(s, "Kept");
    let root = post(s, doomed, None, "root", 1);
    post(s, doomed, Some(root), "reply", 2);
    let stone = post(s, doomed, None, "tombstoned", 3);
    s.tombstone(stone, "m", t(4)).unwrap();
    let mut citing = new_post(kept, None, "cites into the doomed category", 5);
    citing.refs = vec![root];
    let citing = s.post(&citing, 32, 32).unwrap().id;

    assert_eq!(s.delete_node(bundle), Err(NewsError::NotEmpty));
    assert_eq!(s.delete_node(doomed), Ok(3), "tombstones are articles too");
    assert!(s.node(doomed).unwrap().is_none());
    assert!(s.article(root).unwrap().is_none());
    assert!(
        s.article(citing).unwrap().unwrap().refs.is_empty(),
        "a reference to something that no longer exists at all goes with it"
    );
    assert_eq!(s.delete_node(bundle), Ok(0));
    assert_eq!(s.delete_node(bundle), Err(NewsError::NoSuchNode));
}

/// A handle nothing staged is refused, and refusing it posts nothing:
/// an article and its attachments are one write (§7.3), so there is no
/// article left behind without the pictures it named.
fn a_post_naming_an_unstaged_handle_posts_nothing(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let mut p = new_post(cat, None, "with a picture", 1);
    p.attachments = vec![[7; crate::media::HANDLE_LEN]];
    p.attachment_owner = Some(alice_mailbox());
    assert!(matches!(s.post(&p, 32, 32), Err(NewsError::NoSuchMedia)));
    assert!(s
        .threads(&page(cat, None, None, 10))
        .unwrap()
        .threads
        .is_empty());
}

fn pruning_takes_whole_threads_by_their_last_post(s: &dyn NewsStore) {
    let cat = category(s, "General");
    let alive = post(s, cat, None, "old starter, recent reply", 100);
    post(s, cat, Some(alive), "recent", 1000);
    let stale = post(s, cat, None, "old and quiet", 100);
    post(s, cat, Some(stale), "also old", 200);
    // Stale threads that take turns between two categories: each
    // category's serial moves once for the prune, however its threads
    // interleave with another's.
    let elsewhere = category(s, "Elsewhere");
    post(s, elsewhere, None, "old, somewhere else", 100);
    post(s, cat, None, "old again", 100);
    let mut citing = new_post(cat, None, "cites the stale one", 1100);
    citing.refs = vec![stale];
    let citing = s.post(&citing, 32, 32).unwrap().id;
    let before = s.node(cat).unwrap().unwrap().delete_sn;
    let before_elsewhere = s.node(elsewhere).unwrap().unwrap().delete_sn;

    let gone = s.prune(Duration::from_secs(500), t(1200)).unwrap();
    assert_eq!(gone, 4);
    assert!(s.article(stale).unwrap().is_none());
    assert!(s.article(alive).unwrap().is_some());
    assert_eq!(s.thread(alive, None, None, 10).unwrap().articles.len(), 2);
    assert!(s.article(citing).unwrap().unwrap().refs.is_empty());
    assert_eq!(s.node(cat).unwrap().unwrap().delete_sn, before + 1);
    assert_eq!(
        s.node(elsewhere).unwrap().unwrap().delete_sn,
        before_elsewhere + 1
    );

    assert_eq!(
        s.prune(Duration::from_secs(10_000), t(1200)).unwrap(),
        0,
        "a window longer than the clock has run prunes nothing"
    );
}

fn feed_post(s: &dyn NewsStore, cat: NodeId, feed: FeedId, key: u8, at: u64) -> ArticleId {
    s.post(
        &NewPost {
            author: Author {
                nick: "Releases".into(),
                login: None,
                fingerprint: None,
            },
            feed: Some(FeedPost {
                feed,
                key: [key; 32],
                hash: [key ^ 0xff; 32],
                seen: t(at),
            }),
            ..new_post(cat, None, &format!("item {key}"), at)
        },
        32,
        32,
    )
    .unwrap()
    .id
}

fn seen_keys(s: &dyn NewsStore, feed: FeedId, keys: &[[u8; 32]], now: u64) -> HashSet<[u8; 32]> {
    s.feed_seen(feed, keys, t(now))
        .unwrap()
        .into_keys()
        .collect()
}

fn a_feed_is_its_name_and_remembers_its_polls(s: &dyn NewsStore) {
    let first = s.feed_open("mobius", "https://example.com/a.atom").unwrap();
    assert!(!first.polled);
    assert_eq!(first.etag, None);
    let moved = s.feed_open("mobius", "https://example.com/b.atom").unwrap();
    assert_eq!(moved.id, first.id, "a feed is its name, wherever it moves");
    assert_ne!(
        s.feed_open("other", "https://example.com/a.atom")
            .unwrap()
            .id,
        first.id
    );

    let fetched = FeedPoll::Fetched {
        etag: Some("\"v1\"".into()),
        last_modified: Some("Mon, 05 Oct 2026 10:00:00 GMT".into()),
    };
    s.feed_polled(first.id, &fetched, t(100)).unwrap();
    s.feed_polled(first.id, &FeedPoll::Failed("timed out".into()), t(200))
        .unwrap();
    s.feed_polled(first.id, &FeedPoll::Failed("refused".into()), t(300))
        .unwrap();
    let failing = s.feed_open("mobius", "https://example.com/b.atom").unwrap();
    assert_eq!(
        failing.etag.as_deref(),
        Some("\"v1\""),
        "a failure keeps the validators"
    );
    assert_eq!(failing.last_ok, Some(t(100)));
    assert_eq!(failing.failures, 2);
    assert_eq!(failing.last_error.as_deref(), Some("refused"));

    s.feed_polled(first.id, &FeedPoll::NotModified, t(400))
        .unwrap();
    let recovered = s.feed_open("mobius", "https://example.com/b.atom").unwrap();
    assert_eq!(recovered.etag.as_deref(), Some("\"v1\""));
    assert_eq!(recovered.last_ok, Some(t(400)));
    assert_eq!((recovered.failures, recovered.last_error), (0, None));
}

fn a_feed_post_is_seen_in_its_own_write(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    let id = feed_post(s, cat, feed, 1, 100);
    assert_eq!(
        s.article(id).unwrap().unwrap().feed.as_deref(),
        Some("mobius")
    );
    assert!(
        s.feed_open("mobius", "https://example.com/a.atom")
            .unwrap()
            .polled
    );
    let seen = s.feed_seen(feed, &[[1; 32], [2; 32]], t(200)).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[&[1; 32]],
        SeenItem {
            article: Some(id),
            hash: [1 ^ 0xff; 32]
        }
    );
    let other = s
        .feed_open("other", "https://example.com/b.atom")
        .unwrap()
        .id;
    assert!(
        s.feed_seen(other, &[[1; 32]], t(200)).unwrap().is_empty(),
        "an item is seen by its own feed only"
    );

    // A feed article has no login and no guest key, and is no guest's.
    assert_eq!(s.written_by(&Writer::Guest(None)).unwrap(), 0);
    post_by(
        s,
        Author {
            nick: "guest".into(),
            login: None,
            fingerprint: None,
        },
        cat,
        None,
        "from a guest",
        200,
    );
    assert_eq!(s.written_by(&Writer::Guest(None)).unwrap(), 1);

    let local = post(s, cat, None, "a local article", 300);
    assert_eq!(s.article(local).unwrap().unwrap().feed, None);
}

fn pruning_a_feed_keeps_its_newest_and_their_items_seen(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    let other = s
        .feed_open("other", "https://example.com/b.atom")
        .unwrap()
        .id;
    let local = post(s, cat, None, "from before it was a feed", 50);
    let deleted = feed_post(s, cat, feed, 1, 100);
    s.tombstone(deleted, "mod", t(150)).unwrap();
    let old = feed_post(s, cat, feed, 2, 200);
    let neighbor = feed_post(s, cat, other, 9, 250);
    let kept = [
        feed_post(s, cat, feed, 3, 300),
        feed_post(s, cat, feed, 4, 400),
    ];
    let before = s.node(cat).unwrap().unwrap().delete_sn;
    let live_before = s.node(cat).unwrap().unwrap().children;

    assert_eq!(
        s.feed_prune(feed, 0).unwrap(),
        0,
        "keep 0 leaves it to retention"
    );
    assert_eq!(
        s.feed_prune(feed, 4).unwrap(),
        0,
        "short of keep, nothing goes"
    );
    assert_eq!(
        s.feed_prune(feed, 3).unwrap(),
        1,
        "a tombstone older than what is kept"
    );
    assert_eq!(s.feed_prune(feed, 2).unwrap(), 1, "the oldest live one");
    for gone in [deleted, old] {
        assert!(s.article(gone).unwrap().is_none());
    }
    for stays in kept.into_iter().chain([local, neighbor]) {
        assert!(
            s.article(stays).unwrap().is_some(),
            "#{stays} is not this feed's to prune"
        );
    }
    assert_eq!(s.node(cat).unwrap().unwrap().delete_sn, before + 2);
    assert_eq!(s.node(cat).unwrap().unwrap().children, live_before - 1);
    assert_eq!(
        s.feed_seen(feed, &[[1; 32], [2; 32], [3; 32], [4; 32]], t(500))
            .unwrap()
            .len(),
        4,
        "a pruned item stays seen"
    );
}

fn an_item_is_remembered_from_its_poll_not_its_date(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    let old = s
        .post(
            &NewPost {
                feed: Some(FeedPost {
                    feed,
                    key: [1; 32],
                    hash: [0; 32],
                    seen: t(5000),
                }),
                ..new_post(cat, None, "dated long ago", 100)
            },
            32,
            32,
        )
        .unwrap()
        .id;
    feed_post(s, cat, feed, 2, 5000);
    s.feed_prune(feed, 1).unwrap();
    assert!(s.article(old).unwrap().is_none());
    assert_eq!(
        s.feed_forget(t(3000)).unwrap(),
        0,
        "listed at 5000, whatever its date"
    );
    assert_eq!(seen_keys(s, feed, &[[1; 32]], 6000).len(), 1);
}

fn pruning_spares_what_people_replied_to(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    let discussed = feed_post(s, cat, feed, 1, 100);
    let reply = post(s, cat, Some(discussed), "what changed?", 150);
    let quiet = feed_post(s, cat, feed, 2, 200);
    feed_post(s, cat, feed, 3, 300);
    assert_eq!(s.feed_prune(feed, 1).unwrap(), 1);
    assert!(s.article(quiet).unwrap().is_none());
    assert!(s.article(discussed).unwrap().is_some());
    assert!(s.article(reply).unwrap().is_some());
}

fn a_revised_item_rewrites_its_article_unless_it_was_deleted(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    let id = feed_post(s, cat, feed, 1, 100);
    let gone = feed_post(s, cat, feed, 2, 100);
    s.tombstone(gone, "mod", t(150)).unwrap();
    let before = s.node(cat).unwrap().unwrap().add_sn;
    let revision = |key: u8, body: &str| NewPost {
        author: Author {
            nick: "Jeff".into(),
            login: None,
            fingerprint: None,
        },
        subject: "v1.0, corrected".into(),
        feed: Some(FeedPost {
            feed,
            key: [key; 32],
            hash: [0x42; 32],
            seen: t(200),
        }),
        ..new_post(cat, None, body, 200)
    };

    assert_eq!(
        s.feed_revise(id, &revision(1, "zanzibar notes")).unwrap(),
        Some(cat)
    );
    let article = s.article(id).unwrap().unwrap();
    assert_eq!(
        (
            article.subject.as_str(),
            article.body.as_str(),
            article.author.nick.as_str()
        ),
        ("v1.0, corrected", "zanzibar notes", "Jeff")
    );
    assert_eq!(s.node(cat).unwrap().unwrap().add_sn, before + 1);
    assert_eq!(
        found(s, &query("zanzibar")),
        vec![id],
        "search reads the new text"
    );
    assert!(
        found(s, &query("item")).iter().all(|&a| a != id),
        "and not the old"
    );

    assert_eq!(
        s.feed_revise(gone, &revision(2, "back from the dead"))
            .unwrap(),
        None
    );
    assert!(s.article(gone).unwrap().unwrap().deleted);
    let seen = s.feed_seen(feed, &[[1; 32], [2; 32]], t(300)).unwrap();
    assert!(
        seen.values().all(|item| item.hash == [0x42; 32]),
        "both hashes move"
    );
}

fn the_operator_sees_every_feed(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    s.feed_open("idle", "https://example.com/idle.atom")
        .unwrap();
    feed_post(s, cat, feed, 1, 100);
    s.feed_skip(feed, &[([2; 32], [0; 32])], t(100)).unwrap();
    s.feed_polled(feed, &FeedPoll::Failed("timed out".into()), t(200))
        .unwrap();
    let listed = s.feeds().unwrap();
    let names: Vec<&str> = listed.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["idle", "mobius"]);
    let mobius = &listed[1];
    assert_eq!((mobius.articles, mobius.items), (1, 2));
    assert_eq!(mobius.url, "https://example.com/a.atom");
    assert_eq!(mobius.state.last_error.as_deref(), Some("timed out"));
    assert!(!listed[0].state.polled);
}

fn an_item_outlives_its_article_until_it_leaves_the_feed(s: &dyn NewsStore) {
    let cat = category(s, "Releases");
    let feed = s
        .feed_open("mobius", "https://example.com/a.atom")
        .unwrap()
        .id;
    s.feed_skip(feed, &[([1; 32], [0; 32]), ([2; 32], [0; 32])], t(100))
        .unwrap();
    assert!(
        s.feed_open("mobius", "https://example.com/a.atom")
            .unwrap()
            .polled
    );
    let retained = feed_post(s, cat, feed, 3, 100);
    let live = feed_post(s, cat, feed, 4, 5000);
    s.prune(Duration::from_secs(1000), t(5000)).unwrap();
    assert!(s.article(retained).unwrap().is_none());

    // Item 2 is listed again later; 1 and 3 are not.
    s.feed_seen(feed, &[[2; 32]], t(4000)).unwrap();
    assert_eq!(s.feed_forget(t(3000)).unwrap(), 2);
    let keys = [[1; 32], [2; 32], [3; 32], [4; 32]];
    assert_eq!(
        seen_keys(s, feed, &keys, 6000),
        [[2u8; 32], [4; 32]].into_iter().collect(),
        "forgotten: unlisted since the cutoff and without an article"
    );
    assert!(s.article(live).unwrap().is_some());
}

#[cfg(test)]
#[test]
fn memory_news_passes() {
    run(&|| Box::<super::MemoryNews>::default());
}
