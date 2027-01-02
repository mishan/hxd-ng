# AGENTS.md — hxd-ng working notes

> Orientation for anyone (human or AI) working in this codebase. This file
> is the map, not the territory: the product plan and phase status live in
> **[ROADMAP.md](ROADMAP.md)**, the Hotline-ng protocol spec in
> **[docs/hotline-ng.md](docs/hotline-ng.md)**, and how-to-run in
> **[README.md](README.md)** and **[docs/operating.md](docs/operating.md)**.
> Git history is the record of how we got here — the commit messages are
> written to be read.

## What this is

hxd-ng is a new Hotline server in Rust, written from scratch (not a port of
hxd/mhxd), sibling project to the [GtkHx](https://github.com/mishan/gtkhx)
client revival. It serves two protocol populations from one shared state:

- **Legacy Hotline** (TCP :5500) — the 1.2/1.5 wire format, byte-compatible
  with clients from the late 90s.
- **Hotline-ng** (WebSocket :5700) — a JSON protocol designed mobile-first,
  where sessions survive dropped connections. It is this project's own,
  inspired by Hotline: don't describe it as a Hotline protocol.

**The hard requirement: never break old clients.** Hotline 1.2/1.5 clients
(and 1.9 where behavior is known) must connect, chat, and eventually
transfer files with no changes. It is the mirror image of GtkHx's
never-break-old-servers rule and outranks every other consideration.
Deviations from reference-server behavior are deliberate and commented at
the site.

License is **GPL-2.0-or-later** — forced by `hxproto`'s hxd ancestry,
and kept. The identity specifications (`hotline-ng-identity.md`,
`hotline-ng-auth.md`, `identity-registrar.md`, `e2e-messages.md`,
`server-key-handover.md`, `identity-enrollment.md`,
`identity-records.md`) are CC BY 4.0, and hx-libs' `hl-identity` and
the registrar's core, `hxd-registrar` (its own `LICENSE-MIT` and
`LICENSE-APACHE`), are MIT OR Apache-2.0, so other implementations can
build on them; a new spec of that family carries the same notice under
its title.

## Build and run

```sh
cargo build --workspace
cargo run --bin hxd           # config: hxd-ng.toml (every key optional but [store] path)
```

The [hx-libs](https://github.com/mishan/hx-libs) workspace provides
`hxproto` (the wire format, including the tracker protocol), `hxfiles-xfer`
and `hxhfs` as pinned git dependencies shared with GtkHx, and
`hl-identity`, the identity objects of `docs/hotline-ng-identity.md`
(keys, certificates, cards, attestations, login and device proofs,
registrar records, signed and sealed messages, server key handovers,
friendship objects, in deterministic CBOR with domain-separated
Ed25519), shared with clients and relays. Its test vectors
are in hx-libs' `crates/hl-identity/vectors/`. Rules:

- Advancing the pin is a deliberate act with a full test run behind it.
- API changes in shared crates land in hx-libs first, then each consumer
  advances to the validated revision. The unrelated third-party hotline-rs
  implementation can be evaluated when its source is public.

MSRV is pinned to gtkhx's floor (`rust-version` in Cargo.toml) but has only
been exercised on newer toolchains; CI runs stable.

## Workspace map

| Crate | Role |
|---|---|
| `hxd-core` | The domain: presence roster, chat rooms, curated rooms and the `RoomStore` their file is behind (`rooms`), messaging, the relationship store of blocks, friendships and message requests (`relationships`), the friends, presence, instant messages and requests over it (`messaging`), and the portable friendships presented and withdrawn there, checked with `hl-identity`'s friendship objects (`messaging::portable`), moderation and bans, what a line or message answers (`reply`), the emoji an account reacts to a line or a stored message with (`reaction`, every change to a line's made in order at one desk, `reaction::desk`, and to a message's under a mutex of its own, `reaction::pm`), the news tree, avatars, the server's emoji catalog, the copy of it the server serves from and what a line or message keeps of the emoji it names (`emoji`), access bits, auth traits and account administration (`admin`), the accounts served from the core file's rows through a view and written through its commits (`accounts`), what an account's row resolves to and the arithmetic of an editor's save (`account::resolve`), an account's pronouns (`pronouns`), other servers' users as ghosts and the export feed a link reads (`server_link`), one transaction across the core file's stores and its account rows, with the one writer of a password, the argon2id hasher and the bounded verify on the blocking pool behind it, and the HOPE secrets sealed under their key (`password::hope`), and the one writer of a link (`account_store::password`, `account_store::link`), and the one lock the memory stores take for it (`account_store`), and `instrument` — every metric the server records, and `TimedMutex`, which the roster and the stores lock with. **Wire-free and UTF-8** — no transaction types, no Mac Roman, no JSON. Both frontends speak to it; a future frontend is "just" a third caller. |
| `hxd-session` | The legacy frontend: TRTP handshake, 22-byte-header framing, per-connection reader/writer/loop tasks, mhxd-mirroring protocol behavior, Mac Roman or negotiated UTF-8 ↔ UTF-8 at its edges (`encoding.rs`), the legacy news binding — `NEWSPATH` resolution, the 1.5 transactions and the 1.2 flat view (`news.rs`), HOPE, the secure login, and the transport it agrees (`hope.rs`, `docs/hope.md`), the server banner (`banner.rs`), every name as that wire shows it, with no bot suffix or `@tag` the server did not put there (`names.rs`), the 1.5 user editor (`accounts.rs`), the friend family of fogWraith's instant messaging extension and the message requests draft (`friends.rs`), device proof, with the checks behind a `DeviceProver` the binary wires in (`device.rs`), a chat line as its history entry, for 700 and for Structured Chat's 106 alike (`structured.rs`), the Server Emoji draft's catalog, images and refs (`emoji.rs`), and the Reactions draft's Send Reaction, Reaction Changed and Get Reactions and a line's reactions in its 700 entry (`reactions.rs`, `docs/reactions.md`), the Replies draft's `DATA_REPLY_TO` on a line, a private message and an instant message, its sub-field on 106 and 700, and 700 by line id (`replies.rs`, `docs/replies.md`), and the packed target the two drafts share (`target.rs`). `run_session` is generic over the byte stream so the ng port can feed it a tunneled WebSocket, and `serve_tls` feeds it a TLS session from the legacy TLS port (`tls.rs`, whose certificate SIGHUP reloads). |
| `hxd-ng-session` | The ng frontend: the HTTP layer on the ng port (discovery, identity endpoints, the registrar's routes — `registrar.rs` — and the WebSocket upgrade for both the JSON protocol and the TRTP tunnel — `http.rs`), server-side identity state (`identity.rs`), the checks a signed line, message or article passes on ingest (`signed.rs`), and what a sealed message's box is checked for and to whom it may go (`sealed.rs`), the server's emoji, their refs and `GET /emoji/{hash}` (`emoji.rs`), the login/resume/sync handshake, session-token registry, seq-stamped event encoding. |
| `hxd-link` | The link wire of fogWraith's Server Linking Extension (`docs/server-link.md`): the 900-block as ordered field lists (so a relay can pass a group on whole), server groups and Hello, user groups (`users.rs`), the key proof over the TLS 1.3 exporter, the hub (server table, loop and tag checks, newest-wins, the task fanning the core's export feed out to the links, and each link's ghosts), one session loop per link, the dialer, and the user keys draft's certificates fetched by hash, the checks of a ghost's signed line or message, and the sessions seen to sign (`keys.rs`). Knows nothing about classic clients or the ng wire; `hxd-session` hands it a bit-11 login on the TLS port through `PeerAcceptor`. |
| `hl-tunnel` | `WsByteStream`: a WebSocket whose binary frames carry a classic byte stream, as `AsyncRead + AsyncWrite`, with the keep-alive ping and the silence deadline. What the ng port's `/trtp` and `/htxf` and `hlrelay` all run the classic protocol over. |
| `hl-tls` | The TLS every endpoint here speaks: rustls over aws-lc-rs, X25519MLKEM768 first (`provider`), and a client of the public web (`web_client`). `clippy.toml` refuses the calls that would take another provider; `connect_async` on a `wss:` URL is one it does not see. |
| `hl-private-file` | Files only their owner can read, and public ones, written whole or appended to: `create` for a key, made once and never written over, `replace` for a file rewritten in place, and `replace_public` for one anyone may read, which keeps its mode and its symlinks and is written in place where it cannot be replaced. Each other goes through a randomly named temporary file beside its target, synced, then linked or renamed into place and the directory synced. `append` adds lines to a file in place, ending first a line an append cut short. |
| `hxd-auth-file` | The accounts an install kept in flat TOML files, read and never written (one file per account, `roles` + `[access]` named bits + `[extra]` server-local policy + `[identity]` link), the roles file (`roles.rs`, `docs/roles.md`), both files' text read in one place (`codec.rs`) as the rows `hxd_core::account::resolve` resolves, their import into the core file, and `FileAuth`, which answers every account read from the files: what the operator's commands read before an import, and what the import's check and the fuzzer hold it to. |
| `hxd-media` | The inline-media pipeline (`docs/inline-media.md`): magic-byte sniff, hand-written JPEG/PNG/GIF container walkers that refuse polyglots, a bounded decode and a re-encode that strips every byte of metadata by construction, and the fitting that makes an avatar and its legacy GIF (`docs/avatars.md`) and a server emoji (`docs/server-emoji.md`). Behind `hxd-core`'s `MediaCodec` trait and the `media` Cargo feature, and knows nothing about Hotline. |
| `hxd-markdown` | Markdown news bodies (`docs/news.md` §5): pulldown-cmark, built without its HTML writer, folded into the plain-text downgrade that search and legacy clients read, and the references a body makes. Text in, text out — nothing here ever produces markup. Behind `hxd-core`'s `BodyRenderer` trait and the `markdown` Cargo feature. |
| `hxd-voice` | The voice **and video** SFU: str0m, one UDP port, hand-written SDP, RTP forwarding, VP8 passthrough and keyframe requests. Behind `hxd-core`'s `VoiceMedia` trait and the `voice` Cargo feature, and knows nothing about Hotline. |
| `hxd-registrar` | The identity registrar (`docs/identity-registrar.md`): handles and their lifecycle, attestations, the records it publishes (revocation, rotation, freeze, device epoch), the issuance log and stats, key backup's envelopes, salts and per-handle lockouts (§9), rate limits and replay, the operator's freeze, revoke and recover. Signed bytes in, signed bytes out; no HTTP, no roster, no account table beyond the reserved names it is handed. Its `RegistrarStore` trait, an in-memory store and the conformance suite live here. |
| `hxd-store-sqlite` | The durable store for the private-message inbox, chat history, news, the moderation trail and the bans: one SQLite file, WAL checkpointed by a thread and a connection of its own (never inside a commit, and one checkpointer to a file), public chat's log on a connection of its own beside the others' (`open_beside`), the schema and migrations of `docs/private-messages.md` §5, `docs/news.md` §4 and `docs/moderation.md` §7, the emoji catalog (`emoji.rs`), the core file's `store_meta` and what any file holds of core data (`meta.rs`), and the conformance suites both stores of each kind are run against. Behind `hxd-core`'s `MessageStore`, `RelationshipStore`, `ChatLog`, `NewsStore`, `ModerationStore`, `AvatarStore`, `EmojiStore` and `AccountStore` traits, a commit of the last on a connection of its own (`open_for_commits`); the in-memory stores beside them in `hxd-core` are what the domain tests use. The registrar's store is here too, in a file and a schema of its own. |
| `hxd-push-webpush` | The push sender (`docs/webpush-gateway.md`): a VAPID keypair and its RFC 8292 token, RFC 8291 payload encryption, RFC 8030's headers, the destination check a client-chosen URL demands, and a per-origin circuit breaker. Behind `hxd-core`'s `NotificationGateway` trait, reading the devices out of its `PushStore`, and knowing nothing about Hotline. |
| `hxd-push-uniqush` | The second gateway (`docs/push-notifications.md` §4.1): a uniqush-push sidecar over TCP with its token or over its Unix socket, the mailbox as a subscriber (`subscriber.rs`), the store's rows kept as the record with uniqush's copy subscribed, unsubscribed and pruned in step by a task of its own, and the in-process sender's payload, collapse key and breaker. Behind the same trait and the `uniqush` Cargo feature, chosen by `[push] gateway`. |
| `hxd-feeds` | The feed reader (`docs/news-feeds.md` §5, §7): the fetch, through `hxd-fetch`; the parse of RSS, RDF, Atom and JSON Feed into items oldest first, each known by a hash of its identity; and the conversion of a feed's HTML into markdown that holds none, over a tokenizer and a stack it bounds itself. Hands its caller normalized items and knows nothing about Hotline. |
| `hxd-fetch` | The outbound GET to a URL the operator chose (`docs/news-feeds.md` §4), for feeds and, by `docs/identity-records.md`, registrars: conditional and bounded in time and in bytes after decompression, a URL on the local network fetched as configured and any other's every hop of a redirect resolved once and checked by the push sender's classifier before it is connected to, and a proxy only when one is configured. |
| `hlid` | The identity tool: `init` (a whole identity in one command, into `$HLID_HOME`, which every file flag falls back to), keygen, device certificates, cards, attestations, `inspect`; `auth` runs the challenge binding against a server; `tunnel` listens on a local port for a classic client and carries it to `/trtp` over WebSocket with the user's device key (spec §11.1), and on the port after it for the client's file transfers and banner, carried to `/htxf`; `register`, `revoke` and `rotate` talk to a registrar, `devices reset` publishes a device epoch past the highest any registrar holds at each the identity is registered at, and `cert` mints at the floor kept in `holder.json` (`devices.rs`), and `backup` and `restore` keep the identity key there sealed and bring it back. |
| `hxd-testclient` | Scripted clients for the server's own tests: the classic wire over TCP or TLS, framed with the pinned `hxproto` rather than the server's framer and read through a buffer so a timeout cannot cut a frame, with the instant messaging extension's requests built and replies read by `hxproto`'s own (`messaging.rs`), and the ng wire with every event's seq checked as it arrives. Both keep what arrives while they wait for something else. Shared by `hxd-load` and the e2e suites. |
| `hxd-load` | The load harness (`docs/load-testing.md`): scenarios from TOML — the login storm, public chat, the slow consumer, churn — open-loop, timed from when each thing was due, with the server's invariants checked under load and a JSON report. `hxd-load accounts` writes the accounts churn logs in to. Its `tests/` run each scenario small against a real server. |
| `hlrelay` | A relay (`docs/hotline-ng-auth.md` §10.2, `docs/relay.md`): discovery, `/trtp` and `/htxf` in front of a classic server that has never heard of Hotline-ng, each socket copied to a TCP connection of its own. Knows nothing about the bytes it carries and does not authenticate. |
| `hxd` | The binary: config, wiring, the core file and where each store is placed beside it, the one resolver of every store's path, the start's checks of each separate store against the core file, its replay and run ids, the lock a running server holds, and `hxd store recreate` (`store.rs`), the HOPE secrets' key file and `hxd hope clear` (`hope.rs`), the ng sweeper task, the voice media pump, the news feed poller (`feeds.rs`), `HXD_DEBUG` tracing, the operator's commands (`hxd account` in `accounts.rs`, `hxd role` in `roles.rs`, both through the running server's admin socket or direct to the core file in `admin.rs`, `hxd ban` and the rest of moderation in `moderation.rs`, `hxd link` in `link.rs`, `hxd room` and the rooms file in `rooms.rs`, `hxd emoji` in `emoji.rs`, the accounts' import at a core file's first start in `import.rs`, which renames the accounts directory, the roles file and the identity successors file `.imported` (SIGHUP reads none), `hxd identity successor` and `handover` and the files the server key's handovers are served from in `handover.rs`), the classic wire's device proof checked by the ng port's identity state (`device.rs`), and behind the `metrics` feature the recorder `GET /metrics` renders (`metrics.rs`, `docs/metrics.md`). Its `tests/` hold the e2e suites. |

`tools/ng-client.mjs` is an interactive ng test client (Node 22+, or
`npm install` in tools/ for the `ws` fallback) — `/drop` exercises
detach/resume, `/msg` PMs by nick or uid.

`Dockerfile` and `docker/` are the operator's image: `entrypoint.sh`
writes a config from `HXD_*` variables at each start unless one is
mounted, and `docs/docker.md` lists them. A config key worth an
operator's variable gets one there. `.github/workflows/docker.yml`
builds the image on every PR and runs `docker/smoke-test.sh` against
it; a merge to main then publishes it to GHCR.

## Invariants that matter

**The domain is UTF-8 and wire-free.** A legacy connection's encoding
exists only at `hxd-session`'s edges, and every text field crosses them
through the connection's `TextEncoding`: Mac Roman, or UTF-8 when the
client negotiated Text-Encoding (capability bit 1). Mac Roman converts on
ingest (injective, so legacy-origin text round-trips exactly) and converts
with `?`-for-unmappable on egress; either way the wire's byte caps (31 for
a nick) apply *after* conversion, at a character boundary. Inbound, a
login, password, nick or subject is capped in characters, so one typed
on either wire cuts at the same place. A body leaves with that
connection's line ending (CR or LF) whatever the sender used.
Credentials are canonicalized to UTF-8 from the connection's encoding
before any auth backend sees them, and a HOPE proof is checked against
the stored password encoded back the way the client typed it
(`docs/hope.md` §2). Never let a wire type or encoding leak into `hxd-core`'s API; that separation is what makes
the ng frontend (and any future one) possible. Identity objects are
`hl-identity`'s: `hxd-core` holds them and checks them through that
crate's API, where the store they are checked against is, and never
checks an object's signatures or structure by a rule of its own. New kinds
of identity object wait until Hexline and `hl-identity` settle, because
each adds work to revocation and rotation; try something local first.

**Presence is user-scoped, not connection-scoped.** A `UserSession` owns a
uid, a serial, and a seq-stamped outbox; transports attach to it. Legacy
socket death calls `end_session` (old behavior exactly); ng socket death
calls `connection_lost`, which detaches if policy allows. Detach policy:
`can_detach` is per-account (`[extra]`, default = has-a-password — guests
never detach), detached sessions are capped per source address, and
kicking a detached session must end it directly — there is no connection
to observe the `Kicked` event.

**A change of state that touches more than one row is one store
operation**: one transaction in the SQLite store, one lock hold in the
memory store, with a conformance case run against both. In new and
changed code, a domain sequence of separate writes that must all happen
is a defect, not an ordering to get right. The one exception is a write
to a pure cache, if the real state is safe wherever a crash could fall
between the two and the PR says so. A friendship ends only
through `end_friendship`, `drop_presentations` or a rotation's merge
(`rotate`).

**Relationship state is written under `Core::friend_writes`**, a claim
and a rotation too: the store op, the roster's friend sets following it
and what it tells, in one hold, so no act finds the store moved and the
roster not. An act asks under the hold whether its session is being
ended (`Core::friend_act`), as a send does under `flushing`, so a
rotation that ends its sessions under the one and then takes the other
leaves none of their writes behind; and whether its account still
links the key it acts under, from the accounts' view, which every change
of a link swaps under the hold. A rotation holds `rotations` from
start to end, so none of its destination onward lands while it moves
anything. Locks go `account_writes` (an account write or delete, an
unlink, a link and a rotation from start to end hold it), then the
rooms' writes, then `rotations`, then
`friend_writes`, then `ban_writes`, then `flushing`, then
`pm_reacting`, then, on the store, `Accounts`' `anchor_writes` (a
commitment written), then its `writes`, which a
delete and a change of a link take under `pm_reacting`, then a room's
serial, then the install lock, then the roster
or a store (the publication lock read beneath it); nothing holding one of
those takes `friend_writes`. A step that must share its caller's hold
takes the guard (`FriendWrites`). But for a rotation's, a link changes
only through
`Core::account_link`, `account_unlink`, `account_create_linked` or
`operator_account_import` (`linking.rs`), one commit with what the core
keeps under the login or the key. Friendship work a step leaves undone is
a row of the store (`RelationshipStore::owe`), moved by a rotation with
the rows it names, and ends only when a sweep or the step that does it
finds it done, or what owed it lifted; the core keeps only when each is
due. Every drop, owed or named now, reads what owes it under the hold
just before it runs, so a link written or a list replaced first makes
it moot, and one whose cause cannot be read is neither run nor ended.
An account delete holds `friend_writes` through its one commit, which
takes the account with everything the core file keeps of it, until its
sessions are ended. What the separate stores keep goes by the purge jobs
of that commit; its login and key are free at once, since every write,
mailbox-keyed read and job of an account made or linked under them
queues behind those jobs.
A write naming another account found before the hold reads under it
that the account still stands (`Core::still_account`). A revocation list is installed, and what it drops swept, under
`friend_writes` too (then the publication lock `revoked`, then the
roster): no sweep reads one list and writes under the next.

**Outbox seqs are gapless.** Every event a session should see consumes a
seq, including events the ng protocol can't express yet — those become
placeholder frames, never holes, or resume's `last_seq` accounting breaks.
Buffer overflow marks the outbox broken and resume answers
`resync_required`; it never silently gaps.

**Frame the legacy read stream by `len2` (DataSize), not `len`
(TotalSize)** — a lesson gtkhx paid for against fragmenting servers.
Clients never fragment, so `len != len2` is rejected outright. Size caps
mirror mhxd's.

**mhxd is the behavioral reference** for everything a 1.2/1.5 client can
observe: the login/agreement dance, server-side chat formatting (the
`\r%13.13s:  %s` and `\r *** %s %s` forms, byte for byte, empty tokens
skipped), user-list payloads, task-reply conventions (replies echo the
request trans; pushes count their own). GtkHx vendors it for cross-reading
in its development tree. Where we deviate on purpose — real access bits in
SELFINFO, readable task errors, acked broadcasts — the site says so.

**Video is layered on voice, never beside it.** One peer connection, one
UDP port, one room, one SDP path: video adds media sections to the voice
session and reuses 602/603/604 for every renegotiation. What it adds is
publication control and a status notification. Two rules carry the
weight, and both are load-bearing rather than stylistic. **Nothing is
delivered unasked** — a peer receives a publication only while it holds a
subscription to it, so a voice-only client is not a special case the
forwarding path has to remember to exclude, it is a peer whose
subscription set is permanently empty. And **inbound video is keyed by
the SSRC the answer declared, never by mid**: a camera and a screen from
one participant are the same codec at the same payload type on one
bundled transport, so there is nothing else to tell them apart and an
answer that omits `a=ssrc` costs that publication rather than being
guessed at.

**An image is a handle, and a handle is an authorization.** Bytes never
travel inside a chat transaction on either wire: an upload is
canonicalized — decoded and re-encoded by this server, so stripping
metadata is a property of the construction rather than of a filter that
could miss a chunk type — and what a chat line carries is an opaque
handle. Who may fetch it is **fixed when the line is relayed**, as
principals rather than uids (a `(uid, serial)` session for chat, a
mailbox for a private message, so mail read tomorrow still resolves),
and the set may narrow but never widen — the one exception being a
moderator judging a reported image. Attaching a handle asks whether
*this session* uploaded it; fetching one asks whether this principal was
shown it. Getting those two questions confused is how an image reaches
someone who was not in the room.

**The access bitmap is shared wire vocabulary; don't squat on bits.**
Reserved bits stay reserved (fogWraith allocates upward from 55).
Server-local policy that never crosses the wire goes in an account's
`[extra]` keys instead (`can_detach`, `set_subject`; `hxd account extra`).

**Session-token trust is `(uid, serial)`.** uids recycle; serials never.
Tokens are CSPRNG bytes stored as SHA-256, compared in constant time. The
registry never holds its lock while calling into the core (copy out,
release, consult, reacquire) — keep it that way.

**A session must never outlive its transport silently.** Any handshake
send failure after attach routes through `end_session` (login) or
`connection_lost` (resume). A ghost on the roster with a dropped receiver
is the bug class to fear here. And a connection's task holds
`Core::hold`'s guard from the moment it has the session's `Events`, so a
panic that unwinds past those calls still lets the session go; a new
frontend holds one too.

**A login attaches only as its account stands then.** The account a
login read goes to `Core::attach` with its stamp (`StampedAccount`, from
`authenticate_stamped` or `find_by_fingerprint_stamped`), and is held
under the roster lock against the accounts' view (`Accounts::admits`):
one gone, with a credential changed or linking another key is refused,
and any other change is given to the session there. An account write
swaps the view before it tells the roster, so no session misses it. A
change of a link ends, in its install, every session of the account
under another key than it links now, so a session acts only under its
account's mailbox; one proving the device that links, not yet announced,
is spared until its proof is answered. A new login path passes the
account and the stamp it read: an account with no stamp is refused, and
only the system's own session has no account.

**A session stands on the device token it logged in by, or was issued**
(`accounts::tokens`), for its whole life. A token is issued before its
session attaches, and the attach asks whether it still stands; what
takes one, or raises the floor of the key its account links, ends its
sessions in the same install (`Core::end_signed_out`). A new way for a
token to go calls that too.

**A client that will not drain is disconnected, not buffered for.**
Everything held for a connection is bounded: an attached session's
channel (`LIVE_QUEUE_CAP` events or `LIVE_QUEUE_BYTES`, whichever comes
first, weighed by `Event::weight` — past it the domain closes the
channel and signals the connection, and the frontend drops it as
`slow_consumer`, mid-send if need be), the classic writer's queue
(bytes), and each classic write (no progress for a minute). One client
that stops reading must cost the server a bounded amount and everyone
else nothing; `crates/hxd/tests/slow_consumer.rs` is the check. And a
bound per connection is that bound times the connections, so the
live channels, the classic writers' queues and the detached sessions'
buffers also draw a `Share` of one server-wide `QueueBudget`
(`hxd_core::budget`, `[server] queue_budget_mb`): past it, a queue
holding more than the queues do on average is dropped the same way,
and a detached buffer breaks. A new queue that can grow with a
client's backlog draws on it too. Two corollaries. A lag is the *connection's*, not the session's: `Events`
carries it, and `connection_lost_from` refuses a connection that has
been taken over, so an old connection never detaches the new one. And
no domain operation may push a session anywhere near the cap in one
go: a purge of thousands of lines sends nothing to a wire that cannot
show redactions (`Transport::redactions`).

**One address is held to so many connections, and so fast**
(`hxd_core::limits`, `[limits]`, mhxd's `nospam` defaults): a
`ConnPermit` from `Core::admit_connection` is held for the life of every
connection that can carry a session, taken where the classic wire
checks bans (plain, TLS and the `/trtp` tunnel alike; on the TLS port
at accept, so the handshake is counted) and at the ng upgrade, before
its token is redeemed, with the client's address as trusted proxies
give it. An IPv6
client is its /64; loopback is exempt by default. A new listener that
carries sessions takes a permit too. **An address counts a connection
only until it logs in**: carrier-grade NAT puts many people behind one
address, so a login or resume that makes a connection a person's
(`is_person`) moves its permit to its account's count
(`Core::admit_account`, `Core::admit_resume`, after the credentials
and the bans and before the attach), giving the address back its place
but not its reconnect charge, and spending one of the account's too, so
a login goes no faster than the slower of the two rates; past
`connections_per_account`, or past the account's rate, the login is
refused with a reason on both wires. The ng port's per-address place rides along (`ConnPermit::carry`)
and goes with it. Guests stay their address's. A new login path moves
the permit too. And one session talks so fast,
wherever it connects from, on mhxd's budgets: past `chat_lines` lines
of chat in a window, every line of a send counted, it is kicked and its
room told (`Core::chat_flood_check`, in the chat paths); past
`spam_points`, which every request spends at the price mhxd's table
gives its transaction, it is kicked and banned
(`Core::spend_spam`, called by each frontend before it acts on a
request; a new frontend or an ng request with a classic counterpart
calls it too). A session already kicked is refused, never kicked
again. An account that `can_spam` is held to neither. Most ng requests
have no classic counterpart to be priced by, so an ng session is also
held to a token bucket (`ng_requests`, `Core::spend_request`, kept
with the session so a resume does not refill it), each request
spending the weight `request_weight` in `conn.rs` gives it; a request
added to the dispatcher gets a weight there, and one the bucket cannot
pay for is answered `rate_limited` with `retry_after`, a delay and
never a kick. One account's news posts are held to `news_posts`
(`Core::news_post_reserve`, taken before an ng post and given back if
it is refused; `Core::news_post_counted`, after a classic one), which
the classic wire's posts count toward and are never refused by: that
wire keeps mhxd's rules. `can_spam` exempts from both, as from the
budgets. A wrong password counts against its address and the login it
was for, and against its address alone under a looser ceiling,
whichever wire or route it came in on (`Core::login_attempt` before,
with the login as the client sent it, `Core::login_failed` after); a
new path that checks a password does both. Every connection to
the ng port holds places in that port's own counts (`HttpLimits`) from
accept, in the socket itself so an upgrade carries them.

**Past capacity a login is refused, not queued.** Every login costs
everyone present a join and later a part, so a server admitting logins
faster than it can tell the room about them falls further behind with
each one. `Core::admit_login` bounds the logins in progress
(`[server] logins_in_flight`, a quarter of it per address until the
login is known to be a person's — `LoginPermit::logged_in` — `[limits]`
exempt addresses aside), from the
login request to the join, so a client slow to send one holds no place;
past it both wires refuse at once as busy (`rate_limited` with
`retry_after` on ng). A 1.5 client that answers the agreement before
joining joins outside the bound. A new login path takes a permit too.
And a connection writes what is already queued for it in one go, one
being sent a trickle of events at most every couple of milliseconds
(`COALESCE`), because one write per event was most of what a storm
cost; a task reply never waits.

**Public chat is committed in groups, a room at a time**
(`chat::ChatCommit`): the lobby, and each room (`docs/chat-rooms.md`
§3), has a queue and a serial of its own — the lobby's `chat_commit`
and `log_serial`, a room's `Core::room_channel`. A line joins its
room's queue, and whoever finds no commit under way there logs
everything queued in one transaction and relays it in order under that
serial, then hands the lead on. Queue order is the order a room's lines
are logged and heard in, so ids ascend within a room; across rooms
nobody can tell. Anything else that must fall between two lines (a
redaction, a purge) takes the serial of the line's room, between
batches, one room at a time. Only the lobby's lines cross a link, and
a room's go to its members alone, its images authorized to them. A
classic session hands over the public lines it has already read
together (`Core::chat_public_all`), so a sender that got ahead of the
log catches up in one commit; a run stops short of an event handed to the
session and of the line that would spend its last spam point, so what
was sent before a kick is heard before it.

**Reaction state changes at one desk** (`reaction::desk`), as public
chat commits a room at a time: every write to the log's reactions and
every change to what is announced from is an op queued there and
applied in order by whichever caller finds none being applied. Locks
go a room's serial or `friend_writes`, then the desk, then the roster,
then a store: nothing waits on the desk holding the roster (what a
caller under it must tell the desk is buffered or posted, never waited
on), an op never takes a serial or `friend_writes` nor waits on the
desk itself, and ops are short, because a caller waiting on one may
hold a room's serial or `friend_writes`, so a long piece of work, a
purge's tombstones, is many ops. A new write to reaction state is an
op there too, except a stored private message's, which the inbox store
keeps and which changes under `Core`'s `pm_reacting` instead:
`flushing`, then it, then the roster or a store, one at a time, and
never the desk. A flush holds it from its read of
the reactions its `msg`s carry through their delivered stamp, so a
reaction rides the `msg` or is told after it.

**`assert!` over `debug_assert!`** for wire invariants — release builds
must not skip them.

## Testing

Three layers, all `cargo test --workspace`:

- **Unit** tests live with their crates (roster/outbox semantics, access
  bit numbering pinned against mhxd's constants, account parsing, frame
  round-trips).
- **E2E** suites in `crates/hxd/tests/` drive *real* servers on ephemeral
  loopback ports: `login.rs` (legacy login/presence/agreement),
  `account_store.rs` (accounts served from the core file: an install
  the file backend wrote imported at the first start and renamed aside,
  every read answered as the files answered it and every account
  logging in on both wires and by HOPE as before, every refusal told
  alike, a refused import changing nothing, a start stopped before its
  renames finished by the next, a new install's guest made once,
  `[store] path` required once the accounts are in it, and every
  operator's write before the import refused as due and writing no file;
  cases of
  `accounts.rs`, `identity.rs` and `portable_friends.rs` that write
  accounts run again on it, in each file's `on_store`; and the
  successors file imported once, a line that is no text or a failed
  commit importing nothing, and a rotation that left its account behind
  imported unfinished),
  `accounts.rs` (the 1.5 user editor and the ng `accounts` family: each
  act under its bit, an administrator outranked by an account it would
  touch, an edit keeping the file's comments, a change reaching the
  account's sessions on both wires, `[extra]` policy no edit may give
  away, the classic editor leaving the bits above its tier as they
  were, a role's grants reaching its holders at login and an `hxd
  role` or `hxd account` edit reaching them over the admin socket,
  a role given with `/role` only by someone holding what it grants and
  reaching its holder on both wires and in Get User Info, a classic
  save leaving a role changed while the editor was open as it is, and
  an ng client reading the roles, who holds them and an account's own
  keys, and seeing a role given on the classic wire on its roster, and
  a role made, changed and deleted on the ng wire only within what its
  editor holds and never while someone it could not edit holds it,
  its holders told on both wires, `roles_changed`, and the file's
  comments kept, an ng editor giving roles and writing an
  account's own keys as sent, and past `bulk_rows` changed rows an ng
  client told to sync while a classic one hears each),
  `tls.rs`
  (the legacy wire over TLS beside a plaintext client, and HTXF on the
  TLS transfer port, keys agreed by the hybrid with a client that has it
  and by X25519 or P-256 with one that does not), `chat.rs` (chat/PM/moderation over the legacy
  wire, and the private-chat caps), `ng.rs` (the WebSocket
  frontend, **including cross-frontend scenarios** — a scripted 1.5 client
  and a WS client on one server, chat and PMs crossing both wire eras,
  detach showing as the away color, resume replay), `identity.rs` (the
  identity endpoints, a login proof held to the host it was made for,
  linking, the `/trtp` tunnel, anchors, a server key handed over by
  `hxd identity handover` and followed as a client follows it — a real
  server per case with its own accounts directory), `media.rs` (inline
  media on both wires: the capability echo and its limits, single-shot
  and chunked upload, sliced downloads, a capable and a classic client
  in one room, a photo crossing each way, and a revocation),
  `file_management.rs` (New Folder, Delete, rename, Move and comments
  on both wires against one local area: each kind of entry under its own
  bit, Set Info changing only what differs from what was shown, drop
  boxes and aliases out of reach, a drop box behind a wire name cut
  short of saying so, a folder holding a drop box kept from an account
  that cannot view one, an act refused before any lookup to an account
  with none of its bits, folders nested too deep on either wire, a
  read-only area refusing it all),
  `avatars.rs` (a picture set on either wire and shown on the other,
  GIF Icons' probe and Icon Change, an account's avatar surviving a
  restart, a guest refused on both wires until its file allows it, the
  interval outlasting a reconnect, the icon list rationed, and an
  identity's avatar aged out of the database), `emoji.rs` (the catalog
  `hxd emoji` writes beside a server built from a real `[emoji]`, served
  once it rereads, kept across a restart, and its refusals said),
  `emoji_classic.rs` (capability bit 20 from a real `[emoji]`: confirmed
  beside bit 1 alone with the catalog's numbers, 713 whole, by what
  changed since a revision and paged past one reply, 714's image and
  its `NoSuchEmoji`, 716 refused `NotAllowed`, a reread told to bit 20
  alone as one 715, refs on 105, 108 and 810 kept as the catalog names
  them, dropped from a sender without the bit, heard on 106, 104 and
  811, in a private chat and paged on 700 by bit 20 alone, an instant
  message's kept while it waited and a request's until it was
  approved, and a redaction and a purge taking them with the words),
  `emoji_ng.rs` (the `emoji` capability from a real `[emoji]`: its
  block for a login that declares it, `emoji_list` whole, by delta, past
  a forgotten revision, paged, an animation's, and free of spam points,
  one `emoji_changed` a reread, a login among rereads never left behind
  the store, a resume's replay and the catch-up after
  `resync_required`, `GET /emoji/{hash}`'s headers, 304, 401, a
  removed image's 404 asked as if cached, and its own rate apart from
  the avatars', and refs on `chat` and `msg` kept, refused as
  malformed, heard by the declaring readers alone on lobby and room
  lines, private and instant messages, `history`, `inbox` and
  `requests`, crossing to and from a bit-20 classic client on 106, 104
  and 811, a repeat's the first line's, and a redaction taking them),
  `nick_colors.rs` (Colored
  Nicknames: a client that sends a color is sent everyone's, in rows,
  changes, self-info and private chat joins, one that never did is sent
  nothing new, a color masked to RGB and one of the wrong size ignored,
  an ng client sees a classic user's color, and a user who chose none
  drawn in their highest colored role's), `pronouns.rs` (pronouns
  set with `/pronouns` on a server built from a real config: a
  `pronouns:` line in Get User Info for a reader whose encoding keeps
  the value, in Mac Roman and in UTF-8, and no line, the text as it
  was, for someone with none, a hand-edited value the server would not
  have written and a server with `[server] pronouns = false`; nothing
  else sent for a change; a value refused whole, a guest and `[extra]
  pronouns = false` refused, the interval spent by a change alone, a
  set priced as a User Change, and both account editors leaving
  `[profile]` as it was; and on the ng wire, `pronouns` on the `user`
  object from the login reply on, a value set on either wire heard on
  the other, a change a `user_changed` with no `account_changed` and no
  seq skipped, and the `pronouns` request refused as the command is,
  `not_available` where none are shown; `link.rs` has a ghost's),
  `lookalike_nicks.rs` (a nick ending in `bot_suffix` shown to classic
  clients without it and to ng ones as set, at login and on a change
  from either wire), `banner.rs` (the banner push after the agreement, and a
  banner file fetched over HTXF once per login), `inbox.rs` (offline
  private messages across both wires: queue, flush at login, resync,
  blocks, retention, the sender's daily quota refusing only
  what would have to wait, and a message named by one reference for
  sender and recipient and paged by its mailbox's own cursor), `news.rs` (threaded news on
  the ng wire: the tree and its containment rules, threads in reading
  order and paged both ways, references and backlinks, tombstones, who
  hears that the news changed and who hears that it is theirs, following
  and muting, a timeline merging the categories a reader follows, marked
  seen without reaching a thread it never showed and priced as a search
  — and on the legacy wire: a scripted 1.5 client walking
  the tree an ng client built, reading both parts of a markdown article,
  posting and keeping house, and a 1.2 client reading the flat category,
  posting into it and hearing its push, read from the store once
  however many classic clients hear it; the news ceilings refused
  on both wires; a feed's category read-only on both wires, a feed
  polled over HTTP read on both and followed through an edit, and
  `hxd news feeds`), `moderation.rs` (the acts and
  reports on both wires against one database: a redaction blanking a
  rendered line and paging as a tombstone on 700 and `history`, a
  revocation and its refused re-upload, a kick with a purge across the
  log and the news, the ladder, a report reaching a legacy moderator
  from the system account and an ng one as an event, `/report`, and a
  reported image outliving its TTL for the moderator), `bans.rs` (`hxd
  ban` against a running server's database and SIGHUP, a banned login
  refused on both wires, and a ban outliving its server), `rooms.rs`
  (rooms on the ng wire: made, listed, joined, talked in and paged, a
  room an outsider may not see answered as one that does not exist on
  every request naming it, a read-only room, an archive parting its
  members, a client that never asks about rooms told nothing of them,
  a redaction reaching a room's readers alone, and a resync catching
  up per room), `rooms_classic.rs` (rooms for a period client: `/join`
  to the system account and the invite it sends, 115's reply and the
  line after it, a room talked in with an ng client, a room out of
  sight answered byte for byte as a chat that does not exist, the
  read-only and removal notices, the lobby notice once a day and never
  to ng, a `/join` from ng joining at once, and a client that joins
  nothing hearing nothing of rooms), `replies.rs` (`re` on the ng
  wire: a reply to a line, a message and an instant message heard with
  it by readers that declared `replies` and as text alone by the rest,
  one across rooms or conversations refused, a dangling one kept,
  `history`'s `ids` under the reader's checks and its bound, and a
  redaction taking a reply's target with its words), `reactions.rs`
  (`react` on a lobby and a room line, counted per account and shown on
  `history` to readers that declared `reactions` alone, the caps, a
  guest and an account that may not chat refused, the per-account rate,
  and a redaction and a purge taking them; `reactions_changed` heard
  live in one batch by the readers that declared it, a room's by its
  members alone, a moderator's clear, an instant message's reaction
  reaching its party and not a stranger, and a batch held for a
  detached session replayed at its resume; `reactions` answering the
  lines a reader could have read in the order asked, who reacted by
  the nick each reacted under, and priced by its targets; and a stored
  private message's: answered `{}` whatever became of the reaction,
  kept with the message and shown on the recipient's `inbox` row to a
  session that declared `reactions`, read back by the sender with who
  reacted, dropped for a stranger, a block either way and an instant
  message's reference, the sender's view the same for a read and an
  unread message until its window ends and gone after while the
  recipient's kept row takes reactions, a retry of a read and pruned
  message answered as delivered, lines and messages answered together
  in the order asked, no `pm` target without an inbox, a change told
  to both parties' sessions but the reactor's, one to a waiting message
  riding its `msg`, one held for a detached party and replayed, the
  recipient's past the sender's window told to the sender not at all,
  and a moderator's purge taking a person's and telling both parties;
  and a server emoji as a key on all three, by its id through a rename,
  shown to a reader that did not declare `emoji` and refused from it,
  held to the caps as any key, `no_such_emoji` once removed or never
  added, asked after who may react and before the rate, while one made
  already is kept and may be taken away, kept
  across a resume, and refused on a server serving no catalog, which
  still shows those it kept), `reactions_classic.rs` (capability bit
  19 from a real config: confirmed beside bits 1 and 17 where the core
  keeps reactions, with its targets and caps, instant messages only
  beside bit 6 and stored messages where there is an inbox; 710 on a
  lobby line and on a room's as kind 4, a private chat's and kind 4 on
  chat 0 no target, held to who may react, the caps apart, the rate and
  a removed server emoji, and a moderator's clear recorded with its
  fixed reason; 711 in one batch a room to the readers with the bit and
  across to the ng wire and back, a line said before a restart told
  after it, a redaction telling it nothing and a purge as summaries;
  an instant message's reaction told to its other party as a change,
  across the wires too, kept for an absent one until
  a Get Roster from a session with the bit, refused to a stranger, and
  made by a messenger session that may react to no line; 712 in the
  order asked, what could not have been read left out, who reacted by
  the nick it reacted under, and priced by its targets; 700's
  sub-fields beside the emoji refs; 717 answered with no type; a stored
  message's reference on the 104, live or after it waited, and on the
  108 reply to a session with the bit alone, none past the sender's
  quota or on an instant message handed over as mail, a reaction to one
  answered alike whatever became of it and told to both parties on both
  wires but the reactor's session, the sender's view ending with its
  window, and what a waiting message gathered told after its 104; and a
  session without the bit, one with bit 6 among them, sent the same
  bytes throughout, private messages included),
  `replies_classic.rs` (capability bit 18 from a real config: confirmed
  beside bits 1 and 17 wherever there is Structured Chat, its targets
  following `[history]`, bit 6 and `[inbox]`, and 717 answered with no type and at
  its own price under it alone; a reply on a lobby line, a room's as kind 4 and
  a private chat's, heard by readers with the bit as the entry's
  sub-field on 106, the sender's echo too, and by ng as `re`, and from
  ng back; one to a line nobody keeps heard on ng as the text alone;
  each structural drop relaying the line without it; 700's sub-field
  in type order between media's and reactions', a tombstone bare and a
  reply to a redacted line keeping its target; 700 by line id answering
  the lobby's lines among them under the reader's checks, a tombstone
  as one and cursors ignored, refusing 51 ids and a room, leaving the
  highest past one frame to ask for again, under the history rate, and
  paging a session without the bit; a 700's refusal carrying its reason
  code to a session with bit 18 alone, the rest sent the text as ever;
  a stored message's
  reference to a session with bit 18 alone, told no reactions after its
  104; a private message's reply naming a stored message on 104, live
  and after it waited, whoever's message it names, crossing to ng and
  back, one not stored dropped, and a kind its reader was not offered
  not sent it; an instant message's reply naming either party's message on
  811, live and after Get Roster, crossing to ng and back, one
  naming a third party's dropped, and ng's naming a private message
  heard as kind 5; and a session without the bit, a
  period client, one with bit 17 alone and one with bit 19, sent a
  reply, an instant or private message's too, as its twin without one),
  `structured_chat.rs`
  (capability bit 17 from a real config: a period client's and an ng
  client's frames the same with the bit offered or not, a live entry
  the same bytes as its 700 entry, Mac Roman and UTF-8 entries, an
  emote, a private chat's ephemeral ids and a late joiner's, the lobby's
  without history, a line to one session numbered 0 from the system
  account or nobody, a kick notice naming the kicker, and the echo of a
  sender that may not read the lobby, and with `[emoji]` serving a
  catalog every client without bit 20, bit 17 or not, sent the same
  while a sender with it sends refs; `link.rs` has a ghost's) and
  `registrar.rs` (the registrar built from a real
  `[registrar]` section: discovery under its own host only, handles,
  rotations published under both keys, a reset published, its retries
  answered where the identity stands, a reset device's revocation
  refused and the superseded reset gone from the full list alone, a
  card's commitment and a
  lookup naming it after a restart, a held rotation refusing another
  until `hxd registrar publish`, invites from
  the file and the command, a weak or wrong code refused alike and
  charged to its address until a right one is refused as it is, the
  operator's commands on the running
  store, `hlid register`, `revoke` and `rotate` driven as a user
  would, `hlid devices reset` across two registrars, the one behind
  brought to the epoch, one past its daily limit reported and a rerun
  the next day resetting once more, another device's certificate named
  with `--cert` left as it was, a registrar dropped with `--forget`
  left out from then on, `hlid cert` minting at the floor, and nothing
  reset with no registrar reachable, and key backup: an envelope put, found by its salt, fetched and
  opened, every miss one answer and every salt without an envelope a
  stable decoy, a guessed-at handle locked out until the clock moves
  or `hxd registrar unlock`, a
  put refused for another registrar and an identity that may not, the
  envelopes gone with a revocation and a rotation, and `hlid backup`
  then `hlid restore` bringing back the same identity by passphrase and
  by recovery code; and at a verifying server a certificate below a
  reset's floor refused at `auth` with the floor, at a login after it,
  on file, at a token's redemption and at Prove Device, its sessions
  ended on both wires and their resume told the floor, the lists held
  refusing it while the registrar is down, a certificate at or
  above the floor, or with no reset, let in, a device revocation its
  signer's reset voids dropped, and the push registrations below the
  floor taken), `signed.rs` (signed lines and messages signed with a real
  device key: a line heard with its signature on the ng wire and as an
  unsigned one's text on the classic, kept across a restart, signed
  again and answered as itself, and refused under its id with other
  words, in another room or after an unsigned line; every check of
  ingest refused by name; a line and a message carrying emoji refs
  beside the signature; a message delivered, queued and listed with
  its signature, refused under an id sent to someone else, and
  reported from the inbox and pasted, as a line, a detached message or
  a whole one; a redaction moving the signature into the audit row and
  forgetting what the line said; `signs` on the roster lost by a resume
  that leaves it out; a signed article listed with its signature, read
  as text by a period client, kept across a restart, answered as itself
  when signed again, refused under its id with other words, and its
  signature moved to the audit row by a moderator's delete; every check
  of a signed article refused by name; a room that requires signing,
  made so and never unmade, refusing an unsigned line
  `signature_required` or `read_only` by the gates, `may_post` false
  for a session that cannot sign, and a period client reading it as
  read-only, told once and its lines dropped; and a linked server
  offering none), `sealed.rs` (sealed messages sealed and opened with
  hl-identity's own API: a signed box and a deniable one reaching the
  device they were sealed to and not its other session, `device_cert`
  answering each device's own certificate and refusing by its rules and
  its ration, every check of a `msg` refused by name, a box held for a
  detached session and handed over at its resume, one sender held to
  its share and everyone to the whole, a certificate past its expiry
  sealed to no more, the placeholders a resume without `sealed`
  replays, the reports a deniable box and a signed one make at full
  length, and nothing sealed in any file of the database; and with
  persons on, a box for each device of a person opened by that device,
  a device joining between the fetch and the send told as
  `devices_changed` with the devices as they are, a client knowing
  nothing of devices sealing to a person with one and answered, and a
  message of boxes refused as malformed but from a `persons` client
  with one to as many as an account may connect, at most a request's
  worth, cap 0 included), `voice.rs`
  (voice signaling on both wires against a recording media layer: the
  capability and privilege gates, the chunk and JSON shapes, one room
  shared by a classic and an ng client, joins past a session's
  allowance refused on each wire while leaves never are, a burst of
  mute flips announced once with its final state, and with
  `[server] coalesce` a person's second device on either wire taking
  its place in voice under its row: the leaver told it is out, the
  watcher renegotiated and told nothing else, the mute kept, a camera
  ended with the watching of it, and a move whose join fails taking the
  person out),
  `friends.rs` (the friend family on the ng wire: two clients made
  friends, presence through the binary's flusher, instant messages
  with receipts and typing, one sent while away handed over at the
  roster read, one read as mail by a session not handed them naming its
  guid on its `msg` and its `inbox` row and reacted to as an instant
  message, a block reading as a missing account on every request
  naming one, a request listed, approved and answered, a span no clock
  holds refused, crossing requests, a guest's message by login refused
  by an account taking no requests, Invisible hiding presence alone, an account without the bit
  taking no part, a client that never declared the family hearing
  nothing of it across a resume until it asks, a server
  without messaging answering as before, and a classic client beside
  it all hearing nothing), `friends_classic.rs` (the friend family on
  the classic wire, its requests built and its replies read by
  `hxproto`: two classic clients made friends, presence through the
  binary's flusher, an instant message with receipts and typing, one
  sent while away handed over at Get Roster, and text crossing between
  Mac Roman and UTF-8; a block read as a missing account by 802, 803,
  805, 810, 822, 824 and 825, while 806, 807 and 812 answer as usual;
  a request listed, approved and answered, requests paged across
  frames with their dropped count said by the first page alone, a
  clearing that declines and deletes, and a span no clock
  holds refused; a roster past a frame going on in Roster Entries; a
  classic client and an ng client friends both ways; a bit-8 messenger
  on no user list on either wire, answered as nobody to 108, invites
  and kicks, refused the classic world itself, kicked for flooding
  without a word to the lobby, and its mail waiting for a visible
  session; 810 without `send_msgs` refused; bit 6 confirmed
  only to an account that takes part, never `admin` or `guest`, on a
  server with messaging; a guest's `/msg` refused, then a request
  approved with 830 and what waited heard at once; and a period client
  beside it all hearing nothing new),
  `portable_friends.rs` (portable friendships signed with real device
  keys: one made on a server and in place on the next once both
  present it, a withdrawal on one ending it on the other and refusing
  it there after, a revoked device's presentations dropped and brought
  back by the device that stays, a friendship taken before a device
  reset kept and presented again while one taken after it is dropped
  when the floor is learned and refused `reset` after, then remade by
  an upgrade offer from a device enrolled since, told to friendships
  sessions alone, one taken after a reset
  kept while its identity was away dropped when the server starts again
  and one taken before kept, an offer refused from a
  password session, under another device's signature or out of time, an
  unlinked identity's sessions ended, a block standing
  whatever becomes of its withdrawal, a rotation's record fetched and
  the friendship moved to the successor by an upgrade offer, and a
  login that never asks, a server without messaging, a password client
  and a period client answered as before; the domain's tests in
  `messaging::portable` take the gate through each act),
  `device_proof.rs` (Prove Device on the classic wire, from a real
  config and with real device keys: a device proved on the plain port,
  on TLS 1.3 with its exporter and on TLS 1.2 in its session's first
  announcement to an ng client, and one proved after joining told as a
  change; no challenge for a host the server is not or for the other
  listener's, and no proof for another session's challenge, a spent or
  a replaced one, another host, or an exporter missing, unasked for or
  another connection's; a clock's refusal told apart and every other
  said alike; one proof a session; `classic_proof = encrypted` taking
  TLS and a HOPE cipher alone; a proof with the card linking an
  unlinked account on an encrypted session, and linking nothing
  everywhere else; a client that never sets bit 14, and a server with
  no classic host, answered as before; and an account's proofs rated
  across its reconnects), `friendships_classic.rs` (portable
  friendships on the classic wire, from a real config, with devices
  proved by Prove Device and every object signed with real device
  keys: one made with an ng client and in place on the next server
  once two classic clients present it, its hashes in their entries and
  fetched by 834; one made between two classic clients, a withdrawal
  on one server ending it on the other, its `Removed` 801 carrying the
  withdrawal, and its presentation refused `Withdrawn` there after; 802,
  805, 803 and 806 answering `Stale` and `Withdrawn`, the removal and
  the block standing; a friendship taken before a device reset kept,
  and one taken after it told `Removed` with no withdrawal when the
  floor is learned and answered `AccountNotFound` after, then remade
  by an upgrade offer from a device enrolled since, told to bit-15
  sessions alone, and a request it made an upgrade told removed to
  the friend's sessions without bit 15 while its sender's stands; 834
  answering
  a rotation's record in chain order;
  bit 15 confirmed only beside bits 6 and 13 where a device can be
  proved, and never bit 13; a session without bit 15 sent plain
  requests and entries, answered 833 as unimplemented and its offer
  ignored, and a period client of a friend's account hearing nothing
  new; an upgrade offer answered `Accepted`, told to bit-15 sessions
  alone, waiting after Get Roster's reply and canceled alone by 803;
  803 naming its party by fingerprint; 806's withdrawal answered alike
  whoever it names; an unproved session's friendship acts refused and
  spending nothing; and presenting paced per account across reconnects,
  an empty request too, one past the bound refused before it spends,
  and none kicked for; and an identity guest's requests listed apart
  and answered by fingerprint to an ng session that declared
  `guest_identities` and a bit-15 one, and to no other),
  `device_tokens.rs` (device tokens from a real config: one given to a
  password login that asks, logging in without the password and after a
  restart, never kept in the database as told; a malformed one and one
  not good for the login refused, none counted as a failed login; none
  for a guest, an account with no password or one that may not detach;
  a logout, an ended device, a new password and an operator's sign-out
  each ending its sessions, a detached one's resume told `signed_out`; a
  logout and `device_end` the store cannot record refused with nothing
  ended, and a token issued too late to be told revoked; a kick leaving
  one and a ban refusing it while it stands; its thirty and ninety days;
  and a reset kept from before the start in force before one is issued;
  `identity.rs` has a login by key given none and a token refused where
  a password links),
  `limits.rs` (so many connections from one address across both
  wires, then a burst and a rate, a TLS handshake counted from accept,
  and an exempt address held to neither; a classic user's multi-line
  flood kicked once with the room told in mhxd's bytes, and a user past
  its spam points on each wire banned, the ng one refused `flooding`,
  and a burst of chat heard up to the line that spent the last point;
  an ng nick flood banned at User Change's price, a nick that changes
  nothing told to nobody on either wire, an account past its news posts
  told how long to wait, and the request limit answering `rate_limited`
  and then serving again, and still refusing after a resume; and Get
  Emoji's burst, then `RateLimited`, then its rate, never charged spam
  points; and a login finding every password check taken refused busy
  on both wires),
  `http_limits.rs`
  (the ng port's own counts: plain HTTP and a WebSocket past an
  address's connections closed unanswered, the ceiling on everyone's
  and the reserve an exempt address is kept past it, an idle
  keep-alive closed; challenges and avatar fetches past their rate
  answered 429; failed logins on every wire locking the address out of
  all of them until it earns one back, guesses made at once held to
  the same count, a request refused before its password is checked
  not counted, and a login with no password not held to it),
  `link.rs` (two servers linked by key mode over loopback TLS, a key
  either side did not configure refused, a peer removed on reload
  unlinked with its dialer stopped, a suspended one unlinked until
  resumed, `hxd link reset-id` refused while the server runs, a key
  changed on reload closing the link, bit 11 on the plain port or a key
  proof without it refused, a link confirmed no bit 18 or 19 where a
  user is,
  users
  crossing both ways on both wires and leaving, public chat crossing
  both ways in order and formatted where it is heard, private messages
  and user info crossing on both wires and refused where the link does
  not carry them, a kick hiding a ghost at its kicker and a ban placed
  and enforced by the user's home server, a peer's restart showing
  nobody leaving, a server in the middle of three relaying users, chat,
  messages, user info and kicks between its links and nothing over a
  link without transit, `show_tags`, and every
  transaction in `NAMES_A_USER` refused for a ghost as for a uid nobody
  holds, an ng `block` of a ghost refusing its messages until `unblock`,
  the user transport draft telling a peer that tries it which users
  are in the clear, under HOPE, or connected in a way unseen, and the
  user keys draft: a signed lobby line crossing both ways, heard in its
  link form and whole in history once its certificate is fetched, and
  whole from then on, a server in the middle passing lines and fetches
  on, a peer not trying the draft hearing a signed line with its
  signature and told no keys, signed and
  sealed messages to a ghost, its certificate through Link Device Keys,
  and pasted evidence of a ghost's line; and a line or message with
  emoji refs, between two servers serving one catalog, crossing as its
  text alone; a classic reaction on a ghost's line counted on its
  server alone, a classic reply to one heard at its home as its
  text alone, and a private message to or from a ghost carrying no
  reference; and with `[server] coalesce` on both, a person's devices
  one user at the peer until the last leaves, a network kick hiding
  every device and one that comes later, a network ban ending every
  device even once its row's own has left, each signing device's lines
  verified there, and a person whose first device logged in with a
  password shown with no identity, its key device's signed line kept
  here and its signed message not sent, and a person of one device
  sealing and sealed to across the link as a session alone is),
  `hope.rs` (HOPE logins through `hxhope`'s client against a server built
  from a real config: Blowfish carrying both
  ways, an ng client seeing the session encrypted and a guest's not, the
  guest, a UTF-8 password, one Mac Roman cannot write refused as its
  question marks, wrong passwords throttled as plain ones are and an
  empty one not, a guest account with a password throttled, a frame sent
  in the clear behind step 2 refusing the login, no cipher in
  common refused only under `require_cipher`, `[hope]` turned off, and
  ChaCha20-Poly1305 sealing the session and its banner transfer while a
  Blowfish session's stays plain;
  `tls.rs` has HOPE refused on the TLS port),
  `relay.rs` (a classic server behind `hlrelay`: a client that reaches
  it only over WebSockets logs in, chats with one on the TCP port, and
  downloads over `/htxf`), `ng_only.rs` (the binary run with `[server]
  classic = false` and the classic ports held: it starts, offers no
  tunnel, and serves an ng login), `coalescing.rs` (`[server] coalesce`
  on, devices of an account whose identity is linked on either wire, and
  a classic watcher: three devices joining once and leaving once, a kick
  and a ban from either wire ending a person on both and told once, a
  flood from two devices kicking the person once, an address ban ending
  the device at that address alone, a protected person still protected
  once the device holding its row is gone and a moderator refused a kick
  of their own person, on each wire with its reason, no line heard after
  the kick it raced, a kick with a ban racing a login leaving nothing of
  the person, a mask set on one device told to the other, a private chat
  and a room with the person listed once and joined once, a device
  hearing them only once it joined them itself, the 112 reply naming the
  row and the person's other devices invited by the server, a line from
  any device the row's on both wires, and one device leaving taking the
  person out with its other devices told by a line, a room the person
  may no longer be in a removal line to each device and no part, an ng
  client that declared `persons` told its own devices coming and going
  with their labels, and a viewer with the kick bit told them too, while
  a stranger hears what a client without `persons` hears, a resume and a
  sync carrying the devices and the device id kept, a device ending
  another of its person told `ended` and closed so, its session not
  resumable, a classic device ended seeing its connection go, and itself
  ended as the person's last, a moderator kicking one device with no
  notice and refused a ban, a purge, a device that is not there, a user
  of another server, a protected person, its own person and, for a
  moderator alone, itself, its last
  kicked as the person with its notice, a moderator shown each device's
  login and address while the person's own device and a stranger are
  not, a device kick from a client without `persons` refused, a
  detached session kicked, banned or ended told so by its resume,
  coalescing on or off, while a guessed token, a lapsed session and
  one forgotten by the sweep are told it expired, a system command
  answered after a resume and from a classic device, coalescing on or
  off, and with coalescing off each device a user and a member of its own;
  `voice.rs` has a person in voice, and `link.rs` a person across a
  link), `slow_consumer.rs` (a room flooded while one
  client reads
  nothing: on each wire it is dropped, the ng one while still silent
  and well inside the pong deadline; the reader hears every line; the
  ng one resumes into a resync; clients each inside their own
  bounds dropped once together they pass the server's budget; and a
  classic reader with bit 19 kept through a purge whose one batch of
  reactions owes it more than its writer holds, reading the rest with
  712) and
  `metrics.rs` (`GET
  /metrics` from a config's `[metrics]`:
  a scrape that accounts for a client on each wire and for their
  leaving, a person's two devices counted as two sessions and one row,
  and the scrapes it refuses — built only with
  `--features metrics`).
- The scripted legacy client packs and parses with the same pinned
  `hxproto` revision GtkHx uses, so e2e doubles as wire-compat
  checking. `hxd-testclient` is that client made shared; the suites
  predate it and carry their own copies, and move onto it as they are
  touched (`metrics.rs` has).
- **Load**, in `crates/hxd-load/tests/scenarios.rs`: each scenario for
  a few seconds against a real server in process, on every `cargo
  test`, held to its invariants. Real runs are `hxd-load run` against a
  release build with `metrics` (`docs/load-testing.md`).
- **The uniqush gateway**, in `crates/hxd-push-uniqush/tests/`:
  `gateway.rs` against a scripted uniqush, for the answers a real one
  gives only once something has gone wrong (a pruned device, one it
  lost, a trimmed log, a cursor it does not know, a provider that is not
  ours, a wedged sidecar), and `uniqush.rs` against a real uniqush-push
  2.11 and Valkey, delivering to a push service of its own. That one is
  gated on `HXD_TEST_UNIQUSH` (with `HXD_TEST_UNIQUSH_TOKEN_FILE` and
  `HXD_TEST_UNIQUSH_PUSH_HOST`), says it skipped when unset, and is
  CI's `uniqush` job, which starts uniqush beside a Valkey service
  container.
- **Fuzzing**, in `fuzz/`, a workspace of its own on nightly: `frame`
  (the classic framer and the field decoders), `session` (a whole
  classic connection, hello to dispatch, against a core keeping a log
  and its reactions, its account linked to an identity and another of
  its devices already on, so the connection is one device of a person)
  and `account_import` (account files, a roles and a successors file imported
  and every read held to `FileAuth`'s answers).
  `cargo run --example seeds`
  there writes a corpus of real frames, then `cargo +nightly fuzz run
  <target>`.
- **End-to-end, out of process**, in `e2e/` — `cd e2e && npm test`.
  These start the *binary*: a real config file `hxd` parses itself, a
  real directory it bootstraps into, real sockets, and its accounts
  made with `hxd account import` over the admin socket. That is a layer the
  suites above, `ng_only.rs` aside, deliberately do not reach, since they
  build `Core` / `ServerCtx` / `NgCtx` by hand — so `Config::load`,
  `check_config`, the feature-gated section errors, the ng sweeper and
  the pruners have little other coverage. They are driven by `@hotline-ng/client`, the
  browser client's library: a second implementation of the ng wire
  written from the spec by the client rather than by us, so where the
  two agree the agreement is evidence rather than a tautology. Node
  only, so voice and video stay in the Rust suites where the real SFU
  is. The client is **pinned**: CI checks hx-ng out at the commit
  `e2e/hx-ng.rev` names, and a local run notes when `../hx-ng` is
  elsewhere. A wire change lands server first, covered by the Rust
  suites; the client follows; then the pin advances in the commit that
  adds the e2e cases using it. Advancing it is deliberate, like the
  `hxproto` pin — and in a stack, each branch pins the client commit
  its own e2e cases need.

**Time a test can move.** A `Core` carries a `Clock`
(`hxd_core::clock`): real time plus an offset a test advances, so a test
sees what the server decides a minute or a day on without waiting for
it, while its sockets and timers run in real time. The verifying
side's identity state and registrars read it (`IdentityState`,
`Registrars`; `IdentityState::clock` hands it to a test), and so do the
registrar's routes and the interval between an account's pronouns
changes; code moved onto it reads no other clock. Everything
else, the registrar's operator commands and enrollment included, is on
real time. A new test that would sleep past
a deadline in that code advances the clock instead. More of the server
moves onto it as tests need it.

House rules: **tests fail loudly** — never skip around something broken.
A chat sender receives its own echo, so tests must match events by
predicate, not take-the-first. Name test files by subject, never by
project phase (`login.rs`, not `phase1.rs`) — phase labels belong in
commit messages and docs only.

Before calling anything done, run what CI runs:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p hxd --no-default-features -- -D warnings
cargo clippy -p hxd --features metrics --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --features hxd/metrics --lib
cargo test -p hxd --features metrics --test metrics
cargo test --workspace --features hxd/coalesce-default   # [server] coalesce on
node --check tools/ng-client.mjs
cd e2e && npm install && npm test   # needs a sibling ../hx-ng; CI pins it
cd e2e && HXD_E2E_COALESCE=1 npm test
docker build -t hxd-ng . && docker/smoke-test.sh hxd-ng
HXD_TEST_UNIQUSH=... cargo test -p hxd-push-uniqush --test uniqush  # needs a uniqush; CI's uniqush job
```

The best end-to-end check of all: point a real GtkHx at the legacy port
and `tools/ng-client.mjs` at the ng port, and chat between them.

## Debugging

`HXD_DEBUG=proto` turns on the wire trace (comma-separated categories;
`all` for everything) — its format matches gtkhx's `GTKHX_DEBUG=proto` so
a client trace and a server trace of the same session line up.
`RUST_LOG` wins when set.

## Conventions

- **Branches, not direct main commits.** Short kebab-case topic names
  (`ng-pm`, `registry-lock-discipline`) — no prefixes. Misha opens the PR,
  reviews, merges; CI must be green.
- **One commit per branch**, squashed before the PR opens
  (`git reset --soft <merge-base>`). During review, push follow-up
  commits; **don't force-push without asking**.
- Commits are authored `Misha Nasledov <misha@nasledov.com>`, descriptive
  bodies, no `Author:` line in the body, no `Co-Authored-By` trailer.
- **No AI attribution anywhere it lands in the tree** — not in commit
  messages, not in PR bodies, not in code comments or docs. No
  `Co-Authored-By`, no "generated with", no tool names. The work is the
  work; who or what typed it is not part of the record.
- **US spelling** in code, comments, docs and commit messages:
  *enrollment*, *behavior*, *canceled*, *license* (noun and verb). It is
  the spelling the specs in `docs/` already use, and a codebase that
  mixes the two makes `grep` unreliable — `enrolment` and `enrollment`
  are two different symbols. Existing British spellings get corrected
  when the line is touched for another reason, not in sweeps of their
  own.
- Review feedback comes from bots as well as humans; verify claims before
  acting — this repo has seen confident "won't compile" findings about
  code that compiles.
- Stacked branches: a fix belongs on the branch that introduced the code;
  descendants pick it up when they rebase at merge time.
- **Avoid exact counts in comments and docs** (lines, tests, files) — they
  go stale and the narrative is stronger without them.
- Prefer a scripted reproduction (an e2e test against a live in-process
  server) over interactive debugging sessions.

### Releasing

The version is the `hxd` binary's, semver in 0.x: a minor release for
anything an operator must act on — a schema migration, a config key
added or renamed, a protocol change — and a patch release for fixes.
Each PR with a change an operator could notice adds its own entry to
`CHANGELOG.md`'s Unreleased section, written for operators. The release PR bumps
`crates/hxd/Cargo.toml` and turns that section into the release's
entry. Once it merges, tag `vX.Y.Z` on main; the tag
publishes the image as `X.Y.Z` and `X.Y`, then makes the GitHub release
from that `CHANGELOG.md` entry.

## Where things stand, and what's next

[ROADMAP.md](ROADMAP.md) carries live status.
