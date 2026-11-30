# Chat history: server-held scrollback for both wires

Status: built — H1–H3 and H5 of §10, both wires. H4 is client-side work
in GtkHx.

ROADMAP Phase 6 item 1 promises "server-held scrollback replay" and notes
that no public server implements fogWraith's spec — hxd-ng becoming the
first real implementation, and so the reference GtkHx tests against, is
the motivation. This document designs it for the legacy wire (fogWraith
[Capabilities-Chat-History.md](https://github.com/fogWraith/Hotline/blob/main/Docs/Protocol/Capabilities-Chat-History.md),
read at `main` on 2026-09-08) and for Hotline-ng, from one store.

**Decision (2026-09): public chat is a log, and the log is a table in the
inbox's SQLite file.** A `ChatLog` trait in `hxd-core`, an in-memory
implementation for tests, and the SQLite one in `hxd-store-sqlite` as a
second table behind the store that already holds private messages. A
line is appended and given its id *before* it is fanned out, so the live
event and the history entry are the same fact with the same id on both
wires. Private chats are never written, which is the spec's rule and
ours. Off unless configured, like the inbox.

The companion design, [inline-media.md](inline-media.md), is what a
history entry carries when a line had an image; §8 here is the seam.

---

## 1. Where we are

A chat line is `Event::Chat { cid, from, text, style }`, built in
`Core::chat_public` and handed to every visible session's outbox
(`crates/hxd-core/src/chat.rs`). Nothing writes it down. A client that
arrives sees an empty pane; a client that reconnects has lost whatever
happened while it was gone — on the ng wire, a resume replays the outbox
buffer, but a lapsed grace window or a `resync_required` loses the lines
for good, and there is nowhere to ask.

The pieces the design needs already exist:

- **Capability negotiation** on both wires: `Caps` and `cap::CHAT_HISTORY`
  (bit 4) in `hxd-session/src/caps.rs`, echoed at LOGIN from
  `ServerConfig::caps`; the ng login reply's `caps` list.
- **Access bit 56** is already pinned as `bit::CHAT_HISTORY` in
  `hxd-core/src/access.rs`, from the same fogWraith allocation table.
- **The store crate** and its conventions: one connection behind a mutex
  to a store (public chat has since been given a store of its own, beside
  the inbox's where the two share a file), WAL, unix-seconds at the
  boundary, `SCHEMA_VERSION` with a migration arm per bump.
- **The hourly sweeper** in the binary that runs inbox retention.
- **The client side**: GtkHx parses `DATA_HISTORY_ENTRY` with
  `hxproto::parse::parse_history_entry`, fetches an initial batch
  after USER_GETLIST, uses `BEFORE` for "Load older" and `AFTER` for a
  reconnect catch-up, and renders the action / server-message / deleted
  flags. Its tests run against a mock; this server replaces the mock.

## 2. What the spec asks, and where it is silent

The spec is short and mostly mechanical. What a conforming server owes:

- Echo bit 4 only when history is enabled; echo it **regardless of the
  user's privilege** (the bit says the server can, not that you may).
- Optionally advertise retention as `DATA_HISTORY_MAX_MSGS` (`0x0F07`)
  and `DATA_HISTORY_MAX_DAYS` (`0x0F08`) beside the echo.
- Answer `Get Chat History (700)`: `DATA_CHANNEL_ID` (`0x0F01`, u32,
  required), `DATA_HISTORY_BEFORE` (`0x0F02`, u64), `DATA_HISTORY_AFTER`
  (`0x0F03`, u64), `DATA_HISTORY_LIMIT` (`0x0F04`, u16, default 50) with
  zero or more `DATA_HISTORY_ENTRY` (`0x0F05`) **oldest first** and one
  `DATA_HISTORY_HAS_MORE` (`0x0F06`, u8) meaning "more in the direction
  of the query".
- Pack each entry as `u64 id, i64 unix seconds, u16 flags, u16 icon,
  u16 nick_len, nick, u16 msg_len, msg`, then optional mini-TLV
  sub-fields (`u16 type, u16 len, bytes`) a client skips when unknown.
- Flags: bit 0 action (`/me`), bit 1 server message, bit 2 deleted
  (tombstone: id and timestamp kept, text may be empty).
- Text in the connection's negotiated encoding, `?` for unmappable.
- Channel 0 only; error on any other channel. **Never persist private
  chats.**
- Gate on bit 56, falling back to bit 9 where 56 has no meaning.
- Retention by count and by age; prune off the request path.

Two things it leaves open that this design has to answer:

1. **Sub-field types.** The chat-history document defines none and the
   inline-media document says sub-fields `0x0010`–`0x0014` "are
   allocated to this extension" in a section of the history document
   that does not exist (its link is to `Capabilities-Chat-Cistory.md`).
   §8 allocated them provisionally; Capabilities-Chat-History now
   allocates the same numbers, so they are final.
2. **What a message id is.** Only "monotonically increasing uint64,
   opaque". §4 makes it a SQLite `AUTOINCREMENT` rowid, which is
   monotonic even across deletes, and nothing on either wire is allowed
   to know that.

## 3. The domain: a line has an id before anyone sees it

### 3.1 The trait

```rust
pub type LineId = u64;

pub struct NewLine {
    pub channel: u32,              // 0 today; the column exists for the future
    pub from_nick: String,
    pub from_login: Option<String>, // None for a guest; moderation, never the wire
    pub from_fingerprint: Option<[u8; 32]>,
    pub icon: u16,
    pub text: String,
    pub flags: LineFlags,          // ACTION | SERVER_MSG | DELETED
    pub at: SystemTime,
}

pub struct LogLine { pub id: LineId, /* the fields above */ pub media: Option<MediaMeta> }

pub struct HistoryQuery {
    pub channel: u32,
    pub before: Option<LineId>,   // strictly less than
    pub after: Option<LineId>,    // strictly greater than
    pub limit: usize,             // already clamped by the caller
}

pub struct HistoryPage { pub lines: Vec<LogLine>, pub has_more: bool }

pub trait ChatLog: Send + Sync + 'static {
    fn append(&self, line: &NewLine) -> Result<LineId, StoreError>;
    fn query(&self, q: &HistoryQuery) -> Result<HistoryPage, StoreError>;
    fn tombstone(&self, id: LineId, at: SystemTime) -> Result<bool, StoreError>;
    fn prune(&self, max_lines: usize, max_age: Option<Duration>, now: SystemTime)
        -> Result<usize, StoreError>;
    fn attach_media(&self, id: LineId, media: &MediaMeta) -> Result<(), StoreError>;
}
```

Synchronous, like `MessageStore` and for the same reason (`inbox.rs`
module docs): `Core` is sync all the way down. `has_more` is computed by
the store — fetch `limit + 1`, return `limit` — so a client never learns
it from a count that a concurrent insert could make stale.

`query` returns ascending id order always, whichever cursor was used.
When both cursors are present they define the exclusive range
`after < id < before`, paged forward from `after`; `has_more` only reports
additional rows inside that range.
For a `before`-only or no-cursor query the store selects descending with
`LIMIT n+1` and reverses, which is what makes "the most recent 50" one
indexed seek rather than a table scan.

### 3.2 Ordering: append, then fan out, under one lock

`Core::chat_public` becomes:

```
let _serial = self.log_serial.lock();      // chat lines only; nothing else takes it
let id = log.append(&line)?;               // one INSERT, sub-millisecond
let ev = Event::Chat { id: Some(id), at, .. };
roster.lock().broadcast_where(&ev, None, reads_public_chat);
```

The extra mutex is the whole ordering argument. Without it, two lines
appended from two blocking threads could take ids in one order and reach
outboxes in the other, and a client's `after` cursor would then skip a
line it had actually seen live. With it, **history order is live order**,
which is the property that lets an ng client dedupe the live stream
against a catch-up page by id alone.

The cost is that public chat lines serialise through one SQLite insert.
On a server for friends that is nothing; if it ever is something, the
trait is the seam and a write-behind log with pre-assigned ids is the
answer behind it, not a weaker ordering rule above it. Until then,
hxd-ng records the time spent under `log_serial` on the chat path as a
metric, so the day the insert matters is visible before it is
reported; nothing about the path changes.

The insert now sits on the chat path, so the frontends call
`chat_public` through `off_reactor` exactly as they call `msg` — the
legacy handler currently calls it inline on the reactor, and that
changes. A server with no log configured takes the same path with a
no-op log that hands out `None`, so there is one code path, not two.

### 3.3 What is written

- **Public chat lines and actions** (`Event::Chat`, cid 0), from either
  wire. `style == 1` sets the action flag.
- **Nothing else in v1.** Broadcasts, kick notices, subject changes and
  join/part are not lines; the history is the conversation. The spec
  permits recording broadcasts under the server-message flag and the
  column is there when someone wants it (§11).
- **Never a private chat** (cid ≠ 0). This is a `MUST NOT` in the spec
  and matches the expectation that the private-messages design already
  treats as load-bearing: pulling people aside is meant to leave no
  record on the server.

What is stored per line beyond the wire fields: the sender's login and
identity fingerprint. Neither ever crosses either wire in v1; they exist
so a future moderation tool (spec transactions 703/704, reserved) can
find every line a person wrote without guessing from nicks, and so a
tombstone can say who it was. They are the same two columns the inbox
keeps for a sender, kept for the same reason, and they are what a
purge (moderation.md §3.3) selects on.

### 3.4 The event grows two fields

```rust
Event::Chat {
    cid: u32,
    from: UserInfo,
    text: String,
    style: u16,
    id: Option<LineId>,   // Some when the line was persisted
    at: SystemTime,       // the server's receive time, the one in the log
    media: Option<MediaRef>,   // inline-media.md
}
```

The legacy encoder leaves `id` and `at` out of the formatted line, since
a timestamp there would break the 13-column alignment period clients
depend on, and sends them only in the structured line of a session that
negotiated bit 17 (§12). The ng encoder emits both (§7).

## 4. Storage

### 4.1 One file, two tables

`[history]` names a SQLite file. When it is the same path as
`[inbox].db` — the recommended arrangement, and the default when
`[history]` omits `db` and an inbox exists — the binary opens **one**
`SqliteStore` and hands the same object out as both `MessageStore` and
`ChatLog`. Two connections to one file would mean two schema owners, and
WAL does not make that a good idea.

Schema version 2 adds:

```sql
CREATE TABLE chat_line (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  channel     INTEGER NOT NULL DEFAULT 0,
  nick        TEXT    NOT NULL,
  login       TEXT,
  login_fp    TEXT,
  icon        INTEGER NOT NULL DEFAULT 0,
  flags       INTEGER NOT NULL DEFAULT 0,
  body        TEXT    NOT NULL,
  at          INTEGER NOT NULL,          -- unix seconds
  deleted_at  INTEGER,
  media_id    BLOB,                      -- inline-media.md §9
  media_type  TEXT,
  media_w     INTEGER,
  media_h     INTEGER,
  media_bytes INTEGER
);
CREATE INDEX chat_line_by_channel ON chat_line (channel, id);
CREATE INDEX chat_line_at ON chat_line (at);   -- retention by age
```

Schema v22 adds `guid` and `guid_from`: a line's client guid
(hotline-ng.md §7.3) and who it is held under, `login:<login>` for an
account one person is behind, and for a session no one person is
behind, `fp:<hex>` for the identity it proved; never a uid or a
session, and a plain guest's line has neither. A partial unique index
on `(channel, guid_from, guid)` keeps one line per guid; a second insert
is dropped and answered the first's id. Neither column is read back into
a history page.

Schema v24 adds `signed` and `signed_content` (e2e-messages.md §4.7): a
signed line's detached form, served on its history line, and the
SHA-256 of what it says, which signing it again does not change and
which is never served. A partial index on `(login_fp, guid)` over the
signed lines is the index of signed lines by `(signer, id)`, since the
line's fingerprint is its signer's and its guid its id: a signed line
sent again under that pair is answered as its line when it says the
same in the same room, and refused as an equivocation otherwise, in any
room, for as long as the line is kept. A redaction clears both columns
with the words, so the index does not reach a redacted line: its guid
still answers a line sent again under that id in its room as the
original, and in another room such a line is a new one. A server with
no log has no index, and a repeat is caught only as far as the room's
memory of guids reaches (hotline-ng.md §7.3). Two sends of one id into
two rooms at the same moment are a known limit: each room commits its
lines apart, so both can be logged before either is in the index.

Schema v26 adds `home_key` (e2e-messages.md §5): for a linked server's
user's signed line, its home server's discovery key, which the line's
scope names, kept beside it so the line still verifies after that
server's key changes or its link is gone, and served as the line's
`from.remote.server_key`. Such a line is logged in its link form when
its certificate is not held yet, and its `signed` replaced with the
whole detached form once it is; a redacted line keeps none. A partial
index over the column answers whether a key was ever one a line was
checked against, which pasted evidence of a linked line may name
(e2e-messages.md §4.12).

Schema v27 adds `home_name`, `home_tag` and `home_tagged`: for every
linked server's user's line, signed or not, its home server's name and
tag and whether its nick was logged tagged, served as the rest of its
`from.remote` (§7.2). A line logged before has none of them, and a
tombstone keeps none.

Schema v35 adds `chat_reaction` beside the lines: one row for each key
an account holds on a line (hotline-ng.md §7.3), the account by the
mailbox rule in one column so that it holds a key once, the nick it
reacted under, and when. It is indexed by line, by line and key in
time order, and by account in time order, for the summaries of a page,
for who reacted, and for a purge. A line's reactions go with it,
however it goes: a redaction deletes them with its words, and a
trigger deletes them with the row on retention and a room's deletion,
since this database enforces no foreign keys.

Schema v45 adds `proved_fp`: the identity the sending session proved,
by logging in with it, proving a device or resuming a session that did.
`login_fp` is the sender's mailbox key, which for a password session of
a linked account is the link alone; `proved_fp` is NULL there. It is
set when the line is logged and never after, and lines from before v45
have none. Like `login_fp`, it crosses no wire.

`AUTOINCREMENT` costs a `sqlite_sequence` row and buys the spec's one
guarantee: an id is never reused, so a client's cursor from last week
still means what it meant. Plain `INTEGER PRIMARY KEY` can hand out a
deleted maximum rowid again, and retention deletes rows.

The migration is additive; the v1 `message` table is untouched by this
document (inline-media.md §9 adds its media columns in the same bump).
A database opened by a build that has history but no `[history]` section
still migrates to v2 — an empty table is not a feature.

### 4.2 Retention

`max_lines` (default 10 000) and `max_days` (default 0 = unlimited),
pruned by the existing hourly sweeper, never on a request. Pruning
deletes the oldest rows past the count in each channel and any row
older than the age, by a room's own `max_lines` and `max_days` where
it has them (chat-rooms.md §3); tombstones age out like everything
else. Both values are advertised at
LOGIN (§6.1) and in the ng login reply (§7.1) whenever non-zero.

Tombstoned rows keep their id and timestamp with `body` and `nick`
emptied — the spec's cursor-stability argument, which is real: deleting a
row a client is paging past would make its next `before` skip or repeat.
What tombstones a row is a moderator's redaction — from the ng wire
or the CLI, with a reason and an audit row — designed in
[moderation.md](moderation.md) §3.1; transaction 703 is reserved
upstream and stays reserved here until it is defined.

### 4.3 Encryption at rest

Not in v1. The file has the inbox's `0600` treatment and the same
warning ([operating.md](operating.md#the-inbox)), which is the honest answer for a server whose accounts
directory is already the crown jewels. The spec's suggestions (SQLCipher,
application-level ChaCha20) are all behind the trait if an operator ever
needs one.

## 5. Access

Bit 56 gates `700` on the legacy wire and `history` on the ng wire.
The spec's fallback — "if the server's access system does not assign
meaning to bit 56, check bit 9" — is expressed **at account-load time,
not at request time**: the file backend's `[access]` section gains
`read_chat_history`, and when the key is absent the bit takes the value
of `read_chat`. An operator who wants the distinction writes the key;
one who does not gets the spec's fallback with no code path deciding it
per request. It also means the bitmap a client sees in SELFINFO is the
truth, which this server already promises.

`FileAuth::bootstrap` gives the guest account `read_chat_history`
matching its `read_chat`, so a fresh server shows scrollback to a guest
who can read the room.

Bit 4 is echoed to every client that asks when `[history]` is
configured, whatever the account's bits say. A client that has the
capability and lacks the permission gets a readable task error from 700
and `access_denied` from `history`, and can show a disabled control
rather than nothing.

## 6. The legacy wire (`hxd-session`)

### 6.1 LOGIN

`ServerConfig::caps` gains bit 4 when `[history]` is configured; the
existing intersect-and-echo does the rest. Beside the echo, when the bit
survived the intersection, the reply carries `0x0F07` and `0x0F08` as
u32 BE for every retention value that is non-zero. A zero is not sent —
"0 = unlimited" in the spec and absence mean the same thing to a client,
and one shape is one less case.

### 6.2 Get Chat History (700)

In dispatch, gated like the voice transactions: a session that did not
negotiate bit 4 gets a task error rather than an answer (the spec allows
either; an error is the one a client author can debug).

Parse: `CHANNEL_ID` required, u32, must be 0 — anything else answers
"No such channel."; `BEFORE` and `AFTER` u64, absent when zero on the
wire as GtkHx sends them; when both are present they define the exclusive
range `AFTER < id < BEFORE`, paged forward; `LIMIT` u16, absent or 0 means the default 50,
anything above `[history] max_page` (default 200) is clamped silently,
as the spec says.

Then: bit 56 or "You are not allowed to read chat history."; the
per-session rate limit (10 requests per second, token bucket, the spec's
suggested figure) or "Slow down."; `off_reactor` into
`Core::history(uid, query)`; encode. To a session with the Replies
draft's bit 18, a refusal also carries the Structured Chat family's
`DATA_CHAT_REASON` where one of its codes fits (`replies.md` §4).

Encoding an entry is the mirror of `parse_history_entry` in the shared
crate, and lands beside it in `hxproto` as `build_history_entry`
so the two cannot disagree about a byte. Nick and body pass through the
session's text conversion — Mac Roman, or UTF-8 for a client that
negotiated Text-Encoding — with the lengths taken **after** conversion; the nick was
truncated to 31 characters on the way in, and is cut to the user list's
31 bytes after conversion, a tagged ghost's tag kept (§12), and a body is at
most 4096 bytes, so an entry is far under the 65 535 the field can
carry even with the media sub-fields of §8. Flags map one to one from
`LineFlags`. Entries go out ascending, then `HAS_MORE`. The encoder is
the one a structured line on 106 uses (§12): the body in the session's
line endings, cut at a character boundary should it ever outgrow the
field.

An entry fits its own u16, but a *page* of them need not fit the
transaction: 200 lines near the 4096-byte cap is over a quarter of a
megabyte, and `MAX_HOTLINE_PACKET_LEN` is 0x40000. A client clamps an
oversized header rather than refusing it, so it would truncate the
reply and mis-frame everything after it. So the reply is bounded by
bytes as well as by `max_page`: entries are dropped whole, from the end
the client is paging *away* from — the newest for an `AFTER` query, the
oldest otherwise — and `HAS_MORE` is set. What is left is contiguous
with the cursor the client sends next, so no line is skipped, only
deferred.

A tombstoned line is sent with the deleted flag, empty nick, empty
body, and no sub-fields.

### 6.3 What GtkHx does, and one thing it does not

GtkHx's backward paging is deliberate and manual: a "Load older" row
that fires `BEFORE = oldest_msgid` on click and is drawn only while the
last reply said `has_more`. That shape fits this server exactly and
needs nothing from it.

Its post-login fetch is the other direction. On a first connect it asks
for `limit = chat_history_initial` (default 50); on a reconnect it asks
for `AFTER = last_msgid` with **no limit**, expecting "the server
applies its own". This server applies the default 50 and answers
`has_more = 1` when the gap was larger, and GtkHx's reply handler
advances its cursor and renders the batch but does not issue a
follow-up, so a client that missed more than 50 lines sees the first 50
of them and the rest never arrive. That is a client gap — a loop on
`has_more` in the catch-up path — noted here because this is the first
server whose answer will make it visible.

### 6.4 Legacy replay — off by default

The spec lets a server push recent lines as ordinary 106s to a client
that did not negotiate the bit. **hxd-ng does not, unless told to.** A
1.5 client is the population this project promises never to surprise,
and thirty lines arriving the instant the user list lands is exactly
that surprise; Hotline Navigator's heuristic for labelling them is not
something a period client has. `[history] replay = N` turns it on for
an operator who wants it, formatted as `\r[HH:MM] name:  text` so it is
at least visibly not live, sent after the client's USER_GETLIST (the
moment the spec suggests, and the one that means the client is ready to
draw), and never to a session that negotiated bit 4.

A stored body is split on CR/LF and every segment is attributed again,
exactly as `format_chat` does for live delivery. Replaying the body
verbatim would let a line someone typed with a carriage return in it
arrive in an old client's scrollback as a second, unattributed line —
the client draws what the server sends, so that is a forgery, and the
one place the log's fidelity to what was said has to give way.

## 7. The ng wire (`hxd-ng-session`)

### 7.1 Login reply

`caps` gains `"history"`. A `history` block rides beside `video` and
`inbox`, present exactly when the cap is:

```jsonc
"history": { "max_lines": 10000, "max_days": 0 }
```

### 7.2 The `history` request

An early draft of hotline-ng.md sketched `{ "before_seq" }`; that was the wrong
cursor. A seq is per session and dies with it; a line id is what
survives a re-login, a second device, and a lapsed grace window.

| `req` | params | ok | errors |
|---|---|---|---|
| `history` | `room?`, `before?` (id), `after?` (id), `limit?` (1–200, default 50); or `room?` and `ids` (1–50 ids) | `{ "lines": [ … ], "has_more": bool }` | `access_denied`, `not_available` (no `[history]`), `no_such_room`, `bad_request`, `rate_limited`, `server_error` |

Supplying both cursors requests the exclusive range `after < id < before`.
It pages forward from `after`, and `has_more` refers only to more rows before
the upper bound.

`lines` ascend by id. Each is the live `chat` event's data plus its
id and time, and a `deleted` flag when tombstoned:

```jsonc
{ "id": 1001, "at": 1729137541,
  "from": { "nick": "alice", "icon": 128 },
  "text": "What's up?", "style": "normal",
  "media": { … },                // inline-media.md §8, when the line had one
  "signed": "pmF2AWJpZFA…",      // e2e-messages.md §4.7, when it was signed
  "re": { "line": 998 } }        // hotline-ng.md §7.3, what it answers, with `replies`
```

A linked server's user's line carries its `remote` in `from`, as the
live `chat` event does: `"from": { "nick", "icon", "remote": { "server",
"tag", "tagged", "server_key"? } }`, with `tagged` as it was when the
line was logged and `server_key` only on a signed line. The log keeps a
tagged line's nick as the classic wire shows it, `nick@tag`; `from.nick`
is the bare nick, as live. A line logged before v27 carries `remote: {
"server_key" }` if it was signed and no `remote` otherwise.

No `uid` in `from`: the sender's uid was recycled minutes after they
left, and a client that keyed anything on it would attribute old lines
to whoever holds the number now. Live `chat` events keep `uid` because
the roster row is live. `from.login` is never sent (§3.3).

The same clamps as the legacy wire: 200 lines a page, 10 requests a
second. `room` is the channel: absent or 0 is the lobby, and any other
is a room the session may read (chat-rooms.md §7.2), its line ids a
cursor for that room alone.

**By id.** With `replies` (hotline-ng.md §7.3), `ids` in place of the
cursors answers those lines of `room`, ascending, under the same checks
and the same rate as a page: what a client draws a page of replies'
quotes from, in one request. One of another room or of no line is left
out as the other is, a tombstone is sent as one, and past what one
reply may hold the highest ids are left out with `has_more`. The log
keeps a line's `re` (schema 34) until it is redacted, which takes it
with the words; a reply to a redacted line keeps its own.

**Reactions.** To a session that declared `reactions`, a line of a page
or of `ids` carries its `reactions` and the reader's `reactions_mine`
(hotline-ng.md §7.3), read beside the page in two queries over its ids
whatever its length: the keys and counts every reader shares, and the
keys the reader's account holds.

The shape is built for a client that loads as the user scrolls, which
is what hx-ng is expected to do where GtkHx has a button: each page's
oldest `id` is the next `before`, `has_more: false` is the top of the
conversation, and a page of 50 is small enough that a scroll-triggered
request finishes before the user reaches the top of the previous one.
The request rate limit is there for a scroll handler that fires too
eagerly, and `rate_limited` is the answer it gets, not a dropped
request — a client can back off and retry rather than lose its place.

### 7.3 The `chat` event grows `id` and `at`

```jsonc
{ "seq": 42, "ev": "chat", "data": {
    "from": { "uid": 3, "nick": "alice" }, "text": "hi", "style": "normal",
    "id": 1002, "at": 1729137560 } }
```

`id` is present exactly when the server persisted the line; a server
without `[history]` sends the event as it does today, so a client tests
for the key. `at` is always present — it costs nothing and a mobile
client wants to render a time on every line whether or not it can
scroll back.

**A client that resyncs pulls `history` with `after`.** This is
hotline-ng.md §7.1's inbox rule with a sibling: the events in a `resync_required` gap are
gone from the outbox, but every public line among them is in the log
under an id greater than the last one the client rendered. The recovery
is `sync`, then `inbox`, then `history { after: last_id }`, looping on
`has_more`. A client that reconnects after the grace window does the
same with a fresh `login`. Lines it already has and lines the catch-up
returns are the same lines with the same ids, so deduping is a set
lookup, not a heuristic — which is what §3.2's ordering lock is for.

## 8. Media in a history entry

A line sent with an inline image (inline-media.md) is stored with the
canonical metadata the relay carried — handle, MIME type, width, height,
byte size — and its history entry carries them as mini-TLV sub-fields.
Capabilities-Chat-History allocates them (`0x0001`–`0x000F` are kept
for core history fields, `0x0010`–`0x001F` for inline media):

| Sub-type | Content | Size |
|---|---|---|
| `0x0010` | Media handle (`DATA_CHAT_MEDIA_ID` bytes) | ≤ 64 |
| `0x0011` | Canonical MIME type | ≤ 64 |
| `0x0012` | Width, u32 BE | 4 |
| `0x0013` | Height, u32 BE | 4 |
| `0x0014` | Canonical byte size, u32 BE | 4 |

They go only to a reader that negotiated inline media (capability bit
3). `0x0011`–`0x0014` are sent for every line that had media — a client
can say "[image, PNG, 800×600]" forever — with a dimension that is not
known omitted. `0x0010` is sent only while the reader can fetch it: the
handle is still live, and inline-media.md §5.4's policy lets this reader
download it. A redacted line carries none of them. A reader without
inline media gets no sub-fields, and `[image]` in place of a body that
would otherwise be empty, so a captionless photo is not a blank line.
On the ng wire the same five values are the line's `media` object, with
`id` absent when it cannot be fetched.

`0x0010` carries the `DATA_CHAT_MEDIA_ID` bytes as they are: this
server's handles are 16 random bytes, not text, whatever the history
document's "UTF-8" says (raised upstream).

GtkHx today skips all sub-fields, so it shows what the sender typed;
it gets `[image]` only if it does not negotiate inline media.

## 9. Configuration

```toml
[history]
db = "hxd.sqlite"      # optional when [inbox] names a file; then it is that file
max_lines = 10000      # 0 = unlimited; advertised as DATA_HISTORY_MAX_MSGS
max_days = 0           # 0 = unlimited; advertised as DATA_HISTORY_MAX_DAYS
max_page = 200         # the clamp on a client's limit
replay = 0             # lines pushed as plain 106s to non-capable legacy clients

[reactions]            # emoji on these lines, on the ng wire (hotline-ng.md §7.3)
enabled = false        # off unless turned on
max_keys = 20          # distinct keys one line may carry, 1 to 255
max_per_user = 5       # keys one account may hold on one line
burst = 10             # one account's reactions at once,
per_second = 1         # and how many a second it earns back
read_only_rooms = "allow"  # or "deny": may a reader who may not post react
live_window = 200      # each room's most recent lines told live as they change
batch_seconds = 1      # how long a room's changes are gathered for
```

The section's presence is what turns history on, and it is a startup
error in a build without the `inbox` feature, which is where the SQLite
crate lives — the same shape as `[inbox]` itself. The feature is not
renamed; a `store` feature that both sections require is a rename for
the day a third table arrives.

## 10. Staging

H1–H3 and H5 are implemented in hxd-ng. H4 is the remaining client-side
follow-up.

1. **H1 — the log.** `ChatLog`, `MemoryLog`, `LineFlags`, the
   `Event::Chat` fields, the serialising lock in `chat_public`, schema
   v2 and the SQLite implementation, retention in the sweeper. Unit
   tests in `hxd-core` (ordering under concurrent appends, cursor
   semantics in every combination, `has_more` in each direction,
   tombstones surviving prune until aged) and the conformance suite run
   against both stores, like the inbox's.
2. **H2 — the legacy wire.** `build_history_entry` in `hxproto`
   (landed in `hx-libs` before advancing hxd-ng's exact git pin), LOGIN
   advertisement, 700 dispatch with the clamps and gates, replay behind
   its config. E2E in `crates/hxd/tests/history.rs`: a scripted client
   negotiating bit 4, initial page, `before` paging to the beginning,
   `after` catch-up across a reconnect, the bit-56 refusal, channel 1
   refused, a non-negotiating client getting an error, Mac Roman
   transcoding of a UTF-8 line that an ng client sent.
3. **H3 — the ng wire.** `history` request, the `chat` event fields, the
   login-reply block, the resync rule in `hotline-ng.md` §7.1. E2E:
   an ng client dedupes a live line against its catch-up page by id; a
   line sent from the legacy wire comes back to an ng client with the
   same id both saw live.
4. **H4 — GtkHx against a real server.** Point the Tier-3 suite's
   history cases at hxd-ng in place of the mock, and fix the catch-up
   loop of §6.3 on the client side.
5. **H5 — moderation** (moderation.md §8), once the rows exist. Landed
   with the rest of moderation: `redact`, `purge`, the `chat_redacted`
   event, and a tombstone on 700 and `history` alike.

## 11. Open questions, and what to raise upstream

- **Sub-field allocation.** Settled: Capabilities-Chat-History now
  allocates §8's numbers. Still to raise: it calls `0x0010` a "UTF-8"
  handle where Capabilities-Inline-Media defines `DATA_CHAT_MEDIA_ID`
  as binary.
- **Reader download rights** for public-chat media in history — the
  spec's "no retroactive widening" rule against the obvious wish to see
  the picture in scrollback. inline-media.md §5.4 has the knob and the
  argument; it belongs in the same upstream conversation.
- **Should broadcasts be lines?** The spec allows it under the
  server-message flag. Leaning no: a broadcast is an admin's interrupt,
  not part of the conversation, and a client that renders it inline
  live does not need it again in scrollback.
- **Named channels** (ids 1+, transactions 701/702) are reserved
  upstream and untouched here; the `channel` column exists so adding
  them is not a migration.
- **The catch-up loop in GtkHx** (§6.3) is a client change this server
  will make necessary.
- **Redaction and reporting** are [moderation.md](moderation.md); its
  §8 asks upstream to define 703 as redact and to allocate a report
  transaction.

## 12. Structured Chat on the classic wire

The Structured Chat draft (this server's, unallocated: capability bit
17, field `0x0F33` `DATA_CHAT_LINE`, entry flag bit 3) sends a line as
data as well as text. To a session that negotiated the bit, every 106
that relays a line also carries the line's Chat History entry, built by
the encoder 700 uses (`hxd_session::structured`), with `FieldUserID`
naming the sender and `DATA_CHATID` for a private chat or a room, as
today. `FieldData` is unchanged, and a session without the bit is sent
exactly what it was. `[structured_chat] enabled` turns it on; it needs
nothing else. The ng wire's `chat` event is structured already and is
unchanged.

**Ids.** A kept line carries its history id. A line nobody keeps — a
private chat's, the lobby's on a server without `[history]`, a room's
there too, a notice into a chat — carries a number from that chat's own
count (`chat::LineCounter`, in `RosterInner::line_counters`, 0 the
lobby's), from a CSPRNG start below 2^62, with flag bit 3. The number
is taken under the roster's lock as the line fans out, so every member
is sent the same one and in the order they hear the lines; it lives in
memory alone and goes with the chat. A line to one session alone — a
room's notice to the user it concerns, "n more queued messages" — is
numbered 0 and takes nothing from the count.

**Server lines.** A line drawn as a notice has the server-message flag,
no icon and no nick; its `FieldUserID` is the user it is about (the
kicker on a kick, the spammer on a flood kick), or for a line to one
session the system account, else 0, as mhxd sends a line nobody said.
That last is a change for every session: the uid fell back to the
recipient's own before.

**Who is sent it.** The nick is the one the recipient's user list
shows, cut to 31 bytes after conversion and a tagged ghost's tag kept,
in a 700 entry as on 106; the text is the raw text in the
session's encoding and line endings; an image is its sub-fields to a
bit-3 session and `[image]` for an empty text to any other, as in 700.
A sender is sent its echo even where it may not read the lobby, since
the echo is how it learns its line's id: the domain learns the bit
for that alone (`Transport::echoes_own_lines`). Legacy replay carries no
entry, and a bit-4 session is not replayed to.

**Replies.** To a session that also negotiated bit 18
(`replies.md`), a 106's entry and a 700 entry carry what the line
answers as the Replies draft's sub-field `0x0020`, after media's and
before every later one; a tombstone carries none. Such a session may
also ask 700 for lines by id (`replies.md` §4).

**Reactions.** To a session that also negotiated bit 19
(`reactions.md`), a 700 entry carries the line's reactions as the
Reactions draft's sub-fields, `0x0021` the summary every reader shares
and `0x0023` the keys this reader's account holds, each left off when
empty, in type order beside the others; a tombstone carries neither,
and 106 never does, since a live line has none yet.

**What it does not do.** No `DATA_CHANNEL_ID` beside a room's line,
which the draft allows: this wire's 700 answers channel 0 alone, so it
would name a history the client cannot fetch. A room's line is then a
private chat's to the client, so a reaction or a reply names it as the
Replies draft names such a line, kind 4 under the chat id, which this
server reads as the room's kept line (`reactions.md` §2, `replies.md`
§2). History ids are one
`AUTOINCREMENT` across channels (`chat-rooms.md` §3), so a room member
sees the gaps the lobby and other rooms leave; the draft names that as
a leak a server may accept, and `chat-rooms.md` accepted it for both
wires. The draft's ephemeral window and byte cap bound what its
companions remember of unkept lines, and since nothing here remembers
any, neither is a setting yet.
