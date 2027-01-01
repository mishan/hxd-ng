# Proposal: accounts, roles and successors in the store

Status: design (stage 3). Nothing here is built. Phase 1 moves the
accounts directory, the roles file and the identity successors file into
the server's core SQLite database, beside the relationships and the
inbox, and reaches the stores that stay in files of their own (chat
history, news, avatars, push devices) through a transactional outbox;
phase 2 (§18) moves the rooms file and the registrar's invites file. Builds on `private-messages.md` §4-§5 (the
store), `roles.md`, `account-admin.md`, `hotline-ng-identity.md` §3.4 and
§8, `identity-records.md` §4, `hope.md`, and AGENTS.md's invariants: one
store operation per multi-row change, `friend_writes` and the lock order,
owed work. It is written against main plus PR #511
(`stale-identity-sessions`), whose `holds_its_key` and odd/even account
epoch §8 supersedes.

---

## 1. Summary

Accounts live in one TOML file each, roles in a second file, successor
commitments and accepted rotations in a third, append-only one, and
everything an account owns elsewhere (its mail, relationships, news
subscriptions, push devices, avatar, reactions) in SQLite. Because the
account and what it owns are in different stores, every act that changes
both is a sequence of writes with a recovery story: a delete renames the
file to a tombstone and finishes from a tick, an unlink owes its drops
and re-reads the link before running them, a rotation writes a line
before it moves and another after, and a login re-reads its account
after it joins in case a write landed in between. Each of those is
correct, and each is a place a new path can get wrong.

This proposal splits the stores in two (§4.1). The **core file** holds
the accounts, roles, HOPE secrets, anchors and rotation states, beside
what must change atomically with an account because sessions are told
of it at once or because a lag would be seen: the relationships, the
inbox (which already joins the relationships' tables), the bans and the
moderation trail. An account act and every core row it touches are one
transaction. The **separate stores** (chat history with its reactions,
news, avatars, push devices) keep their own files, so their writes never
wait on an account transaction (on a new install; an existing server
whose stores share the inbox file keeps sharing that file's SQLite write
lock, though no account lock, §4.1). What an account act owes them is written
as **owed jobs** in the same core transaction (a transactional outbox):
each store has one writer, which applies the sessions' live writes and
the acts' jobs from one queue in the order they happened, the jobs
entering it at their act's install, in commit order; a marker set in the
job's own transaction makes a replay apply nothing twice, and a store
restored from a backup is brought forward by the same replay.

The server keeps an in-memory view of the accounts built from the core
file and replaced only from what a commit read back, so no login, act or
lookup reads the disk. Passwords become argon2id hashes; while HOPE is
on, each password is also kept as a HOPE secret, sealed under a key in a
file of its own, because HOPE's MAC needs the password itself. The
operator's `hxd account` and `hxd role` talk to the running server over
a local socket, so their changes reach sessions at once and run through
the same transactions; with no server running they write the database
directly. The first start imports the old files in one transaction and
renames them aside. No database file is merged into another.

What goes away is listed in §10 with a reason for each: the tombstones
and the delete's owed finish (become jobs), `assoc`,
the fingerprint index, the account epoch dance, the file-side half of the
successors file's two-phase status, most of `Cause::Unlinked`'s separate
re-reads, and the I/O in `holds_its_key`. What stays, stays because it
covers a registrar, a network, a clock or a serializer the transaction
cannot join, not a gap between two stores.

---

## 2. Key decisions

Misha's decisions are marked M; this design's own are marked D. Each D
is open to change at the gate.

| # | Decision | Why |
|---|---|---|
| M1 | Accounts, roles and the successors file move into SQLite; rooms and invites are phase 2; config and key files stay files; the registrar's database stays separate | The three are the state an account act changes together with the store; the rest is configuration an operator edits, or a separate service |
| M2 | A core database file for accounts and what must change with them atomically; chat history, news, avatars and push devices stay in files of their own, reached by owed jobs (a transactional outbox); the per-section paths stay; no file is merged; SQLite is mandatory for the core file | Chat and news writes stay off the account transaction's write lock, and the one data move that was riskiest, the merge, goes (§4.1). Revised from the first draft's single file |
| M3 | Account model unchanged; normalized tables; unique link; comments lost | The model is right; what was wrong was where it lived |
| M4 | argon2id for every password; dummy verify for an unknown login; HOPE secrets sealed under a separate key while `[hope]` is on; nothing deletes the secrets on its own (HOPE off or `classic = false` keeps them, unread), and `hxd hope clear` deletes them and rotates the key | A copied database should not yield passwords; HOPE cannot work from a hash; turning HOPE off for a while must not cost every account its HOPE login. Revised from the first draft, where HOPE off deleted them |
| M5 | CLI over a local admin socket to a running server, direct to the database otherwise | One writer while the server runs, and changes told to sessions at once |
| M6 | Import at first start in one transaction, rename aside, never delete, ignore a restored file with a warning, refuse to start on a failed import | Nothing an operator had is lost or half-moved |
| M7 | `hxd account import`/`export`/`edit`; round trip in CI; downgrade documented | The files stay the interchange format |
| M8 | A memory account store and a conformance suite over both | AGENTS.md's rule for every store |
| M9 | Minor release with an Upgrading note | A config key, a schema migration and a data move |
| M10 | Delete the workarounds that existed only because accounts and relationships were separate stores | §10 |
| D1 | The core decides from the in-memory view and commits a list of parts with expectations; the store checks the expectations and runs the parts in one transaction, and answers the rows as they now read. Account parts are plain row writes; the foreign parts (purge, claim, rotate) are the stores' existing composite operations, run inside the transaction with whatever reads they make there | The rules about accounts stay in one place (hxd-core), the cross-domain operations keep their one implementation, and the view is installed from what the database holds, not from what the core meant (§5) |
| D2 | The view holds every account, resolved, with its row generation and its credential generation (`cred_gen`), both from the never-reused counter; attach compares the account and `cred_gen` under the roster lock | Replaces `account_settled`'s re-read and the odd/even epoch with a check that needs no I/O and cannot miss a write (§8) |
| D3 | Chat-line reactions are reached like every separate store, by an owed job, which the reaction desk runs as one of its ops | They live with the chat log and change in the desk's order; a job that is a desk op keeps that order (§4.4) |
| D4 | The rotation keeps two durable steps, accepted then moved, each one transaction | Refusing the predecessor must not wait on the moves, which can fail (§7.2) |
| D5 | A server-wide advisory lock on a lock file beside the database, held by the server for its life and by a direct-mode CLI for its command | Makes "is a server running" a fact rather than a guess from a socket or a status file (§12) |
| D6 | Import refuses, drops with a warning, or skips, by one principle: who can log in, and how, and what each mailbox is keyed by, is the same after as before | A file that today locks an account must not become an open door because the importer was lenient (§11.2) |
| D7 | Listed role names must name a role, enforced by the account store (foreign keys stay off, §4.2); import drops a name with no role behind it, with a warning | A dangling name grants nothing today; keeping it costs a constraint the store can otherwise enforce (flagged in §20) |
| D8 | The values that must never be lost or forked (password hash, HOPE secret, identity link) are written only through parts whose payload types have private constructors in one module | A new path cannot write them by accident; the compiler is the check (§5.4) |
| D9 | Each separate store has one writer, holding its write connection alone; live writes and jobs reach it through one FIFO queue; a job is applied in a transaction that sets the store's marker, and a replay applies only what is above the marker | The store's history is then the order things happened in, so no row needs a stamp and no login a hold; the spike held every invariant this way, and broke without the marker (§4.4) |
| D10 | The import runs only in a server start, never from a CLI command | A CLI run between replacing the binary and restarting would rename the files a still-running older server is using (§11.1) |
| D11 | A rotation's acceptance and an anchor that fail to commit are kept in memory and retried from the owed tick | Refusing the predecessor and holding an anchor are the safe direction, as the successors file's code keeps them today when its write fails (§7.2) |
| D12 | The outbox's rules: jobs written in the change's transaction; enqueued at the act's install, in commit order, as one step with the view change against a live write's resolve-and-enqueue; applied once, by the marker | Misha's principle, as the spike showed it has to be held (§4.4) |
| D13 | What a job names (login, key, destination) comes from the state its own commit leaves, or is guarded by an `Expect` on the account's generation | A job planned from a view an earlier commit had not yet reached purged the wrong mailbox in the spike (§4.4) |
| D14 | The inbox and the bans stay in the core file | The inbox's queries join the relationships' tables and a request is a message row and a relationship row written together; a lagging ban move would let a banned identity in under its successor key (§4.1) |
| D15 | A separate store resolves a one-person session's mailbox from the view at each read and write, under its write lock | A bare-login session still connected after its account links writes under the key from the link's install on, so the link's claim job leaves nothing behind and no separate store needs a claim at login or a mark to remember one (§4.4, C1) |
| D16 | `[store] path` is required once anything has been imported or bootstrapped | One pin for the core file, which a change to the sections can then never move; a sentinel file could be lost to a config change as easily (§4.1) |

---

## 3. What moves, what stays

Moves into the core file: every account file's contents, the roles file,
every line of the successors file (anchors, `next` anchors, rotations
with their state, records). The account files' and roles file's
comments are not kept.

Stays where it is: the relationships, the inbox, the bans, the moderation
trail, the emoji catalog and the identity records, all of which are in
the core file already on a server that has an `[inbox]` (§4.1); chat
history, news, avatars and push devices in whatever file their section
names today.

Stays a file: `hxd-ng.toml`, TLS certificates and keys, the identity
server key and its handovers (`hxd identity successor`/`handover`), the
link key, the agreement and banner, the new HOPE secret key (§6.2), the
registrar's database, and, until phase 2, the rooms file and the
registrar's invites file.

Stays in memory as now: a session's deny mask, the roster, the identity
state's card, device and token caches (`IdentityState::tables`), and the
reaction desk's live state.

---

## 4. Data model

### 4.1 The core file and the separate stores

**Which file is core.** `[store] path` names the core file. When it is
absent, the core file is the one `moderation::db` resolves today
(`[inbox] db`, else `[history] db`, else `[news] db`), which already
holds the bans, the moderation trail, the emoji catalog and the identity
records, and, where there is an `[inbox]`, the relationships and the
inbox; with none of those set, it is `hxd-ng.db` in the parent directory
of
`[paths] accounts`, where an operator's data already is (open question
1), not beside the config, since the Docker image's generated config is
under `/run`. So an existing server's core file is a file it already
has, and nothing core has to move. Moving core rows between files is
not something this design does, so one check refuses to start, naming
both files, whenever a file the sections' resolution could name (`[inbox]
db`, `[history] db`, `[news] db`, the default `hxd-ng.db`) holds core
rows and is not the resolved core file. It covers a `[store] path`
elsewhere, and a section added or removed that moves the resolution off a
core file in use, without requiring `[store] path` of every server. A
file holds core rows when any core table in the table below has a row.
An `[inbox] db` naming another file than the resolved core file refuses
too, whatever that file holds: the inbox is core, and one thing named in
two places is a config error.

The core file is pinned by one mechanism: once anything has been imported
or bootstrapped, `[store] path` is required. Resolution from the sections
can change under an operator who adds `[inbox]`, or removes it to turn
off offline mail, and a server that resolved to a fresh file would find
nothing to import (the sources renamed long ago) and bootstrap a
guest-only server over a real one; a sentinel file beside `[paths]
accounts` could itself be lost to a later config change. So the upgrade's
first start, with `[store] path` absent, resolves the core file as above,
imports into it, and then, and at every start after, refuses to run
until the config names it, printing the exact line to add. A start whose
`[store] path` names a fresh file while `<accounts path>.imported`
exists refuses as well, as a second guard. The Docker entrypoint writes
`[store] path` into the config it generates; a mounted config is the
operator's and must set it (the image's docs say so). `[store] sync`
takes over `[inbox] sync`: `[store] sync`, else `[inbox] sync`, else
normal; the chat log's connection takes it where it shares the core
file.

Order at the creation of a core file, by the server or a direct-mode
CLI alike: the schema, `core_id`, the placements of the separate stores
(below), then the import or the bootstrap, all in one transaction, then
the renames of the imported sources.

**Each store, core or separate.** A store may be separate, and lag behind
an account act, only if no read or write path can observe or extend a
lagging row: every path that writes it, or reads it under a mailbox, goes
through its writer's queue behind the act's jobs (§4.4), and what the
others can see meanwhile is listed in §7.3.

| Store | Where | Why |
|---|---|---|
| Accounts, roles, HOPE secrets, anchors, rotation states, owed jobs | core | The subject of this design; a login is decided from them |
| Relationships (`friend_*`, `relation`, `relationship`, `block`, `messaging_account`, `request_hold`, `request_ledger`, `identity_rotation`, `friend_moved`, `friend_orphaned`) | core | A link, an unlink, a delete and a rotation change them together with the account, and sessions are told at once (friend entries, presence); a lag would be seen by the other party |
| Inbox (`message`, `message_reaction`, `message_stub`, `mailbox_seq`) | core | Its queries join the relationships' `relation` table (`LIVE`, `hxd-store-sqlite` lib.rs), a request or instant message is a message row written with a relationship row, and a rotation's `restamp` rewrites messages from `rotate_reporting`'s answer: it cannot be in another file than the relationships without breaking those into separate writes. Today it already shares their file |
| Bans, `network_ban`, `link_ban`, the moderation trail, reports, `media_block` | core | A rotation copies the predecessor's standing identity bans to the successor. Lagging, the successor key would log in unbanned until the job ran: a ban evasion window, and with a store down an unbounded one. The trail and reports go where the bans are, as today |
| Emoji catalog, identity records cache | core, unchanged | Not account rows; they are in that file today and nothing moves them |
| Chat history (`chat_line`, `chat_reaction`, `room_mark`) | separate (`[history] db`) | Account acts touch only reactions: a delete forgets them, a claim or rotation rekeys them. While a job is pending, a deleted account's reactions are still counted and its nick listed under "who reacted", as they are today between a delete and its desk op (counts are not a mailbox-keyed read, §4.4); no session of the account is left to add or remove one, and a re-created login's reactions queue behind the forget. Lines themselves are not purged with an account; their `login` and `guid_from` (`login:<login>`) name the login, so a re-created login's retried guid could be answered as the old account's line within the retry window: classified as an exception in §14.8, and the slice checks the window and adds the line's stamp to the guid match if it is long |
| News (`news_sub`, authorship on `news_article`) | separate (`[news] db`) | A delete purges subscriptions, a claim and a rotation move them and the authorship. A notification asks `mailbox_access`, which answers none for a deleted login, so a lagging subscription pushes nothing; a pending rotation shows the predecessor as author until it moves, and the successor's subscriptions queue behind the move. The thread fan-out, a read by thread rather than by mailbox, drops a row whose owner a queued job names (§4.4), so a re-created login is never notified for the old account's threads |
| Avatars (`avatar`) | separate (`[avatars] db`) | An account's avatar is read for a session of its login, a read that waits behind the purge; an identity's moves with a rotation, and until it does the successor shows none, and a new one it sets queues behind the move |
| Push devices (`push_device`, `push_sidecar`) | separate (`[push] db`) | A push is sent only for a mailbox the domain decided to notify, through the core view; a deleted or rotated-away mailbox is never notified, so a lagging device row is never used; the devices a push goes to are a mailbox-keyed read, which waits behind a queued purge of that mailbox (§4.4) |

**Paths of the separate stores.** Each keeps its section's path as today.
Where today's default puts a separate store in the core file (no `db` key,
falling back to `[inbox] db`), it stays there: the jobs reach it the same
way, a store being separate by its access path, not by its file. Where
each separate store lives is decided once, at the start that creates the
core file, and recorded in the core's `store_meta` (`placed:<store>`); it
is never inferred again, least of all from whether a table is empty
(every file has every table and some are seeded, and a chat log emptied
by retention flipping to a new file would restart `chat_line`'s ids
under replies and reports that name old ones). Only the stores whose
sections are configured are placed then; a section added later is placed
at the start where it first appears. A new install, where none of the
files today's resolution names (for the core or for any configured store)
exists yet, places each separate store whose section names no file in a
file of its own beside the core (`<core stem>-history.db` and so on), so
a new install has chat and news off the core file's write lock from the
start; otherwise the server's placements are recorded as its config
resolves them today. Which of the two the core is, created by this build
or there before it, is recorded once as `store_meta`'s `core_origin`; a
section added later with no file of its own is placed beside a core this
build created, and in today's fallback (the shared file) on one that
was there before, where an earlier run of that section may have left
its rows. An operator command decides by the same rules and records no
placement (D10); one that makes or opens the core records its origin,
which is the same whoever records it, so a later start does not take a
core a command made for one it found. The core file is made with its
origin, and at the server's start its placements, in the transaction
that writes its schema, and a file with no schema counts as absent. A start whose config
resolves a store to another file than its placement refuses, naming
both. An existing server that
wants that moves a store out with `hxd store split <section> <file>`,
an offline command (later, Misha's answer to question 11), never at
an upgrade.

**No merge.** The first draft merged every per-section file into one;
that, with its seeded rows, FTS tables, `sqlite_sequence` and recovery
from a crash between copy and rename, was the riskiest data move in it,
and it is gone. Nothing at an upgrade copies rows between files.

**SQLite** is mandatory for the core file, so the `inbox` Cargo feature
stops gating `hxd-store-sqlite`. The separate stores stay optional, each
configured by its section, and the features that gate them (`push`,
`feeds`, `media`) keep doing so; CI's `--no-default-features` run keeps
checking them. The chat log keeps its own connection (`open_beside`)
where it shares the core file.

### 4.2 Tables

New tables, added by one schema migration in `hxd-store-sqlite`:

```sql
CREATE TABLE account (
  login           TEXT    PRIMARY KEY
                  CHECK (login = lower(login) AND length(login) BETWEEN 1 AND 31),
  name            TEXT,              -- NULL: the login
  password_hash   TEXT,              -- PHC string; NULL: no password
  bot             INTEGER NOT NULL DEFAULT 0,
  identity_fp     BLOB    UNIQUE CHECK (identity_fp IS NULL OR length(identity_fp) = 32),
  identity_login  INTEGER,           -- NULL: default (true)
  allow_self_link INTEGER,           -- NULL: default (true)
  reserve_name    INTEGER,           -- NULL: default (false)
  pronouns        TEXT,              -- only a value pronouns::valid accepts
  generation      INTEGER NOT NULL,  -- from store_meta's counter, at every change
                                     -- but to its device tokens: never reused
  cred_gen        INTEGER NOT NULL,  -- from the counter, at create and at every change
                                     -- to how it authenticates by a secret: password,
                                     -- identity_login, bot (never the link, §8)
  created_at      INTEGER NOT NULL,
  CHECK (NOT bot OR (password_hash IS NULL AND identity_fp IS NULL AND login <> 'guest'))
);

-- One row per bit the account's own record names, either way: a named
-- key, a raw_bits entry or a raw_deny entry alike.
CREATE TABLE account_access (
  login TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  bit   INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 63),
  granted INTEGER NOT NULL CHECK (granted IN (0, 1)),
  PRIMARY KEY (login, bit)
) WITHOUT ROWID;

-- One row per [extra] key named; absent is None (derives).
CREATE TABLE account_extra (
  login TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  key   TEXT    NOT NULL,   -- one of the Extras keys, or 'personal'
  value INTEGER NOT NULL CHECK (value IN (0, 1)),
  PRIMARY KEY (login, key)
) WITHOUT ROWID;

CREATE TABLE role (
  name        TEXT    PRIMARY KEY,
  title       TEXT    NOT NULL,
  color       INTEGER CHECK (color IS NULL OR color BETWEEN 0 AND 16777215),
  position    INTEGER NOT NULL DEFAULT 0,
  mentionable INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE role_access (
  role TEXT    NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  bit  INTEGER NOT NULL CHECK (bit BETWEEN 0 AND 63),
  PRIMARY KEY (role, bit)
) WITHOUT ROWID;
CREATE TABLE role_extra (
  role TEXT NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  key  TEXT NOT NULL,
  PRIMARY KEY (role, key)
) WITHOUT ROWID;

-- The roles an account lists, in its order.
CREATE TABLE account_role (
  login TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  role  TEXT    NOT NULL REFERENCES role (name) ON DELETE CASCADE,
  ord   INTEGER NOT NULL,
  PRIMARY KEY (login, role)
) WITHOUT ROWID;
CREATE INDEX account_role_role ON account_role (role);

-- While [hope] is on: each password, sealed (§6.2).
CREATE TABLE hope_secret (
  login  TEXT PRIMARY KEY REFERENCES account (login) ON DELETE CASCADE,
  key_id BLOB NOT NULL,
  nonce  BLOB NOT NULL,
  sealed BLOB NOT NULL
);

-- The ng devices that log in with a token in the password's place. A
-- token is of the credential and the link it was issued under: the parts
-- that move either delete it.
CREATE TABLE device_token (
  login      TEXT    NOT NULL REFERENCES account (login) ON DELETE CASCADE,
  selector   BLOB    NOT NULL CHECK (length(selector) = 16),
  verifier   BLOB    NOT NULL CHECK (length(verifier) = 32),  -- SHA-256 of the secret
  cred_gen   INTEGER NOT NULL,   -- the account's at issue
  floor      INTEGER NOT NULL,   -- its identity's device epoch floor then, or 0
  device     TEXT,
  created_at INTEGER NOT NULL,
  used_at    INTEGER NOT NULL,
  addr       TEXT,               -- as of used_at
  PRIMARY KEY (login, selector)
) WITHOUT ROWID;

-- Successor commitments (identity spec §3.4): first one stands.
CREATE TABLE identity_anchor (
  identity  BLOB PRIMARY KEY CHECK (length(identity) = 32),
  successor BLOB NOT NULL    CHECK (length(successor) = 32),
  via_next  INTEGER NOT NULL DEFAULT 0  -- the anchor is a rotation's next
) WITHOUT ROWID;

-- Rotations accepted or held here (identity-records.md §4).
CREATE TABLE identity_rotation_state (
  predecessor BLOB PRIMARY KEY CHECK (length(predecessor) = 32),
  successor   BLOB NOT NULL,
  -- pending, moved, held, waiting, finishing
  state       INTEGER NOT NULL CHECK (state IN (0, 1, 2, 3, 4)),
  accepted_at INTEGER NOT NULL,
  -- the login a finishing one's link had gone to, at its import
  login       TEXT CHECK (login IS NULL OR state = 4)
) WITHOUT ROWID;
-- One rotation into a key that moves, as accept_rotation refuses a
-- second; a held one is what `hold` records when rotate refused a
-- second into a successor, and the import leaves held ones out of
-- the same check, so they are left out here.
CREATE UNIQUE INDEX identity_rotation_state_into
  ON identity_rotation_state (successor) WHERE state <> 2;

-- The outbox (§4.4): what an account act owes a separate store. Never
-- deleted when done, only marked, so a store restored from a backup can
-- be brought forward by replaying it.
CREATE TABLE owed_job (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  store       TEXT    NOT NULL,  -- history, news, avatars, push
  kind        INTEGER NOT NULL,  -- purge, claim, rotate
  login       TEXT,              -- the mailbox's login; NULL for a key no account links
  fp          BLOB,              -- its key, where it has one
  to_fp       BLOB,              -- a claim's or rotation's destination
  created_at  INTEGER NOT NULL,
  done_at     INTEGER,           -- NULL until JobDone, which may lag the store's marker
  skipped     INTEGER NOT NULL DEFAULT 0,  -- done by the operator's `--skip`: never applied, never replayed
  attempts    INTEGER NOT NULL DEFAULT 0,
  last_error  TEXT
);
CREATE INDEX owed_job_pending ON owed_job (store, id) WHERE done_at IS NULL;

CREATE TABLE store_meta (
  key   TEXT PRIMARY KEY,   -- bootstrapped, imported, hope_key_id, next_generation,
                            -- core_id, core_origin, placed:<store>, compacted_through:<store>,
                            -- stamped:<store>; and for a store placed here,
                            -- applied_through:<store>, run_id:<store>
  value BLOB NOT NULL
);

CREATE TABLE run_log (      -- every run id a start stamped, or began to, on a store
  store   TEXT NOT NULL,
  run_id  TEXT NOT NULL,    -- hex, as store_meta holds it
  PRIMARY KEY (store, run_id)
);
```

In every separate store's file, a `store_meta` gains `core_id` (the core
file's random id, so a store is never brought forward from another
server's core), `applied_through:<store>` for each store the file
serves (job ids are global and several stores can share a file, so one
marker per file would let one store's writer skip another's jobs), and
`run_id:<store>`, the run id of the last start that stamped it
("A store that is not what it was", below). No row is stamped.

A rotation is unfinished while it is pending; *waiting*, one kept from
moving because another account links the key it lands on; or *finishing*,
one the import found pending with nobody linking its predecessor, whose
link had moved, or never was (`login` is the account it went to), under a
build that kept rotations in the successors file. One that build noted
moved whose predecessor an account still links left that account behind,
and is imported as one pending. Any of the three can move or wait; only the import makes
one finishing. The successors file is imported apart from the accounts,
which earlier builds imported without it, in one commit with
`successors_imported`. The anchors and rotations are served from these
rows (`hxd_core::accounts::rotations`), and `Core::rotate_committed` is
§7.2's one commit that moves a rotation.

The existing `identity_rotation` table (the records `keep_rotation_record`
keeps) is unchanged; a record now goes there in the same transaction that
accepts its rotation, or in a part of its own when it is shown after.

Foreign keys are on: the bundled SQLite is built with
`SQLITE_DEFAULT_FOREIGN_KEYS=1`, so every connection enforces the
`REFERENCES` above (and the news schema's, as it always has). The
account store does not lean on them: a role's delete takes it out of
`account_role` in the same transaction, an account's delete takes its
`account_access`, `account_extra`, `account_role`, `hope_secret` and
`device_token` rows, and a write naming a role that does not exist is
refused, each by its own statement, so the memory store, which has no
references, is held to the same answers by a conformance case for each.
No existing table gains a foreign key to `account`: the rows an account owns are
keyed by mailbox (login, or fingerprint), and a delete purges them by
mailbox in its own transaction.

### 4.3 What the constraints carry, and what the core does

The schema enforces: lowercase logins, one account per fingerprint, a
bot with no password, no link and not `guest`, access bits in range, one
live rotation into a key (held ones aside); the store enforces the
references (§4.2).
The core enforces, under its expectations (§5.1), the rest of what
`Anchors` refuses today: no rotation from a key that has rotated, none
from a key anchored to another successor, none into a key anchored to
anything but the rotation's `next`, no anchor for a key that is a
rotation's successor except its `next`, and the anchor ceiling
(`MAX_ANCHORS`, kept). The core enforces what depends
on configuration or on more than one row: the login character set
(`valid_login`), the reserved system login and `@`-logins (§11.2), a
role's name rules, `everyone` always present and undeletable, the
pronouns rule, and `identity_login` read as true on an account with no
password. Every derived default stays derived at resolution
(`AccountConfig::derive`), so the rows hold exactly what an account file
said.

`history_named` (bit 56 named either way) is "an `account_access` row
for bit 56 exists, or a held role grants 56". The `chat_history` alias
is read at import and never written.

---

### 4.4 The outbox

An account act that owes a separate store something writes it as an
`owed_job` row in the act's own core transaction (rule 1: no path makes
the change without its jobs). What each act owes:

| Act | history | news | avatars | push |
|---|---|---|---|---|
| Delete | forget the reactions of the mailbox and of the bare login | purge subscriptions | purge the account's avatar (`a:<login>`) | purge devices |
| Link, operator link (claim) | rekey reactions login -> key | move subscriptions and staged attachments login -> key | - | move devices login -> key |
| Every account linked before its link owed these (once, from the first start) | the same claim | the same | - | the same |
| Rotation moved | rekey reactions from -> to | move subscriptions, staged attachments and authorship | move the identity's avatar where the successor has none, drop it where the successor has one | drop the predecessor's devices |

A claim owed once to every linked account stands in for the claim at
every login that the separate stores no longer make: an account linked
under the old build while a session of it was up may have rows under its
bare login that its next login would have moved, and nothing else would.
The owed tick writes them, 64 accounts a commit, each batch once the
last is done, with how far it got in `store_meta`.

**One writer per separate store (rule 2).** Each separate store has one
writer that alone holds its write connection. Live writes and owed jobs
reach it through one FIFO queue, and the writer applies the queue in
order, so the store's own history is the order the core's acts and the
sessions' writes happened in. No row carries a stamp; nothing is
reconstructed after the fact. The history store's writer exists already:
it is the reaction desk, which applies every write to the log's
reactions as an op in order (AGENTS.md); the news, avatar and push
stores each get a writer thread of their own. Every write of the rows
jobs touch goes through the store's writer, live or owed, a session's or
the server's own (a revoked key's devices taken, `last_push_at`, a
sidecar's delivery point). In the history store that is the reactions:
public chat's lines are committed on the log's own connection
(`ChatCommit`), and `room_mark` and the log's prune write beside the desk
as today, none of which a job touches or depends on; the lines' `login`
and `guid_from` are the §14.8 exception.

The desk is a job's writer with one change, since it has no thread and
answers a failing op and moves on. A job op that fails stays at the head
as the desk's *current* job: a reaction, a moderator's forget or a read
of one's own under a mailbox it names is refused busy, every other op
applied as ever. It is retried by the owed tick, never by a leader
sleeping in place, since a leader may hold a room's serial or
`friend_writes` and chat would stop with it. Nothing is parked, so the
desk's queue needs no bound of its own: its callers each wait on their
one op. So a re-created login's or a successor's reaction is never
applied before the forget or rekey ahead of it, and a failing history
store costs only the mailboxes its job names and those of the jobs
queued behind it, which wait on it for the marker's order.

**Enqueued at install, in commit order.** An act's jobs enter each
store's queue at its install (§5.3), in the same step that changes the
view and ends the sessions it ends, and installs happen in commit order:
a commit that changes the view takes the next value of an in-memory
commit sequence while it still holds the core's commit connection, so
the sequence is the commit order, and an install waits for the one
before it (a failed commit takes no value, so nothing waits on it). A
live write resolves its mailbox from the view, checks its session is
staying, and enqueues, as one step against an install: each store's
enqueue takes the *install lock* shared, and an install takes it
exclusive. So a write decided before an act's install is queued before
its job and taken by it; one decided after sees the new view: a doomed
session is refused, a session of a linked account resolves to the key, a
re-created login's writes are queued after the old account's purge and
kept. Nothing needs to be held: a login may be re-created, a key linked
or a rotation's successor written to at once, and no write is answered
busy for want of a job.

**Mailboxes resolved at write time.** That resolution is what lets the
separate stores drop the claim at every login. Today a session writes
under the mailbox it logged in with (`sess.mailbox()`; a push
registration resolves its own, `Core::mailbox_now`), so a session that logged in before its account linked a key
writes under the bare login, and the claim at every login exists to move
those rows (the comment in `session.rs` names two windows: a login that
read the directory before the link was written, and an account linked
from another device while a session of it was up). For a session whose
account is one person (`is_person`; not `guest`, not the system
session), every write and every mailbox-keyed read of a separate store
resolves the mailbox from the view as it enqueues: the key the account
links now, else the login. The sessions that are not a person keep the
mailbox rules they have today, which keep them out of these stores but
for an identity guest's avatar under its proved key (`i:`), which only a
rotation's avatar job moves, and which goes through the avatar writer
like any write. A session acting under a key its account no longer
links (#511's `IdentityGivenUp` case) is refused, as #511 refuses its
core acts, rather than resolved to a key it never proved. The in-memory
readers resolve the same way, or a session's own rows read as someone
else's: the reaction desk's "mine" (`reactor_key(&s.mailbox())` in its
line summaries, `line_reactions` and `reactions_asked`)
and the news subscription and timeline reads; the slice lists every
caller of `UserSession::mailbox` that reaches a separate store and moves
each. The core's claim at every login (inbox, relationships) stays as
today, for the core rows sessions still write under the mailbox they
logged in with, decided under `friend_writes` with an `Expect` that the
account still links the key, behind today's read-first `claimable` gate.

**Reads wait for the writes before them under their mailbox.** The
spike behind this design modeled writes; reads need the same order, or a
re-created login could read the old account's rows while the old purge
is still queued (a push sent to the old account's devices is the case
that matters). Each writer keeps in memory the mailboxes its queued and
current items name (a job's login, key and destination; a live write's
mailbox). A read keyed by a mailbox (a session's subscriptions or
timeline, the devices a push goes to, a session's own reactions, "mine")
resolves under the install lock shared, as a write does, and if an item
ahead of it names its mailbox, waits until the writer has applied those
items, then reads from the store's read connection; past a bound it is
answered busy. With nothing queued under its mailbox, as almost always,
it reads at once, so one prolific reactor's long forget, or one store's
failing job, delays only the reads of the mailboxes it and the jobs
queued behind it name. A read by
something other than a mailbox does not wait, but where it attributes
rows to an account it drops rows whose mailbox a queued or current job
names: the news thread fan-out (`subscribers`, then `mailbox_access`),
which would otherwise notify a re-created login for the old account's
threads. Counts and "who reacted" on a line, and an avatar fetched by
id, neither wait nor filter: what they show of a deleted account until
its job runs is listed in §7.3.

**What a job names is fixed by its commit.** The login, key and
destination a job names are read from the state the act's own commit
leaves, or guarded by an `Expect` on the account's generation (or
`Expect::Unlinked` for a key no account links), never taken from a view
an earlier commit has not yet reached. Account acts decide under
`account_writes`, which they hold from the decision through their
install, so their view is current; the login-time claim, which decides
under `friend_writes` alone, carries the `Expect`. The spike found the
case: a delete planned while an earlier link was committed and not yet
installed purged the bare login instead of the key.

**Marked in its own transaction.** A store applies a job in one
transaction that also sets `applied_through:<store>` to the job's id, and
skips a job at or below it. `JobDone` in the core follows and may lag or
be batched: it only records what the marker already says. A job's effect
is not idempotent by itself (a purge applied again would take a later
account's rows); the marker is what makes replay safe, and nothing may
apply a job past it.

**Replay before serving.** At start, before the queue accepts a live
write, every job of the store above its marker, done or pending and not
skipped, is applied in id order, then the pending ones are marked done.
A store restored from an older backup is brought forward the same way,
since every job above its marker came after every row it holds; so is a
store whose section was absent while jobs for it were written (they were
marked done at once, nothing then to apply them to) and has now come
back with its old file.

**Long jobs.** A job may be cut into ops by line or key range, each its
own transaction, the last setting the marker: a prolific reactor's
forget, a large device purge. Between ops the writer may take live writes
from behind the job, except those under a mailbox the job names, which
wait in memory until the job's last op; nothing of this survives a
restart, since replay finishes a cut job before any live write. The
desk's in-memory half of a forget or rekey (`live.forget`,
`live.rekey`) is posted to the desk with the job, just before it, and
run once whether or not the job ever runs.

**Backpressure.** Each queue is bounded; a live write past the bound is
refused busy, and a write is answered once applied. An install's jobs
always enter, whatever the bound, since an act already committed cannot
be refused.

**A store down, a job that always fails.** The writer retries with
backoff; a live write or a read under a mailbox that it, or a job queued
behind it, names is refused busy at once, as every write to a failing
store is today. Behind anything else a caller waits two seconds: a write
not begun by then is taken off the queue and refused, so nothing refused
is applied later, and one begun is waited out. `hxd store jobs --skip <id>`
(through the socket, logged, asking for confirmation) marks a job done
with `skipped` set, without applying it: the writer moves past it, and
replay never applies it, against any copy of the store. Its rows stay,
for an operator who has decided they may.

**A store not configured.** A job for a store whose section is absent is
marked done at once, with nothing to apply it to; if the section comes
back to its old file, replay applies it before serving, as above.

**A section added later.** A store whose section first appears after the
upgrade is placed at that start (`placed:<store>`). Where that start
creates its file, the store is empty and owes nothing to the past, so
its `applied_through:<store>` is set to the highest job id there is.
Where the placement is a file that already exists (the shared file of a
core from before this build, §4.1), the file may hold the store's rows
from before, so the marker stays where it was (none, on a file that never
served the store: 0) and replay applies every job of the store above it
before serving, those marked done while the section was absent included,
so a delete's purge reaches rows written before the delete. For that, on
a core from before this build, compaction is held back for every store
not yet placed as it is for a placed store whose section is absent, at
0, until the store is placed: such a store may yet come back to the
shared file.

**A store that is not what it was.** At start, before serving, each
configured separate store is checked against the core:

- its file missing: the start is refused, naming the section and the
  path. A missing file is as likely a volume that failed to mount as a
  store lost, and making a new one would restart `chat_line` and
  `news_article` ids under the reports, the moderation trail and the
  replies in the core that name old ones. `hxd store recreate <section>`
  makes it on the operator's word: an empty file, `sqlite_sequence`
  seeded above the highest id the core names in it (`report`,
  `moderation`, `message.re` and the rest, from the §14.8
  classification), and `applied_through:<store>` set to the highest job
  id, since an empty store owes nothing. What lived only there is lost
  and said so: for the history store, the rooms' `room_mark` signing
  marks, which the command lists from the rooms it can see and which
  phase 2 moves into the core file;
- its `core_id` another core's: refused ("this store belongs to another
  server's core file"); missing on a file this server made: set;
- its `sqlite_sequence` for a table whose ids the core names (`chat_line`
  and `news_article`, from the §14.8 classification) below the highest
  such id the core names: refused, since a file restored from an older
  backup would issue those ids again under the reports, the moderation
  trail and the replies that name the old ones. `hxd store recreate
  <section> --keep` raises the sequence above them in the existing file
  on the operator's word;
- its `applied_through:<store>` above the highest job id the core ever
  issued (`owed_job`'s `sqlite_sequence`, which compaction does not
  lower): refused, the core having been restored from a backup older than
  the store and about to issue those ids again, which the store would
  skip as applied. Restoring matching backups, or `hxd store recreate`,
  is the way on;
- a job of this store that compaction deleted with an id above the
  store's `applied_through:<store>`: refused, since the store needs a job
  that is gone; the operator recreates it or restores a newer copy. Each
  store's floor is its own (`compacted_through:<store>`);
- its `run_id:<store>` not the core's (the lineage check, below):
  refused.

**The lineage check.** Job ids catch a core restored from before a job,
and the id sequences one restored from before a line or article the core
names; neither catches a core and a store from two different histories
when no job and no such id came between them, as when matching backups
from before an account existed are restored and the restored server then
lives a second history. So each start of the server draws a random
128-bit run id and, after reading the id of each placed store whose
section is configured and checking it as below, and before serving:

1. in one core transaction, adds a row `(store, run_id)` to `run_log`
   for each placed store whose section is configured;
2. for each of those stores, in that store's file and its own
   transaction, sets the store's `run_id:<store>` to it;
3. in one core transaction, sets `stamped:<store>` for each store
   stamped in (2) that does not yet have it.

The principle is that no id reaches a store before the core has logged
it, so a store whose id the core's `run_log` does not hold for it comes
from a history the core does not know. A start accepts a store whose id
the core logged for it, whichever start logged it: a store restored from
an older backup of this lineage is accepted and brought forward by
replay, as above. It accepts a store with no id where the core has no
`stamped:<store>`, as a store placed for the first time, or from a
build before this check, is. Anything else refuses the start, naming
the store, its id and the core's newest for it, and saying what a valid
restore needs: the core and its separate stores from one moment, or the
core alone with `hxd store recreate` for each other store. A core
restored from before a start that stamped a store has no row for that
start's id, so it is refused against the newer store; matching backups
from before an account existed, restored and then run, log new ids that
a store of the first history never held, so such a store stamped by a
start after the copies is refused, its id logged by no copy of the core
the restore brought back.

A crash anywhere in a start leaves every id a store holds in the log,
however many starts in a row are interrupted, so the next start accepts
them; one after (1) and before (3) for a store never stamped leaves it
with no id and no `stamped:<store>`, which is accepted too. A section
absent at a start is not stamped and logs nothing, so re-enabling it
finds its old id in the log. `hxd store recreate` gives the new file the
newest id the core logged for it, or none where there is none, since it
holds nothing of any history; `hxd store split` keeps the file's
`run_id:<store>`, copying it with the rows. `recreate --keep` stamps the
existing file with that newest id on the operator's word, as it raises
the sequences: the way on for a valid copy the check cannot place, such
as one taken before the store's first stamp and restored after it,
which has no id once `stamped:<store>` is set. Those two aside, an
operator command in direct mode draws no run id and writes none (D10):
it makes the same comparison read-only, and refuses as the start would.
The log keeps a short row per configured store per start and is never
pruned, since a store stamped long ago can still be current.

What this does not tell apart is a core and its stores restored from one
moment, which is a valid restore, and copies taken within one run with
no start between them. The job ids and id sequences above catch some of
those, not all: a row keyed by a mailbox, such as a news subscription,
written after the core's copy moves neither, and a new account taking
that login would read it. The same holds for histories that part within
a run: a store copied later in the run the core's copy came from
carries an id the core logged, though it holds rows the restored core's
history never had. Telling those apart would cost something at every
write, so the restore procedure carries it: the operator restores a
core with the separate stores copied with it, or recreates them, and
restores a separate store alone only from a copy taken since the core
was last restored. A backup is taken with the server stopped, or as one
snapshot of the filesystem holding the core and its stores: copies of a
running server's files taken one after another can disagree (a line
logged between them and reported in the core), which the id sequences
refuse; `operating.md`'s Backups section says so with the restore rules
above.
The cost is two
small core transactions and one small transaction per placed store at
each start, nothing per write.

A replay that fails refuses the start, naming the job and the error;
nothing after it is applied, and the store is as the last applied job
left it.

**Compaction** (question 12, answered yes). The job log grows by one row
per delete, link and rotation. `hxd store jobs --compact <date>` deletes
done jobs older than the date that every placed store's marker has
passed, configured or not (a placed store whose section is absent holds
compaction back at its marker, since its jobs were marked done with
nothing applied, and bringing it back needs them; on a core from before
this build, so does a store not yet placed, at 0, "A section added
later" above, which `--compact` names as what holds it; configuring the
section for one start places it, replays its jobs and lets compaction
past),
and records for each store the highest of its jobs it deleted as
`compacted_through:<store>`, which the check above reads; the operator
picks a date older than their oldest backup of any separate store.

**What the spike measured.** A live write costs about 10 microseconds
more for the hand-off to the writer; the first write behind a chunked
50,000-row purge waited 0.4 ms. The spike (`outbox-spike`, mechanism B)
held every invariant of §14 through injected faults, crashes, backup
restores and threaded runs; its ablations broke when installs ran out of
commit order, when a writer learned of jobs late (by polling the job
table), when the marker was dropped, and when a chunked job let a live
write under its own mailbox through; of these the spike pinned only the
last as an asserted scenario, and slice 2b pins the others (§15).

---

## 5. Interfaces

### 5.1 The store

```rust
// hxd-core::account_store
pub trait AccountStore: Send + Sync + 'static {
    /// Everything the view is built from: accounts with their rows,
    /// roles, anchors, rotation states, owed account work, meta.
    fn load(&self) -> Result<Snapshot, StoreError>;
    /// Check every expectation, then apply every part, in one
    /// transaction (one lock hold in memory); answer what the touched
    /// rows read afterwards, read inside the same transaction. Any
    /// failure, an unmet expectation included, changes nothing.
    fn commit(&self, tx: &StoreTx) -> Result<Committed, StoreError>;
}

pub struct StoreTx {
    pub expect: Vec<Expect>,
    pub parts: Vec<TxPart>,
}

pub enum Expect {
    Generation(String, u64),     // the account reads at this generation
    Absent(String),              // no account of this login
    Unlinked([u8; 32]),          // no account links this key
    Links(String, [u8; 32]),     // the account links this key
    RoleIs(String, Option<RoleRow>),
    NoRotationFrom([u8; 32]),
    AnchorIs([u8; 32], Option<[u8; 32]>),
}

pub enum TxPart {
    // accounts and roles
    CreateAccount(AccountRow),
    UpdateAccount(AccountRow),          // replaces the row, its access, extras and roles
    DeleteAccount(String),
    Password(PasswordChange),           // private constructors: §5.4
    Link(LinkChange),                   // link, unlink, move: §5.4
    Token(TokenChange),                 // a device's login token: §5.4
    PutRole(RoleRow),
    DeleteRole(String),                 // cascades out of account_role
    ClearHopeSecrets,
    // identity
    Anchor { identity: [u8; 32], successor: [u8; 32], via_next: bool },
    Rotation(RotationChange),           // accept (with record), hold, record, moved
    // what an account owns in the core file
    Purge(Mailbox),                     // mail, message reactions
    Claim { login: String, fp: [u8; 32] },         // inbox and relationships claim
    InboxUnlinked { login: String, fp: [u8; 32] }, // the bare login's cursors past the key's
    Relationships(Vec<relationships::Part>, relationships::Report),
    RotateRows { from: [u8; 32], to: [u8; 32], now: SystemTime },   // §7.2
    // what it owes the separate stores
    Job(JobSpec),                       // owed_job, §4.4
    JobDone(i64),
    Settle(Vec<i64>),
    Meta(MetaKey, Vec<u8>),
}
```

`Committed` carries, for every login, role, anchor and rotation the parts
touched, its row as it now reads (or its absence), plus whatever the
foreign parts answer today (`Did` and the report's `left` for
relationships, the moved bans, the jobs written with their ids). The
view is replaced from that (§8), never from the parts.

The `Expect` list is how a decision made from the view is held to the
database. Each kind of row has one lock its writers decide under:
account and role rows `account_writes`, anchors and a rotation's
acceptance the lock of the *unwritten* set (§7.2), a rotation's
pending-to-moved `rotations`, and a link's key `friend_writes` beside `account_writes`. Under its lock the view is the database for those
rows, so an unmet expectation is a bug or a hand edit: the act is
refused, logged at error, and the view marked stale, so the server
exits and its next start builds the view from `load` (below, §5.3)
before any login, act or write reads it. Every expectation a part's own decision depends on is in its
commit; a drop owed by an unlink, for one, carries `Expect::Unlinked` of
its key, so "linked again" is checked inside the drop's transaction
without the store knowing the rule.

A commit is `BEGIN IMMEDIATE`: it reads its expectations and then
writes, beside the chat log's connection writing the same file, and a
deferred transaction upgraded to a write under WAL fails with
`SQLITE_BUSY_SNAPSHOT`, which no busy timeout waits out. SQLite checks
`CHECK` and `UNIQUE` per statement, so parts run in a fixed order the
store imposes, whatever order the core lists them in: unlinks before
links, a password cleared before `bot` is set, deletes before creates,
roles before the accounts that list them. A part naming an account the
same commit creates must be one that ranks after the create (a link or
a password set, never an unlink or a password cleared).

`SqliteStore` implements `AccountStore` on its main connection. The
relationship, inbox and moderation modules each gain a
`fn ..._in(tx: &Transaction, ...)` for the operations `Purge`, `Claim`,
`Relationships` and `RotateRows` need, and their existing trait methods
become one-line wrappers that open a transaction and call it, so there is
one implementation of each. The foreign parts are composites, not row
writes: `RotateRows` runs the inbox's `rotate` and
`rekey_message_reactions`, `rotate_reporting`, then `restamp` over what
`rotate_reporting` merged, and the copy of the bans
standing at `now`, each reading inside the transaction what it reads
today before it writes. `Committed` carries each composite's answer (the
merged and dropped edges, the report's `left`, the lost reactions, the
bans placed) for the install's follow-ups. The news, push and avatar
modules gain the job-applying operations instead (§4.4), each one
transaction in its own file, setting the store's marker.

The memory side is `MemoryDb`: one `Mutex` every memory store's operations
take first, shared by the memory stores of a test's core. One hold is not
one transaction, since a part that fails after another has applied would
leave the first: `commit` takes the lock, clones the state of the stores
its parts touch, applies every part to the clones, and swaps them in only
if all succeeded. The conformance case that fails each part in turn is
what holds both backends to it. The existing memory stores are built on
it; their own inner locks stay, always taken after it.

### 5.2 The accounts service and the view

```rust
// hxd-core::accounts
pub struct Accounts {
    store: Arc<dyn AccountStore>,
    view: ArcSwap<View>,          // readers load a snapshot; an install swaps in the next
    hasher: Hasher,               // §6.1
    hope: Option<HopeSecrets>,    // §6.2
    reserved: Option<String>,     // the system login
}

struct View {
    accounts: Map<String, Arc<Entry>>,  // login -> row, resolved Account, generation, cred_gen
    by_fp: HashMap<[u8; 32], String>,
    roles: Arc<Roles>,
    anchors: HashMap<[u8; 32], [u8; 32]>,
    rotations: HashMap<[u8; 32], ([u8; 32], RotationState)>,
}
```

Resolution (`AccountFile::into_account` and `configure` today) moves from
`hxd-auth-file` into `hxd-core::account::resolve(row, roles)`, the one
place it happens. So does the editor arithmetic of `write_account` (the
tier, `shown`, the bot's messaging bit, roles kept minimal over by
`write_access`), as pure functions over grant and deny sets, keeping the
existing FileAuth tests' expectations.

`Accounts` takes no core lock of its own: the core's acts hold
`account_writes`, `friend_writes` and the rest in §9's order and call it.
A change of a link (`linking.rs`) takes
`begin_account_write` before `friend_writes` and commits
inside, and the rotation commits with `account_writes` held;
a trait method that took `account_writes` itself would deadlock on
itself. So the trait methods take no core lock, from the slice that
wires them on. They take one of `Accounts`' own, `writes`, held from a
write's read of the view through its install: a rehash at a login,
which holds no core lock, takes it too, so it never moves a generation
an administrator's write was decided on. It is a leaf but for what a
write runs under it: its check, the store's connection, the commit
sequence and the view.

`Accounts` implements the three traits, so callers do not change in the
first slices:

| Trait method | Now | Then |
|---|---|---|
| `AuthBackend::authenticate` | read file, compare plaintext | view lookup, argon2 verify of the view's hash on the blocking pool, dummy verify when absent (§6.1); HOPE: `HopeSecrets::check` |
| `logins` | read the directory | the view's keys |
| `lookup`, `find_by_fingerprint`, `reserved_by` | read files, scan with the index | view |
| `link_identity`, `unlink_identity`, `find_or_create_linked` | read-decide-write under `assoc` | decide from the view under `account_writes`, commit with `Expect::Unlinked`/`Generation`, install (§7.2) |
| `AccountAdmin::read_account`, `list_accounts`, `own_keys`, `roles` | files | view |
| `write_account`, `write_pronouns`, `write_role`, `delete_role` | TOML edit under `assoc`, `check` inside | core computes the row from the view, runs `check` there, commits with expectations |
| `delete_account`, `unfinished_deletes`, `finish_delete` | tombstone and tick | `delete_account` is one commit (§7.2), the core's parts given by a closure under the account's write; the other two are gone |
| `reload` | re-read the roles file | nothing to read on the store; gone (§10) |
| `AccountDirectory::*` | file reads | view |

The `check` closures (`WriteCheck`, `RoleCheck`, `LinkCheck`) keep their
shapes but run before the commit, against the view, under
`account_writes`; they must not read the store, which is what reading the
actor's account inside `write_account`'s closure does today, and which
would deadlock on the store's connection mutex if done inside a
transaction.

Where a write must share a transaction with relationships, inbox or other
domains (delete, link, unlink, rotation), `Accounts` decides it from the
view, asks the core for its parts, and commits and installs them with its
own.

### 5.3 Installing a commit

`Accounts::commit(tx)`:

1. `store.commit(tx)` (no view lock held), the caller holding the locks
   §9 gives its act; a commit that changes the view takes the next value
   of the commit sequence before it releases the core's commit
   connection; on failure, answer the error, nothing changed and no
   value taken;
2. wait for the install before this one in the sequence to finish, then
   take the install lock exclusive (§4.4), then the roster lock;
3. swap in the next view, built after step 2's wait from the view then
   current and step 1's answer, before the roster lock was taken, so
   building it never runs under the roster; a role's commit resolves
   every account again, their rows and generations left as they are;
4. apply each changed account to its sessions (the existing
   `apply_accounts` code); end the sessions of a deleted login and of a
   key rotated away, and of an account whose link changed; an unlink's
   `sweep_held` running in step 5, since it writes the
   relationship store; announce rows; enqueue the commit's jobs on their
   stores' queues (in id order), so the view change, the sessions ended
   and the jobs queued are one step against every live write;
5. release the roster lock and the install lock, mark this install done
   in the sequence, then run the follow-ups that are in memory
   or outside the store, each from `Committed`: friend entries told,
   `unjudge` and `unjudge_all`, `pm_announce` of lost message reactions,
   `end_refused` for bans placed (the bans index itself is updated in the
   act before `ban_writes` is released, so no login slips past a moved
   ban between the commit and the install, C10),
   `sweep_held` after an unlink, `forget_news_budget`, `roles_changed`;
   the desk's in-memory half of a forget or rekey (C3) is queued in
   step 4, with its job.

Step 3 before step 4 is what makes the attach check of §8 sufficient,
and both under the install lock what make a live write either
precede the commit's jobs in their queue or see the new view. The caller holds `account_writes` throughout, and
`friend_writes` where the act takes it, so an act that reads the view
under `friend_writes` sees either the old link and the old rows or both
new.

The view's maps are persistent (`imbl`'s, or per-entry `Arc`s in a map
shared between versions), so an install builds the next view from the
last by replacing the entries its commit touched, in time proportional
to them, not to the number of accounts, and swaps it in. Readers hold a
snapshot, never a lock.

A panic in steps 2 to 5, after the commit, leaves the view behind the
store. The install runs under a guard that, if dropped unfinished, marks
the view stale. A panic in step 4 happens under the roster lock, which
is a `TimedMutex` that passes poison on, and today's callers
`roster.lock().unwrap()`; so step 4 is kept to code that does not panic
on a session's state (today's `apply_accounts`, the session endings and
the enqueue, which allocates and pushes). The panicked or abandoned
install's jobs are still queued in its turn, and the commit sequence
advanced, so the installs behind it keep their order. From the mark on,
a login, an account write, every separate-store write and every
mailbox-keyed read are refused as busy, and the server exits with a
failure status for its supervisor to restart it: the start's `load` and
replay make the view whole, as after a crash, and its sessions are gone
with the process. A rebuild in place may come later, if restarts ever
matter.

### 5.4 One reader, one writer

| Fact | Writer | Reader | Enforced by |
|---|---|---|---|
| Password hash | `password::set` (makes `PasswordChange`, always with its HOPE half), and `password::import`, in the same module, for an imported `password_hash` and `hope_sealed`: it opens the sealed secret and argon2-verifies it against the hash, dropping it with a warning when they disagree, so an import cannot pair a new hash with an old secret | `password::Verifier::verify` | `PasswordChange` and `PasswordHash` have private fields and constructors in `hxd-core::account_store::password`; `AccountRow` has no hash field |
| HOPE secret | `password::set`, `password::import`, and `password::clear_all` (makes `ClearHopeSecrets`) | `HopeSecrets::check` | Sealed only in `password::hope`, and written only inside a `PasswordChange`; `TxPart::ClearHopeSecrets` carries a token type with a private constructor in `password`, so no other module can build the part; both stores refuse a secret under another key than `store_meta`'s `hope_key_id` |
| Identity link | `Accounts`' link, unlink, rotate and create-linked; `Core`'s link methods (`linking.rs`) once the claim rides them (slice 6) | the view's `by_fp` | `LinkChange` private constructors; `AccountRow` has no fingerprint field; `UpdateAccount` cannot touch `identity_fp` (the SQL names its columns) |
| Device tokens | none yet | the view's account | `TokenChange` private constructors (`account_store::token`); the stores delete them in the parts that move `cred_gen` or the link |

A password change that cannot seal a HOPE secret (no key, HOPE off) still
deletes the old secret in the same transaction: a secret that outlived
its password would let the old password in over HOPE. That rule lives in
the one writer.

---

## 6. Passwords

### 6.1 argon2id

Every password is stored as an argon2id PHC string (the `argon2` crate,
already in the tree for key backup). The classic plain login (XOR undone,
credentials canonicalized to UTF-8 at the session's edge as today) and
the ng password login both call `authenticate(login, Proof::Plain)`,
which verifies against the hash; an account with no password accepts
only the empty password, with no verify, as now.

An empty password never runs a verify: no stored password is empty (the
CLI and the editors refuse one, and import reads `""` as none), so an
empty proof against an account with a hash, an unknown login, a bot or a
password-less linked account is refused at once, and accepted only by a
password-less unlinked account (the guest, a kiosk), as now. Every one of
those answers takes the same constant time, so an empty password, which
the throttle does not count as a guess, costs the server no argon2 and
tells nothing about which case it met.

A non-empty password against an unknown login, a bot, or a password-less
account runs one verify against a dummy hash computed at start from a
random password with the current parameters, so the time a refusal takes
does not say which it was. Those attempts are guesses, and
`Core::login_attempt` has already counted them before the verify. The
answer stays `NoSuchAccount` or `BadProof` as now, which the login path
already maps to one refusal.

A PHC string is accepted only for argon2id with parameters between the
floor this build writes and a ceiling (memory, time and lanes), checked
where a hash enters the store from outside: import, `put_toml`, and a
rehash. A hash out of bounds is a refusal of the import, so a crafted
export cannot make each login allocate gigabytes. The verify holds to
the ceiling too (64 MiB, 8 passes, 4 lanes), whatever the row: a hash
past it, or not argon2id at version 0x13, is not run; the dummy is run
in its place and the answer is `Unreadable`, for the log. The floor is
not checked there, so an account on older parameters still verifies and
can be rehashed.

Two residual risks, stated rather than solved. After the parameters are
raised, an account still on the old ones verifies faster than the dummy
until its next login rehashes it (question 2), which says it exists and
is old. And dummy verifies share the verify bound with real ones: a
spray of unknown logins from many addresses, each under its own
throttle, can queue real logins behind it. `logins_in_flight` already
refuses past capacity rather than queuing. Measured (5c part 7,
below): a spray of 200 a second, about what six verifies at once take,
leaves a storm of password logins nothing, and gets no bound of its
own, since one would let a refusal's time tell an unknown login from a
known one; the limits of `[limits]` as they ship, per address on the
ng port and on failed logins, are what hold a spray back: they hold one
from a few addresses to a trickle, and one from a few hundred reaches
the store's verifies (§17, 5c part 7).

The parameters are m = 19 MiB, t = 2, p = 1, a 16-byte random salt and
a 32-byte output. Measured with `hxd-core`'s `password_cost` example (a
release build, on a 12-core, 24-thread desktop CPU with other work
running beside it): a hash or a verify alone takes 11 ms and 19 MiB;
verifies many at a time saturate at about 210 to 250 a second, which 6
running at once already reach, while 24 running at once (the available
parallelism there) reach no more, take 110 ms each and hold about 460
MiB; 96 asked for at once under a bound of 24 hold no more than 24 do.
The bound is therefore memory and latency, not throughput, and slice 5
sizes it from these numbers and the login storm, likely well below the
available parallelism. 5a set it to half the available parallelism,
at most six; 5c part 7 measured it in the server (§17).

Verifies run on the blocking pool (`password::Verifier`), at most
`running` at once, separate from `logins_in_flight`, so the memory a
storm costs is the parameter times that bound, not times the logins in
flight. A verify past the bound waits its turn in a waiting room of a
size the caller gives (`logins_in_flight` bounds it already); one past
that is refused busy at once, never queued. A verify a login gives up
on keeps its place until its argon2 ends, so the memory bound holds
whatever the logins do. The PHC string carries its parameters, so
raising them later rehashes on the next successful plain login (open
question 2); `Hasher::is_current` says when.

What argon2 buys is stated plainly in the docs: a copy of the database
alone yields no password where HOPE is off, or where the HOPE key file
is not in the copy. With HOPE on (its default) and the key beside the
database, as a single Docker volume has it, whoever has both has every
password. The key's own file is what lets an operator keep them apart.

### 6.2 HOPE secrets

HOPE's step 2 is a MAC keyed by the password as the client typed it
(`hope.md` §2), so the server needs the password. While HOPE is on
(`[hope] enabled`, on a server with the classic wire), a password set
also seals a row in `hope_secret`:
ChaCha20-Poly1305 (already a dependency through `hxhope`) under a 32-byte
key in its own file, `[hope] secret_key` (default `hope-secret.key`),
created on first use with `hl_private_file::create` (0600, never written
over; a file readable by group or others is refused, where the
server's other keys are used with a warning: the HOPE key is taken as
lost, with an error naming the file and its mode, so HOPE logins are
refused while plain logins and the server go on; a file there but not a
key is taken as missing). Each seal has a random 96-bit nonce; the
associated data is a fixed label and the login, so a sealed row moved
to another login does not open. `key_id` is a hash of the key, kept in
`store_meta` too, as `hope_key_id`, which only the parts that seal and
clear write: both stores record the first seal's id, refuse a seal
under any other, and take a clear's next key id with its deletes.

The reader is `HopeSecrets::check(login, &dyn Fn(&str) -> bool)`, which
opens the secret and hands it to `Proof::Keyed`'s check, so the password
never leaves the module. A HOPE login never runs argon2: the login it
names is found by MAC over the view's logins, as `resolve` does now, and
an unknown one (`UNKNOWN_HOPE_LOGIN`) is checked against a dummy sealed
secret, one open and one MAC like a known login's, so the two take alike.

**Nothing deletes the secrets on its own** (Misha's decision). With HOPE
off, or `[server] classic = false`, the secrets are kept and not read; a
password set meanwhile deletes that account's old secret in its
transaction (a secret must never outlive its password) and seals no new
one, so no reversible secret is made while HOPE is off. Turned on again,
HOPE works for every account whose password was not changed meanwhile.
`hxd hope clear` is how an operator drops them: with the server stopped
(§17, 5c), under `account_writes`, it (1) writes a new key to the fixed
name `<secret_key>.next` with `hl_private_file::create`, deleting a
stale one first; (2) commits the delete of every row of `hope_secret`
and the new `hope_key_id`, in one transaction; (3) renames
`<secret_key>.next` over the old file's name, which removes the old
key's directory entry; (4) asks for a WAL rewind (below). A start never
adopts a key file whose id is not `store_meta`'s `hope_key_id`; before
anything is sealed or opened it compares the two and tells the cases
apart by what is on disk (`hxd::hope::open`):

- no `hope_key_id` recorded: no secret was ever sealed (the first seal
  records the id in its own transaction), so the key file, if any, is
  adopted, or made, and a `.next` is deleted;
- the key file's id is `hope_key_id`: as normal, and a `.next` beside it
  (a crash between (1) and (2)) is deleted;
- it is not, and no `hope_secret` row exists (the key file lost or
  replaced after a clear, or a crash between (2) and (3), whose `.next`
  is replaced like any other key): a fresh key is made and installed by
  (1) to (3) as a clear does, before any secret is sealed, and the old
  file is never read again;
- it is not, and a secret exists: the table's "key file missing" row:
  refused for every account until `hxd hope clear`.

A secret whose `key_id` is not `hope_key_id` cannot be made, since every
seal and the clear write the two together; one found (a restored table)
does not open, the "does not open" row below.

HOPE then works again for each account as its password is next set. The old key's bytes may
survive on a copy-on-write filesystem or an SSD, or in blocks the
filesystem freed; the design claims only that no file the server keeps
names or holds it. A clear does not reach backups: one taken before it,
with the old key and the database, still opens every password it held,
so backups of the key file are kept as secret as the database's.

**What a removed secret leaves.** Every connection runs `secure_delete
= FAST` (`hxd-store-sqlite`, chosen over `ON` because `ON` writes
zeroes over every page a purge frees), which zeroes what a delete or
update leaves inside a page it writes anyway, but not a page the delete
frees: a clear of a few hundred secrets left most of them whole in the
file's free pages. So a commit that may remove a secret (a password
part, a clear, an account's delete) runs with `ON`, and the database
file keeps no old secret. The WAL keeps the old page until the log is
rewound, and that is the checkpointer's alone (one checkpointer to a
file, AGENTS.md; it rewinds only after a full passive pass and backs
off when a reader's snapshot holds the log). So a commit that may
remove a secret owes the file's checkpointer a rewind, which it tries
at its next pass whatever the log's size, and at each pass after until
one goes through; a reader holding the log keeps it owed, never done,
and the first refusal and the rewind are logged. `hxd hope clear`, run
with the server stopped, closes the store, so its checkpointer is gone,
and folds the log itself, retrying while a reader holds it up to a
bound, and reports whether it did. The claim is "after a successful
rewind, neither file holds the old secret". An old sealed secret is
useless without its key, and `hope clear` rotates the key as well.

`resolve` computes one MAC for each login per HOPE attempt, before any
throttle can tell a guess from a probe; it walks only accounts with a
secret or with no password (which log in over HOPE by the empty-password
check), and its cost per attempt grows with them, which slice 4b
measured at the account counts §8 allows (`hxd-session`'s
`hope_resolve_cost` example, release build, one core): 0.2 microseconds an
account with HMAC-SHA256 or HMAC-SHA1 and 0.5 with HMAC-MD5, so 2-5
ms an attempt at ten thousand accounts and 21-49 ms at a hundred
thousand, all of it on the connection's task before any throttle: at
the larger counts a cost on the connection's task, to move to the
blocking pool where a server holds that many (measured again in 5c
part 7). An account with a
password and no secret is therefore not found by `resolve`, and its HOPE
login reads exactly as an unknown login's: a dummy open, refused, charged
as an unknown login's guess. Which accounts are in that state is logged
as a count at start, not per attempt, since an attempt cannot say which
account it was for.

| Situation | HOPE login | Plain login | Logged |
|---|---|---|---|
| Secret present, key opens it | checked | checked | - |
| Account has no password | empty-password check, no secret needed | as now | - |
| Password but no secret (set while HOPE was off) | not found by `resolve`: refused as an unknown login, after a dummy open | works | a count at start |
| Key file missing, a `key_id` in `store_meta` | refused for every account; no new key is made while any secret names another key; `hxd hope clear` deletes the secrets and makes a new key | works | at start, loudly |
| Secret does not open (tampered, wrong key) | refused | works | once per account per run |
| `[hope] enabled = false`, or `classic = false` | off; secrets kept, not read | works | - |
| After `hxd hope clear` | refused until the account's password is next set | works | the clear, with its count |

An account without a secret gets one when its password is next set, or
when its plain login captures it (open question 3).

---

## 7. States and transitions

### 7.1 States

**Account**, per login:

- *absent*;
- *absent*, with jobs of its delete still queued in a separate store:
  nothing is held; the login can be made again at once, and the new
  account's writes and mailbox-keyed reads queue behind the old purge, so
  it neither keeps nor sees the old rows (§4.4). This replaces the
  tombstone's hold on the login and the key;
- *present*, with: password none or hash; HOPE secret none or sealed
  (only with a hash; sealed only while HOPE is on, kept while it is
  off); bot or not; link none or
  a fingerprint; identity flags; roles listed; own grants and denies;
  extras; pronouns.

Legal combinations: a bot has no hash, no link and is not `guest` (schema);
a secret exists only beside the hash it was sealed with (one writer, and
the import's check); a link is unique (schema); a password-less account with a link
is refused password logins (`authenticate`); a password-less account
with no link is open to the empty password (the guest, a kiosk), as now.

**Identity**, per fingerprint, as this server sees it: *unlinked*;
*linked* to one login; *orphaned* (`friend_orphaned` row: unlinked since,
retire owed); *rotated away* (a rotation from it, pending, moved or
held). Linked and rotated-away hold together in two cases, as today: the successor was already linked to another account, so the
predecessor's link is left until that account gives the key up (§7.2),
refused with its key; and when the rotation is held, which moves
nothing, the link included. Linked and rotated-away-pending hold until the
move (§7.2); held refuses the key for good and moves nothing.

**Anchor**, per identity: none, or a successor that never changes, and
that a key rotated away is not given; a
rotation's successor is anchored only by that rotation's `next`.

**Rotation**, per predecessor: none -> *pending* -> *moved*; none ->
*held*; pending -> *waiting* and, at its import alone, pending ->
*finishing* (§4.2), each of which moves as a pending one does. No other
transition. A rotation lands through every rotation of
its successor that moves (`lands`), and waits while one it lands through
is pending (`waits`), as now.

**Role**: absent or present; `everyone` always present.

**Job**: *queued* (enqueued at its install) -> *applied* (the store's
marker past it) -> *done* (`JobDone` recorded in the core, which may
lag); or *done* at once for a store not configured; or *skipped* by the
operator. A job above a store's marker that is not skipped is applied by
replay before the store serves, whatever its `done_at` (§4.4).

**Store**: `bootstrapped` set once; `imported` set once with the import's
sources and their digest; `hope_key_id` while secrets exist. Each
separate store: `core_id` set once; `applied_through` rising;
`run_id` set at each start that stamps it. The core's `run_log` gains a
row per configured store per start and loses none; `stamped:<store>` set
once.

### 7.2 Transitions

Every row below that touches more than one row is one core `commit` with
a conformance case (C) and a sequence-harness step (S) where it races
anything. Jobs (§4.4) are written in that commit and applied after it;
§7.3 lists the intermediate states they leave.

| Act | Precondition | Parts (one core transaction) | Jobs | Leaves | Told |
|---|---|---|---|---|---|
| Bootstrap | fresh store, no accounts dir to import | `PutRole(everyone)`, `CreateAccount(guest)`, `Meta(bootstrapped)` | - | guest present | nobody |
| Import (§11) | `imported` unset, a source present | every row, every tombstone's core purge, `Meta(imported)` | a tombstone's separate-store purges | the files' state | log |
| Plain login | - | none (or the rehash and capture of open questions 2, 3: `Password`) | - | - | - |
| Login of a linked account (core claim) | the account links a key; core rows under the bare login (`claimable`); under `friend_writes`, with `Expect` that the account still links the key | `Claim` | - (the separate stores resolve at write time, §4.4) | the core rows under the key | `pm_announce` of reactions lost in the merge |
| Create (1.5 New User, ng `account_create`, CLI add, import) | absent, valid, actor may (a delete's jobs still queued do not stop it, §7.1) | `CreateAccount`, `Password` | - | present | ng accounts readers as now |
| Modify (1.5 Set User, ng `account_update`, CLI access/roles/bot/passwd, edit) | present, actor may, not beyond | `UpdateAccount` and/or `Password`, `Expect::Generation` | - | generation moves | its sessions: account and rows, rooms reconciled |
| Pronouns | present, policy | `UpdateAccount` | - | | `user_changed` |
| Delete (1.5, ng, CLI) | present, actor may, not beyond | `DeleteAccount`, `Purge(mailbox)` and the bare login's, `Relationships([Part::Purge ..])`, for the account's key and, where a rotation moved its rows on, for the key they moved to (`purge_relationships` does both today) | purge in history, news, avatars, push | absent (its jobs queued) | parties `FriendEntry` removed; sessions ended; devices told to the gateway as its job completes |
| Link (self-link at ng login, Prove Device with card) | password, no link, `allow_self_link`, key unlinked, not rotated away | `Link(link)`, `Claim`, the settle of an unlink's moot drops, `Relationships([Unorphan])` | claim in history, news, push | linked (its jobs queued) | the account's sessions under no key end, but one proving the device before it is announced |
| Operator link (`hxd account link`, or `edit`/`import --replace` naming another key) | key unlinked, not rotated away; the operator may link a password-less account | as Link; changing an existing link is an unlink then a link in one commit | as Link | linked | as Link, and as Unlink for the old key |
| Operator unlink (`hxd account unlink`) | linked, password (else `WouldOrphan`, as today) | as Unlink | - | unlinked | as Unlink |
| Create linked (`new_accounts = create`) | key unlinked and no pending rotation's successor, the hour's ceiling | `CreateAccount`, `Link`, `Expect::Unlinked` | - | present, linked | - |
| Unlink (ng identity unlink) | linked, password (a claim job into the key still queued is applied first, the unlink's own jobs, none, coming after it in commit order; what the claim moved under the key stays the account's to claim again if it links the key once more) | `Link(unlink)`, `inbox_unlinked`'s store half, `Relationships([Owe(DropOffersNaming, Unlinked), Owe(DropPresentationsOf, Unlinked), Orphan])` | - | unlinked, orphaned | the account's sessions end; the drops run after |
| Rotation accepted | `Expect::NoRotationFrom`, the anchor rules of §4.3 | `Rotation(accept)`, `Anchor(to, next, via_next)`, the record into `identity_rotation` | - | pending | predecessor's sessions refused and ended |
| Rotation held | as accepted, trusted registrar, successor refused | `Rotation(hold)` | - | held | predecessor's sessions ended |
| Rotation record shown later | the rotation stands here and is not a held one, no record kept | `Rotation(record)`, once the acceptance is on file: one only in the unwritten set is written first, and until it is the record is held beside it for the run | - | | - |
| Rotation moved | unfinished and on file (an acceptance only in the unwritten set is written first, in its own commit, so a move never stands on an acceptance that is not durable), not waiting; under `rotations`, which alone guards pending to moved; jobs of an earlier act still queued in a store do not stop it, since its own jobs queue after them | `Link(move)` where the successor is unlinked, `RotateRows` (inbox, message reactions, `rotate_reporting`, `restamp`, bans copied, and the bans index updated before `ban_writes` is released), `Rotation(moved)` | rotate in history, news, avatars, push | moved | the sessions its link or key ended; the friends of either key |
| Anchor | a card with a successor, standing; not a rotation's successor; under the ceiling; under `anchor_writes` | `Anchor`, `Expect::AnchorIs(None)` | - | anchored | - |
| Role create/modify | manages roles, `role_may` | `PutRole`, `Expect::RoleIs` | - | | holders reapplied from the view; `roles_changed` |
| Role delete | not `everyone`, no gate names it | `DeleteRole` (cascade) | - | | holders reapplied; `roles_changed` |
| `hxd hope clear` | the operator's | the new key staged, `ClearHopeSecrets` carrying the new key's id for `hope_key_id`, the key renamed into place, then the rewind | - | no secrets | log |
| A job applied | queued, at the head of its store's queue | the store's own transaction setting its marker (§4.4), then `JobDone` in the core, which may lag | - | applied, then done | its follow-up (the gateway, a room's reaction batch), from what `apply_job` answers it changed: the devices purged, the lines whose reactions went (5a-2 adds these to `Applied`, which says only how far it got) |
| Owed: unlinked drops, retire | as today | as today, the drop carrying `Expect::Unlinked` | - | | as today |
| Replay at start | a store behind the job log | the store's transactions | - | the store caught up | log |

What the rotation decides from the link (whether the successor is
linked, the mailbox its report names, whether to owe the unlinked drops
of `to`) the core computes from the state its own commit leaves, since it
knows the link it is writing, not from the view before it.

`RotateRows` is what a rotation moves beside the link in the core file, in
one transaction: the inbox's `rotate` and
`rekey_message_reactions` (under `flushing` and `pm_reacting`, as now),
`rotate_reporting` and `restamp`, and the standing bans copied to the
successor, so a banned predecessor's successor is banned from the
commit on. The news subscriptions and authorship, the devices, the
identity's avatar and the chat reactions move by jobs. What stays
outside, each a separate write retried as today: `flush_unwritten`
before it, `drop_dead_withdrawals`, the judging
of the merged and orphaned pairs, the settle `after_merge` permits (it
reads the roster after `rekey_friends`), the jobs, and the session endings and tellings after it. These are
the steps today's code already makes idempotent; the commit takes the
rows, not the judgments.

Holding a rotation as two transactions (D4): acceptance refuses the
predecessor at once and durably; the move can fail on a busy or full
disk, and is retried at each start, each owed tick and each admission of
the key it lands on, as now. Combining them would make the refusal wait
on the move.

An acceptance, a hold and an anchor are each decided in memory, in the
*unwritten* set (below) under its own lock, which waits on no commit and
is held across none, and are answered from then on; the predecessor's
sessions end next, and only then is the act written. A rotation is
written under `friend_writes`, since its record changes which rows an act
judges as the identity's (followed by `unjudge`), released before
`finish_rotation` runs the move under the locks §9 gives it. A commitment
of its successor's own still unwritten, and an earlier rotation into either
of its keys, are written before it: a restart that forgot one would refuse
it with this on file. An anchor is
written under `anchor_writes`, over its one insert; it can still wait on
the store's connection behind another commit, as any write can, and never
on `friend_writes`. So a card update never waits behind a move (C8).

An acceptance or an anchor whose commit fails is not dropped (D11).
`Anchors::rotate`, `hold` and `commit` keep a refusal or an anchor in
memory when the file will not take it, because refusing the predecessor
is the safe direction and a forgotten anchor is the attack. So the view
keeps an *unwritten* set beside what it read from the store: a refused
predecessor and an anchor held there are answered as written, and the
owed tick commits them until one succeeds. The set is lost by a restart,
as today's in-memory fallback is, and says so in the log when it is
non-empty.

### 7.3 Intermediate states, and who sees what

Between an act's install and its last job, the core has moved and a
separate store has not. Nothing is held (§4.4), since
every later write and mailbox-keyed read of the store queues behind the
job; what can
still be seen is what is read without a mailbox:

| State | Who sees what |
|---|---|
| Account deleted, its chat reactions not yet forgotten | readers of those lines still count the reactions and list the nick under "who reacted", as they do today between a delete and its desk op; a re-created login's reactions queue behind the forget and are kept |
| Account deleted, news subscriptions not yet purged | nobody: a notification for a thread's subscribers drops each row whose owner a queued job names, and a session's own subscriptions are a mailbox-keyed read that waits |
| Account deleted, avatar not yet purged | a client that already had its id may still fetch it by id (`avatar_by_id` serves a stored row to anyone with the id) until the job takes it, as it may today until the next holder of the login replaces it; a re-created login's avatar read waits behind the purge |
| Account deleted, devices not yet purged | nobody: a push is a mailbox-keyed read of the devices, which waits behind the purge, so a re-created login is never pushed to the old account's devices |
| Linked, claim not yet applied in a store | a notification to a thread's subscribers that reaches a row still under the bare login asks `mailbox_access` of the bare login, which answers none, so that notification is lost, not delayed, for the milliseconds the claim is queued (for as long as the store is down); a push to the key waits behind the claim and goes to the moved devices |
| Rotation moved, a store not yet rotated | others see the predecessor as an article's author and its reactions under the old key until it moves; the successor's own reads wait behind the move; bans and mail moved in the commit, so nothing that refuses or delivers lags but thread notifications, as for a claim |
| A store down | live writes and mailbox-keyed reads that would wait on a job that has failed are refused busy at once, as a failing store's writes are today; nothing else waits on it; `hxd store jobs` and the log say which store and why |

Writes the doomed sessions make cannot outlive the job. A live write
resolves its mailbox, checks its session is staying and enqueues under
the install lock shared; the install, under it exclusive, ends the
sessions and enqueues the job in one step. So a write decided before the
install is queued before the job and taken by it, and one decided after
finds its session ended. In the core file, the act holds `friend_writes`,
`flushing` and `pm_reacting` from before its commit through the install,
so no core write of a doomed session lands between; the install's
desk ops are the history job's own, posted there, since AGENTS.md has no
holder of `pm_reacting` wait on the desk.

A delete by the account's own session writes nothing more: the install
ends it with the others, and its connection closes once it has its
reply. The sequence harness's DoomedWrite step registers a device,
subscribes, posts and sets an avatar from a session of the doomed
account, and logs in a new one under the same login, at every point of a
delete and of a rotation, then runs the writers and checks nothing of
the old account is left and nothing of the new one lost.

---

## 8. Hot path: the view, and a login that races a write

No login, act or lookup reads the store; each reads the view. That is
what `AccountDirectory` answers for every private message, news
notification and moderation check, what `reserved_by` answers for every
nick, what HOPE's `resolve` walks, and what #511's `holds_its_key` reads
for every friend act.

The view holds every account. A Hotline server's accounts are few, but
`new_accounts = create` can make many; at a few hundred bytes resolved, a
hundred thousand accounts is tens of megabytes. If that is too much, the
view can keep resolved accounts for the logged-in and recently looked-up
and keep only the indexes for the rest, behind the same API (open
question 6).

**Attach.** A login reads its entry's `cred_gen` with the account it
authenticated (`StampedAccount`). Its attach, under the roster lock,
compares both with the view's current entry for the login (the view read
as a leaf under the roster lock, `Accounts::admits`):

- `cred_gen` and the resolved account the same: attach;
- the account changed, `cred_gen` the same: attach, and give the session
  the account from the view before the lock is let go. The accounts are
  compared as resolved, not by generation, so a role's change is seen
  with no generation of its own and a rehash changes nothing;
- gone, `cred_gen` moved, or linking another key than the session acts
  under, none for none: refuse the attach, the last as busy, since the
  same login made again stands.

`cred_gen` takes a new counter value at create and at every change to how
the account authenticates by a secret: its password, `identity_login`,
`bot`. A link change is not in it: a link is judged by the session's
key, which must be the account's. So a delete and re-create of the
login, a password changed because it leaked, and `identity_login =
false` set because a key leaked each refuse a login that proved the old
credential a moment before; a rehash
(question 2) is not such a change and does not move it. The counter is
never reused, so no re-created account can read as the one a login saw.
None of a login's own writes before it attaches (a self-link, a rehash)
moves it, so the stamp read with the credential stands through them.

Because a write swaps the view before it tells the sessions, a login
either attaches before the swap, and is on the roster to be told, or
after, and is judged by the new version.
This replaced `account_epoch`, `AccountWrite`'s odd/even bump and
`account_settled` (#511), with no I/O and no window.

`holds_its_key` (#511) keeps its rule. On #511 a settled session is
answered from its marks (`settled`, `key_given_up`, set by every writer
of the link), and one not settled reads its account from the backend. A
session's key (`sess.identity`, the mailbox key) is not fixed by its
attach alone: a classic session that proves a device while still
attached and not yet announced (`Announced::Pending`) takes the key then
(`Core::device_proved`); one that proves after it was announced changes
only its transport identity and keeps no key. So the marks go, and the
check becomes a comparison under `friend_writes`: a session
passes only while its key is the view's link for its login, none for
none. Every install that moves a link runs under `friend_writes`, so the
two cannot disagree in a way the hold lets an act see. It can no longer
fail with a backend error, so `MessagingError::ServerError` from it
goes.

`still_account` stays: it guards an act that found an account before
taking the hold against a delete that lands before the hold, which is a
race between two acts, not between two stores. It reads the view, and
can no longer fail.

---

## 9. Lock order

Today: `account_writes`, then `rotations`, then `friend_writes`,
then `flushing`, then `pm_reacting`, then the
roster or a store (the publication lock read beneath it).

Then, adding the locks today's list leaves out but the account acts
already take:

`account_writes`, then `room_state.writes` (an account write and a role
delete take it under `account_writes` today, so no gate comes to name a
role meanwhile), then `rotations`, then `friend_writes`, then
`ban_writes` (a rotation's ban copy, held through its commit and the
bans index update), then `flushing`, then `pm_reacting`, then
`anchor_writes` (new: an anchor's insert, §7.2), then the roster or
the store, one at a time as AGENTS.md has it (a commit holds the store's
connection mutex and releases it before the install takes the roster),
then the account view (a leaf: read anywhere, written only inside an
install under the roster lock, nothing taken under it), with the
publication lock `revoked` read beneath the roster or a store as today.
The reaction desk stays before the roster, as AGENTS.md orders it.

The **install lock** (§4.4) sits after `pm_reacting` and a room's
serial, before the roster: an install takes it exclusive and then the
roster; a live write or a mailbox-keyed read of a separate store takes
it shared, then the roster briefly to see its session is staying, then
its store's queue (a leaf). The **store writers** take no core lock but
the core store's connection for `JobDone`, which they batch; each holds
its store's write connection alone, so no account lock is ever held
across a separate store's I/O. Where today's code waits on the desk
under `account_writes` (a delete's `forget_reactions`, a rotation's
rekey, and `forget_waiting_reactions` among a delete's
follow-ups), that wait is gone: the history job is posted to the desk,
what the desk holds in memory with it, and the act does not wait for
it. A live reaction posts its op under the install lock shared
without leading either, and only after releasing the install lock waits
for its answer or takes the lead; so nothing leads the desk while
holding the install lock, and the order is: a room's serial or
`friend_writes`, then the install lock, then (released) the desk, then
the roster. A desk op never calls back into an account commit.

**Hold times.** A delete's commit holds `friend_writes`, `flushing` and
`pm_reacting` for the core purge alone: the account's relationships,
its mail and its message reactions. The chat-reaction forget, the news
subscriptions and the devices, which today's delete purges after dropping
`friend_writes` but still under `account_writes` (it purges no avatar,
§10), now run with no core lock at all, as does the new avatar purge.

**Commit deadlines.** A commit made under `account_writes`,
`friend_writes`, `flushing` or `pm_reacting` runs on a connection of the
core file's own, opened beside the others as the chat log's is, so it
never queues on the in-process mutex the inbox, news and push stores
share with an hour's prune or a news search; and under a busy deadline
of its own, a few seconds by a busy handler with a clock, not
`SHARED_WRITE_WAIT` (up to ten minutes): past it the act is refused as
busy and the locks go, so a separate writer on the file (an `hxd ban`,
a long purge) costs one act a refusal, not every friend act and send on
the server a wait.

What grows is the mail purge, which today runs
after `friend_writes` is dropped and now runs inside the commit that
holds it, so a large mailbox stalls friend acts and sends for as long;
measured (§17, 5c part 7), the purge holds about 3.5 ms per thousand
messages on the store, and the files' delete stalls sends for as long,
so the store adds no stall a server has not had. No chunking before the
switch: a purge could be chunked into commits, each atomic, the account
gone in the first, the rest owed as core jobs, once a mailbox past
about 25,000 messages, whose purge would hold sends past 100 ms, is a
mailbox a server keeps. A rotation's commit holds
`rotations`, `friend_writes`, `ban_writes`, `flushing` and `pm_reacting`
for the core moves alone, under `account_writes`, which #511 has it hold
from start to end; its
news, devices, avatar and chat moves leave the hold. The desk sits after
`pm_reacting` in no hold: nothing holding `flushing` or `pm_reacting`
waits on it, and a desk op takes neither.

`assoc` is gone. The admin socket's handler and the direct-mode CLI take
`account_writes` like any other writer.

Every account write takes `account_writes`. Those that change a link or
remove an account (link, unlink, create-linked, rotation, delete) also
take `friend_writes` for the commit and the install; that is what
`linking.rs` takes now. A login that
links takes `account_writes` before `friend_writes`, at a point where it
holds neither.

---

## 10. What goes away, what stays

| Mechanism | Fate | Why |
|---|---|---|
| Tombstones (`.toml.deleting`), `unfinished_deletes`, `finish_delete`, `Core::finish_deletes`, `finish_delete_of`'s staged order, `not_deleting` in link, create-linked and rotate | become the outbox | The delete and every core row of the account's mailboxes are one transaction; what it owes the separate stores is jobs written in it, and the hold `not_deleting` gave the login and key is not needed, since a later account's writes queue behind the jobs in each store's writer (§4.4). What goes is the sequence whose order had to be argued about and the file rename that marked it |
| The manual `hxd inbox purge` after an offline `hxd account rm` | goes | The CLI runs the same delete (§12); `hxd inbox purge` stays for its other uses |
| `inbox_claim`'s separate store calls, each logging its own failure | go | The core claim is one commit of `Claim` parts, ridden by the link's commit where there is one; the separate stores' claims are that commit's jobs, and need no repeat at every login (§4.4) |
| `Anchors::kept`/`moved` lines, and the in-memory-only fallback for a failed append | the lines go; the fallback stays as the view's unwritten set | D11 |
| `assoc` | goes | The transaction is the atomic read-decide-write; `account_writes` orders installs |
| The fingerprint `Index`, `FileStamp`, `settled`, `login_for`'s scan | go | A unique column and the view's `by_fp` |
| `audit` | becomes the import report (§11.2) and a start-time pass over the view warning of what can still exist: `everyone` granting weighty bits, `extra.personal` where it is ignored, `identity.login = false` on an account with no password, an `@`-login | The rest of what it warned about the import refuses or drops |
| `bootstrap` (directory) | becomes the Bootstrap transition | The meta flag, not the directory's absence, says a store is new, so deleting `guest` stays deleted |
| `reload_accounts` re-reading accounts and roles on SIGHUP, `AccountAdmin::reload` | go | Nothing writes accounts or roles but the server itself while it runs; SIGHUP keeps reloading config and lists |
| `account_epoch`, `AccountWrite`, `account_settled`, and #511's `settled`/`key_given_up` marks | go | §8's check at attach, and `holds_its_key` comparing the session's key with the view under `friend_writes` |
| `holds_its_key`'s backend read and its `ServerError` | goes; the check stays | §8 |
| `still_account`'s directory read and its store error | goes; the check stays | §8 |
| `friendships_linking`'s separate `settle_relinked` after the link, and its "settling an unlink's moot drops" failure log | go | The settle and the unorphan are parts of the link's commit |
| `friendships_unlinking`'s owe callback threaded through `unlink_identity` | goes | The owes are parts of the unlink's commit |
| `Cause::Unlinked` and its owed rows | stay | The drops are still deferred, retried work: an unlink tells many parties, pair by pair. What changes is `still_owed`'s `account_by_key`: the drop's commit carries `Expect::Unlinked` of its key, so "linked again" is checked inside the drop's own transaction and cannot be stale or fail apart from it |
| `Work::Retire`, `friend_orphaned`, the retention window | stay | Time-based, not a store gap |
| `friend_owed` for revocations (`Operator*`, `Published*`) | stay | A registrar's or operator's list, not an account |
| `friend_moved`, `destination`, `lands`, `waits` | stay | Rotation chains are the identity model's |
| The successors file's `record ... kept` phase, `note_record`, `unkept`, the append-only lines, compaction, `writable = false` mode, the malformed-line tolerance at load | go | The record goes into `identity_rotation` in the acceptance's transaction; an unreadable store stops the server rather than running without anchors |
| The successors file's pending/moved status | stays, as `identity_rotation_state` | D4 |
| `Anchors`' in-memory maps | become part of the view | Read on every auth and card update, as now |
| `[identity] successors = ""` | open question 4 | Today it turns rotation handling off altogether (`anchors` is `None`, so `accept_rotation` and `finish_rotation` return at once), not just durability; a store that always keeps anchors would turn rotations on for those servers |
| `rotate_identity`'s "every step is idempotent, call again" | narrows | The core row moves are one transaction, the separate stores' moves its jobs; the judging and settling steps listed in §7.2 stay idempotent and retried |
| `hxd-auth-file` | becomes the TOML codec | Parse and write account and roles documents, and the successors format, for import, export, edit and fixtures; `FileAuth` is deleted in the last slice |

One gap found while writing this: an account's avatar is keyed by login
(`AvatarOwner::Account`) and the delete does not purge it, so the next
account of that login would show it. The delete's avatar job covers it
on the store, which the delete slice's convergence test holds, failing
with the job left out.

---

## 11. Import, export, edit

### 11.1 When and what

The server, at start and holding the store lock (§12), runs the import
before anything else when `imported` is unset. A CLI command never does
(D10): an operator who replaced the binary and ran `hxd account list`
before restarting would otherwise rename the files a still-running older
server is serving from, and that server holds no lock to stop it. A
direct-mode CLI that finds `imported` unset refuses with "start the
server once to import the accounts", with one exception: a store file
this very command created, with no accounts directory, roles file,
or successors file present to import,
which
it may bootstrap and mark imported (the Docker entrypoint's fresh
volume). The server takes the same latch only on the same terms, so a
server started with its volume unmounted, or a command run from another
directory, does not mark a real store's import done: an existing store
is never latched as fresh.

Sources: `[paths] accounts`, `[roles] file`, `[identity] successors`.
Absent sources are fine; if the accounts directory was absent and the
store is fresh, Bootstrap follows, as the directory's absence makes the
guest today, unless `[store] guest = false` (what the Docker image's
`HXD_GUEST=off` sets, in place of the empty directory it makes now).

1. Read and parse every source; nothing is written yet.
2. Classify every finding (§11.2); any *refuse* stops here: the process
   exits non-zero, the message lists every refusal at once with file and
   line (never the line's text, which may hold a password, as
   `load_or_malformed` already avoids), and nothing has changed.
3. Hash every password on as many threads as the login path verifies
   on (half the cores, at most six), outside any lock, so an import
   beside a running server leaves it the rest, logging progress every
   few seconds (§13).
4. One transaction: roles, accounts with their rows, hashes and (HOPE on)
   sealed secrets, the tombstones' purges, anchors, rotations and records,
   `Meta(imported)` with each source's path and a digest of its contents.
5. Rename each source to its own path with `.imported` added: the
   `[paths] accounts` directory, the `[roles] file`, the `[identity]
   successors` file, whatever they are called; log each. A rename that fails is
   logged at error and retried at each start; the store is already the
   truth.

At a later start, a source path that exists again:

- with the digest `imported` recorded: a rename that did not happen;
  finish it;
- otherwise: a restored or newly written file. Warn at every start that
  it is ignored and name `hxd account import` as the way to load it.

### 11.2 Refuse, drop, skip

The principle (D6): after the import, every login authenticates with the
same proofs as before, every identity reaches the same account, and every
mailbox is keyed as before. A differential test checks it (§14).

| Finding | Today | Import |
|---|---|---|
| A file that does not parse, or cannot be read | the account is skipped, its login unusable | refuse (open question 5) |
| Roles file that does not parse | server does not start | refuse |
| Accounts directory unreadable | every login fails | refuse |
| Two files whose logins lowercase alike | only the lowercase one is reachable | refuse |
| Two accounts naming one fingerprint, a file not lowercase that no login reaches among them | the first by filename wins, so such a file leaves the key reaching nothing | refuse |
| Bot with a fingerprint; `guest` as a bot | nothing logs in to it | refuse |
| No password and an invalid fingerprint | unreachable (the text blocks the password path) | refuse: dropping the fingerprint would open it to the empty password |
| A tombstone that does not read | its delete waits, its login and key kept from reuse | refuse |
| A tombstone beside a live file of its login | cannot happen through the server | refuse |
| A tombstone whose key a live file links | cannot happen through the server; its finish would purge the live account's rows | refuse |
| A `password` that is not a string, under any spelling of its key | the file does not parse | refuse, saying so without the value, which the parser's message would quote |
| An extension not lowercase (`alice.TOML`) | no listing or lookup by key finds it; a lookup by login reaches it on a filesystem that folds case | refuse where its login reaches it, to rename it `<login>.toml`; skip with a warning where nothing does |
| Invalid fingerprint with a password | ignored | drop the fingerprint, warn |
| Unknown access key name | ignored, warned | drop, warn |
| Pronouns the rule rejects | kept, not shown | drop, warn |
| Bot with a password | the password is never checked | drop it, warn |
| A listed role with no role behind it | grants nothing | drop the name, warn (D7) |
| A role listed twice | held once | drop the repeat, warn |
| `extra.personal` where it is ignored | ignored | keep (resolution ignores it) |
| `identity.login = false` with no password | read as true | keep as written (resolution reads it true) |
| A filename not lowercase, with no lowercase twin | unreachable on a case-sensitive filesystem; reached by the lowercase lookup on a case-insensitive one (macOS by default) | the import probes the directory's case sensitivity: skip with a warning where it is unreachable (it stays in `accounts.imported`), import under the lowercase login where it is reached |
| The reserved system login's file | no way in | skip, warn |
| An `@`-login | logs in, no editor touches it | import; editors still refuse `@`-logins |
| Not `*.toml`, not a regular file, invalid login | not an account | ignore |
| Successors: malformed line | skipped with a warning | the same |
| Successors: a line that is not UTF-8 | skipped with a warning | refuse, naming the line: a rotation it held would be forgotten for good and its key let in |
| Successors: a rotation moved, its predecessor still linked (another account had the key it lands on) | nothing more moves | imported *waiting*, or pending where nobody links that key now, with a warning, so it lands once that account gives the key up; left moved in a loop of rotations, where it would wait for itself |
| Successors file unreadable (absent aside) | no anchor is loaded, and none written, for the run | refuse: imported empty, every anchor would be forgotten for good |
| `find_or_create_linked`'s login choice | skips tombstoned logins | needs no skip: a login whose delete's jobs are queued may be taken, the new account queuing behind them |
| Successors: a record whose rotation is not on file | dropped | the same |
| Successors: a rotation pending | finished by the next tick | imported pending, or *finishing* where nobody links its predecessor any more (§4.2) |
| Successors: the core file holds a commitment or a rotation the file does not say, taken by a start that did not find it | - | refuse, with the lines that say it: the file might have refused it. The operator puts all those lines in the file, or, where one is wrong or the file cannot say it (a commitment a rotation's successor may not have), puts back an older core file. What the file does say is not written again |
| Successors: a record not yet kept | kept by a later finish | written to `identity_rotation` in the import |
| Tombstone that reads | finished by the tick | its core purge in the import's transaction, and jobs for its separate-store purges, replayed before the stores serve (§4.4) |
| A fingerprint spelled other than canonically (Crockford's `o`, `i`, `l`) | parses, but the lookup compares text, so the identity does not reach the account, while the account's mailbox is keyed by the key | refuse, giving the canonical spelling to rewrite it as: linked, the identity would reach an account it does not; unlinked, its mail and relationships would be keyed by nobody |
| `raw_bits` or `raw_deny` of 64 or more | ignored | dropped with a warning |
| Successors: anchors and rotations | the load reconciled `next` anchors, two rotations into one key and held rotations | the same reconciliation (`hxd_auth_file::successors`) |
| Successors: a second rotation into one key, from an older build | both kept, each predecessor refused, the key anchored by neither's `next` | the store holds one live rotation into a key: the first on file imports as it is and each later one held, still refused and moving nothing more, with a warning |
| Successors: a rotation beside a record `identity_rotation` keeps naming another successor, or a held one beside any kept record (a degraded install) | the file's rotation stands | refuse, naming the predecessor and both successors: the store refuses the step (§17, 3a), and leaving it out would let in a predecessor refused today; the operator fixes the successors file by hand to agree with the record; a held rotation whose kept record names its own successor, which neither a hold nor a live rotation can import, is said to need support |

### 11.3 Export, import, edit

`hxd account export <dir>` writes the old layout: one TOML per account
(with `password_hash` in place of `password`, and, where a secret exists,
`hope_sealed` holding key id, nonce and ciphertext), `roles.toml`, and
`identity-successors` in its current line format. The directory is made
0700 and every file 0600.

`hxd account import <dir|file>` reads the same layout and also takes the
old one (plaintext `password`, hashed on import; a missing `password`
leaves a password-less account), with §11.2's rules. Against a running
server it is one socket request and one transaction. An existing login is
refused unless `--replace`; `--if-absent` skips existing logins silently
(what the Docker entrypoint's admin account needs). A `hope_sealed` whose
key id is not the store's is dropped with a warning. 5c builds the one
file of the old layout, `<login>.toml`, of at most 8 KiB on either path
so that one always fits a socket request, and `--if-absent`; the
directory, `--replace` and `hope_sealed` come with export in slice 8.

`hxd account edit <login>` exports the account without its secrets (no
`password_hash`, no `hope_sealed`; a comment says whether it has a
password) to a 0600 file in a private temporary directory, opens
`$EDITOR`, and on save imports it back as a modify with
`Expect::Generation` of the version it exported: a change made meanwhile
refuses the save and leaves the file for the operator. `put_toml` merges:
a field the file leaves out that `edit` never writes (the password, the
HOPE secret) keeps what the account has, where `import` reads the same
absence as none; the `[identity]` table is written by `edit`, so its
fingerprint absent means unlink. The password is
not edited there, since an editor's swap and backup files would copy it
out of the private directory; `hxd account passwd` sets it, from stdin
or a file as now. A changed `[identity] fingerprint` is an operator link
change (§7.2), not a field write.

Round trip in CI: import a fixture directory covering every key, export,
import into a fresh store, export again; the two exports are byte-equal
and the two stores' `load` equal.

Downgrade, documented: stop the server, `hxd account export` to a
directory, put it where the older build's `[paths] accounts` points, and
start the older build. An older build cannot read `password_hash`, so
every password must be set again unless the export can reveal them (open
question 7). An older build refuses the upgraded database (schema too
new) if any of `[inbox]`, `[history]`, `[news]`, `[push]` or `[avatars]`
opens it, and, if none does, starts with a bootstrapped guest-only
accounts directory: the Upgrading note says so.

---

## 12. Admin socket and CLI

**Liveness.** The server takes `flock(LOCK_EX)` on `<store path>.lock`
(created 0600) before opening the store and holds it until exit. A CLI
command first connects to the admin socket; if that fails, it takes the
lock non-blocking. Got it: no server of this build is running; it opens the
store and, before anything that could write or migrate, reads its
schema version and `store_meta` read-only, as `hxd inbox purge
--dry-run` opens a database today: a schema older than this build's
(an older server may still be running on it, D10), or `imported` unset
with something to import, refuses before any migration (C12). It then
opens the store for writing, builds a
`Core` with no roster around it, as the moderation commands do, and runs
the same act. Did not get it: a server
holds the store but is not answering yet (starting) or any more
(stopping); it retries the socket and the lock for a bounded time, then
fails with a message saying which. A server that starts while a CLI holds
the lock waits for it, logging once, up to a bound, then refuses to
start.

**Socket.** `[store] admin_socket`, default `<store path>.admin/sock`.
The server, holding the lock, makes the socket's directory 0700 and
binds inside it, so no umask change is needed, which in a multi-threaded
process would race the other threads' file creation; a directory it
finds there must be its own and entered by nobody else, and is refused,
never changed, otherwise. It removes a socket file there only when
nothing answers at it. The command checks the directory before it
connects, so only a trusted server can keep it waiting there, and
trusts the socket before it sends
anything, passwords included: its directory owned by the command's
user, root or the core file's owner and entered by nobody else, and the
server's peer credentials one of those users; otherwise it refuses,
having sent nothing. Once connected it gives the whole exchange one minute, and past it
says the request may have been sent and its outcome is unknown, never
retrying. Off Linux, where it does not read the server's credentials,
it sends nothing and the change is made with the server stopped. A directory it
may not enter it reports as such, and does not write directly. The lock
is held by the socket's own handle, which on stopping takes no new
request (one read meanwhile is answered that the server is stopping,
and the command waits on as for one starting), waits for every act it
began, each ending even if it panics, removes its file, and only then
releases the lock, so a command that finds no socket cannot write
directly while an act of the socket's is under way. The directory is the first barrier and the peer credentials the
gate: each connection's (`SO_PEERCRED`, or `getpeereid`) must be the
server's own uid, or root, or it is closed unanswered. A connection has a
read deadline (a few seconds for the request), the server takes a
bounded number at once and refuses the rest, and a request is read whole
and parsed before its act takes `account_writes`, so a slow or idle
client never holds an account lock. A path longer than the platform's socket
limit, or a filesystem that will not hold a socket, is logged at error
and the server runs without the socket rather than failing an upgrade
on a default; a CLI then finds the lock held and no socket, and says so
and why. `[store] admin_socket = ""` turns it off.

**Protocol.** One JSON object per line each way; one request per
connection.

```json
{"v": 1, "op": "account.passwd", "login": "alice", "password": "..."}
{"ok": true, "result": "alice's password is changed; ..."}
{"ok": false, "error": {"message": "there is no account \"alice\""}}
```

The server's first line on a connection names its core file's
`core_id`, and the command sends nothing to a server of another core
file sharing the socket path; a server that cannot read its `core_id`
makes no socket. A connection closed before any greeting, as one queued
while its server stopped is, sent nothing and is waited out as no
server. A change to an account's or a role's keys
is applied to it as it stands under `account_writes`, so a write that
lands meanwhile is kept. A request carries the command's own arguments, and the answer is the
text the command prints, so the socket and direct mode answer alike by
construction: both run one function over the same `Core` acts.

Ops are the CLI's writes and no more (`list` and `show` read the store
read-only, as §12's readers below do, beside a server or not):
`account.add`, `.passwd`,
`.access`, `.bot`, `.roles`, `.rm`, `.link`, `.unlink` (new commands,
for what an operator does today by editing `[identity] fingerprint` by
hand, as `WouldOrphan` tells them to), `.export`,
`.import`, `.get_toml`, `.put_toml` (for `edit`),
`store.jobs` (list, and `--skip` with confirmation), `role.add`,
`.access`, `.extra`, `.rm`. They run as the operator (above `beyond`), as the CLI
does today, under `account_writes` (an import's hashing and parsing
done first, with no lock held, so only its transaction runs under it),
through the same `Core` acts as a
session's, and so tell sessions at once. A request has a size bound (an
import is the largest). A request is carried to completion whether or not
the client is still connected; a client that loses the connection before
the answer prints that the change may have been made and how to check.

`hxd ban`, `hxd inbox purge` and the other commands that write the
database beside a running server keep doing so, as now, taking no lock
(the socket is theirs in phase 2, §20 answer 8): this is not the direct
mode above, which is the account and role commands' with no server
running. They write no account rows, and the server rereads what they
write as it does today. Several of them, and
some startup paths, read the accounts or roles files today and would find
nothing once those are renamed; each moves to a read of the store (a
read-only open beside a running server is safe: every commit is atomic,
and they take no lock). Each reads the files until a start has recorded
`imported` or `bootstrapped` in the core file, and the core file from
then on, never a file restored where the sources were (§11.1); so on a
server still built on the files (before 5c) they read the files as
today. The account and role commands write the same way, the files
until then and the store after, until 5c's switch, from which a command
that finds the import due refuses as above:

| Reader | Today | Then |
|---|---|---|
| `hxd friends retire` | lists `[paths] accounts` | the `account` table |
| `hxd inbox purge` | resolves the mailbox through `FileAuth` | resolves it through the store; its purge stays as it is, beside a running server too, until phase 2 |
| `hxd ban`, the moderation commands | build their `Core` around `FileAuth` with the roles file | around a read-only `Accounts` over the store |
| `hxd role list`, `show` | the roles file, and the accounts for who holds a role | the `role` and `account` tables (their writes go to the socket, 5b-2) |
| `hxd account list`, `show` | the account files | the `account` table (its writes go to the socket, 5b-2) |
| `hxd room` | checks a gate's role against the roles file | the `role` table (phase 2 moves `hxd room` to the socket) |
| The registrar's reserved names | `FileAuth::logins()` at start and on SIGHUP, a snapshot | the server's accounts, asked at each issuance by a lookup of the handle, so an account made since is reserved at once and one that cannot be read is reserved too; the registrar's offline commands issue nothing and read none |

**The Docker entrypoint** decides today from the files: it writes
`accounts/guest.toml` into a volume with no accounts directory, and the
admin's file when `accounts/<admin>.toml` is absent, dying when no admin
password is given then. After the import renames the directory, both
tests would fire at every start, and the second would stop a container
whose password variable was removed as the script invites. It changes to
ask the store: it writes `[store] path` and, for `HXD_GUEST=off`,
`[store] guest = false`, and leaves the guest to the server's
Bootstrap; it writes the admin's TOML to a private temporary file only
when a password is given (removed by a `trap` on exit, under the
script's `set -euf`), and runs `hxd account import --if-absent` on it
before starting the server (no server is running yet, so direct; on a
fresh volume the command creates the core file, with every duty of a
creation in §4.1's order, and on an upgraded one the store is already
imported); with no password it does nothing, whatever the store holds.
On a volume not yet upgraded the command refuses, as D10 has it, with
an exit status of its own (75, `EX_TEMPFAIL`, which `hxd` uses for "the
import is due" alone), which the entrypoint treats as "start the server
first" and every other failure as fatal; the server then imports, and the admin is added
at the next start, or by the operator.

---

## 13. Failure modes

| Failure | What happens |
|---|---|
| Crash during import | The transaction never committed; the files are untouched; the next start imports again |
| Crash after the import's commit, before a rename | The next start sees the recorded digest and finishes the rename |
| A rename refused (read-only directory) | Logged at error each start; the store is the truth; the old file is ignored |
| Crash mid-transaction | SQLite rolls it back; the view is rebuilt from `load` at start |
| Crash after commit, before install or telling | Sessions die with the process; owed rows are durable; nothing is lost that a session would have been told |
| Store busy (`hxd ban`, an import, a large purge, the chat log's connection) | A write still refused past its wait is `AdminError::Backend` or a store error, the act refused, nothing changed. A login reads only the view, but the claim at a linked login, a self-link and a create-linked commit; the main connection waits up to `SHARED_WRITE_WAIT` once the chat log is opened beside it, so a login's commit runs under a deadline of its own (a few seconds, a busy handler with a clock) and past it the login is refused as busy, giving back its login permit, rather than holding a place in `logins_in_flight` for minutes |
| Disk full | The commit fails; nothing changed; the act is refused |
| Admin socket: two CLI commands at once | Serialized by `account_writes` |
| Admin socket: a CLI against a session's edit | The same lock; the loser's `Expect::Generation` or `check` sees the winner's change |
| CLI while the server stops | The socket closes first; the lock goes last; the CLI's retry finds the lock and runs direct |
| CLI while the server starts | Whoever takes the lock first goes first; the other waits within its bound |
| A request whose client hung up | Completed; the client is told the outcome is unknown |
| Stale socket file | Removed by the server under the lock |
| HOPE key missing or wrong | §6.2's table; no new key while secrets name another |
| An unmet expectation | The act is refused, logged at error, the view marked stale, and the server exits for its supervisor to restart it, as after a panicked install (§5.3; C11) |
| A large accounts directory | Hashing is the cost (tens of milliseconds an account at the starting parameters): parallel across cores, progress logged; the transaction itself is quick. A container health check may need a longer start period; the Upgrading note says so |
| `[store] path` names a file other than the one holding core rows | Start refused, naming both (§4.1); nothing moves |
| Crash between a core commit and its install | The jobs are in the core commit; the next start's replay applies them before any live write |
| Crash between a store's job transaction and the core's `JobDone` | Replay finds the marker past it and only marks it done |
| A job against a store that is down or failing | Retried with backoff; the store's queue fills behind it and then refuses live writes and mailbox-keyed reads as busy, nothing else waiting on it; logged with the store and the error; `hxd store jobs` lists it |
| A separate store restored from an older backup | Replay of every job above its marker, before it serves, takes again what deleted, claimed or rotated mailboxes it brought back; every such job came after every row the copy holds |
| The core file restored from a backup older than a separate store | A store's `applied_through:<store>` above the core's highest issued job id, its `run_id:<store>` not in the core's `run_log` for it (§4.4, the lineage check), or a `core_id` not this core's, refuses the start: the core would issue those values again; the operator restores matching backups or runs `hxd store recreate` for that store. Copies from within one run pass these checks, so a core restored alone is restored with its stores or they are recreated, and a store restored alone comes from a copy taken since the core was last restored |
| A crash during a start's stamping of run ids, once or at several starts in a row | Every id a store holds was logged first, so the next start accepts it and stamps it afresh (§4.4) |
| An account made under a login whose delete's jobs are still queued | Made at once, its writes and mailbox-keyed reads queuing behind the old purge, which takes only the old rows (§7.1) |
| The sections' resolution changes to another file (an `[inbox]` added or removed) | Cannot move the core: `[store] path` is required once anything is imported, and a fresh core while `<accounts path>.imported` exists refuses (§4.1) |
| A separate store's file missing (a volume not mounted, a store lost) | The start is refused, naming it; `hxd store recreate <section>` on the operator's word (§4.4, C4) |
| A replay that fails | The start is refused, naming the job; the store as the last applied job left it (§4.4) |
| A store restored from before the compacted floor | Refused; recreate it or restore a newer copy (§4.4) |
| Installs out of commit order | Cannot happen: an install waits for the one before it in the commit sequence (§5.3); the harness's out-of-order variant is the negative test that shows why |
| A writer that learns of jobs other than at their install (by polling the job table) | Not built: the spike broke that way; jobs reach a queue at their install, by replay before serving, or by the owed tick's requeue of a pending job no queue holds, queued under the install lock exclusive and only while every commit that took a place is installed (§17, 5a-2) |
| A direct-mode CLI against a store an older server still runs | Read-only check first; refused before any migration (§12, C12) |
| A separate store's resolution moves to another file | Refused against its recorded placement (§4.1) |
| A job that fails every time | Its store's queue waits behind it; reported at error; `hxd store jobs --skip` lifts it on the operator's word (§4.4) |
| A section removed from the config with jobs pending for it | Marked done with nothing applied (not skipped); replayed into its file before it serves if the section comes back, compaction held back at its marker meanwhile |
| Two servers on one file | The second does not get the lock |
| A CLI run before restarting onto a new binary, an older server still up | The older server holds no lock; the CLI does not import (D10) and refuses while there is something to import |
| A rotation's acceptance or an anchor whose commit fails | Kept in the view's unwritten set and retried from the owed tick (D11); lost by a restart, logged |
| A panic in an install after its commit | The view is marked stale, every login and write refused as busy, and the server exits with a failure status; the next start builds the view from `load` (§5.3) |
| The admin socket cannot be made | Logged; the server runs; the CLI says the server holds the store but has no socket |
| A delete or rotation racing a device registration, a subscription or an avatar from the doomed session | Decided before the install, the write is queued before the job and taken by it; decided after, it finds its session ended (§7.3) |
| A filesystem without working `flock` (some network mounts) | Unsupported, as SQLite's own locking is there; the docs say so |

---

## 14. Invariants and their generic checks

Each is checked generically, across every act, so a new act is held to
it without anyone listing it.

1. **A failed act changes nothing.** The account sequence harness
   (§16) replays each run with each store call failing in turn (the
   `Failing` wrapper `relationships::failing` has, extended to
   `AccountStore::commit`): a step answered with an error leaves `load`,
   the view and every session as they were, and tells nothing.
   Exceptions are stated in the check, not left to it: an acceptance or
   anchor that failed is in the view's unwritten set (D11); a job whose
   store transaction committed before its `JobDone` failed has its
   store's marker past it (and is completed by the rerun); a failed job's
   `attempts` and `last_error`. Nothing else.
2. **The view is the store.** After every harness step, the view equals
   one built fresh from `load` plus its unwritten set, and `Committed` equals a `load` of the rows
   it names.
3. **Every session's account is the view's.** After every step, each
   session on the roster carries `resolve(view row, roles)` under its
   mask; no session exists for a login the view lacks; a session acting
   under a key its account does not link has friendships off and is
   refused every friend act (#511's invariant, and the sessions
   an unlink leaves on).
4. **Every visible change is told.** Each session's last-told account
   equals its account in the view (a session told nothing of a change
   that changed it fails).
5. **A wrong guess does not say whether the account exists.** Scoped to
   what is promised: `reserved_by` and a `/msg` say whether a login is an
   account, by design; an empty password is accepted by a password-less
   account and refused for an absent one, by design; and HOPE's `resolve`
   finds a login by walking the list, so its time depends on where the
   login is. A twin run, the same steps with one account that has a
   password absent: every plain login with a non-empty wrong password
   answers alike and runs one argon2 verify either way, and every HOPE
   login with a wrong password, to an account with a secret or to none,
   answers alike and runs one secret open either way (the `Hasher` and
   `HopeSecrets` count them in tests).
6. **Clean ticks converge, across stores.** With nothing failing, the
   writers and owed ticks run until quiet leave no queued or pending job,
   every configured separate store's `applied_through` at its last job
   that is neither skipped nor marked done while the store was absent, no
   pending rotation that does not wait on a held one, and no
   `friend_owed` row whose cause has lifted; and every separate store
   then holds no row of a deleted account, none stranded under a claimed
   login or a rotated-away key, and every row a live account's sessions
   wrote under the mailbox that account now has, but the exceptions
   §14.8 states. Checked over every row against a log of every write
   (the spike's oracle: which account wrote it, and when its delete
   installed), so a row a job missed and a row a job took wrongly both
   fail it, as does a write accepted after its account's delete
   installed.
7. **One writer.** §5.4's private constructors (compile time), and a CI
   `ClearHopeSecrets`' private token (compile time as well).
8. **Every mailbox-keyed table is purged and rotated.** Every table of
   the schema is classified by hand in one list (keyed by a mailbox, and
   by which columns; or not), and a test fails when a table is missing
   from it, so a key spelled in a column nobody would grep for
   (`avatar.owner`'s prefixed login, `chat_reaction.reactor`,
   `media_block.by`) is classified rather than guessed. Every table
   classified as keyed is named by `Purge`, `Claim` and `RotateRows` (in
   the core) or by a job kind (in a separate store), or by an exception saying why (the bans, which outlive an
   account on purpose; the moderation trail).
9. **Import keeps who can log in.** For a corpus of account directories
   (the fixtures, every §11.2 row, and the fuzzer's), `FileAuth` and the
   imported store answer alike: the whole resolved `Account` of every
   login, `authenticate` with its password, the empty password and a
   wrong one, `Proof::Keyed` with the password, `find_by_fingerprint` for
   every key, `inbox_account` and `mailbox_access`, `reserved_by`, and
   `logins`. `FileAuth`'s read path (parse, resolve,
   `authenticate`, `find_by_fingerprint`) is kept as a test-only
   reference in the codec crate after the backend is deleted, so the
   check and the fuzzer keep their oracle.
10. **No plaintext at rest, but where stated.** After the e2e suites,
    the database file, its WAL and every export contain none of the
    passwords the suites used, as `sealed.rs` checks for sealed messages.
    `accounts.imported` does hold them, since the import never deletes
    (M6); the check asserts that `hxd store forget-imported`, which
    deletes the `.imported` files once the operator is satisfied, leaves
    none. The Upgrading note says plainly that those files hold every
    password until forgotten.

11. **A restored store, replayed, is a store that never lost anything
   but its later writes.** At any harness step, a copy of a separate
   store taken earlier (empty, or a snapshot from earlier in the run),
   restored and replayed from its marker before serving, satisfies
   invariant 6 against the write log truncated at the copy, as the
   spike's `Restore` checks it; and every done job applied again through
   the marker changes nothing. Applying a job past the marker is not
   expected to be a no-op (a purge applied again takes a later account's
   rows), and the harness's no-marker variant is the negative test that
   shows it.
12. **A chunked job parks only its own mailboxes.** While a cut job is
   between ops, every live write under a mailbox the job names waits
   until its last op and every other is applied in queue order; the
   harness checks both, and its unparked variant is the negative test
   (the spike's `RECREATE_DURING_CHUNKED_PURGE`: a re-created login's
   reaction taken by the old purge's later chunk).
13. **What a job names comes from its own commit.** For every job in the
   log, the login, key and destination it names equal what the core's
   state after that job's commit says of the account it was written for
   (read back from the conformance store at each commit in the harness),
   or the job carries an `Expect` on that account's generation that held
   at its commit. The spike's case, `[Create(a), Crash, Link(a, K0),
   Login(a), Delete(a), Write]` with the delete planned before the link
   installed, is a fixed scenario.

---

## 15. Inventory: every action, and its test

S: a step of the account sequence harness. C: a conformance case run
against both stores. E: a Rust e2e case. N: a Node e2e case. U: a unit
test.

| Action | Callers | Test |
|---|---|---|
| `authenticate` plain | classic login, ng password login, identity self-link, `/trtp` login | S (login steps), U (argon2, dummy), E `login.rs`, `ng.rs` |
| `authenticate` keyed (HOPE) | classic HOPE login | E `hope.rs` (secret present, missing, key missing, wrong key, HOPE toggled), U |
| `logins` | HOPE `resolve` | U (view), E `hope.rs` |
| Registrar reserved names | registrar at issuance; its offline commands | E `registrar.rs` (an account made after start is reserved) |
| `inbox_claim` | classic login, ng login, link | S (a login of an account linked since, rows under the login), C (`Claim`) |
| Store readers beside the server | `hxd friends retire`, `hxd inbox purge`, moderation commands, `hxd room` gates | E (each against an imported store, server running) |
| Operator link and unlink | CLI | S (as Link and Unlink), E |
| Rotation record shown later | `accept_rotation` | C, E `identity.rs` |
| Acceptance or anchor whose commit fails | `accept_rotation`, card update | S under `run_failing_each_call`: the predecessor stays refused and the anchor held in the run, and are written by the next tick |
| Docker entrypoint | container start | the Docker smoke test (fresh, upgraded, admin password removed, `HXD_GUEST=off`); `docker/smoke-test.sh`'s check that `accounts/admin.toml` exists becomes a login as the admin |
| `inbox_unlinked` | unlink | S (Unlink), C (in the unlink's commit) |
| `refuse_rotated` at start, and the readers of `revoked.rotated` | start, retention, auth | S (Restart after Rotate), E `identity.rs` |
| Anchor readers: `committed_successor`, `rotation_shown`, `is_successor` | every auth and card update | U (view); S (Anchor) |
| `hxd role rm` | CLI | E: the rooms gate check and the holders' edits in one commit, direct and over the socket |
| Delete and re-create during a login | - | S: the login's attach refused (`cred_gen` never reused) |
| `lookup` | identity paths, ng conn | S |
| `find_by_fingerprint` | identity auth, Prove Device | S, E `identity.rs`, `device_proof.rs` |
| `reserved_by` | nick checks | U; reads the view only |
| `link_identity` | ng login link, Prove Device with card | S (Link, Relink, racing link), C (unique, expect) |
| `unlink_identity` | ng identity unlink | S (Unlink), C |
| the link and the move, one commit | `finish_rotation` | S (Rotate, chain), C (`RotateRows`) |
| `find_or_create_linked` | `new_accounts = create` | S (two logins of one new key), C |
| Rotation accept and hold | `accept_rotation` | S, C (first stands), E `registrar.rs`, `identity.rs` |
| Anchor | card update | C (first stands); U |
| `read_account`, `list_accounts`, `own_keys`, `roles` | 1.5 editor, ng accounts family, CLI | U (view), E `accounts.rs` |
| `write_account` | 1.5 New/Set User, ng create/update, CLI add/passwd/access/bot/roles, edit | S (Edit, Password), C, E `accounts.rs` |
| `write_pronouns` | `/pronouns`, ng `pronouns` | S, E `pronouns.rs` |
| `delete_account` | 1.5 Delete User, ng delete, CLI rm | S (Delete, RacingDelete, delete during login), C (`Purge` and the delete's jobs cover every table of the §14.8 classification), E `accounts.rs`, `inbox.rs` |
| `write_role`, `delete_role` | ng role family, CLI role | S (RoleWrite, RoleDelete), C (cascade), E `accounts.rs` |
| `inbox_account`, `mailbox_access`, `account`, `account_by_login`, `account_by_key` | inbox, news notifications, moderation, messaging | U (view); S (each act reads them) |
| `holds_its_key`, `still_account` | friend acts | S |
| Attach check (the account, `cred_gen`) | both frontends' login | S (a login by password and by key racing each write, a password change, a delete and re-create; C2), U (`identity_login` off), E `identity.rs` |
| Bootstrap | first start | E (fresh), N `config.test.mjs` |
| Import at start | server, direct CLI | E (each §11.2 row), fuzz (§16), the differential check |
| Restored-file warning, rename completion | start | E |
| Core file resolution | start | E (existing inbox file kept as core; `[store] path` elsewhere refused; fresh install with separate files) |
| Job write, enqueue at install, apply, `JobDone`, replay | every act that owes one; start | C (a `Job` part with its act; `JobDone`), S (every step; invariants 6, 11, 12, 13), E `account_store.rs` (a store down then up; a store restored from an older copy; a core older than a store refused) |
| Live writes and mailbox-keyed reads through the queue | every separate-store write and keyed read | S (writes and reads racing each act's install; a read by a re-created login behind the old purge; a push behind a claim), U (the queue bound answering busy) |
| Core pinning and placements | start | E (`[inbox]` added after the upgrade refused; a placement moved refused) |
| Separate-store writes resolving the mailbox at write time | every separate-store write | S (C1: a bare-login session still on after the link, after another login and after a Restart, subscribes, registers and reacts; everything lands under the key and nothing is left under the login) |
| C2 to C12, one each | - | S or E as named: a re-created account refused at attach (C2); a skipped history job leaves the desk's live state forgotten (C3); a missing store file refused and recreated above the core's ids (C4); two installs finishing out of order (C5); a skipped job not replayed into a restored store, a failing replay, a store below the floor (C6); a rotation chained while a store is down moving at once, its jobs queued after the earlier ones (C7); a card update during a long move not waiting (C8); Prove Device while attached and Pending, then an unlink, refusing friend acts, and one proved after announcement holding no key and passing (C9); a successor login between the commit and the install refused by the moved ban (C10); an unmet expectation reconciling sessions (C11); a direct CLI against an older schema refusing unchanged (C12) |
| `hxd hope clear`, a password change | CLI, every password write | E: neither the database file nor its WAL holds the old sealed secret after either, and the old key file is gone after a clear |
| Lock order | every act | a ranked-mutex wrapper in test builds asserting §9's order at each acquisition, run by every suite |
| `hxd store jobs --skip` | CLI | E |
| Install order | every commit that changes the view | S (installs released in commit order under a threaded run), and negative tests that assert they fail: a B version of the spike's `LINK_OVERTAKEN` with installs out of order, a late-enqueue variant, a no-marker variant, an unparked chunked job, and, for invariant 13, an ablation that releases `account_writes` before an act's install so that an act can be planned from a view an earlier commit has not reached; the spike's `breaks` only printed, so each is pinned as a scenario that must fail |
| A history job that fails, then a reaction under its mailbox | the desk | S: the forget fails and a re-created login's reaction is refused until the store comes back, while other mailboxes' reactions are applied |
| The news thread fan-out during a queued purge | news notifications | S and E: delete, re-create the login, post in a thread the old account followed; the new account is not notified |
| A restored store's id sequence | start | E: a history file restored from before a reported line refused, and `recreate --keep` raising it |
| The lineage check | start, direct CLI | E: a core and a store restored from one moment accepted; a core restored from before a start that stamped the store refused; matching backups from before an account, restored and run, then the first history's store, stamped by a start after the copies, refused; a store restored from an older backup of this lineage accepted and replayed; a crash after the log and after the stores' stamps each accepted at the next start, and two interrupted starts in a row, one of them with the section disabled, then accepted; a store placed by a start that crashed before stamping it accepted; a section disabled and re-enabled with neither file restored accepted, and with the core restored from before the store's stamp refused; a store with no id refused once `stamped:<store>` is set, and accepted after `recreate --keep`; a start after `recreate` and after `split` accepting; a direct CLI refusing a mismatch and writing no id |
| `hxd store jobs` | CLI | E |
| HOPE secrets kept with HOPE off and with `classic = false`; `hxd hope clear` | config, CLI | E `hope.rs` (off then on: HOPE works; a password set while off: refused over HOPE until set again; clear, and a crash after its commit leaving a new key, never adopting the old one) |
| Chat-reaction forget and rekey | the desk, as the history store's writer | S (Delete then react, Rotate), E `reactions.rs` |
| Export, import, edit | CLI | E round trip; N for the harness's fixtures |
| Admin socket | CLI | E (peer credentials, a session told at once, hang-up, server stopping) |
| Direct mode and the lock | CLI | E (no server, server starting) |
| SIGHUP | operator | E: config reloads; an account row changed under the server is not picked up, by design |

---

## 16. Test plan

- **Unit**: resolution and the editor arithmetic ported from
  `hxd-auth-file`'s tests (each expectation kept); argon2 and the dummy;
  HOPE seal and open (the associated data binds the login); the TOML
  codec both ways; the view's indexes.
- **Conformance** (`hxd-core::account_store::conformance`, run by the
  memory store and `hxd-store-sqlite`): every `TxPart` alone and in the
  combinations §7.2 uses; every `Expect` met and unmet (unmet changes
  nothing); every constraint (unique link, bot, role FK) refusing the
  whole commit; `Committed` matching `load`; a failure injected at each
  step of a multi-part commit changing nothing.
- **Sequence harness** (`hxd-core::accounts::sequence`, after
  `messaging::sequence`): accounts `alice`, `bob`, `root`, logins on both
  kinds of session, and steps Login, LoginRacing(write), Edit, Password,
  Pronouns, RoleWrite, RoleDelete, Delete, RacingDelete, Link, Unlink,
  Relink, OperatorLink, Claim, Rotate, RotateChain, Anchor,
  DoomedWrite (a device, a subscription or an avatar from a session a
  delete or rotation is ending, at every point of it), Restart (rebuild
  from `load`), Tick, Clock; checked against §14's 1 to 6 and 11 to 13 after every step, under
  `run_failing_each_call`. The messaging harness's account steps (Link,
  Unlink, Relink, Delete, RacingDelete) run on the new store too, so its
  invariants hold over it.
- **Rust e2e**: a new `account_store.rs` (import at start, each §11.2
  row, rename and restored files, core file resolution, jobs and replay
  with each separate store down and restored, the socket, direct mode,
  restart persistence, offline `rm` purging, no plaintext at rest);
  `accounts.rs`, `hope.rs`, `login.rs`, `identity.rs`, `registrar.rs`,
  `reactions.rs` and `inbox.rs` extended where §15 says. The suites that
  write account files build their accounts through a fixture helper that
  imports TOML into the test's store, so the files stay the fixtures.
  `accounts.rs`'s comment-keeping cases are deleted with the feature
  (M3).
- **Node e2e**: the harness's `server.account(login, toml)` imports
  through `hxd account import` over the running server's socket, and
  files there before the first start are its import;
  new cases for upgrade from an accounts directory and for the round
  trip through a real binary.
- **hxd-load**: `hxd-load accounts` keeps writing a TOML directory, which
  a run imports; the login storm against password accounts checks
  argon2's parameters and sizes the verify bound (§6.1), and its report
  is kept with slice 5, which wires the store it needs.
- **Docker**: the smoke test on a fresh volume with `HXD_ADMIN_LOGIN`
  (the admin logs in), and on a volume with an old accounts directory
  (imported, renamed).
- **Fuzzing**: a `fuzz/` target `account_import` taking arbitrary bytes as
  an account file, a roles file and a successors file; the differential
  check of §14.9 must hold, and, once export lands (slice 8), whatever
  imports is exported, imported again and must equal itself. A second target for the admin
  socket's request parser.
- **Hardening (stage 7)**: mutation testing (`cargo mutants`) on
  `hxd-core::accounts` (resolution, the editor arithmetic, the attach
  check, the dummy verify) and the store's account parts, surviving
  mutants reported; failure injection already in the harness; a security
  pass over the socket (permissions, peer credentials, request bounds;
  the peer-credential check is a function of the credentials, unit
  tested with a uid that is not the server's, since CI has no second
  user),
  argon2's parameters and the dummy, the HOPE key file and nonces, the
  export and edit files' modes, and every log line and error for a hash,
  a secret or a password.

---

## 17. Slice outline

Not yet the gated slice list; the likely order. Every slice leaves main
releasable in the sense that nothing half-moved is reachable: the release
waits for the last.

1. **The core file.** `[store]` with `path` and `sync`, the core file's
   resolution, the refusal of core rows found outside the core file and
   of an `[inbox] db` elsewhere, new-install defaults for separate files,
   placements and `core_origin` recorded in `store_meta`, one resolver of
   every store's file that the operator commands share with the server,
   and the `inbox` Cargo feature removed, so SQLite is mandatory for the
   core file. No account change, nothing moved.
2. **Transactions in the core, and the outbox**, in three parts, each
   built and tested on its own; nothing writes jobs yet, since while
   accounts are files no core transaction holds a delete for its jobs to
   ride (rule 1). Acts switch to jobs in slice 6.
   - **2a** (done): `MemoryDb`, the `_in(tx)` helpers, `StoreTx` and
     `commit` for the core's foreign parts; `store_meta`; and the
     ranked-mutex wrapper.
   - **2b** (done): `owed_job` and the `Job`, `JobDone` and `Settle`
     parts (`Settle` being a writer's batch of `JobDone`s); the commit
     sequence, the install lock and enqueue at install
     (`hxd_core::outbox`), the view's swap and the session work of an
     install being the caller's step until there is a view; a writer
     and a bounded queue for each separate store, with a failing or
     cut job parking its own mailboxes and those of the jobs queued
     behind it, which wait on it for the marker, reads waiting behind the
     items under their mailbox, and a store not configured marking its
     jobs done; the marker in the job's transaction, and replay before
     serving, which also records done the jobs a crash left applied
     and unrecorded; the job-applying operations of news, avatars and
     push, and the history store's job kinds and their store-side
     operations, with a conformance case for each, on both backends.
     Only a history forget is cut into ops. Its harness is the spike's
     rebuilt, with test-only accounts and model stores: the
     deterministic driver over commits, installs, live writes and
     reads, writer steps, `JobDone`, faults in the core and in a store,
     crashes, snapshots and restores; the checks of invariants 6, 11, 12
     and 13; proptest over drawn sequences on both core backends; the
     fixed scenarios; a threaded run; and the ablations (installs out of
     commit order, jobs learned by polling, no marker, an unparked
     chunk, items behind the current job holding nothing behind them,
     reads that never wait, and the harness's planner reading a view an
     earlier commit has not reached), each a switch, each pinned as a
     scenario asserted to fail its check. The last checks the harness's
     own planner, standing in for the acts: invariant 13's check
     against real acts lands in slice 6, when they write jobs. While an
     install is abandoned the outbox is stale and refuses live writes
     and mailbox-keyed reads as busy until the server exits (5c).
   - **2c** (done): the start-time checks of §4.4 "A store that is not what it
     was", the lineage check's run ids and `run_log`, the placement
     marker of "A section added later", and `hxd store recreate`. Built
     beside them, ahead of slice 5: §12's lock on `<core>.lock`, which
     the server holds and `recreate` takes, so `recreate` is refused
     while a server runs. Where the build is narrower or says more: a start
     that refuses writes nothing of the stores, so every store is read
     and checked, a newer hxd's schema refused, before anything of them
     is written (the core alone may be migrated and given its origin and
     `core_id` first, which a later start reads the same); a start that
     fails or is interrupted once its checks pass is finished by the
     next, a new file it made before the failure taken as found; a
     file a start makes is made whole in its schema's transaction,
     `core_id`, marker and id sequences raised above the core's, as
     `recreate`'s is, and its store placed only after; `recreate` builds a new,
     empty file in a directory of its own beside the old, checkpoints
     the old file's log into the old file in place, and renames the new
     one over it with the old one's owner and mode, discarding the old
     file's rows, its log's included; it touches nothing but the store's
     file, its `-wal` and `-shm` and what it made, refuses a `-wal` left
     without its file, replaces a file that is no database without
     folding it and a linked file where it lies, and wherever it stops
     the path holds the old store or the new one; refuses `--keep` of a
     file the jobs cannot bring forward, and, of a
     file several stores share, replaces it for each, naming the rows a
     store never placed left there, and `--keep` refuses a file of
     another core; and the operator commands that make the comparison
     read-only, refusing a placed store whose file is missing as a start
     does, are the moderation commands, `inbox purge` and `push rekey`,
     which also takes the lock. The rest move to it as they move to the
     socket. The lock is a Unix `flock`, and the server refuses to start
     where there is none.

   Moved out of slice 2: the reaction desk as the history store's
   writer (§4.4 "The desk becomes a job's writer") goes to slice 6,
   with the live writes and mailbox-keyed reads of every separate store
   moving onto their writers; recording a failing job's `attempts` and
   `last_error` goes to slice 8, with `hxd store jobs`.
3. **The account schema and store.** Not wired. In two parts:
   - **3a** (done): the tables, `load`, the account parts and
     expectations on both backends, `Committed` answering each touched
     row as it reads, and conformance (each part, each expectation met
     and unmet, each constraint refusing the whole commit, a failure at
     each part, the store's order); resolution and the editor
     arithmetic in `hxd_core::account::resolve`; the TOML codec carved
     out of `FileAuth` (`hxd_auth_file::codec`), which reads every file
     through it. Where the build says more: a commit that writes an
     account row takes one generation from the counter for every row it
     touches, a role's delete and `ClearHopeSecrets` among them, and
     answers those rows too; `CreateAccount` carries its time;
     `RoleIs` compares the whole role; nothing makes a hash yet, so the
     `Password` part is made by `password::clear` and, for tests, a
     setter of a given string; `FileAuth` keeps its `toml_edit`
     renderer for the spelling and comments of a save, and a test holds
     each of its editor fixtures to `own_access`; a named bit granted
     by number (`raw_bits`, bit 56 among them) now counts as named, as
     a row cannot say how it was named (what an account may do is
     unchanged), so an edit clearing it withholds it where the file
     dropped it and left it to the roles; `cred_gen` moves with
     `bot` and `identity_login` as they resolve for the account's
     password, so a flag a password-less account reads as true does not
     move it; and both stores refuse a login holding a NUL, a role
     granting an `[extra]` key no role may, a record of a rotation not on
     file or held, a hold beside any kept record, and an acceptance or
     a record beside a kept record naming another successor.
   - **3b** (done): the import mapping (§11), the successors file read by
     rules shared with `Anchors::load`, its fuzz target, and the
     differential check against `FileAuth`. The store refuses a
     rotation step beside a kept record naming another successor, which
     a degraded install can leave in `identity_rotation`, and a hold
     beside any kept record: the import refuses whole on either, naming
     the predecessor and both successors, for the operator to fix the
     successors file by hand (§11.2). Where the build says more: the mapping
     (`hxd_auth_file::import`) reads the sources and the core's
     relationships (the records kept, and where a rotation moved an
     unfinished delete's rows) and answers the rows of one commit or
     every refusal at once; the passwords are carried as written, and
     the commit's caller makes each one's part, the hasher's from
     slice 4; `Meta(imported)` and its digests are written by the wiring
     of slice 5, and the linked accounts' claim jobs by slice 6. The
     differential check (`import::differential`) resolves the rows each
     store loads back against `FileAuth`'s answers, the reads of the
     three traits, but `own_keys`, which shows a file's text and comes
     with export; and over the corpus of the §11.2 rows and drawn
     directories it holds as stated but for one difference, the
     import's by design: a role listed with no role behind it, or twice,
     is not listed after. Until slice 5 the store's side of those reads
     is a model in the check, resolving the loaded rows as the view
     will; slice 5 swaps the model for the real `Accounts`.
4. **Passwords**, in two parts.
   - **4a, hashes.** `password::Hasher` (argon2id at §6.1's parameters,
     the dummy, `is_current` for the rehash) and `password::set`, the one
     writer, refusing an empty password; `password::Verifier`, the
     verify bound on the blocking pool with its waiting room; the
     import's passwords hashed through it, and its differential check
     verifying them. The parameters were measured with a benchmark
     (`hxd-core`'s `password_cost` example, §6.1), not hxd-load: the
     login storm, and the spray of unknown logins beside it, cannot
     reach the store until it is wired, and land with slice 5. Slice 5
     also needs a part for the rehash: a `Password` part moves
     `cred_gen`, which §8 says a rehash must not. And the login path
     answers `VerifyError::Unreadable` exactly as a wrong password,
     logging the difference only; a row at other than the current
     parameters verifies at its own cost, so its timing shows the login
     exists until the rehash at login brings it to the current ones.
   - **4b, HOPE secrets.** Their key, the seal in `password::set` and
     `password::import`, `secure_delete` and the checkpoints, `hxd hope
     clear`, and `resolve`'s cost at §8's account counts. Where the
     build says more: `HopeSecrets` (`password::hope`) seals and checks
     but reads no view, so `check` is given the account's secret, and a
     secret that does not open is `Unopened` after one open and one
     check, as a known or unknown login's are; the seal in
     `password::set` is made when the caller hands it the secrets, which
     is while HOPE is on; the import seals with the hashing, and its
     differential check answers keyed proofs from the sealed secrets;
     `password::import`, of an exported `hope_sealed`, waits for export.
     `hope_key_id` is written by the stores alone, from the parts that
     seal and clear, so no `Meta` part names it. The key file and the
     start's cases are `hxd::hope::open`, unwired, and `hxd hope clear`
     runs direct only, and stays so (5c). `secure_delete = FAST`
     proved to leave secrets in freed pages, so a commit that may
     remove one runs with `ON` (§6.2). The rewind a running server's
     password change asks of the checkpointer is 5c's part 1; and its
     login path answers `Unopened` exactly as a wrong password, logging
     the difference only, as with `Unreadable`.
5. **Wired, with the socket.** Import at start, rename, meta; `Accounts`
   and the view serving the three traits; the admin socket and the lock;
   the CLI over them and direct; fixtures, the e2e harness, hxd-load and
   the Docker entrypoint moved to the store; the CLI's and the
   registrar's readers of the old files moved to the store. The CLI and
   the socket land here because without them an operator's change would
   need a reload that §10 removes.
   - **5a** (done): the read path, built and tested, not yet the
     server's. `hxd_core::accounts::Accounts` loads the view and serves
     `AuthBackend`'s reads, `AccountAdmin`'s reads and
     `AccountDirectory` from it; its writes answer that the store does
     not take them yet. A plain login verifies through the `Verifier`
     (`verify_blocking`, since `authenticate` is called on the blocking
     pool already), at most half the available parallelism and never
     more than six at once, with `logins_in_flight` waiting, and no
     config key; a HOPE login opens the account's secret, and
     `logins()` lists only the accounts with a secret or no password.
     `Unreadable` and `Unopened` answer as a wrong password, counted
     and logged. A login on a hash at older parameters commits
     `TxPart::Rehash` (`password::rehash`), which replaces the hash
     only while the account still holds the one verified, moves the
     generation and never `cred_gen` or the secret, on both stores
     with conformance. The import at start is `hxd::import`: run once
     the core is placed and before the stores' jobs are replayed, so a
     tombstone's purge jobs are applied at the start that wrote them;
     its own commit, not the schema's transaction of §4.1, so a crash
     between them leaves nothing latched and the next start imports;
     each source is digested before the import reads it and again
     after, a difference refusing the import whole; `imported` records
     each source's absolute path, byte for byte, and digest, and a later
     start renames one that still has it and ignores, with a warning,
     one that does not, and any source that turns up after;
     `bootstrapped` latches a new install, which, as today, makes the
     guest whenever the accounts directory is absent, importing a roles
     file beside it, but only on a core this build created: an adopted
     core with no accounts directory is refused, never latched as
     fresh. `[store] path` is required (D16) before anything is
     imported or renamed, not after the import as §4.1 has it, so a
     start refused for it leaves an older build its accounts directory;
     and a core holding no accounts beside `<accounts>.imported` is
     refused. A rehash is of the hash the login verified, made under
     the verify bound, the commit alone under the hold. Where the view
     answers otherwise than the files by design: `logins()` leaves out
     the reserved login and any password without a secret (§6.2), and
     `own_keys` names the row's bits in bit order by their canonical
     names, then `raw_bits`, `raw_deny` and `[extra]`, not the file's
     own spelling and order. The successors file is neither read nor renamed: the
     server reads it until 6.4c-2, which imports it. The import hashes
     serially. The differential check now asks `Accounts` itself.
     `build_ctx_on_store` built a server this way for the tests;
     `build_ctx` stays on `FileAuth` until 5c.
   - **5a-2**: the account writes through `Accounts::commit` and the
     install of §5.3, in three parts, built and tested, not yet the
     server's. A delete cannot keep today's tombstone in the store, so
     it comes with its jobs. `build_ctx` switches at 5c, and the
     `FileAuth`-only machinery (tombstones, `finish_deletes`, `assoc`,
     `not_deleting`, `account_epoch`, `account_settled`, #511's marks)
     stays until then: once the import has renamed the accounts directory, `hxd
     account`, `hxd role` and SIGHUP's reload, the Node e2e harness's
     `server.account()` (which writes into a running server's
     directory), the Docker entrypoint and its smoke test all write or
     read files the server no longer reads. 5b moves the registrar's
     reserved names (`FileAuth::new(paths.accounts).logins()` in
     `hxd/src/registrar.rs`, and `hxd/src/roles.rs`'s read of the
     accounts) to the store before the switch, or the registrar
     reserves nothing once the directory is renamed.
     - **Part 1** (done): `Accounts::commit` on the outbox's commit
       sequence, installing as §5.3 does, the sessions told by today's
       callers as for any backend; `write_account`, `write_pronouns`,
       `write_role`, `delete_role`, and link, unlink, `rotate_link` and
       `find_or_create_linked` as `LinkChange`s, each decided from the
       view, its check run before the commit, and committed with what it
       was decided on as expectations; the rehash on that sequence. Where
       the build says more: `Accounts` keeps a lock of its own (§5.2); a
       password is hashed before it, but under the caller's
       `account_writes`, which `Core` takes before it calls the backend;
       a role's commit resolves every account again rather than keeping
       a roles generation; a commit owing a job is refused until
       part 3; and `Core`'s reapplying of a
       role's holders tells only a session whose account changed, so a
       role delete that fails tells nobody. The writes were held to
       `FileAuth`'s by a twin run over drawn writes until slice 6 took
       its writing; each store's are now held to the other's, a write
       refused or whose commit fails to changing nothing, and the view
       after each to a fresh load; the core's tests hold one whose commit
       fails to telling nobody; e2e cases of accounts,
       identity and friendships run on both backends
       (`hxd::accounts_on_store`).
     - **Part 2** (built): the outbox's writers running for jobs alone,
       on the store (`Core::with_job_writers`, from
       `build_ctx`): a thread each for news, avatars and push,
       and history's jobs as desk ops, each posted where its job is
       queued, so it lands in order with the desk's live ops. Live
       writes stay on their paths until slice 6, and so does the desk
       as history's writer proper: a failing history job holds back the
       history jobs behind it, for the marker's order, and no live op,
       nothing being parked behind it yet, and is retried by the owed
       tick; the desk's flusher runs wherever the writers do, so a job
       posted to a desk nobody leads is applied at once, `[reactions]`
       or not. A cut job's next op is the desk's next
       (`Core::desk_continue`), ahead of every op behind it, so the job
       holds the desk an op at a time and keeps its place. `apply_job` answers what each op touched
       (`Told`): a history job's lines, owed their rooms' summaries,
       and a push job's devices, told to the gateway as added, since a
       claim's moved rows must be subscribed again and the job's kind
       does not reach the writer's thread. A start's replay tells
       nobody, nothing being served yet, and an op that committed just
       before a crash is not told after it: a line's count is read
       afresh by the next batch it is owed, and a device so taken stays
       in a uniqush sidecar's copy, which no push names. The owed tick
       queues a pending job no queue holds (`Outbox::requeue`),
       queued under the install lock exclusive and only while every commit that took
       a place is installed, so no job goes ahead of its install; a job
       written outside the sequence below one a store has applied would
       be skipped by the marker, so only a path with no commit through
       the sequence beside it may write one. The import's jobs never
       reach it: the start's replay applies them before the writers run,
       and that replay is the only one, a writer being made only after
       it. `Accounts` commits through the writers' outbox once the
       server gives it (`install_through`, before any commit), and
       through one of queues that take no job until then or where none
       runs.
     - **Part 3** (built): the delete as one commit with its jobs,
       holding its login and key from a re-create or a link (refused
       busy) while a purge job naming them is undone, until slice 6
       lifted that hold (§4.4), and §9's commit deadline. Where the build says more: `Accounts` writes the account's
       delete, the inbox's purge of the mailbox and of its bare login
       (`accounts::purged_with`), and the four purge jobs; the core adds the
       relationships' purge, a rotation's moved key among it, read with
       its audience under `friend_writes`, `flushing` and `pm_reacting`
       before the commit, and in the install, before the jobs are
       queued, tells the audience and ends the account's sessions, as the
       files' delete ends them before it purges; the desk's
       `forget_waiting_reactions` is posted after the locks go, not
       waited on. The hold was a set of names in `Accounts`, read from the
       core's undone purge jobs at open, added to by each delete, and read
       again from the store before anything was refused, so it lifted with
       the last `JobDone`; an identity's new account passed a held login
       over, as the files pass a tombstone's. The deadline is the
       accounts' own connection to the core file
       (`SqliteStore::open_for_commits`, three seconds); since the
       writers read the jobs on the shared connection, which can show
       a commit before it has its place, the owed tick's requeue notes
       the places taken before and after its read, which it makes
       holding no lock a commit or an install waits on, and once more
       under the install lock, and queues nothing when they moved, or it
       would queue that commit's jobs ahead of its install, or an older
       job behind them for the marker to skip. The mail purge's hold is measured once
       hxd-load reaches the store, at 5c.
   - **5b**, in three parts, each built and tested on its own. What
     §12's op list names beyond these (`export`, `import`, `get_toml`,
     `put_toml`, `store.jobs`) comes with slice 8, but `account.import`,
     which the Node harness and the Docker entrypoint need, with 5c.
     The CLI reads and writes the files until a start has imported them,
     and the store after, so a server still on the files keeps the
     commands it has until 5c switches it.
     - **5b-1** (built): the readers of §12's table moved to the store,
       through one function (`hxd::accounts::readers`) answering the
       files or a read-only `Accounts` over the core file: `hxd role
       list` and `show`, `hxd room`'s gate check, the moderation
       commands' `Core`, `hxd friends retire` and `hxd inbox purge`'s
       mailbox. The registrar asks the server's accounts at each
       registration, on either backend, in place of the snapshot of the
       accounts directory, so SIGHUP no longer needs to reread them.
       `hxd inbox purge` and `hxd friends retire` read the accounts
       directory without the roles file, as before. The commands that
       write the files (`hxd account` but `list` and `show`, `hxd role`'s
       but theirs) are refused once the accounts are in the core file,
       before writing anything, until 5b-2 gives them the socket; on a
       server still on the files they write the files as before.
     - **5b-2** (built): the admin socket (`hxd::admin`) and its
       handler, and `hxd account` and `hxd role`'s writes over it, or
       direct to the store with no server running, in place of 5b-1's
       refusal; both run `admin::run` through `Core`'s acts as the
       operator (`Core::operator_account_write` and the rest, held to
       no actor's rule). Where the build says more: a request carries
       the command's arguments and its answer is the text printed; the
       command waits ten seconds for a server holding the lock to answer
       or let go; direct mode checks the schema read-only first, and
       leaves a delete's jobs pending for the next start's replay. The
       server's `listen` is called by a server built on the store, which
       `hxd` is from 5c, so the binary wires it then, handing it the lock
       the socket's handle releases last. `access key=on|off` on the store changes
       only the account's own keys it names, each written as the
       account's own, so an off is withheld whatever a role, another key
       of the edit or a derivation would give: every other own key stays
       as stored, whatever its roles grant, and nothing is recomputed
       against them, so history the account does not name goes on
       following read-chat. Unlike the files, an off of a bit nothing
       gives is written too. `add --like` copies the
       template's access as it resolves, not its own keys; a bot's
       `messaging` is refused, as a bot's is derived away.
     - **5b-3** (built): `hxd account link <login> <fingerprint>` and
       `hxd account unlink <login>`, the ops `account.link` and
       `.unlink` over the socket and directly, made as a client's link
       and unlink are: through `Core::account_link` and
       `account_unlink`, the mail following the key. Where the build says
       more: the operator's link is held to the account's rules as a
       client's is (a password, no other key, not the guest), but for
       `allow_self_link`, which marks the accounts the operator links,
       and an unlink that would leave a password-less account with no
       way in is refused, the operator setting a password first; an
       unlink is made only while the account still links the key under
       the hold; a key a pending delete holds is refused, as for any
       link; and on the files both commands are refused, the identity's
       client or the account file linking there as before. A link made
       directly, with no server, moves the mail and relationships; the
       news subscriptions and push devices, in stores of their own,
       follow at the account's next login, as after a claim that failed.
   - **5c**, the switch: `build_ctx` on the store, behind a Cargo
     feature (`hxd/store-accounts`, as `coalesce-default` is) until the
     last part, which removes it, so CI runs the workspace, the Node
     e2e suite and the image on the store before production does. Each
     part before the last is reachable from the feature's build alone
     and reverts alone.
     - **Part 1** (done): the rewind of §6.2. A commit with a
       `Password`, `ClearHopeSecrets` or `DeleteAccount` part that
       succeeds owes the file's one checkpointer a rewind, a flag every
       store on the file shares (`open_beside` takes its neighbor's), so
       the accounts' commit connection asks it without a checkpointer of
       its own; it is tried at the next pass however small the log, kept
       owed while a reader holds the log, and cleared only by a rewind
       that goes through. A log found non-empty at open, which a reader
       may have kept from the last run's rewind, is owed one too.
     - **Part 2** (built): a stale view after a panicked install ends
       the server for its supervisor to restart, which rebuilds the view
       from `load`, in place of §5.3's rebuilding task. §5.3 and §13 are
       rewritten with it.
     - **Part 3** (built): `[store] guest`; the import's hashing on
       the verify bound's threads (§11.1, step 3); and direct mode on
       a core the command makes, which starts it as a server's first
       start would, places and bootstraps it, then makes its change,
       but never imports: a source found by the start itself is
       answered as due. Before it makes anything, read-only, it refuses
       what a first start would (no `[store] path`, accounts imported
       into another core) ahead of a source to import, since starting
       the server would not mend those, then a source (exit 75), then
       files a new install would not find; a core it did not make that
       no start has latched is answered as due too, and a core being
       made under another's lock is waited for. The commands reach
       direct mode on an unlatched core only from part 8, which routes
       them there.
     - **Part 4** (built): `hxd account import <login>.toml
       [--if-absent]`, the op `account.import` over the socket and
       directly (`--replace` waits for slice 8), plaintext or no
       password, the file held to §11.2's rules against the store's
       roles, its password hashed before `account_writes` is taken,
       and the account, its password and its link one transaction
       under the holds a link takes. An existing
       login is refused, or with `--if-absent` left as it is; a login
       or key a delete still holds is refused busy; a refusal is whole
       and names no password. A new account has no sessions to tell.
       On the files the command is refused, as `link` is. With §11.2's
       and §13's rows on a login a delete still holds reconciled with
       5a-2 part 3's hold, which stays until slice 6.
     - **Part 5** (built, on part 4): `[store] path` in every test
       config, hxd-load's and the Node harness's; the feature, which
       selects `build_ctx`'s backend and has `main` start
       `admin::listen` with the lock `store::hold` took, the socket gone
       before the lock on SIGTERM and on the stale view's exit alike;
       and a CI job running the workspace with it. The suites that wrote
       account files into a server they had started put them with
       `hxd::put_account`, which on the store imports into that server,
       or puts the file over an existing account, and read them back
       with `hxd::account_at`; an assertion of a file's own text holds
       on the files alone. Ignored on the store, each saying why: the
       tests of SIGHUP's account reload, and of a core file found with
       none named, which part 8 rewrites.
     - **Part 6** (built): with `HXD_E2E_STORE=1`, the Node suite on a
       binary built with the feature, the harness's `server.account()`
       through `hxd account import` over the socket (without
       `--if-absent`, so a case that made one account twice would be
       refused aloud); the cases that read account files or reloaded
       them on SIGHUP read and write through `hxd account access` and
       `show`, on both backends (`show` now names an account's
       pronouns); an accounts directory there before the first start,
       imported and set aside on the store, and an account the command
       line makes beside a running server; and the e2e CI job's
       matrix run on the store too, coalescing on and off.
     - **Part 7** (built): hxd-load against a release build with
       `metrics`, on the files and with the feature, back to back
       (`baseline/store.sh`): `[login_storm] unknown_rate`, a spray of
       logins to no account beside a storm, and the `purge` scenario,
       an account with a large mailbox deleted while others send. On
       the build host, a 12-core, 24-thread desktop CPU shared with
       other work (load 6 to 7 at the start, 1.5 at the end), server
       and harness pinned to halves of the cores by `run.sh`, each run
       three times; the spread is the range of the three.

       | Run | Files | Store |
       |---|---|---|
       | Storm, 200 accounts, 100 a second rising by 50 every 5 s: knee | none past 650 a second (p99 under 11 ms) | 200 a second |
       | Storm at 100 to 150 a second: login p99 | 3.7 to 5 ms | 20 to 26 ms |
       | Storm, logins given up (busy past 14.5 s) | 0 | 9,543 to 9,928 of 19,346 to 19,480 |
       | Storm with 200 unknown logins a second: knee | p99 under 13 ms throughout | the first step, 100 a second |
       | That spray answered as a failed login | all 12,000, p99 2.6 to 2.8 ms | 4,688 to 4,703 of 12,000, p50 786 to 790 ms; the rest gave up busy |
       | The storm's logins beside it: p50 | 2.1 to 4.1 ms | 1,442 to 1,468 ms |
       | Purge, delete of 1,000 / 10,000 / 25,000 / 50,000 messages | 4 to 5 / 30 to 36 / 73 to 78 / 173 to 180 ms | 5 to 7 / 31 to 32 / 73 to 80 / 163 to 179 ms |
       | Purge, a send due during the 50,000's delete: max | 170 to 176 ms | 164 to 180 ms |

       What they mean. The store's logins are bound by argon2: six
       verifies at once take about 200 a second, as §6.1's benchmark
       found, and past it a storm is refused busy and gives up; the
       files compare plaintext and never come near. That is the price
       of hashed passwords, and `logins_in_flight` keeps it a refusal,
       never a queue (the server's memory stayed under 900 MB). A spray
       of unknown logins spends a dummy verify each, by design, so the
       two share the one bound: 200 unknown logins a second are already
       what it takes, and a storm beside them is past its knee from its
       first step. An earlier run counted a spray's busy refusals,
       answered before any password is checked, as its answers, and so
       found its refusals fast (p99 180 to 216 ms) and the knee at 150
       a second; retried as a client retries them, the knee does not
       stand. Its refusals wait behind real logins, as
       indistinguishable timing wants.

       Those runs lifted the failed-login and connection limits. With
       them as they ship, and 127.0.0.1, where the storm's people come
       from, exempt while the spray's addresses are not, a steady storm
       of 50 password logins a second beside 200 unknown logins a second
       from each count of addresses (`unknown_sources`, the loopback
       network's), three runs of each, the build host's load 4 to 7:

       | Spray from | Spray reaching a verify (of 12,000) | Real logins, files: p50 / p99 | Real logins, store: p50 / p99 |
       |---|---|---|---|
       | 1 address | 34 | 2.8 to 3 / 3.7 to 5.2 ms | 15 to 16.5 / 17.7 to 21.6 ms |
       | 8 | 272 | 2.8 to 3.2 / 3.6 to 6.1 ms | 15.4 to 16.1 / 22.8 to 23.6 ms |
       | 256 | files 8,672; store 6,726 to 6,945 | 3 to 3.2 / 3.7 to 5.2 ms | 134 to 150 ms / 0.8 to 1.3 s |
       | 4,096 | files 12,000; store 8,935 to 9,273 | 3 to 3.1 / 3.7 to 4.2 ms | 225 to 301 ms / 11.4 s, 12 to 24 given up |

       Every spray login that reached no verify was answered 429 at the
       ng port's upgrade, by its per-address connection limit; each
       address got about 34 failed logins a minute through. So from a
       handful of addresses the limits leave the store as untouched as
       the files, whose plaintext compare no spray reaches at all; from
       a few hundred addresses, about what it takes for 34 a minute
       each to fill the verifies a storm leaves, real logins wait a
       second, and from thousands, eleven, some giving up. The exposure
       the switch adds is real, but it takes an attacker with hundreds
       of addresses sending as fast as the limits let each one, which
       modest traffic does not bring; what to do about it is decided
       from these numbers. The purge's hold is
       linear and the same on both backends, so the switch adds no
       stall; at the default `max_queued` of 200, with read mail kept
       besides, a mailbox holds thousands at most, a hold of tens of
       milliseconds, under the 100 ms threshold judged by: a send held
       longer than that is one a person notices, and 25,000 messages
       is where the purge reaches it. `resolve` (§6.2), run on its own
       three times: 0.18 to 0.2 microseconds an account with SHA-1,
       0.45 to 0.47 with MD5, so 45 ms an attempt at 100,000 accounts,
       as 4b found; still on the connection's task, which part 8 or
       later moves to the blocking pool if a server holds that many.
       One number looks wrong and is not this part's: filling a
       mailbox grows faster than its size, 6.5 s for 10,000 messages,
       35 s for 25,000 and 140 s for 50,000, on both backends, as if
       each stored message cost a count of the mailbox.
     - **Part 8** (built), the flip: the feature gone, every build on
       the store, `[store] path` refused absent before any file is made;
       SIGHUP's account and role reload gone; `hxd account` and `hxd
       role`'s writes always through `admin::request`, so one before
       the import is refused as due (§11.1, exit 75) and never writes
       the files; the Docker entrypoint and smoke test of §12, the
       entrypoint naming `[hope] secret_key` in the volume, writing
       `[store] guest = false` for `HXD_GUEST=off` and importing the
       admin from a file a trap removes, an import due left to the
       server's start and the admin made at the next; the docs of §19
       that change; and the Upgrading note. Where the build says more:
       a full verifier answers a login `AuthError::Busy`, refused as
       busy on both wires as `logins_in_flight` is, and at the identity
       endpoints' password checks as 429, where it was a server error;
       a command makes no core unless `--init` asks (`admin::init`), so
       one run where the config's relative paths name another directory
       is refused, naming the path, rather than making a store the
       server never reads; and `account.set` (`name`, `pronouns`, one at
       a time) and `role.set` (`title`, `color`, `position`) give the
       operator what the account and roles files were edited by hand
       for. Of part 5's ignored tests, the SIGHUP reloads
       are gone with it, the core file found with none named is now
       the start's refusal, and one whose premise was a core the
       sections moved is gone; the tails skipped on the store are gone
       but one, an `hxd role` and `hxd account` edit reaching a role's
       holder, now over the admin socket.

     Decided by Misha for 5c: the feature before the flip; a rollback
     is documented in the Upgrading note (stop the server, move
     `accounts.imported` back to the accounts directory and the roles
     file's `.imported` back to the roles file, start the older build;
     whatever the store changed since is lost), export
     staying slice 8's; a start refused for `[store] path` printing the
     line to add is enough for an existing deployment; the entrypoint
     names the HOPE key's path; a stale view exits the server (part 2);
     `hxd hope clear` stays a command for a stopped server; the purge's
     chunking is decided after part 7; and the suites that build
     `FileAuth` by hand move to the store in slice 8.
6. **Transactions for the account acts.** Link, unlink, create-linked
   and the login's claim as single core commits with their jobs (the
   delete's is 5a-2's, and its hold goes here), the live writes and
   mailbox-keyed reads of the separate stores moving onto their
   writers and resolving mailboxes from the view
   at write time and the import's one claim per linked account; tombstones, `finish_deletes`, `assoc`,
   `FileAuth`'s writing and the settle-after-link go; the attach check replaces the epoch
   (and #511's parts of it); `holds_its_key` and `still_account` read the
   view. The account sequence harness of §16 lands here, and with it
   invariant 13 checked against real acts; the outbox's harness is
   2b's.
7. **Successors.** Anchors and rotations in the store; the move as one
   core commit with its jobs; the file's record phase goes.
8. **Cleanup.** `FileAuth` deleted, and the suites that build it by
   hand moved onto the store; `export`, `edit` and the round trip;
   `hxd store jobs` and `forget-imported`; docs (§19), CHANGELOG with the
   Upgrading note.
9. **Later, optional.** `hxd store split`, moving an existing server's
   chat or news out of the core file.

## 18. Phase 2: rooms and invites

Outline only.

- **Rooms.** `RoomStore` (today `RoomFile` in a TOML file edited with
  `toml_edit` and `hxd room` beside a running server, applied on SIGHUP)
  becomes tables in the store: `room`, its gates (which may name roles,
  so `DeleteRole`'s "no gate names it" becomes a check in the store's
  transaction and
  `RoleInUse` a constraint answer), topics. `put_topic`'s separate write
  stays a part of its own. `hxd room` goes through the socket. Import and
  export as §11, the rooms file renamed `.imported`. The room-id
  assignment that only the running server could do (`docs/chat-rooms.md`
  §4) is done in the transaction.
- **Invites.** The registrar's invites file moves into the registrar's
  own database, not the server's store (M1): a table of codes with their
  state, `hxd registrar invites` writing it, import of the file at the
  registrar's first start with the same rename rule.

## 19. Docs and release

Docs this changes, rewritten in the slice that changes the behavior:
`operating.md` (files table, `[store]`, `[hope] secret_key`, the CLI,
SIGHUP, upgrade), `account-admin.md`, `roles.md` (§2.3 the file, §6
editing), `docker.md` (volume contents, the entrypoint's admin account),
`hotline-ng-identity.md` (the successors key), `identity-records.md`
(anchors), `private-messages.md` §4 (a delete's purge), `hope.md` (what
is stored), `system-account.md`, `access-bits.md` (the account file's
`[access]` as the import format), AGENTS.md (the crate rows for
`hxd-auth-file` and `hxd-store-sqlite`, the lock order, the delete's
owed work), README and ROADMAP.

A minor release. The Upgrading note: the first start imports and renames;
back up first; a long import on a large accounts directory; the store is
now required; an older build cannot read the upgraded state (export
first); HOPE's key file and where to keep it.

## 20. Open questions, and flags on the decisions

Flags on decisions made before this design:

- **M2, revised to the outbox split.** The first draft's "one file,
  one transaction for everything" is replaced by Misha's outbox
  principle. Two places where I depart from the brief's candidate list,
  for her to confirm: the inbox stays core (its queries join the
  relationships' tables, and requests and instant messages are written
  with relationship rows), and the bans stay core (a lagging ban move is
  a ban evasion window). The outbox's mechanism is the spike's B (one
  writer per store, jobs enqueued at install in commit order), which
  Misha approved; it needs no hold, so the earlier refinement of rule 3
  is gone with the holds.
- **Reads through the queue** are this design's addition to the spike,
  which modeled writes only: a mailbox-keyed read waits for the writes
  queued before it, so a re-created login never reads, or is pushed
  through, the old account's rows (§4.4). Its cost is the same hand-off
  as a write's, paid only on keyed reads; the slice measures it.
- **M2 and existing servers' files.** A server whose chat and news share
  the inbox file today keeps them there: nothing moves at an upgrade, so
  their writes still share that file's SQLite write lock (though no
  longer any account lock). New installs get separate files; an existing
  one moves with `hxd store split`, later (question 11).
- **D16, `[store] path` required.** The upgrade's first start imports and
  then refuses until the config names the core file, printing the line:
  one deliberate step for an operator, in the Upgrading note.
- **M6, refusing to start on a malformed file.** Today one bad file costs
  one account. Refusing is safer for data, harsher on an upgrade (open
  question 5).
- **D7 drops dangling role names** where M3 says the model is unchanged;
  the alternative is no foreign key and a dangling name kept.
- **The mail purge's hold.** A delete purges mail inside the commit
  that holds `friend_writes` (§9); measured at 5c part 7: linear, about
  3.5 ms a thousand messages, the same as the files', and not chunked.
- **Existing gap, out of scope.** An article's authorship is keyed by
  login for an account with no link, and a delete leaves it, so a later
  account of that login reads as the author; out of scope (question 13).
- **M6 and plaintext at rest.** "Never delete" keeps every password in
  `accounts.imported` until the operator forgets it (§14.10).
- **M5 and the old server.** The direct-mode CLI's "no lock means no
  server" is true only of servers of this build; D10 keeps the CLI from
  doing anything an older server would be hurt by.

Answered by Misha:

1. The default store file name when no old path is set: `hxd-ng.db`.
2. Rehash at a successful plain login when argon2's parameters were
   raised: yes, a write on the login path through the one writer.
3. Capture a HOPE secret at a successful plain login when HOPE is on and
   the account has none: yes, which heals a password set while HOPE was
   off and the accounts after `hxd hope clear`.
4. `[identity] successors = ""`: no non-durable mode; the key is an
   import source only and anchors are always kept in the store.
5. Import strictness: refuse a malformed file, naming it, as designed.
6. The view holds every account resolved.
7. Downgrade: no plaintext export ever; a downgrade means passwords are
   set again.
8. `hxd ban`, `hxd inbox purge` and `hxd room` move to the socket later,
   in phase 2.
9. `[store] admin_socket = ""` is allowed; with it, the CLI writes the
   store only when no server runs.
10. `[store] guest = false` is the key replacing "an empty accounts
    directory means no guest".
11. `hxd store split`: later, not in this work.
12. Compact the job log: yes, `hxd store jobs --compact` with the
    compacted floor (§4.4).
13. Authorship of a deleted login's articles: out of scope.
14. HOPE secrets: never deleted automatically; `hxd hope clear` (§6.2).
15. A rotation the kept records contradict (§11.2): refuse the import,
    naming it, for the operator to fix the successors file, so that who
    can log in stays the same with no exception.
