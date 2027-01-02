# Changelog

What changed in each release of the `hxd` server, for the people who
run one. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the version follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
as AGENTS.md's "Releasing" describes it.

## [Unreleased]

### Upgrading

- With the server stopped, back up every store file (the core file
  `[store] path`, and any separate `[history]`, `[news]`, `[avatars]` or
  `[push]` db), each with its `-wal`, the accounts directory and the
  roles file before the first start of this release: it migrates every
  store file to a schema an older build refuses, so that copy is the
  only way back.

- The accounts and roles are now kept in the core file, and every
  server must name it: a config without `[store] path` refuses to start
  and prints the line to add. The first start imports every account
  file in `[paths] accounts` and the roles file, each password hashed
  (Argon2id) and, while HOPE is on with `[server] classic`, sealed under
  `[hope] secret_key`, then renames the directory `accounts.imported` and the roles file
  `<file>.imported`; nothing reads them again. An import that cannot
  finish refuses the start and names the file, leaving the accounts and
  their source files as they were; the start has already migrated the
  core file and placed the store files, so going back still needs the
  backup. A
  `guest.toml` that links an identity (`[identity] fingerprint`) blocks
  the import until that line is removed, since the guest is shared. To
  roll back: stop the server, delete each store file's current `-wal`
  and `-shm`, put back the store files from the backup above, move `accounts.imported` back to the accounts directory's name
  and the roles file's `.imported` back to its own, and start the older
  build. Everything written since the upgrade is lost: chat, mail,
  bans, reports and news in the core file as well as every account
  change.

- Docker: reload with `docker exec hxd-ng sh -c 'kill -HUP 1'`, not
  `docker kill -s HUP`, as the docs said: after that one Docker does not
  restart the container if it crashes or the host reboots. Correct a
  certbot hook copied from there; a container already reloaded that way
  is mended by `docker restart hxd-ng`.

- Identity successor commitments and key rotations are now kept in the
  core file. The first start imports the file `[identity] successors`
  names and renames it `<file>.imported`; the setting stays as where to
  find it, and `""` still turns both off. A line in it that is not valid
  text refuses the start and is named, the accounts not imported either: correct or
  delete it and start again. To roll back, as above, move it back to its
  own name too, and restore the core file from the backup before
  upgrading again: a core file that has imported it once reads it no
  more. Until the import, the commands that write accounts exit
  75, as above.

- A key rotation now moves whole or not at all: the account's link, mail,
  blocks and bans in one commit, and news, avatar and reactions right
  after. One onto a key another account links moves nothing but the
  bans, which refuse that key at once, until that account is unlinked, where its mail and blocks used to go to the other
  account; one an earlier release left that way is picked up again. New:
  `hxd identity rotations` lists the rotations that have not moved and
  what each waits for. A rotation past the 16,384 the file could hold is
  now saved, where the next restart forgot it.

- SIGHUP no longer reloads accounts or roles, and an account or roles
  file edited by hand is not read: the files are read only by the
  first start's import, and every change after it goes through `hxd
  account` and `hxd role`. `hxd account` and `hxd role` write
  the store, over the running server's admin socket (`[store]
  admin_socket`, by default `sock` in a directory `<core file>.admin`),
  which applies an edit to everyone logged in at once, or directly with
  no server running. Before the first start has imported, they refuse
  and exit 75: start the server once, then run them again. With no core
  file at all they refuse and print the path they looked at, unless
  `--init` asks them to make a new one there. New: `hxd account link
  <login> <fingerprint>`, `hxd account unlink <login>`, `hxd account
  import <login>.toml [--if-absent]`, `hxd account set <login>
  name=...|pronouns=...`, `hxd account extra <login> KEY=on|off...` (an
  account's own `[extra]` keys, such as `can_detach`) and `hxd role set <name> title=... color=...
  position=...`; `hxd account
  show` now prints an account's pronouns. Deleting an account takes its
  mail, news subscriptions, avatar and push devices with it.

- A new install's first start makes the guest account in the core file;
  `[store] guest = false` leaves it out. A password login now costs an
  Argon2id verify, a few at once: past them, as past `[server]
  logins_in_flight`, a login is refused busy on both wires (`rate_limited`
  with `retry_after` on the ng wire), and a password at `/identity/auth`
  or `/identity/link` with 429, never as a server error. Expect
  about 200 password logins a second on a desktop CPU
  (docs/load-testing.md).

- Docker: the entry point now names the HOPE key's path
  (`/var/lib/hxd-ng/hope-secret.key`, where it already was), writes
  `[store] guest = false` for `HXD_GUEST=off`, and makes the
  `HXD_ADMIN_LOGIN` account with `hxd account import --init` from a file
  it removes. On a volume from before, the server's first start imports
  its accounts, and an admin not among them is made at the start after.
  A mounted config must name `[store] path`.

- Every server now has a core file (`[store] path`): the database that
  holds the bans, the moderation trail and reports, the emoji catalog
  and, with `[inbox]`, the inbox and relationships. Absent, it is
  `[inbox] db`, else `[history] db`, else `[news] db`, the file that
  held them already, so nothing moves. A server whose config names
  none of those now creates `hxd-ng.db` in the directory holding `[paths]
  accounts`, so its bans, reports, emoji catalog and avatars outlast a
  restart where they used to live in memory. A start is refused, naming
  both files, when core data is found in a file the config no longer
  makes the core, for instance after adding `[inbox]` to a server that
  kept its bans in its `[history]` file: set `[store] path`, and `[inbox]
  db` to the same file. A server whose bans or reports were left in an
  old `[history]` or `[news]` file, while its inbox is in another, is
  refused either way until the two are made one by hand, or the old
  rows deleted. `[inbox] db` naming another file than the core
  is refused. `[history]`, `[news]` and `[push]` no longer need a `db`
  or another section's: on a new install each store whose section names
  no file goes in a file of its own beside the core
  (`hxd-ng-history.db` and so on), while a server from before keeps each
  where it was. Where each went is recorded at its first start and kept
  from then on, and a `db` naming another file is refused. The Docker
  image now writes `[store] path`; a fresh volume gets the separate
  files, an existing one keeps its one file. The `inbox` Cargo feature
  is gone: SQLite is in every build, and `--features inbox` is an error.

- A start now checks each separate store's file (`[history]`, `[news]`,
  `[avatars]`, `[push]`) against the core file before serving, and
  refuses, naming the store and its file, when the file of a store
  placed at an earlier start is missing (a store configured for the
  first time has its file made), the file is a newer hxd's,
  belongs to another core file, would issue chat line or article ids
  the core already names, has applied account jobs the core has not
  issued, or comes from another history than the core's (each start
  logs a run id in the core and stamps it on the stores). A valid
  restore is the core and its stores copied at one moment, or the core
  alone with the new `hxd store recreate <store>` for each other store
  (docs/operating.md, Backups). A running server holds a lock on
  `<core file>.lock`: a second server on the same core refuses to
  start, and `hxd store recreate` and `hxd push rekey` refuse while one
  runs. `hxd purge`, `hxd history redact`, `hxd inbox purge` and the
  other commands that open a separate store make the same checks, and
  refuse a placed store whose file is missing rather than purge
  nothing; a store no start has placed yet they pass over. Back up the
  core file and its stores with the server stopped or in one filesystem
  snapshot (docs/operating.md, Backups).

- A code written by hand into the invites file (`[registrar] invites`)
  must now be 16 characters from `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, as
  `hxd registrar invites --add` writes them, in any case and grouped by
  any dashes or spaces. Any other line is skipped, with a warning naming
  its line number, whenever the file is read: at start, at SIGHUP and by
  each `hxd registrar` command. A code of any other shape already
  imported, such as a fragment an earlier crash left there or a short
  code written by hand, now stops working: a registration carrying it
  is refused `proof_invalid`. Mint new codes with `hxd registrar
  invites --add` for anyone holding one.

- The main SQLite store migrates from schema 41 to 50 on first start,
  adding an empty `store_meta` table, where the core file records where
  each store was placed (below), an `owed_job` table, where an account's
  delete keeps what it owes the other stores, tables for accounts, roles
  and HOPE secrets, which the first start fills (above), empty tables
  for successor commitments and rotations, a `run_log` table, where each start logs the run
  id it stamps on the separate stores (below), an empty `friend_owed` table, where friendship work a failed
  store call leaves undone is kept across restarts (work whose recording
  fails too is kept in memory until it can be written, and a restart
  before then loses it), an empty
  `friend_moved` table, where each identity rotation records the key
  its friendships moved to, an empty `friend_orphaned` table, where
  each unlink records when it left an identity's rows with no account,
  and a column on stored messages and on logged chat lines for the
  identity the sending session proved (by identity login, a proved
  device or a resume of either; never a password session's account
  link), shown by no wire yet, which rows from before have none of. A
  build from before refuses the migrated file: take a backup first if
  you may roll back.

- What an identity keeps here once its account gives up the link, its
  friendships, approvals, requests, alias, ignores, holds and
  messaging profile, can now be retired: `[messaging]
  unlinked_retention_days` (`HXD_MESSAGING_UNLINKED_RETENTION_DAYS`;
  default 0, kept for good) ends each friendship of an identity no
  account has linked for that many days, telling the friend, and takes
  the rest, keeping its blocks and withdrawals. A link made again before
  then keeps everything; an identity guest, which never had an account,
  is never retired; its mail is left to `[inbox]` retention. `hxd
  friends retire --unlinked-for <days> [--dry-run]` does the same once,
  or lists what it would, whatever the setting. Unlinks before this
  release are not counted.

- Pronouns: a user sets their account's with `/pronouns <text>` to the
  system account (`/pronouns clear` takes them down), and a classic
  client's Get User Info shows them as a `pronouns:` line after `name:`,
  here and on linked servers (docs/system-account.md §3). The ng wire
  shows them as `pronouns` on the `user` object, a change as
  `user_changed`, and sets them with the `pronouns` request, listed as
  the `pronouns` capability (docs/hotline-ng.md §7.3, §7.4). They are kept
  in the account file under a new `[profile]` section, which a build
  from before this release refuses to read: roll back only after taking
  `[profile]` and `[extra] pronouns` out of the files that have them. New keys: `[server]
  pronouns` (default `true`; `false` shows none, a linked server's
  users' included, and takes none, while a user may still clear what is
  kept) and `[extra]
  pronouns` (default: a password or a linked identity, as `set_avatar`;
  no role may grant it). A value an account file holds that the server
  would not have written is not shown, and said so at startup.

- Key backup at the registrar (docs/identity-registrar.md §9):
  `[registrar] envelopes = true`, refused at startup until now, keeps
  each identity's key sealed under its holder's passphrase or recovery
  code, which the registrar cannot open, and advertises `envelopes` in
  discovery. Three routes: `PUT /registrar/envelopes` to store or
  delete one, `POST /registrar/envelopes/params` for the salt (a decoy
  for a handle with none) and `POST /registrar/envelopes/fetch`. New
  keys `envelope_max` (1024), `envelope_secret`
  (`registrar-envelope.secret`, generated on first start; back it up
  with the registrar key), and `[registrar.rate]
  envelope_fetches_per_handle` (10 an hour per handle from one address,
  then that address is locked out from an hour, doubling to a day),
  `envelope_fetches_per_handle_daily` (200 a day per handle from
  everywhere, the ceiling on guessing) and
  `envelope_fetches_per_address` (30 an hour, 240 per IPv6 /48). Counts
  are kept in the store; `hxd registrar unlock <handle>` forgets them.
  Envelope puts are held to `records_per_identity`, and one no newer
  than the last is refused. The registrar database moves to schema 2 on
  first start, adding the envelopes and the fetch counts. An identity's
  envelopes go when it is revoked or rotated. `hlid backup` and `hlid
  restore` are the user's side.

- Device epochs at the registrar (docs/identity-registrar.md §4.10,
  §6.2): `POST /registrar/records` takes a reset, signed by the identity
  key alone, revoking every device certificate of the identity below
  its `epoch`. An `epoch` may move at most 16 past the current one, a
  reset dated before the last is refused, and four may be published a
  day per identity; a reset at or below the current one, like any record
  already held, is answered as done with where the identity stands
  (`epoch`, and `hash`, the current record's) and counted as a lookup.
  A device revocation signed by a device certified below the identity's
  epoch is refused `bad_signature`. The full record list carries an
  identity's latest reset alone; its own list keeps the 256 before it.
  No schema change.

- Servers now apply resets (docs/identity-registrar.md §7.3): a device
  certificate issued below the highest `epoch` its identity's trusted
  registrars publish is refused `revoked` at `/identity/auth`,
  with that floor as `epoch` in the body, and at the classic wire's
  Prove Device, a device on file and a token's redemption; the records
  sweep ends its sessions on both wires, connected or detached, and a
  resume or a login on a socket that authenticated first is refused
  `revoked` with `epoch`. Nothing is sealed to it. With no reset every
  certificate is admitted as before. A device revocation signed by a
  device below the floor is not applied, and one applied before the
  floor rose is dropped when the identity's records are next read
  whole, so the device it named is let back in once certified at the
  floor. A floor first learned at an admission leaves such a revocation
  refusing until the next records sweep.

- Schema 38 keeps each identity's device epoch records apart from the
  lists that carried them, by fingerprint, in a new
  `identity_device_floor` table, each verified again as it is read
  (docs/identity-records.md §3). A floor seen once stands whatever the
  registrar publishes later, after a restart, and whatever card the
  identity shows, even once its registrar, or every registrar, is no
  longer trusted; a certificate below it is told `revoked` with `epoch`
  under `revocation_stale = "deny"` too, not `denied`. A floor that
  cannot be read refuses the identity `denied`; one that cannot be
  written is applied as read, and a sweep that cannot read the store
  keeps the floor installed. The main SQLite store
  migrates from schema 37 on first start, and a build from before
  refuses the migrated file: take a backup first (docs/operating.md,
  "Backups").

- `hlid devices reset` is the holder's side of device epochs. Each run
  reads every registrar's per-identity list, past any cache, and posts a
  reset one past the greater of the highest epoch any of them verifies
  and the epoch this holder keeps to every
  registrar the identity is registered at, each one its card's
  attestations name and each `--registrar`, catching up one more than 16
  behind in steps, and signing nothing after a registrar's last reset
  dated more than five minutes ahead. It is done at a registrar only
  once a signed read of its list after the post shows the record this run posted at that
  epoch, and nowhere once any list read shows a reset past it; it names every registrar where it is not, with `retry_after`
  when one is rate-limited, and a rerun resets once more. This machine's
  own certificate is renewed at the new epoch once any list shows a floor
  above it. `hlid cert` mints at the highest epoch learned, kept in
  `$HLID_HOME/holder.json` with the registrars `hlid register` registered
  at, and a registrar the identity is no longer registered at is dropped
  with `--forget URL`. `enroll`, `agent` and
  `restore` still mint at epoch 0, and `hlid register` does not yet post
  the current epoch to a registrar it registers at.
- Schema 39 records the device epoch of each push registration's
  certificate, and a reset takes the registrations its identity's
  devices made below the floor, as a device revocation takes that
  device's (docs/push-notifications.md §5.1). Registrations from before
  read as epoch 0, so the first floor this server installs for an
  identity takes them all, devices certified at or above it included:
  for a reset already published or kept here, that is the first records
  sweep after the upgrade. Such a device is sent no notifications until
  it registers again at its next login. The main SQLite store migrates
  from schema 38 on first start; a build from before refuses the
  migrated file.

- Schema 40 keeps when each portable friendship presentation was first
  taken, and friendship objects are now judged by device epoch floors
  (docs/proposals/portable-friends.md §6): an offer, an acceptance or a
  withdrawal signed below its identity's floor is refused, a withdrawal
  held here from a device since reset ends nothing, and a friendship with
  a half below the floor stands only where this server took it before
  that half's reset `time`. One presented that was not is refused `Reset`
  (schema 41, below), and the presenter's client keeps its copy.
  When a floor is installed or rises, or a reset's earliest `time`
  moves earlier, the presentations of friendships no longer held are
  dropped, and an edge they kept active is told `Removed` with no
  withdrawal, as are offers a device below the floor signed, leaving
  their requests plain. The server judges this again for every identity
  with a reset kept here when it starts, and at each records sweep for
  any it has not judged as its epochs now stand, so a reset kept for
  someone away, or just before a restart, does not wait for them to log
  in. What is held here is judged whatever the clock
  says, so a clock set back neither drops a withdrawal nor keeps one from
  ending a friendship. Presentations from before read as taken when they were
  last presented, so a friendship presented again after a reset the
  server had not yet learned of may need remaking. The main SQLite store
  migrates from schema 39 on first start; a build from before refuses
  the migrated file.

- Schema 41 keeps the friendship a presentation answered `Reset` was for
  (docs/proposals/portable-friends.md §4.3), so that it can be made
  again: ng's `friendships_present` now answers it `reset`, and the
  classic wire's Present Friendships `Reset` (20).
  An offer from the party whose half is below its floor, from a device
  enrolled since, is then an upgrade offer: answered, held to the
  request limits and shown its sender as a request is, so that nothing
  its sender is told says what the friend holds, told to the friend's
  friendships sessions alone, and made friends by its acceptance; a
  decline holds its sender as a request's does. A request
  with an offer waiting when the friend's presentation is answered
  `Reset` becomes one, and the friend's other sessions are told it is
  gone. The record lasts 30 days from the last presentation answered so,
  or while an upgrade offer waits on it, and the records sweep then
  forgets the friendship it kept. A request's offer is now kept on the
  request itself and lapses at its own `expires`, the request staying
  plain; an acceptance built from one that lapsed is refused `Stale`.
  The main SQLite store migrates from schema 40 on first start, carrying
  each offer over where its request, live and delivered, or its
  friendship stands and dropping it otherwise; a build from before
  refuses the migrated file.

- `[ng] max_detached_per_login` (default 2) is a new key: how many
  detached sessions one login may hold at one address. `[ng]
  max_detached_per_addr` is now the backstop for every login there
  together, and its default rises from 2 to 32. An IPv6 address counts
  as its /64. Behind carrier-grade NAT or a shared router, one person's
  dropped connection no longer ends someone else's detached session
  until the address holds 32. A
  config that set `max_detached_per_addr = 2` keeps the old cap, IPv6
  now counted by /64, until it is raised. The Docker image takes
  `HXD_NG_MAX_DETACHED_PER_LOGIN`.
- Schema 37 adds the server emoji catalog, and `[emoji]` is a new
  config section, off unless enabled (docs/server-emoji.md).
- The ng wire gains `news_timeline`: one stream, newest first, of the
  threads started in every news category an account follows and has
  not muted, each marked `unread` as its category's badge counts it,
  and `news_seen { timeline: true, from, up_to }` to say a run of it
  was shown (docs/news.md §10.8, §10.9). Each costs 4 of an ng
  session's request limit. A client that never asks sees no change.
- Server emoji: a catalog of images the operator curates with `hxd
  emoji` and the server rereads on SIGHUP. Where `[emoji]` is enabled,
  the classic wire offers it as capability bit 20 to a UTF-8 session,
  and the ng wire to a login that declares `emoji: true`: the `emoji`
  capability and its block, `emoji_list`, `emoji_changed`, `GET
  /emoji/{hash}` and the `emoji` refs on `chat` and `msg` and on what
  carries them (docs/server-emoji.md §8). `GET /emoji/{hash}` is held
  to `[limits] avatar_fetches_per_minute` per address, counted apart
  from the avatars'. A client that never asks for either sees no
  change. The Docker image turns the catalog on with `HXD_EMOJI`.
- Reactions on the classic wire: capability bit 19, the Reactions
  draft's, offered where `[reactions]` and `[structured_chat]` are both
  enabled, and confirmed only beside bits 1 and 17. No new key: the
  login reply carries `[reactions] max_keys` and `max_per_user`, and the
  account's `burst` and `per_second` hold classic reactions as they do
  ng's. Send Reaction (710) reacts to a lobby or room line, an instant
  message or a stored private message, Reaction Changed (711) tells the
  change in batches, Get Reactions (712) reads them back, and a line's
  reactions ride its Get Chat History (700) entry. A stored private
  message's reference reaches a client with bit 19 as `DATA_PM_ID` on
  its 104 and on the reply to the 108 that sent it. 710 costs a line's
  spam points and 712 one and one for each ten targets
  (docs/reactions.md). A client without the bit sees no change.
- Replies on the classic wire: capability bit 18, the Replies draft's,
  offered wherever `[structured_chat]` is enabled and confirmed only
  beside bits 1 and 17, with no key of its own. A line of the lobby, a
  room or a private chat, an instant message and a private message may
  say which one it answers, by its line id, its guid or its stored
  message's reference, heard on both wires; Get Chat History (700) takes
  line ids to fetch a page's quoted lines in one request, under the
  history rate (docs/replies.md). A client without the bit sees no
  change. **A server that has kept a reply to a lobby notice cannot be
  downgraded cleanly**: an older one answers every 700 and ng `history`
  page holding such a line "Server error.". A 700 refused for a
  session with the bit carries the Structured Chat family's
  `DATA_CHAT_REASON` beside its text, so a client tells a rate refusal
  (6) from a refused permission (2), a channel it does not serve (1), a
  malformed id (12) or too many (13) without reading the text.
- Persons: `[server] coalesce = true`, off by default, shows the
  sessions of one person as one user on both wires: an account linked
  to an identity, for its sessions that logged in as that identity or
  with the account's password, and an account whose file says `[extra]
  personal = true`, for its password sessions. The person joins once,
  leaves with its last device, is one member of each room and private
  chat, is in voice on one device at a time, is kicked and banned whole,
  and crosses a link as one user. An ng client that declares `persons`
  sees its own devices and may end one, and a moderator's sees every
  person's devices, with each one's login and address, and may kick one
  alone; sealed messages reach each device of a person with a box of its
  own, up to `[limits] connections_per_account` of its newest devices
  and never more than 11, which is also the limit where it is 0
  (docs/operating.md, Persons; docs/hotline-ng.md §7.6). A client
  that does not declare it sees one user per person. The Docker image
  turns it on with `HXD_COALESCE`. `kick` with
  `device` from a client that did not declare `persons` is refused
  `bad_request` rather than kicking the whole person.
- An ng session kicked, banned, refused by a revocation or ended by
  another of its person's devices answers its `resume` with `kicked`,
  `banned` (with the ban's reason and end), `revoked` (as a login with
  the key is) or `ended` rather than `session_expired`, whether it was
  attached or detached, so a client that missed the event stops
  instead of logging in again and undoing it, coalescing on or off
  (docs/hotline-ng.md §6.2). A session ended by a freeze at its
  registrar or a rotation of its identity is still `session_expired`,
  and its next `/identity/auth` is refused `denied` or `rotated`, as
  the records say, rather than `revoked`.
  A client that knows none of the codes takes it as any other refused
  resume.
- Metrics: `hxd_roster_rows` counts the rows the user list shows,
  beside `hxd_sessions` (docs/metrics.md).
- `hxd-load accounts --linked` links each account it writes to an
  identity of its own (docs/load-testing.md).
- The registrar's handle lookup carries `successor`, the commitment it
  holds for the holder, read from its store, so a client can learn it
  after a restart has emptied the card cache. A rotation record's
  `next`, signed by both keys, is recorded as the successor's commitment
  when the successor holds none at the registrar. A rotation is refused
  when its successor is frozen, has a rotation of its own pending, or
  already holds a commitment other than its `next` (or holds one and the
  rotation names none), at posting and again when a held rotation is
  published. No commitment is recorded for a frozen, revoked or rotated
  identity, and while a rotation waits, none for the identity it hands
  over and none but its `next` for the successor. A second rotation
  posted while one waits answers the new code `rotation_pending` (409)
  with `pending_until`, where it was `bad_request` before. The old key's
  identity revocation still cancels a pending rotation: once an identity
  has committed to its successor at the registrar, a stolen identity key
  can destroy it there but not take it. `hxd registrar publish
  <fingerprint> --to <successor>` publishes a pending rotation to that
  successor at once, for a holder the operator has confirmed
  (docs/identity-registrar.md §4.6, §5.4, §6.3, §8.2). `GET
  /identity/card/<fp>` is held per address to `[limits]
  avatar_fetches_per_minute`, counted apart from the avatars and the
  emoji. On a server with a registrar, `GET /identity/card/<fp>` answers
  404 for a cached card the registrar would now refuse, and 503, as `PUT
  /identity/card` does, when the registrar's store cannot check a card;
  `hlid restore` takes only a 404 as no card and otherwise stops.
- The registrar keeps, in its store, the newest card put or shown at
  sign-in that carries the successor commitment it holds for an
  identity, and `GET /identity/card/<fp>` serves it when it is newer
  than the cached card or the cache has none, as after a restart. A
  restore (`hlid restore`) then takes that card, signed by the
  identity and carrying the commitment; before, after a restart it made
  a card without it, which the registrar refused. A kept card is
  checked as a cached one is, and not served when the registrar would
  refuse it. A card dated past the registrar's clock skew is not kept.
  For an identity the registrar has revoked or rotated away, `GET
  /identity/card/<fp>` serves no card, cached or kept, where a cached
  one was served before, and the kept card goes. The registrar
  database moves to schema 3 on first start, adding the kept card to
  each identity's row; a build from before this release refuses to open
  it. docs/identity-registrar.md §6.3 now says a client must not sign
  the lookup's `successor` into a card without checking it against an
  object the identity signed (§6.3, §6.4).
- On every server with `[identity]`, the `ETag` of `GET
  /identity/card/<fp>` is the card's `updated` and a digest of its
  bytes, where it was `updated` alone, since two cards of one identity
  can share an `updated` (docs/hotline-ng-identity.md §7). A client
  that sends back the tag it was given is unaffected; one that built
  the tag from `updated` is sent the card again rather than 304.
- `hlid rotate` signs the successor's own commitment into the rotation
  as `next`: it makes the successor's successor key first
  (`--next-key`, by default `successor.next.key` for `--to
  successor.key`), and the successor's card it prints the command for
  commits to that key. Before, it signed no `next` and left the
  successor to register a commitment afterward, which a thief holding
  only the successor's key could have beaten at another registrar
  (docs/identity-registrar.md §4.6). A `--next-key` naming `--to`, the
  identity key or that card's file is refused, and `hlid card`, `cert`
  and `attest` refuse an `-o` that holds a key.
- A trusted registrar's rotation that this server does not take for
  its successor (one anchored here to a key other than its `next`,
  already a rotation's successor, or rotated away) is held rather than
  ignored: the old key is refused `rotated`, naming the successor, and
  its sessions end, but nothing moves, the account link included, and
  the successor gains no anchor. One shown only at `auth` is still
  ignored, and so is any rotation from an old key anchored here to
  another or into a key that rotated to it. Whoever holds the successor
  key alone can force a hold, locking the old key out here, though not
  taking anything of it. To give the account to its owner, set
  `fingerprint` in its file's `[identity]` table by hand to a key that
  is admitted: the successor, or, if the successor has rotated on, the
  end of its rotations. `[identity] successors` gains a
  `<predecessor> => <successor> held` line; a build from before this
  release drops it when it compacts the file and admits the old key
  again, until an upgraded one fetches the registrar's records again
  (docs/identity-registrar.md §7.4).

- Bot accounts: `bot = true` in an account file, made with `hxd account
  add <login> --bot` (which gives the role `bots` when the roles file
  has one) or `hxd account bot <login> on|off`. No password logs in to
  a bot account on any wire, the empty one included, and none can be
  given one: `hxd account`, the 1.5 user editor and the ng `accounts`
  requests refuse it, and a password written into one by hand is
  ignored and named at startup. Nor does a linked identity log in to
  one, and none can be linked to one, or the guest account made one. A
  session already logged in as an account that becomes a bot ends as
  soon as the server reads the change. `hxd account bot <login> off`
  takes a password as `add` does, or `--no-password`. A bot takes no part in instant
  messaging, so no friend or message request ever reaches it. The ng
  wire shows `bot: true` on its `user` and account objects. New key:
  `[server] bot_suffix` (default empty), up to 12 bytes appended to a
  bot's nick in the classic wire's user list and public chat. Nothing
  logs in as a bot yet. A build from before this release refuses an
  account file with `bot`.

- Where `[server] bot_suffix` or `[link] show_tags` is set, a classic
  client is sent no name ending in what that wire marks a bot or a
  linked server's user with, unless the server put it there: the
  suffix, or an `@` and up to 8 printable ASCII characters. It is judged
  on what the client is sent, written in its encoding, cut to the user
  list's 31 bytes or chat's 13 columns, without the characters that draw
  as nothing (which such a server leaves out of every name, joiners
  included), and taken off: `alice [bot]` and `alice@bb` read as `alice`
  in the user list, user info, chat, history, private chats and
  messages, reactions and news authors, and a name of nothing else as
  `?`. The lines the server writes about users, mhxd's kick notices
  among them, are as before. The nick itself, and what an ng client is
  shown, are as the user set them; a server with neither key set shows
  every name as before. `bot_suffix` is now printable ASCII, beginning
  with a space or a mark.

### Added

- `[store]`, with `path`, the core file, and `sync`, which takes over
  from `[inbox] sync` (docs/operating.md).

- `[hope] secret_key` (default `hope-secret.key`), the key the account
  store seals each password under for HOPE, and `hxd hope clear`,
  which deletes those secrets and replaces the key (docs/operating.md).

- Hotline-ng clients can stay logged in by a device token instead of
  keeping the password, across a restart too, and such a login costs the
  server no password hash. A token lasts 30 days from its last use and 90
  at most; changing the password, or the identity the account links,
  signs its devices out. `can_detach=off` on an account refuses it tokens
  (docs/hotline-ng.md §6.1).

- `hxd account signout <login>` ends every session of an account and
  forgets the devices it is remembered on, which `hxd account show` now
  lists, and `--all` every account's (docs/operating.md).

- `hxd_lock_wait_seconds` and `hxd_lock_hold_seconds` now report the
  lock friendships, blocks and requests are written under, as
  `lock="FriendWriting"` (docs/metrics.md).

### Changed

- TLS agrees keys by X25519MLKEM768 with every peer that can, on the
  classic TLS ports and in every connection the server and `hlid` make,
  so a session recorded now stays closed if X25519 is broken later. The
  ng port's TLS is your proxy's to set. Every build from source now
  builds aws-lc, which wants cmake on some targets, one without voice
  and `hlid` alone included (docs/operating.md).

- The registrar reserves an account's login from the moment the account
  exists, rather than from the next start or SIGHUP.

### Fixed

- `hlid` writes a card, a certificate and any other `-o` file whole: a
  crash or a full disk leaves the old file as it was, where it left a
  short or empty one. The file keeps its mode, owner and group, a symlink
  stays one, and a pipe or `/dev/stdout` is written to as before, as is
  a file whose directory takes no new one, such as one mounted into a
  container. A certificate renewed by `hlid devices reset` keeps its mode
  too, where it became readable by its owner alone.
- Two `hlid register` runs at once could lose one's attestation from the
  card. Both are kept now, with anything else that changed on the card
  while the registrar was asked.
- A password changed, or an account's identity logins turned on or off,
  while a login with the old credential was still under way let that
  login in. It is now refused.
- A blocked account with a linked identity shed the block by unlinking
  it: the block stayed with the identity alone, and the account's mail
  went through. An unlink now blocks the account's login too, for
  everyone who blocks the identity; the blocker's list shows both, and
  an unblock by login lifts the login's alone. An account that unlinked
  before this release is not blocked again. Blocks no longer count
  toward `[messaging] max_roster`.
- An account's sessions went on under its old mailbox after its link
  changed. One open since before a link got past a block of the account,
  could not be written to by name, and placed blocks that held for
  nobody; one open since before an unlink could make requests nobody
  could answer. Linking an identity to an account or giving it up now
  ends the account's open sessions, on both wires, and each logs in
  again: an ng client is closed with the new reason `relinked` and may
  log in at once. One that logged in with the identity's key is `kicked`
  by an unlink instead, since the key no longer reaches the account.
- A block or an unblock of an account that linked or unlinked an
  identity at that moment was not made, and a classic client was told it
  was. It is now made of the account as it is linked by then, never of
  another that the identity was linked to meanwhile. An unblock
  by fingerprint made as that identity's key was rotated likewise said it
  had lifted a block that stood.
- A private message sent to someone as they were being kicked was marked
  delivered and never shown. It now waits for their next login.
- A login that read its account while an administrator was deleting
  it, and joined once the delete had ended the account's sessions, got
  in and stayed, acting for the deleted account. It is now refused as a
  login that read the account before the delete is.
- A login that read its account before the account's identity rotated
  to a successor key, and joined while or after the rotation ended the
  old key's sessions, kept a session under the old key, writing where
  nothing moved it. It is now refused at login, and its acts meanwhile
  are refused. A rotation now holds account edits until it ends.
- `hxd friends retire` and `[messaging] unlinked_retention_days` told
  a request the retire took to its recipient alone; a session still on
  that had proved the retired identity kept it on its roster. It is now
  told too.
- A friend request sent under an identity its account then unlinked
  stayed on the recipient's roster, on both wires, where it could be
  neither accepted nor declined until it lapsed, and on the sender's
  sessions that had proved the identity. The unlink now drops it with
  what the identity presented, telling the sender's sessions and, where
  the request was shown, the recipient's that it is gone, as a cancel
  does; one the unlink could not drop is dropped by the owed-work tick.
- A rotation record the store could not keep when the rotation was
  accepted was lost: the rotation went on, but friends asking for it
  (834, ng `friendships_fetch`) got nothing and could not follow the
  identity to its successor. The record is now written to the
  successors file beside the rotation and kept by the rotation's
  finish, before anything moves; a finish that cannot keep it is tried
  again by the owed-work tick, at each start and at each login of the
  successor until it does. A record shown after its rotation was
  accepted, which the store could not keep, is held the same way.
- Where a crash cut the successors file short after a rotation's record
  but before the rotation itself, a later rotation of the same identity
  to another key had its own record passed over at the next start, and
  moved without it if the store had not kept it yet. Each record is now
  matched to its rotation by both keys. And `hxd registrar invites
  --add` after a crash that cut the invites file mid-line ran its first
  new code into the cut line, where it was never read; it now starts on
  a line of its own, and the file is synced. The cut-short code itself
  was imported as a code, shorter and so easier to guess: a line of the
  invites file is now read as a code only when it is a whole one.
- A wrong invite code cost the registrar's caller nothing, so codes
  could be guessed as fast as requests could be sent, and an address
  past its registrations for the hour was answered `proof_invalid` for
  a wrong code and `rate_limited` for a right one, telling the two
  apart. A refused code now counts as one of the address's
  registrations (`[registrar.rate] registrations_per_address`), and
  both registration limits are decided before the code is read, so past
  either every code is answered `rate_limited`. People sharing an
  address (a NAT, an untrusted proxy) now share its hour with anyone
  guessing from it.
- A Block User (806), or ng `block`, carrying a withdrawal of the
  caller's pair with the account it blocks whose party is neither of the
  two was answered `OK` where that account had blocked the caller and
  `BadSignature` where it had not, telling the caller of the other's
  block. It is now checked whole before that block is read, and refused
  `BadSignature` either way.
- A Remove Friend (803), or ng `friend_remove`, or a Block User,
  carrying a withdrawal of a pair from before a rotation was checked
  only where a presentation naming that pair was held, the other
  party's inactive one included, so its answer told whether the other
  had presented it. Such a withdrawal is now checked against the two's
  pairs by the rotation records kept here and the caller's own
  presentation, whatever the other has presented.
- An identity's device epoch floor raised at a login while the records
  sweep was reading the lists could be put back to the lower floor the
  sweep had read, until its next pass, and that of an identity away
  whose lists could not be read could be dropped; a certificate below
  the raised floor could resume or redeem a token meanwhile. An
  installed floor now never goes down. And where the store could not
  keep a registrar's resets and held two of its lists in turn, the
  earliest reset time of an epoch carried by only the first could be
  lost, keeping friendships taken after that reset: the first list's
  resets are now kept before it is replaced, and if they cannot be,
  the newer list is not stored until they can.
- A portable friendship presented by both parties while either one's
  friend list was full (`[messaging] max_roster`) stayed inactive after
  room opened (a block of someone else lifted, a friend removed, a
  request lapsing, an account deleted) until one of them presented it
  again. The minute's owed-work tick now makes each such pair friends
  once both lists have room, neither party blocks the other and neither
  presentation's device or identity is revoked or frozen, telling both;
  where several wait on one place, the pair held both ways longest
  generally takes it. A presentation from a revoked or frozen device or
  identity no longer makes a friendship when the other party presents
  either, even while a revoked device's presentations wait for their
  removal to be retried.
- An instant message or private message sent as its recipient's
  identity rotated, or as their account was deleted, could be stored
  under the key or login that had just been left, where nobody would
  read it. The recipient is now checked again just before the message is
  stored, and a send that loses the race is refused as one to an
  account that is not there (`no_such_user` on the ng wire, "No such
  user." on the classic one), so the sender can send it again to the
  successor; where the accounts directory cannot be read, the
  send is refused with a server error rather than stored on a guess.
- An instant message sent as its recipient blocked the sender, removed
  them as a friend or ended an approval was stored and answered as
  queued, and pushed to the recipient's devices if no session of theirs
  was attentive. The relation is now checked again in step with those
  changes, and a send that loses the race is refused as one to an
  account that is not there (`no_such_user` on the ng wire, "No such
  user." on the classic one).
- A read or delivery receipt (IM Acknowledge, ng `receipt`), a typing
  notice (IM Typing, ng `typing`) or an instant message sent live past
  its sender's daily quota, sent as its two parties stopped being
  friends (a block, a removal, an approval ending), could still reach
  the other party, so an account could hear from someone it had just
  blocked or removed; and a read kept for a sender who was away, made
  as that sender's identity rotated or account was deleted, could be
  kept under the key or login just left. The relationship, and for a
  kept read the sender's account, are now checked again in step with
  those changes: a receipt or notice that loses the race is dropped
  silently, as one between strangers is, and an instant message is
  refused as one to an account that is not there. A kept read whose
  sender the accounts directory cannot read is refused with a server
  error rather than kept on a guess.
- An instant message handed over as its two parties stopped being
  friends (a block, a removal), at its send, again at a roster read
  (Get Roster, ng `friends`), or as mail to a session that does not
  speak the friend family at its login flush or beside a private
  message sent it, and a reaction to an instant message
  (ng `react`, classic Send Reaction), whether told live or handed
  over at a roster read, could still reach the other party after it
  was told the friendship had ended, so an account could hear from
  someone it had just blocked or removed. Whether the two are friends
  is now read in step with those changes and held until the message or
  reaction is told, so it arrives before the friendship ends or not at
  all.
- Deleting an account now takes it with its mail, friendships, requests,
  blocks and holds in one commit: refused or failed, nothing changed;
  answered done, all of it is gone. Its news subscriptions, avatar, push
  devices and chat reactions go right after, tried again until they do
  where their store fails. The login can be given to a new account, and
  its identity linked or rotated, at once: what the new account does is
  kept, and it is given none of the old one's subscriptions, devices,
  avatar or reactions. A delete used to remove the account first and owe
  the purge to a later tick, which a new account given the same login
  could meet and lose its own rows to. An act by another user that found
  the account just before it went no longer writes a row naming it.

- Deleting the account you are logged in as now disconnects you once it
  is answered. That session used to stay connected, and where the login
  was given to a new account it was handed the private messages sent to
  that account.

- `hxd ban login:NAME` is refused, naming the file, while the account's
  file cannot be read: it bans the identity the account links too, which
  cannot then be known. It used to be placed on the login alone, as if
  the account linked no identity. A kick's ban and a linked server's
  network ban still place what they can name, and the server logs why,
  since their kick goes ahead either way.

- An account holding `cant_be_disconnected` stays protected from a
  moderator's redaction, image revocation, purge (a kick's included),
  news delete and reaction clear while its account file cannot be read
  (or, looked up by login, does not parse), or the accounts directory
  cannot be read: a person whose account cannot be read is now taken
  as protected, and the server logs why, where they used to be taken
  for someone with no account at all. While any
  account file cannot be read, that includes everyone known only by a
  key no readable file links, identity guests among them.

- Friendship work a failed store call leaves undone (dropping a revoked
  device's or identity's offers and presentations, an unlinked
  identity's, judging again what a drop left, settling what a claim or
  a rotation folded) is kept in the database, so a restart no longer
  forgets it, unless recording it failed too and the restart came
  before a retry could write it. It is moved with the rows a rotation
  moves, so it is no longer looked for under the key rotated away from.
  It ends only once a fresh read shows it done, or its revocation
  lifted, or its identity linked again, and every drop, owed or new,
  reads what owes it again just before it runs, so a revocation
  replaced or an identity linked since drops nothing, while one whose
  cause cannot be read is left owed. An account file the server cannot
  read now fails a lookup of an identity's account that no other file
  answers, where it used to be taken for one linking no key: while such
  a file is there, a login or a link by an identity no readable file
  links is refused, and so is a friendship act naming such a key
  (presenting, fetching, finding or removing by key, answering a
  request), while the friendship work owed for one waits. A malformed file is still skipped and logged. An
  unlink whose drops cannot be recorded is refused. A claim's or a rotation's
  settling of a block or a request left beside a friendship, in a row
  of either party's, which a failed write used to leave for good, is
  retried until done. A rotation to a key no account here links owes
  the drop of what moved to it, as an unlink does.

- Friendship work a failed store call left owed (dropping an unlinked
  identity's or a revoked device's offers and presentations, a deleted
  account's relationships) is retried once a minute on every server,
  and a `Reset` record's bytes lapse there too, 30 days after the last
  presentation answered `Reset`. Until now only a server with trusted
  registrars did either: one without kept the owed rows until a restart
  forgot the work, and every `Reset` record's bytes for good.

- An offer waiting here whose device, or whose identity, the operator
  or a registrar has revoked is no longer made a friendship while the
  drop of it is owed: a Friend Response (805) accepting it, as a request
  or as an upgrade, is refused as one whose friendship does not check, and a
  presentation answered `Reset` no longer tells it as an upgrade. Until
  now a revocation whose drop of the offer failed left it acceptable,
  and the acceptance stored a presentation by the revoked device that
  nothing owed would drop. Where the lists' keys cannot be followed in
  the store, the acceptance is answered a server error.

- The relationship store's rows that have lapsed (unanswered requests
  and their offers, upgrade offers, holds, ignores) are reclaimed once
  a minute, and request ledger entries once older than the longest
  window a limit counts them over (`request_retention`, or a day if
  that is shorter). No server reclaimed them before. The lapsed rows
  already read as gone; a request retried under its guid once its
  ledger entry is gone is taken as a new request, and raising
  `[messaging] request_retention_days` does not bring back entries
  already reclaimed.

- Metrics: the frames a server link receives are counted in
  `hxd_frames_total` by their transaction type (`type="900"` to
  `"915"`) rather than as `type="other"`.

- Portable friendships end in one store write: a removal, a withdrawal
  or a dropped presentation that fails part way changes nothing, Remove
  Friend answers a server error rather than OK over half of one, and a
  Block User whose block cannot be written ends nothing and answers a
  server error. An identity unlinked from its account ends the
  friendships its presentations held, telling both parties, as does a
  revoked device's presentation where the other party no longer takes
  part in messaging; messages queued on them wait for the friendship to
  be made again (docs/proposals/portable-friends.md §4.3, §4.4). A
  presented withdrawal now applies where a party has no account here
  that takes part, and Remove Friend by fingerprint of such a friend
  ends the friendship here as a removal by login does. A presented
  withdrawal that leaves a friendship standing tells both parties its
  entry again, and a friendship made after a reset no longer takes the
  id of one the reset ended, so messages queued before the reset stay
  held. A roster entry the server cannot read is no longer told as
  removed.
- Setting a friend's alias, unblocking, settling what an identity link
  folded together, and the drops a device epoch floor, a revoked device,
  an unlinked identity or a Remove Friend by fingerprint make now tell
  each party its entry as the write left it, rather than reading the
  store again after: a read failing there no longer leaves a session
  showing the entry as it was. Sweeps that name one pair under a renamed
  account's old and new login tell it once. An identity's rotation now
  does the same for the friendships its merge ends and for a party it
  leaves nothing with, which a read failing after the merge told
  nothing, and tells a party of both keys once.
- Portable friendships are granted only over friendships held at the
  device epoch floors (docs/proposals/portable-friends.md §6): a
  friendship made by a plain Friend Response (805), or by an Add Friend
  (802) meeting the other's request, first drops what either party
  presented that is not held, or that no record shows held, losing that
  presentation's time of taking for good, so it stays local rather than
  becoming portable over it; so does a presentation that makes a local
  friendship portable, for the other party's. A friendship made by
  request or accepted with an 805 takes the id a dropped presentation
  kept, so messages queued on it are released. An 805 or an upgrade
  offer's acceptance now takes a half below its floor that was reset
  after this server took the friendship, where it answered
  `BadSignature`. A stored friendship that no longer checks is not held,
  so judging it again drops it and ends the edge it kept active, logged
  as an error.
- A withdrawal signed by a device since reset, as a record kept here
  shows, no longer stops a later one that stands being kept: one with an
  earlier cutoff, past an account's cap of them, or meeting it in a
  rotation's merge. Such a withdrawal is dropped first instead
  (docs/proposals/portable-friends.md §4.3).
- A rotation whose successor already presented a friend keeps the
  successor's presentation as before, and now judges the friendship as
  any dropped presentation does: one left without the friendship both
  ways, or held only by what was dropped, ends, both parties told. An
  unfriend made while an identity rotates or an account links one no
  longer leaves the friend shown online to the other, and a session of a
  key rotated away sends, asks and changes nothing once it is being
  ended, so nothing it does is left under the old key.
- Judging stored portable friendships by the device epoch floors reads
  the store under the friendship lock and checks signatures outside it,
  so a sweep that installs a floor no longer holds back messaging logins
  for the length of its checks. What it judged is judged again after any
  change that can leave a friendship no longer held, so a presentation a
  Remove Friend by fingerprint left held by nothing but itself, where
  judging it failed, ends at the next sweep. An offer an identity made before
  rotating, kept under its successor, is dropped once its device is
  reset, as one under the identity's own key is.
- A client that may use any name logging in, agreeing or changing its
  info with an empty name, or one a classic client reads as empty (a
  leading NUL, or nothing but control characters), and shown with none:
  such a name at login falls back to the account's, and one sent later
  leaves the nick as it was. An account file's `name` like that is read
  as the login, and `[system] nick` like that is refused. A linked
  user with no name is shown as `unnamed`, and an update without one
  keeps the name it was shown by.
- The enrollment mailbox (docs/identity-enrollment.md §5): an answer,
  approval or denial, is handed out again to its request's secret for a
  minute after the first fetch, so an enrollee whose connection dropped
  mid-poll finds it on its next poll instead of a 410 and an approved
  enrollment lost. A request's `expires_in` is never past the end of
  the holder's session, which takes its requests with it.
- An identity's registrar records are fetched by its fingerprint from
  every trusted registrar this server holds a list from, not only from
  those its card names (docs/identity-records.md §3). A stolen device
  key shown with an older card that carries no attestation, or one
  under a registrar key no longer published, no longer reaches its
  linked account on `/identity/auth` or classic Prove Device past a
  device or identity revocation published since the last fetch: it is
  refused `revoked`, as with the current card. A held list past its
  lifetime is stale for `revocation_stale` too, so `guest` and `deny`
  now apply to any card of an identity with a list held, whichever
  registrars the card names. An identity with no list on file, as one
  an operator linked by hand, is admitted as before.
- A trusted registrar's list held damaged refuses the identity's every
  device, `denied` at `/identity/auth` and refused at classic Prove
  Device, whatever `revocation_stale` says, until the list is fetched
  whole again; a revocation or rotation in another list it holds is
  still answered as such. Under the default `cached`, such a list was
  taken as stale and the login admitted on what it could read, so after
  a restart, with the registrar out of reach, a device it had revoked
  could sign in. While the records store cannot be read, an identity
  whose card names a trusted registrar, or that one is remembered as
  having attested, is refused the same way; any other is admitted as
  before. The list is fetched again at each login, so the refusal ends
  within a minute of the registrar answering (docs/identity-records.md
  §3). A list never fetched, or past its lifetime, is
  `revocation_stale`'s as before. For a registrar gone for good, take
  it out of `trusted_registrars` and `registrar_keys`.
- An operator-keyed registrar whose discovery document could not be had
  is asked for it again after a minute rather than a day, however its
  records fetches went meanwhile, keeping the records path last
  discovered, so one serving its records at a path of its own is not
  asked at the default one for a day. Without a document it is asked
  for one once a minute while a list is due.
- Push notifications to a revoked device. A device key revoked by the
  operator's list or by a trusted registrar's records, or one whose
  identity key is revoked, or frozen under `[identity] frozen = deny`,
  kept its push registrations until its certificate expired, up to 90
  days, and was still sent notifications. Applying the revocation now
  deletes them, and unsubscribes them from uniqush under `gateway =
  "uniqush"`; a registration racing the revocation is refused `revoked`.
  A frozen identity's devices register again at their next login once
  the freeze lifts. A registrar's revocation reaches an identity with
  no session here too: the records sweep refreshes the lists of
  identities with push registrations every ten minutes, fetching each
  only once due under `revocation_max_age`, so while the registrar can
  be reached a device revoked there is sent notifications for no longer
  than `revocation_max_age`, ten minutes, a minute and the sweep's own
  time. The sweep accepts a rotation it finds for such an identity too,
  and with anchors moves its account link as at an admission.
  Registrations left from before are deleted when the operator's list
  is next loaded, or a registrar's revocation next applied.
- A rotation's successor is no longer anchored from its own card, which
  whoever holds the successor key alone could show first, committing to
  a key of their own, and then rotate the identity to it with every
  registrar refusing. A rotation's `next` is the successor's commitment
  in `[identity] successors`, and a successor card that disagrees is
  refused `bad_card`. A successor whose rotation carried no `next` has
  none: a further rotation of it is taken only from a trusted
  registrar's records, no longer from the `rotation` an `auth` carries.
  Shown at `auth`, a rotation to a key already anchored to anything but
  its `next` is ignored, and so is any rotation into a key that is
  already a rotation's successor or has itself rotated away
  (docs/identity-registrar.md §7.4); from a registrar's records, such
  a rotation is held, as the held-rotation note above says.
  The file gains a `<fingerprint> = next <commitment>` line beside the
  plain one, and at the first start an anchor an older build took from a
  successor's card is dropped from it with a warning, leaving that
  successor to a registrar's records. Rolled back, a build from before
  this release keeps the plain line and drops the `next` one, so after
  upgrading again that successor too is left to a registrar's records.
- A signed withdrawal was dropped by Remove Friend (803) naming the
  friend by fingerprint where no account linked the friend's key or its
  account no longer took part in messaging, and by Block User (806, ng
  `block` with `withdraw`) where it no longer took part: the friendship
  ended here, but the withdrawal was neither checked nor kept, so a bad
  one was answered OK and a good one was never handed on to the
  friend's other devices. Both now take it as a removal by login does,
  answering its refusal over the removal or the block, one naming
  another pair included; an 803 by fingerprint with no friendship here
  drops the caller's presentation in the withdrawal's own step.
- Block User (806) carrying a withdrawal made the block twice, telling
  the blocker twice, and a failure in the second answered an error over
  the block the first had already made. The block is now made once, with
  the requests between the two deleted, a withdrawal refused for a
  store's failure leaves nothing blocked, and an account with no inbox
  is refused it as a plain block, where it used to be blocked and told
  "no inbox".
- The offer a pending friend request carries was shown when the request
  was told but dropped from the next Get Roster once the sender's
  account stopped taking part; both now show it while the request
  stands.
- Two people who had each presented a portable friendship for the pair
  stayed un-friended where one of those friendships was signed by a
  device below a floor whose reset record had not yet been kept here:
  once the record arrived and showed it held, nothing made the edge
  active until one of them presented again, usually at their next
  login. The pass that judges friendships again when a record is kept
  now makes the edge active too, telling both, as presenting would.

## [0.3.0] - 2026-11-05

### Upgrading

- No schema migration and no config change.
- On the ng wire, the `msg` reply to a message that went as an instant
  message carries `im: true` and the message's `guid`, the one it was
  sent with or the server's own, so a client names it by guid for
  replies and reactions rather than as a stored message. A client that
  ignores unknown fields sees no other change.

### Fixed

- A private message waiting for its recipient, retried by login under
  its guid once they were back, never reaching their attached session.
- A retry by login of a private message read and pruned since answered
  as an instant message.

## [0.2.0] - 2026-11-04

### Upgrading

- The main SQLite store migrates from schema 29 to 36 on first start:
  portable friendships, a private message's reference and per-mailbox
  cursor, replies, reactions on chat lines and on stored private
  messages, and stubs of read messages. Forward-only, as before: take a
  backup first (docs/operating.md, "Backups"). The registrar's database
  is unchanged.
- A new secret, `messaging-requests.key` beside `[inbox] db`
  (`[messaging] request_secret`), is made owner-only on first start
  wherever `[messaging]` and `[inbox]` are configured, and one that
  cannot be read refuses the start. Back it up with the other keys.
  Each address's count of requests sent today starts over once.
- `[messaging] max_message_bytes` is now at most 65505, and twice
  `request_messages` messages of that size must fit a page of the
  classic wire's Get Message Requests; a config past either is refused
  at start. The defaults are well inside both.
- Get User Info shows a user's login and address only to that user and
  to a session holding `disconnect_users`; everyone else, the bootstrap
  guest included, reads `-` in their place.
- A private message to a login now reaches every attached session of
  the account but the sender's, rather than one of them.
- To an account taking part in messaging, a guest's message by login is
  now a message request, or refused where the account takes none.
- On the ng wire, a stored private message is named by `ref`, and `id`
  is now its place in the reader's own mailbox; the `msg` reply carries
  `ref` in place of `id`. An id a client kept from 0.1.0 is not a cursor,
  so a client should read `inbox` afresh; a cursor its mailbox never
  issued is refused `bad_request` by `inbox`, `msg_read` and `report`.
- Get Chat History sends a line in the session's own line endings, its
  nick cut to the user list's length.
- Account and roles files and a self-signed TLS certificate are written
  owner-only, and an account file loosened by hand is made owner-only
  again by its next edit. A key or secret readable by group or others
  is still used, with a warning naming it.
- A read message pruned inside its sender's `[inbox] retain_unread`
  window leaves a stub until the window ends; raising `retain_unread`
  can show a sender which of its messages already past the old window
  were read (docs/operating.md, `[inbox]`).
- The Docker image's `latest` tag follows main alone; a release tag
  publishes `X.Y.Z` and `X.Y`.

### Known limitations

Built since 0.1.0: instant messaging on the classic wire, and portable friendships on both wires.

- Signed and sealed messages on the classic wire (capability bit 13 is never confirmed).
- Replies on signed lines and messages.
- hx-ng reacts to public lines only: no client reacts to instant or stored private messages yet.

### Legacy Hotline wire

- Structured Chat, capability bit 17: each chat line also sent as its Chat History entry, to a client that asks (`[structured_chat]`, `HXD_STRUCTURED_CHAT`, docs/chat-history.md section 12).
- Classic FILP uploads, and their resumes, from a session that negotiated Large Files, as GtkHx sends them; a refused HTXF transfer is logged at INFO with its peer and reason.

### Hotline-ng wire

- Replies: `re` on `chat` and `msg`, naming a line, a stored private message, an instant message or a signed line, relayed as sent to sessions that declare `replies`; `history` by `ids` (docs/hotline-ng.md section 7.3).
- Reactions: an account's emoji on lobby and room lines, instant messages and stored private messages (`react`), counted on `history` and `inbox`, told live as `reactions_changed` batched per room, and read again with `reactions`, naming who reacted by nick; off by default (`[reactions]`, needs `[history]`; `HXD_REACTIONS`).
- An instant message read as mail carries `im: true` and its `guid`.

### Identity and registrar

- Device proof on the classic wire: Get Device Challenge and Prove Device, capability bit 14, for a classic client holding its own device key (`[identity] classic_hosts`, `classic_proof`; `HXD_IDENTITY_CLASSIC_HOSTS`, `HXD_IDENTITY_CLASSIC_PROOF`; docs/proposals/portable-friends.md section 3).

### Instant messaging

- fogWraith's Instant Messaging extension and the message requests draft on the classic wire, capability bits 6 and 8, for accounts taking part, sharing friends, presence, IMs and requests with ng (docs/instant-messaging.md section 7).
- Portable friendships: a friendship signed by both parties' devices, presented on another server and in place there with no new request, and ended everywhere by a signed withdrawal; on ng (`friendships`) and on the classic wire (capability bit 15), from a proved device (docs/proposals/portable-friends.md, docs/hotline-ng.md section 7.5).
- Requests from guests: the plain guests as one group, an identity guest by its fingerprint to sessions that can name it; an approved identity guest's messages wait for an absent recipient only with `[messaging] queue_identity_guests`.
- Listing message requests renews an account's opt-in, and Set Presence without a state leaves presence, and Invisible, as it was.

### Moderation and bans

- A moderator's clear of a line's reactions, recorded with its reason.
- A purge (`purge`, a kick with purge, `hxd purge`) takes the person's reactions in its window, on lines and stored private messages; `hxd inbox purge` takes and counts an account's.
- The moderation log shows an act kind it does not know as `unknown (N)` rather than failing.

### Operations

- Keys, secrets, account files and the self-signed certificate are written whole through a temporary file beside them, so a crash never leaves a partial key that refuses the next start; `hlid`'s keys too.
- `HXD_SYSTEM_ICON` for the system account's icon in the Docker image.

### Fixed

- Chat history's hourly retention failing with "database is locked" beside the inbox, and pruning nothing.
- A session left on the roster, and online to friends, after its connection task panicked; a link or dialer that panics is unregistered and dialed again.
- Status text set while Invisible reaching friends once the account's last session left.
- A released message request counted twice toward the sender's daily quota.
- A message to a session that had just logged in arriving marked queued.
- A retry of a read and pruned private message storing a second copy, which told its sender it had been read.

## [0.1.0] - 2026-10-29

The first release.

### Upgrading

- From this release on, the SQLite databases (the main store and a
  registrar's) migrate their schema forward on start and cannot be
  downgraded: an older `hxd` refuses a database a newer one has migrated,
  so going back means restoring the backup taken before the upgrade
  (docs/operating.md, "Backups").

### Known limitations

Designed but not built yet:

- Vouching (docs/identity-vouch.md).
- File attachments on chat lines and private messages (docs/attachments.md).
- Importing mhxd's and Mobius's news.
- Secure rooms, and rooms across links.
- Bans placed from the config, and the ban list on the ng wire.
- A registrar's standing and probation, and its key backup.
- The delivered/read split for private messages: delivery to a classic client still marks a message read.
- Instant messaging on the classic wire (the extension's 800-block for period clients), and portable friendships (docs/proposals/portable-friends.md).
- Legacy text encodings other than Mac Roman, such as Shift-JIS or Latin-1.
- The real-client exit test for rooms (period 1.2, 1.5 and 1.9 clients) has not been run.

### Legacy Hotline wire

- Hotline 1.2 and 1.5 clients (and 1.9 where its behavior is known) on TCP :5500: login, the agreement, user list, nick and icon changes, Get User Info, keepalive, with mhxd's observable behavior.
- Public chat, `/me`, the chat subject, private chats and their invites, private messages, broadcast.
- The access bitmap enforced on every request; the 1.5 user editor for accounts.
- Text-Encoding: UTF-8 for a client that negotiates it, Mac Roman with `?` for the rest.
- HOPE secure login with ChaCha20-Poly1305 or Blowfish transport on the plain port (`[hope]`).
- TLS on a port of its own with a TLS HTXF port beside it (`[tls]`); a CA's certificate or a self-signed one, reloaded on SIGHUP.
- Tracker registration to HTRK v1 and v3 trackers (`[tracker]`).
- The system account (`[system]`): `/help`, `/msg`, `/report`, `/block`, `/rooms`, `/join`, `/role` and the rest, for clients that only have private messages.

### Hotline-ng wire

- A JSON protocol over WebSocket on :5700 (`[ng]`), meant to sit behind a TLS-terminating proxy; spec in docs/hotline-ng.md.
- Sessions that detach when the connection drops and resume with every event replayed by seq, or a resync.
- Discovery, transport tokens, and, with `[identity]`, the TRTP tunnel (`/trtp`, `/htxf`) that carries the classic wire over the ng port.
- Trusted proxies and the client-address header they write (`[ng] trusted_proxies`).
- A weighted request limit per session, answered `rate_limited` with `retry_after`.
- The ng port's own HTTP limits: connections per address and in all, counted from accept, and rates on challenges and avatar fetches.

### Identity and registrar

- Portable identity: Ed25519 identity keys, device certificates, cards and login proofs bound to the server's host (`[identity]`).
- Accounts linked to an identity, or made for one on first login.
- Device enrollment through a mailbox and a code (`/identity/enroll`).
- Server key handover to a pre-committed successor (`hxd identity successor`, `hxd identity handover`).
- Revocation by hand (`hxd identity revoke`), and a registrar's revocations, rotations and freezes applied from the registrars the server trusts.
- Identity policy: `new_accounts = "create"` opt-in (default `guest`), `newcomer_delay`, `allow_list`, `banned_registrars`.
- An identity registrar on the ng port (`[registrar]`): handles, attestations, published records, and `hxd registrar` for freeze, revoke, recover, `invites` and `inspect`.
- `hlid`: a whole identity in one command, certificates, `enroll` and `agent`, `auth`, `register`, `revoke`, `rotate`, and `tunnel` for a classic client.
- Signed public lines, private messages and news articles on the ng wire; private messages sealed to a device (`[sealed]`).

### Accounts and limits

- Accounts as TOML files, with a guest made on first run and `hxd account` for editing; the ng `accounts` requests.
- Connection caps and rates per address and per account, mhxd's chat-flood and spam-point limits, failed-login throttling (`[limits]`), and a bound on logins in progress (`[server] logins_in_flight`).
- A client that will not drain is dropped as a slow consumer, its queues bounded per connection and by `[server] queue_budget_mb` in all.

### Chat, rooms and roles

- Chat history: server-held scrollback, fogWraith's Get Chat History on the classic wire and `history` on ng (`[history]`).
- Curated, persistent rooms from a rooms file, gated by `read` and `post` lists (`[rooms]`, `hxd room`); period clients join by `/join`.
- Rooms that require signed lines (`hxd room create --signed`), read-only to classic clients.
- Roles: named grants accounts hold, resolved to the access every wire sees (`[roles]`, `hxd role`, `/role`).
- Colored Nicknames on the classic wire, shown on ng.

### Private messages and inbox

- An offline inbox: a message to an account that is away waits and is delivered at login, on both wires (`[inbox]`).
- Message guids for safe retry, read state, blocks, retention and a per-sender daily quota.
- `hxd inbox purge` for a deleted account's mail, subscriptions and push devices.

### Instant messaging

- fogWraith's Instant Messaging extension on the ng wire, off by default (`[messaging]`, `HXD_MESSAGING`), for accounts holding `[access] messaging`: friends, presence with Invisible, IMs through the offline inbox with delivered and read receipts and typing, and discovery that shows non-friends no presence (docs/instant-messaging.md, docs/hotline-ng.md).
- Message requests: a stranger's messages held until approved, for an account that takes them, with approvals, holds and bounds per sender, address and recipient.
- Blocks read as a missing account on every request that names one.
- A classic `/msg <login>` to a friend arrives as an IM, and from a classic sender to someone who takes requests, as a request.

### News and feeds

- Threaded news with markdown bodies, references between articles, backlinks and full-text search (`[news]`, `hxd news-reindex`).
- Follows and mutes, and the notifications they earn: replies, references and posts in a followed thread (`[news.notify]`).
- Image attachments on articles, content-addressed and quota-bound.
- The 1.5 threaded-news transactions over the same tree, and 1.2 flat news as one category (`[news] flat_category`).
- Ceilings on live articles and text, and a share of them per author.
- RSS, RDF, Atom and JSON Feed polled into read-only categories (`[[news.feed]]`, limits in `[news.feeds]`, `hxd news feeds`).

### Moderation and bans

- Reports, redaction of a chat line, revocation of an image, and a purge of someone's last hour, with an audit trail (`[moderation]`).
- Reports delivered to classic moderators as messages from the system account, and to ng moderators as events.
- Durable bans on addresses, logins, identities and registrars, placed by a kick with ban or `hxd ban add`, listed and lifted with `hxd ban list` and `hxd ban lift`, applied on SIGHUP.
- Moderation from the command line, against the database: `hxd history redact`, `hxd media revoke`, `hxd purge`, `hxd reports`, `hxd moderation log`.

### Files

- The file area: browse, Get Info, download and upload, folders either way, Large File with verified resume, drop boxes, and New Folder, Delete, rename, Move and comments on a local area (`[files]`).
- The file area on the ng wire too: browse, download, previews (`files_preview`), uploads resumed across sessions (`files_upload`) and the same file management.
- A transfer queue with per-account limits (`[files] downloads_per_account`, `uploads_per_account`, `downloads`, `uploads`, `queue`).

### Media and avatars

- Images in chat (fogWraith's Inline Media): decoded and re-encoded by the server, every byte of metadata stripped, served by handle (`[media]`).
- Avatars on both wires: fogWraith's GIF Icons and the ng `avatars` capability, kept per account (`[avatars]`).

### Voice and video

- A voice SFU on one UDP port, one room shared by classic and ng clients (`[voice]`).
- Camera and screen share on the voice connection, subscribed to per stream (`[voice.video]`).

### Server linking

- fogWraith's Server Linking by key mode over TLS (`[link]`, `hxd link`): users, public chat, private messages, user info, kicks and bans across links, and relaying between them.
- The user transport and user keys drafts: how a linked user is connected, and their signed and sealed messages.

### Push

- Web Push sent by the server itself, for a private message or a news reply while the app is closed (`[push]`).
- A uniqush-push 2.11 sidecar as the second gateway (`[push] gateway = "uniqush"`).
- `hxd push rekey` to replace the VAPID key, dropping every registered device.

### Operations

- One TOML config file, every key optional; SIGHUP reloads accounts, roles, rooms, bans, revocations, the TLS certificate, link peers and the banner (docs/operating.md).
- Optional subsystems behind Cargo features, a config section for a missing one refused at start.
- `[server] classic = false` for an ng-only server.
- The server banner, held or by URL, shown on both wires (`[banner]`).
- The Docker image at `ghcr.io/mishan/hxd-ng`, configured from `HXD_*` variables, with `HXD_MODE=relay` for `hlrelay` (docs/docker.md).
- `hlrelay`: discovery, `/trtp` and `/htxf` in front of a classic server that does not speak ng (docs/relay.md).
- `GET /metrics` behind the `metrics` feature (`[metrics]`, docs/metrics.md).
- `hxd-load`: scenarios on both wires with the server's invariants checked under load (docs/load-testing.md).
- `HXD_DEBUG=proto` wire trace, in GtkHx's format.
- `tools/ng-client.mjs`, a terminal ng client, and `tools/ng-voice.html`, a one-file voice and video client.

[Unreleased]: https://github.com/mishan/hxd-ng/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/mishan/hxd-ng/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mishan/hxd-ng/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mishan/hxd-ng/releases/tag/v0.1.0
