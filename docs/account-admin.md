# Account administration

Status: built, 2026-10 — the classic wire's user editor, the ng
`accounts` family and `hxd account`. Not built: an account rename, the
1.8 batch editor (348 List Users, 349 Update User), and the per-account
`[extra]` and `[identity]` settings over either wire: the operator sets
`[extra]` with `hxd account extra`, and `[identity]`'s `login`,
`allow_self_link` and `reserve_name` stay as the import found them until
`hxd account edit` (account-store.md §17, slice 8). An account file is
read only by the first start's import; after it, every change goes
through these editors and `hxd account` and `hxd role`.

An account is kept in the core file (`hxd_core::accounts`), imported
at the first start from the accounts directory of files
(`hxd-auth-file`) an earlier server kept. This document is how it is changed without a shell on the host: from a
classic client's user editor, from an ng client, and from the command
line beside a running server. All three write through one backend
trait, `AccountAdmin`, and the two wires through one domain API,
`hxd_core::admin`, so who may change what is decided once.

## 1. Who may change whom

**Who** is the access bit each act has always needed (access-bits.md):
`read_users` to read or list, `create_users` to make, `modify_users` to
change, `delete_users` to delete.

**Whom** is narrower than mhxd, which let `modify_users` do anything to
anyone: a session may write or delete only an account that may do
nothing the session's own account may not, and may not leave one able
to. "May do" is the access bits and the server-local policy the file
grants beside them — `moderate`, `can_spam`, `set_subject`,
`attach_news`, `file_list`, `file_getinfo`, `manage_roles`,
`manage_rooms` — whether said in `[extra]`, granted by a role
(roles.md) or derived, since a new account given the kick bit moderates
by default — and holding a role a room's gate names, unless the session
holds it too or `manage_roles` (roles.md §5). Not `can_detach`, `inbox`, `set_avatar` or `pronouns`: those follow from a
password and say an account is one person, not what it may do to
anyone else, so a password-less administrator may still give an account
a password. Without that, `modify_users` is every privilege there is,
one edit of one's own account away. Both accounts are read as their
files say at that moment, by the backend with its writes held, so
neither is promoted or demoted between the check and the write; and the
session's own file must still grant the act's bit, as well as its
session.
Reading is not restricted this way. The operator, at the command line,
is held to none of it.

Setting a password is an edit like any other: an administrator who may
change an account whose only way in is a linked identity can give it a
password and log in as it, as mhxd's could.

## 2. What an edit changes

An edit names some of a login, a name, a password, the roles and
either the access bitmap or the account's own keys (roles.md §7.2);
what it leaves out stays as it was. A new account takes its login as
its name, no password, and what its roles grant.

The store writes only the keys an edit's bits change, so the account's
`[extra]` and `[identity]` survive any number of edits from any client. A
set bit with no name is kept by its number. Bit 56 (`read_chat_history`) with no key follows
`read_chat` (access-bits.md), so it is written out only where it parts
from it, and an account that never named it goes on following it. A
bit the account's roles give is written only as `false`, while it is
unset; set, it has no key and goes on following the roles (roles.md
§6.1). Own keys are written as sent instead: every access key, raw
bit and raw denial the edit leaves out goes.

`[profile]` is the user's own, and no editor on either wire touches it:
an account's pronouns are set by its user (system-account.md §3), or by
the operator, who takes them down with `hxd account set <login>
pronouns=`; `hxd account extra <login> pronouns=off` hides them
instead.

Passwords are capped at 31 characters on every path, since a classic
login cuts its password there and a longer one could never be typed on
that wire. The store keeps an Argon2id hash of each, and, while HOPE is
on, the password sealed under `[hope] secret_key` for its proofs
(hope.md §2).

## 3. A change reaches the account's sessions

Every session logged in as the account is brought up to date as the
edit lands: what it may do, the server-local policy its account
derives (`can_detach`, `inbox`, `moderate`, …), its administrator color,
and — for an account that may not choose its own name — its nick. The
roster changes first, so the domain's own checks see the new access at
once; each frontend then hears `Event::AccountChanged` and updates its
copy. A classic client is sent fresh self-info (354), as at login; an ng
client is sent `account_changed` (§5.4). Either frontend handles what it
was sent before the next request, so a request that follows a change is
judged by the account as it now is.

Account writes are taken one at a time, from the store through telling
the sessions, so two edits cannot reach the sessions in the opposite
order from the file. A login that read its account before an edit began
and joined the roster after the edit told it is caught too: each write
counts itself, a login notes the count before authenticating, and if it
moved by the time the session is on the roster the account is read
again and applied — or, if it is gone, the login is refused.

Deleting an account disconnects every session logged in as it (mhxd's
`kick_transients`, on by default there). The deleter's own, which mhxd
leaves connected, goes too, once it has its answer: whoever is given the
login next would share their mail with it. Its mail, news subscriptions
and push devices go with it (account-store.md §4.4).

`hxd account` and `hxd role` beside a running server reach it over its
admin socket, and their edits are applied the same way. SIGHUP reads no
account or role: an account file written by hand is read only by the
first start's import.

## 4. The classic wire

New User (350), Delete User (351), Open User (352) and Set User (353),
as mhxd answers them:

- Open User names its login in the clear; the others obfuscate it
  (XOR 0xff), as they do the password.
- Open User's reply carries `NAME`, the obfuscated `LOGIN`, a `PASSWORD`
  of a single NUL — never the password — and the 8-byte `ACCESS`.
- A Set User `PASSWORD` of that single NUL keeps the account's password,
  so saving what was opened changes no password. A Set User with no
  `PASSWORD` at all clears it, as mhxd's and Mobius's do: a period
  client's editor leaves the field out when its box is emptied. An empty
  name keeps the account's name.
- Set User makes an account that does not exist, as mhxd's does and
  GtkHx relies on, but only for a session that also holds
  `create_users`. New User refuses a login that is taken, where mhxd
  overwrote it.
- A period editor cannot show every bit, and sends the ones it cannot
  clear, so this wire changes only the bits up to the editor's tier
  (access-bits.md §1) and leaves the rest as the account had them: a
  key stays as written, and a bit with none goes on following its roles,
  or bit 56 `read_chat`. On a new account the bits past the tier have no
  key either.

Each refusal is a task error with readable text. The spam table prices
them as mhxd's does.

## 5. The ng wire: the `accounts` family

Offered as the `accounts` capability whenever the server administers
accounts (hotline-ng.md §4). A server that does not answers the family
with `not_available`.

### 5.1 The login block

```jsonc
"accounts": { "access": ["read_chat", "send_chat", "read_users"], "raw_bits": [] }
```

What this session's account may do, for a client deciding what to offer.
`access` lists the names of access-bits.md (the `[access]` keys); bits
with no name are listed by number in `raw_bits`. The same object is the
data of `account_changed`.

### 5.2 Requests

| `req` | `params` | `ok` | Needs |
|---|---|---|---|
| `account_list` | — | `{ "accounts": [ { "login", "name" } ] }` | `read_users` |
| `account_get` | `login` | `{ "account": {…} }` | `read_users` |
| `account_create` | `login`, `name?`, `password?`, `access?`, `raw_bits?`, `roles?`, `grant?`, `deny?`, `raw_grant?`, `raw_deny?` | `{ "account": {…} }` | `create_users` |
| `account_update` | `login`, `name?`, `password?`, `access?`, `raw_bits?`, `roles?`, `grant?`, `deny?`, `raw_grant?`, `raw_deny?` | `{ "account": {…} }` | `modify_users` |
| `account_delete` | `login` | `{}` | `delete_users` |

- A login is case-insensitive and answered lowercase.
- `access` replaces the whole bitmap: the named bits it lists, plus the
  numbers in `raw_bits`, which is empty when omitted. A client editing
  an account sends back the `raw_bits` it was shown. `raw_bits` without
  `access` is `bad_request`.
- `roles` replaces the account's roles, beside either form.
- `grant`, `deny`, `raw_grant` and `raw_deny`, in place of `access`,
  replace the account's own keys together (roles.md §7.2): one sent
  alone clears the other three.
- `password: ""` clears the password. Omitted, it is kept. An empty or
  omitted `name` keeps the account's, which for a new one is its login.
- `account_update` never makes an account.

**The account object:**

```jsonc
{ "login": "eve", "name": "Eve", "password": true,
  "access": ["read_chat", "send_chat"], "raw_bits": [41],
  "identity": "6htgz65…",    // absent unless the account links one
  "bot": true,               // absent unless the account is a bot's (§6)
  "roles": [], "grant": ["read_chat", "send_chat"],
  "deny": ["read_chat_history"], "raw_grant": [41], "raw_deny": [] }
```

`roles`, `grant`, `deny`, `raw_grant` and `raw_deny` are roles.md §7.2's:
the account's roles, and the keys its own record sets over them.

`password` says whether one is set; the password itself never leaves
the server.

### 5.3 Errors

| Code | Meaning |
|---|---|
| `access_denied` | The session lacks the bit the request needs. |
| `outranked` | The account may do, or would be left able to do, something the session's own account may not: an access bit, the `[extra]` policy of §1, or a role a gate names (roles.md §5). |
| `no_such_account` | `account_get`, `account_update`, `account_delete` of a login with no account. |
| `already_exists` | `account_create` of a login that has one. |
| `no_such_role` | `roles` naming `everyone`, or a role there is none of that the account does not already list. |
| `invalid_login` | Not a login: up to 31 letters, digits and `_ - . @`, not starting with `.` or `@`, which is reserved for roles (`roles.md` §6.4). A write to the server's own login, or to an existing account whose login begins with `@`, answers it too. `account_get` and `account_delete` answer `no_such_account` for the server's own login, and act on an existing `@` account as on any other, so it can be cleared away. |
| `bad_request` | Malformed, an access name that names no bit, a raw bit past 63, a name or password past 31 characters, `access` sent with the overrides, a bit both granted and denied, or a password for a bot. |
| `not_available` | The server does not administer accounts, whatever the session may do. |

### 5.4 The event

| `ev` | `data` | Sent when |
|---|---|---|
| `account_changed` | `{ "access", "raw_bits", "manage_rooms"?, "moderator"?, "manage_roles"? }` (§5.1) | An administrator changed the account this session is logged in as (§3). |

`manage_rooms` is present and true when the session may manage rooms,
on a server that keeps rooms (chat-rooms.md §7.1), and `moderator` when
it moderates (moderation.md §2): the login reply's `self` says the
same. `manage_roles` is present when it may create and edit roles, as
the `roles` block says (roles.md §7.1). None is a bit, so a session
that loses one is told by its absence.

The `sync` reply carries the §5.1 block too (hotline-ng.md §6.3), with
`manage_rooms` and `moderator` as here, since an `account_changed` may
have been lost in the gap it recovers from.

## 6. The command line

```sh
hxd account list
hxd account show <login>
hxd account add <login> [--name N] [--access KEY,… | --like LOGIN] \
    (--password-stdin | --password-file F | --no-password | --bot)
hxd account passwd <login> (--password-stdin | --password-file F)
hxd account bot <login> on
hxd account bot <login> off (--password-stdin | --password-file F | --no-password)
hxd account access <login> KEY=on|off…
hxd account roles <login> [+ROLE|-ROLE…]
hxd account set <login> name=N|pronouns=P
hxd account extra <login> KEY=on|off…
hxd account signout <login>|--all
hxd account rm <login>

hxd role list
hxd role show <name>
hxd role add <name> [--title T] [--color 0xRRGGBB] [--position N] [--access KEY,…]
hxd role access <name> KEY=on|off…
hxd role extra <name> KEY=on|off…
hxd role set <name> title=T|color=0xRRGGBB|position=N…
hxd role rm <name>
```

Over a running server's admin socket, which applies them at once (§3),
or directly against the core file with the server down. Until a first
start has imported an accounts directory, the writes refuse and exit
75, and `list` and `show` read the files. With no core file they refuse,
naming the path they looked at, unless `--init` asks for a new one.
`set` changes an account's `name` or `pronouns` (empty takes them away),
one of the two at a time, `extra` its own `[extra]` keys (on or off,
whatever its roles grant), and `hxd role set` a role's `title`, `color`
(empty clears it) or `position`; an unknown key refuses the whole
command. A password never
goes on the command line, where `ps` shows it to everyone on the host.
`add` takes its access from `--access`, from the account `--like` names
(the guest account is the usual template), or what `everyone` gives;
`--like` copies that account's roles and `[access]` keys. An account
with no password and no linked identity is an open door, so
`--no-password` has to be said. `--bot` makes the account a bot's
(`bot = true` in its file): no password or linked identity logs in to
it, so no editor gives it either, `bot on` refuses an account that
has one or is the guest, `bot off` asks where its password comes from
as `add` does, and `add` gives it the role `bots` when the roles file
has one. A session already logged in as an account made a bot ends as
soon as the change is made. `access` sets the account's own keys, which win over its roles either way,
and leaves history as the account has it — following `read_chat`, or set apart from
it — unless the same command names `read_chat_history`. `roles` adds or
takes the roles an account lists; with no changes it shows them, and
`show` prints the roles apart from the account's own keys, and its
pronouns.

`hxd role` edits the roles (roles.md §2.3) the same way, telling every
session what its account now resolves to. A role only grants, so `off`
takes a key out of it. `rm` refuses `everyone`, and takes the role out
of every account listing it.
