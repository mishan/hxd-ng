# Applying a registrar's records: the verifying server

License: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), unlike the GPL-2.0-or-later code beside it.

Status: R1, R2 and R3 built; R4 is designed further before it is
staged; R5, device epochs, is built but for its last part, what a reset
device signed and registered. §6 stages it.

`identity-registrar.md` §7 says what a server that trusts a registrar
does with what the registrar publishes: resolve its key, fetch the
signed records naming an identity, and refuse or downgrade on a
revocation, a rotation or a freeze. The registrar half is built (it
publishes all of it, `crates/hxd-registrar`), and so is the server half
but for standing and probation (§7.5). Before R1 a key revoked at its
registrar still logged in everywhere but the registrar's own server. This document is the plan for building §7: what
exists, the decisions §7 leaves to the implementation, and the order.
It changes no wire behavior §7 does not already specify.

## 1. What existed before R1

- **Attestations** are verified at `auth` against `[identity.registrar_keys]`,
  a static host-to-key table whose hosts are the trusted set
  (`hxd-ng-session/src/identity.rs`, `accept_attestations`). There is no
  discovery fetch and no `retiring` key.
- **The local revocation list** (`[identity] revoked_identities`,
  `revoked_devices`, `hxd identity revoke`) is complete: refused at
  `auth`, at resume and at token redemption, and installing it ends the
  sessions it now refuses (`hxd-core/src/revoked.rs`).
- **A registrar ban** (`*@host` in the ban list) matches the one handle
  accepted from a trusted registrar.
- **Anchors** (`[identity] successors`, identity spec §3.4) are kept and
  enforced on cards; nothing yet acted on a rotation when this was
  planned.
- **`hl-identity`** parses and verifies every record kind and the signed
  record list (`Record::parse`, `SignedList::parse`), given the
  registrar's keys; checking a list's entries against the fingerprint
  asked for, and its `expires` against now, is the caller's.
- **`hxd-feeds`' fetch** is a bounded, conditional HTTPS GET that checks
  every address it connects to, redirects included, and fetches an
  operator-configured private host as configured.

Absent when this was planned, and built by R1: discovery and its cache,
the records fetch and its cache, every effect in §7.3's table but
rotation, `revocation_stale`, `frozen` and `banned_registrars`; then
rotation at the server (§7.4) by R2 and `newcomer_delay` by R3. The
`create` restriction already held. Still absent: standing, probation
and vouching (§7.5).

## 2. Decisions

Decided 2026-10: a revoked key's sessions end as soon as the revocation
is found, the records cache is durable, and the fetch is its own crate.

- **One fetch client, shared.** The fetch moves out of `hxd-feeds` into
  a crate of its own, `hxd-fetch`, which `hxd-feeds` and the identity
  code both use: the address checks, the bounds and the conditional GET
  are the same problem, and a second copy is a second place for an SSRF
  to hide. A registrar named in `[identity.registrar_keys]` is
  configured by the operator and is fetched as a configured feed is,
  private address and all; a registrar learned any other way is not
  fetched at all (§7.1 resolves only trusted registrars).
- **The identity code fetches with `hxd-fetch` directly.** The tests
  stand a real registrar up in process and point the verifying server at
  it with `[identity.registrar_urls]`, which asks for the registrar by its
  own name at an address the operator gives, as a LAN deployment would.
  The handshake never blocks on the network for longer than
  `[identity] registrar_timeout` (default 3 s); past it the cache and
  `revocation_stale` decide, as for an unreachable registrar.
- **The records cache is durable.** Lists are kept in a small SQLite
  table beside the bans (fingerprint, registrar, the signed pages, the
  keys they verified under and when they took effect, when fetched), so
  `revocation_stale = cached` still has something to use after a restart
  while the registrar is down. A list is re-verified as it is read back,
  so a list whose bytes are damaged in place is refused, and its
  identity's admission with it (§3); the keys beside it are trusted as
  the rest of the server's own files are.
- **A revocation found ends sessions, as the local list's does.** §7
  fetches at three points, all of them admissions. A key revoked while
  its session is attached would otherwise keep that session until it
  next resumes, which can be days for a phone. So a sweep refreshes, on
  the records' own lifetime, the lists of identities with a live or
  detached session, and every ten minutes those of identities with push
  registrations here and no session (push-notifications.md §5.1). It
  asks the registrars it holds a list from for each, and those that
  attested it when it was admitted, reached then or not, which a
  restart forgets. Applying a list that now refuses one ends its
  sessions through the same path `set_revocations` uses. A rotation's
  predecessor and a device revocation end theirs too; a freeze ends
  them only when `frozen = deny`. An attestation revocation waits for
  the session's next admission. A rotation the sweep finds is accepted
  as at an admission, for an identity away as for one here, and moves
  what §4 moves.
- **A ban on a registrar reads every attestation.** `banned_registrars`
  (and `*@host`) is checked against each attestation on the card,
  verified or not: a card is the identity's own signature, so an
  attestation on it is one its holder chose to carry, and nobody can put
  one on another's card.

## 3. Applying records

As §7.3's table, at each of its three points: a list is applied in
`time` order; `AuthRefused` gains `Rotated { successor }`
and the `frozen` outcomes; a device revocation also drops the device's
cached card. An attestation revocation is applied before age is
computed, and an identity left with no attestation is unattested, which
`unattested` (later `admission.unknown`) then decides. Every refusal is
logged with the fingerprint.

An identity's records are fetched, by its fingerprint, from the
registrars that attested it and from every trusted registrar a list is
held from for it, whatever the card shows: cards are public, so a thief
holding a device key can show an older one that carries no attestation,
or one under a key the registrar no longer publishes, and the account
it reaches is linked by fingerprint, not by card. A list held is
applied whether or not it is current, and one past its lifetime is
stale for `revocation_stale`: `guest` and `deny` apply to any card of
an identity with a list held, whichever registrars the card names. An
identity with no list held here, no trusted registrar's attestation on
its card and no trusted registrar remembered as having attested it at
an earlier admission here, as one an operator linked by hand, has no
registrar to ask and is never stale.

A list held from a trusted registrar that does not verify as one whole
list under the keys it was fetched with, its pages or the keys stored
beside them damaged in place, is not stale but damaged (a row whose
identity or registrar is damaged is lost, as a list never fetched): it
proves nothing either way, a revocation it held included, so admission
refuses every device of the identity `denied`, whatever
`revocation_stale` says, once the identity's whole lists have had their
say: a revocation or a rotation in one of them is still answered
`revoked` or `rotated`. Not `revoked` for the damage itself, which a
client takes as final and which nothing read here shows. So does a store
that cannot be read, for an identity whose card names a trusted
registrar or that one is remembered as having attested here; an identity
with neither could have no list held, and is admitted as one with none,
which after a restart includes a card that drops its attestations.
Admission fetches a damaged list at once, as any list not current, and a
whole one replaces it, so the refusal lasts until the registrar answers:
the next login after, or within the minute a failed discovery holds off
the next; an operator-keyed registrar without a discovery document is
asked for it once a minute while a list is due. A whole list fetched
under an operator key since replaced says nothing and is stale, as one
never fetched; and a list never fetched or merely old is
`revocation_stale`'s as before.

A registrar gone for good leaves the lists held from it damaged or old
for as long as it is trusted. The way out is to stop trusting it: take
it out of `trusted_registrars` and `registrar_keys` and restart. Lists
held from a registrar not trusted are not read, so what it published,
revocations included, no longer applies, and an identity no other
trusted registrar attests is unattested, so `unattested` decides its
admission; a device it revoked that must stay out goes in
`revoked_devices`. A device epoch floor kept here (below) is the
identity's own signature, not the registrar's, so it outlives
untrusting the registrar that published it, and removing every
registrar too. A rotation this server already took from it, kept in
the core file (§4), still stands: its
predecessor is refused `rotated` after the restart.

What refuses a stolen key at a server that never
held its list is its holder revoking it, and the operator's own
`revoked_identities`.

A device epoch floor (`identity-registrar.md` §4.10, §7.3) is kept apart
from the lists, for the same reason: the highest device epoch record
verified for an identity is written to a table of its own, by the
identity's fingerprint, only ever upward, and re-verified as it is read,
and it is applied at every login of that fingerprint whatever the card
shows and whatever later lists say. A list that no longer carries the
record lowers nothing, and a thief showing an older card with no
attestations, onto an account linked to the identity, is refused here
once this server has seen the reset. An old record replayed is a lower
or equal floor and does nothing. Beside it the server keeps, for each
`epoch` it has seen for the identity, the earliest `time` it has seen
for that `epoch`, kept only ever earlier, since registrars prune
superseded records from the full list and one `epoch` can be posted to
two registrars with two times; that time decides which friendship
presentations it keeps (`proposals/portable-friends.md` §6). Nothing
in the table is ever pruned: its rows are bounded by the resets an
identity's key has signed and its trusted registrars have published,
which their daily limit bounds, not by anything a caller of `auth` can
grow (`hotline-ng-identity.md` §13).

## 4. Rotation at the server

§7.4 as written: accepted from a trusted registrar's list, or from an
`auth` request's `rotation` when the server anchored the predecessor,
with one rule added. A rotation to a key other than the successor this
server anchored for the predecessor is ignored, whoever publishes it:
the commitment exists to beat a thief who signs a rotation with a stolen
key, and a registrar that never held the commitment publishes that
rotation in good faith. The first rotation accepted for a key stands.
A registrar's rotation that §7.4 does not take for its successor is
held: the predecessor is refused and nothing moves.

Once accepted, the predecessor is refused `rotated`, naming the
successor, at `auth`, and by the core everywhere else a key is checked
(attach, resume, token redemption), which ends its sessions there and
then; it is written to the core file beside the anchors, so a restart
keeps refusing it.
A rotation is learned at the successor's admission, from its own list
or its request, at the predecessor's, from its list, and by the sweep.
A rotation the store refuses to write moves nothing, refuses the
predecessor as one on file does, and is written by a later minute's tick.
With `successors = ""` none is kept: a predecessor is refused only
while its registrar's records say so, and an `auth` request's rotation
is never taken, having no anchor to be checked against. The file
`[identity] successors` names is where an earlier build kept both; the
first start imports it (`docs/proposals/account-store.md` §11).

What moves to the successor, each in the store that keeps it:

| What | Where |
|---|---|
| the account link | the account's row |
| bans | the moderation store: each standing identity ban placed again on the successor |
| block-list entries | the inbox store |
| stored mail | the inbox store's mailbox key |
| news subscriptions and mutes | the news store |
| news authorship | the news store's articles and attachments, with the right to edit and delete them |
| an avatar kept by fingerprint | the avatar store |
| push devices | dropped, not moved: the successor has not vouched for them |

The link, the mail, the blocks and the bans move in one commit of the
core file (`Core::rotate_committed`), which also notes the rotation moved
and owes each separate store (news, history, avatars, push) the job that
moves its own part, run by that store's writer. A crash or a refused
write leaves all of it where it was or all of it moved. Until it has
moved it is tried again at each start, every minute, and at every
admission of the key it lands on, which is refused, as a server error,
until then: the key reached by following the successor's rotations on,
whether or not they have moved, a held one aside. One that lands through
a rotation still to move waits for it, so it never takes a key owed to
the account of the rotation it passes. The commit ends every session
still keyed by the predecessor, a password login to the account included,
so nothing is written under the old key afterwards.

A rotation onto a key another account links moves nothing and waits, its
bans alone placed on that key too. That account goes on logging in with
it, unless one of those bans now refuses it; the predecessor's account stays, linked to the refused key and
reached by its password, until the other account is unlinked, and then
the rotation moves. It waits the same where nobody links the predecessor
any more, even if the account that links the new key is the same
person's: unlink that account, which needs a password, wait a minute for
the move, and link it again. `hxd identity rotations` lists what is unfinished and
which account it waits for.

What stays as it was is the record: chat history, the moderation
trail and its reports, and who an image already sent may be shown to
(a handle lives for hours, and its audience is fixed when it is sent).

## 5. Settings

```toml
[identity]
registrar_timeout  = 3          # seconds a handshake waits on a registrar
trusted_registrars = []         # hosts trusted on their discovery document's key
revocation_max_age = 3600       # a list is used at most this long, whatever its `expires`
revocation_stale   = "cached"   # cached | guest | deny, past both
frozen             = "deny"     # deny | guest
banned_registrars  = []         # hosts whose identities are refused with `denied`

[identity.registrar_keys]       # trusted on this key; discovery is still read for endpoints
[identity.registrar_urls]       # host → base URL, for a registrar not at https://<host>
```

A host in both `trusted_registrars` and `registrar_keys` is trusted by
its configured key.

## 6. Staging

- **R1: records.** `hxd-fetch`; discovery with its cache and `retiring`
  keys; the records fetch, its durable cache and `revocation_stale`;
  every row of §7.3 but rotation; the sweep ending sessions;
  `banned_registrars`. The e2e stands up a real registrar and a
  verifying server: a device revoked, an identity revoked mid-session,
  an attestation revoked downgrading to unattested, a freeze and its
  lift, the registrar unreachable under each `revocation_stale`, and a
  key rotation at the registrar honored through `retiring`.
- **R2: rotation.** §7.4 and the moves of §4, with the `auth` request's
  `rotation`. The e2e has a rotation the registrar publishes end the
  predecessor's session and hand its account to the successor, and one
  shown at `auth` taken only to the anchored key, a registrar's
  rotation the anchor overrules leaving the predecessor admitted; the
  core's moves (mail, blocks, subscriptions, authorship, bans, the
  avatar, the old key's sessions ending) and the retry at start are
  unit tests.
- **R3: newcomers.** `newcomer_delay`, and `new_accounts = create`
  limited to attested (and, once R4 lands, vouched) keys. A key with
  no accepted attestation and no account is quiet for `newcomer_delay`
  from when it was first seen here, a sighting kept a day beside the
  records cache (`RecordCache::first_seen`, the `identity_first_seen`
  table) so a reconnect does not start it again. The wait rides on the
  session's identity tag and is checked as each wire dispatches: ng
  answers `chat`, `msg` and `news_post` with `rate_limited` and
  `retry_after`; the classic wire, reached by such a key only through
  the tunnel, answers a private message or a news post with a task
  error and drops a chat line, which has no reply to refuse it with.
  A key its session's account links waits for nothing, however lately
  the link was made, a tunnelled login that links as it logs in
  included. The `create` restriction already held: an unattested key
  reaches account creation only under `unattested = allow`, which §7.3
  leaves as the operator's way to ask for exactly that, and an account
  made that way is a link, so it waits for nothing either:
  `max_new_accounts_per_hour` is then the bound, as §7.3 says. A key
  that stays unattested and comes back after a day is first seen again
  and waits again, which is the letter of "durable for a day".
- **R4: standing and probation.** §7.5 and `identity-vouch.md`, which is
  a draft of its own and is designed further before it is staged.
- **R5: device epochs.** §4.10 there, in four parts, each with its
  tests, after the `hl-identity` pin advances to the record.
  - *The registrar accepts and publishes resets*: `POST records`' order
    of §6.2 there, with `epoch` in the answer to a retry of either kind
    ahead of the rate limits, the step bound, a `time` before the last
    reset's refused, the daily limit of §10 there, the refusal of a
    device-signed record or vouch withdrawal whose signer is below the
    floor, and the superseded record leaving the full list but kept in
    the per-identity list, in the transaction that publishes the next,
    in both registrar stores.
  - *The server refuses certificates below the floor*: one question of
    the core, asked with an identity, a device and an epoch, in place of
    asking after an identity and a device, so that no caller can leave
    the epoch out; each session's identity tag carrying the epoch it
    proved; the published floors beside the published revocations; the
    check at `auth`, at the classic device proof (refused alike with
    every refusal but the clock's), at a device on file, at token
    redemption and resume; the sweep ending the sessions it now refuses,
    connected or detached, on both wires; `epoch` in `auth`'s refusal;
    and no certificate below the floor answered for sealing.
  - *The floor kept* (§3): `identity_device_floor` (fingerprint, epoch,
    the signed record) and the earliest `time` seen for each epoch, a
    schema migration and so a minor release, read for every login of the
    fingerprint. The e2e has a reset outlive the record's deletion at
    the registrar and a restart of the server, and refuse an older card
    without attestations once the server has seen the reset, while a
    server that never saw it admits that card onto its linked account,
    the residual it is.
  - - *What a reset device signed and registered*: each device-signed
    record in a list checked against the floor before it is applied;
    friendship objects checked with it, the friendships held before the
    reset kept, a presentation of one not held answered `Reset`, and the
    presentations of a friendship no longer held, its hash's earliest
    time of taking at or after a half's reset `time`, dropped when the
    floor is installed or rises or a half's reset `time` moves earlier
    from any record (`proposals/portable-friends.md` §6), with the time
    of taking kept as it was when the same hash is presented again;
    vouch withdrawals kept only where a registrar published them before
    its floor, each one taken from a list kept with that registrar and
    its `seq`; and push registrations carrying their certificate's epoch
    and removed below it when it is installed, on the path that removes
    a revoked device's (push-notifications.md §5.1). Installing a floor
    judges again each of these taken before it was known
    (`identity-registrar.md` §7.3).

  What a reset leaves, as a device revocation leaves it today: a server
  that has not fetched a list since the reset and cannot reach the
  registrar admits a certificate below it under `revocation_stale =
  cached`; an identity never attested has no registrar to publish one;
  a card without attestations at a server that holds no floor for the
  identity is admitted with no fetch; and across a link nothing is
  checked (`server-link.md` §7.7).
