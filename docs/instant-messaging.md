# Instant messaging

Status: design; the store (IM1, §8), the domain (IM2), the ng wire's
server half (IM3) and the classic wire (IM4) are built, with what IM2
leaves open staged as IM2b.
hxd-ng's implementation of fogWraith's
[Capabilities-Messaging.md](https://github.com/fogWraith/Hotline/blob/main/Docs/Protocol/Capabilities-Messaging.md)
("the extension"), built on the inbox (`private-messages.md`), with
message requests (§4) added. Friendships that travel with a person's
identity from server to server are proposed separately, in
`proposals/portable-friends.md` on the objects of
`proposals/friendship-objects.md`; nothing here depends on them.

---

## 1. Summary

The extension is a messenger beside Hotline's chat: a roster of friends
made by request and response, presence summed across a Login's
sessions, instant messages with receipts and typing, discovery, and an
offline queue. hxd-ng already has most of the machinery under it, built
for the inbox and the identity work (§2), so the work is a friend graph,
presence and profiles as a subsystem of their own, and the two wires
for it.

One thing is added. The extension refuses an instant message to anyone
who is not a friend (`NotFriends`). Here, a message from someone with an
account who is not a friend and is not blocked goes to the recipient's
**message requests** instead, held until the recipient approves the
conversation, makes the sender a friend, or deletes it (§4). The friend
request's note (`DATA_REQUEST_NOTE`) is the extension's one message
before friendship; a request is the same idea, without having to ask
for friendship first.

---

## 2. Where this sits

| The extension's | hxd-ng's | Gap |
|---|---|---|
| Offline queue, `OfflineQueued` | the inbox (`private-messages.md`), `queued: true` | `delivered_at` stamped at the 812 ack where there is one (§5); the friendship, approval or request a row came on |
| `DATA_MESSAGE_GUID`, dedup | the `guid` column (`private-messages.md` §5) | none |
| Read receipts held for the sender | the `kind` column (`private-messages.md` §5) | a wire to carry them |
| Blocks | the block list, keyed by mailbox (`private-messages.md` §9) | moved into the relationship store (§3), with the alias a row keeps |
| Login to sessions | the roster's sessions per account | presence summed across them |
| Mailbox keyed by fingerprint, strict matching | `Mailbox` (`private-messages.md` §4) | relationships keyed the same way |
| `AccessMessaging` (58) | reserved in `access.rs`; roles can grant it | the gate |
| Calls | the SFU and its rooms | a guest list per call room |
| Signed and sealed messages | `e2e-messages.md`, `hl-identity` | the 810/811 binding |
| Notifications | the notify seam (`private-messages.md` §10) and its gateways | IMs through it (§5) |

---

## 3. Relationships

Blocks, friendships, approvals, holds and pending requests are one
system, kept in one **relationship store**: a `RelationshipStore` trait
in `hxd-core`, an in-memory store beside it and one in
`hxd-store-sqlite`, under one conformance suite, as the inbox's stores
are.

**A relationship is directed**: a row for an `(owner, other)` pair,
each keyed as the inbox keys a mailbox (`private-messages.md` §4), by
fingerprint where the account has an identity and by Login otherwise,
matched strictly, so a relationship is rename-proof where the account
has an identity. A row holds what its owner has decided about the other,
each part on its own:

- **an alias** (`DATA_FRIEND_NICKNAME`), for an accepted or a
  `Blocked` entry;
- **blocked**;
- **approval granted** (§4.6);
- **holding** the other's requests, and until when (§4.4);
- **ignoring** the other, in a mode, and until when (§10);
- **pending out**: a friend request sent and not yet answered, when it
  was sent, and whether it was delivered (§4.4).

Each side's state is its own, so a mutual block, or one side unblocking
while the other still blocks, needs nothing special: two rows, each
blocked or not. The extension's `PendingIn` is the other row's pending
out, read from the owner's side, where it was delivered: a held or
dropped request is a pending out its target never sees. An 802 that
meets the other side's pending out, from a session that understands
requests (§4.1), accepts both, whether or not that pending out was
delivered, since the caller has asked for the same friendship; from any
other session it is answered `RequestPending`, as the extension answers
it. Either way the answer says nothing of whether the earlier request
was held; an 802 carrying an offer aside
(`proposals/portable-friends.md` §4.1), which waits for an acceptance.

**A friendship is a fact about the pair**, not either row: made when a
friend request is accepted, ended by either side's removal or block,
with an id never reused that both rows point to and that the queued
messages sent on it carry (§5). An approval has an id of its own in the
same sense. The extension's roster states are read from the two rows
and the pair: `Accepted` where there is a friendship, `Blocked` where
the owner's row is, `PendingOut` from the owner's pending out and
`PendingIn` from the other's delivered one. An **edge**, where this
document and `proposals/portable-friends.md` say so, is a friendship.

**The inbox's block list moves into the store**, with
`private-messages.md` §9's behavior unchanged: a block is checked
before anything is written, applies to every way of addressing an
account, and is what the inbox's `set_blocked`, `is_blocked` and
`blocked` (`MessageStore`) answered before it moved. The ng `block`, `unblock` and
`blocks` are Block User (806), Unblock User (807) and the `Blocked` rows
of Get Roster under the ng spelling, with the same effects, so a block
ends a friendship or an approval on either wire, on this server; it
ends a portable friendship elsewhere only where the blocker's client
sends a withdrawal (`proposals/portable-friends.md` §4.3). A ghost's
block stays where it is: `Core::block_ghost` keeps it on the blocking
session for that session's life (`server-link.md` §11), since a ghost
has no account here to key a row by.

Everything the extension says about an accepted entry (presence, what
non-friends see, Invisible, typing, receipts, the offline queue's
bounds) holds as written. The Login stays the address on the wire.

**A friend with no session is read from its account's record**, by the
text its friends were last shown, which the record keeps apart from
the text the account set. A text set while Invisible is the account's
own, read back by its sessions alone, until it is next visible (a
session signs on, or one sets Online, Away or Busy); going
Invisible keeps the text friends were told, not one still waiting out
the presence debounce. A text cleared while invisible likewise stays
shown until then.

**Expiry is lazy.** Whatever lapses (an ignore, a hold, a friend
request, a request, a queued message past retention) is stored with
when it lapses, and is found lapsed when it is next read: the read
compares that time with the core's clock and answers as if the lapsed
part were gone, and the cleanup below deletes it. A lapse is announced to nobody. A client
sees a lapsed friend request gone at its next roster read, and an act
on one, 805 or 803, is answered `NotFriends` (ng `not_friends`), as on
a request its sender withdrew. Counts against a
bound (§4.4) count only the rows that have not lapsed, by an indexed
time, so nothing has to have been swept for a bound to be right. A row
nobody reads again costs only its storage until the **cleanup**, a task
of its own, off every request's path, deletes what lapsed a while ago,
and ledger rows past every window that counts them, in small batches so
that it never holds the store for long. Since a lapsed row already reads
as gone, the cleanup changes no answer and tells nobody anything: it is
reclaiming space, never deciding, and nothing waits on it.

---

## 4. Message requests

### 4.1 What becomes a request

Requests exist only where `[messaging] enabled` is on, between two
accounts that both hold `AccessMessaging` (`admin` and `guest` are
treated as lacking it whatever their bits, as the extension requires),
a classic sender aside (below), and the recipient **takes requests**.
Two things are kept apart. A session **understands requests** once it
has sent `DATA_TAKES_REQUESTS` in Set Presence (808), with either
value, or listed them (§4.5). An account **takes requests** once a
session of it sends 1, until one sends 0; an account none of whose
sessions ever has takes none. Everything on the session's side keys on
understanding: only a session that understands requests sends one,
whether or not its own account takes them, so a session that does
not, though another of its account's does, is answered as the
extension answers it today, is never sent `Requested`, and never
approves a request by replying (§4.3). So a user whose clients have
never sent 1 is never sent a request, and a client that does not
understand them is told nothing it could not read, a classic sender
aside (below).

A message to a non-friend is then answered, in this order:

0. **No such account**, or one that messaging refuses: as Find User
   answers it, `AccountNotFound` (ng `no_such_user`), so that the next
   step's answer sets a blocker apart from nothing, and counted toward
   the rate Find User is held to.
1. **The recipient has blocked the sender**: as Find User answers it,
   `AccountNotFound` (ng `no_such_user`), before any bound is checked,
   so a block reads as a missing account on every request that names
   one by Login or fingerprint, 802, 810, 822, 825 and an `ignore` by
   login among them. 806, 807 and an `ignore` by uid against someone who
   has blocked the caller are answered as usual, since they change only
   the caller's own row, and 806 and 807 to a Login nobody holds are
   answered as usual too, so that their answer never sets a blocker
   apart from a missing account. A block also deletes the blocker's
   own requests to the blocked account and its pending out, so that the
   blocked account never answers one and meets the block.
2. **The sender has blocked the recipient**, or the recipient has
   turned requests off or never turned them on, or the sender does not
   understand them: `NotFriends`, as the extension has it. It tells
   the sender only about its own block or about a setting.
3. **Otherwise**: a **request**, answered `Requested` (§4.2), and
   stored, held or dropped by the bounds (§4.4).

An account that takes requests, whose last 1 and last listing (§4.5,
a first page on the classic wire) are older than
`request_retention_days` and none of whose sessions that understand
requests is on the roster, detached ones included, is **lapsed**: it
is still answered as taking requests, and the request is dropped, answered and counted as
one that was stored (§4.4). Answering it `NotFriends` instead would
tell a stranger when its user last used a client that shows requests.

A request is not delivered as an IM Deliver (811), raises no badge and
no push (§5), and does not count toward the recipient's queue. The
recipient's sessions that understand requests are told only that the
number of requests changed.

**Which messages.** On the ng wire, a `msg` by `to_login` to an account
holding `AccessMessaging`: to a friend, or under an approval, it is an
instant message, and to anyone else it follows the order above, which
answers `private-messages.md` §12's question of what account addressing
becomes beside a friend graph. This changes what an ng `to_login` is
answered once messaging is on, deliberately (§8). An ng sender without
`AccessMessaging` is answered as for a recipient taking no requests. A
request carries text alone: a `msg` with `media` that would become one
is refused `not_friends`, so a stranger's first contact is never an
image. A sealed message (`DATA_MESSAGE_SEALED`, ng `sealed`) to anyone
but a friend is refused `NotFriends` (ng `not_friends`), so neither a
request nor an approved message is ever sealed, whatever certificate
an offer has handed over, and every one can be reported (§4.5). A reply
that would approve (§4.3) past the replier's `MaxRosterSize` is refused
`RosterFull` (ng `roster_full`) and not stored.

The classic `/msg <login>` (`system-account.md` §3) is the same call,
`Core::msg_login`, and follows the same rule, under the same holds and
bounds. Its sender is a classic session, which need not understand
requests, nor hold `AccessMessaging`, so an account without the bit
makes a request as anyone does, and so does a guest (below). The
recipient's answer, which approves the conversation
(§4.3), reaches the sender as an ordinary private message, which a 1.5
client shows, through the inbox's flush if it has gone
(`private-messages.md` §6.3), as all of an approval's traffic does for
a party whose account never took requests (§4.6). Refusing it
`NotFriends`, for want of understanding or of the bit, would cut 1.5
users off from messaging accounts they could write to before,
and letting it bypass requests would let any classic session skip the
holds and bounds. `/block` and `/unblock` are the relationship store's
block (§3).

**Guests**, on either wire, are no way around requests: a plain guest's
(`guest` with no identity) message by login to an account taking part
is a request where the account takes them, and refused `NotFriends`
(ng `not_friends`) where it does not. Guests share one account, so a
plain guest is bounded and held by its address, at the per-sender
values, so that reconnecting earns it nothing. The plain guests are
listed as one group, `guest`, which counts as one sender toward
`max_requests` and holds at most two senders' worth of messages, twice
`request_messages`; past it a guest's request is dropped, answered and
counted as one stored (§4.4). Each waiting message keeps the key of
the address it came from, and what follows is by that key, so guests
behind one address, a NAT's or one IPv6 /64, are one guest to it.

An **identity guest**, a guest that proved an identity, is a sender of
its own: its message by login to an account taking part is a request
or refused as a plain guest's is, bounded and held by its fingerprint
alone, and listed apart, as `guest` with that fingerprint, which is how
an answer names it; `guest` alone names the plain group. Since a
fingerprint costs nothing to mint, every guest behind one address,
plain or identity, also shares one sender's `request_messages` toward a
recipient, and all guests together are the one sender the plain group
is toward `max_requests`, sharing its two senders' worth. Only a session that can name one is shown an identity
guest's requests and approvals, counted in its `requests_changed`,
which it is not sent for an identity guest's alone, and answers,
clears or writes back to approve them: a classic session that negotiated bit 15, and
an ng session that declared `guest_identities` (`hotline-ng.md` §7.5).
To any other they are not there. To an account outside messaging an
identity guest's message by login goes as mail, as it always has
(`private-messages.md` §9).

No approval of a guest is written, since one would let in every guest
to come. Approving `guest` lets in the live guest sessions that asked
and whose address is not held, each for its life, as a ghost's block
is kept (§3), and turns what each of them has waiting, by its address,
into ordinary mail, handed to the approver's sessions at once; what
a guest that has left sent waits on. Deleting holds every address that
asked within `request_retention_days`. Clearing a span (§4.3) takes
the guests by address rather than by their group's first message:
what each address that asked within the span has waiting is deleted
and the address held, and every other address's stays. Ending lets out
the sessions let in, and holds their addresses. A reply by uid, from a session that understands
requests, to a guest that asked approves that guest as writing back
does (§4.3), and hands over what its address has waiting and no other
address's. An identity guest is answered the same way by its
fingerprint: approving lets in its sessions that asked, deleting and
ending hold its fingerprint, clearing takes it by its first message as
it takes an account, and a reply by uid from a session that can name
it hands over its own messages and no other guest's. A message by login naming `guest` approves
nothing. Under an approval a guest's messages are still refused by a
block, and otherwise reach a session of the recipient that is there,
or are answered `no_such_user`, as a guest's always were;
`[messaging] queue_identity_guests` lets an identity guest's wait for
a recipient that is not there, as an account's do, since a
fingerprint can be blocked.

A `to_login` to an account without `AccessMessaging`, a `msg` to a uid
on the roster, and a classic private message (108) to a user on the
list stay as they are: they reach someone present, or an account outside
messaging, as before, keep `private-messages.md` §11's named `blocked`,
and a uid `msg` to a detached session still goes to its inbox. A bit-8
messenger session (§7) is on neither user list, so neither 108 nor a uid
`msg` can name it. On the classic wire, an IM Send (810) to a non-friend
follows the order above under the number fogWraith reserved for
`Requested` (§7), from a session that understands requests; unlike
`/msg <login>`, one from any other session is refused `NotFriends`, as
the requests draft has it.

### 4.2 What the sender sees

`Requested`, a new reason code on a successful 810 (§7); on the ng
wire, always `{ "queued": true, "requested": true }`, with no `id`. The
same answer whether the request was stored, held after a delete or a
removal, or dropped by a full box or a lapsed recipient, and whether the
recipient is online, has looked, or never will. A sender with a request
waiting gets no receipts, no typing and no presence from the recipient.
The server enforces that, not the recipient's client: it drops 812 and
813, and their ng counterparts, between two accounts with no live
friendship or approval, and `msg_read`'s `up_to` skips rows its gate
holds, so a read cursor never turns into a `Read` for a request.

### 4.3 What the recipient does

For each sender, the recipient may:

- **Approve the conversation** (§4.6). The waiting messages are
  delivered as IMs. Replying to a sender whose request is waiting
  approves it too: writing back is consent to the conversation.
- **Add the sender as a friend.** Add Friend (802), as usual. The
  request stays listed, and its messages with it, until the sender
  accepts, when they are delivered; if the sender declines, the request
  is as it was.
- **Delete the request.** Its messages are deleted, the sender is told
  nothing, and the sender is held (§4.4).
- **Block the sender.** Block User (806), as usual, which deletes the
  request too.

Declining a friend request (805, or 803 on a pending one) holds its
sender as a delete does, an offer on an existing friendship aside
(§4.4).

**Clearing them in bulk.** One act declines every friend request and
deletes every message request received in a span of time, `since` to
`before`, each optional, so that a recipient who has been flooded can
clear the flood and keep what came before it, or clear everything. A
message request is in the span by its first waiting message, so a
flood's opener decides; the plain guests by address instead (§4.1). Each sender is held, and told, as one decline
or delete would hold and tell it (§4.4). Approvals and friendships are
untouched. It is one transaction of the store, answered with how many
of each it cleared, and the recipient's sessions hear it once:
`requests_changed`, and a `Removed` 801 (and its ng counterpart) for
each friend request, which `max_friend_requests` keeps to a bounded
burst.

### 4.4 Bounds

Requests are the one way a stranger can put something in front of a
user, with Add Friend's note (`DATA_REQUEST_NOTE`) the other, so both
are bounded more tightly than the inbox. Every bound counts what the
sender *sent*, kept in a **ledger** of
`(sender, recipient, guid, bytes, time)` written for every request
whatever becomes of it, stored, held or dropped, so that what the
recipient did never changes what the sender is told. Nor does it change
how long the server took to tell it: the reply goes once the ledger row
is written, and the message row, `requests_changed` and any lazy delete
(§3) follow it, off its path.

- **Per sender and recipient**: at most `request_messages` requests sent
  to one recipient within `request_retention_days`. Past it the sender
  is refused `RequestFull` (ng `request_full`).
- **Per sender**: at most `requests_per_day` distinct recipients in a
  rolling day, refused `RateLimited` (ng `quota_exceeded`). Requests
  count toward the inbox's daily quota (`private-messages.md` §9) from
  the ledger, by what was sent, not from the rows that survive, and
  once: a request's row is never counted, even once an approval or a
  friendship releases it.
- **Per address**: `[limits] requests_per_address`, a looser ceiling on
  the distinct recipients requested from one address in a rolling day,
  so that new accounts are not new budgets, and loose because
  carrier-grade NAT puts many people behind one address. It is counted
  against the address of the connection the request arrived on, as
  `[ng] trusted_proxies` give it, an IPv6 address as its /64, and
  `[limits] exempt` is held to none of it, as for a login's attempts.
  The ledger keeps not the address but a keyed hash of it, under a
  secret of the server's own, by default beside the inbox, so the count
  outlasts a restart and is not news's guest key for the same address.
- **Held senders**: after the recipient deletes a sender's request,
  declines its friend request, removes it as a friend (803) or ends its
  approval, that sender's requests to the recipient are held for
  `request_retention_days`: answered `Requested`, counted in the ledger,
  and stored nowhere. Removing someone stops them contacting you, which
  is the extension's reason for mutual removal. A hold is recorded
  against both keys of the mailbox it was placed on, Login and
  fingerprint, so that linking or unlinking an identity does not shed
  it; a guest's against its address, and an identity guest's against
  its fingerprint alone, so that it holds no other guest.
- **Per recipient**: at most `max_requests` senders waiting, all the
  guests together, plain and identity, one among them, holding two
  senders' worth of messages between them, so that guests crowd only
  each other (§4.1). Past it a
  new request is dropped, answered and counted the same, so that a
  burst of new accounts cannot flush out the requests the recipient
  already has. The listing says how many were dropped (§4.5).
- **Retention**: a request not acted on is deleted after
  `request_retention_days`.

**Friend requests** (802) share the per-sender and per-address bounds
and the hold, and have bounds of their own:

- **Per recipient**: at most `max_friend_requests` delivered and
  waiting. Past it a new one is dropped, as a held sender's is below,
  and counted in the listing's dropped (§4.5).
- **Not in the recipient's roster**: a `PendingIn` counts toward the
  sender's `MaxRosterSize` alone, so that strangers cannot fill a
  roster and leave its owner unable to add a friend.
- **Expiry**: a friend request not answered within
  `request_retention_days` lapses, as if withdrawn, without a hold or a
  notice (§3).
- **Accepting at the cap**: since a `PendingIn` takes no place, an 805
  that accepts at the recipient's `MaxRosterSize` is refused
  `RosterFull`, and the request stays as it was.

A held or dropped sender's 802 is answered as any is and recorded on its
own row as a pending out not delivered (§3): the recipient is sent no
804, never reads it as `PendingIn`, and its note goes nowhere. A repeat
is answered `RequestPending`, as one delivered would be, so the sender
cannot tell.

An 802 carrying an offer on an existing friendship
(`proposals/portable-friends.md` §4.1) asks for nothing new, so it is
outside these bounds, the ledger and the hold, and its decline or lapse
touches only the offer.

**A retry** under a `guid` already in the ledger is answered from the
ledger as its original was, never from message rows, and is not counted
again, so a retry tells the sender nothing a deleted, held or dropped
request would not.

### 4.5 Listing them

The recipient lists requests by sender, oldest first, each sender with
its fingerprint where its link is shown (the identity draft) or one of
its messages is signed, whose certificate names it anyway,
and each message with its inbox id, so that a request can be reported as
any message is (`moderation.md` §4.2); the report path reads a request
row for its recipient alone, past the gate of §5. The plain guests are
listed as one group, `guest`, and each identity guest apart with its
fingerprint, to a session that can name one (§4.1). The listing also
gives the approvals, a guest's among them while its session holds the
caller's,
and how many requests were dropped since the last listing: the
account's count, an identity guest's dropped requests among them
whichever session lists it, since dropping happens before anyone is
shown anything. Listing makes a session one that understands requests
(§4.1), to send approvals and `requests_changed` to (§4.6), and leaves
whether its account takes them as it was, though for an account that
takes them a listing's first page renews the opt-in as a 1 would: a client that shows
requests keeps them from lapsing without sending Set Presence.

### 4.6 Approvals

An **approval** is a recipient's permission for one non-friend to
message them: the owner's row, granted (§3), with an id. It counts
toward the approver's `MaxRosterSize` alone, and past it the approver is
refused `RosterFull`. It is not a roster entry and is never reported in
800 or 801: it is listed with the requests (§4.5).

Messages pass both ways, but an approval shows less than a friendship:

- **Every send is answered as queued** (`OfflineQueued`, ng
  `queued: true`), retries included, whether or not a live session took
  it, and `Delivered` receipts are not forwarded. Read receipts are,
  since a read is a person's act, and typing is not sent. An approved
  stranger learns no more of when the recipient is around than the
  replies and the read receipts say.
- **No presence, profile or capabilities**, which stay the friends' (the
  extension's discovery rules).
- **Signed, not sealed.** A sealed send to a non-friend is refused
  (§4.1), so an approved conversation can be signed but not sealed.
- **Only to sessions that understand requests.** Its 811 and Read 812
  go to each party's sessions that understand requests, and wait for
  one otherwise, since a client that does not know approvals has no row
  to show them under. A session that does not understand requests, of
  a party whose account never took requests (a classic sender's,
  §4.1), is sent the messages as ordinary private messages through the
  inbox instead, and no receipts. Turning requests
  off stops new ones and nothing else: an approval's traffic, its Read
  receipts among it, still reaches the sessions that understand them.

The approver ends one through the requests operations (§7), which holds
the sender as a delete does (§4.4). Either party's Block User (806) ends
it, and so does a friendship between the pair, which then takes the
approval's queued messages. Remove Friend (803) does not name an
approval: it names a roster row, and the sender has none.

---

## 5. Queued messages

**A queued instant message is delivered only while the friendship or
approval it was sent on is live**, and is held undelivered, then pruned
by retention, once it is not. The extension's reason for mutual removal
is that removing someone has to stop them contacting you, and a message
queued before the removal and waiting for the remover's next login would
still reach them. Gating at delivery rather than purging at removal
leaves the store to retention. Pending read receipts between the two are
gated the same way.

Each IM Send row in the inbox carries the id of the friendship or
approval it was sent on, or marks it a request. The gate holds a row
where no live friendship or approval has its id, or where the recipient
ignores its sender in `messages` or `all` mode (§10), an ignore that has
not lapsed; a private message, which has no friendship id, is held by
the second alone. A friendship made again has
a new id, so what was queued on the old one stays held; a friendship or
approval suspended and restored (§6) keeps its id, so a suspension
holds its rows and its restoration releases them. A request's rows take
the id of whatever approval or friendship releases them.

**The gate is the store's**, on every read and every hand-over, so no
caller can forget it: `pending`, `list`, the counts and badges, the ng
`inbox` pull, `find_guid`'s hand-over of a retry to an attached
recipient (`private-messages.md` §5), `is_pending`, the re-check flush
(§6.2 there), the flushes at login, resume and sync, and the notify
seam (§10 there). A held row, or a request's, does not count toward the
recipient's queue cap, so that a removed friend's backlog, or a
stranger's, cannot fill the recipient's mailbox. Held rows are bounded
per sender and recipient at `max_offline` instead, a send past it
answered as a full queue would be. The one read past the
gate is a report, by the row's recipient (§4.5).

**A release is a drain, never a push of the backlog.** An ignore
lifted, an approval granted, a friendship made, activated or restored
can release thousands of held rows at once, and pushing them would take
a session past its live queue's bound and drop it as a slow consumer.
The rows become pending, oldest first, as far as the recipient's queue
cap has room, the rest staying held until it has, and go as any pending
row of their kind does: IM rows at the next drain below, approval rows
the same to sessions that understand requests, and private messages by
the inbox's flush (`private-messages.md` §6.3). A release to an
attached recipient drains it then, rather than at its next 800, so that
what was held arrives ahead of what is sent after. Each is capped at
`deliver_at_flush`, the rest pulled or waiting for the next.

**Delivery.** In hxd-ng the inbox also holds classic private messages
and ng `msg`s to a uid (`private-messages.md` §3), which are not gated
by friendship. IM Send rows are drained at Get Roster (800), as the
extension's reference server drains its offline queue (its
Implementation Notes), and on the ng wire at the friend family's roster
request, rather than with the rest of the inbox at login
(`private-messages.md` §6.3). A session that negotiated neither bit 6
nor the ng friend family never sends either, so it is handed a friend's
IMs as private messages: live as `private-messages.md` §6.1 hands a
stored message to every attached session, and at the login flush for
those still waiting, a 1.5 client with the `[queued …]` stamp (§7 there).
A plain session attached beside a messenger that has not read its
roster can be handed the account's waiting IMs as mail this way.
Approval rows go that way only to a party whose account never took
requests (§4.6). Every drain is capped by
`deliver_at_flush`, as the login flush is, the rest pulled or waiting
for the next. A request's rows are never drained. IM rows count toward
the sender's daily quota as offline private messages do
(`private-messages.md` §9): past it, a friend's IM reaches every
attached session live with no row, as mail does, and is refused only
with none there.

**`delivered_at`** is stamped at the 812 ack from a session that can
send one, and at the handover for a session that cannot. A row handed
to a bit-6 session that never acks counts as delivered toward the queue
cap, so a client that does not ack does not fill its own mailbox, and is
handed over again at its next Get Roster, within `deliver_at_flush`,
until it is acked or retention takes it. An ng IM sent without a `guid`
is given one by the server, since 811 requires `DATA_MESSAGE_GUID`.

**Push.** IMs from a friend or under an approval go through the notify
seam as private messages do (`private-messages.md` §10), under
`push-notifications.md` §6's rules on when a push happens and what it
may contain. Invisible still pushes: it hides the user from others, not
from their own devices. Busy suppresses the push, which is what
do-not-disturb means. Requests never push (§4.1); a user who wants to
hear of one looks.

---

## 6. Linking, renaming, deletion

The inbox's obligations (`private-messages.md` §4) extend to the
relationship store, through the same calls:

- **Linking** (`Core::account_link`) stamps the account's relationships
  with its new fingerprint, as it stamps its mail: its rows and the
  rows naming it, friendships, approvals, holds, pending requests and
  the ledger (§4.4) alike, so that a held sender who links an identity
  starts from where it was.
  The sessions the account had under its Login alone end, told
  `relinked`, since what they wrote and were sent would be the Login's;
  only the session whose Prove Device makes the link, not yet on the user
  list, goes on, under the identity.
- **Unlinking** ends the account's sessions likewise. It moves nothing, as for mail: friendships keyed by the
  identity leave with it, and the friends are told `Removed`. A hold
  survives it, being recorded under both keys (§4.4). A friend request
  the identity has waiting goes, since no account could cancel it nor
  its recipient answer it, both told as a cancel tells them; one
  waiting on the identity stays, for it to answer once it links again.
  A block of the identity stays on it, and the unlink's commit writes the
  same block of the account's Login, so that no order of linking and
  unlinking sheds one. The blocker lists both. An unblock by Login lifts
  the one the account has then; the identity's is lifted by its
  fingerprint, or by the Login of an account that links it.
  The blocks the account itself placed leave with the identity, as its
  friendships do.
- **Rotation** (`Core::rotate_committed`) re-stamps the same set to the
  successor.
- **Renaming.** hxd-ng has no rename in the server; an operator renames
  a Login-keyed account by moving its file, which is a deletion and a
  new account, and does `hxd inbox purge` on the old Login so that its
  next holder inherits nobody's relationships. A fingerprint-keyed
  account keeps them through a rename, and its friends are told as the
  identity draft has it: under bit 13 its entry in place, otherwise
  `Removed` and a new entry. The purge of the old Login is owed for it
  too, since a hold also matches by Login (§4.4).
- **Deletion** (`Core::inbox_purge`) deletes the account's
  relationships in both directions: its rows, the rows naming it,
  friendships and approvals either way, the requests it sent and those
  waiting for it, and its ledger entries, telling its friends `Removed`;
  a portable friendship's withdrawals are kept
  (`proposals/portable-friends.md` §4.4).
  The running server's delete (`Core::account_delete`) calls it, so
  that a freed Login inherits nobody's friends.
  `hxd inbox purge`, run while the server is stopped, cannot tell
  anyone, and the friends learn at their next Get Roster.
- **Revoking `AccessMessaging`** suspends the account's friendships and
  approvals, and holds its waiting requests either way, unlisted, rather
  than deleting them, a deliberate deviation (§8). Under roles, one
  mistaken role edit and a reload would erase the friendships of
  everyone holding the role, which a person cannot rebuild from their
  side. A suspension tells the account's friends `Removed`, so a live
  client does not show a friend it cannot reach, and restoration sends
  the entry again; a suspended friendship is not live, so the messages
  queued on it are held (§5), which is everything the extension's reason
  for deletion requires.

---

## 7. The wires

**The classic wire** (`hxd-session`'s `friends.rs`): capability bits 6
and 8, bit 6 only for an account that takes part (bit 58, not `admin`
or `guest`) on a server with `[messaging]` on, and bit 8 only beside
it; transactions 800–813 and 822, 824 and 825; the limits fields; and
bit 8's hiding from 300/301/302 and from the ng roster. A bit-8 session
is never announced, so no user list, join, change or part names it;
neither 108, a uid `msg`, a private chat's or a room's invite nor a
kick by uid reaches it; it is flushed no private messages, which wait
for a visible session of its account; and the friend family alone
reaches it. It may itself send only the family's transactions, what
finishing its login and staying up need (the agreement, User Change
for a 1.5 client's name, and the keep-alive), and with bit 19 a
reaction to an instant message; anything else is refused
and a chat line dropped, since a session nobody can see that could chat,
message, invite or fetch files would make bit 8 a stealth mode for any
messaging account. A moderator ends one by banning or disabling its
account. Not yet:
file transfer and calls (814–821), User Search (823), Set User Info
(826), which the domain has no write for and which is answered as any
transaction the server does not implement, buddy icons (827, 828) and
the identity draft's signed and sealed messages (bit 13). Portable
friendships (`proposals/portable-friends.md` §7) are built: bit 15, the
offers, friendships, withdrawals and hashes of 802 to 806, 801 and 800,
`DATA_FRIEND_IDENTITY` naming a party in 803 and 822 and beside an entry,
and Present Friendships (833) and Get Friendships (834). Message
requests add transactions 829–832, under the numbers fogWraith reserved
(below):

- **Get Message Requests**, `DATA_REQUEST_CURSOR` optional, answered
  first, on the first page, with `DATA_TAKES_REQUESTS`, the caller's own
  setting, and `DATA_REQUEST_COUNT`, the requests and friend requests
  dropped since the last listing, and with `DATA_REQUEST_CURSOR` where
  there is more, before any group, as a reason code precedes entries,
  since everything after a `DATA_FRIEND_LOGIN` belongs to its group;
  then groups delimited by
  `DATA_FRIEND_LOGIN`, each the sender's `DATA_FRIEND_IDENTITY` where
  §4.5 shows it and its messages, each message delimited by its
  `DATA_MESSAGE_GUID`, which with the sender names it for a report, and
  carrying `DATA_MESSAGE_BODY`, `DATA_MESSAGE_TIMESTAMP` and, where it was
  signed, the identity draft's `DATA_MESSAGE_SIGNED`; then approvals as
  groups with no messages and `DATA_ROSTER_STATE` `Accepted`; a page
  bounded to fit the frame limit;
- **Answer Message Request**, `DATA_FRIEND_LOGIN`, or for an identity
  guest `DATA_FRIEND_IDENTITY` alone, and `DATA_REQUEST_ACTION`:
  approve, delete, or end an approval;
- **Clear Message Requests** (§4.3), `DATA_SPAN_SINCE` and
  `DATA_SPAN_BEFORE` each optional, answered with `DATA_REQUEST_COUNT`,
  the message requests deleted, and `DATA_FRIEND_REQUEST_COUNT`, the
  friend requests declined;
- **Message Requests Changed**, a push carrying `DATA_REQUEST_COUNT`,
  the senders waiting, sent only to sessions that understand requests.

A period client clears its requests as `/requests clear
[newer|older <duration>]` to the system account (`system-account.md`),
everything if no span is given.

**Reactions** to instant messages, with the Reactions draft's bit 19
beside bit 6, are `reactions.md`'s: Send Reaction (710) on an instant
message names the conversation's other party, who is told it as a
change in Reaction Changed (711), or for a party with no session to
hear it, after the reply to the next Get Roster from a session with
bit 19.

**Replies** to instant messages, with the Replies draft's bit 18 beside
bit 6, are `replies.md`'s: IM Send (810) may carry `DATA_REPLY_TO`
naming a message of the conversation by its sender's login and guid,
which IM Deliver (811) carries to a session with bit 18, live or after
Get Roster, as it carries an ng instant message's naming a stored
private message; one naming any other message is dropped and the
message delivered.

What the classic wire says differently from the documents, on purpose:

- **Prices.** Every request of the family spends spam points as its
  nearest classic counterpart in mhxd's table, not at its catch-all, at
  which a roster read's receipts would be a ban (the table in
  `friends.rs`); a message, a block and an unblock, which name a Login,
  cost as much as Find User.
- **A block or an unblock of a Login nobody holds** is answered OK, so
  that neither confirms that a Login exists.
- **The message bound** advertised to a Mac Roman session is a third of
  `max_message_bytes`: the domain bounds UTF-8, which a Mac Roman byte
  can take three of, and an advertisement may be tighter than the bound
  but never looser.
- **Get Roster** sends as many entries as fit a frame in its reply and
  the rest as Roster Entries after it, as the extension allows.
- **Reasons.** A request past `request_messages` is refused `QueueFull`
  and an answer with no such request `AccountNotFound`, as the requests
  draft has them, where the ng wire says `request_full` and
  `no_such_request`. An 802 to an account the caller has blocked is
  refused with no reason code: the extension's `Blocked` is the other
  side's block.
- **What an entry carries.** Roster entries and presence changes carry
  no `FieldUserName` or `DATA_FRIEND_CAPABILITIES` yet, which the
  extension makes optional; a page of Get Message Requests carries
  `DATA_FRIEND_IDENTITY` only on an identity guest's group and its
  approval, to a session that negotiated bit 15, and no
  `DATA_MESSAGE_SIGNED`, which is the identity draft's, unnegotiated
  here; and, as on the ng wire, Get
  Message Requests delivers nothing, where the draft has it hand over
  what waits under the caller's approvals.
- **Bit 15 without bit 13.** Bit 15 is confirmed beside bit 6 to a
  client that offered bits 13 and 15, as portable friends §7 asks so
  that a client of the identity draft's first version is never sent an
  upgrade offer, and only where the session proved a device in the
  tunnel or may prove one with bit 14; bit 13 itself is never confirmed,
  since this wire carries no signed or sealed message yet. A session
  confirmed bit 15 is sent the fields, the upgrade offer's 804 and
  `DATA_FRIEND_IDENTITY` on its entries and requests from login on; its
  friendship acts, 833 and 834 among them, wait for its proof, and are
  refused with no reason code until then.
- **An upgrade offer waiting** goes after Get Roster's reply as an 804
  carrying it, since an entry has no field for it.
- **Friendship objects are paced as the ng wire weighs them**: Present
  Friendships and Get Friendships, which spend no spam points, and the
  offers, friendships and withdrawals 802, 803, 805 and 806 carry beside
  the spam points those spend, draw on a rate of their own, per account
  and per address, as Prove Device does, at the weights `hotline-ng.md`
  §7.5 gives them. A session that proved no device spends none of it on
  what the gate refuses, beyond 833's and 834's own weights. A request
  past it is refused whole, `RateLimited` with no delay, which this wire
  cannot carry, except a removal or a block, which pacing never holds
  up: its withdrawal is charged and taken whatever is left.
- **Replies of groups.** Present Friendships answers its withdrawals'
  groups before its friendships'. Get Friendships answers as many
  questions as fit a frame, in order, and leaves the rest unanswered, for
  the client to ask again; only a long run of rotation records comes
  near it.
- **A cursor** is the place of the next group in the listing, read
  whole again for each page, so a request that arrives or goes between
  pages can move what the next page starts with. Only the first page
  says, and resets, the dropped count.

**A client learns that a server takes requests** from the login reply,
as it learns buddy icons: a server that confirms `CAPABILITY_MESSAGING`
and takes requests advertises its message bound beside the extension's
limits (its Server Limits Advertisement), and one that sends no
`DATA_MAX_REQUEST_MESSAGES` takes none, so a client offers no requests
view and expects `NotFriends`.

**The numbers fogWraith has reserved**, for this document and
`proposals/portable-friends.md` together, asked for as one request (§8).
They are reserved, not adopted: the drafts that use them are his to
take or leave, and until he does, nothing here is the extension's.

| Kind | Name | Reserved, and type | In |
|---|---|---|---|
| Reason code | `Requested` | 17 | 810 (§4.2) |
| Reason code | `Withdrawn` | 18 | portable friends §7 |
| Reason code | `Stale` | 19 | portable friends §7 |
| Reason code | `Reset` | 20 | portable friends §4.3, §7 |
| Capability bit | `CAPABILITY_FRIENDSHIPS` | bit 15 (`0x8000`) | portable friends §7 |
| Transaction | Get Message Requests | 829 | above |
| Transaction | Answer Message Request | 830 | above |
| Transaction | Clear Message Requests | 831 | above |
| Transaction | Message Requests Changed | 832 | above |
| Transaction | Present Friendships | 833 | portable friends §4.3 |
| Transaction | Get Friendships | 834 | portable friends §4.2 |
| Field | `DATA_TAKES_REQUESTS` | `0x0650`, UInt16 | 808, beside `DATA_DISCOVERABLE`, and Get Message Requests' first page; an 808 may carry it without `DATA_PRESENCE_STATE`, changing the setting alone, since a state ends an Invisible set from another client |
| Field | `DATA_REQUEST_CURSOR` | `0x0651`, Binary | Get Message Requests and its reply |
| Field | `DATA_REQUEST_ACTION` | `0x0652`, UInt16: 1 approve, 2 delete, 3 end | Answer Message Request |
| Field | `DATA_REQUEST_COUNT` | `0x0653`, UInt32 | Get Message Requests, Clear Message Requests and Message Requests Changed replies, as each says |
| Field | `DATA_FRIEND_REQUEST_COUNT` | `0x0654`, UInt32 | Clear Message Requests' reply |
| Field | `DATA_SPAN_SINCE`, `DATA_SPAN_BEFORE` | `0x0655`, `0x0656`, UInt64, Unix seconds | Clear Message Requests |
| Field | `DATA_MAX_REQUEST_MESSAGES` | `0x0625`, UInt32 | Login reply, in the limits sub-block: `request_messages`; absent when the server takes no requests |
| Field | | `0x0657` | kept spare |
| Field | `DATA_FRIEND_OFFER`, `DATA_FRIENDSHIP`, `DATA_FRIEND_WITHDRAW`, `DATA_FRIENDSHIP_HASH`, `DATA_IDENTITY_ROTATION` | `0x0658`–`0x065C`, Binary | portable friends §7 |

Device proof (portable friends §3) is not messaging's and is reserved
on its own, as a standalone extension, since sealed messages, portable
friendships and the server link's user keys draft all need a classic
session that proved a device: capability bit 14 (`0x4000`),
transactions 1020 Get Device Challenge and 1021 Prove Device, and
fields `0x0420` `DATA_PROOF_HOST`, `0x0421` `DATA_SERVER_CHALLENGE`,
`0x0422` `DATA_DEVICE_PROOF`, `0x0423` `DATA_DEVICE_CERT` and `0x0424`
`DATA_USER_CARD`.

**Asked of fogWraith**, beside the numbers:

1. to adopt the numbers above, which he has reserved;
2. to comment on message requests, as an optional section of the
   extension or a companion draft;
3. to accept the deviations a client other than ours depends on:
   `Requested` on a successful 810, `AccountNotFound` for a block on
   810, an upgrade offer not answered `AlreadyFriends`, and a `Removed`
   801 carrying a withdrawal (`proposals/portable-friends.md` §4.2);
4. to take portable friends' §4 and §7 as the identity draft's second
   version;
5. to take device proof (portable friends §3) as an extension of its
   own, which the identity draft and the user keys draft cite.

**What an existing client sees.** Everything asked is opt-in: a client
that sets no new capability bit, sends no new field and never lists
requests is answered as the extension answers it today, and is sent
nothing it has not seen before. Requests pass only from a client that
understands them to an account whose client sent
`DATA_TAKES_REQUESTS` 1 (§4.1);
portable friendships go only to sessions that negotiated
`CAPABILITY_FRIENDSHIPS`; Prove Device changes only the session that
sends it. Two things an existing client can notice are asked as what a
server MAY or SHOULD do, with replies the extension already has: a
block read as `AccountNotFound` at 810, which is the extension's own
SHOULD at 802 carried to 810, and the friend-request bounds of §4.4,
under which a held request reads to its sender as one never answered.
The hxd-ng policy below (§8) is not asked of anyone.

**The ng wire**: the friend family in the JSON protocol, the same
operations and states under the ng spellings, specified as the
`messaging` capability in `hotline-ng.md` §7.5, which is normative for
it. In brief:

- a session declares the family with `messaging` at login, and only
  then, or once it sends one of the family's requests, is it sent the
  family's events, so an ng client that never asks sees the wire as it
  was;
- `friends`, `friend_add`, `friend_respond`, `friend_remove` and
  `friend_alias` are 800, 802, 805, 803 and the alias; `presence` is
  808, `takes_requests` and `discoverable` beside the state and text
  as 808 carries them; `find_user` and `user_profile` are 822 and 825;
  `receipt` and `typing` are 812 and 813; and the events `friend`,
  `friend_request`, `presence`, `im`, `receipt` and `typing` are 801,
  804, 809, 811, 812 and 813;
- an instant message is sent as a `msg` by `to_login`, which §4.1
  routes, answered for a request `{ "queued": true, "requested": true }`
  (§4.2) and for an instant message with `im: true` and its `guid`,
  with its new refusals `not_friends`, `request_full` and `roster_full`,
  and `quota_exceeded` and `no_such_user` as they are;
- `requests` `{ cursor? }`, `request_answer` `{ login, action }` and
  `requests_clear` `{ since?, before? }` (§4.3), with the event
  `requests_changed` `{ count }` to sessions that understand requests.

Still owed on the ng wire: §10's `ignore`, `unignore`, `ignores`,
`ignores_changed` and the `user` object's `ignored`, built after IM3.
`system-account.md` §3 is owed `/requests clear`, `/ignore`,
`/unignore` and `/ignores`, and `/block` and `/unblock` moving onto the
relationship store.

---

## 8. In hxd-ng

Each stage is a branch with tests, in the house style.

1. **IM1, the store.** The relationship store (§3): its trait, the
   in-memory store and SQLite's with a migration that moves the inbox's
   block list into it, under one conformance suite with the rename,
   linking and rotation cases in it; friendships and approvals with
   their ids; requests, the ledger and holds (§4.4); per-account status
   text, `discoverable`, taking requests and when a session last opted
   in, and profile; the inbox's friendship column.
2. **IM2, the domain.** `Core`'s friend operations, telling both
   parties' sessions; presence summed across a login's sessions; the
   Invisible rule; discovery that shows non-friends no presence; IM Send
   onto the inbox, `delivered_at` at the ack, drained at Get Roster and
   gated in the store (§5); requests, approvals and their bounds (§4),
   `/msg <login>` among them; push (§5); the lifecycle calls of §6, with
   `account_delete` purging; `message.friendship` re-stamped from the
   ids a claim or rotation merged, and a friendship merged beside a
   block ended, both parties told. Unit-tested against the in-memory
   store.

   **IM2b**, what IM2 leaves open: suspension on a revoked
   `AccessMessaging` (§6); User Search (823); unlinking telling the
   friends `Removed`;
   `max_offline` on held rows; `max_sessions_per_login` eviction; a request
   answered once its ledger row is written, the rest off its path;
   clearing in bulk as one transaction; a merge's re-stamp of
   `message.friendship` in the transaction that merged, so a failed
   one is not lost; `account_delete`'s purge safe against a send in
   flight, the deleting session and a store that fails; a signed
   request's id held to one content by the ledger; a link
   made while the account has sessions re-keying them, or ending them;
   and a message by login reaching every eligible session of the account
   when their reads differ and the backlog passes `deliver_at_flush`,
   where today a row in one session's batch is stamped delivered for
   the mailbox and the other session never reads it, closed by
   delivery tracked per session or a stamp deferred until each has
   been handed the row.
3. **IM3, the ng wire and hx-ng.** The friend family and requests in the
   JSON protocol (`hotline-ng.md` §7.5) and their `request_weight`s,
   with two of IM2b's: the `[messaging]` section, its `max_offline`,
   `offline_retention_days` and `max_sessions_per_login` aside, and the
   binary's presence flush task. hx-ng gains a friends list and a
   requests view. This is where the design is first used end to end, by
   a client we control.
4. **IM4, the classic wire.** §7's classic half, requests under the
   numbers IM5 had reserved. The 800-block in `hxproto` in hx-libs
   first, then GtkHx's buddy list. Checked against Janus where it can
   be run, and against Tagban's Hotline Instant Messenger where a Mac is
   to hand. The server's half is built, driven by `hxproto`'s builders
   and parsers in `crates/hxd/tests/friends_classic.rs`; the buddy list
   and those checks are still to come.
5. **IM5, upstream**, before IM4 rather than after it. Message requests
   sent to fogWraith early, as a draft for his input, with §7's numbers
   and asks in one request together with
   `proposals/portable-friends.md`'s, so that IM4 waits on nothing else.
   What is sent is rewritten server-neutral first, in the extension's
   style: its `Messaging.*` settings with defaults in place of
   `[messaging]` and `[limits]`, and none of `Core::`, the inbox, the
   system account or the stages.

Calls (818–821, with a guest list on each call's room enforced at
Join Voice Room on both wires) and the user-to-user file relay
(814–817, each side's transport protection ended separately) follow,
the relay after the files work it depends on.

Buddy icons (827, 828) are the avatar the account already has
(`avatars.md`): setting one is setting the avatar, on either wire, and
`DATA_BUDDY_ICON_HASH` names the stored image, so there is one picture
per account rather than two to keep in step. They follow IM4.

**What it costs**, and how each stage is built to keep it small:

- **Presence fans out.** One change is an 809 to every session of every
  friend, a roster of hundreds each, and a login storm is many at once.
  Friends are found from an index held in memory by mailbox, never the
  store, and a burst of changes from one session is announced once with
  its final state, as voice's mute flips are (IM2).
- **A fingerprint finds an account by scanning the accounts directory**
  in `hxd-auth-file` today, and every delivery, request and
  presentation to an identity asks it. IM1 gives the lookup an index,
  kept in step with linking and unlinking.
- **The delivery gate is on every inbox read** (§5), counts and badges
  included. The live friendship and approval ids a mailbox may receive
  on, and the senders its unlapsed `messages` and `all` ignores hold,
  are indexed with its rows, so the gate is a join, not a check per row
  (IM1).
- **The ledger grows with what is sent**, a flood included, though the
  bounds of §4.4 keep it finite. It is indexed by sender and time and
  by address and time, so a rolling day is a range, and the cleanup
  (§3) reclaims it (IM1).
- **Ignored chat** is filtered by ng clients themselves, by the
  roster's `ignored`, and by the server only for classic sessions
  (§10), so the relay's path is the same for every ng session.

**Settings**: a `[messaging]` section with the extension's settings
(`enabled`, off by default; `max_roster`; `max_message_bytes`, at most
what one classic field carries beside the queued stamp, and with twice `request_messages`,
what the guests' group holds, no more than one page of Get Message Requests holds;
`offline_retention_days`; `max_offline`, aligned with `[inbox]`;
`max_sessions_per_login`, default 0, unlimited) and the requests'
(`request_messages`, `requests_per_day`, `max_requests`,
`max_friend_requests`, `request_retention_days`, `request_secret`,
the file the per-address key's secret is kept in, and
`queue_identity_guests`, off by default, whether an approved identity
guest's messages wait for a recipient that is not there, and
`unlinked_retention_days`, 0 by default, never, after how long an
identity no account links has its friendships ended and the rest but its
blocks and withdrawals retired), with
`requests_per_address` under `[limits]`.

**Deliberate deviations from the extension**, in two groups. The first
is proposed upstream (§7), each opt-in or a server's MAY; the second is
hxd-ng's own policy and is not.

*Proposed upstream:*

- **Message requests** (§4): from a session that understands them,
  having sent `DATA_TAKES_REQUESTS` in 808 or listed them, to an
  account that takes them, having had a 1 from a session, an 810 to a
  non-friend succeeds with `Requested` instead of failing
  `NotFriends`; and an 810 to an account that has blocked the sender
  fails `AccountNotFound`, as Find User does, instead of `Blocked`,
  carrying to 810 the extension's SHOULD at 802.
- **Approvals** (§4.6): sends answered `OfflineQueued` even when a live
  session took them, `Delivered` receipts not forwarded, and approvals,
  and ignores of someone who is no entry (§10), counted toward
  `MaxRosterSize` though they are not roster entries, so a client that
  knows nothing of them can be told `RosterFull` below the roster it
  sees. A `Blocked` entry does not count toward it, since the account it
  names can add another by unlinking (§6).
- **Friend requests** (§4.4), as a server MAY bound them: one from a
  held sender, or past the recipient's `max_friend_requests`, is
  dropped, no 804 sent, though it is answered `PendingOut`; a
  `PendingIn` does not count toward the recipient's `MaxRosterSize`, so
  an 805 that accepts at the cap is refused `RosterFull`; an unanswered
  request lapses, where the extension's never do; and two crossing
  requests accept each other from a session that understands requests
  (§3).
- **Sealed messages** (§4.1): refused to anyone but a friend, where the
  identity draft would carry one to anyone holding the certificate.

*hxd-ng's policy, not proposed:*

- **Account addressing** (§4.1): once messaging is on, an ng `to_login`
  or a classic `/msg <login>` to a non-friend holding `AccessMessaging`
  makes a request or is refused, where it used to go to the inbox from
  anyone not blocked; a classic one makes a request from an account
  without the bit too, and a guest's on either wire makes one or is
  refused.
- **Sessions.** The extension says a server that bounds a Login's
  sessions evicts the oldest rather than refusing the login. `[limits]`
  refuses: past `connections_per_account`, and for logins faster than
  `reconnect_seconds` once past it, on both wires and for every account
  with a password or an identity, because it bounds what one account
  costs the server, whether or not it uses messaging.
  `max_sessions_per_login` evicts as the extension says, and is useful
  only below `connections_per_account`; past that, the refusal is ours.
- **Draining** (§5): IM Send rows drain at 800 at most
  `deliver_at_flush` at a time, where the extension drains the whole
  queue.
- **`AccessMessaging` revoked** suspends an account's friendships where
  the extension deletes them (§6).

Gating queued messages at delivery (§5) is an addition the extension
does not mention rather than a deviation from it.

**Deliberate deviations from the identity draft.** Relationships are
keyed by fingerprint where the account has an identity (§3), where the
draft keys roster rows by Login, so that a relationship survives a
rename; unlinking ends them (§6).

---

## 9. Security and privacy

- **What a request tells its sender.** One answer, `Requested`, whether
  the request was stored, held or dropped and whether the recipient is
  online, has looked, has lapsed or never will, and no receipt, typing
  or presence until an approval or a friendship (§4.2). The bounds,
  the daily quota and retries are all answered from the ledger of what
  was sent, so their refusals say nothing of what the recipient did, and
  every outcome writes the same ledger row (§4.4). Whether an account
  takes requests at all is visible to anyone, as `discoverable` is.
- **A block reads as a missing account** on every request that names an
  account (§4.1), as Find User already answers it, between accounts
  holding `AccessMessaging`; to a blocker without it, a `to_login`
  keeps `blocked`, which shows the bit, though Find User shows it
  anyway. A `msg` to a uid
  keeps `private-messages.md` §11's named `blocked`: the uid is someone
  visibly present, so the block is account addressing's to hide, not
  the user list's.
- **A request costs the recipient little.** It raises no notification,
  takes no place in the mailbox, and is bounded per sender, per address,
  per day and per recipient, and a delete, a decline or a removal holds
  the sender (§4.4). A recipient who wants none turns them off.
- **An approval is narrower than a friendship.** Messages and read
  receipts pass; presence, profile, capabilities, typing and `Delivered`
  receipts do not, and every send is answered as queued (§4.6).
- **An ignore is not invisible.** It sends the other nothing, but anyone
  under a `messages` ignore who sees the ignorer online, a friend or a
  stranger sending a `msg` by uid, sees every message answered as
  queued, no receipt come back, and a sealed one refused (§10).
- **Moderation.** A request is an inbox row like any other, listed with
  its inbox id, so reporting one goes through the inbox's reporting path
  (`moderation.md` §4.2), and an operator sees the sender as for any
  message.

---

## 10. Ignore

A block ends a friendship, and from a client that sends a withdrawal
ends it everywhere it is presented (`proposals/portable-friends.md`
§4.3), because a block is a stronger act than a removal, and a removal
already does. A person who wants someone out of sight on one server
without ending anything ignores them instead: a state of the ignorer's
own row (§3) that applies on this server alone, sends the other
nothing, and leaves any friendship or approval standing. It is not
invisible (§9), and someone who must not be seen to ignore blocks
instead.

An ignore is in one mode at a time:

- **`messages`**: their IMs, private messages and requests are held by
  the store's gate (§5), kept out of the inbox, its counts and the
  notify seam, and delivered if the ignore is lifted within retention,
  as a suspended friendship's are. A sealed message, which is never
  stored, is answered as for a recipient with no session that can take
  it, and their typing (813) is dropped, so the ignorer is never told of
  a message that does not come.
- **`presence`**: their presence is not reported to the ignorer, who
  reads them as Offline, as for Invisible, in 800, 809 and their ng
  counterparts. The other still sees the ignorer's.
- **`chat`**: their lines in public chat and in rooms are hidden from
  the ignorer. An ng client hides them itself: the `user` object of
  each of their sessions on the ignorer's roster carries
  `ignored: { mode, until? }`, sent to the ignorer alone, in `users`,
  `user_joined` and, when an ignore is set or lifted, `user_changed`,
  so the client filters by uid and the relay serves every ng session
  one line alike. The server filters only for a classic session, which
  cannot, from a set held on the session and loaded at login, and a
  session that ignores nobody's chat skips the check, and in `history`
  replies to the ignorer, whose lines name no uid (`chat-history.md`
  §7), by the line's sending account; a reply is not the relay's
  fan-out, so that costs the relay nothing.
- **`all`**: the three together.

Setting a mode replaces the one before. An ignore may be given a
duration, and is kept until it is lifted if it is not. The row stores
when it lapses, and an ignore found lapsed (§3) is lifted as an
`unignore` lifts it: what it held is released (§5) at the next drain
rather than the moment it lapses, and what outlived retention while
held is gone, as it would be after a lift by hand. A lapse sends
nothing: a client and a classic session's set compare `until` with the
time, as the store does, and a presence-ignored friend's presence is
whole again at the client's next roster read. Setting an ignore again
replaces its duration too, so an ignore made permanent loses its lapse
and one given a new duration counts from then. An ignore of someone
who is otherwise no entry counts toward the ignorer's `MaxRosterSize`,
which bounds the ignores and the classic
session's set.

A period client reaches it as `/ignore <who> [mode] [duration]` (`all`
if no mode is given; a duration such as `30m`, `12h` or `7d`),
`/unignore <who>` and `/ignores`, beside `/block` in the system
account's commands (`system-account.md`). On the ng wire:

- `ignore` `{ uid | login, mode, seconds? }`, exactly one of `uid` and
  `login` as for `block`, answered `{}`, or refused `roster_full`, or,
  by login alone, `no_such_user` as Find User answers (§4.1, step 1);
- `unignore` `{ uid | login | fingerprint }`, answered `{}`;
- `ignores`, answered `{ ignores: [{ login?, fingerprint?, uid?, mode,
  until? }] }`, `uid` for a ghost's or a guest's;
- the event `ignores_changed` `{ ignores }`, the whole list, to the
  ignorer's sessions when an ignore is set or lifted, from any device or
  either wire.

An ignore of a ghost or of a guest stays on the ignoring session, as a
ghost's block does (§3), since there is no account to key a row by,
or, for a guest, one that every guest shares, and lapses with it if the
session ends first. It is built after IM3, on both wires.

---

## 11. Later versions

- **Requests across links.** A ghost cannot send an IM in this version.
  Whether a link extension should carry requests from a peer's users,
  and whose bounds hold them, waits for presence across links
  (`proposals/portable-friends.md`, PF5).
