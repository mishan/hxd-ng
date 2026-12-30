# Running hxd-ng in Docker

The image in the repository's `Dockerfile` is for operators: `hxd`,
`hlid` and `hlrelay` on Debian slim, running as an unprivileged user
(uid 10001), with every piece of state in one volume and the
configuration taken from environment variables. It is meant to sit
behind a TLS-terminating reverse proxy — nginx, Caddy, or whatever
already fronts the host — because the ng port speaks plaintext HTTP and
WebSocket ([hotline-ng.md](hotline-ng.md)).

It runs the server unless told otherwise. `HXD_MODE=relay` runs
`hlrelay` instead, in front of a classic server that is not hxd-ng
([relay mode](#relay-mode)).

## Quick start

Every merge to `main` publishes the image for linux/amd64:

```sh
docker pull ghcr.io/mishan/hxd-ng:latest
docker run -d --name hxd-ng --restart unless-stopped \
  -v hxd-ng:/var/lib/hxd-ng \
  -p 5500-5501:5500-5501 \
  -p 127.0.0.1:5700:5700 \
  -e HXD_NAME="My Hotline Server" \
  -e HXD_IDENTITY_HOSTS=hl.example \
  -e HXD_NG_TRUSTED_PROXIES=127.0.0.1,::1,gateway \
  -e HXD_ADMIN_LOGIN=admin -e HXD_ADMIN_PASSWORD='change me' \
  ghcr.io/mishan/hxd-ng:latest
```

Tags are `latest` and `sha-<commit>` from main, and `X.Y.Z` and `X.Y`
for each release; pin a version or a `sha-` in anything that should not
change under you. `docker build -t hxd-ng .` builds the same
image from a checkout (see [Building](#building)).

Then put [`docker/nginx.conf`](../docker/nginx.conf) in `/etc/nginx/conf.d/`
with your host name and certificate, and reload nginx. Classic clients
connect to port 5500; ng clients to `wss://hl.example/`.
[`docker/compose.yaml`](../docker/compose.yaml) is the same thing for
Compose, and names the container `hxd-ng` so the commands below work
with either. It runs the published image, so it can be copied anywhere
on its own; uncommenting its `build:` lines builds a checkout instead.

`gateway` in `HXD_NG_TRUSTED_PROXIES` is what lets nginx on the host
vouch for its clients; [the proxy](#the-proxy) says why it is needed and
when it is dangerous. Leave it out when no proxy runs on the host.

## Where things live

The paths inside the container are fixed; where they come from on the
host is the operator's choice.

`-v hxd-ng:/var/lib/hxd-ng` in the quick start is a **named volume**:
`hxd-ng` there is a name, not a directory, and Docker keeps the data in
its own storage (`docker volume inspect hxd-ng` shows where). It needs
nothing done first, and it is what `docker/compose.yaml` uses. To keep
the state in a directory on the host instead, bind-mount one — a source
with a `/` in it is a path. The examples in this document all use one
layout under `/srv/hxd-ng`:

| On the host | In the container | What | Mounted |
|---|---|---|---|
| `/srv/hxd-ng/data` | `/var/lib/hxd-ng` | All state: the SQLite store, which holds the accounts, the HOPE key their passwords are sealed under, kept apart from it, the rooms file, news blobs, the identity, VAPID and self-signed TLS keys, the secret guests' news is counted under, the one requests' addresses are counted under, and a registrar's keys and its envelope secret. | Always, or the named volume instead. |
| `/srv/hxd-ng/etc` | `/etc/hxd-ng` | A config file of the operator's own. | Only for [a mounted config](#configuration). |
| `/srv/hxd-ng/tls` | `/etc/hxd-ng/tls`, read-only | A certificate and key from a CA. | Only for [TLS certificates](#tls-certificates). |
| `/srv/hxd-ng/files` | `/srv/files` | The file area, with `HXD_FILES_ROOT=/srv/files`. | Only for files. |

A directory the server writes to must exist and be owned by uid 10001,
which is who the server runs as:

```sh
install -d -o 10001 -g 10001 -m 0700 /srv/hxd-ng/data
docker run -d --name hxd-ng --restart unless-stopped \
  -v /srv/hxd-ng/data:/var/lib/hxd-ng \
  ...
```

and the same for `files` if it takes uploads. `tls` only needs to be
readable by 10001.

## Ports

| Port | Protocol | Through the proxy? | What |
|---|---|---|---|
| 5500 | TCP | no | Legacy Hotline. 1.x clients have no TLS; publish it directly. |
| 5501 | TCP | no | HTXF file transfers, with `HXD_FILES_ROOT` or `HXD_BANNER_FILE`. |
| 5600 | TCP | no | Legacy Hotline over TLS, with `HXD_TLS_CERT` or `HXD_TLS_SELF_SIGNED`, for clients that speak it (GtkHx, Hotline Navigator). hxd terminates this TLS itself. |
| 5601 | TCP | no | HTXF over TLS, with TLS on and `HXD_FILES_ROOT` or `HXD_BANNER_FILE`. |
| 5504 | UDP | no | Voice and video media, with `HXD_VOICE_ADVERTISE`. |
| 5700 | TCP | **yes** | The ng WebSocket, the `/trtp` tunnel, discovery, identity, media and file downloads. |

The container listens on these (the ng port on `HXD_NG_BIND`; with
`HXD_CLASSIC=off`, on it and the voice port alone); choose the public
side with `-p`. Keep the legacy and HTXF ports adjacent on the public
side too, since a classic client finds the transfer port by
adding one to the port it connected to: `-p 6500-6501:5500-5501` works,
`-p 6500:5500 -p 5501:5501` does not, and the same holds for 5600 and
5601. The voice port is free: clients send media to the addresses
`HXD_VOICE_ADVERTISE` names, so publish `-p 6504:5504/udp` and advertise
port 6504 to match.

**Voice from the LAN as well as the internet.** A server behind NAT
advertises its WAN address, and a client on the same LAN then has to
reach it through the router's hairpin NAT, which many routers do for
TCP but not for UDP: the call connects from outside and stalls from
inside. Offer the LAN address too. With the default wildcard bind the
server cannot tell which of two IPv4 addresses a datagram arrived on,
and hxd refuses the pair, so bind the LAN address itself — under
`--network host`, where the container has the host's addresses:

```sh
-e HXD_VOICE_BIND=192.168.1.10:5504 \
-e HXD_VOICE_ADVERTISE=203.0.113.5,192.168.1.10
```

Clients try every address offered and keep the one that answers. Those
outside also see the LAN address, which is harmless. On a bridge
network the container's own address is Docker's, not the LAN's, so this
needs host networking.

Publish 5700 on loopback only (`127.0.0.1:5700:5700`), so the proxy is the
only way in. The proxy is trusted to say who each client is, and anyone
who can reach the port around it can claim to be anyone.

**IPv6 clients and bans.** With Docker's default userland proxy, a
connection that reaches a published port over IPv6 is relayed into the
container's IPv4 network from the gateway address. Every IPv6 classic
client then shares one address, so banning one bans them all, and the
per-address limits count them together. Either set `"userland-proxy":
false` in `/etc/docker/daemon.json` or give the container's network IPv6
(`enable_ipv6` on a Compose network) so the real addresses arrive.

## The proxy

nginx needs the WebSocket upgrade, a long read timeout, the `Host` header,
`X-Forwarded-For`, and one line that matters for security: it must
**drop any `X-Hotline-Client-Cert` header a client sends**, because hxd
believes that header from a trusted proxy. `docker/nginx.conf` does all
of it. Caddy's `reverse_proxy` does the first four by itself; add
`header_up -X-Hotline-Client-Cert`, or set it from the client certificate
as in [hotline-ng-auth-rationale.md](hotline-ng-auth-rationale.md) §6.1.

Behind a proxy every ng connection comes from the proxy's address, so hxd
has to be told which addresses are proxies or every user shares one
address — one ban, one detached-session allowance.
`HXD_NG_TRUSTED_PROXIES` lists them, and defaults to loopback alone. The
addresses in it are believed about two things: the client's address in
`X-Forwarded-For`, and the client's device key in `X-Hotline-Client-Cert`.
List proxies and nothing else
([hotline-ng-auth-rationale.md](hotline-ng-auth-rationale.md) §6).

A proxy on the host reaches a published port through Docker, which
connects to the container from the network's gateway. The value `gateway`
stands for that address, and trusting it is an explicit choice because
the gateway is not only the proxy:

- **Never publish 5700 beyond loopback while trusting the gateway.**
  Published on a public address, clients arriving through Docker's
  userland proxy — every IPv6 client — come from the gateway too, and
  any of them can then claim another client's address or device key.
- With `--network host` there is no Docker gateway: the container's
  default route is the host's, so `gateway` would trust the LAN router.
  Leave it out there; nginx on the host reaches hxd from `127.0.0.1`.

The entry point logs the address `gateway` resolved to at each start. A
proxy in another container on a user-defined network arrives from its
own address instead: set the variable to that address, or to the
network's subnet if nothing but proxies and hxd-ng is on it.

## Configuration

At every start the entry point writes a config file from the variables
below to `/run/hxd-ng/hxd-ng.toml` and runs `hxd` with it, so reconfiguring
is changing a variable and recreating the container. Paths inside it are
all under `/var/lib/hxd-ng`.

For anything the variables don't reach, there are two ways out:

- `HXD_EXTRA_CONFIG=/path/to/fragment.toml` appends a file to the
  generated config. It may add sections the variables don't write —
  `[registrar]`, `[news.notify]`, `[media.rate]`, `[[news.feed]]` — but not repeat one they
  do, which TOML refuses. Every key in it must sit under a section
  header: the fragment lands after whichever section was written last,
  so a key before its first header would join that one, and the entry
  point refuses the file instead. It is copied in at start, so an edit to it
  takes a restart (`docker compose restart`): SIGHUP re-reads the
  generated file, which still holds the old fragment.
- **A mounted config file wins outright.** When `/etc/hxd-ng/hxd-ng.toml`
  exists (or the file `HXD_CONFIG` names), it is used as it is and the
  variables are ignored. Relative paths in it resolve against
  `/var/lib/hxd-ng`. [operating.md](operating.md#configuration-reference) documents
  every key. hxd's own defaults apply to what it leaves out, and those
  are not the container's: `[ng]` binds `127.0.0.1:5700` unless the file
  says otherwise, which nothing outside the container can reach, so set
  `bind = "0.0.0.0:5700"` there, and it must name `[store] path`. Keep `[rooms] file` relative, or under
  `/var/lib/hxd-ng`: the server writes room ids and topics to it, so it
  belongs with the rest of the state.

  `hxd identity revoke` edits the file in place: it writes
  `hxd-ng.toml.revoke` beside it and renames that over the original. So
  mount the **directory**, writable by uid 10001
  (`-v /srv/hxd-ng/etc:/etc/hxd-ng`, with `chown 10001:10001` on it), not
  the file alone: a single-file bind mount cannot be renamed over, and
  the image's own `/etc/hxd-ng` is not the server's to write.

Switches take `on` or `off` (or `true`/`false`, `yes`/`no`, `1`/`0`).
Where the tables below give a default, it is the container's; hxd's own
default applies where they don't, and hxd's differ from the container's
for `HXD_NG`, `HXD_IDENTITY`, `HXD_INBOX`, `HXD_HISTORY`, `HXD_NEWS` and
`HXD_MEDIA`, which the image turns on. A variable set for a feature that
is off (`HXD_VIDEO` without voice, say) is reported and ignored.

### Server

| Variable | Default | |
|---|---|---|
| `HXD_NAME` | `hxd-ng` | The server name clients show. |
| `HXD_CLASSIC` | `on` | The classic wire: 5500, 5501, the TLS ports and the `/trtp` and `/htxf` tunnels. Off, the server serves ng clients only and never offers the classic login, whose password is a plaintext equivalent; it needs `HXD_NG`, and refuses `HXD_TLS_CERT`, `HXD_TLS_KEY`, `HXD_TLS_SELF_SIGNED` and `HXD_TRACKERS` ([operating.md](operating.md#ports-and-the-network)). |
| `HXD_COALESCE` | `off` | One person's sessions as one user on both wires: an account's sessions logged in as its linked identity or with its password, or those of an account whose file says `personal` ([operating.md](operating.md#persons)). |
| `HXD_AGREEMENT_FILE` | `/var/lib/hxd-ng/agreement.txt` when it exists | The agreement shown at login (UTF-8). |
| `HXD_BANNER_FILE` | | A JPEG, GIF or PNG of at most 1 MiB, mounted into the container, shown to clients as the server banner. Publish 5501 for classic clients to fetch it; ng clients fetch it over 5700. `docker exec hxd-ng sh -c 'kill -HUP 1'` re-reads it. |
| `HXD_BANNER_URL` | | With `HXD_BANNER_FILE`, where a click on the banner goes. Alone, where clients fetch the banner from. |
| `HXD_BAN_TIME` | 1800 | Seconds a kick-with-ban holds the person, and their address unless `HXD_LIMITS_EXEMPT` holds it. Kept in the database across restarts. |
| `HXD_LOGIN_TIMEOUT` | 10 | Seconds a connection has to log in. |
| `HXD_HOPE` | on | HOPE, the secure login, on the plain classic port (`docs/hope.md`). A client that does not speak it never notices. |
| `HXD_HOPE_REQUIRE_CIPHER` | off | Refuse a HOPE login with no cipher in common, rather than check its password and go on in plaintext. |
| `HXD_CONNECTIONS_PER_ADDR` | 5 | Connections one address may hold at once, on both wires together, until they log in; 0 for no limit. Past it a connection is closed unanswered on the classic ports and refused with HTTP 429 on 5700. A connection that logs in as an account with a password or a linked identity counts against `HXD_CONNECTIONS_PER_ACCOUNT` from then on instead, so the many people a mobile carrier puts behind one address are not refused for each other; a guest's goes on counting here. |
| `HXD_CONNECTIONS_PER_V6_48` | 20 | Connections the /64s of one IPv6 /48 may hold at once between them, each still held to `HXD_CONNECTIONS_PER_ADDR`, until they log in; 0 for no limit. Refused as one past its address's is. IPv4 has no wider count. |
| `HXD_RECONNECT_SECONDS` | 2 | Once an address has made that many connections in a burst (5 when `HXD_CONNECTIONS_PER_ADDR` is 0), how long it waits for each new one; 0 for no limit. An account is held to the same rate past a burst of `HXD_CONNECTIONS_PER_ACCOUNT`, from wherever it logs in, and a login costs both its address and its account a connection, so it goes no faster than the slower of the two. |
| `HXD_CONNECTIONS_PER_ACCOUNT` | 10 | Connections one account with a password or a linked identity may hold at once once they have logged in, from wherever they come (exempt addresses included); 0 for no limit. A login past it is refused with a reason on either wire. A detached ng session holds none. |
| `HXD_LIMITS_EXEMPT` | `127.0.0.0/8,::1` | Addresses and blocks the per-address limits in this table do not apply to, `gateway` standing for the network's gateway; the flood limits are a user's, and hold everywhere. Setting it replaces the default rather than adding to it, so keep loopback when adding to it: `127.0.0.0/8,::1,gateway`. When clients reach the container through Docker's userland proxy they all arrive from the gateway and would share one address's limit, classic clients and ng ones alike: exempt `gateway` then ([operating.md](operating.md#nat-cgnat-ipv6-and-proxies)). |
| `HXD_CHAT_LINES`, `HXD_CHAT_SECONDS` | 20, 5 | Chat lines one user may send in each window of that many seconds before being kicked for flooding; 0 lines for no limit. |
| `HXD_SPAM_POINTS`, `HXD_SPAM_SECONDS` | 100, 5 | Spam points one user may spend in each window of that many seconds, every request costing what mhxd charges it, before being kicked and banned for `[server] ban_time` as a kick-with-ban bans: the person (the account, or the identity a guest proved) and the address, the person alone when that address is in `HXD_LIMITS_EXEMPT`, and a plain guest on an exempt address only kicked; 0 points for no limit. |
| `HXD_PRIVATE_CHATS_PER_USER` | 16 | Private chats one session may have opened and still open; 0 for no limit. Counted per session, so a user with several sessions is bounded by `HXD_PRIVATE_CHATS`. |
| `HXD_PRIVATE_CHATS` | 4096 | Private chats open on the whole server; 0 for no limit. |
| `HXD_NG_REQUESTS`, `HXD_NG_REQUEST_SECONDS` | 40, 2 | Request weight one ng session may spend at once, earned back over that many seconds; past it a request is answered `rate_limited` with how long to wait. 0 for no limit. |
| `HXD_NEWS_POSTS`, `HXD_NEWS_POST_SECONDS` | 10, 300 | News posts one account may make at once, earned back over that many seconds; past it an ng post is answered `rate_limited`. 0 for no limit. |
| `HXD_FOLDERS`, `HXD_FOLDER_SECONDS` | 500, 5000 | Folders one account may make at once, by New Folder or a folder upload, earned back over that many seconds. 0 for no limit. |
| `HXD_LOGIN_FAILURES`, `HXD_LOGIN_FAILURE_SECONDS` | 10, 30 | Wrong passwords one address may give for one login, on any wire, before its password logins as that login are refused until it earns one back, one every that many seconds; 0 failures for no limit. Someone guessing at one account locks out that account from their address, and nobody else behind it. |
| `HXD_LOGIN_FAILURES_PER_ADDR` | 50 | Wrong passwords one address may give for every login together, earned back at the same rate, before all its password logins are refused; 0 for no limit. The ceiling that keeps one address from guessing across every account. |
| `HXD_HTTP_CONNECTIONS_PER_ADDR` | 16 | Connections one address may hold to the ng port, whatever they carry; 0 for no limit. Past it a connection is closed unanswered. A trusted proxy's connections are not counted per address. |
| `HXD_HTTP_CONNECTIONS_PER_V6_48` | 64 | Connections the /64s of one IPv6 /48 may hold to the ng port between them; 0 for no limit. |
| `HXD_NG_CONNECTIONS` | 4096 | Connections everyone together may hold to the ng port; 0 for no limit. Keep it below the container's descriptor limit, less a few: addresses in `HXD_LIMITS_EXEMPT` are kept places past it. |
| `HXD_CHALLENGES_PER_MINUTE` | 30 | `POST /identity/challenge` one address may make a minute; 0 for no limit. |
| `HXD_AVATAR_FETCHES_PER_MINUTE` | 600 | `GET /avatars/{id}` one address may make a minute, and as many `GET /emoji/{hash}` apart; 0 for no limit. |
| `HXD_LOGINS_IN_FLIGHT` | 32 | Logins the server works on at once, a quarter of them from one address at most. Past it a login is refused as busy and its user tries again, rather than every login slowing down together. |
| `HXD_QUEUE_BUDGET_MB` | 128 | MiB the server may queue for its clients, all together. Past it, the clients furthest behind are dropped. The allocator holds a few times this, so keep it to a fraction of the container's memory. |

### First administrator

| Variable | |
|---|---|
| `HXD_ADMIN_LOGIN` | Makes the account, with every access bit, on the first start that does not find it. Logins are case-insensitive, so it is made in lower case. |
| `HXD_ADMIN_PASSWORD` | Its password. Needed only by the start that makes the account. |
| `HXD_ADMIN_PASSWORD_FILE` | Or read the password from a file — a Docker or Swarm secret. |
| `HXD_GUEST` | `on`: a fresh volume gets the guest account, as hxd gives one on its own. `off` leaves guests out (`[store] guest = false`). Read only by a fresh volume's first start. |

The account is made once and never touched again, so a password changed
since stays changed, and once it exists the password variable can be
removed. The entry point imports it with `hxd account import --init`
(making a fresh volume's store) from a file in the volume it removes
however the import ends. On a volume from
before the account store, whose accounts directory the server's first
start imports, the admin is made at the start after that one.

Accounts and roles ([access-bits.md](access-bits.md),
[roles.md](roles.md)) are kept in the SQLite store, edited with `docker
exec hxd-ng hxd-entrypoint account …` and `hxd-entrypoint role …`; a
running server applies an edit to everyone logged in at once. Rooms
([chat-rooms.md](chat-rooms.md)) are `/var/lib/hxd-ng/rooms.toml`, edited
the same way with `hxd-entrypoint room …` and applied on SIGHUP.

### Hotline-ng and identity

| Variable | Default | |
|---|---|---|
| `HXD_NG` | `on` | The WebSocket frontend on 5700. |
| `HXD_NG_BIND` | `0.0.0.0:5700` | Where it listens inside the container. |
| `HXD_NG_TRUSTED_PROXIES` | `127.0.0.1,::1` | Addresses and CIDR blocks the proxy headers are believed from. `gateway` is the container's default gateway — read [the proxy](#the-proxy) before adding it. Empty or `none` believes nobody. |
| `HXD_NG_FORWARDED_HEADER` | `x-forwarded-for` | Or `forwarded`, or `none`. |
| `HXD_NG_GRACE` | 300 | Seconds a dropped ng session waits to be resumed. |
| `HXD_NG_MAX_DETACHED_PER_LOGIN` | 2 | Detached sessions one login may hold at one client address (IPv6: its /64). |
| `HXD_NG_MAX_DETACHED_PER_ADDR` | 32 | Detached sessions every login together may hold there. |
| `HXD_IDENTITY` | `on` | Portable identity and the `/trtp` tunnel ([hotline-ng-identity.md](hotline-ng-identity.md)). The server key is generated into the volume on first start. Needs `HXD_IDENTITY_HOSTS`: left at its default, a volume with no server key yet starts with identity off until they are set, saying so in the log. |
| `HXD_IDENTITY_NEW_ACCOUNTS` | `guest` | `deny`, `guest` or `create`. |
| `HXD_IDENTITY_UNATTESTED` | `guest` | `deny`, `guest` or `allow`. |
| `HXD_IDENTITY_WEB` | | Where a web client for this server lives, e.g. `https://hl.example/app/`. |
| `HXD_IDENTITY_HOSTS` | | The names clients reach the server by, comma-separated `host[:port]` with the port left off for 80 and 443, e.g. `hl.example`: a login proof must name one ([operating.md](operating.md#identity)). Needed while `HXD_IDENTITY` is on. Without it, a container with `HXD_IDENTITY=on`, or with a volume that already holds the server key, stops at start and says so, since that volume's users may have linked identities: a volume from before this variable was needed must set it to start again. |
| `HXD_IDENTITY_CLASSIC_HOSTS` | | The names classic clients reach the server by, comma-separated `host:port` with the port they dial, e.g. `hl.example:5500,hl.example:5600`: what a client that holds its own device key proves it for on the classic ports ([portable-friends.md](proposals/portable-friends.md) §3). Each port must be the one a listener binds inside the container, so publish it on the same number. Unset, no classic session proves a device. |
| `HXD_IDENTITY_CLASSIC_PROOF` | `any` | Or `encrypted`, which lets only a session on the TLS port, or one that agreed a HOPE cipher, prove a device. |
| `HXD_REVOKED_IDENTITIES` | | Identity fingerprints refused, every device of each, comma-separated in the 52-character form `hlid` prints. |
| `HXD_REVOKED_DEVICES` | | Device fingerprints refused: one stolen device, leaving the identity's others in. |

### Stored features

`/var/lib/hxd-ng/hxd-ng.sqlite` is the core file (`[store] path`,
[operating.md](operating.md#store)): the inbox, the bans and the
moderation trail, the emoji catalog. A volume from before this version
keeps chat history, news, avatars and push devices in it too; on a fresh
volume they go in files of their own beside it, `hxd-ng-history.db` and
so on.

| Variable | Default | |
|---|---|---|
| `HXD_INBOX` | `on` | Offline private messages ([private-messages.md](private-messages.md)). |
| `HXD_INBOX_MAX_QUEUED` | 200 | Messages waiting per account. |
| `HXD_INBOX_RETAIN_UNREAD` | 2592000 | Seconds an unread message is kept. |
| `HXD_INBOX_RETAIN_READ` | 604800 | Seconds a read one is kept. |
| `HXD_INBOX_MAX_SENT_PER_DAY` | 1000 | Messages one account may store in a day, delivered or waiting; 0 for no quota. Past it, a message to someone connected still arrives, unstored. |
| `HXD_INBOX_MAX_SENT_BYTES_PER_DAY` | 8388608 | The same in bytes. |
| `HXD_MESSAGING` | `off` | Friends, presence, instant messages and message requests ([instant-messaging.md](instant-messaging.md)), for accounts holding `messaging`. Needs `HXD_INBOX`. |
| `HXD_MESSAGING_UNLINKED_RETENTION_DAYS` | 0 | Days an identity's friendships and what else it keeps here outlast its account's unlink, before they go, its blocks and withdrawals aside; 0 keeps them for good. |
| `HXD_HISTORY` | `on` | Chat scrollback ([chat-history.md](chat-history.md)). |
| `HXD_HISTORY_MAX_LINES` | 10000 | Lines kept; 0 is unlimited. |
| `HXD_HISTORY_MAX_DAYS` | 0 | Days kept; 0 is unlimited. |
| `HXD_REACTIONS` | `off` | Emoji reactions on chat lines and messages, on the ng wire ([hotline-ng.md](hotline-ng.md) §7.3), and beside `HXD_STRUCTURED_CHAT` for classic clients that ask, capability bit 19 ([reactions.md](reactions.md)). Needs `HXD_HISTORY`. |
| `HXD_STRUCTURED_CHAT` | `off` | Chat lines as data for classic clients that ask, capability bit 17 ([chat-history.md](chat-history.md) §12), and the line each answers, bit 18 ([replies.md](replies.md)). |
| `HXD_NEWS` | `on` | Threaded news ([news.md](news.md)). |
| `HXD_NEWS_RETAIN_DAYS` | 0 | A thread's life after its last post; 0 is forever. |
| `HXD_NEWS_MAX_ARTICLES` | 100000 | Articles the news may hold; past it a post is refused. 0 for no ceiling. |
| `HXD_NEWS_MAX_TEXT_BYTES` | 1073741824 | Bytes of article text it may hold, likewise. |
| `HXD_NEWS_MAX_PER_AUTHOR` | 10000 | Articles one account may hold, the guests from one address counted together. |
| `HXD_MEDIA` | `on` | Images in chat ([inline-media.md](inline-media.md)). Sending one needs the `send_media` bit: the account `HXD_ADMIN_LOGIN` writes has it, and any other account only if its file grants it. |
| `HXD_AVATARS` | `on` | Users' pictures on both wires ([avatars.md](avatars.md)), kept in the database. |
| `HXD_EMOJI` | `off` | The server's own emoji on both wires ([server-emoji.md](server-emoji.md)), kept in the core file. The catalog is edited with `hxd-entrypoint emoji`, from an image inside the container, and applied on SIGHUP ([below](#operating)). |
| `HXD_PUSH_CONTACT` | | Turns on Web Push; a `mailto:` or `https:` contact for push services ([webpush-gateway.md](webpush-gateway.md)). The VAPID key is generated into the volume, and losing it silently breaks every subscription — back it up. |
| `HXD_PUSH_CONTENT` | `sender` | `full`, `sender` or `generic`. |
| `HXD_PUSH_GATEWAY` | `webpush` | `webpush` sends from the server itself; `uniqush` through a uniqush-push sidecar ([below](#push-through-uniqush)). |
| `HXD_PUSH_TIMEOUT` | 10, or 40 through uniqush | Seconds a push may take. Through uniqush it must be longer than uniqush's own `[webpush] request_timeout`, 30 unless its config changes it. |
| `HXD_PUSH_UNIQUSH_SERVICE` | | Required with `uniqush`: this server's name there, which no other server sharing that uniqush may use. |
| `HXD_PUSH_UNIQUSH_ADDR` | `http://localhost:9898` | `http://host:port`, or `unix:/path` to its socket mounted into the container. |
| `HXD_PUSH_UNIQUSH_TOKEN_FILE` | | uniqush's bearer token, a file in the container readable by uid 10001. Required over `http`. |

### Everything else

| Variable | Default | |
|---|---|---|
| `HXD_SYSTEM` | `off` | The server account on the user list, and its commands ([system-account.md](system-account.md)). |
| `HXD_SYSTEM_NICK` | `Server` | Its nick. |
| `HXD_SYSTEM_ICON` | `0` | Its icon, by a classic icon's ID. |
| `HXD_ROOMS_ANNOUNCE` | `on` | One line in the lobby, at most once a day, telling a classic user that rooms exist and how to join one ([chat-rooms.md](chat-rooms.md) §6.5). It points at the server account's commands, so it is sent only with `HXD_SYSTEM` on. |
| `HXD_FILES_ROOT` | | A directory in the container to serve as the file area (`/srv/files` in the examples); mount one there. Uploads go into folders named `Uploads` or `Drop Box`. It must be writable by uid 10001 for uploads. |
| `HXD_FILES_MAX_FILE_SIZE` | 64 GiB | Bytes per file. |
| `HXD_FILES_DOWNLOADS_PER_ACCOUNT`, `HXD_FILES_UPLOADS_PER_ACCOUNT` | 1, 1 | Transfers one person runs at once, an account or a guest by its address; a download past it waits its turn, an upload past it is refused. 0 for no limit. |
| `HXD_FILES_MAX_DEPTH` | 32 | The deepest a folder may be made or moved to, from the area's root; at most 64. |
| `HXD_TLS_CERT` | | Turns on the TLS ports: a PEM certificate chain, leaf first, mounted into the container — Let's Encrypt's `fullchain.pem` where the server has a DNS name ([below](#tls-certificates)). `docker exec hxd-ng sh -c 'kill -HUP 1'` re-reads a renewed certificate without dropping anyone. |
| `HXD_TLS_KEY` | | Its PEM private key, readable by uid 10001. |
| `HXD_TLS_SELF_SIGNED` | `off` | Turns on the TLS ports with a self-signed certificate made in the volume on first start and kept, for a server with no name a CA will certify. Clients ask users to trust it on first connect; the fingerprint is in the log to publish. `HXD_TLS_CERT` wins when both are set. |
| `HXD_VOICE_ADVERTISE` | | Turns on voice: the public addresses clients send media to, comma-separated. A bare IPv4 address gets the port of `HXD_VOICE_BIND`, 5504 by default; write IPv6 as `[addr]:port`. Publish the UDP port to match. |
| `HXD_VOICE_BIND` | `0.0.0.0:5504` | The UDP address voice listens on inside the container. A concrete address lets `HXD_VOICE_ADVERTISE` name a LAN address beside the WAN one ([voice from the LAN](#ports)). |
| `HXD_VOICE_MAX_PER_ROOM` | 16 | Voice participants per room. |
| `HXD_VIDEO` | `off` | Video on top of voice. |
| `HXD_TRACKERS` | | Trackers to list the server on, comma-separated `host` or `host:port`, over HTRK v1. Use `HXD_EXTRA_CONFIG` for v3 ([tracker-registration.md](tracker-registration.md)). |
| `HXD_TRACKER_DESCRIPTION` | | The description trackers show. |
| `HXD_TRACKER_ADVERTISED_PORT` | | The public legacy port, when it isn't the one the server listens on. |
| `HXD_DEBUG` | | `proto` for the wire trace, `all` for everything. `RUST_LOG` wins when set. |

### TLS certificates

A certificate from a public CA is the one to use: clients check it
against the roots they already trust and connect without a prompt. The
one the proxy already holds for the ng port names the same host, so
there is usually nothing new to issue. The files under
`/etc/letsencrypt/live` are symlinks into a directory only root can
read, so rather than mounting them, copy the pair where the container
can read it and tell the server — at every renewal, from a certbot
deploy hook, `/etc/letsencrypt/renewal-hooks/deploy/hxd-ng.sh`:

```sh
#!/bin/sh
live=/etc/letsencrypt/live/hl.example
install -D -m 644 -o 10001 "$live/fullchain.pem" /srv/hxd-ng/tls/fullchain.pem
install -D -m 600 -o 10001 "$live/privkey.pem" /srv/hxd-ng/tls/privkey.pem
docker exec hxd-ng sh -c 'kill -HUP 1' 2>/dev/null || true
```

Make it executable and run it once by hand for the first copy. The
hook writes to the host's `/srv/hxd-ng/tls`; the server reads the same
files as `/etc/hxd-ng/tls`, where the mount puts them, so the variables
name the container's side ([where things live](#where-things-live)):

```sh
docker run ... \
  -v /srv/hxd-ng/tls:/etc/hxd-ng/tls:ro \
  -e HXD_TLS_CERT=/etc/hxd-ng/tls/fullchain.pem \
  -e HXD_TLS_KEY=/etc/hxd-ng/tls/privkey.pem \
  -p 5600-5601:5600-5601 \
  ...
```

In `docker/compose.yaml`, uncomment the `tls` volume, the two
variables, and the 5600-5601 ports line.

A server reached only by address cannot get one; `HXD_TLS_SELF_SIGNED=on`
is for that case. The pair lives in `/var/lib/hxd-ng/tls` and belongs in
the backups: a new one means every client that pinned the old one
warns.

### Push through uniqush

With `HXD_PUSH_GATEWAY=uniqush` the server hands its notifications to
[uniqush-push](https://github.com/uniqush/uniqush-push) 2.11 or newer,
which encrypts and sends them, and keeps the devices in step with it
([push-notifications.md](push-notifications.md) §4.1). A client cannot
tell the two gateways apart, and switching between them needs no client
to re-register. `docker/compose.uniqush.yaml` runs the three together:
hxd-ng, uniqush, and the Valkey uniqush keeps its devices in. Pin
uniqush's image at `ghcr.io/uniqush/uniqush-push:2.11`, never `:edge`:
2.11.0 is built with Go 1.27.3, which refuses certificates from the
compromised eMudhra intermediates, and every Web Push endpoint is checked
against those roots.

What to know before running it:

- **uniqush's API faces nothing but hxd-ng.** Whoever reaches it reads
  every device's subscription, which is enough to push to that phone
  without uniqush, and pushes as this server. Publish no port for it;
  bind it to loopback or a network only hxd-ng is on. The token
  (`token_file` in uniqush's config, `HXD_PUSH_UNIQUSH_TOKEN_FILE` here)
  or its Unix socket is required, and is not a reason to expose it.
- **On another host, the link needs TLS of its own.** hxd-ng speaks
  plain HTTP or a Unix socket to uniqush, and that link carries the
  token and every notification's text. Run it over a network you
  control end to end, or a tunnel (WireGuard, SSH).
- **Valkey or Redis must persist.** `--appendonly yes`, as the example
  has. Losing its data costs every device a push or two while hxd-ng
  finds them gone and subscribes them again. uniqush 2.11 needs Redis 5.0
  or newer, or Valkey, as one server or a primary with replicas: not a
  cluster, and not behind twemproxy.
- **The text goes to uniqush.** It encrypts each push, so it is handed
  the plaintext and holds it while it retries. `HXD_PUSH_CONTENT=full`
  trusts uniqush with every message; `sender`, the default, is the
  recommendation.
- **Private push services need both sides.** uniqush checks where each
  push goes. With `[push] allow_private_endpoints` on in a mounted
  config, set `allow_private_addresses=true` in uniqush's `[webpush]`
  section, and leave its `allowed_hosts` unset or naming every private
  push service; otherwise a device accepted here is refused at send.
- **`HXD_PUSH_TIMEOUT` waits for uniqush's own.** `/push` answers after
  uniqush's first try at each device, so a uniqush whose `[webpush]
  request_timeout` is raised needs this raised past it.
- **A service is one server's.** hxd-ng will not push through a
  service holding a Web Push key it did not hand over, and refuses to
  start over one when uniqush answers at startup. It records the key it
  did hand over, so that `hxd push rekey` replaces it in uniqush too.
  Two servers sharing a service would push each other's users.

## State and backups

Everything lives in `/var/lib/hxd-ng`: the SQLite store, which holds the
accounts; the HOPE key their passwords are sealed under
(`hope-secret.key`), kept apart from the store so a copy of one alone
opens none; the news attachment blobs; and the identity and VAPID keys. The keys
cannot be regenerated without every client noticing, so back up the
whole volume, not just the database.

A named volume is ready as it is. A bind-mounted directory must be owned
by uid 10001 ([where things live](#where-things-live)); one that already
holds state from elsewhere can be given over with
`chown -R 10001:10001 /srv/hxd-ng/data`.

The store runs in WAL mode, so copying the files of a running server can
catch it mid-write. The image has no `sqlite3`; stop the container and
copy the state. From a named volume:

```sh
docker stop hxd-ng
docker run --rm -v hxd-ng:/data:ro -v "$PWD":/backup debian:trixie-slim \
  tar -C /data -czf /backup/hxd-ng-backup.tar.gz .
docker start hxd-ng
```

From a bind-mounted directory, the same with
`tar -C /srv/hxd-ng/data -czf hxd-ng-backup.tar.gz .` on the host.

Or, to keep it running, take one snapshot of the filesystem the volume
is on (`docker volume inspect hxd-ng` gives a named volume's path):
database files copied one after another from a running server can
disagree, and a start catches only some such sets (operating.md,
Backups).

**Other users, read-only root.** The generated config goes in
`/run/hxd-ng`, the one place outside the volume the entry point writes.
`--read-only --tmpfs /run/hxd-ng:mode=1777` runs the image on a
read-only root filesystem; without the mode, Docker makes the tmpfs
root's and the server cannot write there. `--user` with another uid
takes the same tmpfs, since the image's own directory belongs to 10001,
and a bind-mounted state directory owned by that uid: a new named
volume copies the image's directory, owner and all, so it would belong
to 10001 too.

## Operating

Every `hxd` subcommand runs through the entry point with the same
configuration the server has:

```sh
docker exec hxd-ng hxd-entrypoint registrar invites --add 5
docker exec hxd-ng hxd-entrypoint inbox purge alice --dry-run
```

**SIGHUP** is sent from inside the container. `docker kill -s HUP` sends
it too, but Docker then counts the container as stopped by hand, and
`restart: unless-stopped` does not start it again after a crash or a
reboot:

```sh
docker exec hxd-ng sh -c 'kill -HUP 1'
```

**Server emoji** are added from an image the container can read, then
applied on SIGHUP, once for a batch of edits:

```sh
docker cp party.gif hxd-ng:/var/lib/hxd-ng/party.gif
docker exec hxd-ng hxd-entrypoint emoji add party /var/lib/hxd-ng/party.gif
docker exec hxd-ng rm /var/lib/hxd-ng/party.gif
docker exec hxd-ng sh -c 'kill -HUP 1'
```

**Revoking a key** depends on where the config comes from. With the
variables, list the fingerprint in `HXD_REVOKED_IDENTITIES` (or
`HXD_REVOKED_DEVICES`) and recreate the container: the generated file is
rewritten at every start, so `hxd-entrypoint identity revoke` is refused
rather than recording a revocation the next start would drop. With a
mounted config (writable, as above), the command edits it, and SIGHUP
applies it without a restart, ending the sessions it now refuses:

```sh
docker exec hxd-ng hxd-entrypoint identity revoke <fingerprint>
docker exec hxd-ng sh -c 'kill -HUP 1'
```

**Rotating the server key** ([operating.md](operating.md#portable-identity))
keeps the successor's private key off the volume, so both steps run in a
container of their own, with the volume and a directory of the offline
media mounted, the server's own variables (here an `--env-file` of its
`HXD_*` settings) or mounted config, and the server's container stopped
for the handover:

```sh
docker run --rm --env-file hxd-ng.env -v hxd-ng:/var/lib/hxd-ng \
  -v /media/offline:/offline ghcr.io/mishan/hxd-ng:latest \
  identity successor /offline/successor.key
docker exec hxd-ng sh -c 'kill -HUP 1'
# later, to rotate
docker stop hxd-ng
docker run --rm --env-file hxd-ng.env -v hxd-ng:/var/lib/hxd-ng \
  -v /media/offline:/offline ghcr.io/mishan/hxd-ng:latest \
  identity handover /offline/successor.key --next /offline/successor-2.key
docker start hxd-ng
```

The image runs as the server's own user, so what these write the server
can read; the offline directory must be writable by uid 10001.

Anything that is not a subcommand runs as given, so
`docker run --rm hxd-ng hlid --help` works too. `docker stop` sends
SIGTERM, which hxd handles; there is no need for `--init`.

The image's health check opens a connection to the legacy port from
inside the container (the ng port with `HXD_CLASSIC=off`; a relay's, to
its own port). A mounted config that moves that port, or sets `classic =
false`, needs `--health-cmd` to match, or `--no-healthcheck`.

## Relay mode

With `HXD_MODE=relay` the image runs `hlrelay` ([relay.md](relay.md))
rather than the server: a WebSocket front for a classic Hotline server
that has none — hxd 0.x, mhxd, Janus, Mobius — so that a web client can
reach it. hxd-ng does not need one; its ng port serves the same paths.

A relay has no config file and no state. At each start the entry point
turns the variables below into `hlrelay`'s flags, and writes nothing.
Flags given after the image name follow them, so a flag given there once
wins over its variable, and a repeatable one adds to the list:
`docker run ... ghcr.io/mishan/hxd-ng:latest --max-pending 64`. None of
the server's variables apply, and the `HXD_RELAY_*` variables are
reported and ignored when the image runs the server.

| Variable | Default | |
|---|---|---|
| `HXD_MODE` | `server` | `relay` runs `hlrelay`; `server`, or leaving it unset, runs `hxd` as above. |
| `HXD_RELAY_UPSTREAM` | required | The classic server's `HOST:PORT` (`--upstream`). Resolved at each connection, so a container name works. |
| `HXD_RELAY_TRANSFER` | the upstream's port plus one | Its transfer port, when it is not the next one (`--transfer`). |
| `HXD_RELAY_TRANSFERS` | `on` | `off` serves no `/htxf` (`--no-transfers`), for a server with no files and no banner. Setting `HXD_RELAY_TRANSFER` as well is refused. |
| `HXD_RELAY_LISTEN` | `0.0.0.0:5700` | Where it listens inside the container, comma- or space-separated (`--listen`, once for each). |
| `HXD_RELAY_NAME` | `hlrelay` | The server's name in discovery (`--name`). Set it: a relay cannot ask the server its name. |
| `HXD_RELAY_MAX_CONNECTIONS` | 512 | Sockets relayed at once, control and transfer together (`--max-connections`). |
| `HXD_RELAY_MAX_PENDING` | 128 | Connections accepted and not yet upgraded (`--max-pending`). |
| `HXD_RELAY_MAX_PER_ADDRESS` | 16 | Connections one client address holds at once; 0 for no limit (`--max-per-address`). |
| `HXD_RELAY_TRUSTED_PROXIES` | none | Proxies whose forwarded header is believed, comma- or space-separated addresses and CIDR blocks (`--trusted-proxy`, once for each). `gateway` is the container's default gateway, as in `HXD_NG_TRUSTED_PROXIES` ([the proxy](#the-proxy)); `none` believes nobody. |
| `HXD_RELAY_FORWARDED_HEADER` | `x-forwarded-for` | Or `forwarded`, or `none` (`--forwarded-header`). |
| `RUST_LOG` | `info` | The log level. |

**The listen address.** `hlrelay` on its own listens on
`127.0.0.1:5700`, for a proxy on the same host; inside a container
nothing else can reach loopback, so the image listens on `0.0.0.0:5700`
and `-p` chooses what the host publishes. Publish it on loopback, as the
server's ng port is, when a proxy on the host fronts it — which a
browser needs, since the relay speaks plain HTTP. One consequence: the
warning `hlrelay` gives at startup when it listens only on loopback with
no trusted proxy never appears in the container, though the case it
warns about is the usual one here. A proxy on the host reaches the
relay through Docker from the gateway, and unless
`HXD_RELAY_TRUSTED_PROXIES` names it every client behind the proxy
shares one address's limit. Trusting `gateway` is safe only while 5700
is published on loopback alone, for the reasons [the proxy](#the-proxy)
gives.

**Reaching the server.** Inside the container `127.0.0.1` is the
container. A classic server on the host is `host.docker.internal` with
`--add-host host.docker.internal:host-gateway`, and must listen on an
address the container can reach, not loopback alone; a server in
another container is its name on a network the two share. Every relayed
client then arrives at the server from one address — the gateway, or
the relay container's own — which the server should exempt from its
per-address limits ([relay.md](relay.md#what-it-changes-for-the-server)).
Keep the relay on the server's host: the hop between them is plain TCP.

```sh
docker run -d --name hlrelay --restart unless-stopped \
  -p 127.0.0.1:5700:5700 \
  --add-host host.docker.internal:host-gateway \
  -e HXD_MODE=relay \
  -e HXD_RELAY_UPSTREAM=host.docker.internal:5500 \
  -e HXD_RELAY_NAME="My Hotline Server" \
  -e HXD_RELAY_TRUSTED_PROXIES=gateway \
  ghcr.io/mishan/hxd-ng:latest
```

The same with Compose:

```yaml
services:
  hlrelay:
    image: ghcr.io/mishan/hxd-ng:latest
    container_name: hlrelay
    restart: unless-stopped
    ports:
      - "127.0.0.1:5700:5700"   # only the proxy on this host reaches it
    extra_hosts:
      - "host.docker.internal:host-gateway"
    environment:
      HXD_MODE: relay
      HXD_RELAY_UPSTREAM: "host.docker.internal:5500"
      HXD_RELAY_NAME: "My Hotline Server"
      HXD_RELAY_TRUSTED_PROXIES: "gateway"
```

The proxy in front is the server's: `docker/nginx.conf` works as it
is, its line about `X-Hotline-Client-Cert` doing nothing, since a relay
never reads that header. Clients look for a relay on the classic port plus 200
([relay.md](relay.md#where-clients-find-it)), so a server on 5500 wants
the proxy on 5700.

The image declares a volume for the server's state. A relay mounts
none, so Docker gives it an anonymous one it never writes to;
`docker rm -v` removes it with the container. The health check asks the
port of the first `HXD_RELAY_LISTEN` address on 127.0.0.1, so a first
address other than a wildcard address or 127.0.0.1 needs `--health-cmd`.
`docker stop` ends the relay cleanly, closing the sockets it carries.

## Building

`docker build` fetches the pinned hx-libs revision itself. Cargo's
registry and target directory are BuildKit cache mounts, so a rebuild
after a source change recompiles only what changed.

```sh
docker build --build-arg CARGO_FEATURES="--no-default-features" -t hxd-ng .
```

leaves voice, media, markdown and push out of the binary; their variables
must then stay off (`HXD_MEDIA=off`), since a section the build can't
serve is a startup error rather than a silently ignored promise.
`RUST_VERSION` and `DEBIAN_RELEASE` pick the toolchain image and the base.

CI builds the image on every pull request and starts it once, checking
that the legacy port and the ng discovery endpoint answer, then again in
relay mode in front of the first, checking that the relay answers
discovery and carries `/trtp` to the classic port; a merge to
`main` does the same and then publishes it
(`.github/workflows/docker.yml`). The published image is linux/amd64
only: building the Rust workspace for arm64 under emulation would take
far longer than the rest of CI. Build it on an arm64 host for one.
