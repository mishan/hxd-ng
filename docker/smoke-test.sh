#!/bin/bash
# Start the image once and check it serves: the legacy port answers the
# TRTP handshake, in the clear and over TLS, the ng port answers
# discovery, and the image's own health check passes. Then start it again
# in relay mode in front of the first, and check the relay answers
# discovery and carries a WebSocket on /trtp to the server's classic
# port, and once more with HXD_CLASSIC=off, healthy on the ng port
# alone. A fresh volume without HXD_IDENTITY_HOSTS starts with identity
# off, and the first server's volume, which holds an identity key, is
# refused without them. The accounts: the admin a fresh volume is given,
# the guest given or left out, and a volume from before the account
# store, whose accounts directory its first start imports and sets
# aside, the admin made at the start after; and a command that makes a
# store only when --init asks. What CI runs before it
# publishes anything, and
# runnable as it is against a local build:
#
#   docker build -t hxd-ng . && docker/smoke-test.sh hxd-ng
set -euo pipefail

image=${1:?usage: smoke-test.sh IMAGE}
name=hxd-ng-smoke-$$
relay=$name-relay
ngonly=$name-ng-only
upgrade=$name-upgrade
fresh=$name-fresh
old=$name-old
init=$name-init

fail() {
    echo "smoke-test: $*" >&2
    docker logs "$name" >&2 || true
    if docker inspect "$ngonly" >/dev/null 2>&1; then
        echo "smoke-test: the ng-only server's log:" >&2
        docker logs "$ngonly" >&2 || true
    fi
    if docker inspect "$relay" >/dev/null 2>&1; then
        echo "smoke-test: the relay's log:" >&2
        docker logs "$relay" >&2 || true
    fi
    exit 1
}

tls_dir=$(mktemp -d)

cleanup() {
    # -v: the image declares a volume, and the relay, which mounts none,
    # is given an anonymous one.
    docker rm -f -v "$relay" >/dev/null 2>&1 || true
    docker rm -f -v "$ngonly" >/dev/null 2>&1 || true
    docker rm -f "$upgrade" >/dev/null 2>&1 || true
    docker rm -f -v "$fresh" >/dev/null 2>&1 || true
    docker rm -f "$old" >/dev/null 2>&1 || true
    docker volume rm -f "$old" >/dev/null 2>&1 || true
    docker volume rm -f "$init" >/dev/null 2>&1 || true
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker volume rm -f "$name" >/dev/null 2>&1 || true
    docker network rm "$name" >/dev/null 2>&1 || true
    rm -rf "$tls_dir"
}
trap cleanup EXIT

# A throwaway self-signed pair, readable by the container's user.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$tls_dir/key.pem" -out "$tls_dir/cert.pem" \
    -subj /CN=localhost -days 1 2>/dev/null ||
    fail "openssl could not make a certificate"
chmod 0755 "$tls_dir"
chmod 0644 "$tls_dir/key.pem" "$tls_dir/cert.pem"

# A network of its own, where the relay finds the server by name.
docker network create "$name" >/dev/null
docker run -d --name "$name" --network "$name" \
    -v "$name":/var/lib/hxd-ng \
    -p 127.0.0.1::5500 -p 127.0.0.1::5600 -p 127.0.0.1::5700 \
    -v "$tls_dir":/etc/hxd-ng/tls:ro \
    -e HXD_TLS_CERT=/etc/hxd-ng/tls/cert.pem -e HXD_TLS_KEY=/etc/hxd-ng/tls/key.pem \
    -e HXD_NAME=smoke -e HXD_IDENTITY_HOSTS=localhost \
    -e HXD_ADMIN_LOGIN=Admin -e HXD_ADMIN_PASSWORD=smoke -e HXD_EMOJI=on \
    -e HXD_COALESCE=on -e HXD_MESSAGING=on -e HXD_MESSAGING_UNLINKED_RETENTION_DAYS=30 \
    "$image" >/dev/null

legacy=$(docker port "$name" 5500/tcp | head -n1)
tls=$(docker port "$name" 5600/tcp | head -n1)
ng=$(docker port "$name" 5700/tcp | head -n1)

# The handshake: "TRTPHOTL", version 1, subversion 2; the answer is
# "TRTP" and a zero error code.
handshake() {
    exec 3<>"/dev/tcp/${legacy%:*}/${legacy##*:}" || return 1
    printf 'TRTPHOTL\000\001\000\002' >&3
    reply=$(timeout 5 head -c 8 <&3 | od -An -tx1 | tr -d ' \n')
    exec 3<&-
    [ "$reply" = 5452545000000000 ]
}

ok=
for _ in $(seq 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] ||
        fail "the container exited"
    if handshake 2>/dev/null; then
        ok=1
        break
    fi
    sleep 1
done
[ -n "$ok" ] || fail "no TRTP handshake on $legacy"
echo "smoke-test: legacy handshake on $legacy"

# The same handshake inside TLS, trusting only the certificate mounted.
reply=$(printf 'TRTPHOTL\000\001\000\002' |
    timeout 10 openssl s_client -quiet -connect "$tls" -servername localhost \
        -CAfile "$tls_dir/cert.pem" -verify_return_error 2>/dev/null |
    head -c 8 | od -An -tx1 | tr -d ' \n') || true
[ "$reply" = 5452545000000000 ] || fail "no TRTP handshake over TLS on $tls (got '$reply')"
echo "smoke-test: legacy handshake over TLS on $tls"

discovery=$(curl -fsS --max-time 5 "http://$ng/.well-known/hotline") ||
    fail "no discovery on $ng"
case $discovery in
    *'"smoke"'*) ;;
    *) fail "discovery does not name the server: $discovery" ;;
esac
echo "smoke-test: discovery on $ng"

# The image's own health check, as Docker would run it.
health=$(docker inspect -f '{{index .Config.Healthcheck.Test 3}}' "$name")
docker exec "$name" bash -c "$health" ||
    fail "the health check's probe fails"

# On/off and number variables reach the config the server started with.
docker exec "$name" grep -qx 'coalesce = true' /run/hxd-ng/hxd-ng.toml ||
    fail "HXD_COALESCE=on wrote no coalesce = true"
docker exec "$name" grep -qx 'unlinked_retention_days = 30' /run/hxd-ng/hxd-ng.toml ||
    fail "HXD_MESSAGING_UNLINKED_RETENTION_DAYS wrote no unlinked_retention_days"

# The admin is made in the store, its login folded to lower case, and
# the file it was imported from is gone; the HOPE key is in the volume.
shown=$(docker exec "$name" hxd-entrypoint account show admin) ||
    fail "no account admin"
case $shown in
    *modify_users*) ;;
    *) fail "the admin cannot edit accounts: $shown" ;;
esac
leftover=$(docker exec "$name" find /var/lib/hxd-ng -maxdepth 1 -name '.admin.*')
[ -z "$leftover" ] || fail "the admin's account file was left behind: $leftover"
docker exec "$name" grep -qx 'secret_key = "/var/lib/hxd-ng/hope-secret.key"' \
    /run/hxd-ng/hxd-ng.toml || fail "the HOPE key's path is not named"
docker exec "$name" test -f /var/lib/hxd-ng/hope-secret.key || fail "no HOPE key in the volume"

# The entry point hands `emoji` to hxd, which finds the catalog.
docker exec "$name" hxd-entrypoint emoji list >/dev/null ||
    fail "hxd-entrypoint emoji list fails"

# Relay mode, with the server above as its classic server.
docker run -d --name "$relay" --network "$name" \
    -p 127.0.0.1::5700 \
    -e HXD_MODE=relay -e HXD_RELAY_UPSTREAM="$name:5500" \
    -e HXD_RELAY_NAME=smoke-relay \
    "$image" >/dev/null
front=$(docker port "$relay" 5700/tcp | head -n1)

discovery=
for _ in $(seq 30); do
    [ "$(docker inspect -f '{{.State.Running}}' "$relay")" = true ] ||
        fail "the relay exited"
    discovery=$(curl -fsS --max-time 5 "http://$front/.well-known/hotline" 2>/dev/null) &&
        break
    sleep 1
done
case $discovery in
    *'"smoke-relay"'*'"trtp"'* | *'"trtp"'*'"smoke-relay"'*) ;;
    *) fail "no relay discovery on $front: $discovery" ;;
esac
echo "smoke-test: relay discovery on $front"

# The TRTP handshake inside a WebSocket on /trtp: the upgrade, then the
# handshake as one binary frame (a client's frames are masked; an
# all-zero mask leaves the payload as it is), and the server's answer as
# one unmasked binary frame of eight bytes.
exec 3<>"/dev/tcp/${front%:*}/${front##*:}"
printf 'GET /trtp HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n' "$front" >&3
IFS= read -r -t 5 status_line <&3 || fail "no answer to the upgrade on $front"
case $status_line in
    "HTTP/1.1 101 "*) ;;
    *) fail "the upgrade on $front was answered: $status_line" ;;
esac
while IFS= read -r -t 5 header <&3; do
    [ "$header" = $'\r' ] && break
done
printf '\202\214\000\000\000\000TRTPHOTL\000\001\000\002' >&3
reply=$(timeout 5 head -c 10 <&3 | od -An -tx1 | tr -d ' \n') || true
exec 3<&-
[ "$reply" = 82085452545000000000 ] ||
    fail "no TRTP handshake through the relay on $front (got '$reply')"
echo "smoke-test: TRTP handshake through the relay's /trtp on $front"

health=$(docker inspect -f '{{index .Config.Healthcheck.Test 3}}' "$relay")
docker exec "$relay" bash -c "$health" ||
    fail "the relay's health check fails"

# An ng-only server: nothing on 5500, so the health check asks the ng
# port. Asked every second here, rather than waiting out the interval.
docker run -d --name "$ngonly" --health-interval 1s \
    -p 127.0.0.1::5700 \
    -e HXD_CLASSIC=off -e HXD_NAME=smoke-ng-only -e HXD_IDENTITY_HOSTS=localhost -e HXD_GUEST=off \
    "$image" >/dev/null
ngport=$(docker port "$ngonly" 5700/tcp | head -n1)
state=
for _ in $(seq 60); do
    state=$(docker inspect -f '{{.State.Health.Status}}' "$ngonly")
    [ "$state" = healthy ] && break
    [ "$(docker inspect -f '{{.State.Running}}' "$ngonly")" = true ] ||
        fail "the ng-only server exited"
    sleep 1
done
[ "$state" = healthy ] || fail "the ng-only server is $state"
discovery=$(curl -fsS --max-time 5 "http://$ngport/.well-known/hotline") ||
    fail "no discovery on $ngport"
case $discovery in
    *'"trtp"'*) fail "an ng-only server offers /trtp: $discovery" ;;
    *'"smoke-ng-only"'*) ;;
    *) fail "discovery does not name the ng-only server: $discovery" ;;
esac
echo "smoke-test: ng-only server healthy, discovery on $ngport"
! docker exec "$ngonly" hxd-entrypoint account show guest >/dev/null 2>&1 ||
    fail "HXD_GUEST=off made a guest"

# A fresh volume and no HXD_IDENTITY_HOSTS: it starts, identity off.
docker run -d --name "$fresh" -p 127.0.0.1::5700 "$image" >/dev/null
freshport=$(docker port "$fresh" 5700/tcp | head -n1)
discovery=
for _ in $(seq 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$fresh")" = true ] ||
        fail "a fresh volume without HXD_IDENTITY_HOSTS exited"
    discovery=$(curl -fsS --max-time 5 "http://$freshport/.well-known/hotline" 2>/dev/null) &&
        break
    sleep 1
done
case $discovery in
    *'"identity":{"enabled":false}'*) ;;
    *) fail "a fresh volume without HXD_IDENTITY_HOSTS: $discovery" ;;
esac
echo "smoke-test: a fresh volume without HXD_IDENTITY_HOSTS starts with identity off"
docker exec "$fresh" hxd-entrypoint account show guest >/dev/null ||
    fail "a fresh volume has no guest"

# A volume from before the account store: an accounts directory as the
# image's first start wrote it, which this start imports and sets aside.
# The admin waits for the start after, the accounts imported by then.
docker volume create "$old" >/dev/null
docker run --rm -v "$old":/var/lib/hxd-ng "$image" sh -c \
    'mkdir -m 700 accounts && printf "name = \"Kim\"\npassword = \"pw\"\n" > accounts/kim.toml' ||
    fail "could not write a volume from before"
docker run -d --name "$old" -v "$old":/var/lib/hxd-ng -p 127.0.0.1::5700 \
    -e HXD_ADMIN_LOGIN=Admin -e HXD_ADMIN_PASSWORD=smoke "$image" >/dev/null
oldport=$(docker port "$old" 5700/tcp | head -n1)
for _ in $(seq 60); do
    [ "$(docker inspect -f '{{.State.Running}}' "$old")" = true ] ||
        fail "the volume from before exited: $(docker logs "$old" 2>&1)"
    curl -fsS --max-time 5 -o /dev/null "http://$oldport/.well-known/hotline" 2>/dev/null && break
    sleep 1
done
docker exec "$old" test -d /var/lib/hxd-ng/accounts.imported ||
    fail "the accounts directory was not set aside: $(docker logs "$old" 2>&1)"
docker exec "$old" test ! -e /var/lib/hxd-ng/accounts || fail "the accounts directory is still there"
# hxd itself, not the entry point, which would make the admin.
show() { docker exec "$old" hxd --config /run/hxd-ng/hxd-ng.toml account show "$1"; }
show kim >/dev/null || fail "kim was not imported"
! show admin >/dev/null 2>&1 || fail "the admin was made before the accounts were imported"
docker logs "$old" 2>&1 | grep -q 'admin is made at the next start' ||
    fail "the admin was not left for the next start: $(docker logs "$old" 2>&1)"
docker restart "$old" >/dev/null
for _ in $(seq 60); do
    show admin >/dev/null 2>&1 && break
    sleep 1
done
show admin >/dev/null || fail "the admin was not made at the start after the import: $(docker logs "$old" 2>&1)"
echo "smoke-test: a volume from before imported, its admin made at the next start"

# A command on a volume with no store makes none unless --init asks.
docker volume create "$init" >/dev/null
if out=$(docker run --rm -v "$init":/var/lib/hxd-ng "$image" account add kim --no-password 2>&1); then
    fail "a command on an empty volume made a store: $out"
fi
case $out in
    *"no core file at /var/lib/hxd-ng/hxd-ng.sqlite"*"--init"*) ;;
    *) fail "a command on an empty volume was refused with: $out" ;;
esac
docker run --rm -v "$init":/var/lib/hxd-ng "$image" account add kim --no-password --init >/dev/null ||
    fail "--init made no store"
docker run --rm -v "$init":/var/lib/hxd-ng "$image" account show guest >/dev/null ||
    fail "--init made a store without the guest"
echo "smoke-test: a command makes a store only with --init"

for container in "$old" "$fresh" "$ngonly" "$relay" "$name"; do
    docker stop "$container" >/dev/null
    status=$(docker inspect -f '{{.State.ExitCode}}' "$container")
    [ "$status" = 0 ] || fail "$container exited $status on SIGTERM"
done

# The first server's volume now holds an identity key, so its users may
# have linked identities: without HXD_IDENTITY_HOSTS it must not start.
if out=$(timeout 60 docker run --rm --name "$upgrade" -v "$name":/var/lib/hxd-ng "$image" 2>&1); then
    fail "a volume with an identity key started without HXD_IDENTITY_HOSTS"
fi
case $out in
    *"HXD_IDENTITY needs HXD_IDENTITY_HOSTS"*) ;;
    *) fail "a volume with an identity key and no hosts was refused with: $out" ;;
esac
echo "smoke-test: an identity key and no HXD_IDENTITY_HOSTS refused"
echo "smoke-test: ok"
