#!/bin/bash
# The accounts on the store against the files (account-store.md §17, 5c
# part 7): the same runs against a build of each, back to back, each
# pair repeated. A login storm to accounts, the same storm with a spray
# of logins to no account beside it, and an account's delete with a
# mailbox of each size while others send. Environment as for run.sh,
# and:
#
#   BIN_FILES   hxd (with metrics) and hxd-load, built from before the
#               switch to the store, which served the files
#   BIN_STORE   the same, built since
#   REPEAT      how many times each pair runs (3)
#   MAILS       the mailbox sizes deleted ("1000 10000 50000")
#   SOURCES     with it, instead: a steady storm of 50 logins a second
#               with a spray of 200 from each count of source addresses
#               ("1 8 256 4096"), the limits as they ship (LIMITS=shipped)
set -u
# A failed run fails the sweep, after the rest have run.
failed=0
here=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-work}
mkdir -p "$WORK"
export WORK
target='[target]
legacy = "127.0.0.1:15500"
ng = "127.0.0.1:15700"
metrics = true
log = "@LOG@"
accounts = { prefix = "churn", count = 200, password = "pw" }
admin = { login = "mod", password = "pw" }'
storm() { # name unknown_rate
    cat > "$WORK/$1.toml" <<S
$target
[run]
scenario = "login_storm"
duration = 60
[login_storm]
accounts = true
rate = 100
ramp_step = 50
ramp_every = 5
linger = 1.0
max_in_flight = 20000
unknown_rate = $2
S
}
purge() { # mail
    cat > "$WORK/purge-$1.toml" <<S
$target
[run]
scenario = "purge"
duration = 10
[purge]
mail = $1
senders = 4
msg_rate = 200
delete_at = 3
S
}
if [ -n "${SOURCES:-}" ]; then
    for n in $SOURCES; do
        cat > "$WORK/spray-$n.toml" <<S
$target
[run]
scenario = "login_storm"
duration = 60
[login_storm]
accounts = true
rate = 50
ramp_step = 0
ramp_every = 60
linger = 1.0
max_in_flight = 20000
unknown_rate = 200
unknown_sources = $n
S
    done
    for i in $(seq "${REPEAT:-3}"); do
        for side in files store; do
            bin=$BIN_FILES store=0
            [ "$side" = store ] && bin=$BIN_STORE store=1
            for n in $SOURCES; do
                BIN=$bin STORE=$store ACCOUNTS=200 LIMITS=shipped \
                    "$here/run.sh" "$side-spray-$n-$i" "$WORK/spray-$n.toml" || failed=1
            done
        done
    done
    exit "$failed"
fi
storm storm 0
storm storm-spray 200
for mail in ${MAILS:-1000 10000 50000}; do purge "$mail"; done
for i in $(seq "${REPEAT:-3}"); do
    for side in files store; do
        bin=$BIN_FILES store=0
        [ "$side" = store ] && bin=$BIN_STORE store=1
        for s in storm storm-spray; do
            BIN=$bin STORE=$store ACCOUNTS=200 "$here/run.sh" "$side-$s-$i" "$WORK/$s.toml" || failed=1
        done
        for mail in ${MAILS:-1000 10000 50000}; do
            BIN=$bin STORE=$store ACCOUNTS=200 MAX_QUEUED=$((mail + 1000)) \
                "$here/run.sh" "$side-purge-$mail-$i" "$WORK/purge-$mail.toml" || failed=1
        done
    done
done
exit "$failed"
