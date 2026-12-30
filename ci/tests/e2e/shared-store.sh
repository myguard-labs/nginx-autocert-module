#!/usr/bin/env bash
#
# Shared certificate stores: the default key file, who can read it and which
# processes keep the secrets. These cases contact no store and no CA: nothing
# listens at either address.
#
# Then the orders of hosts that share a store, against redis-server and a mock
# CA on the loopback: shared-store-order.py covers renewal, process lifecycle,
# Redis failures, record rejection, and serving from disk during an outage.
# These cases need a build with AUTOCERT_TEST=1.
#
# As root it runs all cases with a root master and workers of another user, and
# then the key file cases once more as that user.
#
# Env:
#   SERVER_BIN     path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR  its build dir (default: two levels above SERVER_BIN)
#   CASES          only these order cases (default: all)
#   ORDER_CASES    0: no order cases

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$HERE/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
MODULE_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$MODULE_SO" ] || { echo "missing $MODULE_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-shared-store}"
ac_prefix_require "$PREFIX"

PORT="${AC_PORT_8080:-$((8080 + ${AC_PORT_OFFSET:-0}))}"
PORT2="${AC_PORT_8081:-$((8081 + ${AC_PORT_OFFSET:-0}))}"

ME=$(id -u)
WORKER_UID=$ME
USER_LINE=
if [ "$ME" -eq 0 ]; then
    WORKER_UID=$(id -u nobody)
    USER_LINE="user nobody $(id -gn nobody);"
fi

PID=
D=
cleanup() {
    local rc=$?
    [ -z "$PID" ] || { kill "$PID" 2>/dev/null; wait "$PID"; } || true
    # The memory case can contain generated credentials, even before its scan.
    if [ "$rc" -ne 0 ] && [ -n "$D" ] && [ "$D" != "$PREFIX/memory" ]; then
        tail -n 40 "$D"/*.log "$D/out" 2>/dev/null || true
    fi
    ac_rm_rf "$PREFIX" || true
    exit "$rc"
}
trap cleanup EXIT

umask 0022
ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX"

fail() {
    echo "::error::uid $ME: $1"
    exit 1
}

# new_case <name>: a fresh directory in D; the default store is in it, too.
new_case() {
    D="$PREFIX/$1"
    STORE="$D/autocert"
    mkdir "$D"
    : >"$D/error.log"
}

# conf [http lines] [main lines]
conf() {
    cat >"$D/nginx.conf" <<CONF
load_module $MODULE_SO;
daemon off;
$USER_LINE
pid $D/nginx.pid;
error_log $D/error.log notice;
${2:-}
events {}
http {
    access_log off;
    client_body_temp_path $D/t1;
    proxy_temp_path $D/t2;
    fastcgi_temp_path $D/t3;
    uwsgi_temp_path $D/t4;
    scgi_temp_path $D/t5;
    autocert_ca https://127.0.0.1:1/dir;
    autocert_contact a@example.com;
    autocert_shared_store unix:$D/no-redis.sock;
    ${1:-}
    server {
        listen 127.0.0.1:$PORT;
        server_name a.example.com;
        autocert on;
        location / { return 200 ok; }
    }
}
CONF
}

test_conf() {
    "$SERVER_BIN" -t -p "$D" -e "$D/error.log" -c "$D/nginx.conf" >"$D/out" 2>&1
}

count() {
    grep -cF -- "$1" "$D/error.log" || true
}

# wait_count <n> <message>: until the log has it n times
wait_count() {
    for _ in $(seq 200); do
        [ "$(count "$2")" -lt "$1" ] || return 0
        sleep 0.05
    done
    fail "$D: not $1 times in the log: $2"
}

serves() {
    local reply=
    for _ in $(seq 100); do
        reply=$(curl -s -i --http1.0 --noproxy "*" "http://127.0.0.1:$PORT/") && break
        sleep 0.05
    done
    case "$reply" in
        *" 200 "*ok) ;;
        *) fail "$1: nginx does not serve" ;;
    esac
}

start() {
    (
        umask "${2:-0022}"
        exec "$SERVER_BIN" -p "$D" -e "$D/error.log" -c "$D/nginx.conf"
    ) >>"$D/out" 2>&1 &
    PID=$!
    serves "$1"
}

stop() {
    kill "$PID"
    wait "$PID" || fail "$1: exit code $?"
    PID=
}

workers() {
    pgrep -P "$PID" | sort
}

# "<type> <mode> <uid>" of the entry itself
entry() {
    stat -c '%F %a %u' "$1" 2>/dev/null || echo absent
}

want_entry() {
    local got
    got=$(entry "$2")
    [ "$got" = "$3" ] || fail "$1: $2 is \"$got\", not \"$3\""
}

want_count() {
    [ "$(count "$3")" -eq "$2" ] || fail "$1: not $2 times in the log: $3"
}

MADE='autocert: made shared store key file '
DOWN='autocert: the shared store cannot be used until this is fixed'
STARTED='start worker process '      # its number follows

# want_key <label> <uid of the store>
want_key() {
    want_entry "$1" "$STORE" "directory 700 $2"
    want_entry "$1" "$STORE/shared-store.key" "regular file 600 $ME"
    [ "$(base64 -d "$STORE/shared-store.key" | wc -c)" -eq 32 ] \
        || fail "$1: the key file does not hold 32 bytes in base64"
}

new_case default
conf
test_conf || fail "nginx -t: rejected"
want_count "nginx -t" 1 'does not exist yet and will be made at start'
want_entry "nginx -t" "$STORE" absent
echo "PASS uid $ME: nginx -t makes no key file"

start "first start"
want_count "first start" 1 "$MADE\"$STORE/shared-store.key\""
want_count "first start" 0 "$DOWN"
want_key "first start" "$WORKER_UID"
cp -p "$STORE/shared-store.key" "$D/key"
echo "PASS uid $ME: the first start makes the key file"

same_key() {
    cmp "$D/key" "$STORE/shared-store.key" || fail "$1: another key"
    want_count "$1" 1 "$MADE"
    want_count "$1" 0 "$DOWN"
    want_key "$1" "$WORKER_UID"
}

n=$(count "$STARTED")
kill -HUP "$PID"
wait_count $((n + 1)) "$STARTED"
serves "reload"
same_key "reload"
stop "reload"
start "restart"
same_key "restart"
echo "PASS uid $ME: a reload and a restart keep the key"

# A previously loaded default key must be restored before a reload.
mv "$STORE/shared-store.key" "$D/moved"
test_conf || fail "missing default at nginx -t: rejected"
want_entry "missing default at nginx -t" "$STORE/shared-store.key" absent
before=$(workers)
n=$(count "$STARTED")
kill -HUP "$PID"
wait_count 1 'is missing; restore it before reloading'
serves "missing default at reload"
want_count "missing default at reload" "$n" "$STARTED"
want_count "missing default at reload" 1 "$MADE"
want_entry "missing default at reload" "$STORE/shared-store.key" absent
[ "$(workers)" = "$before" ] || fail "missing default at reload: other workers"
echo "PASS uid $ME: a reload with its default key missing is refused"

# Another spelling of the same store path names the same key.
refused=1
for spelling in "$STORE/" "$D//autocert" "$D/./autocert" "$D\\\\autocert"; do
    conf "autocert_store_path $spelling;"
    kill -HUP "$PID"
    refused=$((refused + 1))
    wait_count "$refused" 'is missing; restore it before reloading'
    serves "respelled store path $spelling"
    want_count "respelled store path $spelling" "$n" "$STARTED"
    want_entry "respelled store path $spelling" "$STORE/shared-store.key" absent
done
conf
echo "PASS uid $ME: no spelling of the store path hides a missing default key"

# A key file that cannot be used also refuses the reload.
ln -s "$D/moved" "$STORE/shared-store.key"
kill -HUP "$PID"
wait_count 1 'cannot use the key file of "autocert_shared_store"'
serves "refused reload"
want_count "refused reload" "$n" "$STARTED"
[ "$(workers)" = "$before" ] || fail "refused reload: other workers"
rm "$STORE/shared-store.key"
mv "$D/moved" "$STORE/shared-store.key"
kill -HUP "$PID"
wait_count $((n + 1)) "$STARTED"
serves "repaired reload"
same_key "repaired reload"
echo "PASS uid $ME: a reload with a symlink as key file is refused"

# The operator can still replace the default key with a valid file.
(umask 077; openssl rand -base64 32 >"$D/replacement")
cp -p "$D/replacement" "$STORE/shared-store.key"
n=$(count "$STARTED")
kill -HUP "$PID"
wait_count $((n + 1)) "$STARTED"
serves "key replacement"
cmp -s "$D/replacement" "$STORE/shared-store.key" || fail "key replacement: rewritten"
want_key "key replacement" "$WORKER_UID"
want_count "key replacement" 1 "$MADE"
echo "PASS uid $ME: a reload accepts an operator-supplied key replacement"

# Changing the configured path permits initialization of a new store.
old_store="$STORE"
STORE="$D/new-store"
conf "autocert_store_path $STORE;"
n=$(count "$STARTED")
kill -HUP "$PID"
wait_count $((n + 1)) "$STARTED"
serves "new store path"
want_key "new store path" "$WORKER_UID"
want_count "new store path" 1 "$MADE\"$STORE/shared-store.key\""
cmp -s "$D/replacement" "$old_store/shared-store.key" || fail "new store path: old key changed"
stop "new store path"
echo "PASS uid $ME: a reload can initialize a different store path"

# A key file that is named is never made.
new_case named
conf "autocert_shared_store_key_file $D/named.key;"
if test_conf; then
    fail "named key file: a missing one is accepted"
fi
if "$SERVER_BIN" -p "$D" -e "$D/error.log" -c "$D/nginx.conf" \
    >"$D/out" 2>&1
then
    fail "named key file: nginx starts without it"
fi
want_entry "named key file" "$D/named.key" absent
want_entry "named key file" "$STORE" absent
echo "PASS uid $ME: a key file that is named is never made"

# The reserved directory's name is still valid for an independent file.
named_leaf="$D/.autocert-shared-key-stage"
(umask 077; openssl rand -base64 32 >"$named_leaf")
conf "autocert_shared_store_key_file $named_leaf;"
test_conf || fail "staging name used as a file, not a directory: rejected"

# A labeled private namespace holds stages. Legacy siblings can be named keys.
new_case leftover
mkdir -m 0700 "$STORE"
staging="$STORE/.autocert-shared-key-stage"
mkdir -m 0700 "$staging"
stage="$staging/shared-store.key.0123456789abcdef.new"
named="$STORE/shared-store.key.0123456789abcdef.new"
(
    umask 077
    openssl rand -base64 32 >"$STORE/shared-store.key"
    openssl rand -base64 32 >"$named"
    cp -p "$named" "$D/named-original"
    : >"$staging/.autocert-stage-v1"
    echo x >"$stage"
)
[ "$ME" -ne 0 ] || chown nobody "$STORE"
conf "autocert_shared_store_key_file $stage;"
if test_conf; then
    fail "reserved staging directory accepted as a named key path"
fi
want_count "reserved staging directory" 1 "staging directory is reserved"
conf "autocert_shared_store_key_file $named;"
test_conf || fail "independent named key: rejected"
want_entry "configuration test" "$stage" "regular file 600 $ME"
conf
start "leftover"
want_key "leftover" "$WORKER_UID"
want_count "leftover" 0 "$MADE"
want_entry "leftover" "$stage" absent
cmp -s "$named" "$D/named-original" || fail "independent named key: changed"
stop "leftover"
conf "autocert_shared_store_key_file $named;"
test_conf || fail "independent named key after cleanup: rejected"
echo "PASS uid $ME: internal stages are removed and independently named keys preserved"

if [ "$ME" -eq 0 ]; then
    new_case restrictive-umask
    conf
    start "restrictive umask" 0100
    want_key "restrictive umask" "$WORKER_UID"
    want_count "restrictive umask" 0 "$DOWN"
    stop "restrictive umask"
    echo "PASS uid $ME: the worker's store mode survives a restrictive master umask"
fi

# Without a master the store and its key belong to the only process.
new_case single
conf "" "master_process off;"
start "master_process off"
want_key "master_process off" "$ME"
want_count "master_process off" 0 "$DOWN"
stop "master_process off"
echo "PASS uid $ME: key file without a master process"

# A store that cannot be made: nginx runs and says so, a reload repairs it.
new_case refused
mkdir "$D/parent"
STORE="$D/parent/store"
conf "autocert_store_path $STORE/;"
why="autocert: cannot open store directory \"$STORE/\""
mode=0555
if [ "$ME" -eq 0 ]; then
    why="autocert: make store directory \"$STORE/\" for the worker user first"
    mode=0775
fi
chmod "$mode" "$D/parent"
start "no store directory"
want_count "no store directory" 1 "$why"
want_count "no store directory" 1 "$DOWN"
want_entry "no store directory" "$STORE" absent
chmod 0755 "$D/parent"
n=$(count "$STARTED")
kill -HUP "$PID"
wait_count $((n + 1)) "$STARTED"
serves "store directory repaired"
want_count "store directory repaired" 1 "$DOWN"
want_key "store directory repaired" "$WORKER_UID"
stop "store directory repaired"
echo "PASS uid $ME: nginx runs without a key file and makes it at a reload"

# Two starts at once on one store, and where their secrets are in memory:
# only in the master and in worker 0. The script starts nginx itself: where
# ptrace is restricted, an ancestor may still read a process of its own user.
# A root run has workers of another user and needs CAP_SYS_PTRACE for them.
new_case memory
conf "autocert_shared_store_password_file $D/password;
    proxy_cache_path $D/cache keys_zone=c:1m;" "worker_processes 3;"
(umask 077; echo "user:Pw-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')" \
    >"$D/password"; : >"$D/out")
sed "s/127.0.0.1:$PORT;/127.0.0.1:$PORT2;/; s,$D/nginx.pid,$D/2.pid,
    s,$D/error.log,$D/2.log," "$D/nginx.conf" >"$D/2.conf"
PYTHONDONTWRITEBYTECODE=1 python3 - "$SERVER_BIN" "$D" >"$D/out" 2>&1 <<'PY' \
    || { grep '^secrets in memory: ' "$D/out" || true; fail "secrets in memory"; }
import base64
import hashlib
import hmac
import io
import platform
import subprocess
import sys
import time

server, top = sys.argv[1:]
PIECE = 1 << 20
# x86_64 AddressSanitizer: the low shadow, the gap and the high shadow. It is
# writable and terabytes large, and holds no copy of any data.
SHADOW = (0x7FFF8000, 0x10007FFF8000)
with open(server, "rb") as f:
    asan = b"__asan_init" in f.read()
if asan and platform.machine() != "x86_64":
    sys.exit("secrets in memory: the sanitizer shadow of this machine is unknown")


def children(pid):
    with open(f"/proc/{pid}/task/{pid}/children", encoding="ascii") as f:
        return [int(child) for child in f.read().split()]


def title(pid):
    with open(f"/proc/{pid}/cmdline", "rb") as f:
        return f.read().replace(b"\0", b" ").decode().strip()


def search(mem, start, end, secrets):
    """Which secrets are between start and end, and how many bytes were read."""
    # Each piece is searched with the end of the one before it, so that a
    # secret that lies across two pieces is found.
    keep = max(map(len, secrets.values())) - 1
    found, tail, at = set(), b"", start
    mem.seek(start)
    while at < end:
        part = mem.read(min(PIECE, end - at))
        if not part:
            break
        at += len(part)
        data = tail + part
        found.update(name for name, value in secrets.items() if value in data)
        tail = data[max(0, len(data) - keep):]
    return found, at - start


def holds(pid, secrets):
    """Which of the secrets are in the writable memory of a process."""
    try:
        return scan(pid, secrets)
    except PermissionError as err:
        sys.exit(f"secrets in memory: {err}: CAP_SYS_PTRACE is needed to read "
                 "the memory of this nginx process")


def scan(pid, secrets):
    found = set()
    with open(f"/proc/{pid}/maps", encoding="ascii") as f:
        maps = [line.split() for line in f]
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
        for area in maps:
            if not area[1].startswith("rw"):
                continue
            start, end = (int(part, 16) for part in area[0].split("-"))
            parts = [(start, end)]
            if asan and start < SHADOW[1] and end > SHADOW[0]:
                # The kernel may merge a neighbour into the shadow area; what
                # lies outside of the shadow is read.
                left_out.add(f"{max(start, SHADOW[0]):x}-{min(end, SHADOW[1]):x}")
                parts = [(start, SHADOW[0]), (SHADOW[1], end)]
            for low, high in parts:
                if low >= high:
                    continue
                some, size = search(mem, low, high, secrets)
                if size != high - low:
                    sys.exit(f"{title(pid)}: only {size} bytes of {area[0]} were read")
                found |= some
    return found


def wait_for(masters):
    """Until every master has three workers and the cache manager."""
    for _ in range(200):
        titles = [[title(pid) for pid in children(m.pid)] for m in masters]
        if all(sum("worker process" in t for t in one) == 3
               and any("cache manager" in t for t in one) for one in titles):
            time.sleep(0.3)     # they run their start hooks
            return
        time.sleep(0.05)
    sys.exit(f"nginx did not start: {titles}")


# The search itself: a secret across the boundary of two pieces.
probe = io.BytesIO(b"." * (PIECE - 3) + b"boundary" + b"." * 8)
if search(probe, 0, len(probe.getvalue()), {"probe": b"boundary"})[0] != {"probe"}:
    sys.exit("the search misses a secret that lies across two pieces")

left_out = set()
masters = []
failed = False
try:
    for conf, log in (("nginx.conf", "error.log"), ("2.conf", "2.log")):
        masters.append(subprocess.Popen(
            [server, "-p", top, "-e", f"{top}/{log}", "-c", f"{top}/{conf}"]))
    wait_for(masters)
    with open(f"{top}/autocert/shared-store.key", "rb") as f:
        secret = base64.b64decode(f.read())
    with open(f"{top}/password", "rb") as f:
        password = f.read().strip().split(b":")[1]
    secrets = {
        "key": hmac.new(secret, b"nginx-autocert shared store v1 seal",
                        hashlib.sha256).digest(),
        "password": password,
    }
    # What the key is made from is wiped as soon as it was read, everywhere.
    gone = {"file bytes": secret, "file text": base64.b64encode(secret)}
    for master in masters:
        if holds(master.pid, secrets) != set(secrets):
            print("the master lacks a secret, or the two starts differ")
            failed = True
        having = {pid: holds(pid, secrets) for pid in children(master.pid)}
        for pid in [master.pid, *having]:
            left = holds(pid, gone)
            if left:
                print(f"{title(pid)}: still has the {sorted(left)}")
                failed = True
        for pid, found in having.items():
            print(f"{title(pid)}: {sorted(found)}")
        full = [pid for pid, found in having.items() if found]
        # Worker 0 is forked first.
        first = min(pid for pid in having if "worker process" in title(pid))
        if full != [first] or having[first] != set(secrets):
            print("the secrets are not in worker 0 alone")
            failed = True
finally:
    for master in masters:
        master.terminate()
    codes = [master.wait() for master in masters]
if left_out:
    print(f"left out as sanitizer shadow: {', '.join(sorted(left_out))}")
sys.exit(failed or any(codes))
PY
grep '^left out as sanitizer shadow: ' "$D/out" || true
cat "$D/2.log" >>"$D/error.log"
want_count "two starts" 1 "$MADE"
want_count "two starts" 0 "$DOWN"
want_key "two starts" "$WORKER_UID"
PYTHONDONTWRITEBYTECODE=1 python3 - "$D" "$STORE" <<'PY' \
    || fail "a shared store secret appeared in the log"
from pathlib import Path
import sys

case, store = map(Path, sys.argv[1:])
password = (case / "password").read_bytes().rstrip(b"\n").split(b":", 1)[1]
keys = (store / "shared-store.key").read_bytes().splitlines()
for path in (case / "error.log", case / "out"):
    log = path.read_bytes()
    if any(secret in log for secret in [password, *keys]):
        sys.exit(1)
PY
echo "PASS uid $ME: two starts share one key; only worker 0 keeps the secrets"

# The mock CA takes the first port, which no case above holds any more.
if [ "${ORDER_CASES:-1}" -ne 0 ]; then
    D=
    grep -q autocert_test_kv "$MODULE_SO" \
        || fail "$MODULE_SO is not a build with AUTOCERT_TEST=1"
    # detect_odr_violation=0: see shared-store-client.sh.
    ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1}:detect_odr_violation=0" \
        PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/shared-store-order.py" \
        "$SERVER_BIN" "$MODULE_SO" "$PREFIX/orders" "$PORT" "$USER_LINE" \
        || fail "orders of hosts that share a store"
fi

if [ "$ME" -eq 0 ]; then
    # The worker user may be unable to read the build and this checkout.
    bin="$PREFIX/bin"
    mkdir -p "$bin/objs" "$PREFIX/ac-user"
    cp "$SERVER_BIN" "$bin/server"
    cp "$MODULE_SO" "$bin/objs/"
    cp "$HERE/shared-store.sh" "$HERE/prefix-guard.sh" "$bin/"
    chmod -R a+rX "$bin"
    chown nobody "$PREFIX/ac-user"
    D=
    (cd / && setpriv --reuid=nobody --regid="$(id -g nobody)" --clear-groups \
        env HOME=/ TMPDIR="$PREFIX/ac-user" PREFIX="$PREFIX/ac-user/ac-run" \
        SERVER_BIN="$bin/server" NGX_BUILD_DIR="$bin" ORDER_CASES=0 \
        bash "$bin/shared-store.sh")
fi

echo "PASS: shared-store (uid $ME)"
