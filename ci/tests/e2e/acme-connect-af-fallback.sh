#!/usr/bin/env bash
#
# ACME connect fallback across resolved addresses (ACME-CONNECT-NO-AF-FALLBACK,
# ACME-CONNECT-ASYNC-AF-FALLBACK).
#
# The CA host name resolves through a fake DNS peer to several addresses.
# Only 127.0.0.1 serves the mock CA; every other address is multicast
# (239.255.0.x, ff0e::x), for which Linux TCP connect() fails at once with
# ENETUNREACH (tcp_v4_connect/tcp_v6_connect reject multicast) on every host,
# with or without IPv6 routes. That is the same synchronous failure an
# IPv4-only host returns for a dual-stack CA's AAAA record, made deterministic.
#
# Phases, each with a fresh nginx, store and log:
#   single  one A record (127.0.0.1): the single-address path is unchanged.
#   mixed   127.0.0.1 plus 7 IPv4 and 8 IPv6 dead addresses: the account must
#           register on the FIRST bootstrap pass (inside the 30s kick-retry
#           window) with no request-level connect failure, whatever random
#           start address the client picks; the fallback walks every address
#           once, wrapping, so success holds for each of the 16 start indices.
#           A client without the fallback only passes when every bootstrap
#           request happens to start on the one live address.
#   bad     the 15 dead addresses only: each request tries every address
#           exactly once, then fails into the existing bootstrap backoff (no
#           tight loop): at most two failed passes in 36s.
#
# The async phases use addresses whose connect() only fails after returning
# EINPROGRESS, so the fallback runs from the connect event handler:
#   refused    127.0.0.2-4: nothing listens on the CA port, the RST arrives
#              asynchronously (SO_ERROR ECONNREFUSED).
#   blackhole  127.0.0.5-6: a backlog-0 listener whose accept queue is held
#              full, so the kernel drops every SYN and the connect times out.
# A test build shortens the connect timeout (AUTOCERT_TEST_CONNECT_TIMEOUT_MS).
#   async-single   one refused, then one blackholed address: the legacy
#                  single-address messages, no fallback.
#   async-bad      refused + blackholed only: every address tried exactly once
#                  (each refused one fails, each blackholed one times out),
#                  one failed pass, then the bootstrap backoff.
#   async-many     14 blackholed addresses: the walk stops at its time limit
#                  (2 x connect timeout) without trying them all.
#   async-mixed    127.0.0.1 plus the 5 async-dead addresses: registered on
#                  the first pass whatever the random start address.
#   async-reload   blackholed only, `master_process off`, five fresh processes:
#                  each SIGHUP lands while a request waits on its second
#                  address (after a timeout fallback), so cancel_inflight()
#                  tears down a reconnected request. The process must survive
#                  past that connection's timeout and the cancelled request
#                  must not continue; run it on an ASan build for the
#                  use-after-free check.

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-connect-af-fallback}"
ac_prefix_require "$PREFIX"
CA_HOST="mockca-affallback.example.com"
CA_PORT="${CA_PORT:-${AC_PORT_14092:-14092}}"
DNS_PORT="${DNS_PORT:-${AC_PORT_15592:-15592}}"
LISTEN_PORT="${AC_PORT_18092:-18092}"
DEAD_V4=7
DEAD_V6=8
DEAD_TOTAL=$((DEAD_V4 + DEAD_V6))
# Derived from the driver's NGX_AUTOCERT_KICK_RETRY (ms) so the windows track
# the source. FIRST_PASS_TRIES must stay below the kick retry: success inside
# that window proves the FIRST bootstrap pass succeeded, not a later retry.
DRIVER_SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/src/ngx_autocert_driver.c"
KICK_MS=$(sed -n 's/^#define NGX_AUTOCERT_KICK_RETRY[[:space:]]\{1,\}\([0-9]\{1,\}\).*/\1/p' "$DRIVER_SRC" 2>/dev/null | head -1)
{ [ -f "$DRIVER_SRC" ] && [ -n "$KICK_MS" ]; } \
    || { echo "::error::NGX_AUTOCERT_KICK_RETRY not found as a number in $DRIVER_SRC"; exit 1; }
KICK_S=$((KICK_MS / 1000))
FIRST_PASS_TRIES=$(((KICK_S - 10) * 5))  # x 0.2s ticks: 10s margin below the kick retry
# Must exceed the kick retry: the bad window has to reach the re-kick backoff.
BAD_WINDOW_S=$((KICK_S + 6))

ASYNC_REFUSED=3     # 127.0.0.2..4
ASYNC_HOLES=2       # 127.0.0.5..6
ASYNC_TOTAL=$((ASYNC_REFUSED + ASYNC_HOLES))
MANY_HOLES=14       # 127.0.0.5..18, the first two shared with the phases above
MANY_TIMEOUT_MS=1200
CONNECT_TIMEOUT_MS=1000
RELOADS=5

MODE_FILE="$PREFIX/dns-mode"
LOG="$PREFIX/logs/error.log"
DNS_PID=""
MOCK_PID=""
HOLE_PID=""

stop_nginx() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
    local i
    for i in $(seq 1 50); do
        [ -s "$PREFIX/logs/nginx.pid" ] || return 0
        sleep 0.1
    done
}

cleanup() {
    stop_nginx
    touch "$MODE_FILE.stop" "$PREFIX/hole-ready.stop" 2>/dev/null || true
    for pid in "$DNS_PID" "$MOCK_PID" "$HOLE_PID"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX/conf" "$PREFIX/logs"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 \
    -subj "/CN=$CA_HOST" -addext "subjectAltName=DNS:$CA_HOST" >/dev/null 2>&1

# ---- mock ACME CA on 127.0.0.1 only: directory, nonce, account -------------
cat > "$PREFIX/mockca.py" <<PYEOF
import json, ssl, itertools
from http.server import BaseHTTPRequestHandler, HTTPServer

BASE = "https://${CA_HOST}:${CA_PORT}"
nonces = ("nonce-%d" % i for i in itertools.count())

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def _send(self, code, body=b"", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", next(nonces))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)
    def do_GET(self):
        if self.path == "/dir":
            self._send(200, json.dumps({
                "newNonce": BASE + "/nonce",
                "newAccount": BASE + "/acct",
                "newOrder": BASE + "/order"}).encode())
        elif self.path == "/nonce":
            self._send(204)
        else:
            self._send(404, b'{"type":"urn:ietf:params:acme:error:malformed"}')
    do_HEAD = do_GET
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if n:
            self.rfile.read(n)
        if self.path == "/nonce":
            self._send(204)
        elif self.path == "/acct":
            self._send(201, b'{"status":"valid"}',
                       extra={"Location": BASE + "/acct/1"})
        else:
            self._send(404, b'{"type":"urn:ietf:params:acme:error:malformed"}')

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("${PREFIX}/ca.pem", "${PREFIX}/ca-key.pem")
srv = HTTPServer(("127.0.0.1", ${CA_PORT}), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF

# ---- fake DNS peer (UDP): A/AAAA answer sets chosen by the mode file -------
cat > "$PREFIX/fakedns.py" <<'PYEOF'
import os, socket, struct, sys

PORT, QNAME, MODE_FILE = int(sys.argv[1]), sys.argv[2].lower(), sys.argv[3]
DEAD_V4, DEAD_V6 = int(sys.argv[4]), int(sys.argv[5])
N_REFUSED, N_HOLES = int(sys.argv[6]), int(sys.argv[7])
LIVE_V4 = ["127.0.0.1"]
DEAD4 = ["239.255.0.%d" % (i + 1) for i in range(DEAD_V4)]
DEAD6 = ["ff0e::%x" % (i + 1) for i in range(DEAD_V6)]
REFUSED = ["127.0.0.%d" % (i + 2) for i in range(N_REFUSED)]
HOLES = ["127.0.0.%d" % (i + 2 + N_REFUSED) for i in range(N_HOLES)]
MANY = ["127.0.0.%d" % (i + 2 + N_REFUSED) for i in range(int(sys.argv[8]))]
SETS = {
    "single": (LIVE_V4, []),
    "mixed": (LIVE_V4 + DEAD4, DEAD6),
    "bad": (DEAD4, DEAD6),
    "async-single-refused": (REFUSED[:1], []),
    "async-single-hole": (HOLES[:1], []),
    "async-bad": (REFUSED + HOLES, []),
    "async-mixed": (LIVE_V4 + REFUSED + HOLES, []),
    "async-reload": (HOLES, []),
    "async-many": (MANY, []),
    # Cyclic refused, sync-failing, blackholed: every rotation has that run.
    "async-stale": ([x for t in zip(REFUSED[:2], DEAD4[:2], HOLES[:2]) for x in t], []),
}

def mode():
    try:
        with open(MODE_FILE) as f:
            return f.read().strip()
    except FileNotFoundError:
        return "single"

def reply(data):
    pos, labels = 12, []
    while data[pos]:
        labels.append(data[pos + 1:pos + 1 + data[pos]].decode(errors="replace"))
        pos += 1 + data[pos]
    qtype, _ = struct.unpack("!HH", data[pos + 1:pos + 5])
    qend = pos + 5
    v4, v6 = SETS.get(mode(), ([], []))
    answers = []
    if ".".join(labels).lower() == QNAME:
        if qtype == 1:
            answers = [struct.pack("!HHHIH", 0xC00C, 1, 1, 1, 4)
                       + socket.inet_pton(socket.AF_INET, a) for a in v4]
        elif qtype == 28:
            answers = [struct.pack("!HHHIH", 0xC00C, 28, 1, 1, 16)
                       + socket.inet_pton(socket.AF_INET6, a) for a in v6]
    # NOERROR with zero answers for an empty family: nginx core then waits
    # for the other family's reply instead of failing the name.
    header = data[0:2] + struct.pack("!HHHHH", 0x8580, 1, len(answers), 0, 0)
    return header + data[12:qend] + b"".join(answers)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", PORT))
sock.settimeout(0.5)
while not os.path.exists(MODE_FILE + ".stop"):
    try:
        data, peer = sock.recvfrom(4096)
    except socket.timeout:
        continue
    try:
        sock.sendto(reply(data), peer)
    except (IndexError, struct.error):
        pass
PYEOF

# ---- blackholed CA port: SYNs dropped, so connect() stays in progress -------
# A listener with backlog 0 holds one completed connection in its accept queue
# and never accepts it; Linux then drops every further SYN to that listener
# (accept queue full), which is a route blackhole without privileges or
# firewall rules. The probe proves the drop before any phase relies on it.
cat > "$PREFIX/blackhole.py" <<'PYEOF'
import os, socket, sys, time

PORT, FIRST, COUNT, READY = (int(sys.argv[1]), int(sys.argv[2]),
                             int(sys.argv[3]), sys.argv[4])
held = []
for i in range(COUNT):
    addr = "127.0.0.%d" % (FIRST + i)
    lsn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsn.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsn.bind((addr, PORT))
    lsn.listen(0)
    filler = socket.create_connection((addr, PORT), timeout=5)
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.settimeout(1.0)
    try:
        probe.connect((addr, PORT))
        sys.exit("blackhole %s accepted a second connection" % addr)
    except socket.timeout:
        pass
    probe.close()
    held += [lsn, filler]
with open(READY, "w") as f:
    f.write("ok\n")
while not os.path.exists(READY + ".stop"):
    time.sleep(0.5)
PYEOF

echo single > "$MODE_FILE"
python3 "$PREFIX/fakedns.py" "$DNS_PORT" "$CA_HOST" "$MODE_FILE" "$DEAD_V4" "$DEAD_V6" \
    "$ASYNC_REFUSED" "$ASYNC_HOLES" "$MANY_HOLES" &
DNS_PID=$!
python3 "$PREFIX/blackhole.py" "$CA_PORT" $((2 + ASYNC_REFUSED)) "$MANY_HOLES" \
    "$PREFIX/hole-ready" &
HOLE_PID=$!
python3 "$PREFIX/mockca.py" &
MOCK_PID=$!
# shellcheck source=ci/tests/e2e/mock-ca-readiness.sh
. "$(dirname "${BASH_SOURCE[0]}")/mock-ca-readiness.sh"
wait_for_mock_ca "$CA_HOST" "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" verify || exit 1
kill -0 "$DNS_PID" 2>/dev/null || { echo "::error::fake DNS peer did not start"; exit 1; }
for _ in $(seq 1 $((MANY_HOLES * 10))); do
    [ -s "$PREFIX/hole-ready" ] && break
    kill -0 "$HOLE_PID" 2>/dev/null || break
    sleep 0.2
done
[ -s "$PREFIX/hole-ready" ] || { echo "::error::blackhole listeners did not start"; exit 1; }

start_phase() {
    local phase="$1" main_extra="${2:-}"
    stop_nginx
    ac_rm_rf "$PREFIX/store" "$PREFIX/logs"
    mkdir -p "$PREFIX/store" "$PREFIX/logs"
    chmod 0700 "$PREFIX/store"
    echo "$phase" > "$MODE_FILE"
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the root-created store under sudo
error_log $PREFIX/logs/error.log notice;
pid $PREFIX/logs/nginx.pid;
env AUTOCERT_TEST_CONNECT_TIMEOUT_MS;
$main_extra
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca "https://${CA_HOST}:${CA_PORT}/dir";
    autocert_resolver 127.0.0.1:${DNS_PORT} valid=1s;
    autocert_resolver_timeout 5s;
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_store_path $PREFIX/store;
    server { listen 127.0.0.1:${LISTEN_PORT}; server_name affallback.example.com; }
}
EOF
    "$SERVER_BIN" -t -q -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
    AUTOCERT_TEST_CONNECT_TIMEOUT_MS="$CONNECT_TIMEOUT_MS" \
        "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
}

count() { grep -c -- "$1" "$LOG" 2>/dev/null || true; }

FINAL_FAIL="autocert: connect to \"$CA_HOST\" failed"

fail() {
    echo "::error::$1"
    grep autocert "$LOG" 2>/dev/null | tail -40 || true
    exit 1
}

wait_registered() {
    local phase="$1" i
    for i in $(seq 1 "$FIRST_PASS_TRIES"); do
        grep -q 'ACME account registered' "$LOG" 2>/dev/null && return 0
        sleep 0.2
    done
    fail "$phase: account not registered on the first bootstrap pass ($((FIRST_PASS_TRIES / 5))s)"
}

# ---- single: one address, no fallback logging ------------------------------
start_phase single
wait_registered single
[ "$(count "$FINAL_FAIL")" = 0 ] || fail "single: unexpected connect failure"
[ "$(count 'trying next address')" = 0 ] || fail "single: fallback ran for one address"
echo "✓ single address: account registered, no fallback"

# ---- mixed: one live address among 15 synchronously failing ones -----------
start_phase mixed
wait_registered mixed
[ "$(count "$FINAL_FAIL")" = 0 ] \
    || fail "mixed: a request failed on connect instead of trying the next address"
skipped=$(count 'trying next address')
echo "✓ mixed addresses: account registered on the first pass (${skipped} dead address(es) skipped)"

# ---- bad: every address fails synchronously --------------------------------
start_phase bad
sleep "$BAD_WINDOW_S"
finals=$(count "$FINAL_FAIL on all $DEAD_TOTAL addresses")
per_addr=$(count "autocert: connect to \"$CA_HOST\" address ")
core=$(count "connect() to $CA_HOST")
# socket() fails before connect() on an ipv6.disable=1 host (AF_INET6 socket),
# so count those too: every dead address is one attempt per pass either way.
sock=$(count "socket() failed")
echo "bad: final=$finals per-address=$per_addr core-connect=$core socket-failed=$sock"
[ "$finals" -ge 1 ] || fail "bad: no request reported the all-addresses connect failure"
[ "$finals" -le 2 ] || fail "bad: $finals failed passes in ${BAD_WINDOW_S}s, backoff bypassed"
[ "$per_addr" = $((finals * DEAD_TOTAL)) ] \
    || fail "bad: $per_addr per-address failures for $finals pass(es), want $((finals * DEAD_TOTAL))"
[ $((core + sock)) = $((finals * DEAD_TOTAL)) ] \
    || fail "bad: $((core + sock)) connect()/socket() attempts for $finals pass(es), want $((finals * DEAD_TOTAL))"
grep -q "address 239.255.0.1 failed" "$LOG" || fail "bad: IPv4 address text missing"
grep -q "address ff0e::1 failed" "$LOG" || fail "bad: IPv6 address text missing"
[ "$(count 'ACME account registered')" = 0 ] || fail "bad: account registered with no live address"
for i in $(seq 1 "$DEAD_V4"); do
    [ "$(count "address 239.255.0.$i failed")" = "$finals" ] \
        || fail "bad: 239.255.0.$i not tried exactly once per pass"
done
echo "✓ all addresses dead: each tried once per pass, $finals pass(es) in ${BAD_WINDOW_S}s (backoff kept)"

# ---- async phases: connect() returns EINPROGRESS, then fails or times out ---
TIMED_OUT="autocert: connect to \"$CA_HOST\" timed out"

wait_count() {
    local pattern="$1" want="$2" secs="$3" i
    for i in $(seq 1 $((secs * 5))); do
        [ "$(count "$pattern")" -ge "$want" ] && return 0
        sleep 0.2
    done
    return 1
}

# async-single: one address keeps the legacy messages and never falls back.
start_phase async-single-refused
wait_count "$FINAL_FAIL" 1 10 || fail "async-single-refused: no connect failure reported"
grep -q "$FINAL_FAIL (111: " "$LOG" || fail "async-single-refused: refused errno missing"
[ "$(count 'trying next address')" = 0 ] || fail "async-single-refused: fallback ran"
[ "$(count ' addresses')" = 0 ] || fail "async-single-refused: all-addresses failure logged"
start_phase async-single-hole
wait_count "$TIMED_OUT" 1 10 || fail "async-single-hole: no connect timeout reported"
[ "$(count 'trying next address')" = 0 ] || fail "async-single-hole: fallback ran"
[ "$(count ' addresses')" = 0 ] || fail "async-single-hole: all-addresses failure logged"
echo "✓ async single address: legacy refused/timeout messages, no fallback"

# async-bad: every address fails asynchronously, each tried once per pass.
start_phase async-bad
ASYNC_FINAL="$FINAL_FAIL on all $ASYNC_TOTAL addresses"
wait_count "$ASYNC_FINAL" 1 $((ASYNC_HOLES * CONNECT_TIMEOUT_MS / 1000 + 10)) \
    || fail "async-bad: no request reported the all-addresses connect failure"
sleep 5   # a tight retry loop would fail another pass in this window
finals=$(count "$ASYNC_FINAL")
per_addr=$(count "autocert: connect to \"$CA_HOST\" address ")
echo "async-bad: final=$finals per-address=$per_addr"
[ "$finals" = 1 ] || fail "async-bad: $finals failed passes before the kick retry, backoff bypassed"
[ "$per_addr" = "$ASYNC_TOTAL" ] \
    || fail "async-bad: $per_addr per-address failures, want $ASYNC_TOTAL"
[ "$(count 'trying next address')" = $((ASYNC_TOTAL - 1)) ] \
    || fail "async-bad: want $((ASYNC_TOTAL - 1)) fallbacks before the final address"
for i in $(seq 2 $((1 + ASYNC_REFUSED))); do
    [ "$(count "address 127.0.0.$i failed")" = 1 ] \
        || fail "async-bad: refused 127.0.0.$i not tried exactly once"
done
for i in $(seq $((2 + ASYNC_REFUSED)) $((1 + ASYNC_TOTAL))); do
    [ "$(count "address 127.0.0.$i timed out")" = 1 ] \
        || fail "async-bad: blackholed 127.0.0.$i did not time out exactly once"
done
[ "$(count '(111: ')" = "$ASYNC_REFUSED" ] || fail "async-bad: refused errno missing"
[ "$(count "$TIMED_OUT")" = 0 ] || fail "async-bad: single-address timeout logged"
echo "✓ async addresses dead: each refused/blackholed address tried once, one pass (backoff kept)"

# async-stale: a refused connect wakes both the read and the write event. The
# read side reconnects; a synchronous failure next takes and frees the same
# connection slot again, so the slot's instance bit is back to the refused
# socket's value when the blackholed address takes it. The refused socket's
# pending write event then reaches the still-connecting socket and must not
# start TLS there (which would wait out the I/O timeout instead).
start_phase async-stale
STALE_FINAL="$FINAL_FAIL on all 6 addresses"
wait_count "$STALE_FINAL" 1 $((2 * CONNECT_TIMEOUT_MS / 1000 + 10)) \
    || fail "async-stale: no request reported the all-addresses connect failure (stale write event started TLS?)"
for a in 127.0.0.2 127.0.0.3 239.255.0.1 239.255.0.2; do
    [ "$(count "address $a failed")" = 1 ] || fail "async-stale: $a not tried exactly once"
done
for a in 127.0.0.5 127.0.0.6; do
    [ "$(count "address $a timed out")" = 1 ] \
        || fail "async-stale: blackholed $a did not time out exactly once in the connect phase"
done
echo "✓ async stale event: a reused connection slot ignores the previous socket's write event"

# async-many: more blackholed addresses than the time limit has room for. Each
# attempt waits the floor (a sixth of the connect timeout), so about 12 of the
# 14 start; a late timer can only lower that.
CONNECT_TIMEOUT_MS="$MANY_TIMEOUT_MS"
start_phase async-many
LIMIT_FINAL="$FINAL_FAIL: time limit reached after"
wait_count "$LIMIT_FINAL" 1 15 || fail "async-many: the walk did not stop at its time limit"
tried=$(sed -n "s/.*time limit reached after \([0-9]*\) of $MANY_HOLES addresses.*/\1/p" "$LOG" | head -1)
per_addr=$(count "autocert: connect to \"$CA_HOST\" address .* timed out")
echo "async-many: tried=$tried per-address=$per_addr"
{ [ -n "$tried" ] && [ "$tried" -ge 6 ] && [ "$tried" -le 12 ]; } \
    || fail "async-many: tried '$tried' of $MANY_HOLES addresses, want 6..12"
[ "$per_addr" = "$tried" ] || fail "async-many: $per_addr timeouts for $tried attempts"
[ "$(count 'trying next address')" = $((tried - 1)) ] \
    || fail "async-many: want $((tried - 1)) fallbacks"
[ "$(count "on all $MANY_HOLES addresses")" = 0 ] || fail "async-many: every address was tried"
echo "✓ async many blackholed addresses: stopped at the time limit after $tried of $MANY_HOLES"
CONNECT_TIMEOUT_MS=1000

# async-mixed: one live address among refused and blackholed ones.
start_phase async-mixed
wait_registered async-mixed
[ "$(count "$FINAL_FAIL")" = 0 ] \
    || fail "async-mixed: a request failed on connect instead of trying the next address"
[ "$(count "$TIMED_OUT")" = 0 ] \
    || fail "async-mixed: a request timed out instead of trying the next address"
skipped=$(count 'trying next address')
echo "✓ async mixed addresses: account registered on the first pass (${skipped} dead address(es) skipped)"

# async-reload: reload while a request waits on its second (blackholed) address.
alive() {
    local pid state
    pid="$(cat "$PREFIX/logs/nginx.pid" 2>/dev/null || true)"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || return 1
    # A crashed daemon stays a zombie that kill -0 still accepts when nothing
    # reaps it (a container whose PID 1 is not an init).
    state="$(ps -o stat= -p "$pid" 2>/dev/null || true)"
    case "$state" in Z*) return 1 ;; esac
}
# A `master_process off` reload does not rebuild the event connection pool in
# nginx core (requests after it fail with "worker_connections are not
# enough"), so each round starts a fresh process and reloads it once.
# The reload must land inside the second address's connect timeout; give it
# a few seconds so a loaded CI runner cannot miss that window.
CONNECT_TIMEOUT_MS=4000
for i in $(seq 1 "$RELOADS"); do
    start_phase async-reload "master_process off;"
    for _ in $(seq 1 30); do alive && break; sleep 0.2; done
    alive || fail "async-reload #$i: single process did not start"
    start_pid="$(cat "$PREFIX/logs/nginx.pid")"
    # The first address timed out and the request reconnected to the second;
    # reload well inside that second connect timeout.
    wait_count 'timed out, trying next address' 1 $((CONNECT_TIMEOUT_MS / 1000 + 10)) \
        || fail "async-reload #$i: no timeout fallback before the reload"
    # The cancelled request keeps its copied address list; requests after the
    # reload resolve to the live CA, so only a missed cancel can log another
    # timeout below.
    echo single > "$MODE_FILE"
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s reload
    wait_count 're-arming driver' 1 5 || fail "async-reload #$i: reload not processed"
    # A connection the cancel missed would fire its connect timer on the freed
    # request pool within one more timeout.
    sleep $((CONNECT_TIMEOUT_MS / 1000 + 1))
    if ! alive || [ "$(cat "$PREFIX/logs/nginx.pid" 2>/dev/null)" != "$start_pid" ]; then
        fail "async-reload #$i: process died after the reload (use-after-free in cancel_inflight?)"
    fi
    [ "$(count "on all $ASYNC_HOLES addresses")" = 0 ] \
        || fail "async-reload #$i: the request exhausted its addresses before the reload"
    [ "$(count 'timed out, trying next address')" = 1 ] \
        || fail "async-reload #$i: the cancelled request kept falling back after the reload"
done
echo "✓ async reload: $RELOADS reloads each cancelled a reconnected request; process survived"
