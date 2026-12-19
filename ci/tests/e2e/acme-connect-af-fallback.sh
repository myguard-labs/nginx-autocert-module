#!/usr/bin/env bash
#
# ACME connect fallback across resolved addresses (ACME-CONNECT-NO-AF-FALLBACK).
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

set -euo pipefail

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-connect-af-fallback}"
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

MODE_FILE="$PREFIX/dns-mode"
LOG="$PREFIX/logs/error.log"
DNS_PID=""
MOCK_PID=""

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
    touch "$MODE_FILE.stop" 2>/dev/null || true
    for pid in "$DNS_PID" "$MOCK_PID"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}
trap cleanup EXIT

rm -rf "${PREFIX:?}"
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
LIVE_V4 = ["127.0.0.1"]
DEAD4 = ["239.255.0.%d" % (i + 1) for i in range(DEAD_V4)]
DEAD6 = ["ff0e::%x" % (i + 1) for i in range(DEAD_V6)]
SETS = {
    "single": (LIVE_V4, []),
    "mixed": (LIVE_V4 + DEAD4, DEAD6),
    "bad": (DEAD4, DEAD6),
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

echo single > "$MODE_FILE"
python3 "$PREFIX/fakedns.py" "$DNS_PORT" "$CA_HOST" "$MODE_FILE" "$DEAD_V4" "$DEAD_V6" &
DNS_PID=$!
python3 "$PREFIX/mockca.py" &
MOCK_PID=$!
# shellcheck source=ci/tests/e2e/mock-ca-readiness.sh
. "$(dirname "${BASH_SOURCE[0]}")/mock-ca-readiness.sh"
wait_for_mock_ca "$CA_HOST" "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" verify || exit 1
kill -0 "$DNS_PID" 2>/dev/null || { echo "::error::fake DNS peer did not start"; exit 1; }

start_phase() {
    local phase="$1"
    stop_nginx
    rm -rf "${PREFIX:?}/store" "${PREFIX:?}/logs"
    mkdir -p "$PREFIX/store" "$PREFIX/logs"
    chmod 0700 "$PREFIX/store"
    echo "$phase" > "$MODE_FILE"
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the root-created store under sudo
error_log $PREFIX/logs/error.log notice;
pid $PREFIX/logs/nginx.pid;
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
