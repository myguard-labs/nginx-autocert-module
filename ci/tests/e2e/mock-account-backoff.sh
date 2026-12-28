#!/usr/bin/env bash
#
# Retry pacing of a failed ACME account bootstrap, and of orders held by the CA.
#
# One mock server plays several CAs, one directory path each, plus one port that
# closes every connection. All of them share one nginx:
#
#   bad400   newAccount 400 with "Retry-After: -5"    -> 30 s, then 60 s
#   slow429  newAccount 429 with "Retry-After: 45"    -> 45 s, then 60 s
#   down503  directory 503, HTTP-date 45 s ahead      -> 45 s
#   huge     newAccount 503, delay too large to parse -> one attempt, 24 h
#   dead     connection closed without an answer      -> 30 s, then 60 s
#   late     newAccount 500 once, then an account     -> up after 30 s
#   good     an account at once
#
# late and good show that a failing CA does not hold up another. Their newOrder
# answers then check the order side: a 503 with Retry-After, a 429 with a
# malformed date (held for 60 s) and a 429 with a delay too large to parse.
#
# Nothing is issued here. A new CA is a line in CASES of the mock, a name in CAS
# and its expected gaps in WANT.
#
# Inputs (env):
#   SERVER_BIN   - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR- build dir holding objs/*.so (defaults to dir of SERVER_BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
# shellcheck source=ci/tests/e2e/mock-ca-readiness.sh
. "$(dirname "${BASH_SOURCE[0]}")/mock-ca-readiness.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-account-backoff}"
ac_prefix_require "$PREFIX"
CA_PORT="${CA_PORT:-${AC_PORT_14093:-14093}}"
DEAD_PORT="${DEAD_PORT:-${AC_PORT_14094:-14094}}"
LISTEN_PORT="${AC_PORT_18093:-18093}"
CAS=(bad400 slow429 down503 huge late good)
LOG="$PREFIX/logs/error.log"
QUERY="token=s3cr3t"      # part of every CA URL; must reach the CA, not the log
REQS="$PREFIX/requests"

MOCK_PID=""
cleanup() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
    if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
chmod 0700 "$PREFIX/store"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 -nodes \
    -subj "/CN=mock" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

# Appends "<monotonic seconds> <CA> <request>" to the requests file.
cat > "$PREFIX/mockca.py" <<'PYEOF'
import email.utils
import itertools
import json
import math
import socket
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

prefix, port, dead_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
QUERY = sys.argv[4]
BASE = f"https://127.0.0.1:{port}"
HUGE = "99999999999999999999999"


def date_in_45():
    return email.utils.formatdate(math.ceil(time.time()) + 45, usegmt=True)


# CA -> request -> answers in turn, the last one repeated: (status, Retry-After)
CASES = {
    "bad400": {"acct": [(400, "-5")]},
    "slow429": {"acct": [(429, "45")]},
    "down503": {"dir": [(503, date_in_45)]},
    "huge": {"acct": [(503, HUGE)]},
    "late": {"acct": [(500, None), (201, None)], "order": [(429, HUGE)]},
    "good": {"acct": [(201, None)],
             "order": [(503, "12"), (429, "Fri, 06 Foo 2099 00:00:00 GMT")]},
}
hits = {}
lock = threading.Lock()
nonces = itertools.count()
requests = open(f"{prefix}/requests", "a", buffering=1)


def note(ca, what):
    with lock:
        requests.write(f"{time.monotonic():.3f} {ca} {what}\n")
        n = hits.get((ca, what), 0)
        hits[ca, what] = n + 1
    return n


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body, headers):
        body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", f"nonce-{next(nonces)}")
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path == "/dir":  # readiness probe
            self.answer(200, {}, {})
            return
        path, _, query = self.path.partition("?")
        ca, what = path.strip("/").split("/")
        if what == "dir" and query != QUERY:
            self.answer(404, {}, {})
            return
        n = note(ca, what)
        turns = CASES[ca].get(what, [(200, None)])
        status, delay = turns[min(n, len(turns) - 1)]
        headers = {}
        if delay is not None:
            headers["Retry-After"] = delay() if callable(delay) else delay
        body = {}
        if status >= 400:
            body = {"type": "urn:ietf:params:acme:error:serverInternal"}
        elif what == "dir":
            body = {"newNonce": f"{BASE}/{ca}/nonce",
                    "newAccount": f"{BASE}/{ca}/acct",
                    "newOrder": f"{BASE}/{ca}/order"}
        elif what == "acct":
            body = {"status": "valid"}
            headers["Location"] = f"{BASE}/{ca}/acct1"
        self.answer(status, body, headers)

    do_HEAD = do_POST = do_GET


def dead():
    with socket.create_server(("127.0.0.1", dead_port)) as srv:
        while True:
            conn, _ = srv.accept()
            note("dead", "dir")
            conn.close()


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{prefix}/ca.pem", f"{prefix}/ca-key.pem")
server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
server.daemon_threads = True
# Handshake in the handler thread, so one slow client cannot block the others.
server.socket = ctx.wrap_socket(server.socket, server_side=True,
                                do_handshake_on_connect=False)
threading.Thread(target=dead, daemon=True).start()
server.serve_forever()
PYEOF

python3 "$PREFIX/mockca.py" "$PREFIX" "$CA_PORT" "$DEAD_PORT" "$QUERY" &
MOCK_PID=$!
wait_for_mock_ca 127.0.0.1 "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" verify || exit 1

SERVERS=""
for ca in "${CAS[@]}"; do
    SERVERS+="
    server {
        listen 127.0.0.1:${LISTEN_PORT};
        server_name ${ca}.example.com;
        autocert_ca https://127.0.0.1:${CA_PORT}/${ca}/dir?${QUERY};
        autocert_ca_trusted_certificate $PREFIX/ca.pem;
    }"
done

cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the root-created store under sudo
error_log $LOG notice;
pid $PREFIX/logs/nginx.pid;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://127.0.0.1:${DEAD_PORT}/dir?${QUERY};
    autocert_store_path $PREFIX/store;
    server { listen 127.0.0.1:${LISTEN_PORT}; server_name dead.example.com; }
    $SERVERS
}
EOF

# Checks the gaps between a CA's attempts: each must reach its floor in seconds
# and exceed it by at most SLACK (busy host, and CAs are tried one by one).
cat > "$PREFIX/check.py" <<'PYEOF'
import sys

path, start = sys.argv[1], float(sys.argv[2])
WANT = {
    ("bad400", "acct"): [30, 60],
    ("slow429", "acct"): [45, 60],
    ("down503", "dir"): [45],
    ("dead", "dir"): [30, 60],
    ("late", "acct"): [30],
    ("late", "order"): [],
    ("good", "acct"): [],
    ("good", "order"): [12, 60],
    ("huge", "acct"): [],
}
SLACK = 15
seen = {}
with open(path, encoding="ascii") as lines:
    for line in lines:
        when, ca, what = line.split()
        seen.setdefault((ca, what), []).append(float(when))

waiting, bad = [], []
for key, floors in WANT.items():
    times = seen.get(key, [])
    if len(times) <= len(floors):
        waiting.append(key)
    for i, floor in enumerate(floors[:max(len(times) - 1, 0)]):
        gap = times[i + 1] - times[i]
        # The worker's clock is cached for one event loop round, and an order
        # is held until a whole second.
        early = 1.2 if key[1] == "order" else 0.2
        if not floor - early <= gap <= floor + SLACK:
            bad.append(f"{key}: gap {i + 1} is {gap:.1f} s, want {floor} s")
    if not floors and len(times) > 1:
        bad.append(f"{key}: {len(times)} requests, want 1")
    if times and key[1] != "order" and times[0] - start > SLACK:
        bad.append(f"{key}: first attempt after {times[0] - start:.1f} s")
if bad:
    sys.exit("\n".join(bad))
if waiting:
    print("waiting for", waiting)
    sys.exit(75)
for key in WANT:
    print(*key, *(f"+{t - start:.1f}" for t in seen[key]))
PYEOF

fail() {
    echo "::error::$1"
    cat "$REQS"
    grep autocert "$LOG" | tail -60
    exit 1
}

"$SERVER_BIN" -t -q -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
echo "== start: about two minutes of real retry delays =="
START=$(python3 -c 'import time; print(time.monotonic())')
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

deadline=$((SECONDS + 150))
while :; do
    sleep 1
    rc=0
    out=$(python3 "$PREFIX/check.py" "$REQS" "$START" 2>&1) || rc=$?
    [ "$rc" = 0 ] && break
    [ "$rc" = 75 ] || fail "$out"
    [ "$SECONDS" -lt "$deadline" ] || fail "timed out: $out"
done
echo "$out"
echo "✓ each CA was retried at its own pace, and none held up another"

want() { grep -qF -- "$1" "$LOG" || fail "not logged: $1"; }
want "registration failed for https://127.0.0.1:${CA_PORT}/huge/dir, next attempt in 86400 s"
want "CA unavailable (503) for \"good.example.com\", honouring Retry-After 12 s"
want "rate limited (429) for \"good.example.com\", no usable Retry-After; holding 60 s"
want "rate limited (429) for \"late.example.com\", honouring Retry-After 86400 s"
echo "✓ order holds: 503 delay, malformed date and oversized delay"
if grep -F -- "$QUERY" "$LOG"; then fail "the query of a CA URL is in the log"; fi
echo "✓ no log line shows the query of a CA URL"
