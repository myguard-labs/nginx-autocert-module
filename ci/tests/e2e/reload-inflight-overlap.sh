#!/usr/bin/env bash
#
# Reload with two ACME requests in flight (`master_process off`).
#
# Two CAs, one of them dead: the 30 s kick registers the dead CA again while an
# order of the live CA waits for a reply. A reload must cancel both requests.
# The module used to track only the newest one, so the order request kept its
# connection and its reply was handled after the order had been freed.
#
# The mock CA holds one reply of each CA and reports whether the server closed
# that connection at the reload. It then sends both replies, which an ASan build
# turns into a use-after-free report if a request was left behind.
#
# Everything is on 127.0.0.1: no DNS, no container, no root. Takes about 35 s,
# the wait for the kick.
#
# Inputs (env):
#   SERVER_BIN    - built nginx/angie binary (required)
#   NGX_BUILD_DIR - dir holding objs/*.so (defaults to two levels up from BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
# shellcheck source=ci/tests/e2e/pid-alive.sh
. "$(dirname "${BASH_SOURCE[0]}")/pid-alive.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"

HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-reload-inflight-overlap}"
ac_prefix_require "$PREFIX"
PORT="${AC_TEST_PORT:-${AC_PORT_8466:-8466}}"
CA_PORT="${AC_CA_PORT:-${AC_PORT_14066:-14066}}"

LOG="$PREFIX/logs/error.log"
STATE="$PREFIX/state"
FG_PID=""
MOCK_PID=""
cleanup() {
    [ -z "$FG_PID" ] || kill -KILL "$FG_PID" 2>/dev/null || true
    [ -z "$MOCK_PID" ] || kill "$MOCK_PID" 2>/dev/null || true
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store" "$STATE"
# The driver refuses a group/other-writable store, whatever the umask.
chmod 0700 "$PREFIX/store"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 -nodes \
    -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

# Mock CA: /live/ and /dead/ are two directories, so two CA engines.
cat > "$PREFIX/mockca.py" <<'PYEOF'
import itertools, json, os, select, ssl, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX, PORT = sys.argv[1], int(sys.argv[2])
STATE = PREFIX + "/state/"
LIVE = "https://127.0.0.1:%d/live" % PORT
# The request timeout is 30 s, as is the kick. Answer newOrder this late, so
# that the request after it is still waiting when the kick fires.
ORDER_DELAY = 16
nonces = ("nonce-%d" % i for i in itertools.count())


def mark(name):
    open(STATE + name, "w").close()


class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%.1f %s\n" % (time.monotonic(), fmt % args))

    def reply(self, code, obj=None, location=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", next(nonces))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(body)

    def hold(self, name):
        """Keep the request open until the client leaves or the test ends."""
        p = select.poll()
        p.register(self.connection.fileno(), select.POLLRDHUP)
        mark("held-" + name)
        while not os.path.exists(STATE + "release"):
            if p.poll(50):
                mark("closed-" + name)
                return False
        return True

    def do_GET(self):
        if self.path == "/ready":
            self.reply(200, {})
        elif self.path == "/live/dir":
            self.reply(200, {"newNonce": LIVE + "/nonce",
                             "newAccount": LIVE + "/acct",
                             "newOrder": LIVE + "/order"})
        elif self.path == "/live/nonce":
            self.reply(204)
        elif self.path == "/dead/dir":
            if os.path.exists(STATE + "dead-failed"):
                if not self.hold("dead"):
                    return
            mark("dead-failed")
            self.reply(500, {})
        else:
            self.reply(404, {})

    do_HEAD = do_GET

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/live/acct":
            self.reply(201, {"status": "valid"}, LIVE + "/acct/1")
        elif self.path == "/live/order":
            time.sleep(ORDER_DELAY)
            self.reply(201, {"status": "pending",
                             "finalize": LIVE + "/finalize",
                             "authorizations": [LIVE + "/authz"]},
                       LIVE + "/order/1")
        elif self.path == "/live/authz":
            if self.hold("live"):
                self.reply(200, {"status": "invalid", "challenges": []})
        else:
            self.reply(404, {})


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(PREFIX + "/ca.pem", PREFIX + "/ca-key.pem")
srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
srv.daemon_threads = True
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF

cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $LOG notice;
master_process off;
daemon off;
pid $PREFIX/logs/nginx.pid;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_challenge http-01;
    server {
        listen 127.0.0.1:$PORT;
        server_name live.example.com;
        autocert on;
        autocert_ca "https://127.0.0.1:$CA_PORT/live/dir";
        autocert_ca_trusted_certificate $PREFIX/ca.pem;
    }
    server {
        listen 127.0.0.1:$PORT;
        server_name dead.example.com;
        autocert on;
        autocert_ca "https://127.0.0.1:$CA_PORT/dead/dir";
        autocert_ca_trusted_certificate $PREFIX/ca.pem;
    }
}
EOF

fail() {
    echo "::error::$1"
    # nginx points stderr at error.log, so a sanitizer report ends up there.
    echo "-- sanitizer"; grep -A 25 'ERROR: AddressSanitizer' "$LOG" | sed 's/^/    /' || true
    echo "-- error.log"; grep '\[[a-z]*\]' "$LOG" | tail -20 | sed 's/^/    /' || true
    echo "-- mock CA"; tail -20 "$PREFIX/logs/mockca.log" | sed 's/^/    /' || true
    exit 1
}

# wait_state NAME SECONDS: wait until the mock CA has reported NAME.
wait_state() {
    local _
    for _ in $(seq 1 $(($2 * 5))); do
        [ -e "$STATE/$1" ] && return 0
        pid_alive "$FG_PID" || fail "server died waiting for $1"
        sleep 0.2
    done
    return 1
}

echo "== start the mock CA on 127.0.0.1:$CA_PORT =="
python3 "$PREFIX/mockca.py" "$PREFIX" "$CA_PORT" 2>"$PREFIX/logs/mockca.log" &
MOCK_PID=$!
for i in $(seq 1 50); do
    curl -sf --noproxy '*' --max-time 3 --cacert "$PREFIX/ca.pem" \
        "https://127.0.0.1:$CA_PORT/ready" >/dev/null 2>&1 && break
    [ "$i" = 50 ] && { echo "::error::mock CA did not come up"; exit 1; }
    sleep 0.2
done

echo "== start the server, one live and one dead CA =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" &
FG_PID=$!

wait_state dead-failed 20 || fail "the dead CA was never tried"
wait_state held-live 40 || fail "no order request reached the live CA"
wait_state held-dead 40 || fail "the kick did not retry the dead CA"
if [ -e "$STATE/closed-live" ] || [ -e "$STATE/closed-dead" ]; then
    fail "a held request ended before the reload"
fi
echo "✓ an order request and an account request are in flight together"

echo "== reload =="
kill -HUP "$FG_PID"
missing=""
wait_state closed-dead 10 || missing="$missing account"
wait_state closed-live 5 || missing="$missing order"
# This line is logged after the connections are closed.
for _ in $(seq 1 25); do grep -q "re-arming driver" "$LOG" && break; sleep 0.2; done
grep -q "re-arming driver" "$LOG" || fail "the driver did not re-arm"

# Send what is still held: a request left behind now runs its handler.
touch "$STATE/release"
sleep 2
pid_alive "$FG_PID" || fail "server died after the held replies were sent (left in flight:${missing:- none})"
[ -z "$missing" ] || fail "reload left a request in flight:$missing"
echo "✓ the reload closed both requests"

kill -QUIT "$FG_PID"
for _ in $(seq 1 50); do pid_gone "$FG_PID" && break; sleep 0.2; done
pid_gone "$FG_PID" || fail "server did not exit within 10 s of SIGQUIT"
rc=0
wait "$FG_PID" || rc=$?
FG_PID=""
[ "$rc" -eq 0 ] || fail "server exited with status $rc after SIGQUIT"

echo "✓ reload with two ACME requests in flight verified"
