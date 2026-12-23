#!/usr/bin/env bash
#
# A CA that no longer knows the ACME account (accountDoesNotExist).
#
# One mock server plays four CAs, one directory path each, for one nginx:
#
#   lost     issues one name, then forgets the account and says so with
#            "Retry-After: 45". It must get a second registration with the same
#            key after 45 s, and then issue the other name without a reload.
#   always   accepts every registration, then denies the account. It must be
#            asked again after 30 s, then after 60 s, with one order each time.
#   busy     answers 503 to its first two registrations, so that it is live
#            about when "always" registers for the third time. It then holds
#            its order answer.
#   good     issues at once, and must not notice the other three.
#
# No request may use an account after the CA has denied it. At the end nginx
# quits while a new registration and an order of another CA are both waiting
# for their answers.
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

PREFIX="${PREFIX:-/tmp/ac-account-lost}"
ac_prefix_require "$PREFIX"
CA_PORT="${CA_PORT:-${AC_PORT_14093:-14093}}"
LISTEN_PORT="${AC_PORT_18093:-18093}"
# The CAs are bootstrapped in this order: "busy" must come before "always",
# whose held registration would otherwise delay it.
NAMES=(a.lost b.lost a.busy a.always b.always a.good)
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

# Appends "<monotonic seconds> <CA> <request> <account> <status>" to the
# requests file. The account is the key for a registration, else the kid.
cat > "$PREFIX/mockca.py" <<'PYEOF'
import base64
import datetime
import hashlib
import itertools
import json
import select
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

prefix, port, QUERY = sys.argv[1], int(sys.argv[2]), sys.argv[3]
BASE = f"https://127.0.0.1:{port}"
with open(f"{prefix}/ca-key.pem", "rb") as f:
    CA_KEY = serialization.load_pem_private_key(f.read(), None)
with open(f"{prefix}/ca.pem", "rb") as f:
    CA_CERT = x509.load_pem_x509_certificate(f.read())

lock = threading.Lock()
nonces = itertools.count()
requests = open(f"{prefix}/requests", "a", buffering=1)
registered = {"lost": 0, "busy": 0, "always": 0, "good": 0}
known = set()                       # kids of the accounts a CA still has
leaves = {}
held = {}                           # CA -> connection with no answer yet
since = {}                          # CA -> when that connection was held
# nginx gives up reading a reply after 60 s, so a held one has time left only
# below this age.
FRESH = 45


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def make_leaf(csr_der):
    csr = x509.load_der_x509_csr(csr_der)
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    now = datetime.datetime.now(datetime.timezone.utc)
    leaf = (x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(CA_CERT.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(san.value, False)
            .sign(CA_KEY, hashes.SHA256()))
    return leaf.public_bytes(serialization.Encoding.PEM)


def hold(ca, connection):
    """Answer nothing for 120 s: nginx quits in the meantime. Writes the
    "both-open" file if the registration of "always" arrives while the order
    of "busy" is still open."""
    with lock:
        held[ca] = connection
        since[ca] = time.monotonic()
        # The client sends nothing more, so a readable socket was closed.
        if (ca == "always" and "busy" in held
                and not select.select(held.values(), [], [], 0)[0]):
            open(f"{prefix}/both-open", "w").close()
    time.sleep(120)


def still_held():
    """Are both requests still open, with time left? Asked before the quit."""
    with lock:
        if set(held) != {"busy", "always"}:
            return 409, {"held": sorted(held)}
        ages = {ca: round(time.monotonic() - when) for ca, when in since.items()}
        closed = [ca for ca, conn in held.items()
                  if select.select([conn], [], [], 0)[0]]
    ok = not closed and max(ages.values()) < FRESH
    return 200 if ok else 409, {"closed": closed, "ages": ages}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body, location=None, delay=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", f"nonce-{next(nonces)}")
        if location:
            self.send_header("Location", location)
        if delay:
            self.send_header("Retry-After", delay)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/dir":  # readiness probe
            self.answer(200, {})
            return
        if self.path == "/held":
            self.answer(*still_held())
            return
        path, _, query = self.path.partition("?")
        if path.endswith("/dir") and query != QUERY:
            self.answer(404, {})
            return
        url = f"{BASE}/{path.split('/')[1]}"
        self.answer(200, {"newNonce": f"{url}/nonce",
                          "newAccount": f"{url}/acct",
                          "newOrder": f"{url}/order"})

    do_HEAD = do_GET

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        jws = json.loads(raw)
        header = json.loads(unb64(jws["protected"]))
        payload = unb64(jws["payload"])
        _, ca, what = self.path.split("/", 2)
        url = f"{BASE}/{ca}"
        if ca == "always" and what == "order" \
                and header["kid"].endswith("/acct/2"):
            # So that the order of "busy" is sent before the third
            # registration of this CA.
            time.sleep(10)
        with lock:
            if what == "acct":
                key = json.dumps(header["jwk"], sort_keys=True).encode()
                who, status = hashlib.sha256(key).hexdigest()[:16], 201
                registered[ca] += 1
                n = registered[ca]
                kid = f"{url}/acct/{n}"
                if ca == "busy" and n < 3:
                    status = 503
                elif ca != "always":
                    known.add(kid)
            else:
                who = header["kid"].removeprefix(BASE)
                status = 200 if header["kid"] in known else 400
                if what == "order" and status == 200:
                    status = 201
            requests.write(f"{time.monotonic():.3f} {ca} {what} {who} "
                           f"{status}\n")
        if what == "acct":
            if status == 503:
                self.answer(503, {
                    "type": "urn:ietf:params:acme:error:serverInternal"})
                return
            if ca == "always" and n == 3:
                hold(ca, self.connection)
            self.answer(201, {"status": "valid"}, kid)
        elif status == 400:
            self.answer(400, {
                "type": "urn:ietf:params:acme:error:accountDoesNotExist"},
                delay="45" if ca == "lost" else None)
        elif what == "order":
            if ca == "busy":
                hold(ca, self.connection)
            self.answer(201, {"status": "ready", "finalize": f"{url}/finalize",
                              "authorizations": [f"{url}/authz"]},
                        f"{url}/order/1")
        elif what == "authz":
            self.answer(200, {"status": "valid", "challenges": []})
        elif what == "finalize":
            leaves[ca] = make_leaf(unb64(json.loads(payload)["csr"]))
            self.answer(200, {"status": "processing"})
        elif what == "order/1":
            self.answer(200, {"status": "valid", "certificate": f"{url}/cert"})
        elif what == "cert":
            if ca == "lost":
                known.discard(f"{url}/acct/1")
            self.answer(200, leaves[ca])
        else:
            self.answer(404, {})


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{prefix}/ca.pem", f"{prefix}/ca-key.pem")
server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
server.daemon_threads = True
# Handshake in the handler thread, so one slow client cannot block the others.
server.socket = ctx.wrap_socket(server.socket, server_side=True,
                                do_handshake_on_connect=False)
server.serve_forever()
PYEOF

python3 "$PREFIX/mockca.py" "$PREFIX" "$CA_PORT" "$QUERY" &
MOCK_PID=$!
wait_for_mock_ca 127.0.0.1 "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" verify || exit 1

SERVERS=""
for name in "${NAMES[@]}"; do
    SERVERS+="
    server {
        listen 127.0.0.1:${LISTEN_PORT};
        server_name ${name}.example.com;
        autocert_ca https://127.0.0.1:${CA_PORT}/${name#*.}/dir?${QUERY};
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
    autocert_ca https://127.0.0.1:${CA_PORT}/good/dir?${QUERY};
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_store_path $PREFIX/store;
    $SERVERS
}
EOF

# Exits 75 until every expected request was seen.
cat > "$PREFIX/check.py" <<'PYEOF'
import os
import sys

SLACK = 15          # seconds; a busy host, and CAs are asked one by one
accts, denied, orders, bad = {}, {}, {}, []
with open(sys.argv[1], encoding="ascii") as lines:
    for line in lines:
        when, ca, what, who, status = line.split()
        if what == "acct":
            accts.setdefault(ca, []).append((float(when), who))
            continue
        if who in denied:
            bad.append(f"{who} used again after the CA denied it: {what}")
        if status == "400":
            denied[who] = float(when)
        if what == "order":
            orders.setdefault(ca, []).append(status)

seen = accts.get("busy", [])
if len({key for _, key in seen}) > 1:
    bad.append("busy: registered with another key")
if len(seen) > 3:
    bad.append(f"busy: {len(seen)} registrations, want 3")

for ca, delays in {"lost": [45], "always": [30, 60], "good": []}.items():
    seen = accts.get(ca, [])
    if len({key for _, key in seen}) > 1:
        bad.append(f"{ca}: registered with another key")
    if len(seen) > len(delays) + 1:
        bad.append(f"{ca}: {len(seen)} registrations, want {len(delays) + 1}")
    for i, delay in enumerate(delays[:max(len(seen) - 1, 0)], 1):
        lost = denied.get(f"/{ca}/acct/{i}")
        if lost is None:
            bad.append(f"{ca}: registration {i + 1} without a denied account")
            continue
        gap = seen[i][0] - lost
        # The worker's clock is cached for one event loop round.
        if not delay - 0.2 <= gap <= delay + SLACK:
            bad.append(f"{ca}: registration {i + 1} after {gap:.1f} s, "
                       f"want {delay} s")
if bad:
    sys.exit("\n".join(bad))
WANT = {"lost": ["201", "400", "201"], "always": ["400", "400"],
        "busy": ["201"], "good": ["201"]}
if orders != WANT or len(accts["always"]) < 3 or not os.path.exists(sys.argv[2]):
    print("waiting:", orders, {ca: len(seen) for ca, seen in accts.items()})
    sys.exit(75)
PYEOF

fail() {
    echo "::error::$1"
    cat "$REQS"
    grep autocert "$LOG" | tail -60
    exit 1
}

account_keys() {
    find "$PREFIX/store" -type f -name 'account*' -exec sha256sum {} + | sort
}

"$SERVER_BIN" -t -q -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
echo "== start: about 100 seconds of real retry delays =="
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

KEYS=""
deadline=$((SECONDS + 240))
while :; do
    sleep 1
    # Every CA has its key once it was asked for an order.
    if [ -z "$KEYS" ] && [ "$(grep -c ' order ' "$REQS")" -ge 4 ]; then
        KEYS=$(account_keys)
    fi
    rc=0
    out=$(python3 "$PREFIX/check.py" "$REQS" "$PREFIX/both-open" 2>&1) || rc=$?
    [ "$rc" = 0 ] && break
    [ "$rc" = 75 ] || fail "$out"
    [ "$SECONDS" -lt "$deadline" ] || fail "timed out: $out"
done
cat "$REQS"
[ "$(wc -l <<<"$KEYS")" = 4 ] || fail "want four account keys: $KEYS"
[ "$(account_keys)" = "$KEYS" ] || fail "an account key file changed"
echo "✓ registered again with the same key, one denied request per account"

for name in a.lost b.lost a.good; do
    openssl x509 -in "$PREFIX/store/$name.example.com/fullchain.pem" \
        -noout -checkhost "$name.example.com" | grep -q 'does match' \
        || fail "no certificate for $name.example.com"
done
echo "✓ issued without a reload after the new registration"

want() { grep -qF -- "$1" "$LOG" || fail "not logged: $1"; }
LOST="does not know the ACME account any more, registering again in"
want "https://127.0.0.1:${CA_PORT}/lost/dir $LOST 45 s"
want "https://127.0.0.1:${CA_PORT}/always/dir $LOST 30 s"
want "https://127.0.0.1:${CA_PORT}/always/dir $LOST 60 s"
for delay in 30 60; do
    want "registration failed for https://127.0.0.1:${CA_PORT}/busy/dir, next attempt in $delay s"
done

echo "✓ a registration started while an order of another CA was open"

echo "== quit while both are open =="
# "both-open" speaks of an earlier moment: ask again, right before the signal.
held=$(curl -sS --max-time 10 --noproxy '*' --cacert "$PREFIX/ca.pem" -w ' %{http_code}' \
    "https://127.0.0.1:${CA_PORT}/held") || fail "the mock CA did not answer"
[ "${held##* }" = 200 ] \
    || fail "the two requests are not both open with time left: $held"
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s quit
deadline=$((SECONDS + 90))
while [ -e "$PREFIX/logs/nginx.pid" ]; do
    [ "$SECONDS" -lt "$deadline" ] || fail "nginx did not quit"
    sleep 1
done
if grep -E 'worker process [0-9]+ exited' "$LOG" | grep -v 'exited with code 0$'; then
    fail "a worker did not exit cleanly"
fi
want "exited with code 0"
echo "✓ clean exit"
if grep -F -- "$QUERY" "$LOG"; then fail "the query of a CA URL is in the log"; fi
echo "✓ no log line shows the query of a CA URL"
