#!/usr/bin/env bash
#
# Default key type fallback: a CA that refuses the default P-384 key at finalize
# (badCSR or badPublicKey) gets one P-256 key in the same order. An explicit
# autocert_key_type is never replaced, and is reported at info level when it
# differs from the default and some server has autocert on.
#
# One loopback mock CA (reached by address, so no DNS) serves every case; the
# first label of a name selects how the CA answers its finalize requests. The
# servers with different configs run side by side on unix sockets.
#
# Inputs (env):
#   SERVER_BIN   - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR- build dir holding objs/*.so (defaults to dir of SERVER_BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"

HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-key-fallback}"
ac_prefix_require "$PREFIX"
CA_PORT="${CA_PORT:-${AC_PORT_14095:-14095}}"
RUNS="default p384 p256 dual off"

MOCK_PID=""
cleanup() {
    local r
    for r in $RUNS; do
        "$SERVER_BIN" -p "$PREFIX/$r" -c "$PREFIX/$r/conf/nginx.conf" -s stop 2>/dev/null || true
    done
    if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX"
EVENTS="$PREFIX/ca-events"
: > "$EVENTS"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 -nodes \
    -subj "/CN=mockca" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

cat > "$PREFIX/mockca.py" <<PYEOF
import base64, datetime, itertools, json, ssl, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

BASE = "https://127.0.0.1:${CA_PORT}"
CA_KEY = serialization.load_pem_private_key(
    open("${PREFIX}/ca-key.pem", "rb").read(), password=None)
CA_CERT = x509.load_pem_x509_certificate(open("${PREFIX}/ca.pem", "rb").read())
ERR = "urn:ietf:params:acme:error:"

# Answers to the finalize requests of one order; past the end it accepts.
BAD_CSR = (400, "badCSR")
SCRIPT = {
    "badcsr": [BAD_CSR],
    "badpub": [(400, "badPublicKey")],
    "refuseall": [BAD_CSR] * 20,
    "explicit": [BAD_CSR] * 20,
    "malformed": [(400, "malformed")],
    "early": [(403, "orderNotReady")],
    "mixed": [(403, "orderNotReady"), BAD_CSR],
    "invalid": [BAD_CSR],
}

lock = threading.Lock()
nonces = itertools.count()
ids = itertools.count(1)
orders = {}

def b64url_dec(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

def event(*words):
    with open("${EVENTS}", "a") as f:
        f.write(" ".join(str(w) for w in words) + "\n")

def make_leaf(csr, name):
    now = datetime.datetime.now(datetime.timezone.utc)
    leaf = (x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(CA_CERT.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .sign(CA_KEY, hashes.SHA256()))
    return leaf.public_bytes(serialization.Encoding.PEM)

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", "nonce-%d" % next(nonces))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/dir":
            self._send(200, {"newNonce": BASE + "/nonce",
                             "newAccount": BASE + "/acct",
                             "newOrder": BASE + "/new-order"})
        else:
            self._send(204)

    do_HEAD = do_GET

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        with lock:
            self.post(raw)

    def post(self, raw):
        if self.path == "/acct":
            self._send(201, {"status": "valid"},
                       extra={"Location": BASE + "/acct/1"})
            return
        payload = b64url_dec(json.loads(raw)["payload"]) if raw else b""
        payload = json.loads(payload) if payload else None
        if self.path == "/new-order":
            i = next(ids)
            o = {"name": payload["identifiers"][0]["value"], "n": 0,
                 "status": "pending", "leaf": None}
            orders[i] = o
            event("order", o["name"], i)
            self._send(201, self.order(i), extra={"Location": "%s/order/%d" % (BASE, i)})
            return
        kind, i = self.path.strip("/").split("/")
        i = int(i)
        o = orders[i]
        if kind == "authz":
            self._send(200, {"status": "valid",
                             "identifier": {"type": "dns", "value": o["name"]},
                             "challenges": []})
        elif kind == "order":
            self._send(200, self.order(i))
        elif kind == "cert":
            self._send(200, o["leaf"], ctype="application/pem-certificate-chain")
        else:
            self.finalize(i, o, x509.load_der_x509_csr(b64url_dec(payload["csr"])))

    def order(self, i):
        o = orders[i]
        r = {"status": o["status"], "finalize": "%s/finalize/%d" % (BASE, i),
             "authorizations": ["%s/authz/%d" % (BASE, i)]}
        if o["status"] == "valid":
            r["certificate"] = "%s/cert/%d" % (BASE, i)
        return r

    def finalize(self, i, o, csr):
        key = csr.public_key()
        curve = getattr(key, "curve", None)
        event("finalize", o["name"], i, curve.name if curve else "rsa")
        label = o["name"].split(".")[0]
        script = SCRIPT.get(label, [])
        o["n"] += 1
        if o["n"] <= len(script):
            code, error = script[o["n"] - 1]
            o["status"] = "invalid" if label == "invalid" else "ready"
            self._send(code, {"type": ERR + error, "detail": "mock " + error},
                       ctype="application/problem+json")
        else:
            o["leaf"] = make_leaf(csr, o["name"])
            o["status"] = "valid"
            self._send(200, self.order(i))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("${PREFIX}/ca.pem", "${PREFIX}/ca-key.pem")
srv = ThreadingHTTPServer(("127.0.0.1", ${CA_PORT}), H)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF

echo "== starting mock ACME CA on :$CA_PORT =="
python3 "$PREFIX/mockca.py" &
MOCK_PID=$!
# shellcheck source=ci/tests/e2e/mock-ca-readiness.sh
. "$(dirname "${BASH_SOURCE[0]}")/mock-ca-readiness.sh"
wait_for_mock_ca 127.0.0.1 "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" insecure || exit 1

# start <run> <autocert on|off> <key type directive or empty> <names...>
start() {
    local enable=$2 key=$3 dir="$PREFIX/$1"
    shift 3
    mkdir -p "$dir/logs" "$dir/conf" "$dir/store"
    # the driver refuses a group/other-writable store
    chmod 0700 "$dir/store"
    cat > "$dir/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the store; keep worker uid able to
error_log $dir/logs/error.log info;
events {}
http {
    autocert $enable;
    autocert_contact admin@example.com;
    autocert_ca "https://127.0.0.1:${CA_PORT}/dir";
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_store_path $dir/store;
    # a sweep every 5s in a test build
    autocert_renew_before 10s;
    $key
    server { listen unix:$dir/http.sock; server_name $*; }
}
EOF
    "$SERVER_BIN" -p "$dir" -c "$dir/conf/nginx.conf"
}

# The failing names come after badcsr: a second order for one of them proves a
# sweep that had already passed the stored P-256 certificate.
start default on "" accept.example.com badcsr.example.com badpub.example.com \
    malformed.example.com early.example.com mixed.example.com \
    invalid.example.com refuseall.example.com
start p384 on "autocert_key_type p384;" explicit.example.com
start p256 on "autocert_key_type p256;" chosen.example.com
start dual on "autocert_key_type p384 rsa2048;" dual.example.com
start off off "autocert_key_type p256;" off.example.com

fail() {
    local r
    echo "::error::$1"
    echo "---- CA events ----"
    cat "$EVENTS"
    for r in $RUNS; do
        echo "---- $r ----"
        grep autocert "$PREFIX/$r/logs/error.log" | tail -30 || true
    done
    exit 1
}

logged() {   # logged <run> <fixed text>
    grep -qF "$2" "$PREFIX/$1/logs/error.log"
}

wait_log() {   # wait_log <run> <fixed text>
    local i
    for i in $(seq 1 180); do
        if logged "$1" "$2"; then return 0; fi
        sleep 0.5
    done
    fail "$1: not logged: $2"
}

# The curves of the finalize requests of the first order for a name.
curves() {
    awk -v name="$1.example.com" '
        $2 != name { next }
        $1 == "order" && !id { id = $3 }
        $1 == "finalize" && $3 == id { out = out sep $4; sep = " " }
        END { print out }' "$EVENTS"
}

expect() {   # expect <label> <curves>
    local got
    got="$(curves "$1")"
    [ "$got" = "$2" ] || fail "$1: finalize keys '$got', expected '$2'"
    echo "✓ $1: $got"
}

order_count() {
    grep -c "^order $1.example.com " "$EVENTS" || true
}

issued() {   # issued <run> <label>
    wait_log "$1" "certificate issued and stored for \"$2.example.com\""
}

stored_curve() {   # stored_curve <run> <label> <curve>
    openssl pkey -in "$PREFIX/$1/store/$2.example.com/privkey.pem" -noout -text \
        | grep -F "ASN1 OID: $3" >/dev/null || fail "$2: stored key is not $3"
}

expect_refused() {   # expect_refused <label> <error>
    logged default "the CA refused a p384 key for \"$1.example.com\" ($2: mock $2); trying p256 in the same order" \
        || fail "$1: no refusal notice"
}

# The override line is written while the config loads.
for r in default p384 dual off; do
    if logged "$r" "is used instead of the default p384"; then
        fail "$r: override line logged"
    fi
done
grep -F 'autocert_key_type "p256" is used instead of the default p384' \
    "$PREFIX/p256/logs/error.log" | grep -F '[info]' >/dev/null \
    || fail "p256: no override line at info"
echo "✓ override line: only for an explicit non-default type with autocert on"

# default key type
issued default accept
expect accept secp384r1
stored_curve default accept secp384r1

issued default badcsr
expect badcsr "secp384r1 secp256r1"
expect_refused badcsr badCSR
stored_curve default badcsr prime256v1

issued default badpub
expect badpub "secp384r1 secp256r1"
expect_refused badpub badPublicKey

issued default malformed
expect malformed "secp384r1 secp384r1"
logged default 'finalize got 400 for "malformed.example.com"; polling order' \
    || fail "malformed: no early retry"

issued default early
expect early "secp384r1 secp384r1"

issued default mixed
expect mixed "secp384r1 secp384r1 secp256r1"

wait_log default "order did not become valid after the CA refused its p384 key; set autocert_key_type p256"
expect invalid secp384r1

wait_log default 'finalize failed for "refuseall.example.com", status 400 (badCSR: mock badCSR); set autocert_key_type to a type this CA accepts'
expect refuseall "secp384r1 secp256r1"

# explicit values
wait_log p384 'finalize failed for "explicit.example.com", status 400 (badCSR: mock badCSR); set autocert_key_type'
expect explicit "secp384r1 secp384r1"
issued p256 chosen
expect chosen secp256r1

# The next sweep must leave the P-256 certificate alone.
for i in $(seq 1 180); do
    [ "$(order_count refuseall)" -ge 2 ] && break
    sleep 0.5
    [ "$i" = 180 ] && fail "refuseall was not ordered again"
done
for label in accept badcsr badpub malformed early mixed; do
    n="$(order_count "$label")"
    [ "$n" -eq 1 ] || fail "$label: $n orders, expected 1"
done
echo "✓ one order per issued name, none after a later sweep"

echo "✓✓ default key fallback verified"
