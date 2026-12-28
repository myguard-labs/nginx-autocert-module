#!/usr/bin/env bash
#
# autocert_account_key: two hosts with one operator key use one ACME account.
#
# A mock CA has two directories. "eab" needs an External Account Binding that
# is good for one new account only. "open" needs none. Each host has its own
# prefix, its own store and a copy of the same key file.
#
#   host 1   registers both accounts, spending the EAB credential.
#   host 2   must find both accounts by the key, without EAB at "eab". Its store
#            holds an older account.key, which must stay as it is.
#
# The key is never printed; checks answer yes or no.
#
# Inputs (env):
#   SERVER_BIN   - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR- build dir holding objs/*.so
#                  (defaults to the parent of SERVER_BIN's dir)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
# shellcheck source=ci/tests/e2e/mock-ca-readiness.sh
. "$(dirname "${BASH_SOURCE[0]}")/mock-ca-readiness.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-account-key}"
ac_prefix_require "$PREFIX"
CA_PORT="${CA_PORT:-${AC_PORT_14096:-14096}}"
LISTEN_PORT="${AC_PORT_18094:-18094}"
REQS="$PREFIX/requests"

EAB_KID="kid-1"
EAB_HMAC="zWNDZM6eQGHWpSRTPal5eIUYFTu7EajVIoguysqZ9wG44nMEtx3MUAsUDkMTQ12W"

MOCK_PID=""
cleanup() {
    local h
    for h in h1 h2; do
        if [ -f "$PREFIX/$h/logs/nginx.pid" ]; then
            "$SERVER_BIN" -p "$PREFIX/$h" -c "$PREFIX/$h/conf/nginx.conf" \
                -s stop >/dev/null 2>&1 || true
        fi
    done
    if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null || true; fi
    rm -f "$PREFIX/needles"
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX"
chmod 0700 "$PREFIX"
for h in h1 h2; do
    mkdir -p "$PREFIX/$h/logs" "$PREFIX/$h/conf" "$PREFIX/$h/store"
    chmod 0700 "$PREFIX/$h/store"
done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 -nodes \
    -subj "/CN=mock" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

# The operator's key, and an older account.key of host 2. The mock CA gets the
# public halves only.
new_key() {   # new_key <path>
    (umask 077
     openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 \
         -out "$1" 2>/dev/null)
}
new_key "$PREFIX/account.pem"
openssl pkey -in "$PREFIX/account.pem" -pubout -out "$PREFIX/operator.pub"

# The older key sits where a host without the directive would read it: the
# account directory is named after the CA URL.
OLD_DIR="$PREFIX/h2/store/accounts/$(printf '%s' \
    "https://127.0.0.1:${CA_PORT}/eab/dir" | sha256sum | cut -c1-16)"
mkdir -p "$OLD_DIR"
chmod 0700 "$PREFIX/h2/store/accounts" "$OLD_DIR"
new_key "$OLD_DIR/account.key"
openssl pkey -in "$OLD_DIR/account.key" -pubout -out "$PREFIX/older.pub"

for h in h1 h2; do cp -p "$PREFIX/account.pem" "$PREFIX/$h/account.pem"; done
key_state() { stat -c '%a %s %y %z %i' "$1"; sha256sum < "$1"; }
H1_STATE=$(key_state "$PREFIX/h1/account.pem")
H2_STATE=$(key_state "$PREFIX/h2/account.pem")
OLD_STATE=$(key_state "$OLD_DIR/account.key")

# No part of either key in any form: a PEM boundary, standard dump label or
# body line, or the private number as hex, base64 or base64url. Made before the
# first check that prints a log.
(umask 077
 python3 - "$PREFIX/account.pem" "$OLD_DIR/account.key" \
     > "$PREFIX/needles" <<'PYEOF'
import base64
import re
import subprocess
import sys

print("PRIVATE KEY-")
print("Private-Key:")
print("priv:")
for path in sys.argv[1:]:
    with open(path, encoding="ascii") as f:
        for line in f.read().split():
            if len(line) >= 16 and "-" not in line:
                print(line)
    text = subprocess.run(["openssl", "pkey", "-in", path, "-noout", "-text"],
                          check=True, capture_output=True, text=True).stdout
    number = bytes.fromhex(re.sub(r"[^0-9a-f]", "",
                                  text.split("priv:")[1].split("pub:")[0]))
    number = number[-48:].rjust(48, b"\0")
    print(number.hex())
    print(number.hex().upper())
    print(base64.b64encode(number).decode().rstrip("="))
    print(base64.urlsafe_b64encode(number).decode().rstrip("="))
PYEOF
)

# Appends "<CA> <request> <account> <detail> <status>" to the requests file.
# The account of a registration is named by its key: operator, older or other.
cat > "$PREFIX/mockca.py" <<'PYEOF'
import base64
import datetime
import hashlib
import hmac
import itertools
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

prefix, port = sys.argv[1], int(sys.argv[2])
EAB_KID, EAB_HMAC = sys.argv[3], sys.argv[4]
BASE = f"https://127.0.0.1:{port}"
with open(f"{prefix}/ca-key.pem", "rb") as f:
    CA_KEY = serialization.load_pem_private_key(f.read(), None)
with open(f"{prefix}/ca.pem", "rb") as f:
    CA_CERT = x509.load_pem_x509_certificate(f.read())

lock = threading.Lock()
nonces = itertools.count()
requests = open(f"{prefix}/requests", "a", buffering=1)
accounts = {}                   # kid -> public key
by_key = {}                     # (CA, public numbers) -> kid
spent = set()                   # EAB key ids that made an account
orders = {}
order_ids = itertools.count(1)


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key(jwk):
    curve = {"P-256": ec.SECP256R1, "P-384": ec.SECP384R1}[jwk["crv"]]
    return ec.EllipticCurvePublicNumbers(
        int.from_bytes(unb64(jwk["x"]), "big"),
        int.from_bytes(unb64(jwk["y"]), "big"), curve()).public_key()


def known_as(key):
    for name in ("operator", "older"):
        with open(f"{prefix}/{name}.pub", "rb") as f:
            other = serialization.load_pem_public_key(f.read())
        if key.public_numbers() == other.public_numbers():
            return name
    return "other"


def signed_by(key, jws, header):
    settings = {"secp256r1": ("ES256", 32, hashes.SHA256),
                "secp384r1": ("ES384", 48, hashes.SHA384)}.get(key.curve.name)
    if settings is None:
        return False
    algorithm, half, digest = settings
    signature = jws.get("signature")
    if header.get("alg") != algorithm or not isinstance(signature, str):
        return False
    try:
        raw = unb64(signature)
        if len(raw) != 2 * half:
            return False
        key.verify(utils.encode_dss_signature(
            int.from_bytes(raw[:half], "big"),
            int.from_bytes(raw[half:], "big")),
            f"{jws['protected']}.{jws['payload']}".encode(), ec.ECDSA(digest()))
    except (InvalidSignature, ValueError):
        return False
    return True


def eab_ok(eab, jwk, url):
    header = json.loads(unb64(eab["protected"]))
    mac = hmac.new(unb64(EAB_HMAC),
                   f"{eab['protected']}.{eab['payload']}".encode(),
                   hashlib.sha256).digest()
    return (header == {"alg": "HS256", "kid": EAB_KID, "url": url}
            and json.loads(unb64(eab["payload"])) == jwk
            and hmac.compare_digest(unb64(eab["signature"]), mac))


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


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, status, body, location=None):
        kind = ("application/problem+json" if status >= 400
                else "application/json")
        if isinstance(body, bytes):
            kind = "application/pem-certificate-chain"
        else:
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", f"nonce-{next(nonces)}")
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def problem(self, status, kind):
        self.answer(status, {"type": f"urn:ietf:params:acme:error:{kind}"})

    def do_GET(self):
        if self.path == "/dir":  # readiness probe
            self.answer(200, {})
            return
        url = f"{BASE}/{self.path.split('/')[1]}"
        self.answer(200, {"newNonce": f"{url}/nonce",
                          "newAccount": f"{url}/acct",
                          "newOrder": f"{url}/order"})

    do_HEAD = do_GET

    def account(self, ca, url, jws, header, payload):
        jwk = header["jwk"]
        key = public_key(jwk)
        who = known_as(key)
        eab = payload.get("externalAccountBinding")
        sent = ("lookup" if payload.get("onlyReturnExisting")
                else "eab" if eab else "plain")
        numbers = (ca, key.public_numbers())
        kid = by_key.get(numbers)
        kind = None
        # A lookup in this fixture must leave the one-use binding untouched.
        if (not signed_by(key, jws, header)
                or (sent == "lookup" and "externalAccountBinding" in payload)
                or (ca == "open" and "externalAccountBinding" in payload)):
            status, kind = 400, "malformed"
        elif kid:
            status = 200
        elif sent == "lookup":
            status, kind = 400, "accountDoesNotExist"
        elif ca == "eab" and not eab:
            status, kind = 403, "externalAccountRequired"
        elif ca == "eab" and (EAB_KID in spent
                              or not eab_ok(eab, jwk, f"{url}/acct")):
            status, kind = 401, "unauthorized"
        else:
            status = 201
            kid = f"{url}/acct/{sum(c == ca for c, _ in by_key) + 1}"
            by_key[numbers] = kid
            accounts[kid] = key
            if eab:
                spent.add(EAB_KID)
        outcome = f"{sent}:{kind}" if sent == "lookup" and kind else sent
        requests.write(f"{ca} acct {who} {outcome} {status}\n")
        if kind:
            self.problem(status, kind)
        else:
            self.answer(status, {"status": "valid"}, kid)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        jws = json.loads(raw)
        header = json.loads(unb64(jws["protected"]))
        if header.get("url") != f"{BASE}{self.path}":
            with lock:
                requests.write("rejected protected-url fixed malformed 400\n")
            self.problem(400, "malformed")
            return
        payload = unb64(jws["payload"])
        _, ca, what = self.path.split("/", 2)
        url = f"{BASE}/{ca}"
        with lock:
            if what == "acct":
                self.account(ca, url, jws, header, json.loads(payload))
                return
            kid = header.get("kid")
            if kid not in accounts or not kid.startswith(f"{url}/acct/"):
                requests.write(f"{ca} {what} {kid} unknown 400\n")
                self.problem(400, "accountDoesNotExist")
                return
            if not signed_by(accounts[kid], jws, header):
                requests.write(f"{ca} {what} {kid} badsig 400\n")
                self.problem(400, "malformed")
                return
            status, body, location = self.resource(ca, url, what, payload, kid)
            requests.write(f"{ca} {what} {kid} {location or 'signed'} {status}\n")
        self.answer(status, body, location)

    def resource(self, ca, url, what, payload, kid):
        if what == "order":
            order_id = str(next(order_ids))
            orders[(ca, order_id)] = {"kid": kid, "leaf": None}
            return (201, {"status": "ready",
                          "finalize": f"{url}/finalize/{order_id}",
                          "authorizations": [f"{url}/authz/{order_id}"]},
                    f"{url}/order/{order_id}")
        parts = what.split("/")
        if len(parts) != 2:
            return 404, {}, None
        action, order_id = parts
        order = orders.get((ca, order_id))
        if order is None or order["kid"] != kid:
            return 404, {}, None
        if action == "authz":
            return 200, {"status": "valid", "challenges": []}, None
        if action == "finalize":
            order["leaf"] = make_leaf(unb64(json.loads(payload)["csr"]))
            return 200, {"status": "processing"}, None
        if action == "order":
            if order["leaf"] is None:
                return 200, {"status": "ready",
                             "finalize": f"{url}/finalize/{order_id}"}, None
            return (200, {"status": "valid",
                          "certificate": f"{url}/cert/{order_id}"}, None)
        if action == "cert" and order["leaf"] is not None:
            return 200, order["leaf"], None
        return 404, {}, None


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(f"{prefix}/ca.pem", f"{prefix}/ca-key.pem")
server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
server.daemon_threads = True
# Handshake in the handler thread, so one slow client cannot block the others.
server.socket = ctx.wrap_socket(server.socket, server_side=True,
                                do_handshake_on_connect=False)
server.serve_forever()
PYEOF

python3 "$PREFIX/mockca.py" "$PREFIX" "$CA_PORT" "$EAB_KID" "$EAB_HMAC" &
MOCK_PID=$!
wait_for_mock_ca 127.0.0.1 "$CA_PORT" "$PREFIX/ca.pem" "$MOCK_PID" verify || exit 1

# The "open" server takes CA and key from http{}. The "eab" server names its
# own CA, so it needs its own key line.
write_conf() {   # write_conf <host dir> <extra main lines>
    cat > "$1/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the root-created store under sudo
$2
error_log $1/logs/error.log notice;
pid $1/logs/nginx.pid;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_store_path $1/store;
    autocert_ca https://127.0.0.1:${CA_PORT}/open/dir;
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_account_key $1/account.pem;
    server {
        listen 127.0.0.1:${LISTEN_PORT};
        server_name open.example.com;
    }
    server {
        listen 127.0.0.1:${LISTEN_PORT};
        server_name eab.example.com;
        autocert_ca https://127.0.0.1:${CA_PORT}/eab/dir;
        autocert_ca_trusted_certificate $PREFIX/ca.pem;
        autocert_eab_kid $EAB_KID;
        autocert_eab_hmac_key $EAB_HMAC;
        autocert_account_key $1/account.pem;
    }
}
EOF
}

fail() {
    echo "::error::$1"
    # Summarize only known route classes and status codes, never request fields.
    python3 - "$REQS" 2>/dev/null <<'PYEOF' || true
import collections
import sys

counts = collections.Counter()
with open(sys.argv[1], encoding="ascii") as requests:
    for line in requests:
        fields = line.split()
        if len(fields) != 5:
            continue
        ca, route, _, _, status = fields
        route = route.split("/", 1)[0]
        if ca in ("open", "eab") and route in ("acct", "order", "finalize", "cert"):
            if status in ("200", "201", "400", "401", "403"):
                counts[(ca, route, status)] += 1
for (ca, route, status), count in sorted(counts.items()):
    print(f"{ca} {route} status {status}: {count}")
PYEOF
    exit 1
}

check_key_logs() {
    local h=$1 scan_rc=0

    # grep exits 1 for "not found"; an
    # error must not pass for that.
    # The PID file is lifecycle state and can disappear during this scan.
    grep -rqF --exclude=nginx.pid -f "$PREFIX/needles" -- "$PREFIX/$h/logs" || scan_rc=$?
    case $scan_rc in
        1) ;;
        0) echo "::error::$h: key bytes in the log"
           exit 1 ;;
        *) echo "::error::$h: the key search failed (grep exit $scan_rc)"
           exit 1 ;;
    esac
}

run_host_command() {
    local h=$1 action=$2 rc=0
    local output="$PREFIX/$h/logs/$action.out"

    shift 2
    "$SERVER_BIN" -p "$PREFIX/$h" -c "$PREFIX/$h/conf/nginx.conf" "$@" \
        > "$output" 2>&1 || rc=$?
    check_key_logs "$h"
    echo "$h: $action exit status $rc"
    return "$rc"
}

# run_host <host dir>: start, wait until each CA issued or refused, stop.
run_host() {
    local h=$1 ca deadline done_count
    write_conf "$h" ""
    run_host_command "${h##*/}" config -t -q
    run_host_command "${h##*/}" start
    deadline=$((SECONDS + 60))
    while :; do
        done_count=0
        for ca in open eab; do
            if [ -s "$h/store/$ca.example.com/fullchain.pem" ] \
                || grep -qF "registration failed for https://127.0.0.1:${CA_PORT}/$ca/dir" \
                    "$h/logs/error.log"; then
                done_count=$((done_count + 1))
            fi
        done
        [ "$done_count" = 2 ] && break
        [ "$SECONDS" -lt "$deadline" ] || fail "${h##*/}: no certificate within 60 s"
        sleep 0.5
    done
    run_host_command "${h##*/}" quit -s quit
    deadline=$((SECONDS + 30))
    while [ -e "$h/logs/nginx.pid" ]; do
        [ "$SECONDS" -lt "$deadline" ] || fail "${h##*/}: nginx did not quit"
        sleep 0.2
    done
}

echo "== host 1: registers both accounts =="
run_host "$PREFIX/h1"
echo "-- host 2" >> "$REQS"
echo "== host 2: same key, older account.key in the store =="
run_host "$PREFIX/h2"

# One account URL per CA over both hosts, and each request sent as expected.
python3 - "$REQS" <<'PYEOF' || fail "the CA saw other requests than expected"
import sys

hosts = [[]]
with open(sys.argv[1], encoding="ascii") as f:
    for line in f:
        if line.startswith("--"):
            hosts.append([])
        else:
            hosts[-1].append(tuple(line.split()))
bad = []
want = [{"open": ["operator plain 201"],
         "eab": ["operator lookup:accountDoesNotExist 400", "operator eab 201"]},
        {"open": ["operator plain 200"], "eab": ["operator lookup 200"]}]
for n, (seen, expected) in enumerate(zip(hosts, want), 1):
    for ca, list_ in expected.items():
        got = [" ".join(r[2:]) for r in seen if r[:2] == (ca, "acct")]
        if got != list_:
            bad.append(f"host {n}, {ca}: unexpected registrations")
for ca in ("open", "eab"):
    kids = [{r[2] for r in seen if r[0] == ca and r[1] == "order"}
            for seen in hosts]
    urls = sorted(set().union(*kids))
    if len(urls) != 1 or not all(kids):
        bad.append(f"{ca}: expected one account URL used by both hosts")
    order_urls = []
    for n, seen in enumerate(hosts, 1):
        created = [r[3] for r in seen if r[:2] == (ca, "order") and r[-1] == "201"]
        if len(created) != 1:
            bad.append(f"host {n}, {ca}: expected one order, got {len(created)}")
            continue
        order_url = created[0]
        order_urls.append(order_url)
        order_id = order_url.rsplit("/", 1)[-1]
        positions = {}
        for action in ("finalize", "order", "cert"):
            positions[action] = [i for i, r in enumerate(seen)
                                 if r[0] == ca and r[1] == f"{action}/{order_id}"
                                 and r[-1] == "200"]
            if not positions[action]:
                bad.append(f"host {n}, {ca}: missing {action} for order")
        if all(positions.values()) and not (positions["finalize"][0]
                                           < positions["order"][-1]
                                           < positions["cert"][0]):
            bad.append(f"host {n}, {ca}: order lifecycle out of sequence")
    if len(set(order_urls)) != 2:
        bad.append(f"{ca}: hosts did not receive distinct orders")
if any(r[-1] != ("201" if r[1] == "order" else "200")
       for seen in hosts for r in seen if r[1] != "acct"):
    bad.append("a request with a bad signature, account or answer")
if bad:
    sys.exit("\n".join(bad))
PYEOF
echo "✓ two hosts, one account URL per CA; the EAB was sent once"
for ca in open eab; do
    leaf1=$(openssl x509 -in "$PREFIX/h1/store/$ca.example.com/fullchain.pem" \
        -noout -fingerprint -sha256 2>/dev/null) || fail "$ca: host 1 leaf is invalid"
    leaf2=$(openssl x509 -in "$PREFIX/h2/store/$ca.example.com/fullchain.pem" \
        -noout -fingerprint -sha256 2>/dev/null) || fail "$ca: host 2 leaf is invalid"
    [ -n "$leaf1" ] && [ -n "$leaf2" ] || fail "$ca: missing leaf fingerprint"
    [ "$leaf1" != "$leaf2" ] || fail "$ca: both hosts received the same leaf"
done
echo "✓ each host finalized its own order and received a distinct leaf"

for h in h1 h2; do
    check_key_logs "$h"
    for ca in open eab; do
        line="ACME account registered, kid \"https://127.0.0.1:${CA_PORT}/$ca/acct/1\"; use this URL for \"accounturi\" in a CAA record"
        grep -qF -- "$line" "$PREFIX/$h/logs/error.log" || fail "$h: not logged: $line"
    done
done
echo "✓ both hosts log the account URL for a CAA record, no key data"

[ "$(key_state "$PREFIX/h1/account.pem")" = "$H1_STATE" ] \
    && [ "$(key_state "$PREFIX/h2/account.pem")" = "$H2_STATE" ] \
    || fail "the operator's key file changed"
[ "$(key_state "$OLD_DIR/account.key")" = "$OLD_STATE" ] \
    || fail "the older account.key changed"
[ "$(find "$PREFIX/h1/store" "$PREFIX/h2/store" -name 'account*.*')" = "$OLD_DIR/account.key" ] \
    || fail "an account key was made in a store"
echo "✓ key files unchanged, no account.key made"
