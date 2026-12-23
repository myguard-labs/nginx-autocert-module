#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# With autocert_challenge unset and tls-alpn-01 picked by default, a CA that
# offers http-01 but no tls-alpn-01 is answered over http-01:
#   - a CA that offers both stays on tls-alpn-01, without a new message;
#   - after a reload with two workers, one server falls back while another
#     stays on tls-alpn-01, and a CA that offers neither gets a clear error;
#   - an explicit tls-alpn-01 is not replaced;
#   - without a port-80 listener the fallback also warns.
#
# The CA is a loopback stub that really validates: it fetches the token from
# port 80 and checks the challenge certificate on port 443. Needs root for
# those ports. No container and no traffic beyond loopback.
#
# Inputs (env):
#   SERVER_BIN    - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR - build dir holding objs/*.so (defaults from SERVER_BIN)
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root for ports 80 and 443"
	exit 77
fi

PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-chfb.XXXXXX")
CA_PID='' SERVER_PID=''
cleanup() {
	[ -z "$SERVER_PID" ] || kill "$SERVER_PID" 2>/dev/null || true
	[ -z "$CA_PID" ] || kill "$CA_PID" 2>/dev/null || true
	wait || true
	ac_rm_rf "${PREFIX:?}"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
	-keyout "$PREFIX/ca-key.pem" -out "$PREFIX/ca.pem" -days 2 -nodes \
	-subj "/CN=stub CA" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

# One directory per set of offered types: /<types joined with +>/dir.
cat >"$PREFIX/ca.py" <<'PY'
import base64
import datetime
import hashlib
import http.client
import itertools
import json
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

CERT, KEY = sys.argv[1:]
CA_CERT = x509.load_pem_x509_certificate(open(CERT, "rb").read())
CA_KEY = serialization.load_pem_private_key(open(KEY, "rb").read(), None)
ACME_ID = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.31")
serial = itertools.count(1)
thumbs, orders = {}, {}


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_http(name, token, keyauth):
    # New connections, so that every worker has to know the token.
    for _ in range(24):
        conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=5)
        conn.request("GET", "/.well-known/acme-challenge/" + token,
                     headers={"Host": name})
        reply = conn.getresponse()
        body = reply.read().decode()
        conn.close()
        if reply.status != 200 or body != keyauth:
            return False
    return True


def check_alpn(name, token, keyauth):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(["acme-tls/1"])
    with socket.create_connection(("127.0.0.1", 443), 5) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as tls:
            if tls.selected_alpn_protocol() != "acme-tls/1":
                return False
            cert = x509.load_der_x509_certificate(tls.getpeercert(True))
    value = cert.extensions.get_extension_for_oid(ACME_ID).value.value
    return value == b"\x04\x20" + hashlib.sha256(keyauth.encode()).digest()


CHECKS = {"http-01": check_http, "tls-alpn-01": check_alpn}


def sign(csr, name):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(x509.Name([]))
            .issuer_name(CA_CERT.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(days=60))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]),
                           True)
            .sign(CA_KEY, hashes.SHA256())
            .public_bytes(serialization.Encoding.PEM))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", location=None):
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Replay-Nonce", "nonce-%d" % next(serial))
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        _, types, what = self.path.split("/", 2)
        base = "https://127.0.0.1:%d/%s" % (PORT, types)
        if what == "dir":
            self.reply(200, {"newNonce": base + "/nonce",
                             "newAccount": base + "/account",
                             "newOrder": base + "/order"})
        else:
            self.reply(200)

    do_HEAD = do_GET

    def do_POST(self):
        _, types, what, *rest = self.path.split("/")
        base = "https://127.0.0.1:%d/%s" % (PORT, types)
        jws = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        payload = json.loads(unb64(jws["payload"]) or b"null")

        if what == "account":
            jwk = json.loads(unb64(jws["protected"]))["jwk"]
            jwk = {k: jwk[k] for k in ("crv", "e", "kty", "n", "x", "y")
                   if k in jwk}
            text = json.dumps(jwk, sort_keys=True, separators=(",", ":"))
            thumbs[types] = b64(hashlib.sha256(text.encode()).digest())
            self.reply(201, {"status": "valid"}, base + "/account/1")
            return

        if what == "order" and not rest:
            key = str(next(serial))
            orders[key] = {"name": payload["identifiers"][0]["value"],
                           "status": "pending", "leaf": None}
            self.reply(201, {"status": "pending",
                             "finalize": base + "/finalize/" + key,
                             "authorizations": [base + "/authz/" + key]},
                       base + "/order/" + key)
            return

        key = rest[0]
        order = orders[key]
        if what == "authz":
            self.reply(200, {
                "status": order["status"],
                "identifier": {"type": "dns", "value": order["name"]},
                "challenges": [
                    {"type": t, "status": "pending", "token": "token-" + key,
                     "url": "%s/chal/%s/%s" % (base, key, t)}
                    for t in types.split("+")]})
        elif what == "chal":
            token, kind = "token-" + key, rest[1]
            try:
                good = CHECKS[kind](order["name"], token,
                                    token + "." + thumbs[types])
            except (OSError, x509.ExtensionNotFound) as err:
                print("error", err, flush=True)
                good = False
            order["status"] = "valid" if good else "invalid"
            print("validated" if good else "refused", order["name"], kind,
                  token, flush=True)
            self.reply(200, {"status": order["status"]})
        elif what == "finalize":
            csr = x509.load_der_x509_csr(unb64(payload["csr"]))
            order["leaf"] = sign(csr, order["name"])
            self.reply(200, {"status": "valid",
                             "certificate": base + "/cert/" + key})
        elif what == "cert":
            self.reply(200, order["leaf"])
        elif order["leaf"]:
            self.reply(200, {"status": "valid",
                             "certificate": base + "/cert/" + key})
        else:
            self.reply(200, {"status": "ready" if order["status"] == "valid"
                             else order["status"]})


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
PORT = server.server_address[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
print("ready", PORT, flush=True)
server.serve_forever()
PY
python3 "$PREFIX/ca.py" "$PREFIX/ca.pem" "$PREFIX/ca-key.pem" \
	>"$PREFIX/ca.out" 2>&1 &
CA_PID=$!
for _ in $(seq 100); do
	! grep -q '^ready' "$PREFIX/ca.out" || break
	sleep 0.1
done
port=$(awk '/^ready/ { print $2 }' "$PREFIX/ca.out")
[ -n "$port" ] || { cat "$PREFIX/ca.out"; echo "::error::no stub CA"; exit 1; }

ca() { echo "https://127.0.0.1:$port/$1/dir"; }

D=''
FAILED=0
# check <label> <command...>
check() {
	local label="$1"
	shift
	if "$@"; then
		echo "PASS $label"
		return
	fi
	echo "::error::$label"
	FAILED=1
}

logged() { grep -qF -- "$1" "$D/error.log"; }
# shellcheck disable=SC2317,SC2329 # called through check
not_logged() { ! logged "$1"; }
wait_log() {
	for _ in $(seq "$((FAILED ? 20 : 300))"); do
		! logged "$1" || return 0
		sleep 0.1
	done
	return 1
}
# shellcheck disable=SC2317,SC2329 # called through check
issued() { wait_log "certificate issued and stored for \"$1\""; }
# shellcheck disable=SC2317,SC2329 # called through check
validated() { # <name> <the only type answered for it>
	grep -q "^validated $1 $2 " "$PREFIX/ca.out" &&
		! awk -v n="$1" -v t="$2" '$2 == n && $3 != t { bad = 1 }
			END { exit !bad }' "$PREFIX/ca.out"
}
# shellcheck disable=SC2317,SC2329 # called through check
not_asked() { ! grep -q " $1 " "$PREFIX/ca.out"; }

# run_dir <name>: a fresh log and store for the next server
run_dir() {
	D="$PREFIX/$1"
	mkdir "$D" "$D/store"
	chmod 0700 "$D/store"
	: >"$D/error.log"
}

# config <server blocks>
config() {
	cat >"$D/nginx.conf" <<CONF
load_module $HTTP_SO;
user root;
worker_processes 2;
daemon off;
pid $D/nginx.pid;
error_log $D/error.log notice;
events {}
http {
    log_format worker '\$pid \$status \$uri';
    access_log $D/access.log worker;
    autocert on;
    autocert_store_path $D/store;
    autocert_ca https://127.0.0.1:$port/none/dir; # every server sets its own
$1
}
CONF
}

start() {
	"$SERVER_BIN" -p "$D" -e "$D/error.log" -c "$D/nginx.conf" \
		>"$D/start.out" 2>&1 &
	SERVER_PID=$!
}

stop() {
	[ "$FAILED" -eq 0 ] || {
		cat "$D/start.out"
		grep -vE 'signal|process|epoll' "$D/error.log" | tail -60
		cat "$PREFIX/ca.out"
	} | sed 's/^/    /'
	kill "$SERVER_PID" 2>/dev/null || true
	wait "$SERVER_PID" || true
	SERVER_PID=''
}

# server <name> <offered types> [listen lines]
server() {
	echo "server { ${3-listen 80; listen 443 ssl;} server_name $1;
		autocert_ca $(ca "$2");
		autocert_ca_trusted_certificate $PREFIX/ca.pem; }"
}

NOTICE=', using http-01; set "autocert_challenge" to choose the challenge'
NO80='http-01 is in use but no server listens on port 80'

echo "== default challenge, two workers =="
run_dir default
# reuseport spreads the connections over both workers.
both=$(server both.example.com http-01+tls-alpn-01 \
	'listen 80 reuseport; listen 443 ssl;')
config "$both"
start
check "CA with both types: issued" issued both.example.com
check "CA with both types: tls-alpn-01" validated both.example.com tls-alpn-01
check "CA with both types: no message" \
	not_logged "using http-01"

config "$both
$(server http.example.com dns-01+http-01)
$(server also.example.com http-01+tls-alpn-01)
$(server dns.example.com dns-01)"
kill -HUP "$SERVER_PID"
check "CA without tls-alpn-01: issued after a reload" issued http.example.com
check "CA without tls-alpn-01: http-01" validated http.example.com http-01
check "CA without tls-alpn-01: notice" logged \
	"CA \"$(ca dns-01+http-01)\" offers no tls-alpn-01 for \"http.example.com\"$NOTICE"
check "port 80 has a listener: no warning" not_logged "http-01 is in use"
workers=$(awk '$2 == 200 && /acme-challenge/ { print $1 }' "$D/access.log" |
	sort -u | wc -l)
check "both workers answered the token" [ "$workers" -eq 2 ]
token=$(awk '$2 == "http.example.com" { print $4; exit }' "$PREFIX/ca.out")
status=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 10 \
	-H 'Host: http.example.com' \
	"http://127.0.0.1/.well-known/acme-challenge/${token:-none}" || true)
check "the token is removed after the order" [ "$status" = 404 ]
check "other server: issued" issued also.example.com
check "other server: stays on tls-alpn-01" validated also.example.com tls-alpn-01
check "CA with neither type: clear error" wait_log \
	"CA \"$(ca dns-01)\" offers no usable tls-alpn-01 or http-01 challenge for \"dns.example.com\"; offered: dns-01"
check "CA with neither type: nothing answered" not_asked dns.example.com
check "one fallback notice per order" \
	[ "$(grep -cF -- "$NOTICE" "$D/error.log")" -eq 1 ]
stop

echo "== explicit tls-alpn-01 =="
run_dir explicit
config "autocert_challenge tls-alpn-01;
$(server explicit.example.com dns-01+http-01)"
start
check "explicit tls-alpn-01: clear error" wait_log \
	"CA \"$(ca dns-01+http-01)\" offers no usable tls-alpn-01 challenge for \"explicit.example.com\"; offered: dns-01, http-01"
check "explicit tls-alpn-01: nothing answered" not_asked explicit.example.com
check "explicit tls-alpn-01: no fallback" not_logged "$NOTICE"
stop

echo "== no port-80 listener =="
run_dir no80
config "$(server no80.example.com http-01 'listen 443 ssl;')"
start
check "no port 80: fallback notice" wait_log "\"no80.example.com\"$NOTICE"
check "no port 80: warning" wait_log "$NO80"
stop

[ "$FAILED" -eq 0 ] || exit 1
echo "PASS challenge-fallback"
