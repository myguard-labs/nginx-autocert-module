#!/usr/bin/env bash
#
# M10b tls-alpn-01 ALPN serve-path test (no network / no docker).
#
# A `listen ssl; autocert on; autocert_challenge tls-alpn-01;` server must, when
# a client negotiates ALPN "acme-tls/1" + SNI=<domain> (an ACME CA's RFC 8737
# validation handshake), serve the challenge certificate the helper placed in
# the shared store — a self-signed cert carrying SAN=<domain> and the CRITICAL
# id-pe-acmeIdentifier extension (OID 1.3.6.1.5.5.7.1.31) — instead of the
# real/bootstrap cert. A normal handshake (no acme-tls/1) must still get the
# ordinary cert and negotiate http/1.1.
#
# The challenge cert is seeded directly (autocert_test_alpn) so the serve path
# is exercised without a real ACME order; full issuance with tls-alpn-01 over
# Pebble is M10c.
#
# Inputs (env):
#   SERVER_BIN    - built nginx/angie binary (required)
#   NGX_BUILD_DIR - dir holding objs/*.so (defaults to two levels up from BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"

HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

if [ -n "${PREFIX:-}" ]; then
    ac_prefix_require "$PREFIX"
    mkdir -m 700 "$PREFIX"
else
    PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-tls-alpn.XXXXXX")
fi
PORT="${AC_TEST_PORT:-${AC_PORT_8543:-8543}}"
DOMAIN="alpn.example.com"
DEFAULT_DOMAIN="default.example.com"
KEYAUTH="test-token.0123456789abcdef0123456789abcdef0123456789ab"
ACME_OID="1.3.6.1.5.5.7.1.31"
CONF="$PREFIX/conf/nginx.conf"
PID="$PREFIX/logs/nginx.pid"

stop_server() {
    [ -s "$PID" ] || return 0
    "$SERVER_BIN" -p "$PREFIX" -c "$CONF" -s stop
    for _ in $(seq 1 50); do
        [ ! -e "$PID" ] && return 0
        sleep 0.1
    done
    echo "::error::fixture server did not stop" >&2
    return 1
}

cleanup() {
    if stop_server; then
        ac_rm_rf "$PREFIX"
    fi
}
trap cleanup EXIT

mkdir -p "$PREFIX/logs" "$PREFIX/conf"
mkdir -m 700 "$PREFIX/store"

# An unmanaged listener default proves the handshake can start on another
# context. The managed vhost serves a known certificate from the store.
for name in "$DEFAULT_DOMAIN" "$DOMAIN"; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 1 -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
        -keyout "$PREFIX/$name.key" -out "$PREFIX/$name.pem" 2>/dev/null
done
mkdir "$PREFIX/store/$DOMAIN"
cp "$PREFIX/$DOMAIN.pem" "$PREFIX/store/$DOMAIN/fullchain.pem"
cp "$PREFIX/$DOMAIN.key" "$PREFIX/store/$DOMAIN/privkey.pem"
chmod 600 "$PREFIX/store/$DOMAIN/privkey.pem"

start_server() {
    local challenge_config=${1:-} default_protocols=${2:-TLSv1.2 TLSv1.3}

    : > "$PREFIX/logs/error.log"
    cat > "$CONF" <<EOF
load_module $HTTP_SO;
pid $PID;
error_log $PREFIX/logs/error.log info;
events {}
http {
    ssl_protocols TLSv1.2 TLSv1.3;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:1/directory;
    # Nothing listens on the CA port, and the trust file is unrelated to any CA.
    autocert_ca_trusted_certificate $PREFIX/$DEFAULT_DOMAIN.pem;
    $challenge_config
    server {
        listen 127.0.0.1:$PORT ssl default_server;
        server_name $DEFAULT_DOMAIN;
        ssl_protocols $default_protocols;
        ssl_certificate $PREFIX/$DEFAULT_DOMAIN.pem;
        ssl_certificate_key $PREFIX/$DEFAULT_DOMAIN.key;
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        server_name $DOMAIN;
        ssl_certificate $PREFIX/ignored.pem;
        ssl_certificate_key $PREFIX/ignored.key;
        autocert on;
    }
}
EOF
    "$SERVER_BIN" -t -p "$PREFIX" -c "$CONF"
    "$SERVER_BIN" -p "$PREFIX" -c "$CONF"
}

handshake() {
    local name=$1 version=$2 protocol=$3
    timeout 10 openssl s_client -connect "127.0.0.1:$PORT" -servername "$name" \
        "-tls$version" -alpn "$protocol" </dev/null
}

negotiated() {
    local reply=$1 version=$2 protocol=$3
    grep -Fq "New, TLSv${version/_/.}, Cipher is " <<< "$reply" \
        && grep -Fxq "ALPN protocol: $protocol" <<< "$reply"
}

DIGEST=$(printf '%s' "$KEYAUTH" | openssl dgst -sha256 -binary \
    | od -An -v -tx1 | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')

challenge_cert() {
    local name=$1 version=$2 reply leaf

    if ! reply=$(handshake "$name" "$version" acme-tls/1 2>/dev/null) \
        || ! negotiated "$reply" "$version" acme-tls/1; then
        echo "::error::TLSv${version/_/.} $name did not negotiate acme-tls/1" >&2
        return 1
    fi
    leaf=$(openssl x509 <<< "$reply") || return 1
    # The critical extension's value is a DER OCTET STRING (04 20) holding
    # the 32-byte SHA-256 digest of the fixture's key authorization.
    if ! openssl asn1parse <<< "$leaf" | awk -v oid="$ACME_OID" -v digest="$DIGEST" '
        $NF == ":" oid {
            if ((getline && $0 ~ /BOOLEAN *:255$/) && getline) {
                if ($0 ~ ("OCTET STRING *\\[HEX DUMP\\]:0420" digest "$")) found = 1
            }
        }
        END { exit !found }
    ' || ! openssl x509 -noout -ext subjectAltName <<< "$leaf" \
        | grep -Fxq "    DNS:$DOMAIN"; then
        echo "::error::TLSv${version/_/.} $name did not present the designated challenge certificate" >&2
        return 1
    fi
    echo "TLSv${version/_/.} $name verified acme-tls/1, SAN and critical acmeIdentifier digest"
}

ordinary_cert() {
    local name=$1 version=$2 reply actual expected

    if ! reply=$(handshake "$name" "$version" http/1.1 2>/dev/null) \
        || ! negotiated "$reply" "$version" http/1.1; then
        echo "::error::TLSv${version/_/.} $name did not negotiate http/1.1" >&2
        return 1
    fi
    actual=$(openssl x509 -noout -fingerprint -sha256 <<< "$reply") || return 1
    expected=$(openssl x509 -noout -fingerprint -sha256 -in "$PREFIX/$name.pem") || return 1
    if [ "$actual" != "$expected" ]; then
        echo "::error::TLSv${version/_/.} $name did not present its ordinary certificate" >&2
        return 1
    fi
    echo "TLSv${version/_/.} $name verified http/1.1 and the ordinary certificate"
}

wait_for_seed() {
    for _ in $(seq 1 50); do
        if grep -Fq "seeded test tls-alpn-01 cert" "$PREFIX/logs/error.log"; then
            return 0
        fi
        sleep 0.1
    done
    if grep -Fq "seeded test tls-alpn-01 cert" "$PREFIX/logs/error.log"; then
        return 0
    fi
    echo "::error::helper did not seed the challenge cert" >&2
    cat "$PREFIX/logs/error.log" >&2
    return 1
}

alpn_config="autocert_challenge tls-alpn-01;
    autocert_test_alpn $DOMAIN $KEYAUTH;"
start_server "$alpn_config"
wait_for_seed

# Collect both protocol outcomes even when one is red on the base build.
status=0
UPPER_DOMAIN=${DOMAIN^^}
for version in 1_2 1_3; do
    challenge_cert "$DOMAIN" "$version" || status=1
    challenge_cert "$UPPER_DOMAIN" "$version" || status=1
    ordinary_cert "$DOMAIN" "$version" || status=1
    ordinary_cert "$DEFAULT_DOMAIN" "$version" || status=1
done

stop_server
start_server
for version in 1_2 1_3; do
    ordinary_cert "$DOMAIN" "$version" || status=1
    if reply=$(handshake "$DOMAIN" "$version" acme-tls/1 2>&1) \
        || ! grep -Fqi 'alert no application protocol' <<< "$reply"; then
        echo "::error::TLSv${version/_/.} missing tls-alpn-01 config did not reject acme-tls/1" >&2
        status=1
    else
        echo "TLSv${version/_/.} rejected acme-tls/1 without tls-alpn-01 config"
    fi
done

# Angie 1.11 introduced native SNI routing before protocol selection. With
# mixed policies the TLS 1.2 vhost must remain reachable when ALPN is enabled,
# without allowing TLS 1.2 on the TLS 1.3-only default.
server_version=$("$SERVER_BIN" -v 2>&1)
if [[ $server_version =~ Angie/([0-9]+)\.([0-9]+)\. ]] \
    && (( 10#${BASH_REMATCH[1]} > 1 || 10#${BASH_REMATCH[2]} >= 11 )); then
    echo "Checking native SNI routing with a TLS 1.3-only default"
    stop_server
    start_server "$alpn_config" TLSv1.3
    wait_for_seed
    ordinary_cert "$DOMAIN" 1_2 || status=1
    challenge_cert "$DOMAIN" 1_2 || status=1
    ordinary_cert "$DEFAULT_DOMAIN" 1_3 || status=1
    if reply=$(handshake "$DEFAULT_DOMAIN" 1_2 http/1.1 2>&1) \
        || ! grep -Fqi 'alert protocol version' <<< "$reply"; then
        echo "::error::TLS 1.3-only default did not reject TLS 1.2" >&2
        status=1
    else
        echo "TLS 1.3-only default rejected TLS 1.2"
    fi
fi

[ "$status" -eq 0 ]
echo "ALL TLS-ALPN-01 SERVE-PATH CHECKS PASSED"
