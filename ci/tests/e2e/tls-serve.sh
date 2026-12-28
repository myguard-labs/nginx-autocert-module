#!/usr/bin/env bash
#
# M7 certificate serving test (loopback only).
#
# A `listen ssl; autocert on;` server with NO ssl_certificate must:
#   1. start (autocert seeds a bootstrap SSL_CTX so the listener comes up),
#   2. serve a self-signed bootstrap cert (CN=localhost) when no real cert is
#      yet on disk for the requested SNI,
#   3. serve the real <store>/<sni>/fullchain.pem once it exists, picked by SNI,
#   4. hot-reload a renewed cert (changed mtime) with NO config reload.
#   5. select a local IP leaf for no-SNI clients of the owning default server,
#   6. complete every HTTPS request while the stored pair is unloadable.
#
# Real issuance against Pebble is covered by order-authz.sh; this test exercises
# the serve path in isolation by dropping certs into the store directly.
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
# A root master drops its workers to nobody, which cannot read the 0700 store.
[ "$(id -u)" -ne 0 ] || {
    echo "::error::tls-serve.sh must not run as root; rerun it as an unprivileged user" >&2
    exit 1
}

# Exercise fallback ownership before this driver starts its listener.
bash "$(dirname "${BASH_SOURCE[0]}")/fallback-inheritance.sh"

PREFIX="${PREFIX:-/tmp/ac-tls-serve}"
ac_prefix_require "$PREFIX"
PORT="${AC_TEST_PORT:-${AC_PORT_8443:-8443}}"
DOMAIN="a.example.com"
IP4=127.0.0.1
IP6=::1
# Configured spelling differs from the accepted socket's usual spelling.
IP6_NAME=0:0:0:0:0:0:0:1
IP6_SEGMENT=_ip6_0000-0000-0000-0000-0000-0000-0000-0001
OTHER_VHOST_IP=127.0.0.2
DISABLED_IP=127.0.0.3
UNKNOWN_IP=127.0.0.4
EXPLICIT_IP=127.0.0.5
FALLBACK=fallback.example.com
# Names whose stored pair is bad before the first handshake.
COLD_BAD="cold-mismatch.example.com cold-garbage.example.com cold-badkey.example.com"
pid=

stop_server() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}
trap stop_server EXIT

ac_rm_rf "${PREFIX:?}"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store/$DOMAIN"
# store mode must not depend on the caller's umask (the driver refuses a
# group/other-writable store, and mkdir's mode is umask-filtered).
chmod 0700 "$PREFIX/store"

# Self-signed DNS or IP leaf in the secure store layout.
gen_cert() {
    local name="$1" san="${2:-DNS:$1}" dir="$PREFIX/store/${3:-$1}"
    mkdir -p "$dir"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$dir/privkey.pem" -out "$dir/fullchain.pem" \
        -days 2 -subj "/CN=$name" -addext "subjectAltName=$san" >/dev/null 2>&1
    chmod 600 "$dir/privkey.pem"
}

gen_cert "$FALLBACK"
for name in $COLD_BAD; do
    gen_cert "$name"
done
openssl ecparam -name prime256v1 -genkey -noout \
    -out "$PREFIX/store/cold-mismatch.example.com/privkey.pem" 2>/dev/null
printf -- '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n' \
    > "$PREFIX/store/cold-garbage.example.com/fullchain.pem"
printf -- '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n' \
    > "$PREFIX/store/cold-badkey.example.com/privkey.pem"
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    server {
        listen 0.0.0.0:$PORT ssl default_server;
        server_name $DOMAIN $IP4 $IP6_NAME $DISABLED_IP $COLD_BAD;
        autocert on;
        location / { return 204; }
    }
    server {
        listen 0.0.0.0:$PORT ssl;
        server_name $OTHER_VHOST_IP;
        autocert on;
    }
    server {
        listen $EXPLICIT_IP:$PORT ssl default_server;
        server_name $EXPLICIT_IP;
        autocert on;
        ssl_certificate $PREFIX/store/$FALLBACK/fullchain.pem;
        ssl_certificate_key $PREFIX/store/$FALLBACK/privkey.pem;
    }
    server {
        listen $DISABLED_IP:$PORT ssl default_server;
        server_name $FALLBACK;
        autocert off;
        ssl_certificate $PREFIX/store/$FALLBACK/fullchain.pem;
        ssl_certificate_key $PREFIX/store/$FALLBACK/privkey.pem;
    }
}
EOF

echo "== config test (listen ssl + autocert on, no ssl_certificate) =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
echo "✓ config accepted with no ssl_certificate"

# --- negative config cases (must be rejected at -t) ---
expect_reject() {
    # $1 = conf file, $2 = grep pattern that must appear in the emerg.
    # nginx -t exits non-zero on rejection; capture output so pipefail/-e on the
    # nginx exit code doesn't mask a successful grep match.
    local out
    out="$("$SERVER_BIN" -t -p "$PREFIX" -c "$1" 2>&1 || true)"
    if grep -q "$2" <<< "$out"; then
        echo "✓ rejected: $2"
    else
        echo "::error::config not rejected as expected ($2)"
        printf '%s\n' "$out" | sed 's/^/    /'
        exit 1
    fi
}

cat > "$PREFIX/conf/neg-var-cert.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/neg.log notice;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:1/directory;
    map \$ssl_server_name \$cf { default /x.pem; }
    server {
        listen $PORT ssl; server_name $DOMAIN; autocert on;
        ssl_certificate \$cf; ssl_certificate_key \$cf;
    }
}
EOF
echo "== reject: variable ssl_certificate + autocert on =="
expect_reject "$PREFIX/conf/neg-var-cert.conf" 'variable .*ssl_certificate'

# Read an attribute of the peer leaf (empty SNI means no SNI).
#
# s_client's exit code is unreliable here: with an empty request body the server
# may close the connection without a TLS close_notify, so s_client reports
# "unexpected eof while reading" (rc=1) even though the handshake completed and
# the peer certificate was received in full. Under `set -euo pipefail` that
# nonzero exit would abort the script mid-test. We only care about the served
# leaf, so capture s_client's output tolerantly (|| true) and let the downstream
# `openssl x509` decide success by whether it parsed a certificate.
peer_cert() {
    local endpoint="$1" sni="$2" out
    local sni_arg=(-noservername)
    shift 2
    [ -z "$sni" ] || sni_arg=(-servername "$sni")
    out=$(timeout 3 openssl s_client -connect "$endpoint" "${sni_arg[@]}" \
              </dev/null 2>/dev/null || true)
    printf '%s\n' "$out" | openssl x509 -noout "$@" 2>/dev/null
}
served_subject() {
    peer_cert "$IP4:$PORT" "$1" -subject
}
served_serial() {
    peer_cert "$IP4:$PORT" "$1" -serial
}
# A full request, not s_client: s_client prints the leaf even when the server
# then fails the handshake. Sleeping first makes each request the one that
# re-reads the store (once per second per name).
https_ok() {
    local label="$1" name="$2" code i
    for i in 1 2; do
        sleep 1.2
        code=$(curl -sk --noproxy '*' --max-time 5 -o /dev/null \
                   -w '%{http_code}' --resolve "$name:$PORT:$IP4" \
                   "https://$name:$PORT/") || true
        if [ "$code" != 204 ]; then
            echo "::error::$label: HTTPS request $i for $name failed ($code)"
            tail -n 5 "$PREFIX/logs/error.log" >&2
            exit 1
        fi
    done
    echo "✓ $label: HTTPS requests completed for $name"
}
start_server() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" \
        -g 'daemon off;' >"$PREFIX/logs/start.out" 2>&1 &
    pid=$!
    for _ in $(seq 1 30); do
        if served_subject "" >/dev/null; then
            return 0
        fi
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    cat "$PREFIX/logs/start.out" "$PREFIX/logs/error.log" >&2
    echo "::error::TLS listener did not become ready" >&2
    return 1
}

echo "== start (no cert on disk yet) =="
start_server

echo "== bootstrap cert before issuance (expect CN=localhost) =="
boot=$(served_subject "$DOMAIN")
case "$boot" in
    *CN*=*localhost) echo "✓ bootstrap cert served pre-issuance ($boot)";;
    *) echo "::error::expected bootstrap CN=localhost, got '$boot'"; exit 1;;
esac

echo "== drop real cert into store, serve it by SNI (expect CN=$DOMAIN) =="
gen_cert "$DOMAIN"
# defeat the 1s stat throttle
sleep 1.2
sub=$(served_subject "$DOMAIN")
case "$sub" in
    *CN*=*"$DOMAIN") echo "✓ real store cert served for SNI $DOMAIN ($sub)";;
    *) echo "::error::expected CN=$DOMAIN, got '$sub'"; exit 1;;
esac

echo "== no-SNI handshake keeps bootstrap before the IP leaf exists =="
nosni=$(served_subject "")
case "$nosni" in
    *CN*=*localhost) echo "✓ no-SNI keeps bootstrap cert ($nosni)";;
    *) echo "::error::no-SNI expected CN=localhost, got '$nosni'"; exit 1;;
esac
bootstrap_fp=$(peer_cert "$IP4:$PORT" "" -sha256 -fingerprint)

https_ok 'good pair' "$DOMAIN"

echo "== hot-reload on mtime change (no config reload) =="
before=$(served_serial "$DOMAIN")
sleep 1.2
gen_cert "$DOMAIN"          # new serial, same name
sleep 1.2
after=$(served_serial "$DOMAIN")
if ! { [ -n "$before" ] && [ -n "$after" ]; }; then echo "::error::missing serial"; exit 1; fi
[ "$before" != "$after" ] || {
    echo "::error::serial unchanged after renew ($before) — no hot-reload"; exit 1; }
echo "✓ renewed cert picked up without reload ($before -> $after)"

echo "== mixed-case SNI resolves to the lowercased store entry =="
# The serve path lowercases the SNI before the names gate / store-path build,
# so an upper/mixed-case SNI must still hit <store>/<lowercased>/fullchain.pem.
UPPER=$(printf '%s' "$DOMAIN" | tr '[:lower:]' '[:upper:]')   # A.EXAMPLE.COM
mixed=$(served_subject "$UPPER")
case "$mixed" in
    *CN*=*"$DOMAIN") echo "✓ mixed-case SNI $UPPER served the $DOMAIN cert ($mixed)";;
    *) echo "::error::mixed-case SNI $UPPER expected CN=$DOMAIN, got '$mixed'"; exit 1;;
esac

echo "== reload failure: garbage fullchain keeps the prior good cert =="
# A renewal that writes an unparsable fullchain.pem must NOT be served; the
# worker keeps the last good cert it already loaded (fails safe, no downtime).
good_serial=$(served_serial "$DOMAIN")
cp "$PREFIX/store/$DOMAIN/fullchain.pem" "$PREFIX/store/$DOMAIN/fullchain.pem.bak"
cp "$PREFIX/store/$DOMAIN/privkey.pem"   "$PREFIX/store/$DOMAIN/privkey.pem.bak"
printf 'not a certificate\n' > "$PREFIX/store/$DOMAIN/fullchain.pem"
https_ok 'garbage fullchain after a good load' "$DOMAIN"
garbage_subject=$(served_subject "$DOMAIN")
garbage_serial=$(served_serial "$DOMAIN")
case "$garbage_subject" in
    *CN*=*"$DOMAIN")
        if [ "$garbage_serial" = "$good_serial" ]; then
            echo "✓ garbage fullchain ignored, prior cert still served ($good_serial)"
        else
            echo "::error::served a different cert after garbage write ($good_serial -> $garbage_serial)"; exit 1
        fi;;
    *) echo "::error::garbage fullchain broke serving, got '$garbage_subject'"; exit 1;;
esac

echo "== reload failure: cert/key mismatch keeps the prior good cert =="
# Write a NEW (different-serial) fullchain paired with an UNRELATED key: the
# mismatch (X509_check_private_key) must be rejected and the prior good pair
# kept. Using a fresh serial means a broken path that loaded the new cert
# regardless of the key would change the served serial and fail this check
# (restoring the identical old cert could not distinguish the two outcomes).
TMPD="$PREFIX/mismatch.tmp"
mkdir -p "$TMPD"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$TMPD/new.key" -out "$TMPD/new.crt" \
    -days 2 -subj "/CN=$DOMAIN" -addext "subjectAltName=DNS:$DOMAIN" >/dev/null 2>&1
new_serial=$(openssl x509 -in "$TMPD/new.crt" -noout -serial 2>/dev/null)
[ "$new_serial" != "$good_serial" ] || { echo "::error::test bug: new cert serial collided with good"; exit 1; }
cp "$TMPD/new.crt" "$PREFIX/store/$DOMAIN/fullchain.pem"          # new cert ...
openssl ecparam -name prime256v1 -genkey -noout \
    -out "$PREFIX/store/$DOMAIN/privkey.pem" 2>/dev/null          # ... unrelated key
chmod 600 "$PREFIX/store/$DOMAIN/privkey.pem"
touch "$PREFIX/store/$DOMAIN/fullchain.pem"
https_ok 'mismatched pair after a good load' "$DOMAIN"
mismatch_serial=$(served_serial "$DOMAIN")
if [ "$mismatch_serial" = "$good_serial" ]; then
    echo "✓ cert/key mismatch rejected, prior cert still served ($good_serial, not $new_serial)"
else
    echo "::error::mismatched pair was loaded ($good_serial -> $mismatch_serial)"; exit 1
fi

echo "== reload failure: wrong-SAN cert keeps the prior good cert =="
# The current on-disk key is deliberate: make the new leaf MATCH that key so
# only the certificate identity check can reject it.
openssl req -x509 -new -key "$PREFIX/store/$DOMAIN/privkey.pem" \
    -out "$TMPD/wrong-san.crt" -days 2 \
    -subj '/CN=wrong.example.com' -addext 'subjectAltName=DNS:wrong.example.com' \
    >/dev/null 2>&1
wrong_san_serial=$(openssl x509 -in "$TMPD/wrong-san.crt" -noout -serial 2>/dev/null)
[ "$wrong_san_serial" != "$good_serial" ] || { echo "::error::test bug: wrong-SAN serial collided with good"; exit 1; }
cp "$TMPD/wrong-san.crt" "$PREFIX/store/$DOMAIN/fullchain.pem"
touch "$PREFIX/store/$DOMAIN/fullchain.pem"
sleep 1.2
wrong_san_served=$(served_serial "$DOMAIN")
if [ "$wrong_san_served" = "$good_serial" ]; then
    echo "✓ wrong-SAN cert rejected, prior cert still served ($good_serial)"
else
    echo "::error::wrong-SAN cert was loaded ($good_serial -> $wrong_san_served)"; exit 1
fi

echo "== reload failure with nothing cached: bootstrap cert, request completes =="
for name in $COLD_BAD; do
    https_ok 'bad pair, cold' "$name"
    case "$(served_subject "$name")" in
        *CN*=*localhost) echo "✓ $name kept the bootstrap cert";;
        *) echo "::error::$name: expected the bootstrap cert"; exit 1;;
    esac
done
for line in 'key/cert mismatch for "cold-mismatch.example.com"' \
    'no leaf cert in' 'bad private key in'
do
    grep -q "$line" "$PREFIX/logs/error.log" || {
        echo "::error::missing rejection log line: $line"; exit 1; }
done

echo "✓ M7 per-SNI certificate serving verified"

fingerprint() {
    openssl x509 -in "$PREFIX/store/$1/fullchain.pem" -noout -sha256 -fingerprint
}
expect_peer() {
    local label="$1" endpoint="$2" sni="$3" expected="$4" got
    got=$(peer_cert "$endpoint" "$sni" -sha256 -fingerprint) || {
        echo "::error::$label: no TLS leaf received"
        return 1
    }
    if [ "$got" != "$expected" ]; then
        echo "::error::$label: expected $expected, got $got"
        return 1
    fi
    echo "PASS $label ($got)"
}

for ip in "$IP4" "$OTHER_VHOST_IP" "$DISABLED_IP" "$UNKNOWN_IP"; do
    gen_cert "$ip" "IP:$ip"
done
gen_cert "$IP6" "IP:$IP6" "$IP6_SEGMENT"
ip4_fp=$(fingerprint "$IP4")
ip6_fp=$(fingerprint "$IP6_SEGMENT")

expect_peer 'native IPv4 without SNI' "$IP4:$PORT" "" "$ip4_fp"
expect_peer 'unconfigured address uses bootstrap' "$UNKNOWN_IP:$PORT" "" "$bootstrap_fp"
expect_peer 'non-default IP vhost keeps listener bootstrap' "$OTHER_VHOST_IP:$PORT" "" "$bootstrap_fp"
expect_peer 'disabled address-specific default keeps its certificate' \
    "$DISABLED_IP:$PORT" "" "$(fingerprint "$FALLBACK")"

[ ! -e "$PREFIX/store/$EXPLICIT_IP/fullchain.pem" ] || {
    echo "::error::explicit fallback test unexpectedly has a managed IP leaf"; exit 1; }
expect_peer 'enabled IP default without managed leaf keeps explicit certificate' \
    "$EXPLICIT_IP:$PORT" "" "$(fingerprint "$FALLBACK")"

# Start IPv6 only after all IPv4 and SNI checks have run. Failure is fatal.
stop_server
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    server {
        listen [$IP6]:$PORT ssl default_server;
        server_name $IP6_NAME;
        autocert on;
    }
}
EOF
echo "== start native IPv6 listener (required) =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" || {
    echo "::error::native IPv6 listener configuration failed"; exit 1; }
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" \
    -g 'daemon off;' >"$PREFIX/logs/start.out" 2>&1 &
pid=$!
for _ in $(seq 1 30); do
    if peer_cert "[$IP6]:$PORT" "" -subject >/dev/null; then
        break
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
done
expect_peer 'native IPv6 without SNI' "[$IP6]:$PORT" "" "$ip6_fp" || {
    cat "$PREFIX/logs/start.out" "$PREFIX/logs/error.log" >&2
    echo "::error::native IPv6 listener failed" >&2
    exit 1
}

# Restore the working DNS fixture for the second listener configuration.
cp "$PREFIX/store/$DOMAIN/fullchain.pem.bak" "$PREFIX/store/$DOMAIN/fullchain.pem"
cp "$PREFIX/store/$DOMAIN/privkey.pem.bak" "$PREFIX/store/$DOMAIN/privkey.pem"
stop_server
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    server {
        listen [::]:$PORT ssl ipv6only=off default_server;
        server_name $DOMAIN $IP4 $IP6_NAME;
        autocert on;
    }
}
EOF
start_server
expect_peer 'IPv4 on a dual-stack listener' "$IP4:$PORT" "" "$ip4_fp"
expect_peer 'IPv6 on a dual-stack listener' "[$IP6]:$PORT" "" "$ip6_fp"
expect_peer 'DNS SNI on an IP destination' "$IP4:$PORT" "$DOMAIN" "$(fingerprint "$DOMAIN")"
