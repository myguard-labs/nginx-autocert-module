#!/usr/bin/env bash
#
# tls-alpn-01 full issuance e2e test (M10c) — port 80 NEVER used.
#
# Like order-authz.sh, but the order is driven with `autocert_challenge
# tls-alpn-01;`. The helper builds the RFC 8737 challenge certificate, publishes
# it into the ALPN store (M10b), and the worker serves it at the TLS handshake
# when Pebble's VA connects with ALPN "acme-tls/1". DNS uses the order name
# as SNI, and IP addresses use their RFC 8738 reverse names. Pebble validates
# on a high `tlsPort` with no :80 listener. Verify that each expected SNI was
# served, each authorization reached valid, and each issued certificate has
# the requested SAN and matches its stored private key.
#
# Inputs (env):
#   SERVER_BIN   - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR- build dir holding objs/*.so (defaults to dir of SERVER_BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

# shellcheck source=ci/tests/e2e/image-pins.sh
. "$(dirname "${BASH_SOURCE[0]}")/image-pins.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"

HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-tls-alpn-issue}"
ac_prefix_require "$PREFIX"
RUN_LABEL="${AC_E2E_RUN_TAG:-local}-tls-alpn-$$"
NET_NAME="acalpn-net-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"
PEBBLE_NAME="acalpn-pebble-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"
DNS_NAME="acalpn-dns-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"
ORDER_DOMAIN="alpn.example.com"
ALPN_PORT="${ALPN_PORT:-${AC_PORT_5001:-5001}}"                     # nginx listens ssl here; Pebble VA tlsPort

cleanup() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
    docker rm -f "$PEBBLE_NAME" "$DNS_NAME" >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
# store mode must not depend on the caller's umask (the driver refuses a
# group/other-writable store, and mkdir's mode is umask-filtered).
chmod 0700 "$PREFIX/store"

docker network create ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} --ipv6 --label "myguard.run=$RUN_LABEL" "$NET_NAME"
gateways=$(docker network inspect "$NET_NAME" \
    -f '{{range .IPAM.Config}}{{println .Gateway}}{{end}}')
HOST_IP=$(awk '/\./ {print; exit}' <<< "$gateways")
HOST_IP6=$(awk '/:/ {print; exit}' <<< "$gateways")
if [ -z "$HOST_IP" ] || [ -z "$HOST_IP6" ]; then
    echo "::error::fixture network lacks an IPv4 or IPv6 gateway"
    exit 1
fi
echo "== host IPs reachable from containers: $HOST_IP and $HOST_IP6 =="

echo "== starting challtestsrv (pebble -> 127.0.0.1 for the helper; order domain -> host) =="
DNS_PORT="${DNS_PORT:-${AC_PORT_15453:-15453}}"
MGMT_PORT=$((DNS_PORT + 1))
docker run -d ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} --name "$DNS_NAME" --label "myguard.run=$RUN_LABEL" \
    --network "$NET_NAME" \
    -p "127.0.0.1:${DNS_PORT}":53/udp -p "127.0.0.1:${DNS_PORT}":53/tcp \
    -p "127.0.0.1:${MGMT_PORT}":8055 \
    "$CHALLTESTSRV_IMAGE" \
    -dnsserver :53 -management :8055 \
    -http01 "" -https01 "" -tlsalpn01 "" -doh "" \
    -defaultIPv4 "" -defaultIPv6 ""
DNS_CONTAINER_IP=$(docker inspect -f \
    '{{ (index .NetworkSettings.Networks "'"$NET_NAME"'").IPAddress }}' "$DNS_NAME")

# challtestsrv mgmt readiness, then republish the A records challtestsrv must serve
for i in $(seq 1 30); do
    if curl -sf -X POST "http://127.0.0.1:${MGMT_PORT}/clear-txt" \
            -d '{"host":"_probe.invalid."}' >/dev/null 2>&1; then break; fi
    sleep 1
    [ "$i" = 30 ] && { echo "challtestsrv mgmt did not come up"; docker logs "$DNS_NAME"; exit 1; }
done
curl -sf -X POST "http://127.0.0.1:${MGMT_PORT}/add-a" \
    -d "{\"host\":\"pebble.\",\"addresses\":[\"127.0.0.1\"]}" >/dev/null
curl -sf -X POST "http://127.0.0.1:${MGMT_PORT}/add-a" \
    -d "{\"host\":\"${ORDER_DOMAIN}.\",\"addresses\":[\"${HOST_IP}\"]}" >/dev/null

# Validate tls-alpn-01 on ${ALPN_PORT}. httpPort is set to a closed port (5999)
# to prove http-01 is never used; the VA only dials tlsPort for this challenge.
cat > "$PREFIX/pebble-config.json" <<EOF
{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "test/certs/localhost/cert.pem",
    "privateKey": "test/certs/localhost/key.pem",
    "httpPort": ${AC_PORT_5999:-5999},
    "tlsPort": ${ALPN_PORT},
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false
  }
}
EOF

echo "== starting Pebble (VA -> tls-alpn-01 on :${ALPN_PORT} at the order domain) =="
docker run -d ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} --name "$PEBBLE_NAME" --label "myguard.run=$RUN_LABEL" \
    --network "$NET_NAME" -p "127.0.0.1:${AC_PORT_14000:-14000}":14000 \
    -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_WFE_NONCEREJECT=0 \
    -v "$PREFIX/pebble-config.json:/test/config/pebble-config.json:ro" \
    "$PEBBLE_IMAGE" \
    -config /test/config/pebble-config.json \
    -dnsserver "${DNS_CONTAINER_IP}:53" -strict

for i in $(seq 1 30); do
    if curl -ksf "https://127.0.0.1:${AC_PORT_14000:-14000}/dir" >/dev/null 2>&1; then break; fi
    sleep 1
    [ "$i" = 30 ] && { echo "Pebble did not come up"; docker logs "$PEBBLE_NAME"; exit 1; }
done

docker cp "$PEBBLE_NAME:/test/certs/pebble.minica.pem" "$PREFIX/ca.pem"

# Restrict the fixture listeners to the two bridge addresses and exercise both
# supported TLS versions across the challenge handshakes.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;   # worker-0 ACME driver writes the store; keep worker uid able to
error_log $PREFIX/logs/error.log info;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://pebble:${AC_PORT_14000:-14000}/dir;
    autocert_resolver 127.0.0.1:${DNS_PORT};
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_store_path $PREFIX/store;
    autocert_challenge tls-alpn-01;
    server {
        listen ${HOST_IP}:${ALPN_PORT} ssl;
        ssl_protocols TLSv1.3;
        server_name ${ORDER_DOMAIN} ${HOST_IP};
        autocert on;
    }
    server {
        listen [${HOST_IP6}]:${ALPN_PORT} ssl;
        ssl_protocols TLSv1.2;
        server_name ${HOST_IP6};
        autocert on;
    }
}
EOF

echo "== config test =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

echo "== start: register account, then order DNS, IPv4 and IPv6 certificates =="
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

check_issued() {
    local identifier=$1 sni=$2 segment=$3 verify_name=$4
    local log="$PREFIX/logs/error.log"
    local key="$PREFIX/store/$segment/privkey.pem"
    local chain="$PREFIX/store/$segment/fullchain.pem"
    local i cert_pub key_pub san

    for i in $(seq 1 120); do
        if grep -Fq "autocert: certificate provisioned for \"$identifier\"" "$log"; then
            break
        fi
        if grep -Eq 'autocert: (ACME order failed|authorization poll timed out|authorization did not become valid|finalize failed|order poll timed out|order did not become valid|certificate download failed)' "$log" \
            || [ "$i" = 120 ]; then
            echo "::error::certificate was not provisioned for $identifier"
            grep autocert "$log" || true
            docker logs "$PEBBLE_NAME" 2>&1 | tail -40 || true
            return 1
        fi
        sleep 0.5
    done
    grep -Fq "autocert: authorization for \"$identifier\" is valid" "$log" \
        || { echo "::error::authorization did not reach valid for $identifier"; return 1; }
    grep -Fq "autocert: served tls-alpn-01 challenge cert for \"$sni\"" "$log" \
        || { echo "::error::worker did not serve a tls-alpn-01 challenge cert for $sni"; return 1; }
    if [ ! -f "$key" ] || [ ! -f "$chain" ]; then
        echo "::error::missing issued certificate or key for $identifier"
        return 1
    fi

    # Trust the exact issued leaf here to check that its SAN covers this
    # identifier. Pebble separately checks the SAN on the challenge cert.
    openssl verify -partial_chain -trusted "$chain" "$verify_name" "$identifier" "$chain"
    san=$(openssl x509 -in "$chain" -noout -ext subjectAltName)
    if [[ "$verify_name" == -verify_ip && "$san" == *DNS:* ]]; then
        echo "::error::IP certificate for $identifier contains a DNS SAN"
        return 1
    fi
    if [[ "$verify_name" == -verify_hostname && "$san" != *"DNS:$identifier"* ]]; then
        echo "::error::DNS certificate does not list $identifier in its SAN"
        return 1
    fi
    cert_pub=$(openssl x509 -in "$chain" -noout -pubkey)
    key_pub=$(openssl pkey -in "$key" -pubout)
    [ "$cert_pub" = "$key_pub" ] \
        || { echo "::error::cert pubkey does not match stored privkey for $identifier"; return 1; }
    echo "✓ authorized and issued $identifier using tls-alpn-01 SNI $sni"
}

reverse_name() {
    python3 -c 'from ipaddress import ip_address; import sys; print(ip_address(sys.argv[1]).reverse_pointer)' "$1"
}

SNI4=$(reverse_name "$HOST_IP")
SNI6=$(reverse_name "$HOST_IP6")
SEG6=$(python3 -c 'from ipaddress import IPv6Address; import sys; print("_ip6_" + IPv6Address(sys.argv[1]).exploded.replace(":", "-"))' "$HOST_IP6")
check_issued "$ORDER_DOMAIN" "$ORDER_DOMAIN" "$ORDER_DOMAIN" -verify_hostname
check_issued "$HOST_IP" "$SNI4" "$HOST_IP" -verify_ip
check_issued "$HOST_IP6" "$SNI6" "$SEG6" -verify_ip

echo "✓✓ full DNS, IPv4 and IPv6 tls-alpn-01 issuance verified (no port 80)"
