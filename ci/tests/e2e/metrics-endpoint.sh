#!/usr/bin/env bash
#
# autocert_metrics e2e: the Prometheus text endpoint against a real issuance.
#
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Pebble issues a certificate for the docker gateway IP over http-01 (the
# ipv4-issue.sh setup, which needs no DNS record for the identifier). A second
# loopback server carries the metrics locations.
#
# Asserts:
#   - `nginx -t` rejects autocert_metrics outside a location, with an
#     argument, and twice in one location (error controls);
#   - before issuance the endpoint serves valid 0.0.4 text that reports the
#     name as missing and has no expiry sample;
#   - after issuance it reports the name as valid with an expiry sample equal
#     to the stored leaf's notAfter, and a renewal time one renewal window
#     before it;
#   - every body passes a strict exposition reader (and `promtool check
#     metrics` when promtool is on PATH);
#   - Content-Type is text/plain; version=0.0.4, HEAD has no body, POST is 405;
#   - a location without the directive serves no metrics (404), and a
#     metrics location behind `deny all` returns 403 (negative controls);
#   - the order counters are kept in shared memory: a reload that adds a name
#     that cannot validate takes success from 1 to 2 (not back to 1) and counts
#     a failure for the new name, a worker other than the ACME driver serves
#     the same values, and the next reload drops the removed name's series;
#     a further reload that adds the name again starts its counter at 0.
#
# Inputs (env):
#   SERVER_BIN    - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR - build dir holding objs/*.so (defaults to dir of SERVER_BIN)
#   PREFIX        - optional run directory (run-all.sh passes one; it is
#                   wiped before use and kept afterwards). By default a fresh
#                   mktemp -d one that is removed on exit. Either way it must
#                   pass prefix-guard.sh.

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

# shellcheck source=ci/tests/e2e/image-pins.sh
. "$(dirname "${BASH_SOURCE[0]}")/image-pins.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"

HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

OWN_PREFIX=
if [ -z "${PREFIX:-}" ]; then
    PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-metrics.XXXXXX")
    OWN_PREFIX=1
fi
ac_prefix_require "$PREFIX"

NET_NAME="acmet-net-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"
PEBBLE_NAME="acmet-pebble-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"
DNS_NAME="acmet-dns-${AC_E2E_RUN_TAG:+$AC_E2E_RUN_TAG-}$$"

HTTP_PORT="${AC_PORT_5002:-5002}"
TLS_PORT="${AC_PORT_5998:-5998}"
ACME_PORT="${AC_PORT_14000:-14000}"
ACME_MGMT_PORT="${AC_PORT_15000:-15000}"
DNS_PORT="${AC_PORT_15453:-15453}"
MGMT_PORT=$((DNS_PORT + 1))
METRICS_PORT="${AC_PORT_8080:-8080}"
BASE="http://127.0.0.1:${METRICS_PORT}"

cleanup() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
    docker rm -f "$PEBBLE_NAME" "$DNS_NAME" >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
    if [ -n "$OWN_PREFIX" ]; then
        ac_rm_rf "$PREFIX"
    fi
}
trap cleanup EXIT

if [ -z "$OWN_PREFIX" ]; then
    ac_rm_rf "$PREFIX"
fi
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store" "$PREFIX/html"
chmod 0700 "$PREFIX/store"

fail() {
    echo "::error::$*"
    echo "== error log =="
    tail -40 "$PREFIX/logs/error.log" 2>/dev/null || true
    exit 1
}

# Strict reader for the 0.0.4 text format, kept independent of the C writer:
# HELP/TYPE/sample lines only, legal metric and label names, printable ASCII
# label values with only \\, \" and \n escapes, integer values, one TYPE per
# family before its samples (counter exactly for *_total), contiguous families,
# final line feed.
cat > "$PREFIX/check_exposition.py" <<'PY'
import re
import sys

NAME = r"[a-zA-Z_:][a-zA-Z0-9_:]*"
LABEL = r'[a-zA-Z_][a-zA-Z0-9_]*="(?:[\x20-\x21\x23-\x5b\x5d-\x7e]|\\[\\"n])*"'
SAMPLE = re.compile(r"^(%s)(?:\{(%s(?:,%s)*)\})? (-?[0-9]+)$" % (NAME, LABEL, LABEL))
META = re.compile(r"^# (HELP|TYPE) (%s) (.*)$" % NAME)

data = open(sys.argv[1], "rb").read()
if not data.endswith(b"\n"):
    sys.exit("no final line feed")
text = data.decode("ascii")
typed, seen, cur, samples = set(), set(), None, 0
for n, line in enumerate(text.split("\n")[:-1], 1):
    m = META.match(line)
    if m:
        kind, fam, rest = m.groups()
        if kind == "TYPE":
            ok = rest == ("counter" if fam.endswith("_total") else "gauge")
            if not ok or fam in typed or fam in seen:
                sys.exit("line %d: bad TYPE: %r" % (n, line))
            typed.add(fam)
            cur = fam
        continue
    m = SAMPLE.match(line)
    if not m or m.group(1) != cur:
        sys.exit("line %d: bad sample: %r" % (n, line))
    seen.add(cur)
    samples += 1
if samples == 0:
    sys.exit("no samples")
print("strict reader: %d samples, %d families" % (samples, len(typed)))
PY

# Error control: the reader must reject a *_total family typed gauge.
printf '# TYPE x_total gauge\nx_total 0\n' > "$PREFIX/total_gauge.txt"
if python3 -I "$PREFIX/check_exposition.py" "$PREFIX/total_gauge.txt" 2>/dev/null; then
    fail "strict reader accepted a *_total family typed gauge"
fi

check_body() {
    python3 -I "$PREFIX/check_exposition.py" "$1" || fail "strict reader rejected $1"
    if command -v promtool >/dev/null 2>&1; then
        promtool check metrics < "$1" || fail "promtool rejected $1"
        echo "✓ promtool check metrics accepted $1"
    fi
}

docker network create ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} "$NET_NAME" >/dev/null
HOST_IP=$(docker network inspect "$NET_NAME" \
    -f '{{ (index .IPAM.Config 0).Gateway }}')

docker run -d ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} --name "$DNS_NAME" --network "$NET_NAME" \
    -p "${DNS_PORT}":53/udp -p "${DNS_PORT}":53/tcp \
    -p "${MGMT_PORT}":8055 \
    "$CHALLTESTSRV_IMAGE" \
    -dnsserver :53 -management :8055 \
    -http01 "" -https01 "" -tlsalpn01 "" -doh "" \
    -defaultIPv4 "" -defaultIPv6 "" >/dev/null
DNS_CONTAINER_IP=$(docker inspect -f \
    '{{ (index .NetworkSettings.Networks "'"$NET_NAME"'").IPAddress }}' "$DNS_NAME")

for i in $(seq 1 30); do
    if curl --max-time 10 -sf -X POST "http://127.0.0.1:${MGMT_PORT}/clear-txt" \
            -d '{"host":"_probe.invalid."}' >/dev/null 2>&1; then break; fi
    sleep 1
    [ "$i" = 30 ] && { docker logs "$DNS_NAME"; fail "challtestsrv did not come up"; }
done
# The "pebble." A record is added only after the first scrape: until then the
# driver cannot reach the CA, so the pre-issuance check is not a timing race.

cat > "$PREFIX/pebble-config.json" <<EOF
{
  "pebble": {
    "listenAddress": "0.0.0.0:14000",
    "managementListenAddress": "0.0.0.0:15000",
    "certificate": "test/certs/localhost/cert.pem",
    "privateKey": "test/certs/localhost/key.pem",
    "httpPort": ${HTTP_PORT},
    "tlsPort": ${TLS_PORT},
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false
  }
}
EOF

docker run -d ${AC_E2E_OWNER:+--label "myguard.e2e.owner=$AC_E2E_OWNER"} --name "$PEBBLE_NAME" --network "$NET_NAME" \
    -p "${ACME_PORT}":14000 -p "${ACME_MGMT_PORT}":15000 \
    -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_WFE_NONCEREJECT=0 \
    -v "$PREFIX/pebble-config.json:/test/config/pebble-config.json:ro" \
    "$PEBBLE_IMAGE" \
    -config /test/config/pebble-config.json \
    -dnsserver "${DNS_CONTAINER_IP}:53" -strict >/dev/null

for i in $(seq 1 30); do
    if curl --max-time 10 -ksf "https://127.0.0.1:${ACME_PORT}/dir" >/dev/null 2>&1; then break; fi
    sleep 1
    [ "$i" = 30 ] && { docker logs "$PEBBLE_NAME"; fail "Pebble did not come up"; }
done

docker cp "$PEBBLE_NAME:/test/certs/pebble.minica.pem" "$PREFIX/ca.pem"

# $1: extra directives for the metrics server block (error controls).
# EXTRA_NAME: an additional autocert server name (reload checks).
EXTRA_NAME=
write_conf() {
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;
error_log $PREFIX/logs/error.log info;
worker_processes 2;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://pebble:${ACME_PORT}/dir;
    autocert_resolver 127.0.0.1:${DNS_PORT};
    autocert_ca_trusted_certificate $PREFIX/ca.pem;
    autocert_store_path $PREFIX/store;
    autocert_challenge http-01;
    server {
        listen ${HTTP_PORT};
        server_name ${HOST_IP} ${EXTRA_NAME};
        autocert on;
    }
    server {
        listen 127.0.0.1:${METRICS_PORT} reuseport;
        server_name metrics.invalid;
        autocert off;
        root $PREFIX/html;
        location = /metrics {
            autocert_metrics;
            add_header X-Worker-Pid \$pid always;
            allow 127.0.0.1;
            deny all;
        }
        location = /metrics-denied {
            autocert_metrics;
            deny all;
        }
        $1
    }
}
EOF
}

# Error controls: each of these must fail the config test.
expect_reject() {
    local what="$1" frag="$2" want="$3"
    write_conf "$frag"
    if "$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" \
            > "$PREFIX/t.out" 2>&1; then
        cat "$PREFIX/t.out"
        fail "config test accepted autocert_metrics $what"
    fi
    grep -q "$want" "$PREFIX/t.out" \
        || { cat "$PREFIX/t.out"; fail "wrong rejection for $what"; }
    echo "✓ config test rejects autocert_metrics $what"
}

expect_reject "at server level" "autocert_metrics;" "is not allowed here"
expect_reject "with an argument" "location = /x { autocert_metrics on; }" \
    "invalid number of arguments"
expect_reject "twice in a location" \
    "location = /x { autocert_metrics; autocert_metrics; }" "is duplicate"

write_conf ""
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
# The rejected configs above logged their [emerg]; start from a clean log.
: > "$PREFIX/logs/error.log"

# The CA name does not resolve yet, so nothing can be issued before the first
# scrape below.
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

for i in $(seq 1 30); do
    if curl --max-time 10 -s -o /dev/null "$BASE/metrics"; then break; fi
    sleep 0.2
    [ "$i" = 30 ] && fail "metrics listener did not come up"
done

curl --max-time 10 -s -D "$PREFIX/h0" -o "$PREFIX/m0" "$BASE/metrics"
grep -q "^HTTP/1.1 200" "$PREFIX/h0" || fail "metrics did not return 200"
grep -qi '^Content-Type: text/plain; version=0.0.4; charset=utf-8' "$PREFIX/h0" \
    || { cat "$PREFIX/h0"; fail "wrong Content-Type"; }
check_body "$PREFIX/m0"
grep -q '^autocert_metrics_names_omitted 0$' "$PREFIX/m0" \
    || fail "omitted counter missing or non-zero"
grep -q "autocert_certificate_status{name=\"${HOST_IP}\",key_type=\"[a-z0-9]*\",source=\"config\",status=\"missing\"} 1" \
    "$PREFIX/m0" || { cat "$PREFIX/m0"; fail "name not reported as missing before issuance"; }
if grep -q "autocert_certificate_expiry_timestamp_seconds{name=\"${HOST_IP}\"" "$PREFIX/m0"; then
    fail "expiry sample present for a missing certificate"
fi
echo "✓ before issuance: name reported missing, no expiry sample"

# Release issuance: publish the CA name, then reload so a fresh worker-0
# driver orders at once instead of waiting out the resolve-failure backoff.
# Only log lines written after this point count for the issuance wait.
curl --max-time 10 -sf -X POST "http://127.0.0.1:${MGMT_PORT}/add-a" \
    -d '{"host":"pebble.","addresses":["127.0.0.1"]}' >/dev/null \
    || fail "could not add the pebble. A record"
LOG_OFF=$(wc -c < "$PREFIX/logs/error.log")
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s reload

issued=
for i in $(seq 1 180); do
    tail -c +"$((LOG_OFF + 1))" "$PREFIX/logs/error.log" > "$PREFIX/log.new"
    if grep -q 'autocert: certificate provisioned for' "$PREFIX/log.new"; then
        issued=1; break
    fi
    if grep -Eq 'autocert: (ACME order failed|finalize failed|order did not become valid|certificate download failed)' \
            "$PREFIX/log.new"; then
        break
    fi
    sleep 0.5
done
[ -n "$issued" ] || { docker logs "$PEBBLE_NAME" 2>&1 | tail -20; fail "certificate was not provisioned"; }
echo "✓ certificate provisioned for ${HOST_IP}"

CHAIN="$PREFIX/store/${HOST_IP}/fullchain.pem"
[ -f "$CHAIN" ] || fail "missing $CHAIN"
WANT=$(date -u -d "$(openssl x509 -in "$CHAIN" -noout -enddate | cut -d= -f2)" +%s)

# The provisioning log line can precede the counter update: poll, bounded, until
# the first success is visible, as the reload poll below does for 2.
for i in $(seq 1 180); do
    curl --max-time 10 -s -D "$PREFIX/h1" -o "$PREFIX/m1" "$BASE/metrics" || true
    grep -Eq "^autocert_orders_total\\{name=\"${HOST_IP}\",key_type=\"[a-z0-9]+\",result=\"success\"\\} 1\$" \
        "$PREFIX/m1" && break
    sleep 0.5
done
grep -q "^HTTP/1.1 200" "$PREFIX/h1" || fail "metrics did not return 200 after issuance"
check_body "$PREFIX/m1"
grep -q "autocert_certificate_status{name=\"${HOST_IP}\",key_type=\"[a-z0-9]*\",source=\"config\",status=\"valid\"} 1" \
    "$PREFIX/m1" || { cat "$PREFIX/m1"; fail "name not reported valid after issuance"; }
grep -Eq "^autocert_certificate_expiry_timestamp_seconds\\{name=\"${HOST_IP}\",key_type=\"[a-z0-9]+\"\\} ${WANT}\$" \
    "$PREFIX/m1" || { cat "$PREFIX/m1"; fail "expiry sample != leaf notAfter (${WANT})"; }
grep -Eq "^autocert_orders_total\\{name=\"${HOST_IP}\",key_type=\"[a-z0-9]+\",result=\"success\"\\} 1\$" \
    "$PREFIX/m1" || { cat "$PREFIX/m1"; fail "first issuance not counted as one success"; }
echo "✓ after issuance: status valid, expiry == leaf notAfter (${WANT})"

NB=$(date -u -d "$(openssl x509 -in "$CHAIN" -noout -startdate | cut -d= -f2)" +%s)
WINDOW=$(sed -n 's/^autocert_renew_before_seconds \([0-9]*\)$/\1/p' "$PREFIX/m1")
[ -n "$WINDOW" ] || { cat "$PREFIX/m1"; fail "no autocert_renew_before_seconds sample"; }
[ "$(((WANT - NB) / 3))" -ge "$WINDOW" ] || WINDOW=$(((WANT - NB) / 3))
grep -Eq "^autocert_certificate_renewal_timestamp_seconds\\{name=\"${HOST_IP}\",key_type=\"[a-z0-9]+\"\\} $((WANT - WINDOW))\$" \
    "$PREFIX/m1" || { cat "$PREFIX/m1"; fail "renewal sample != notAfter - window ($((WANT - WINDOW)))"; }
echo "✓ renewal time is one window (${WINDOW}s) before notAfter"

LEN=$(wc -c < "$PREFIX/m1")
grep -qi "^Content-Length: ${LEN}" "$PREFIX/h1" \
    || { cat "$PREFIX/h1"; fail "Content-Length does not match the body"; }

# curl -I never reads a body, so read the raw HEAD response to the close and
# require nothing after the header terminator.
python3 -I - "$METRICS_PORT" <<'PY' || fail "HEAD must return 200 with no body"
import socket
import sys

with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10) as sock:
    sock.sendall(b"HEAD /metrics HTTP/1.1\r\nHost: localhost\r\n"
                 b"Connection: close\r\n\r\n")
    raw = b""
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            break
        raw += chunk
head, sep, body = raw.partition(b"\r\n\r\n")
if not head.startswith(b"HTTP/1.1 200 ") or not sep or body:
    sys.exit("HEAD: status=%r body=%d bytes" % (head[:15], len(body)))
PY
echo "✓ HEAD returns headers only"

code=$(curl --max-time 10 -s -D "$PREFIX/hp" -o /dev/null -w '%{http_code}' -X POST -d x "$BASE/metrics")
[ "$code" = 405 ] || fail "POST returned $code, want 405"
grep -qi '^Allow: GET, HEAD' "$PREFIX/hp" || { cat "$PREFIX/hp"; fail "405 without Allow: GET, HEAD"; }
echo "✓ POST is rejected with 405 and Allow: GET, HEAD"

# Negative controls: no directive, no metrics; access rules apply first.
code=$(curl --max-time 10 -s -o "$PREFIX/n0" -w '%{http_code}' "$BASE/other")
[ "$code" = 404 ] || fail "unconfigured location returned $code, want 404"
if grep -q autocert_ "$PREFIX/n0"; then
    fail "unconfigured location served metrics text"
fi
echo "✓ a location without autocert_metrics serves no metrics (404)"

code=$(curl --max-time 10 -s -o "$PREFIX/n1" -w '%{http_code}' "$BASE/metrics-denied")
[ "$code" = 403 ] || fail "deny all location returned $code, want 403"
if grep -q autocert_ "$PREFIX/n1"; then
    fail "denied location served metrics text"
fi
echo "✓ access rules apply before the metrics handler (403)"

# Key-family control: an RSA leaf in the EC slot (a legacy single-RSA store)
# covers the name and is unexpired, but the scheduler treats it as due, so the
# endpoint must report it invalid and publish no expiry for it.
KT=$(sed -n "s/^autocert_certificate_status{name=\"${HOST_IP}\",key_type=\"\(p[0-9]*\)\".*/\1/p" "$PREFIX/m1" | head -n 1)
[ -n "$KT" ] || { cat "$PREFIX/m1"; fail "expected the default EC slot"; }
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=${HOST_IP}" \
    -addext "subjectAltName=IP:${HOST_IP}" \
    -keyout "$PREFIX/rsa.key" -out "$PREFIX/rsa.pem" 2>/dev/null \
    || fail "could not create the RSA control leaf"
cp "$PREFIX/rsa.pem" "$CHAIN"
curl --max-time 10 -s -o "$PREFIX/m2" "$BASE/metrics"
check_body "$PREFIX/m2"
grep -q "autocert_certificate_status{name=\"${HOST_IP}\",key_type=\"${KT}\",source=\"config\",status=\"invalid\"} 1" \
    "$PREFIX/m2" || { cat "$PREFIX/m2"; fail "RSA leaf in the EC slot not reported invalid"; }
if grep -q "autocert_certificate_expiry_timestamp_seconds{name=\"${HOST_IP}\"" "$PREFIX/m2"; then
    fail "expiry sample published for a wrong-family leaf"
fi
if grep -q "autocert_certificate_renewal_timestamp_seconds{name=\"${HOST_IP}\"" "$PREFIX/m2"; then
    fail "renewal sample published for a wrong-family leaf"
fi
echo "✓ wrong key family in the slot is reported invalid, no expiry sample"

# Order counters across reloads. The RSA leaf left above is due, so the next
# driver reissues it: success must go 1 -> 2, which a table reset would show
# as 1. The added name has no address, so its validation fails.
BAD_NAME="noaddress.invalid"

# $1: scrape file, $2: name, $3: result. Prints the counter, or nothing.
order_count() {
    sed -n "s/^autocert_orders_total{name=\"$2\",key_type=\"${KT}\",result=\"$3\"} \([0-9]*\)\$/\1/p" "$1"
}

# Reload with the current EXTRA_NAME and wait for the new driver; sets DRIVER.
reload_driver() {
    local off i
    write_conf ""
    off=$(wc -c < "$PREFIX/logs/error.log")
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s reload
    DRIVER=
    for i in $(seq 1 150); do
        DRIVER=$(tail -c +"$((off + 1))" "$PREFIX/logs/error.log" \
            | sed -n 's/.*ACME driver armed on worker 0, pid \([0-9]*\).*/\1/p' | tail -n 1)
        [ -n "$DRIVER" ] && return 0
        sleep 0.2
    done
    fail "no ACME driver armed after reload"
}

EXTRA_NAME="$BAD_NAME"
reload_driver
done_orders=
for i in $(seq 1 180); do
    curl --max-time 10 -s -o "$PREFIX/m3" "$BASE/metrics" || true
    ok=$(order_count "$PREFIX/m3" "$HOST_IP" success)
    bad=$(order_count "$PREFIX/m3" "$BAD_NAME" failure)
    if [ "$ok" = 2 ] && [ "${bad:-0}" -ge 1 ]; then
        done_orders=1; break
    fi
    sleep 0.5
done
[ -n "$done_orders" ] || { cat "$PREFIX/m3"; fail "after reload: want success=2 for ${HOST_IP} and a failure for ${BAD_NAME}"; }
check_body "$PREFIX/m3"
[ "$(order_count "$PREFIX/m3" "$BAD_NAME" success)" = 0 ] \
    || { cat "$PREFIX/m3"; fail "${BAD_NAME} has no zero success counter"; }
echo "✓ counters survive a reload (success 1 -> 2), the failed name is counted"

# Only the driver writes the counters; another worker must serve them too.
other=
for i in $(seq 1 200); do
    curl --max-time 10 -s -D "$PREFIX/h4" -o "$PREFIX/m4" "$BASE/metrics"
    wpid=$(sed -n 's/^X-Worker-Pid: \([0-9]*\).*/\1/p' "$PREFIX/h4")
    [ -n "$wpid" ] || { cat "$PREFIX/h4"; fail "no X-Worker-Pid header"; }
    if [ "$wpid" != "$DRIVER" ]; then
        other=1; break
    fi
    sleep 0.05
done
[ -n "$other" ] || fail "no scrape reached a worker other than the driver (pid ${DRIVER})"
[ "$(order_count "$PREFIX/m4" "$HOST_IP" success)" = 2 ] \
    && [ "$(order_count "$PREFIX/m4" "$BAD_NAME" failure)" -ge 1 ] \
    || { cat "$PREFIX/m4"; fail "worker ${wpid} does not see the driver's counters"; }
echo "✓ worker ${wpid} (not driver ${DRIVER}) serves the order counters"

EXTRA_NAME=
reload_driver
gone=
for i in $(seq 1 50); do
    curl --max-time 10 -s -o "$PREFIX/m5" "$BASE/metrics" || true
    if [ -s "$PREFIX/m5" ] && ! grep -q "name=\"${BAD_NAME}\"" "$PREFIX/m5"; then
        gone=1; break
    fi
    sleep 0.2
done
[ -n "$gone" ] || { cat "$PREFIX/m5"; fail "${BAD_NAME} still exported after it was removed"; }
check_body "$PREFIX/m5"
[ "$(order_count "$PREFIX/m5" "$HOST_IP" success)" = 2 ] \
    || { cat "$PREFIX/m5"; fail "kept name lost its counter on the second reload"; }
echo "✓ the next reload drops the removed name and keeps the other counter"

# Adding the name again must start from 0, not from the dropped entry. With the
# CA name unpublished no order can run and raise the count meanwhile.
curl --max-time 10 -sf -X POST "http://127.0.0.1:${MGMT_PORT}/clear-a" \
    -d '{"host":"pebble."}' >/dev/null || fail "could not clear the pebble. A record"
EXTRA_NAME="$BAD_NAME"
reload_driver
fresh=
for i in $(seq 1 50); do
    curl --max-time 10 -s -o "$PREFIX/m6" "$BASE/metrics" || true
    if [ "$(order_count "$PREFIX/m6" "$BAD_NAME" failure)" = 0 ]; then
        fresh=1; break
    fi
    sleep 0.2
done
[ -n "$fresh" ] || { cat "$PREFIX/m6"; fail "${BAD_NAME} did not restart at 0 failures after re-adding it"; }
check_body "$PREFIX/m6"
echo "✓ a removed name that is added again starts its counter at 0"

if grep -E '\[(alert|crit|emerg)\]' "$PREFIX/logs/error.log"; then
    fail "alert or worse in the error log"
fi

echo "✓✓ autocert_metrics endpoint verified end-to-end"
