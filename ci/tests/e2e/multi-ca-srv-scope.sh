#!/usr/bin/env bash
#
# per-vhost multi-CA SRV-scope (M4, #15) — pure nginx, no CA needed.
#
# M4 makes the CA knobs (autocert_ca / _ca_certificate / _eab_kid /
# _eab_hmac_key) MAIN+SRV scope: a server{} block can override the http{}
# default CA. This test proves the config layer end to end WITHOUT issuance
# (the worker-0 driver stays single-CA until M5, so it only registers against
# ca_list[0]; full dual-CA issuance is multi-ca.sh in M5):
#
#   * inheritance  — a vhost with no autocert_ca uses the http{} global CA
#   * override     — a vhost with its own autocert_ca lands in its own CA group
#   * grouping     — distinct effective CA URLs => distinct ca_list entries,
#                    asserted via the "N name(s) ... across M CA(s)" log line
#
# Layout: 3 vhosts, 2 distinct effective CAs.
#   CA-A (global default URL): a.example.com  +  c.example.com (inherits)
#   CA-B (per-vhost override):  b.example.com
# => 3 names across 2 CA(s).
#
# Inputs (env): SERVER_BIN (required), NGX_BUILD_DIR.

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-multica-srv}"
ac_prefix_require "$PREFIX"

cleanup() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
}
trap cleanup EXIT

ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
# store mode must not depend on the caller's umask (the driver refuses a
# group/other-writable store, and mkdir's mode is umask-filtered).
chmod 0700 "$PREFIX/store"

# Both CA URLs are unreachable on purpose — we assert config-time grouping, not
# issuance, so the driver's later registration failure against ca_list[0] is
# irrelevant.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://127.0.0.1:1/ca-a;
    autocert_store_path $PREFIX/store;

    # vhost A: inherits the http{} default CA (CA-A).
    server {
        listen ${AC_PORT_8080:-8080};
        server_name a.example.com;
        autocert on;
    }

    # vhost B: overrides the CA per-vhost (CA-B) -> its own ca_list entry.
    server {
        listen ${AC_PORT_8081:-8081};
        server_name b.example.com;
        autocert on;
        autocert_ca https://127.0.0.1:2/ca-b;
    }

    # vhost C: no autocert_ca -> inherits CA-A, joins A's group.
    server {
        listen ${AC_PORT_8082:-8082};
        server_name c.example.com;
        autocert on;
    }
}
EOF

echo "== config accepted =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

echo "== start: postconfig grouping log =="
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

ok=
for _ in $(seq 1 20); do
    if grep -q "name(s) enabled for issuance across" "$PREFIX/logs/error.log"; then
        ok=1; break
    fi
    sleep 0.3
done
grep "enabled for issuance" "$PREFIX/logs/error.log" | tail -2 || true
[ -n "$ok" ] || { echo "::error::grouping log line not found"; exit 1; }

grep -q "3 name(s) enabled for issuance across 2 CA(s)" "$PREFIX/logs/error.log" \
    || { echo "::error::expected '3 name(s) ... across 2 CA(s)'"; exit 1; }
echo "✓ 3 names / 2 distinct CAs: per-vhost override creates a 2nd CA group"

"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
sleep 0.5

# --- negative: same name under two different CAs must fail config (M5 LOW) -----
# One server_name issues ONE certificate from ONE CA. Two vhosts that both list
# the same name but pin different CAs is ambiguous (which CA signs the single
# cert?) — reject at parse instead of silently keeping the first CA.
echo "== negative: same server_name under two different CAs must fail config =="
cat > "$PREFIX/conf/dup.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/dup.log notice;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_store_path $PREFIX/store;
    server {
        listen ${AC_PORT_8086:-8086};
        server_name dup.example.com;
        autocert on;
        autocert_ca https://127.0.0.1:1/ca-a;
    }
    server {
        listen ${AC_PORT_8087:-8087};
        server_name dup.example.com;
        autocert on;
        autocert_ca https://127.0.0.1:2/ca-b;
    }
}
EOF

if "$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/dup.conf" 2>"$PREFIX/logs/dup.err"; then
    echo "::error::same name under two CAs was accepted"; cat "$PREFIX/logs/dup.err"; exit 1
fi
grep -q "claimed by two vhosts with different CAs" "$PREFIX/logs/dup.err" \
    || { echo "::error::expected 'claimed by two vhosts with different CAs'"; \
         cat "$PREFIX/logs/dup.err"; exit 1; }
echo "✓ same name under conflicting CAs rejected at config time"

# --- positive: same name under the SAME CA across two vhosts is fine -----------
echo "== positive: same server_name under the SAME CA is the harmless dup =="
cat > "$PREFIX/conf/same.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/same.log notice;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://127.0.0.1:1/ca-a;
    autocert_store_path $PREFIX/store;
    server { listen ${AC_PORT_8088:-8088}; server_name sds.example.com; autocert on; }
    server { listen ${AC_PORT_8089:-8089}; server_name sds.example.com; autocert on; }
}
EOF
if ! "$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/same.conf" 2>"$PREFIX/logs/same.err"; then
    echo "::error::same name under the same CA was rejected"; cat "$PREFIX/logs/same.err"; exit 1
fi
echo "✓ same name under one CA accepted (deduped, no false conflict)"

echo "ALL MULTI-CA SRV-SCOPE CHECKS PASSED"
