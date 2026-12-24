#!/usr/bin/env bash
#
# Per-CA account key path + legacy migration (M3, #15) — pure nginx, no CA.
#
# M3 moves the account key from the flat <store>/account.key to a per-CA
# <store>/accounts/<ca_hash>/account.key, and migrates an existing flat key into
# the new location ONCE at startup in an ordinary-only configuration.
# Startup with a Magnolia preset group preserves the flat key and creates
# independent per-group keys. Both checks run before any CA contact.
#
# Inputs (env): SERVER_BIN (required), NGX_BUILD_DIR.

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX="${PREFIX:-/tmp/ac-acct-migrate}"
ac_prefix_require "$PREFIX"
mixed="$PREFIX/mixed"

cleanup() {
    "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop 2>/dev/null || true
    if [ -f "$mixed/logs/nginx.pid" ]; then
        "$SERVER_BIN" -p "$mixed" -c "$mixed/conf/nginx.conf" -s stop 2>/dev/null || true
    fi
}
trap cleanup EXIT

ac_rm_rf "${PREFIX:?}"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
# store mode must not depend on the caller's umask (the driver refuses a
# group/other-writable store, and mkdir's mode is umask-filtered).
chmod 0700 "$PREFIX/store"

# Plant a legacy flat account key with recognizable content + 0600.
LEGACY_CONTENT="LEGACY-ACCOUNT-KEY-$$"
printf '%s\n' "$LEGACY_CONTENT" > "$PREFIX/store/account.key"
chmod 600 "$PREFIX/store/account.key"

# A flat pending file has no per-CA rollover meaning and stays in place.
LEGACY_NEXT_CONTENT="LEGACY-PENDING-KEY-$$"
printf '%s\n' "$LEGACY_NEXT_CONTENT" > "$PREFIX/expected-account-key.next"
cp "$PREFIX/expected-account-key.next" "$PREFIX/store/account.key.next"
chmod 600 "$PREFIX/store/account.key.next"

cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
# Keep worker 0 (the ACME driver) as root when this runs under the documented
# root command, so it can write the root-owned legacy store and perform the
# migration. nginx ignores this with a warning when the master is unprivileged
# (CI), where the store is already worker-owned — so it is correct either way.
user root;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://127.0.0.1:1/dir;     # unreachable: migration is pre-CA
    autocert_store_path $PREFIX/store;
    server {
        listen ${AC_PORT_8080:-8080};
        server_name a.example.com;
        autocert on;
    }
}
EOF

echo "== config accepted =="
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

echo "== start: driver migrates the legacy flat account key =="
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

ok=
for _ in $(seq 1 20); do
    if grep -q "autocert: migrated account key" "$PREFIX/logs/error.log"; then
        ok=1; break
    fi
    sleep 0.3
done
grep "account key" "$PREFIX/logs/error.log" | tail -3 || true
[ -n "$ok" ] || { echo "::error::migration notice not logged"; exit 1; }
echo "✓ migration notice logged"

# Flat key gone; new per-CA key present with the SAME content + 0600.
[ ! -e "$PREFIX/store/account.key" ] \
    || { echo "::error::flat account.key still present after migration"; exit 1; }

new_key=$(echo "$PREFIX"/store/accounts/*/account.key)
[ -s "$new_key" ] || { echo "::error::per-CA account key missing"; ls -R "$PREFIX/store"; exit 1; }

got=$(cat "$new_key")
[ "$got" = "$LEGACY_CONTENT" ] \
    || { echo "::error::migrated key content differs (got '$got')"; exit 1; }

perms=$(stat -c '%a' "$new_key")
[ "$perms" = "600" ] || { echo "::error::migrated key perms $perms, expected 600"; exit 1; }
echo "✓ legacy key moved to $new_key (content + 0600 preserved)"

cmp -s "$PREFIX/expected-account-key.next" "$PREFIX/store/account.key.next" \
    || { echo "::error::flat account.key.next changed"; exit 1; }
[ ! -e "$new_key.next" ] && [ ! -L "$new_key.next" ] \
    || { echo "::error::flat account.key.next moved into per-CA store"; exit 1; }

dperms=$(stat -c '%a' "$(dirname "$new_key")")
[ "$dperms" = "700" ] || { echo "::error::per-CA dir perms $dperms, expected 700"; exit 1; }
echo "✓ per-CA account dir is 0700"

echo "== mixed startup preserves the flat key and creates independent scoped keys =="
mkdir -p "$mixed/logs" "$mixed/conf" "$mixed/store"
chmod 0700 "$mixed/store"
# The flat marker needs no real key material. The two scoped keys must be real.
printf '%s\n' "$LEGACY_CONTENT" > "$mixed/expected-flat"
cp "$mixed/expected-flat" "$mixed/store/account.key"
chmod 0600 "$mixed/store/account.key"
directory="https://acme.insecure.exp.magnolia-ca.dev/directory"

cat > "$mixed/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $mixed/logs/error.log notice;
pid $mixed/logs/nginx.pid;
user root;
events {}
http {
    # A dead loopback resolver: both groups stop there after preparing their
    # account keys, so the CA is never contacted.
    autocert_resolver 127.0.0.1:1;
    autocert_resolver_timeout 1s;
    autocert on;
    autocert_store_path $mixed/store;
    server {
        listen ${AC_PORT_8081:-8081};
        server_name ordinary.example.com;
        autocert_ca $directory;
    }
    server {
        listen ${AC_PORT_8081:-8081};
        server_name preset.example.com;
        autocert_ca magnolia;
    }
}
EOF

"$SERVER_BIN" -t -p "$mixed" -c "$mixed/conf/nginx.conf"
"$SERVER_BIN" -p "$mixed" -c "$mixed/conf/nginx.conf"

hash=$(printf '%s' "$directory" | sha256sum)
ordinary_key="$mixed/store/accounts/${hash:0:16}/account.key"
preset_key="$mixed/store/accounts/magnolia-${hash:0:16}/account.key"
for _ in $(seq 1 20); do
    if [ -s "$ordinary_key" ] && [ -s "$preset_key" ]; then
        break
    fi
    sleep 0.3
done

cmp -s "$mixed/expected-flat" "$mixed/store/account.key" \
    || { echo "::error::mixed startup changed the legacy flat account key"; exit 1; }
[ "$(stat -c '%a' "$mixed/store/account.key")" = 600 ] \
    || { echo "::error::mixed startup changed the legacy flat key permissions"; exit 1; }
for key in "$ordinary_key" "$preset_key"; do
    openssl pkey -in "$key" -noout \
        || { echo "::error::mixed startup did not create a valid key at $key"; exit 1; }
    [ "$(stat -c '%a' "$key")" = 600 ] \
        || { echo "::error::mixed startup created a key with incorrect permissions"; exit 1; }
done
if cmp -s "$ordinary_key" "$preset_key"; then
    echo "::error::ordinary and Magnolia groups share a scoped key"
    exit 1
fi
echo "✓ mixed startup retained the flat key and created two distinct scoped keys"

echo "ALL ACCOUNT-MIGRATION CHECKS PASSED"
