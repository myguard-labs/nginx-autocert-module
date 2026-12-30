#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# The FreeBSD job of CI Deep (.github/workflows/ci-deep.yml). Docker and the Pebble images do
# not exist there, so this runs in two parts.
#
#   run.sh prepare   on the Linux runner, before the VM starts: fetch and verify
#                    the pinned nginx tarball and cross-build Pebble for FreeBSD
#   run.sh           in the FreeBSD VM, as root: build and load the module, run
#                    the store unit tests, issue and renew one certificate
#                    against Pebble, and check that a broken store turns it red
#
# The VM needs the packages bash, curl and gsed.
#
# It also runs on Linux with AUTOCERT_TEST_NO_RENAMEAT2=1, which builds the
# store code FreeBSD uses (prepare with PEBBLE_GOOS=linux). The names
# a.example.com and d.example.com must resolve to 127.0.0.1; they are added to
# /etc/hosts when it is writable.
#
# Env: AC_FREEBSD_DIR  files of "prepare" and the builds (<repo>/.freebsd-ci)
#      JOBS            make jobs (all CPUs)
#      AC_PORT_5002, AC_PORT_14000, AC_PORT_15000  http-01 and Pebble ports

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DIR="${AC_FREEBSD_DIR:-$ROOT/.freebsd-ci}"

PEBBLE_VERSION=v2.10.1
# The Go checksum of that module version.
PEBBLE_SUM='h1:oKHx3lgN4e5Nno2LKTMrVx+b+NkDptkO9aDireiBDGE='

die() {
    echo "::error::$*" >&2
    exit 1
}

prepare() {
    local json src sum
    mkdir -p "$DIR"
    DIR="$(cd "$DIR" && pwd)"

    # shellcheck source=.github/versions.env
    . "$ROOT/.github/versions.env"
    bash "$ROOT/.github/scripts/fetch-verify.sh" \
        "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
        "$NGINX_VERSION_SHA256" "$DIR/nginx.tar.gz"

    # Pebble publishes no FreeBSD binary, so build the pinned version.
    json=$(cd "$DIR" && go mod download -json \
        "github.com/letsencrypt/pebble/v2@$PEBBLE_VERSION")
    src=$(printf '%s' "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')
    sum=$(printf '%s' "$json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Sum"])')
    [ "$sum" = "$PEBBLE_SUM" ] || die "pebble $PEBBLE_VERSION has checksum $sum, want $PEBBLE_SUM"
    (cd "$src" && CGO_ENABLED=0 GOOS="${PEBBLE_GOOS:-freebsd}" GOARCH=amd64 \
        go build -trimpath -o "$DIR/pebble" ./cmd/pebble)
    cp "$src/test/certs/pebble.minica.pem" "$DIR/ca.pem"
    cp "$src/test/certs/localhost/cert.pem" "$DIR/pebble-cert.pem"
    cp "$src/test/certs/localhost/key.pem" "$DIR/pebble-key.pem"
    chmod 0644 "$DIR/ca.pem" "$DIR/pebble-cert.pem" "$DIR/pebble-key.pem"
    echo "prepared $DIR"
}

case "${1:-}" in
    prepare) prepare; exit 0 ;;
    "") ;;
    *) die "unknown argument: $1" ;;
esac

case "$(uname -s)" in
    FreeBSD) ;;
    Linux)
        [ "${AUTOCERT_TEST_NO_RENAMEAT2:-}" = 1 ] \
            || die "on Linux set AUTOCERT_TEST_NO_RENAMEAT2=1"
        ;;
    *) die "unsupported system: $(uname -s)" ;;
esac

[ -x "$DIR/pebble" ] && [ -f "$DIR/nginx.tar.gz" ] || die "run '$0 prepare' first"
DIR="$(cd "$DIR" && pwd)"
JOBS="${JOBS:-$(getconf _NPROCESSORS_ONLN)}"
HTTP_PORT="${AC_PORT_5002:-5002}"
CA_PORT="${AC_PORT_14000:-14000}"
CA_MGMT_PORT="${AC_PORT_15000:-15000}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/ac-freebsd.XXXXXX")"
chmod 0755 "$WORK"
NGINX="$WORK/nginx/objs/nginx"
MODULE="$WORK/nginx/objs/ngx_http_autocert_module.so"
PREFIX=""
PEBBLE_PID=""

# Stop the server of $PREFIX and wait until its master is gone.
stop_nginx() {
    local pid _
    [ -n "$PREFIX" ] && [ -f "$PREFIX/logs/nginx.pid" ] || return 0
    pid=$(cat "$PREFIX/logs/nginx.pid")
    "$NGINX" -p "$PREFIX" -c "$PREFIX/nginx.conf" -s stop
    for _ in $(seq 1 100); do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 0.1
    done
    die "nginx master $pid did not exit within 10s"
}

cleanup() {
    local rc=$?
    if [ "$rc" -ne 0 ]; then
        if [ -n "$PREFIX" ]; then
            echo "--- $PREFIX/logs/error.log"
            tail -60 "$PREFIX/logs/error.log" 2>/dev/null || true
        fi
        if [ -f "$WORK/pebble.log" ]; then
            echo "--- pebble.log"
            tail -30 "$WORK/pebble.log" || true
        fi
    fi
    (stop_nginx) || true
    [ -z "$PEBBLE_PID" ] || kill "$PEBBLE_PID" 2>/dev/null || true
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "== 1. build nginx and the module on $(uname -sr) =="
mkdir "$WORK/nginx"
tar -xzf "$DIR/nginx.tar.gz" -C "$WORK/nginx" --strip-components=1
# nginx adds -Werror itself. No rewrite module: PCRE is not in the base system.
(
    cd "$WORK/nginx"
    AUTOCERT_TEST=1 ./configure --with-compat --with-threads \
        --with-http_ssl_module --with-http_v2_module \
        --without-http_rewrite_module --add-dynamic-module="$ROOT" \
        >configure.log 2>&1 || { tail -40 configure.log; exit 1; }
    grep -q -- '-Werror' objs/Makefile || { echo "no -Werror in the build"; exit 1; }
    make -j"$JOBS" >make.log 2>&1 || { tail -40 make.log; exit 1; }
)
[ -f "$MODULE" ] || die "no $MODULE"

# conf PREFIX NAME: a server that obtains a certificate for NAME from Pebble.
conf() {
    local user=""
    if [ "$(id -u)" = 0 ]; then user="user root $(id -gn);"; fi
    mkdir -p "$1/logs" "$1/store"
    chmod 0700 "$1/store"
    cat >"$1/nginx.conf" <<CONF
load_module $MODULE;
$user
error_log $1/logs/error.log notice;
events {}
http {
    access_log off;
    autocert on;
    autocert_ca https://127.0.0.1:${CA_PORT}/dir;
    autocert_ca_trusted_certificate $DIR/ca.pem;
    autocert_store_path $1/store;
    autocert_renew_before 1h;
    server { listen 127.0.0.1:${HTTP_PORT}; server_name $2; }
}
CONF
}

start_nginx() {
    "$NGINX" -t -p "$PREFIX" -c "$PREFIX/nginx.conf"
    "$NGINX" -p "$PREFIX" -c "$PREFIX/nginx.conf"
}

serial_of() {
    openssl x509 -in "$1" -noout -serial 2>/dev/null || true
}

# wait_serial CHAIN OLD SECONDS: print the serial of CHAIN once it is a regular
# file holding another certificate than OLD.
wait_serial() {
    local cur i
    for i in $(seq 1 $(($3 * 2))); do
        cur=""
        if [ -f "$1" ] && [ ! -L "$1" ]; then cur=$(serial_of "$1"); fi
        if [ -n "$cur" ] && [ "$cur" != "$2" ]; then
            echo "$cur"
            return 0
        fi
        sleep 0.5
    done
    return 1
}

reload_nginx() {
    "$NGINX" -p "$PREFIX" -c "$PREFIX/nginx.conf" -s reload
}

echo "== 2. load the module, zero-config server =="
# A shared object with missing symbols links fine; only loading it shows that.
mkdir -p "$WORK/zero/logs"
cat >"$WORK/zero/nginx.conf" <<CONF
load_module $MODULE;
events {}
http {
    autocert on;
    server { listen 127.0.0.1:${HTTP_PORT}; server_name a.example.com; }
}
CONF
"$NGINX" -t -p "$WORK/zero" -c "$WORK/zero/nginx.conf"

echo "== 3. store unit tests =="
# The unit scripts are written for GNU sed.
if command -v gsed >/dev/null 2>&1; then
    mkdir "$WORK/bin"
    ln -s "$(command -v gsed)" "$WORK/bin/sed"
    PATH="$WORK/bin:$PATH"
fi
# STORE_NORENAME=1 is the only store mode a system without renameat2() has.
for unit in test_runtime_store test_driver_recover test_account_key; do
    STORE_NORENAME=1 NGX_BUILD_DIR="$WORK/nginx" CC="${CC:-cc}" \
        UNIT_BUILD_DIR="$WORK/unit/$unit" bash "$ROOT/ci/tests/unit/$unit.sh"
done
# The registry test reads the FreeBSD process start time of a claim owner.
core="$WORK/nginx/objs/src/core"
os="$WORK/nginx/objs/src/os/unix"
"${CC:-cc}" -Wall -Wextra -Werror -I"$WORK/nginx/src/core" \
    -I"$WORK/nginx/src/event" -I"$WORK/nginx/src/os/unix" -I"$WORK/nginx/objs" \
    "$ROOT/ci/tests/unit/test_requests.c" \
    "$core/ngx_palloc.o" "$core/ngx_string.o" "$os/ngx_time.o" \
    "$core/ngx_times.o" "$os/ngx_alloc.o" "$core/ngx_slab.o" \
    "$core/ngx_rbtree.o" "$core/ngx_crc32.o" "$core/ngx_shmtx.o" \
    "$core/ngx_array.o" -Wl,--wrap=ngx_pnalloc -o "$WORK/unit/test_requests"
"$WORK/unit/test_requests"

echo "== 4. issue and renew against Pebble =="
for name in a.example.com d.example.com; do
    if ! grep -q "[[:space:]]$name\$" /etc/hosts; then
        echo "127.0.0.1 $name" >>/etc/hosts || die "$name must resolve to 127.0.0.1"
    fi
done
# 90s certificates: the renew window is a third of that, so a certificate is due
# 60s after issuance.
cat >"$WORK/pebble.json" <<JSON
{
  "pebble": {
    "listenAddress": "127.0.0.1:${CA_PORT}",
    "managementListenAddress": "127.0.0.1:${CA_MGMT_PORT}",
    "certificate": "$DIR/pebble-cert.pem",
    "privateKey": "$DIR/pebble-key.pem",
    "httpPort": ${HTTP_PORT},
    "tlsPort": 5001,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "profiles": {
      "default": { "description": "short", "validityPeriod": 90 }
    }
  }
}
JSON
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 \
    "$DIR/pebble" -config "$WORK/pebble.json" -strict >"$WORK/pebble.log" 2>&1 &
PEBBLE_PID=$!
for i in $(seq 1 30); do
    if curl -sf --cacert "$DIR/ca.pem" "https://127.0.0.1:${CA_PORT}/dir" >/dev/null; then break; fi
    sleep 1
    [ "$i" = 30 ] && die "Pebble did not come up"
done

PREFIX="$WORK/run"
STORE="$PREFIX/store"
LIVE="$STORE/a.example.com"
CHAIN="$LIVE/fullchain.pem"
KEY="$LIVE/privkey.pem"
conf "$PREFIX" a.example.com
start_nginx
first=$(wait_serial "$CHAIN" "" 90) || die "no certificate issued"
echo "issued: $first"

for _ in $(seq 1 90); do
    openssl x509 -in "$CHAIN" -noout -checkend 30 >/dev/null || break
    sleep 1
done
reload_nginx
second=$(wait_serial "$CHAIN" "$first" 90) || die "certificate not renewed"
grep -q '"a.example.com" within renew window' "$PREFIX/logs/error.log" \
    || die "renewed, but not for its age"
echo "renewed: $second"

# The new serial must also be what the server sends.
TLS_PORT=$((CA_MGMT_PORT + 1))
stop_nginx
sed "s/server_name a.example.com;/server_name a.example.com; listen 127.0.0.1:${TLS_PORT} ssl;/" \
    "$PREFIX/nginx.conf" >"$PREFIX/nginx.conf.tls"
mv "$PREFIX/nginx.conf.tls" "$PREFIX/nginx.conf"
start_nginx
served=""
for _ in $(seq 1 40); do
    served=$(openssl s_client -connect "127.0.0.1:${TLS_PORT}" \
        -servername a.example.com </dev/null 2>/dev/null \
        | openssl x509 -noout -serial 2>/dev/null || true)
    [ "$served" = "$(serial_of "$CHAIN")" ] && break
    sleep 0.5
done
[ "$served" = "$(serial_of "$CHAIN")" ] && [ "$served" != "$first" ] \
    || die "served '$served', not the renewed certificate"

# FreeBSD reports a symlink refused by O_NOFOLLOW as EMLINK, not ELOOP.
for file in "$CHAIN" "$KEY"; do
    old=$(serial_of "$CHAIN")
    stop_nginx
    rm "$file"
    ln -s /etc/hosts "$file"
    start_nginx
    wait_serial "$CHAIN" "$old" 90 >/dev/null \
        || die "symlinked $(basename "$file"): no new certificate"
    for _ in $(seq 1 40); do
        [ -L "$file" ] || break
        sleep 0.5
    done
    [ -f "$file" ] && [ ! -L "$file" ] || die "$(basename "$file") is still a symlink"
    echo "symlinked $(basename "$file") refused and replaced"
done

# A crash between the two renames of an update leaves only "<name>.~0~".
orders() {
    grep -c 'starting ACME order for' "$PREFIX/logs/error.log" || true
}
stop_nginx
old=$(serial_of "$CHAIN")
before=$(orders)
mv "$LIVE" "$LIVE.~0~"
start_nginx
for _ in $(seq 1 60); do
    [ -f "$CHAIN" ] && break
    sleep 0.5
done
[ "$(serial_of "$CHAIN")" = "$old" ] || die "interrupted update not put back"
[ "$(orders)" = "$before" ] || die "interrupted update ordered a new certificate"
echo "interrupted update put back"

stop_nginx
left=$(find "$STORE" -name '*.tmp' -o -name '*.~*~')
[ -z "$left" ] || die "left in the store: $left"
for dir in "$STORE" "$LIVE"; do
    [ -n "$(find "$dir" -prune -perm 700)" ] || die "$dir is not mode 0700"
done
[ -n "$(find "$KEY" -prune -perm 600)" ] || die "$KEY is not mode 0600"
echo "no staging directory left, modes 0700 and 0600"

echo "== 5. control: a broken store must fail =="
# A file where the certificate directory belongs. It stops root too, unlike a
# read-only directory.
PREFIX="$WORK/control"
conf "$PREFIX" d.example.com
echo keep >"$PREFIX/store/d.example.com"
start_nginx
if wait_serial "$PREFIX/store/d.example.com/fullchain.pem" "" 30 >/dev/null; then
    die "a certificate was reported stored in a broken store"
fi
grep -q 'store path "d.example.com" is not a directory' "$PREFIX/logs/error.log" \
    || die "control: no store error, so it failed for another reason"
[ "$(cat "$PREFIX/store/d.example.com")" = keep ] || die "the store overwrote a file"
stop_nginx
PREFIX=""

echo "== FreeBSD checks passed on $(uname -sr) =="
