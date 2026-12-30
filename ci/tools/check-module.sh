#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/check-module.sh -- does the built module load, refuse a bad config, and
# serve challenges and certificates? Loopback only: no docker, no CA, no root.
#
# Env: SERVER_BIN and NGX_BUILD_DIR, as build-server.sh prints them.
# Exit: 0 all checks pass, 1 one failed.
set -euo pipefail

: "${SERVER_BIN:?run build-server.sh first}" "${NGX_BUILD_DIR:?run build-server.sh first}"
export SERVER_BIN NGX_BUILD_DIR
e2e="$(cd "$(dirname "${BASH_SOURCE[0]}")/../tests/e2e" && pwd)"
module="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
# A new directory: the driver refuses a store that an older run left with a loose mode.
work="$(mktemp -d /tmp/ac-check-module.XXXXXX)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/conf" "$work/logs"

fail() { echo "::error::$*" >&2; exit 1; }
server() { "$SERVER_BIN" -p "$work" -c "$work/conf/nginx.conf" "$@"; }

cat >"$work/conf/nginx.conf" <<EOF
load_module $module;
error_log $work/logs/error.log notice;
events {}
http {
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://acme-staging-v02.api.letsencrypt.org/directory;
    autocert_renew_before 10d;
    autocert_key_type secp256r1;
    autocert_store_layout default;
    autocert_store_path $work/store;
    autocert_challenge tls-alpn-01;
    server {
        listen 8080;
        server_name a.example.com www.a.example.com;
        autocert on;
    }
    server {
        listen 8081;
        server_name b.example.com;
        autocert off;
    }
    server {
        listen 8082;
        server_name ~^re\.example\.com$ *.wild.example.com www.suffix.*;
        autocert on;
    }
}
EOF
server -t
# nginx logs the number of names only on a real start. Two: b is off, and the
# regex and wildcard names cannot be issued.
server
for _ in $(seq 50); do
    ! grep -q 'ACME driver armed on worker 0' "$work/logs/error.log" || break
    sleep 0.2
done
server -s stop || fail "the server does not stop"
cat "$work/logs/error.log"
grep -q 'autocert: 2 name(s) enabled for issuance' "$work/logs/error.log" ||
    fail "wrong number of enabled names"
grep -q 'autocert: ACME driver armed on worker 0' "$work/logs/error.log" ||
    fail "the ACME driver did not start"

# config BODY: BODY inside http{}, checked with -t; the messages go to $work/out.
config() {
    printf 'load_module %s;\nevents {}\nhttp {\n%s\n}\n' "$module" "$1" >"$work/conf/nginx.conf"
    server -t >"$work/out" 2>&1
}
refused() { # refused BODY MESSAGE
    ! config "$1" || fail "accepted: $1"
    grep -q "$2" "$work/out" || fail "refused with another message than '$2': $1: $(cat "$work/out")"
    echo "ok   refused: $1"
}
accepted() {
    config "$1" || fail "refused: $1: $(cat "$work/out")"
    echo "ok   accepted: $1"
}

refused 'server { listen 8080; autocert on; autocert_contact x@; }' 'invalid email'
refused 'autocert_key_type rsa1024;' 'invalid key type'
refused 'autocert_store_layout vault;' 'invalid layout'
refused 'autocert_challenge bogus-01;' 'invalid challenge'
refused 'autocert_key_type secp384r1; autocert_key_type secp256r1;' 'is duplicate'
refused 'server { listen 8080; autocert_renew_before 10d; }' 'directive is not allowed'
refused 'autocert_staging on; autocert_ca https://example.com/dir;' 'mutually exclusive'

accepted 'autocert_staging on; autocert_store_path /tmp/ac-stage;'
accepted 'autocert_store_layout certbot; autocert_store_path /tmp/ac-cb;'
accepted 'autocert_store_layout default;'
for key in p-256 prime256v1 rsa2048 rsa3072 rsa rsa4096; do
    accepted "autocert_key_type $key;"
done
accepted 'autocert_contact ops@example.com;'
accepted 'server { listen 8080; autocert_ca https://example.com/dir; }'

run() { echo "== $1 =="; bash "$e2e/$1"; }

# One live driver, also across a reload and a killed worker.
AC_TEST_PORT=18185 run worker0-driver.sh
AC_TEST_PORT=18178 AC_TEST_PORT2=18191 run http01-challenge.sh
AC_TEST_PORT=18396 PREFIX="/tmp/ac-http01-authority-${SERVER_BIN##*/}" run http01-authority.sh
# The control: with autocert on in the other vhost each "must not leak" case has to
# see the token, so this fails when the test above no longer looks.
AC_TEST_PORT=18397 PREFIX="/tmp/ac-http01-authority-control-${SERVER_BIN##*/}" \
    AC_AUTHORITY_AUTOCERT_ON=1 run http01-authority.sh
AC_TEST_PORT=18179 run tls-serve.sh
AC_TEST_PORT=18180 run tls-alpn-challenge.sh
