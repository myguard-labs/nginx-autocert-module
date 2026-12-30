#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/guard-suite.sh CASE... -- checks that each need a build of their own.
#
#   production    nginx without the test build: test-only directives are refused and
#                 the .so exports what other modules look up, and nothing private
#   abi           a module built against another Angie than it runs in is refused
#                 with a message, and never crashes
#   experimental  the config checks of a build with the experimental directives
#   slow-drip     an ACME server that sends one byte at a time runs into the total
#                 read limit (nginx and Angie, with short limits compiled in; needs docker)
#   quic          the cases that need HTTP/3 (binds port 443, so it uses sudo)
#   no-renameat2  renewal with the store code that FreeBSD uses (needs docker)
#
#   ci/tools/guard-suite.sh production slow-drip
#
# Builds in .build/guard/. Env: the versions of .github/versions.env
# (.github/scripts/load-versions.sh). Exit: 0 all passed, 2 bad usage.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
e2e="$root/ci/tests/e2e"
work="$root/.build/guard"
: "${NGINX_VERSION:?load .github/versions.env first}" "${ANGIE_VERSION:?load .github/versions.env first}"

fail() { echo "::error::$*" >&2; exit 1; }

# build NAME FLAVOR VERSION COMPILER_FLAGS [CONFIGURE_ARGUMENT...]: a test build in
# $work/NAME. Sets SERVER_BIN and NGX_BUILD_DIR for the test scripts.
build() {
    local dir="$work/$1" cc="cc"
    ! command -v ccache >/dev/null || cc="ccache cc"
    bash "$root/ci/tools/server-source.sh" "$2" "$3" "$dir"
    cd "$dir"
    AUTOCERT_TEST=1 ./configure --with-compat --with-threads --with-http_ssl_module \
        --with-cc="$cc" --with-cc-opt="-Wall -Wextra -Werror $4" "${@:5}" \
        --add-dynamic-module="$root" >configure.log 2>&1 || { tail -40 configure.log; exit 1; }
    make -j"$(nproc)" >make.log 2>&1 || { tail -40 make.log; exit 1; }
    cd "$root"
    test -f "$dir/objs/ngx_http_autocert_module.so"
    SERVER_BIN="$dir/objs/$2"
    [ -x "$SERVER_BIN" ] || SERVER_BIN="$dir/objs/nginx"
    test -x "$SERVER_BIN"
    export SERVER_BIN NGX_BUILD_DIR="$dir"
}

case_production() {
    local dir="$work/production" symbols directive out prefix="$work/production-prefix"
    bash "$root/ci/tools/server-source.sh" nginx "$NGINX_VERSION" "$dir"
    GITHUB_ENV='' GITHUB_WORKSPACE="$root" AC_BUILD_DIR="$dir" AC_BUILD_AUTOCERT_TEST=0 \
        AC_BUILD_EXTRA_CC_OPT="-Wall -Wextra -Werror" \
        bash "$root/ci/tools/ci-build.sh" release

    # The helpers must stay hidden, or a second module that contains them takes
    # over our calls. The hook must be exported: without it dlsym() returns NULL and
    # other modules silently replace our certificate callback.
    symbols="$(nm -D "$dir/objs/ngx_http_autocert_module.so")"
    ! grep ' T ngx_autocert_requests_' <<<"$symbols" ||
        fail "the .so exports ngx_autocert_requests_* (NGX_AUTOCERT_REQUESTS_API)"
    grep -q ' T ngx_autocert_cert_cb_register$' <<<"$symbols" ||
        fail "the .so does not export ngx_autocert_cert_cb_register"

    mkdir -p "$prefix/conf" "$prefix/logs"
    for directive in autocert_test_challenge autocert_test_alpn \
        autocert_test_resolv_conf autocert_test_kv; do
        printf 'load_module %s;\nevents {}\nhttp { %s a b; server { listen 8099; autocert on; } }\n' \
            "$dir/objs/ngx_http_autocert_module.so" "$directive" >"$prefix/conf/nginx.conf"
        out="$("$dir/objs/nginx" -t -p "$prefix" -c "$prefix/conf/nginx.conf" 2>&1 || true)"
        grep -q "unknown directive \"$directive\"" <<<"$out" ||
            fail "a production build accepts $directive: $out"
    done
    # The job exports NGX_BUILD_DIR of its test build; without our own value the
    # script would load that module.
    AC_PRODUCTION=1 SERVER_BIN="$dir/objs/nginx" NGX_BUILD_DIR="$dir" \
        bash "$e2e/config-rejects.sh"
}

case_abi() {
    local archive="${SOURCE_CACHE:-$HOME/.cache/src-tarballs}/angie-$ANGIE_VERSION.tar.gz"
    bash "$root/ci/tools/server-source.sh" angie "$ANGIE_VERSION" "$work/abi"
    ANGIE_URL="file://$archive" WORKSPACE="$root" bash "$e2e/abi-build-and-check.sh"
}

case_experimental() {
    local flavor version
    for flavor in nginx angie; do
        version="$NGINX_VERSION"
        [ "$flavor" = nginx ] || version="$ANGIE_VERSION"
        AUTOCERT_EXPERIMENTAL=1 build "experimental-$flavor" "$flavor" "$version" ""
        AC_EXPERIMENTAL=1 bash "$e2e/config-rejects.sh" 2>&1 | tee "$work/experimental.log"
        grep -qxF 'experimental pqc directory cases ran' "$work/experimental.log" ||
            fail "$flavor: the experimental cases were skipped"
    done
}

case_slow_drip() {
    local flavor version
    for flavor in nginx angie; do
        version="$NGINX_VERSION"
        [ "$flavor" = nginx ] || version="$ANGIE_VERSION"
        build "slow-drip-$flavor" "$flavor" "$version" \
            "-DNGX_AUTOCERT_READ_TOTAL=2000 -DNGX_AUTOCERT_REQUEST_TOTAL=4000"
        bash "$e2e/slowloris-read.sh"
        python3 "$e2e/acme-request-limits.py"
    done
}

case_quic() {
    build quic nginx "$NGINX_VERSION" "" --with-http_v2_module --with-http_v3_module
    # run-all.sh holds the same lock for its tests on the real ports 80 and 443.
    python3 "$e2e/port-lane.py" exclusive --port 19999 -- \
        sudo env SERVER_BIN="$SERVER_BIN" NGX_BUILD_DIR="$NGX_BUILD_DIR" \
        bash "$e2e/zero-config.sh" 2>&1 | tee "$work/zero.log"
    ! grep -q '^SKIP 443 quic' "$work/zero.log" || fail "zero-config.sh skipped its QUIC cases"

    # 77 means skipped, and that is a failure here.
    bash "$e2e/quic-seed.sh"

    AC_TEST_PORT=18398 PREFIX=/tmp/ac-http01-authority-h3 \
        bash "$e2e/http01-authority.sh" 2>&1 | tee "$work/authority.log"
    AC_TEST_PORT=18399 PREFIX=/tmp/ac-http01-authority-h3-control AC_AUTHORITY_AUTOCERT_ON=1 \
        bash "$e2e/http01-authority.sh" 2>&1 | tee "$work/authority-control.log"
    ! grep -q -- '-- (f) SKIPPED' "$work/authority.log" "$work/authority-control.log" ||
        fail "http01-authority.sh skipped the HTTP/3 case"
}

case_no_renameat2() {
    AUTOCERT_TEST_NO_RENAMEAT2=1 build no-renameat2 nginx "$NGINX_VERSION" ""
    sudo env SERVER_BIN="$SERVER_BIN" NGX_BUILD_DIR="$NGX_BUILD_DIR" \
        AC_E2E_NO_RENAMEAT2=1 PREFIX=/tmp/ac-renewal-norenameat2 \
        AC_PORT_5001=4443 AC_PORT_5002=4002 AC_PORT_14000=4000 \
        AC_PORT_15000=4001 AC_PORT_15353=4053 \
        bash "$e2e/renewal.sh"
}

[ "$#" -gt 0 ] || { echo "usage: guard-suite.sh CASE..." >&2; exit 2; }
for name in "$@"; do
    declare -F "case_${name//-/_}" >/dev/null || { echo "::error::unknown case $name" >&2; exit 2; }
done
mkdir -p "$work"
for name in "$@"; do
    echo "== guard: $name =="
    "case_${name//-/_}"
    echo "ok   guard: $name"
done
