#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/build-clang.sh -- build with clang, linked statically and as a module,
# on nginx and Angie, and with LTO (gcc and clang). Each result must load.
#
# The nginx module build stays in .build/clang/nginx-dynamic for the unit tests.
# Env: the versions of .github/versions.env. Exit: 0 all built and loaded.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${NGINX_VERSION:?load .github/versions.env first}" "${ANGIE_VERSION:?load .github/versions.env first}"
launcher=
! command -v ccache >/dev/null || launcher="ccache "

# build FLAVOR VERSION dynamic|static [LTO_COMPILER]
build() {
    local flavor="$1" version="$2" link="$3" cc="${4:-clang}"
    local dir="$root/.build/clang/$flavor-$link" compile="" linker="" test=1 args=() obj bin load=""
    if [ -n "${4:-}" ]; then
        dir="$dir-lto-$cc" compile=-flto linker="-flto -Wall -Wextra -Werror"
    fi
    if [ "$link" = static ]; then
        test=0 args+=(--add-module="$root")
    else
        args+=(--add-dynamic-module="$root")
    fi
    [ "$flavor" != angie ] || args+=(--with-http_acme_module)

    bash "$root/ci/tools/server-source.sh" "$flavor" "$version" "$dir"
    cd "$dir"
    AUTOCERT_TEST="$test" ./configure --with-compat --with-debug --with-threads \
        --with-http_ssl_module --with-http_v2_module --with-cc="$launcher$cc" \
        --with-cc-opt="-O2 -Wall -Wextra -Werror -Wno-unused-parameter $compile" \
        --with-ld-opt="$linker" "${args[@]}" >configure.log 2>&1 ||
        { tail -40 configure.log; exit 1; }
    make -j"$(nproc)" >make.log 2>&1 || { tail -60 make.log; exit 1; }

    # The linker also accepts normal objects, and then nothing was tested.
    if [ -n "$compile" ]; then
        for obj in objs/addon/src/*.o; do
            if [ "$cc" = gcc ]; then
                readelf -SW "$obj" | grep '\.gnu\.lto_' >/dev/null
            else
                [ "$(head -c 2 "$obj")" = BC ]
            fi || { echo "::error::no LTO code in $obj" >&2; exit 1; }
        done
    fi

    bin="$dir/objs/$flavor"
    [ -x "$bin" ] || bin="$dir/objs/nginx"
    [ "$link" = static ] || load="load_module $dir/objs/ngx_http_autocert_module.so;"
    mkdir -p load/conf load/logs
    printf '%s\nevents {}\nhttp {\n  autocert_store_path %s;\n  server { listen 127.0.0.1:8443 ssl; server_name a.example.com; autocert on; }\n}\n' \
        "$load" "$dir/load/store" >load/conf/nginx.conf
    "$bin" -t -p "$dir/load" -c "$dir/load/conf/nginx.conf"
    cd "$root"
    echo "ok   $cc $link $flavor $version $compile"
}

clang --version | head -n 1
for link in dynamic static; do
    build nginx "$NGINX_VERSION" "$link"
    build angie "$ANGIE_VERSION" "$link"
done
for cc in gcc clang; do
    build nginx "$NGINX_VERSION" dynamic "$cc"
done
