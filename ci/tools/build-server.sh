#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/build-server.sh FLAVOR VERSION [COMPILER] -- build one server with the
# module, as a release build with the test-only directives and -Werror.
#
#   ci/tools/build-server.sh nginx 1.31.11
#   ci/tools/build-server.sh nginx 1.31.11 clang
#
# The tree is FLAVOR-VERSION in the current directory. Prints SERVER_BIN and
# NGX_BUILD_DIR, and adds them to $GITHUB_ENV when that is set; every test script
# reads them. Exit: 0 built, anything else not.
set -euo pipefail

flavor="${1:?usage: build-server.sh FLAVOR VERSION [COMPILER]}"
version="${2:?usage: build-server.sh FLAVOR VERSION [COMPILER]}"
compiler="${3:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dir="$flavor-$version"

bash "$here/server-source.sh" "$flavor" "$version" "$dir"

# nginx's own headers have unused parameters that only clang reports here.
flags="-Wall -Wextra -Werror"
[ "$compiler" != clang ] || flags+=" -Wno-unused-parameter"
acme_module=0
[ "$flavor" != angie ] || acme_module=1 # the native module that ours has to live with
GITHUB_ENV='' AC_BUILD_DIR="$dir" AC_BUILD_CC="$compiler" AC_BUILD_EXTRA_CC_OPT="$flags" \
    AC_BUILD_WITH_HTTP_ACME_MODULE="$acme_module" \
    bash "$here/ci-build.sh" release

bin="$PWD/$dir/objs/$flavor"
[ -x "$bin" ] || bin="$PWD/$dir/objs/nginx"
test -x "$bin"
test -f "$dir/objs/ngx_http_autocert_module.so"
# The tree could be another version than the job says it tests.
got="$("$bin" -v 2>&1)"
[[ "$got" =~ (^|[^0-9.])"$version"($|[^0-9.]) ]] || {
    echo "::error::built $got, wanted $flavor $version" >&2
    exit 1
}

out="$(printf 'SERVER_BIN=%s\nNGX_BUILD_DIR=%s' "$bin" "$PWD/$dir")"
echo "$out"
[ -z "${GITHUB_ENV:-}" ] || echo "$out" >>"$GITHUB_ENV"
