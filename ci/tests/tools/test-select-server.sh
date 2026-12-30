#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# select-server.sh: each key gives the right flavor, and a typo or a key without a
# version stops the job instead of building the default.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
fail() {
    echo "FAIL: $1" >&2
    exit 1
}
export NGINX_VERSION=1.2.3 ANGIE_VERSION=4.5.6 GITHUB_ENV="$work/env"
unset NGINX_STABLE

"$root/ci/tools/select-server.sh" ANGIE_VERSION >/dev/null
[ "$(cat "$work/env")" = $'FLAVOR=angie\nVERSION=4.5.6' ] || fail "angie: $(cat "$work/env")"
[ "$("$root/ci/tools/select-server.sh" NGINX_VERSION)" = $'FLAVOR=nginx\nVERSION=1.2.3' ] ||
    fail "nginx"

for bad in NGINX_STABLE NGINX_VERSION_OLD PATH; do
    rc=0
    "$root/ci/tools/select-server.sh" "$bad" >"$work/out" 2>&1 || rc=$?
    [ "$rc" -eq 2 ] || fail "'$bad' gave exit $rc: $(cat "$work/out")"
done
echo "select server: ok"
