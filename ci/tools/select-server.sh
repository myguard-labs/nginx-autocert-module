#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/select-server.sh KEY -- turn a key of .github/versions.env into the
# arguments of ci-build.sh, run-t.sh and the build cache.
#
#   ci/tools/select-server.sh ANGIE_VERSION
#
# Prints FLAVOR and VERSION, and adds them to $GITHUB_ENV when that is set.
# Env: the keys themselves (.github/scripts/load-versions.sh).
# Exit: 0 decided, 2 unknown key or a key without a value.
set -euo pipefail

key="${1:?usage: select-server.sh KEY}"
case "$key" in
    ANGIE_VERSION) flavor=angie ;;
    NGINX_VERSION | NGINX_STABLE) flavor=nginx ;;
    *)
        echo "::error::unknown server $key" >&2
        exit 2
        ;;
esac
version="${!key:-}"
[ -n "$version" ] || {
    echo "::error::$key is not in the environment, load .github/versions.env first" >&2
    exit 2
}

out="$(printf 'FLAVOR=%s\nVERSION=%s' "$flavor" "$version")"
echo "$out"
[ -z "${GITHUB_ENV:-}" ] || echo "$out" >>"$GITHUB_ENV"
