#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/server-source.sh FLAVOR VERSION DIR -- unpack a verified server source.
#
#   ci/tools/server-source.sh angie 1.12.7 angie-1.12.7
#
# FLAVOR is nginx or angie, VERSION one that .github/versions.env has a digest for.
# DIR is replaced. The archive stays in ~/.cache/src-tarballs; its digest is checked
# every time, because that cache outlives a job.
#
# Exit: 0 unpacked, 1 download or digest wrong, 2 bad usage or no digest.
set -euo pipefail

[ "$#" -eq 3 ] || { echo "usage: server-source.sh nginx|angie VERSION DIR" >&2; exit 2; }
flavor="$1" version="$2" dir="$3"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

case "$flavor" in
    nginx) url="https://nginx.org/download/nginx-$version.tar.gz" ;;
    angie) url="https://download.angie.software/files/angie-$version.tar.gz" ;;
    *) echo "::error::unknown server $flavor" >&2; exit 2 ;;
esac

pin() { sed -n "s/^$1=//p" "$root/.github/versions.env"; }
sha=
case "$flavor-$version" in
    "nginx-$(pin NGINX_VERSION)") sha="$(pin NGINX_VERSION_SHA256)" ;;
    "nginx-$(pin NGINX_STABLE)") sha="$(pin NGINX_STABLE_SHA256)" ;;
    "angie-$(pin ANGIE_VERSION)") sha="$(pin ANGIE_SHA256)" ;;
esac
[ -n "$sha" ] || { echo "::error::no digest for $flavor $version in .github/versions.env" >&2; exit 2; }

cache="${SOURCE_CACHE:-$HOME/.cache/src-tarballs}"
mkdir -p "$cache"
bash "$root/.github/scripts/fetch-verify.sh" "$url" "$sha" "$cache/$flavor-$version.tar.gz"
rm -rf "${dir:?}"
mkdir -p "$dir"
tar -xzf "$cache/$flavor-$version.tar.gz" -C "$dir" --strip-components=1
