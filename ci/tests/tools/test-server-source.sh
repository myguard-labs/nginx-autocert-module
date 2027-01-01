#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# server-source.sh must unpack only an archive that matches the recorded digest. The
# archive in the cache is a small one and curl is a stub, so this needs no network.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$work/ci/tools" "$work/.github/scripts" "$work/cache" "$work/bin" "$work/nginx-9.9.1"
cp "$root/ci/tools/server-source.sh" "$work/ci/tools/"
cp "$root/.github/scripts/fetch-verify.sh" "$work/.github/scripts/"
printf '#!/bin/sh\nexit 22\n' >"$work/bin/curl"
cp "$work/bin/curl" "$work/bin/wget"
chmod +x "$work/bin/curl" "$work/bin/wget"

echo hello >"$work/nginx-9.9.1/file"
archive="$work/cache/nginx-9.9.1.tar.gz"
tar -czf "$archive" -C "$work" nginx-9.9.1
sha="$(sha256sum "$archive" | cut -d' ' -f1)"
printf 'NGINX_VERSION=9.9.1\nNGINX_VERSION_SHA256=%s\n' "$sha" >"$work/.github/versions.env"

run() {
    PATH="$work/bin:$PATH" SOURCE_CACHE="$work/cache" \
        bash "$work/ci/tools/server-source.sh" "$1" "$2" "$work/tree" >"$work/log" 2>&1
}
expect() { # expect EXIT FLAVOR VERSION WHAT
    local rc=0
    run "$2" "$3" || rc=$?
    [ "$rc" -eq "$1" ] || { echo "FAIL $4: exit $rc, want $1" >&2; cat "$work/log" >&2; exit 1; }
}

mkdir "$work/tree" && echo old >"$work/tree/stale"
expect 0 nginx 9.9.1 "an archive with the recorded digest"
[ -f "$work/tree/file" ] && [ ! -e "$work/tree/stale" ] || { echo "FAIL: wrong tree" >&2; exit 1; }
expect 2 nginx 9.9.2 "a version without a digest"
expect 2 apache 9.9.1 "an unknown server"

rm -rf "$work/tree"
cp "$archive" "$work/good.tar.gz"
echo tampered >>"$archive"
rc=0; run nginx 9.9.1 || rc=$?
[ "$rc" -ne 0 ] && [ ! -e "$work/tree" ] ||
    { echo "FAIL: a changed archive was unpacked" >&2; cat "$work/log" >&2; exit 1; }
# Cold cache: the curl stub copies a selected fixture to the requested output.
# Create a different valid tarball for the mismatch control.
echo different >"$work/nginx-9.9.1/file"
tar -czf "$work/different.tar.gz" -C "$work" nginx-9.9.1
cat >"$work/bin/curl" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then
        cp "$CURL_FIXTURE" "$2"
        exit 0
    fi
    shift
done
exit 2
STUB
chmod +x "$work/bin/curl"
rm -f "$archive"
export CURL_FIXTURE="$work/good.tar.gz"
expect 0 nginx 9.9.1 "a matching cold download"
[ "$(cat "$work/tree/file")" = hello ] || { echo "FAIL: wrong downloaded contents" >&2; exit 1; }

rm -f "$archive"
echo sentinel >"$work/tree/sentinel"
export CURL_FIXTURE="$work/different.tar.gz"
expect 1 nginx 9.9.1 "a mismatched cold download"
grep -q 'sha256 MISMATCH' "$work/log" && [ "$(cat "$work/tree/sentinel")" = sentinel ] ||
    { echo "FAIL: mismatched download was not rejected safely" >&2; cat "$work/log" >&2; exit 1; }
echo "server-source: cold mismatch rejected (exit 1; sha256 MISMATCH; sentinel intact)"
echo "server-source: ok"
