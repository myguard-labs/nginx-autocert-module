#!/usr/bin/env bash
# Build and run the client of a shared store against a scripted server. The
# address cases need a Linux unix socket; no network is used.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)
# run.sh passes a directory to keep, so that coverage data of the client stays.
build=${KV_CLIENT_TEST_BUILD_DIR:-}
if [[ -z $build ]]; then
	build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-kv-client.XXXXXX")
	trap 'rm -rf -- "$build"' EXIT
fi
mkdir -p "$build"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${san_flags[@]}" -D_GNU_SOURCE -Wall -Wextra \
	-Wno-unused-parameter -Werror -I"$root/src" -I"$ngx/src/core" \
	-I"$ngx/src/event" -I"$ngx/src/event/modules" -I"$ngx/src/os/unix" \
	-I"$ngx/objs" "$dir/test_kv_client.c" \
	"$ngx/objs/src/core/ngx_palloc.o" "$ngx/objs/src/core/ngx_string.o" \
	"$ngx/objs/src/core/ngx_inet.o" "$ngx/objs/src/core/ngx_rbtree.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" \
	"$ngx/objs/src/event/ngx_event_timer.o" -lssl -lcrypto \
	-o "$build/test_kv_client"
"$build/test_kv_client"
