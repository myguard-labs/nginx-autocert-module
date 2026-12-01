#!/usr/bin/env bash
# Focused runner, also called by the normal unit suite.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
NGX="${NGX_BUILD_DIR:?set NGX_BUILD_DIR}"
OUT="${CACHE_TEST_BUILD_DIR:-$ROOT/.build/worker-cache}"
mkdir -p "$OUT"
INC=()
for path in core event event/modules event/quic os/unix http http/modules http/v2; do
	INC+=("-I$NGX/src/$path")
done
INC+=("-I$NGX/objs")
OBJS=()
for path in core/ngx_palloc core/ngx_string os/unix/ngx_time core/ngx_times \
	os/unix/ngx_alloc core/ngx_slab core/ngx_rbtree core/ngx_crc32 \
	core/ngx_shmtx core/ngx_array core/ngx_inet; do
	OBJS+=("$NGX/objs/src/$path.o")
done
# Match nginx's warnings for the included production TU; dead-section removal
# drops config/event entry points, leaving the real callback and its callees.
# shellcheck disable=SC2086
"${CC:-cc}" ${SANITIZE_CFLAGS:-} ${EXTRA_CFLAGS:-} -O2 -g -Wall -Werror \
	-ffunction-sections -fdata-sections "${INC[@]}" \
	"$ROOT/ci/tests/unit/test_worker_cache.c" \
	"$ROOT/src/ngx_autocert_requests.c" "$ROOT/src/ngx_autocert_alpn.c" \
	"$ROOT/src/ngx_http_autocert_crypto.c" "${OBJS[@]}" \
	-Wl,--gc-sections -lssl -lcrypto ${SANITIZE_LIBS:-} -o "$OUT/test_worker_cache"
"$OUT/test_worker_cache"
