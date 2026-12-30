#!/usr/bin/env bash
# Focused runner, also called by the normal unit suite.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
NGX="${NGX_BUILD_DIR:?set NGX_BUILD_DIR}"
OUT="${CACHE_TEST_BUILD_DIR:-$ROOT/.build/worker-cache}"
mkdir -p "$OUT"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$ROOT/ci/tests/unit/lib/slice.sh"
# The scheduler and metrics readers of a stored leaf are static in their
# files, and the MTC test of a leaf needs none of the order code: slice them,
# do not copy them.
grep -E '^#define NGX_AUTOCERT_(PQC_UNKNOWN_RETRY|CHAIN_HOLD_TELL)[[:space:]]' \
	"$ROOT/src/ngx_autocert_driver.c" >"$OUT/stored_leaf.inc"
grep -E '^#define NGX_AUTOCERT_MTC_PROOF_(EXP_)?OID[[:space:]]' \
	"$ROOT/src/ngx_autocert_order.c" >>"$OUT/stored_leaf.inc"
for spec in driver:cert_read_due driver:name_paths driver:key_type_count driver:name_check metrics:metrics_read_cert order:order_leaf_is_mtc; do
	src="$ROOT/src/ngx_autocert_${spec%%:*}.c"
	fn="ngx_autocert_${spec#*:}"
	start=$(slice_find_start "$src" "$fn")
	slice_function "$src" "$start" "$fn" >>"$OUT/stored_leaf.inc"
done
INC=()
for path in core event event/modules event/quic os/unix http http/modules http/v2; do
	INC+=("-I$NGX/src/$path")
done
INC+=("-I$NGX/objs" "-I$OUT")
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
	"$ROOT/src/ngx_autocert_tls_caps.c" \
	"${OBJS[@]}" \
	-Wl,--gc-sections -lssl -lcrypto -o "$OUT/test_worker_cache"
"$OUT/test_worker_cache"
