#!/usr/bin/env bash
# Build the shipped ML-DSA-65 metric hooks and the driver code that calls them.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/pq-hooks}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
DRIVER="$ROOT/src/ngx_autocert_driver.c"
METRICS="$ROOT/src/ngx_autocert_metrics.c"

# The attempt and GET context types, and the two PQ constants.
sed -n '/^#define NGX_AUTOCERT_PQC_\(DECLINED_HOLD\|UNKNOWN_RETRY\)[[:space:]]/p' \
	"$DRIVER" >"$BUILD/pq_hooks.inc"
sed -n '/^#define NGX_AUTOCERT_SHARED_WAIT[[:space:]].*30 /p;
	/^#define NGX_AUTOCERT_SHARED_ANSWER_FULL_WAIT[[:space:]]/p' \
	"$DRIVER" >>"$BUILD/pq_hooks.inc"
: >"$BUILD/pq_state.inc"
for type in ngx_autocert_pqc_attempt_t ngx_autocert_ari_ctx_t; do
	awk -v end="} $type;" '
		/^typedef struct [{]$/ { block = ""; collect = 1 }
		collect { block = block $0 "\n" }
		collect && /^}/ { if ($0 == end) { printf "%s", block; found = 1 }
		                  collect = 0 }
		END { exit !found }' "$DRIVER" >>"$BUILD/pq_state.inc"
done

emit() {
	local start
	start=$(slice_find_start "$1" "$2")
	slice_function "$1" "$start" "$2" >>"$BUILD/pq_hooks.inc"
}
for fn in pool pq_order_done pq_window; do
	emit "$METRICS" "ngx_autocert_metrics_$fn"
done
for fn in sched_rescan pqc_has_names pqc_due ari_enabled ari_next_at ari_done \
	pqc_first_due sched_pump_pqc order_refusal_wait pqc_complete \
	order_storable pqc_candidate; do
	emit "$DRIVER" "ngx_autocert_$fn"
done

INC=(-I"$ROOT/src" -I"$BUILD")
for path in src/core src/event src/event/modules src/os/unix src/http \
	src/http/modules src/http/v2 objs; do
	INC+=(-I"$NGX/$path")
done
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
OBJS=()
for obj in core/ngx_palloc core/ngx_string core/ngx_parse_time core/ngx_inet os/unix/ngx_alloc; do
	OBJS+=("$NGX/objs/src/$obj.o")
done
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra -Werror \
	"${INC[@]}" "$DIR/test_pq_hooks.c" "$ROOT/src/ngx_autocert_json.c" \
	"$ROOT/src/ngx_autocert_tls_caps.c" \
	"${OBJS[@]}" -lssl -lcrypto -o "$BUILD/test_pq_hooks"
"$BUILD/test_pq_hooks"
