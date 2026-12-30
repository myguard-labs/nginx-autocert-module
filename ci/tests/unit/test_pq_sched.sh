#!/usr/bin/env bash
# Build and run the production ML-DSA-65 pump and renewalInfo completion.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/pq-sched}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
DRIVER="$ROOT/src/ngx_autocert_driver.c"

# The attempt and GET context types; the constants are the production ones (the
# second BACKOFF_BASE is the non-test one).
sed -n '/^#define NGX_AUTOCERT_PQC_UNKNOWN_RETRY[[:space:]]/p;
	/^#define NGX_AUTOCERT_BACKOFF_BASE[[:space:]].*60/p;
	/^#define NGX_AUTOCERT_BACKOFF_MAXSHIFT/,/^#define NGX_AUTOCERT_BACKOFF_CAP/p' \
	"$DRIVER" >"$BUILD/pq_sched.inc"
sed -n '/^#define NGX_AUTOCERT_SHARED_WAIT[[:space:]].*30 /p;
	/^#define NGX_AUTOCERT_SHARED_ANSWER_FULL_WAIT[[:space:]]/p' \
	"$DRIVER" >>"$BUILD/pq_sched.inc"
: >"$BUILD/pq_state.inc"
sed -n '/^#define NGX_AUTOCERT_RT_ARI_/p' "$DRIVER" >>"$BUILD/pq_state.inc"
for type in ngx_autocert_pqc_attempt_t ngx_autocert_ari_ctx_t ngx_autocert_rt_ari_t; do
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
	slice_function "$1" "$start" "$2" >>"$BUILD/pq_sched.inc"
}
for fn in backoff_delay backoff_update sched_rescan pqc_has_names ari_same_cert \
	pqc_due ari_enabled ari_next_at ari_done ari_request ari_fetch \
	runtime_ari_slot classic_check pqc_first_due \
	sched_pump_pqc; do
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
for obj in core/ngx_palloc core/ngx_string core/ngx_parse_time core/ngx_inet core/ngx_crc32 os/unix/ngx_alloc; do
	OBJS+=("$NGX/objs/src/$obj.o")
done
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra -Werror \
	"${INC[@]}" "$DIR/test_pq_sched.c" "$ROOT/src/ngx_autocert_json.c" \
	"$ROOT/src/ngx_autocert_tls_caps.c" \
	"${OBJS[@]}" -lcrypto -o "$BUILD/test_pq_sched"
"$BUILD/test_pq_sched"
