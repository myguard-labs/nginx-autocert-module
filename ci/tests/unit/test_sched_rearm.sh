#!/usr/bin/env bash
# Build and run the production sweep handler and rearm logic in isolation.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/sched-rearm}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
DRIVER="$ROOT/src/ngx_autocert_driver.c"

# The production floor and ceiling (the second FLOOR is the non-test one).
sed -n '/^#define NGX_AUTOCERT_SCHED_INTERVAL[[:space:]]/,+1p' "$DRIVER" >"$BUILD/sched_rearm.inc"
sed -n '/^#define NGX_AUTOCERT_SCHED_FLOOR[[:space:]].*60 \* 1000/p;
	/^#define NGX_AUTOCERT_PQC_UNKNOWN_RETRY[[:space:]]/p' "$DRIVER" >>"$BUILD/sched_rearm.inc"
for fn in sched_classic_note sched_rescan sched_past_mark sched_recheck sweep_interval sched_tighten \
	sched_handler sched_pump order_issued; do
	name="ngx_autocert_$fn"
	start=$(slice_find_start "$DRIVER" "$name")
	slice_function "$DRIVER" "$start" "$name" >>"$BUILD/sched_rearm.inc"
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
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra -Werror \
	"${INC[@]}" "$DIR/test_sched_rearm.c" -o "$BUILD/test_sched_rearm"
"$BUILD/test_sched_rearm"
