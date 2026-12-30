#!/usr/bin/env bash
# Build and run the production sweep handler, rearm logic and runtime pump in
# isolation.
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
	/^#define NGX_AUTOCERT_SHARED_WAIT[[:space:]].*30 /p;
	/^#define NGX_AUTOCERT_SHARED_PUBLISH_WAIT[[:space:]]/p;
	/^#define NGX_AUTOCERT_PQC_UNKNOWN_RETRY[[:space:]]/p' "$DRIVER" >>"$BUILD/sched_rearm.inc"
sed -n 's/^\(#define NGX_AUTOCERT_KICK_RETRY[A-Z_]*[[:space:]]*[0-9(][0-9 *)]*\).*/\1/p' \
	"$DRIVER" >>"$BUILD/sched_rearm.inc"
for fn in shared_later order_publishing backoff_hold sched_classic_note sched_rescan sched_past_mark sched_turn_done sched_recheck sweep_interval sched_tighten \
	sched_ca_live sched_handler sched_try_variant sched_pump_ca sched_base_interval \
	sched_pqc_wake sched_soonest sched_rearm sched_pump order_issued bootstrap_delay \
	account_done; do
	name="ngx_autocert_$fn"
	start=$(slice_find_start "$DRIVER" "$name")
	slice_function "$DRIVER" "$start" "$name" >>"$BUILD/sched_rearm.inc"
done
sed -n '/^#define NGX_AUTOCERT_SHARED_WAIT[[:space:]].*30 /p;
	/^#define NGX_AUTOCERT_SHARED_PUBLISH_WAIT[[:space:]]/p
	/^#define NGX_AUTOCERT_SHARED_TELL[[:space:]]/p' "$DRIVER" >"$BUILD/runtime_pump.inc"
awk '/^static struct \{$/{block=""} {block=block $0 "\n"}
	/^} ngx_autocert_shared_told;/{printf "%s", block}' "$DRIVER" >>"$BUILD/runtime_pump.inc"
for fn in shared_later shared_tell order_publishing sched_pump_runtime; do
	name="ngx_autocert_$fn"
	start=$(slice_find_start "$DRIVER" "$name")
	slice_function "$DRIVER" "$start" "$name" >>"$BUILD/runtime_pump.inc"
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
run_test() {
	local t=$1
	shift
	# Without NGX_DEBUG some callbacks do not use their cycle; nginx builds so too.
	# shellcheck disable=SC2086
	"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra -Werror \
		-Wno-unused-parameter "$@" \
		"${INC[@]}" "$DIR/test_$t.c" -lcrypto -o "$BUILD/test_$t"
	"$BUILD/test_$t"
}

run_test sched_rearm
# As shipped, a test build that accepts "autocert_pqc require" for the key
# exchange only, and one that enforces PQ authentication too.
REQUIRE=(-DNGX_AUTOCERT_TEST=1 -DNGX_AUTOCERT_TEST_PQC_REQUIRE=1)
run_test runtime_pump
run_test runtime_pump "${REQUIRE[@]}"
run_test runtime_pump "${REQUIRE[@]}" -DNGX_AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=1 \
	-DPUMP_TEST_EXPECT_REFUSAL=1
