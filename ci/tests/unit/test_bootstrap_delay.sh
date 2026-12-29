#!/usr/bin/env bash
# Build and run the production code that decides when a CA is asked for an
# account again: after a failed bootstrap, and after the CA lost the account.
# Also what a CA that gives no nonce makes the bootstrap and an order wait.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/bootstrap-delay}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
DRIVER="$ROOT/src/ngx_autocert_driver.c"
ACCOUNT="$ROOT/src/ngx_autocert_account.c"
ORDER="$ROOT/src/ngx_autocert_order.c"

slice() {
	local src=$1 name start
	shift
	for name in "$@"; do
		start=$(slice_find_start "$src" "ngx_autocert_$name")
		slice_function "$src" "$start" "ngx_autocert_$name"
	done
}

{
	sed -n 's/^\(#define NGX_AUTOCERT_KICK_RETRY[A-Z_]*[[:space:]]*[0-9(][0-9 *)]*\).*/\1/p' "$DRIVER"
	# The last definition is the one of a production build.
	sed -n 's/^\(#define NGX_AUTOCERT_SCHED_FLOOR[[:space:]]*([0-9 *]*)\).*/\1/p' "$DRIVER" | tail -n 1
	slice "$DRIVER" bootstrap_delay bootstrap_inflight sched_ca_live \
		account_done account_settle
	slice "$ACCOUNT" account_recovery_member account_start \
		account_note_reply account_note_lost account_post_fail \
		account_json_safe account_set_nonce account_send_post account_recovery_type \
		account_bad_nonce_type account_is_bad_nonce \
		account_fetch_post_nonce account_post_done account_renonce_done
	slice "$ORDER" order_note_retry_after
} >"$BUILD/bootstrap_delay.inc"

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
	"${INC[@]}" "$DIR/test_bootstrap_delay.c" "$ROOT/src/ngx_autocert_json.c" \
	"$NGX/objs/src/core/ngx_palloc.o" "$NGX/objs/src/core/ngx_string.o" \
	"$NGX/objs/src/os/unix/ngx_alloc.o" -o "$BUILD/test_bootstrap_delay"
"$BUILD/test_bootstrap_delay"
