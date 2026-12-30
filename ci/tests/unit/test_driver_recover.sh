#!/usr/bin/env bash
# Build and run the driver's code for a system without renameat2(): recovery of
# an interrupted store update before a certificate is judged due, and the move
# of the legacy account key. No CA, no server.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/driver-recover}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
DRIVER="$ROOT/src/ngx_autocert_driver.c"

{
	grep -E '^#define NGX_AUTOCERT_(PQC_UNKNOWN_RETRY|CHAIN_HOLD_TELL|SEED_CHUNK)[[:space:]]' "$DRIVER"
	grep -E '^typedef .*\(\*ngx_autocert_seed_entry_pt\)' "$DRIVER"
	sed -n '/^typedef struct {$/{N;N;N;/} ngx_autocert_seed_ctx_t;/p}' "$DRIVER"
	for name in mkdirat_secure flush_account_dirs move_account_key \
		prepare_account_key cert_read_due name_recover name_paths key_type_count name_check \
		seed_read_marker seed_walk_chunk seed_restore_entry; do
		start=$(slice_find_start "$DRIVER" "ngx_autocert_$name")
		slice_function "$DRIVER" "$start" "ngx_autocert_$name"
	done
} >"$BUILD/driver_recover.inc"

INC=(-I"$ROOT/src" -I"$BUILD")
for path in src/core src/event src/event/modules src/event/quic src/os/unix \
	src/http src/http/modules src/http/v2 objs; do
	INC+=(-I"$NGX/$path")
done
OBJS=()
for name in core/ngx_palloc core/ngx_string core/ngx_times core/ngx_inet \
	os/unix/ngx_time os/unix/ngx_alloc; do
	OBJS+=("$NGX/objs/src/$name.o")
done
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
FLAGS=(-O2 -DNGX_AUTOCERT_TEST_NO_RENAMEAT2=1 -ffunction-sections
	-fdata-sections)
# The whole store writer: only the recovery and what it calls is linked.
# shellcheck disable=SC2086
"${CC:-gcc}" "${FLAGS[@]}" ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -D_GNU_SOURCE \
	"${INC[@]}" -c "$ROOT/src/ngx_autocert_order.c" -o "$BUILD/order.o"
# shellcheck disable=SC2086
"${CC:-gcc}" "${FLAGS[@]}" ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra \
	-Werror "${INC[@]}" "$DIR/test_driver_recover.c" "$BUILD/order.o" \
	"$ROOT/src/ngx_http_autocert_crypto.c" \
	"$ROOT/src/ngx_autocert_tls_caps.c" "${OBJS[@]}" -Wl,--gc-sections \
	-lssl -lcrypto -o "$BUILD/test_driver_recover"

STORE="$(mktemp -d "$BUILD/store.XXXXXX")"
trap 'rm -rf "$STORE"' EXIT
"$BUILD/test_driver_recover" "$STORE"
