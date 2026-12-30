#!/usr/bin/env bash
# Build and run the production store/marker lifecycle in isolation, twice: with
# renameat2() and, as on systems without it, with one rename at a time.
set -euo pipefail

if [[ -z ${STORE_NORENAME:-} ]]; then
	STORE_NORENAME=0 bash "${BASH_SOURCE[0]}" "$@"
	STORE_NORENAME=1 bash "${BASH_SOURCE[0]}" "$@"
	exit 0
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/runtime-store}"
SWAP=(order_swap_dirs_at)
MODE_FLAGS=()
if [[ $STORE_NORENAME == 1 ]]; then
	BUILD=$BUILD/norename
	SWAP=(order_old_name order_swap_by_rename order_finish_old_at
		order_recover_at order_recover)
	MODE_FLAGS=(-DNGX_AUTOCERT_TEST_NO_RENAMEAT2=1)
fi
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
ORDER="$ROOT/src/ngx_autocert_order.c"
DRIVER="$ROOT/src/ngx_autocert_driver.c"
CRYPTO="$ROOT/src/ngx_http_autocert_crypto.c"

# Keep the production PEM list and keytype predicate together; the marker is
# intentionally cleanup-only, never a member of the seed-from-live list.
start=$(awk '/^#define ngx_autocert_keytype_is_rsa\(/ { print NR }' "$ORDER")
[[ $start =~ ^[0-9]+$ ]]
# The standalone PQ publisher sits between the legacy file list and store().
# Keep this fixture's source slice limited to the legacy store constants.
end=$(awk '/^#define NGX_AUTOCERT_PQ_DIR[[:space:]]/ { print NR; exit }' "$ORDER")
[[ $end =~ ^[0-9]+$ && $end -gt $start ]]
sed -n "${start},$((end - 1))p" "$ORDER" >"$BUILD/runtime_store.inc"

# split_chain has its return type and name on the same line.
start=$(awk '/^static ngx_int_t ngx_autocert_order_split_chain\(/ { print NR }' "$ORDER")
[[ $start =~ ^[0-9]+$ ]]
slice_function "$ORDER" "$start" 'static ngx_int_t ngx_autocert_order_split_chain' >>"$BUILD/runtime_store.inc"
for name in ngx_http_autocert_read_pem ngx_http_autocert_leaf_certid; do
	start=$(slice_find_start "$CRYPTO" "$name")
	slice_function "$CRYPTO" "$start" "$name" >>"$BUILD/runtime_store.inc"
done
for fn in order_provenance_name order_provenance keytype_pem_names \
	order_load_replaces order_domain_safe order_open_container \
	order_make_staging order_fill_staging order_commit_first order_store \
	order_fsync_dirfd \
	order_known_file order_restore_unknown_at order_rename_aside_at \
	order_keep_staging_at order_rm_staging_at order_set_aside_at \
	order_keep_old_at order_copy_live_at order_seed_staging_at \
	"${SWAP[@]}" \
	order_write_chunks_at order_write_tmp_at; do
	name="ngx_autocert_$fn"
	start=$(slice_find_start "$ORDER" "$name")
	slice_function "$ORDER" "$start" "$name" >>"$BUILD/runtime_store.inc"
done
{
	sed -n '/^#define NGX_AUTOCERT_RUNTIME_POLL[[:space:]]/p' "$DRIVER"
	# The 12h ceiling is a two-line define; the NGX_TEST floor is the second FLOOR.
	sed -n '/^#define NGX_AUTOCERT_SCHED_INTERVAL[[:space:]]/,+1p' "$DRIVER"
	sed -n '/^#define NGX_AUTOCERT_SCHED_FLOOR[[:space:]].*60 \* 1000/p' "$DRIVER"
} >>"$BUILD/runtime_store.inc"
for fn in sweep_interval sched_tighten sched_order_done runtime_poll runtime_dir runtime_marker_write \
	order_drop_slot order_end_claim order_complete; do
	name="ngx_autocert_$fn"
	if [[ $fn == order_complete ]]; then
		# Count calls while forwarding to the actual marker writer.
		echo '#define ngx_autocert_runtime_marker_write(c,a,h) (marker_calls++, ngx_autocert_runtime_marker_write(c,a,h))' >>"$BUILD/runtime_store.inc"
	fi
	start=$(slice_find_start "$DRIVER" "$name")
	slice_function "$DRIVER" "$start" "$name" >>"$BUILD/runtime_store.inc"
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
# Match run.sh's compiler/extra-flags contract. Build these two nginx sources
# with section GC so unrelated nginx runtime symbols need no fabricated stubs.
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" "${MODE_FLAGS[@]}" -Wall -Wextra -Werror \
	-ffunction-sections -fdata-sections "${INC[@]}" \
	"$DIR/test_runtime_store.c" "$NGX/src/core/ngx_string.c" \
	"$NGX/src/core/ngx_inet.c" -Wl,--gc-sections -lcrypto -o "$BUILD/test_runtime_store"

fixtures=$(mktemp -d "$BUILD/fixtures.XXXXXX")
trap 'rm -rf -- "$fixtures"' EXIT
"$BUILD/test_runtime_store" "$fixtures" "$@"
