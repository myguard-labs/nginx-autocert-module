#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Build and run the driver code that keeps an order while its CA asks for a
# long wait, with the order code that goes on with it.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-parked.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

slice() {
	local src=$1 name start
	shift
	for name in "$@"; do
		start=$(slice_find_start "$src" "ngx_autocert_$name")
		slice_function "$src" "$start" "ngx_autocert_$name"
	done
}

driver="$root/src/ngx_autocert_driver.c"
{
	sed -n '/^#define NGX_AUTOCERT_PARKED_MAX[[:space:]]/,/^} ngx_autocert_parked_t;/p' "$driver"
	sed -n '/^static ngx_autocert_parked_t .*ngx_autocert_parked\[/p' "$driver"
	# The shipped global new-order budget that start_order_for reads.
	sed -n '/^#define NGX_AUTOCERT_RT_ORDER_MAX[[:space:]]/p
		/^#define NGX_AUTOCERT_RT_ORDER_WINDOW[[:space:]]/,/)/p
		/^static time_t .*ngx_autocert_rt_order_ring\[/p' "$driver"
} >"$build/parked_type.inc"
grep -q '^} ngx_autocert_parked_t;' "$build/parked_type.inc"
grep -q 'ngx_autocert_rt_order_ring\[' "$build/parked_type.inc"
{
	slice "$root/src/ngx_autocert_order.c" order_dup order_open order_resume
	slice "$driver" parked_free parked_add parked_find parked_drop \
		start_order_for order_launch order_drop_slot order_end_claim \
		order_complete sched_handler driver_drop_order
} >"$build/parked.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
	# A key that nobody frees is one of the results.
	export ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=1"
fi

# shellcheck disable=SC2086
"${CC:-gcc}" ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-I"$build" -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	-I"$ngx/src/event/quic" -I"$ngx/src/http" -I"$ngx/src/http/modules" \
	-I"$ngx/src/http/v2" -I"$ngx/src/http/v3" \
	"$dir/test_parked.c" "$ngx/objs/src/core/ngx_palloc.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" -o "$build/test_parked"
"$build/test_parked"
