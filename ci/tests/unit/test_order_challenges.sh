#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-order-challenges.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

src="$root/src/ngx_autocert_order.c"
{
	grep -E '^#define NGX_AUTOCERT_LOG_(TYPE|OFFERED)_MAX ' "$src"
	for fn in offers offered; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/order_offers.inc"
for fn in dup token_safe authz_done; do
	name="ngx_autocert_order_$fn"
	start=$(slice_find_start "$src" "$name")
	slice_function "$src" "$start" "$name"
done >"$build/order_challenges.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi

# shellcheck disable=SC2086
"${CC:-gcc}" ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-I"$build" -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	"$dir/test_order_challenges.c" "$root/src/ngx_autocert_json.c" \
	"$ngx/objs/src/core/ngx_palloc.o" "$ngx/objs/src/core/ngx_string.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" -o "$build/test_order_challenges"
"$build/test_order_challenges"
