#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Run the real finalize and order poll code against a scripted CA.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-key-fallback.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

src="$root/src/ngx_autocert_order.c"
{
	grep -E '^#define NGX_AUTOCERT_(ORDER_(FIN_(POLL_MAX|DELAY)|RESUME_DELAY|PROFILE_MEMBERS)|CLASSIC_HOLD_MAX|LOG_(TYPE|DETAIL)_MAX) ' "$src"
	for name in ngx_autocert_order_{url_target,alt_url_normal,url_escapes} \
		ngx_autocert_order_{cert_url_usable,unique_member,unique_string,dup} \
		ngx_autocert_order_{date_shape,http_date,retry_delay} \
		ngx_autocert_order_{note_retry_after,poll_delay,pause,resume_timer} \
		ngx_autocert_order_{classic_hold_excessive,domain_identifier_safe} \
		ngx_autocert_order_{hold_rc,open,start,finalize,gate,finalize_csr,key_refused} \
		ngx_autocert_order_{finalize_done,poll_order_timer,poll_status} \
		ngx_autocert_order_{poll_order_done,free}; do
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/key_fallback.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi

# shellcheck disable=SC2086
"${CC:-gcc}" ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-I"$build" -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	-I"$ngx/src/event/quic" -I"$ngx/src/http" -I"$ngx/src/http/modules" \
	-I"$ngx/src/http/v2" -I"$ngx/src/http/v3" \
	"$dir/test_key_fallback.c" "$root/src/ngx_autocert_json.c" \
	"$ngx/objs/src/core/ngx_palloc.o" "$ngx/objs/src/core/ngx_string.o" \
	"$ngx/objs/src/core/ngx_parse_time.o" \
	"$ngx/objs/src/core/ngx_inet.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" -o "$build/test_key_fallback"
"$build/test_key_fallback"
