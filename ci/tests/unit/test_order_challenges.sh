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
	grep -E '^#define NGX_AUTOCERT_LOG_OFFERED_MAX ' "$src"
	for fn in offers offered; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
	# The authz callback logs the CA URL through the ACME client's helper.
	acme="$root/src/ngx_autocert_acme.c"
	grep -E '^#define NGX_AUTOCERT_LOG_MAX ' "$acme"
	for fn in log_safe log_url; do
		name="ngx_autocert_acme_$fn"
		start=$(slice_find_start "$acme" "$name")
		slice_function "$acme" "$start" "$name"
	done
} >"$build/order_offers.inc"
for fn in dup token_safe select_challenge build_keyauth publish_challenge \
	authz_done; do
	name="ngx_autocert_order_$fn"
	start=$(slice_find_start "$src" "$name")
	slice_function "$src" "$start" "$name"
done >"$build/order_challenges.inc"
{
	grep -E '^#define NGX_AUTOCERT_ORDER_SHARE_DELAY ' "$src"
	for fn in pause unpublish finish free respond delay_timer delay \
		dns_delay_start answered; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/order_challenge_lifecycle.inc"
{
	grep -E '^#define NGX_AUTOCERT_(ORDER_(FIN_(POLL_MAX|DELAY)|POLL_(DELAY|MAX)|RESUME_DELAY|PROFILE_MEMBERS)|LOG_(TYPE|DETAIL)_MAX) ' "$src"
	for fn in url_target alt_url_normal url_escapes cert_url_usable \
		date_shape http_date retry_delay note_retry_after poll_delay \
		authz_delay authz_unfinished respond_done prove poll_done \
		resume_timer poll_timer poll_order_timer \
		classic_hold_excessive hold_rc domain_identifier_safe open \
		unique_member unique_string key_refused finalize_done \
		poll_status poll_order_done resume; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/order_poll.inc"
{
	grep -E '^#define NGX_AUTOCERT_ALT_WAIT_MAX ' "$src"
	# download_done holds one on its stack.
	sed -n '/^struct ngx_autocert_pqc_validation_s {/,/^};/p' "$src"
	for fn in alt_next download_done; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/order_lost.inc"
{
	grep -E '^#define[[:space:]]+NGX_AUTOCERT_LOG_PROFILE_MAX[[:space:]]+' "$src"
	for fn in profiles profile_advertised warn_profile member_is gate new_order \
		replaces_skip new_order_done get_authz directory_done; do
		name="ngx_autocert_order_$fn"
		start=$(slice_find_start "$src" "$name")
		slice_function "$src" "$start" "$name"
	done
} >"$build/order_directory.inc"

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
	"$dir/test_order_challenges.c" "$root/src/ngx_autocert_json.c" \
	"$ngx/objs/src/core/ngx_palloc.o" "$ngx/objs/src/core/ngx_string.o" \
	"$ngx/objs/src/core/ngx_parse_time.o" \
	"$ngx/objs/src/core/ngx_inet.o" \
	"$ngx/objs/src/os/unix/ngx_alloc.o" -o "$build/test_order_challenges"
"$build/test_order_challenges"
