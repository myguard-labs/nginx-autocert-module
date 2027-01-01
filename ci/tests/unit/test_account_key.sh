#!/usr/bin/env bash
# Build and run the production code that saves and loads an account key, and
# stop or break it at every step; then the reading of a keyChange reply, with
# every allocation of its parse failed; then newAccount with the operator's
# key, its requests captured and its replies made up. No CA, no server.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/account-key}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
ACCOUNT="$ROOT/src/ngx_autocert_account.c"

{
	ACME="$ROOT/src/ngx_autocert_acme.c"
	grep -E '^#define NGX_AUTOCERT_LOG_MAX ' "$ACME"
	for name in log_safe log_url; do
		start=$(slice_find_start "$ACME" "ngx_autocert_acme_$name")
		slice_function "$ACME" "$start" "ngx_autocert_acme_$name"
	done
	start=$(slice_find_start "$ACME" ngx_autocert_acme_header)
	slice_function "$ACME" "$start" ngx_autocert_acme_header
	sed -n '/^#ifndef RENAME_NOREPLACE/,/^#endif/p' "$ACCOUNT"
	grep -E '^#define NGX_AUTOCERT_(ROLLOVER_(TAG|VERSION)|ACCOUNT_KEY_(LIMIT|STAGE))[[:space:]]' "$ACCOUNT"
	sed -n '/^struct ngx_autocert_account_recovery_s {/,/^};/p' "$ACCOUNT"
	bash "$DIR/extract_problem_media_type.sh"
	for name in open_keydir dup json_safe read_marker read_pem free_pem \
		parse_key read_key key_contents_unchanged check_pem_inline check_pem read_file write \
		publish_key save_key load_key single_header location url_comparable \
		recovery_type bad_nonce_type str_eq kid_log_safe rollover_algorithms \
		is_problem is_refusal rollover_done submit key_unchanged log_safe set_nonce \
		problem_type log_problem_type is_bad_nonce build_eab post_account \
		register_done directory_done renonce_done free_recovery finish free register; do
		start=$(slice_find_start "$ACCOUNT" "ngx_autocert_account_$name")
		slice_function "$ACCOUNT" "$start" "ngx_autocert_account_$name"
	done
} >"$BUILD/account_key.inc"

INC=(-I"$ROOT/src" -I"$BUILD")
for path in src/core src/event src/event/modules src/os/unix src/http \
	src/http/modules src/http/v2 objs; do
	INC+=(-I"$NGX/$path")
done
OBJS=()
for name in core/ngx_palloc core/ngx_array core/ngx_string core/ngx_times \
	core/ngx_inet \
	os/unix/ngx_time os/unix/ngx_alloc; do
	OBJS+=("$NGX/objs/src/$name.o")
done
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -Wall -Wextra -Werror \
	"${INC[@]}" "$DIR/test_account_key.c" \
	"$ROOT/src/ngx_http_autocert_crypto.c" \
	"$ROOT/src/ngx_autocert_tls_caps.c" "${OBJS[@]}" -lssl -lcrypto \
	-o "$BUILD/test_account_key"

STORE="$(mktemp -d "$BUILD/store.XXXXXX")"
trap 'rm -rf "$STORE"' EXIT
"$BUILD/test_account_key" "$STORE"
