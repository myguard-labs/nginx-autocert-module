#!/usr/bin/env bash
#
# Slice ngx_autocert_order_validate_cert(), its helpers and
# ngx_autocert_order_import() out of the shipped
# ../../../src/ngx_autocert_order.c into generated_validate_cert.inc, compiled
# by ci/tests/unit/test_validate_cert.c, so the test reaches the publisher's
# name check where it is called.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
SRC="$DIR/../../../src/ngx_autocert_order.c"
OUT="$DIR/generated_validate_cert.inc"
FN="ngx_autocert_order_validate_cert"

# The prototype near the top of the file is indented differently: the
# definition is the line starting "NAME(order" followed by a body.
line=$(grep -nE "^${FN}\\(ngx_autocert_order_t \\*order, ngx_str_t \\*chain," "$SRC" \
	| head -1 | cut -d: -f1 || true)
if [ -z "${line:-}" ]; then
	echo "x could not locate ${FN}() in $SRC" >&2
	exit 1
fi
body=$(slice_function "$SRC" "$((line - 1))" "$FN") || {
	echo "x could not extract ${FN}() from $SRC" >&2
	exit 1
}
# Its helpers, in source order, with the shared signature check.
helpers=
crypto="$DIR/../../../src/ngx_http_autocert_crypto.c"
for name in ngx_http_autocert_openssl_error_transient ngx_http_autocert_cert_signed_by; do
	start=$(slice_find_start "$crypto" "$name")
	helpers+=$(slice_function "$crypto" "$start" "$name")$'\n\n'
done
for fn in read_chain chain_text mtc_allowed check_leaf record_path verify_anchor; do
	name="ngx_autocert_order_$fn"
	start=$(slice_find_start "$SRC" "$name")
	helpers+=$(slice_function "$SRC" "$start" "$name")$'\n\n'
done
# The result struct is private to the order source: take it with the function.
struct=$(sed -n '/^struct ngx_autocert_pqc_validation_s {/,/^};/p' "$SRC")
[ -n "$struct" ] || {
	echo "x could not extract the validation struct from $SRC" >&2
	exit 1
}
# The import, its copy helper, the real wipe and the key family test.
import=
start=$(slice_find_start "$crypto" ngx_http_autocert_cleanse)
import+=$(slice_function "$crypto" "$start" ngx_http_autocert_cleanse)$'\n\n'
import+=$(grep '^#define ngx_autocert_keytype_is_rsa(kt)' "$SRC")$'\n\n'
for name in ngx_autocert_order_dup ngx_autocert_order_import; do
	start=$(slice_find_start "$SRC" "$name")
	import+=$(slice_function "$SRC" "$start" "$name")$'\n\n'
done
printf '%s\n\n%s%s\n\n%s' "$struct" "$helpers" "$body" "$import" >"$OUT"
grep -q '^ngx_autocert_order_import(' "$OUT" || {
	echo "x ngx_autocert_order_import missing from generated output" >&2
	exit 1
}
grep -q '^ngx_autocert_order_validate_cert(' "$OUT" || {
	echo "x ${FN} missing from generated output" >&2
	exit 1
}

# Exercise the serving scanner against the same final-line boundary cases.
serve="$DIR/../../../src/ngx_autocert_serve.c"
name=ngx_autocert_pq_chain_text
start=$(slice_find_start "$serve" "$name")
slice_function "$serve" "$start" "$name" >>"$OUT"
