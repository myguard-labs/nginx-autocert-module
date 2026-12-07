#!/usr/bin/env bash
# Compile the production DNS notice and hook argument builder in isolation.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-dns-notice.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

src="$root/src/ngx_autocert_order.c"
for fn in domain_identifier_safe dns_hook publish_dns; do
	name="ngx_autocert_order_$fn"
	start=$(slice_find_start "$src" "$name")
	slice_function "$src" "$start" "$name"
done >"$build/dns_notice.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# Use nginx's formatter for %V. Section GC drops unused nginx helpers.
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-ffunction-sections -fdata-sections -I"$build" -I"$ngx/src/core" \
	-I"$ngx/src/event" -I"$ngx/src/event/modules" -I"$ngx/src/os/unix" \
	-I"$ngx/objs" "$dir/test_dns_notice.c" "$ngx/src/core/ngx_string.c" \
	-Wl,--gc-sections -o "$build/test_dns_notice"
"$build/test_dns_notice"
