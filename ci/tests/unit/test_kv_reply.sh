#!/usr/bin/env bash
# Build and run the parser for the replies of a shared store. No server.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-kv-reply.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$dir/lib/slice.sh"

src="$root/src/ngx_autocert_kv.c"
for name in ngx_autocert_kv_parse_number ngx_autocert_kv_parse_line \
	ngx_autocert_kv_parse_value ngx_autocert_kv_parse \
	ngx_autocert_kv_error_code; do
	start=$(slice_find_start "$src" "$name")
	slice_function "$src" "$start" "$name"
done >"$build/kv_reply.inc"

san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
	-I"$build" -I"$root/src" -I"$ngx/src/core" -I"$ngx/src/event" \
	-I"$ngx/src/event/modules" -I"$ngx/src/os/unix" -I"$ngx/objs" \
	"$dir/test_kv_reply.c" -o "$build/test_kv_reply"
"$build/test_kv_reply"
