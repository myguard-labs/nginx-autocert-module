#!/usr/bin/env bash
# Exercise post-parse bootstrap preparation against real core types.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="${WORKSPACE:-$(cd "$DIR/../../.." && pwd)}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:?set NGX_BUILD_DIR to a configured nginx/angie tree}"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
BUILD=$(mktemp -d)
trap 'rm -rf "${BUILD:?}"' EXIT
SRC="$WORKSPACE/src/ngx_http_autocert_module.c"
# The listener helper comes first: the fixture has no prototype for it.
for FN in ngx_http_autocert_tls_listens ngx_http_autocert_seed_ssl; do
	start=$(slice_find_start "$SRC" "$FN")
	slice_function "$SRC" "$start" "$FN"
done >"$BUILD/ssl_seed.inc"
flags=(-O2 -g -Wall -Wextra -Werror)
if [ -n "${SANITIZE:-}" ]; then
	flags+=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
"${CC:-cc}" "${flags[@]}" -I"$BUILD" -I"$WORKSPACE/src" -I"$NGX_BUILD_DIR/objs" \
	-I"$NGX_BUILD_DIR/src/core" -I"$NGX_BUILD_DIR/src/event" \
	-I"$NGX_BUILD_DIR/src/event/modules" -I"$NGX_BUILD_DIR/src/event/quic" \
	-I"$NGX_BUILD_DIR/src/os/unix" \
	-I"$NGX_BUILD_DIR/src/http" -I"$NGX_BUILD_DIR/src/http/modules" \
	-I"$NGX_BUILD_DIR/src/http/v2" -I"$NGX_BUILD_DIR/src/http/v3" \
	"$DIR/test_ssl_seed.c" -o "$BUILD/test_ssl_seed"
stat -c 'test_ssl_seed binary: bytes=%s mtime=%y' "$BUILD/test_ssl_seed"
sha256sum "$BUILD/ssl_seed.inc" "$BUILD/test_ssl_seed"
"$BUILD/test_ssl_seed"
