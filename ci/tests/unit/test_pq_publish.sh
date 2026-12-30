#!/usr/bin/env bash
# Build the shipped PQ snapshot publisher and run it on real files.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
NGX="${NGX_BUILD_DIR:?set NGX_BUILD_DIR}"
OUT="${UNIT_BUILD_DIR:-$ROOT/.build/unit/pq-publish}"
mkdir -p "$OUT"
INC=()
for path in core event event/modules event/quic os/unix http http/modules http/v2; do
	INC+=("-I$NGX/src/$path")
done
INC+=("-I$NGX/objs" "-I$ROOT/src")
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# Section GC drops the ACME entry points of the included production file, so
# only the publisher and its callees need real definitions.
# shellcheck disable=SC2086
"${CC:-cc}" ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -O2 -g -Wall -Wextra -Werror \
	-Wno-unused-function -Wno-unused-parameter \
	-ffunction-sections -fdata-sections "${INC[@]}" \
	"$ROOT/ci/tests/unit/test_pq_publish.c" \
	"$ROOT/src/ngx_http_autocert_crypto.c" \
	"$ROOT/src/ngx_autocert_tls_caps.c" \
	"$NGX/src/core/ngx_string.c" "$NGX/src/core/ngx_palloc.c" \
	"$NGX/src/core/ngx_times.c" "$NGX/src/os/unix/ngx_time.c" \
	"$NGX/src/os/unix/ngx_alloc.c" \
	"$NGX/src/core/ngx_inet.c" \
	-Wl,--gc-sections -Wl,--wrap=ngx_autocert_mldsa_by_key -lssl -lcrypto -o "$OUT/test_pq_publish"

fixtures=$(mktemp -d "$OUT/fixtures.XXXXXX")
trap 'rm -rf -- "$fixtures"' EXIT
"$OUT/test_pq_publish" "$fixtures"
