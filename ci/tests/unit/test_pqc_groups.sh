#!/usr/bin/env bash
# Build the shipped decision which CA group and which name get post-quantum
# orders, once for each kind of build: production, key exchange only, and with
# post-quantum authentication.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/pqc-groups}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"
MODULE="$ROOT/src/ngx_http_autocert_module.c"
OUT="$BUILD/pqc_groups.inc"

emit() {
	local start
	start=$(slice_find_start "$MODULE" "ngx_http_autocert_$1")
	slice_function "$MODULE" "$start" "ngx_http_autocert_$1" >>"$OUT"
}
: >"$OUT"
for fn in pqc_cert_text same_ca_group pqc_group_policy; do
	emit "$fn"
done
echo '#if (NGX_AUTOCERT_REQUIRE_AUTH_TEST)' >>"$OUT"
emit add_name_mode
echo '#endif' >>"$OUT"
for fn in add_name set_pqc_order apply_pqc_groups; do
	emit "$fn"
done

INC=(-I"$ROOT/src" -I"$BUILD")
for path in src/core src/event src/event/modules src/os/unix src/http \
	src/http/modules src/http/v2 objs; do
	INC+=(-I"$NGX/$path")
done
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
OBJS=()
for obj in core/ngx_palloc core/ngx_array core/ngx_string core/ngx_inet \
	os/unix/ngx_alloc; do
	OBJS+=("$NGX/objs/src/$obj.o")
done

REQUIRE="-DNGX_AUTOCERT_TEST=1 -DNGX_AUTOCERT_TEST_PQC_REQUIRE=1"
for defines in "" "$REQUIRE" \
	"$REQUIRE -DNGX_AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=1"; do
	echo "pqc groups: build with '$defines'"
	# shellcheck disable=SC2086
	"${CC:-gcc}" -O2 ${EXTRA_CFLAGS:-} $defines "${SAN_FLAGS[@]}" \
		-Wall -Wextra -Werror "${INC[@]}" "$DIR/test_pqc_groups.c" \
		"${OBJS[@]}" -o "$BUILD/test_pqc_groups"
	"$BUILD/test_pqc_groups"
done
