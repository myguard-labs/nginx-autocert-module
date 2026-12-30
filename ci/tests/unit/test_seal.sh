#!/usr/bin/env bash
# Build and run the sealed records of a shared store against real OpenSSL. The
# linker's --wrap lets the test fail one allocation, OpenSSL call or key file
# system call at a time. No store, no server. Needs /proc.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
NGX="$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)"
BUILD="${UNIT_BUILD_DIR:-$ROOT/.build/unit/seal}"
mkdir -p "$BUILD"
BUILD="$(cd "$BUILD" && pwd)"

INC=(-I"$ROOT/src")
for path in src/core src/event src/os/unix objs; do
	INC+=(-I"$NGX/$path")
done
WRAP=()
for name in ngx_pnalloc RAND_bytes HMAC SHA256 EVP_CIPHER_CTX_new \
	EVP_CipherFinal_ex OPENSSL_cleanse read write fsync fchmod close linkat \
	unlinkat; do
	WRAP+=("-Wl,--wrap=$name")
done
SAN_FLAGS=()
if [[ -n ${SANITIZE:-} ]]; then
	SAN_FLAGS=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
# Ubuntu's gcc turns on _FORTIFY_SOURCE with -O2. It then calls __read_chk
# instead of read, and --wrap=read never sees the call.
# shellcheck disable=SC2086
"${CC:-gcc}" -O2 -U_FORTIFY_SOURCE ${EXTRA_CFLAGS:-} "${SAN_FLAGS[@]}" -D_GNU_SOURCE -Wall -Wextra \
	-Werror "${INC[@]}" "$DIR/test_seal.c" "$ROOT/src/ngx_autocert_seal.c" \
	"$NGX/objs/src/core/ngx_string.o" "${WRAP[@]}" -lcrypto \
	-o "$BUILD/test_seal"

STORE="$(mktemp -d "$BUILD/files.XXXXXX")"
trap 'rm -rf "$STORE"' EXIT
"$BUILD/test_seal" "$STORE"
