#!/usr/bin/env bash
# Link the product crypto TU to the existing fixture nginx/OpenSSL build.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
nginx=${1:?configured and built nginx source tree required}
openssl=${2:?installed fixture OpenSSL required}
work=${3:?private fixture build directory required}
mkdir "$work"

flags=(-std=c11 -O2 -Wall -Wextra -Werror -DNGX_AUTOCERT_STATIC_OPENSSL=1
  -I"$nginx/src/core" -I"$nginx/src/event" -I"$nginx/src/os/unix"
  -I"$nginx/objs" -I"$openssl/include" -I"$root/src")
objects=()
for source in ci/pqc/leaf-csr.c src/ngx_http_autocert_crypto.c src/ngx_autocert_tls_caps.c; do
  object="$work/${source##*/}.o"
  cc "${flags[@]}" -c "$root/$source" -o "$object"
  objects+=("$object")
done

cc "${objects[@]}" \
  "$nginx"/objs/src/core/ngx_{palloc,string,times,inet}.o \
  "$nginx"/objs/src/os/unix/ngx_{time,alloc}.o \
  -Wl,--wrap=ngx_pnalloc "$openssl/lib/libssl.a" "$openssl/lib/libcrypto.a" \
  -ldl -pthread -o "$work/leaf-csr"
"$work/leaf-csr"
PYTHONDONTWRITEBYTECODE=1 PQC_OPENSSL="$openssl/bin/openssl" PQC_TMPDIR="$work" \
  python3 "$root/ci/pqc/test-leaf-csr.py" "$work/leaf-csr"
