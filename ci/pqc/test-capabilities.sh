#!/usr/bin/env bash
# Focused adapter checks using the already verified Linux fixture inputs.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
nginx=${1:?configured nginx source tree required}
openssl=${2:?installed fixture OpenSSL required}
work=${3:?private fixture build directory required}
mkdir "$work"

flags=(-std=c11 -O2 -Wall -Wextra -Werror
  -I"$nginx/src/core" -I"$nginx/src/os/unix" -I"$nginx/objs"
  -I"$openssl/include" -I"$root/src")
sources=("$root/ci/pqc/capabilities.c" "$root/src/ngx_autocert_tls_caps.c")
archives=("$openssl/lib/libssl.a" "$openssl/lib/libcrypto.a")

cc "${flags[@]}" -fPIC -DNGX_AUTOCERT_STATIC_OPENSSL=1 "${sources[@]}" \
  "${archives[@]}" -ldl -pthread -o "$work/static"
"$work/static" fixture

# Give both libraries the same SONAME so the same test binary and headers can
# exercise the full backend and backends that omit one optional export: the
# landmark loader, subtree hash loader or MTC proof verifier.
mkdir "$work/full" "$work/missing" "$work/missing-subtree" "$work/missing-proof"
cat >"$work/missing.map" <<'MAP'
{
    global: *;
    local: OSSL_MTC_CA_load_landmarks;
};
MAP
cat >"$work/missing-subtree.map" <<'MAP'
{
    global: *;
    local: OSSL_MTC_CA_add_subtree_hash;
};
MAP
cat >"$work/missing-proof.map" <<'MAP'
{
    global: *;
    local: OSSL_PROOF_verify;
};
MAP
for backend in full missing missing-subtree missing-proof; do
  export_flags=()
  if [[ "$backend" != full ]]; then
    export_flags+=("-Wl,--version-script=$work/$backend.map")
  fi
  cc -shared -Wl,-soname,libpqc-capability-fixture.so "${export_flags[@]}" \
    -Wl,--whole-archive "${archives[@]}" -Wl,--no-whole-archive -ldl -pthread \
    -o "$work/$backend/libpqc-capability-fixture.so"
done
# A foreign symbol cannot supply a missing export or hide a real one.
cc -shared -fPIC -Wall -Wextra -Werror -I"$openssl/include" \
  -x c -o "$work/foreign.so" - <<'C'
#include <openssl/mtc.h>
int OSSL_MTC_CA_load_landmarks(OSSL_MTC_CA *ca, uint64_t log_number,
    BIO *in, int64_t cutoff)
{
    return ca != NULL && log_number != 0 && in != NULL && cutoff != 0;
}
C

check_shared_link() {
  local probe="$work/$1"
  shift
  cc "${flags[@]}" "$@" -DNGX_AUTOCERT_STATIC_OPENSSL=0 \
    -DNGX_AUTOCERT_HAVE_DLADDR=1 "${sources[@]}" \
    -L"$work/full" -lpqc-capability-fixture -ldl -o "$probe"
  LD_LIBRARY_PATH="$work/full" "$probe" fixture
  LD_LIBRARY_PATH="$work/missing" "$probe" missing-landmark
  LD_LIBRARY_PATH="$work/missing-subtree" "$probe" missing-landmark
  LD_LIBRARY_PATH="$work/missing-proof" "$probe" missing-proof
  LD_LIBRARY_PATH="$work/full" LD_PRELOAD="$work/foreign.so" "$probe" fixture
  LD_LIBRARY_PATH="$work/missing" LD_PRELOAD="$work/foreign.so" \
    "$probe" missing-landmark
}

check_shared_link dynamic-pic -fPIC
check_shared_link dynamic-non-pie -fno-pic -no-pie
