#!/usr/bin/env bash
# Distro OpenSSL control for the unverified MTC acceptance policy.
set -euo pipefail
umask 077
if (($# > 1)) || { (($# == 1)) && [[ $1 != --preflight ]]; }; then
  echo 'usage: run-distro.sh [--preflight]' >&2
  exit 2
fi
export OPENSSL_CONF=/dev/null
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=.github/versions.env
source "$root/.github/versions.env"
jobs=${PQC_JOBS:-4}
case "$jobs" in
  [1-8]) ;;
  *)
    echo 'PQC_JOBS must be between 1 and 8' >&2
    exit 2
    ;;
esac
scratch=$(mktemp -d /tmp/pqc-distro.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT

# Check the same header predicates used by the module, and the linked provider.
# CPPFLAGS is also useful for checking that an incompatible header is rejected.
read -r -a cppflags <<<"${CPPFLAGS:-}"
cc "${cppflags[@]}" -Wall -Wextra -Werror -x c - -lcrypto -o "$scratch/probe" <<'C'
#include <openssl/evp.h>
#include <openssl/x509_vfy.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#if defined(NID_mtcProof_draft_experimental) || defined(X509_V_ERR_MTC_BAD_PROOF)
#error Distro control requires OpenSSL without the MTC trust and proof APIs
#endif
int main(void) {
    EVP_SIGNATURE *signature = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    if (signature == NULL) return 1;
    EVP_SIGNATURE_free(signature);
    puts(OpenSSL_version(OPENSSL_VERSION));
    return 0;
}
C
"$scratch/probe"
openssl version
openssl genpkey -algorithm ML-DSA-65 -out "$scratch/key.pem"
# Compare the resolved libcrypto used by the CLI and the development link.
crypto_path() {
  ldd "$1" | awk '$1 ~ /^libcrypto\.so/ {print $3}'
}
probe_crypto=$(crypto_path "$scratch/probe")
cli_crypto=$(crypto_path "$(command -v openssl)")
[[ -n $probe_crypto && $probe_crypto == "$cli_crypto" ]] || {
  echo 'OpenSSL CLI and development library differ' >&2
  exit 1
}
if [[ ${1:-} == --preflight ]]; then exit 0; fi
ln -s -- "$root" "$scratch/addon"
bash "$root/.github/scripts/fetch-verify.sh" \
  "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" "$NGINX_VERSION_SHA256" "$scratch/nginx.tar.gz"
mkdir "$scratch/nginx"
tar -xzf "$scratch/nginx.tar.gz" -C "$scratch/nginx" --strip-components=1
cd "$scratch/nginx"
AUTOCERT_EXPERIMENTAL=1 ./configure --with-debug --with-http_ssl_module --with-threads \
  --with-cc-opt=-DNGX_AUTOCERT_TEST=1 --add-module="$scratch/addon"
make -j "$jobs"
nginx_crypto=$(crypto_path ./objs/nginx)
[[ -n $nginx_crypto && $nginx_crypto == "$probe_crypto" ]] || {
  echo 'nginx and development library differ' >&2
  exit 1
}
sha256sum ./objs/nginx "$root/ci/pqc/test-module-order.py"
# CI hands this build on to run-groups.sh as the candidate.
if [[ -n ${PQC_DISTRO_OUT:-} ]]; then
  install -D -m 0755 ./objs/nginx "$PQC_DISTRO_OUT/nginx"
fi
PQC_EXPECT_MTC=fail-open PQC_OPENSSL="$(command -v openssl)" PQC_TMPDIR="$scratch" \
  python3 "$root/ci/pqc/test-module-order.py" "$scratch/nginx/objs/nginx" \
  pq-mtc-good pq-mtc-landmark-good unavailable roll-no-provider \
  classical-refused
