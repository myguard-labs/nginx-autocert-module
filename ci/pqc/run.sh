#!/usr/bin/env bash
# Isolated nonproduction build and local CA smoke test; no public services.
set -euo pipefail
umask 077
export OPENSSL_CONF=/dev/null
export SOURCE_DATE_EPOCH=1764547200
jobs=${PQC_JOBS:-4}
case "$jobs" in
[1-8]) ;;
*)
  echo "PQC_JOBS must be between 1 and 8" >&2
  exit 2
  ;;
esac
# PQC_SHARD=K/N runs one part of the module-order scenarios; CI runs all N parts.
# The other fixtures and builds run in part 1 only.
shard=${PQC_SHARD:-}
if [[ -n $shard ]] && ! { [[ $shard =~ ^([1-9])/([1-9])$ ]] &&
  ((BASH_REMATCH[1] <= BASH_REMATCH[2])); }; then
  echo "PQC_SHARD must be K/N with 1 <= K <= N <= 9" >&2
  exit 2
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=.github/versions.env
source "$root/.github/versions.env"
openssl_commit=a6c30526dc4e019ec65cb4e33c2828ae725c99d6
openssl_sha=004b52bd4d8438713a85376d0aee9d77b612a97b45d09a9d78e4aaf0fe338fee
ietf_commit=233135b0872380d610091585b63292229f5a295f
ietf_sha=c357885578c96455b16bdf436005fed96a9ac80ee2f86a0745f8dff883788957
scratch=$(mktemp -d /tmp/pqc-build.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
# nginx writes the addon spelling into its Makefile. Keep the checkout path
# (including spaces and make delimiters) out of those generated rules.
ln -s -- "$root" "$scratch/addon"
fetch="$root/.github/scripts/fetch-verify.sh"
# Optional verified input directory makes subsequent runs independent of network.
if [[ -n ${PQC_SOURCE_DIR:-} ]]; then
  for source in openssl ietf nginx; do
    cp -- "$PQC_SOURCE_DIR/$source.tar.gz" "$scratch/$source.tar.gz"
  done
  (cd "$scratch" && printf '%s  %s\n' "$openssl_sha" openssl.tar.gz \
    "$ietf_sha" ietf.tar.gz "$NGINX_VERSION_SHA256" nginx.tar.gz | sha256sum -c -)
else
  bash "$fetch" "https://codeload.github.com/openssl/openssl/tar.gz/$openssl_commit" "$openssl_sha" "$scratch/openssl.tar.gz"
  bash "$fetch" "https://codeload.github.com/ietf-plants-wg/merkle-tree-certs/tar.gz/$ietf_commit" "$ietf_sha" "$scratch/ietf.tar.gz"
  bash "$fetch" "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" "$NGINX_VERSION_SHA256" "$scratch/nginx.tar.gz"
fi
for source in openssl ietf nginx; do
  mkdir "$scratch/$source"
  tar -xzf "$scratch/$source.tar.gz" -C "$scratch/$source" --strip-components=1
done
python3 - "$scratch/ietf/demo/mtc.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    if json.load(source)["Version"] != "plants-07":
        raise SystemExit("unexpected IETF demo draft version")
PY
rg -q 'plants-06' "$scratch/openssl/test/mtc/README.md"
cd "$scratch/nginx"
AUTOCERT_EXPERIMENTAL=1 ./configure --with-debug --with-http_ssl_module --with-threads \
  --with-cc-opt=-DNGX_AUTOCERT_TEST=1 --add-module="$scratch/addon" \
  --with-ld-opt="-L$scratch/openssl/.openssl/lib" \
  --with-openssl="$scratch/openssl" --with-openssl-opt=no-tests
make -j "$jobs"
openssl="$scratch/openssl/.openssl/bin/openssl"
"$openssl" version
dependencies=$(ldd ./objs/nginx)
if grep -E 'lib(crypto|ssl)\.so' <<<"$dependencies" >/dev/null; then
  echo 'pinned fixture must not load a system OpenSSL library' >&2
  exit 1
fi
sha256sum "$openssl" ./objs/nginx
providers=$("$openssl" list -providers -provider default)
grep -F default <<<"$providers" >/dev/null
sha256sum "$root/ci/pqc/acme-fixture.py"
module_order() {
  # The pinned backend can verify MTC proofs, so an unanchored proof fails closed.
  PQC_EXPECT_MTC=verify PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" PYTHONUNBUFFERED=1 \
    PQC_COMPLETION_MANIFEST="${PQC_COMPLETION_MANIFEST:-}" \
    python3 "$root/ci/pqc/test-module-order.py" "$scratch/nginx/objs/nginx" "$@"
}
if [[ -n $shard && $shard != 1/* ]]; then
  module_order --shard "$shard"
  exit 0
fi
PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" python3 "$root/ci/pqc/acme-fixture.py"
module_order ${shard:+--shard "$shard"}
if "$openssl" list -providers -provider pqc-provider-does-not-exist >"$scratch/provider.log" 2>&1; then
  echo 'unavailable provider unexpectedly loaded' >&2
  exit 1
fi
grep -q 'unable to load provider' "$scratch/provider.log"
echo 'unavailable provider rejected as expected'
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=PQC-local-test-CA -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$scratch/ca.key" -out "$scratch/ca.pem"
"$openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -keyout "$scratch/server.key" -out "$scratch/server.csr"
"$openssl" x509 -req -in "$scratch/server.csr" -CA "$scratch/ca.pem" -CAkey "$scratch/ca.key" \
  -set_serial 1 -days 1 -out "$scratch/server.pem"
"$openssl" verify -CAfile "$scratch/ca.pem" "$scratch/server.pem"
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=PQC-wrong-test-CA -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$scratch/wrong-ca.key" -out "$scratch/wrong-ca.pem"
cc -std=c11 -Wall -Wextra -Werror -I"$scratch/openssl/.openssl/include" \
  "$root/ci/pqc/oracle.c" "$scratch/openssl/.openssl/lib/libssl.a" \
  "$scratch/openssl/.openssl/lib/libcrypto.a" -ldl -pthread -o "$scratch/oracle"
stat -c 'oracle mode=%a size=%s' "$scratch/oracle"
sha256sum "$scratch/oracle"
"$scratch/oracle" "$scratch/ca.pem" "$scratch/server.pem" "$scratch/server.key" "$scratch/wrong-ca.pem"
mkdir "$scratch/mtc-fixtures"
cp -- "$scratch/openssl/test/mtc/"* "$scratch/mtc-fixtures/"
python3 - "$scratch/mtc-fixtures" <<'PYCODE'
import base64
import pathlib
import re
import sys

path = pathlib.Path(sys.argv[1])
text = (path / "mtc-server.pem").read_text(encoding="ascii")
match = re.search(r"(-----BEGIN CERTIFICATE-----\s*)(.*?)(\s*-----END CERTIFICATE-----)", text, re.S)
if match is None:
    raise SystemExit("standalone certificate missing")
der = bytearray(base64.b64decode(match.group(2), validate=False))
if not der:
    raise SystemExit("empty standalone certificate")
der[-1] ^= 1
body = base64.encodebytes(der).decode("ascii").strip()
(path / "corrupt.pem").write_text(text[:match.start(2)] + body + text[match.end(2):], encoding="ascii")
PYCODE
cc -std=c11 -Wall -Wextra -Werror -I"$scratch/openssl/.openssl/include" \
  "$root/ci/pqc/mtc-oracle.c" "$scratch/openssl/.openssl/lib/libssl.a" \
  "$scratch/openssl/.openssl/lib/libcrypto.a" -ldl -pthread -o "$scratch/mtc-oracle"
stat -c 'mtc-oracle mode=%a size=%s' "$scratch/mtc-oracle"
sha256sum "$scratch/mtc-oracle"
"$scratch/mtc-oracle" "$scratch/mtc-fixtures" "$scratch/ca.pem" "$scratch/server.pem" "$scratch/server.key"
bash "$root/ci/pqc/test-capabilities.sh" "$scratch/nginx" "$scratch/openssl/.openssl" \
  "$scratch/capabilities"
bash "$root/ci/pqc/test-leaf-csr.sh" "$scratch/nginx" "$scratch/openssl/.openssl" \
  "$scratch/leaf-csr"
mkdir -p "$scratch/run/logs"
cat >"$scratch/run/nginx.conf" <<CONFIG
events {}
http { server { listen 127.0.0.1:18443 ssl; ssl_certificate $scratch/server.pem; ssl_certificate_key $scratch/server.key; } }
CONFIG
./objs/nginx -V 2>&1
./objs/nginx -p "$scratch/run" -c "$scratch/run/nginx.conf" -t
build_require() {
  local builddir=$1 standalone=$2 dependencies
  shift 2
  AUTOCERT_EXPERIMENTAL=1 AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=1 \
    AUTOCERT_TEST_PQC_REQUIRE_STANDALONE="$standalone" \
    ./configure --builddir="$builddir" \
    --with-debug --with-http_ssl_module --with-threads --add-module="$scratch/addon" \
    --with-ld-opt="-L$scratch/openssl/.openssl/lib" \
    --with-openssl="$scratch/openssl" --with-openssl-opt=no-tests "$@"
  # The OpenSSL install rule depends on the new Makefile. Reuse the finished
  # pinned install for both test builds.
  touch "$scratch/openssl/.openssl/include/openssl/ssl.h"
  make -j "$jobs" -f "$builddir/Makefile"
  dependencies=$(ldd "./$builddir/nginx")
  if grep -E 'lib(crypto|ssl)\.so' <<<"$dependencies" >/dev/null; then
    echo "$builddir must not load a system OpenSSL library" >&2
    exit 1
  fi
  sha256sum "$builddir/nginx"
}

# Keep the outbound transport fixture on the key-exchange-only build.
build_require objs-require 0
sha256sum "$root/ci/pqc/test-acme-transport.py"
PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" python3 "$root/ci/pqc/test-acme-transport.py" \
  "$scratch/nginx/objs-require/nginx"

build_require objs-require-standalone 1 --with-http_v3_module
SERVER_BIN="$scratch/nginx/objs-require-standalone/nginx" \
  PQC_POLICY_STATIC=1 PQC_POLICY_QUIC=1 bash "$root/ci/tests/e2e/pqc-policy.sh"
PQC_EXPECT_MTC=verify PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" \
  PQC_COMPLETION_MANIFEST="${PQC_COMPLETION_MANIFEST:-}" \
  python3 "$root/ci/pqc/test-module-order.py" \
  "$scratch/nginx/objs-require-standalone/nginx" \
  pq-strict-order pq-select-strict pq-strict-routing pq-strict-credentials pq-strict-lifecycle \
  pq-strict-separate-listeners
printf '%s\n' "contract: nginx=$NGINX_VERSION openssl=$openssl_commit ietf=$ietf_commit backend-fixtures=plants-06 ietf-demo=plants-07"
