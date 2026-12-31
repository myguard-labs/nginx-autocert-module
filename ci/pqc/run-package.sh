#!/usr/bin/env bash
# Experimental, local-only shared package interoperability fixture.
set -euo pipefail
umask 077
export OPENSSL_CONF=/dev/null SOURCE_DATE_EPOCH=1764547200
jobs=${PQC_JOBS:-4}
[[ $jobs =~ ^[1-8]$ ]] || { echo 'PQC_JOBS must be between 1 and 8' >&2; exit 2; }
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=.github/versions.env
source "$root/.github/versions.env"
scratch=$(mktemp -d /tmp/pqc-package.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
ln -s -- "$root" "$scratch/addon"
fetch="$root/.github/scripts/fetch-verify.sh"
base=https://deb.myguard.nl/pool/main/o/openssl-myguard
version=4.1.1+mtc.20261220-1myguard3~resolute
runtime="libssl-myguard4_${version}_amd64.deb"
dev="libssl-myguard-dev_${version}_amd64.deb"
inputs=("$runtime" "$dev" openssl.tar.gz nginx.tar.gz)
hashes=(6432e7b96d7798b8c16b1aa2569bf649533f60df50eea9726f9fdd5affe448f4 159a92195a7aae3533f7cc5072362d01c47aa3c7963a8a44439cbecadce88601 004b52bd4d8438713a85376d0aee9d77b612a97b45d09a9d78e4aaf0fe338fee "$NGINX_VERSION_SHA256")
urls=("$base/$runtime" "$base/$dev" https://codeload.github.com/openssl/openssl/tar.gz/a6c30526dc4e019ec65cb4e33c2828ae725c99d6 "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz")
for i in "${!inputs[@]}"; do
  if [[ -n ${PQC_PACKAGE_SOURCE_DIR:-} ]]; then
    cp -- "$PQC_PACKAGE_SOURCE_DIR/${inputs[$i]}" "$scratch/${inputs[$i]}"
    (cd "$scratch" && printf '%s  %s\n' "${hashes[$i]}" "${inputs[$i]}" | sha256sum -c -)
  else
    bash "$fetch" "${urls[$i]}" "${hashes[$i]}" "$scratch/${inputs[$i]}"
  fi
done
mkdir "$scratch/pkg" "$scratch/openssl" "$scratch/nginx"
dpkg-deb -x "$scratch/$runtime" "$scratch/pkg"
dpkg-deb -x "$scratch/$dev" "$scratch/pkg"
tar -xzf "$scratch/openssl.tar.gz" -C "$scratch/openssl" --strip-components=1
tar -xzf "$scratch/nginx.tar.gz" -C "$scratch/nginx" --strip-components=1
lib="$scratch/pkg/usr/lib/x86_64-linux-gnu"
inc="$scratch/pkg/usr/include/openssl-myguard"
# nginx configure probes conventional names; these aliases resolve to the pinned SONAMEs.
ln -s libssl-myguard.so "$lib/libssl.so"
ln -s libcrypto-myguard.so "$lib/libcrypto.so"
export LD_LIBRARY_PATH="$lib"
cd "$scratch/nginx"
configure_package() {
  local builddir=$1
  AUTOCERT_EXPERIMENTAL=1 ./configure --builddir="$builddir" --with-debug --with-http_ssl_module --with-threads \
    --with-cc-opt="-I$inc -I$scratch/pkg/usr/include" --add-module="$scratch/addon" \
    --with-ld-opt="-L$lib -Wl,-rpath,$lib -lssl-myguard -lcrypto-myguard" ||
    { cat "$builddir/autoconf.err" >&2; exit 1; }
}
AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=0 configure_package objs
# Build a separately pinned CLI and fixtures for the local test CA.
(cd "$scratch/openssl" && ./config no-shared no-tests --prefix="$scratch/cli" && make -j "$jobs" && make install_sw)
openssl="$scratch/cli/bin/openssl"
make -j "$jobs"
# shellcheck source=ci/pqc/shared-link-check.sh
source "$root/ci/pqc/shared-link-check.sh"
check_link ./objs/nginx "$lib"
cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -DNGX_AUTOCERT_STATIC_OPENSSL=0 \
  -DNGX_AUTOCERT_HAVE_DLADDR=1 -I src/core -I src/os/unix -I objs -I"$inc" -I"$scratch/pkg/usr/include" -I"$root/src" \
  "$root/ci/pqc/capabilities.c" "$root/src/ngx_autocert_tls_caps.c" \
  -L"$lib" -Wl,-rpath,"$lib" -Wl,--no-as-needed -lssl-myguard -lcrypto-myguard -ldl -o "$scratch/capabilities"
check_link "$scratch/capabilities" "$lib"
"$scratch/capabilities" fixture
PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" python3 "$root/ci/pqc/acme-fixture.py"
PQC_TEST_TAI=1 PQC_EXPECT_MTC=verify PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" \
  PQC_COMPLETION_MANIFEST="${PQC_COMPLETION_MANIFEST:-}" PQC_COMPLETION_ID=package \
  python3 "$root/ci/pqc/test-module-order.py" "$scratch/nginx/objs/nginx" pq-select
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=PQC-local-test-CA -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$scratch/ca.key" -out "$scratch/ca.pem"
"$openssl" req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=localhost -keyout "$scratch/server.key" -out "$scratch/server.csr"
printf 'subjectAltName=DNS:localhost\n' > "$scratch/server.ext"
"$openssl" x509 -req -in "$scratch/server.csr" -CA "$scratch/ca.pem" -CAkey "$scratch/ca.key" \
  -extfile "$scratch/server.ext" -set_serial 1 -days 1 -out "$scratch/server.pem"
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=PQC-wrong-test-CA -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign -keyout "$scratch/wrong-ca.key" -out "$scratch/wrong-ca.pem"
cc -std=c11 -O2 -Wall -Wextra -Werror -I"$inc" -I"$scratch/pkg/usr/include" -I"$root/src" \
  "$root/ci/pqc/fresh-strict-session.c" -L"$lib" -Wl,-rpath,"$lib" \
  -Wl,--no-as-needed -lssl-myguard -lcrypto-myguard -o "$scratch/fresh-strict-session"
check_link "$scratch/fresh-strict-session" "$lib"
"$scratch/fresh-strict-session" "$scratch/server.pem" "$scratch/server.key" "$scratch/ca.pem"
for oracle in oracle mtc-oracle; do
  cc -std=c11 -Wall -Wextra -Werror -I"$inc" -I"$scratch/pkg/usr/include" "$root/ci/pqc/$oracle.c" \
    -L"$lib" -Wl,-rpath,"$lib" -Wl,--no-as-needed -lssl-myguard -lcrypto-myguard -ldl -pthread -o "$scratch/$oracle"
  check_link "$scratch/$oracle" "$lib"
done
"$scratch/oracle" "$scratch/ca.pem" "$scratch/server.pem" "$scratch/server.key" "$scratch/wrong-ca.pem"
mkdir "$scratch/mtc-fixtures"
cp -- "$scratch/openssl/test/mtc/"* "$scratch/mtc-fixtures/"
python3 - "$scratch/mtc-fixtures" <<'PY'
import base64, pathlib, re, sys
p = pathlib.Path(sys.argv[1])
t = (p / 'mtc-server.pem').read_text(encoding='ascii')
m = re.search(r'(-----BEGIN CERTIFICATE-----\s*)(.*?)(\s*-----END CERTIFICATE-----)', t, re.S)
if not m:
    raise SystemExit('standalone certificate missing')
d = bytearray(base64.b64decode(m.group(2)))
if not d:
    raise SystemExit('empty standalone certificate')
d[-1] ^= 1
(p / 'corrupt.pem').write_text(t[:m.start(2)] + base64.encodebytes(d).decode('ascii').strip() + t[m.end(2):], encoding='ascii')
PY
"$scratch/mtc-oracle" "$scratch/mtc-fixtures" "$scratch/ca.pem" "$scratch/server.pem" "$scratch/server.key"

AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=1 AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=0 \
  AUTOCERT_TEST_PQC_REQUIRE_LANDMARK=1 configure_package objs-landmark
make -j "$jobs" -f objs-landmark/Makefile
check_link ./objs-landmark/nginx "$lib"
stat -c '%n %s bytes %y' ./objs-landmark/nginx
sha256sum ./objs-landmark/nginx
PQC_OPENSSL="$openssl" PQC_TMPDIR="$scratch" \
  PQC_COMPLETION_MANIFEST="${PQC_COMPLETION_MANIFEST:-}" PQC_COMPLETION_ID=package \
  python3 "$root/ci/pqc/test-module-order.py" "$scratch/nginx/objs-landmark/nginx" \
  pq-strict-landmark pq-strict-routing
