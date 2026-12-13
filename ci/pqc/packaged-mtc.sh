#!/usr/bin/env bash
# PQC-08c-3: fail-open MTC acceptance against the PACKAGED OpenSSL 4.1.1.
#
# The "Experimental PQC fixture" job builds a pinned OpenSSL commit that can
# verify MTC proofs, so it only ever exercises PQC_EXPECT_MTC=verify. The
# module ships against the MyGuard packaged backend (libssl-nginx 4.1.1),
# which cannot verify MTC proofs: there the module must ACCEPT the MTC
# certificate and log the upgrade warning naming the backend version. This
# script proves that end to end with the existing `pq-mtc` scenario of
# ci/pqc/test-module-order.py:
#
#   1. download the pinned libssl-nginx and libssl-nginx-dev debs (sha256
#      pinned, resolute) and unpack them into a private root (no apt source);
#   2. build nginx with the module against that root, as the module ships;
#   3. run `pq-mtc` with PQC_EXPECT_MTC=fail-open (must pass) and assert the
#      error log carries the warning naming "OpenSSL 4.1.1";
#   4. negative control: the same build with PQC_EXPECT_MTC=verify must fail,
#      because this backend never reaches the verifier path.
#
# Needs resolute (OpenSSL >= 3.5 CLI for the ML-DSA-65 fixture CA), root or
# a writable PQC_WORK. No live CA, no secrets, no deployment.
#   PQC_WORK  scratch dir (default: mktemp -d, removed on exit)
#   PQC_JOBS  make parallelism 1-8 (default 4)
set -euo pipefail
umask 077
jobs=${PQC_JOBS:-4}
case "$jobs" in
[1-8]) ;;
*)
  echo "PQC_JOBS must be between 1 and 8" >&2
  exit 2
  ;;
esac
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=.github/versions.env
source "$root/.github/versions.env"
base=https://deb.myguard.nl/pool/main/o/openssl-nginx
version=4.1.1-1myguard1~resolute
runtime_sha=a1194e038c9db1456fd861c350ca6187b065dedd893cd32e871f49b9e36a168a
dev_sha=005a03002c8cc67a4ffc1b5243b8019681927ee8eed34df072a3ddc849bc628c
if [[ -n ${PQC_WORK:-} ]]; then
  work=$PQC_WORK
  mkdir -p -- "$work"
  work=$(cd -- "$work" && pwd)
  # nginx configure splits the addon list on whitespace.
  case "$work" in
  *[[:space:]]*)
    echo "PQC_WORK must not contain whitespace: $work" >&2
    exit 2
    ;;
  esac
  if [[ -n $(ls -A -- "$work") ]]; then
    echo "PQC_WORK must be empty or new: $work" >&2
    exit 2
  fi
else
  work=$(mktemp -d /tmp/pqc-packaged.XXXXXXXX)
  trap 'rm -rf -- "$work"' EXIT
fi
fetch="$root/.github/scripts/fetch-verify.sh"
bash "$fetch" "$base/libssl-nginx_${version}_amd64.deb" "$runtime_sha" "$work/runtime.deb"
bash "$fetch" "$base/libssl-nginx-dev_${version}_amd64.deb" "$dev_sha" "$work/dev.deb"
bash "$fetch" "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" "$NGINX_VERSION_SHA256" "$work/nginx.tar.gz"
backend="$work/backend"
mkdir -p "$backend/root" "$backend/lib" "$work/nginx"
dpkg-deb -x "$work/runtime.deb" "$backend/root"
dpkg-deb -x "$work/dev.deb" "$backend/root"
multiarch=$backend/root/usr/lib/$(dpkg-architecture -qDEB_HOST_MULTIARCH)
ln -s "$multiarch/libssl-nginx.so.4" "$backend/lib/libssl.so"
ln -s "$multiarch/libcrypto-nginx.so.4" "$backend/lib/libcrypto.so"
ln -s "$multiarch/libssl-nginx.so.4" "$backend/lib/libssl-nginx.so.4"
ln -s "$multiarch/libcrypto-nginx.so.4" "$backend/lib/libcrypto-nginx.so.4"
mkdir -p "$backend/include"
ln -s "$backend/root/usr/include/openssl-nginx" "$backend/include/openssl"
tar -xzf "$work/nginx.tar.gz" -C "$work/nginx" --strip-components=1
# nginx writes the addon spelling into its Makefile; keep the checkout path out.
ln -s -- "$root" "$work/addon"
cd "$work/nginx"
./configure --with-debug --with-threads --with-http_ssl_module \
  --with-cc-opt="-DNGX_AUTOCERT_TEST=1 -I$backend/include" \
  --with-ld-opt="-L$backend/lib -Wl,-rpath,$backend/lib" \
  --add-module="$work/addon" >"$work/configure.log" 2>&1 || {
  tail -30 "$work/configure.log" >&2
  exit 1
}
make -j "$jobs" >"$work/make.log" 2>&1 || {
  tail -30 "$work/make.log" >&2
  exit 1
}
nginx_bin=$work/nginx/objs/nginx
# The binary must resolve the packaged libraries and nothing else.
ldd "$nginx_bin" | grep -E 'lib(ssl|crypto)' | tee "$work/ldd.txt"
grep -F "$backend/lib/" "$work/ldd.txt" >/dev/null
if grep -vF "$backend/lib/" "$work/ldd.txt"; then
  echo 'nginx resolved a TLS library outside the packaged backend' >&2
  exit 1
fi
"$nginx_bin" -V 2>&1 | grep -F 'built with OpenSSL 4.1.1' >/dev/null
# nginx logs to its configured error_log, which the scenario deletes on exit.
# The wrapper runs nginx as a child, forwards termination, and copies the log
# to keep.log BEFORE it exits, so the copy always precedes the cleanup (the
# scenario waits for the wrapper to exit before removing its directory).
wrapper=$work/nginx-keeplog
cat >"$wrapper" <<WRAP
#!/usr/bin/env bash
conf=
prev=
for arg in "\$@"; do
  [[ \$prev == -c ]] && conf=\$arg
  prev=\$arg
done
"$nginx_bin" "\$@" &
child=\$!
trap 'kill -TERM \$child 2>/dev/null' TERM INT QUIT
rc=0
wait \$child || rc=\$?
while kill -0 \$child 2>/dev/null; do wait \$child || rc=\$?; done
if [[ -n \$conf ]]; then
  log=\$(sed -n 's/^error_log \([^ ]*\) debug;\$/\1/p' "\$conf" | head -n 1)
  [[ -n \$log && -f \$log ]] && cat -- "\$log" >>"$work/keep.log"
fi
exit \$rc
WRAP
chmod 700 "$wrapper"
mkdir "$work/tmp"
export OPENSSL_CONF=/dev/null
export PQC_TMPDIR="$work/tmp"
test_py=$root/ci/pqc/test-module-order.py
PQC_EXPECT_MTC=fail-open python3 "$test_py" "$wrapper" pq-mtc
grep -F 'cannot verify MTC proofs; accepting the PQ certificate' "$work/keep.log" >/dev/null
grep -E "autocert: OpenSSL 4\.1\.1 .*cannot verify MTC proofs" "$work/keep.log" >/dev/null
grep -F 'Upgrade to a TLS library that can verify MTC proofs' "$work/keep.log" >/dev/null
echo 'fail-open: MTC certificate accepted, warning names OpenSSL 4.1.1'
# Negative control: the verify expectation cannot hold on this backend.
if PQC_EXPECT_MTC=verify python3 "$test_py" "$wrapper" pq-mtc >"$work/negative.log" 2>&1; then
  echo 'negative control passed unexpectedly: verify expectation held on the packaged backend' >&2
  exit 1
fi
grep -F 'pq-mtc: PQ order did not reach' "$work/negative.log" >/dev/null || {
  tail -30 "$work/negative.log" >&2
  echo 'negative control failed for an unexpected reason' >&2
  exit 1
}
echo 'negative control: PQC_EXPECT_MTC=verify fails on the packaged backend as expected'
