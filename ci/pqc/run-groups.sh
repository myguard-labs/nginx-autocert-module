#!/usr/bin/env bash
# All parts of ci/tests/e2e/pqc-groups.sh for a static candidate nginx built
# with AUTOCERT_TEST=1 against the distro OpenSSL (see run-distro.sh).
#
# Builds the other three servers from the same nginx source:
#   baseline  the module before the hybrid became the default
#   require   this module with the key-exchange-only "require" test build
#   legacy    this module against an OpenSSL without X25519MLKEM768
#
# Offline use: PQC_GROUPS_SOURCE_DIR holds nginx.tar.gz and openssl.tar.gz,
# PQC_GROUPS_BASELINE_SRC an unpacked module tree of the baseline commit.
set -euo pipefail
umask 077
export OPENSSL_CONF=/dev/null
if (($# != 1)) || [[ $1 != /* || ! -x $1 ]]; then
  echo 'usage: run-groups.sh /abs/candidate-nginx' >&2
  exit 2
fi
candidate=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=.github/versions.env
source "$root/.github/versions.env"
jobs=${PQC_JOBS:-4}
[[ $jobs =~ ^[1-8]$ ]] || { echo 'PQC_JOBS must be between 1 and 8' >&2; exit 2; }

# The last default branch commit whose "autocert_pqc auto" left the groups alone.
baseline_commit=0f15cdaacd088570681601867de46d57cc028e08
legacy_version=3.4.3
legacy_sha=fa727ed1399a64e754030a033435003991aee36bda9a5b080995cb2ac5cf7f37

scratch=$(mktemp -d /tmp/pqc-groups.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT

source_tarball() {
  local name=$1 url=$2 sha=$3
  if [[ -n ${PQC_GROUPS_SOURCE_DIR:-} ]]; then
    cp -- "$PQC_GROUPS_SOURCE_DIR/$name" "$scratch/$name"
    printf '%s  %s\n' "$sha" "$scratch/$name" | sha256sum -c -
  else
    bash "$root/.github/scripts/fetch-verify.sh" "$url" "$sha" "$scratch/$name"
  fi
}
source_tarball nginx.tar.gz "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz" \
  "$NGINX_VERSION_SHA256"
source_tarball openssl.tar.gz \
  "https://github.com/openssl/openssl/releases/download/openssl-$legacy_version/openssl-$legacy_version.tar.gz" \
  "$legacy_sha"

if [[ -n ${PQC_GROUPS_BASELINE_SRC:-} ]]; then
  # A relative path would dangle from inside the scratch directory.
  baseline_src=$(CDPATH='' cd -- "$PQC_GROUPS_BASELINE_SRC" && pwd)
  ln -s -- "$baseline_src" "$scratch/baseline-src"
else
  mkdir "$scratch/baseline-src"
  git -c safe.directory="$root" -C "$root" archive "$baseline_commit" |
    tar -x -C "$scratch/baseline-src"
fi
ln -s -- "$root" "$scratch/addon"
mkdir "$scratch/legacy-openssl"
tar -xzf "$scratch/openssl.tar.gz" -C "$scratch/legacy-openssl" --strip-components=1

# build NAME MODULE_DIR [configure arguments]; environment selects test options.
build() {
  local name=$1 module=$2
  shift 2
  mkdir "$scratch/$name"
  tar -xzf "$scratch/nginx.tar.gz" -C "$scratch/$name" --strip-components=1
  (
    cd "$scratch/$name"
    ./configure --with-debug --with-http_ssl_module --with-threads \
      --add-module="$module" "$@"
    make -j "$jobs"
  ) > "$scratch/$name.log" 2>&1 || {
    tail -n 60 "$scratch/$name.log" >&2
    echo "build of the $name server failed" >&2
    exit 1
  }
}
AUTOCERT_EXPERIMENTAL=1 AUTOCERT_TEST=1 build baseline "$scratch/baseline-src"
AUTOCERT_EXPERIMENTAL=1 AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=1 \
  build require "$scratch/addon"
# A shared library found by rpath. A static --with-openssl build would still
# load the distro libcrypto, as the module links -lcrypto on its own.
ossl=$scratch/legacy-prefix
(
  cd "$scratch/legacy-openssl"
  ./config no-tests --prefix="$ossl" --libdir=lib && make -j "$jobs" && make install_sw
) > "$scratch/legacy-openssl.log" 2>&1 || {
  tail -n 60 "$scratch/legacy-openssl.log" >&2
  exit 1
}
AUTOCERT_TEST=1 build legacy "$scratch/addon" \
  --with-cc-opt="-I$ossl/include" --with-ld-opt="-L$ossl/lib -Wl,-rpath,$ossl/lib"
version=$("$scratch/legacy/objs/nginx" -V 2>&1)
if [[ $version != *"built with OpenSSL $legacy_version "* || $version == *'running with'* ]]; then
  echo "the legacy server does not use OpenSSL $legacy_version:" >&2
  printf '%s\n' "$version" >&2
  exit 1
fi

PQC_GROUPS_REQUIRE_ALL=1 PQC_GROUPS_TEST_ALPN=1 \
  PQC_GROUPS_REQUIRE_BIN="$scratch/require/objs/nginx" TMPDIR="$scratch" \
  bash "$root/ci/tests/e2e/pqc-groups.sh" \
  "$candidate" "$scratch/baseline/objs/nginx" "$scratch/legacy/objs/nginx"
