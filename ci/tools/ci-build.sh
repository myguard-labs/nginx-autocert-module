#!/usr/bin/env bash
# ci-build.sh -- single chokepoint for building a mainline nginx + the
# autocert dynamic module under a given CI profile.
#
# WHY. Every sanitizer/debug lane (asan.yml, valgrind.yml, and eventually
# codeql.yml) inlined the same shape: resolve latest mainline nginx from
# nginx.org -> wget+untar -> AUTOCERT_TEST=1 ./configure --with-compat
# --with-debug --with-threads --with-http_ssl_module <profile cc/ld opts>
# --add-dynamic-module="$GITHUB_WORKSPACE" -> make -j"$(nproc)" [target]. The
# only thing that ever varied between callers was the cc-opt/ld-opt profile
# and the make target. Centralizing it here means a build-flag or configure
# fix lands once instead of N times across workflows.
#
# USAGE:
#   ci/tools/ci-build.sh <profile> [make-target]
#   AC_BUILD_PROFILE=<profile> ci/tools/ci-build.sh [make-target]
#
#   make-target "none" runs configure only and skips make entirely -- for a
#   scanner-setup lane (security-scanners.yml) that only needs a configured
#   nginx source tree (e.g. for clang-tidy headers), never a build.
#
# PROFILES:
#   asan      -fsanitize=address,undefined + UBSan, no recover, -O1 -g3
#   valgrind  -DNGX_DEBUG_PALLOC=1, -O0 -g3, unwind tables
#   debug     --with-debug plain, -O0 -g3 (no sanitizer)
#   release   -O2, no debug symbols beyond what --with-debug already adds
#   codeql    like debug, but intended to be paired with `make-target=modules`
#             so CodeQL only traces the module build, not the whole of nginx
#   coverage  gcov/gcda instrumented build (-g -O0 --coverage), consumed by
#             ci/tools/coverage.sh for a module-only line-coverage report
#
# ENV:
#   NGINX_VERSION   pre-set (non-empty) skips version resolution entirely.
#                    Always exported to $GITHUB_ENV when that var is set, so
#                    existing downstream steps that read env.NGINX_VERSION or
#                    $NGINX_VERSION keep working unmodified.
#   GITHUB_WORKSPACE used as --add-dynamic-module path when set; otherwise
#                    falls back to the directory this script's repo root is
#                    checked out in, so it also works outside Actions.
#   AC_BUILD_DIR     pre-extracted source directory.  This lets composite
#                    actions and guard jobs keep their verified cache layout.
#   AC_BUILD_AUTOCERT_TEST=0 omits the test-only directives for production
#                    rejection checks; defaults to 1 for CI builds.
#   AC_BUILD_WITH_HTTP_ACME_MODULE=1 adds Angie's native acme module.
#   AC_BUILD_EXTRA_CC_OPT appends lane-specific compiler warnings/options.
#
# OUTPUT LAYOUT (unchanged from the pre-existing inline blocks):
#   tarball:    $PWD/nginx-$NGINX_VERSION.tar.gz
#   build dir:  $GITHUB_WORKSPACE/nginx-$NGINX_VERSION  (or $PWD/... locally)
#   nginx bin:  <build dir>/objs/nginx
#
# BUG CLASS THIS SCRIPT MUST NEVER REINTRODUCE: `if ! cmd; then rc=$?; fi`
# captures the NEGATION's exit status, which is always 0/1 for the `if`, not
# cmd's real code. Any place this script needs a command's real status uses
# `rc=0; cmd || rc=$?` instead.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ci-build.sh <profile> [make-target]
       AC_BUILD_PROFILE=<profile> ci-build.sh [make-target]

Build mainline nginx + the autocert dynamic module for a CI profile.

Profiles:
  asan      ASan+UBSan instrumented build (asan.yml)
  valgrind  NGX_DEBUG_PALLOC debug build for memcheck (valgrind.yml)
  debug     plain --with-debug build, no sanitizer
  release   optimized build, no debug cc-opts
  codeql    debug-shaped build; pair with make-target "modules"
  coverage  gcov/gcda instrumented build (ci/tools/coverage.sh)

Env:
  NGINX_VERSION      pre-resolved version; skips nginx.org lookup when set
  AC_BUILD_PROFILE    alternate way to select the profile; when set, arg1
                       (if any) is taken as the make target instead
  GITHUB_WORKSPACE    module checkout root used for --add-dynamic-module
  GITHUB_ENV          when set, NGINX_VERSION is appended to it
  AC_BUILD_DIR        pre-extracted source directory (skips download/extract)
  AC_BUILD_AUTOCERT_TEST=0  omit test-only directives (default: 1)
  AC_BUILD_WITH_HTTP_ACME_MODULE=1  enable Angie's native acme module
  AC_BUILD_EXTRA_CC_OPT  extra compiler options for this lane

Examples:
  ci/tools/ci-build.sh asan
  ci/tools/ci-build.sh valgrind
  AC_BUILD_PROFILE=codeql ci/tools/ci-build.sh modules
  ci/tools/ci-build.sh debug none   # configure only, no make (scanner setup)
EOF
}

case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
esac

# Profile selection: if AC_BUILD_PROFILE is already set, arg1 (if any) is the
# make target, not the profile -- that's how a codeql-shaped caller does
# `AC_BUILD_PROFILE=codeql ci-build.sh modules`. Otherwise arg1 is the
# profile and arg2 is the make target.
if [ -n "${AC_BUILD_PROFILE:-}" ]; then
  profile="$AC_BUILD_PROFILE"
  make_target="${1:-}"
else
  profile="${1:-}"
  make_target="${2:-}"
fi

if [ -z "$profile" ]; then
  echo "::error::no profile given (arg1 or AC_BUILD_PROFILE)" >&2
  usage >&2
  exit 1
fi

cc_opt=""
ld_opt=""
case "$profile" in
  asan)
    san="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g3 -O1"
    cc_opt="$san"
    ld_opt="-fsanitize=address,undefined"
    ;;
  valgrind)
    cc_opt="-DNGX_DEBUG_PALLOC=1 -g3 -O0 -fno-omit-frame-pointer -funwind-tables"
    ;;
  debug | codeql)
    cc_opt="-g3 -O0 -fno-omit-frame-pointer -funwind-tables"
    ;;
  release)
    cc_opt="-O2"
    ;;
  coverage)
    cc_opt="-g -O0 --coverage"
    ld_opt="--coverage"
    ;;
  *)
    echo "::error::unknown build profile '$profile' (want: asan, valgrind, debug, release, codeql, coverage)" >&2
    exit 1
    ;;
esac

# ---- resolve nginx version -------------------------------------------------
# Pinned, not looked up live. When NGINX_VERSION is not already in the
# environment it comes from .github/versions.env (regenerated weekly by
# bump.yml), so every job in a run builds the same nginx and an upstream
# release can no longer turn a green PR red with no diff. NGINX_VERSION_SHA256
# rides along from the same file and is enforced on the tarball below.
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
versions_env="$repo_root/.github/versions.env"
if [ -z "${NGINX_VERSION:-}" ] || [ -z "${NGINX_VERSION_SHA256:-}" ]; then
  if [ ! -f "$versions_env" ]; then
    echo "::error::$versions_env not found and NGINX_VERSION/NGINX_VERSION_SHA256 not preset" >&2
    exit 1
  fi
  # Only adopt what the caller did not already pin, so an explicit
  # NGINX_VERSION (ci-deep's stable matrix cell) still wins.
  _pin_ver=$(sed -n 's/^NGINX_VERSION=//p' "$versions_env" | head -1)
  _pin_sha=$(sed -n 's/^NGINX_VERSION_SHA256=//p' "$versions_env" | head -1)
  # A caller that pinned only the version (ci-deep's "stable" matrix cell sets
  # NGINX_VERSION=$NGINX_STABLE) must NOT inherit the mainline digest -- that
  # would check the wrong tarball against the wrong hash. Take the file's
  # digest only when its version is the one being built; otherwise look the
  # matching *_SHA256 up by value, and leave it empty if there is no pin for
  # this version at all.
  if [ -z "${NGINX_VERSION:-}" ] || [ "${NGINX_VERSION}" = "$_pin_ver" ]; then
    : "${NGINX_VERSION:=$_pin_ver}"
    : "${NGINX_VERSION_SHA256:=$_pin_sha}"
  elif [ -z "${NGINX_VERSION_SHA256:-}" ]; then
    _stable_ver=$(sed -n 's/^NGINX_STABLE=//p' "$versions_env" | head -1)
    if [ "$NGINX_VERSION" = "$_stable_ver" ]; then
      NGINX_VERSION_SHA256=$(sed -n 's/^NGINX_STABLE_SHA256=//p' "$versions_env" | head -1)
    fi
  fi
fi
if [ -z "${NGINX_VERSION:-}" ]; then
  echo "::error::NGINX_VERSION empty after reading $versions_env" >&2
  exit 1
fi

if [ -n "${GITHUB_ENV:-}" ]; then
  echo "NGINX_VERSION=$NGINX_VERSION" >>"$GITHUB_ENV"
fi

workspace="${GITHUB_WORKSPACE:-$PWD}"
build_dir="${AC_BUILD_DIR:-nginx-${NGINX_VERSION}}"
autocert_test="${AC_BUILD_AUTOCERT_TEST:-1}"

case "$autocert_test" in
  0 | 1) ;;
  *)
    echo "::error::AC_BUILD_AUTOCERT_TEST must be 0 or 1" >&2
    exit 1
    ;;
esac

echo "== ci-build.sh =="
echo "profile:       $profile"
echo "nginx version: $NGINX_VERSION"
echo "make target:   ${make_target:-<default>}"

# ---- idempotent tarball fetch + extract ------------------------------------
# Callers that already extracted a digest-verified archive supply AC_BUILD_DIR;
# do not download a second copy or silently replace their chosen upstream.
if [ ! -d "$build_dir" ]; then
  tarball="nginx-${NGINX_VERSION}.tar.gz"
  test -f "$tarball" \
    || wget -q -O "$tarball" "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz"

  # Verify against the pin. Also covers the test -f path above: a stale or
  # tampered tarball left in the workspace by an earlier run is caught here
  # rather than compiled. Empty digest = no pin for this version (an explicit
  # NGINX_VERSION override); say so instead of silently skipping the check.
  if [ -n "${NGINX_VERSION_SHA256:-}" ]; then
    echo "${NGINX_VERSION_SHA256}  ${tarball}" | sha256sum -c -
  else
    echo "warning: no sha256 pin for nginx ${NGINX_VERSION}; tarball unverified" >&2
  fi
  tar -xzf "$tarball"
fi

(
  cd "$build_dir"

  configure_args=(
    --with-compat --with-debug --with-threads --with-http_ssl_module
    --with-http_v2_module
  )
  # nginx's configure ignores a bare CC=, so --with-cc is the only way to get
  # a warm ccache hit rate. Only pass it when ccache is actually on PATH:
  # ci-deep.yml, asan.yml, valgrind.yml, security-scanners.yml and codeql.yml
  # all call this script without .github/actions/setup and their apt-get
  # lists do not install ccache, so an unconditional --with-cc="ccache cc"
  # would make configure/make invoke a binary that does not exist.
  if command -v ccache >/dev/null 2>&1; then
    configure_args+=(--with-cc="ccache cc")
  fi
  if [ -n "${AC_BUILD_EXTRA_CC_OPT:-}" ]; then
    cc_opt="${cc_opt:+$cc_opt }${AC_BUILD_EXTRA_CC_OPT}"
  fi
  [ -n "$cc_opt" ] && configure_args+=(--with-cc-opt="$cc_opt")
  [ -n "$ld_opt" ] && configure_args+=(--with-ld-opt="$ld_opt")
  if [ "${AC_BUILD_WITH_HTTP_ACME_MODULE:-0}" = 1 ]; then
    configure_args+=(--with-http_acme_module)
  fi
  configure_args+=(--add-dynamic-module="$workspace")

  echo "configure: AUTOCERT_TEST=${autocert_test} ./configure ${configure_args[*]}"
  AUTOCERT_TEST="$autocert_test" ./configure "${configure_args[@]}"

  if [ "$make_target" = "none" ]; then
    echo "make target is 'none' -- configure only, skipping make"
  elif [ -n "$make_target" ]; then
    make -j"$(nproc)" "$make_target"
    # Only the modules target guarantees all module objects were built.
    if [ "$make_target" = "modules" ]; then
      python3 "$repo_root/ci/tests/build-deps.py" "$PWD"
    fi
  else
    make -j"$(nproc)"
    python3 "$repo_root/ci/tests/build-deps.py" "$PWD"
  fi
)

echo "build dir:     ${workspace}/${build_dir}"
echo "nginx binary:  ${workspace}/${build_dir}/objs/nginx"
