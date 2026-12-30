#!/usr/bin/env bash
#
# The Redis client of the shared certificate stores (src/ngx_autocert_kv.c), on
# the event loop of a real nginx, against redis-server and small fake servers.
# The cases and what each one checks are in shared-store-client.py.
#
# Needs a build with AUTOCERT_TEST=1, for the directive autocert_test_kv.
#
# Env:
#   SERVER_BIN     path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR  its build dir (default: two levels above SERVER_BIN)
#   CASES          only these cases, separated by spaces (default: all)
#                 observer lifecycle: single-process-observer-enabled,
#                 reload-single-process-observer-* (disabled and re-enabled)
#   JOBS           cases at the same time (default: 8; most of them only wait)

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$HERE/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
MODULE_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$MODULE_SO" ] || { echo "missing $MODULE_SO"; exit 1; }
grep -q autocert_test_kv "$MODULE_SO" \
    || { echo "::error::$MODULE_SO is not a build with AUTOCERT_TEST=1"; exit 1; }

# A missing tool is a failure: a skip would look like a pass.
for tool in redis-server openssl python3; do
    command -v "$tool" >/dev/null \
        || { echo "::error::$tool is not installed"; exit 1; }
done

PREFIX="${PREFIX:-/tmp/ac-shared-store-client}"
ac_prefix_require "$PREFIX"
ac_rm_rf "$PREFIX"
mkdir -p "$PREFIX"

read -r -a cases <<<"${CASES:-}"
export SERVER_BIN MODULE_SO
# run-all.sh exports the shifted base; the cases count up from it.
export PORT_BASE="${AC_PORT_16000:-$((16000 + ${AC_PORT_OFFSET:-0}))}"
# detect_odr_violation=0: nginx generates ngx_modules into both the binary and
# the module .so, so ASan would stop every start of such a build.
export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1}:detect_odr_violation=0"
rc=0
PYTHONDONTWRITEBYTECODE=1 python3 "$HERE/shared-store-client.py" "$PREFIX" \
    ${cases[@]+"${cases[@]}"} || rc=$?

if [ "$rc" -ne 0 ]; then
    # The directory of a case is still there when the case failed.
    for log in "$PREFIX"/*/error.log; do
        [ -f "$log" ] || continue
        echo "---- $log"
        sed '/\[debug\]/d' "$log" | tail -n 40
        # A start that fails, or a sanitizer report, is only on stderr.
        tail -n 40 "${log%error.log}out.log" 2>/dev/null || :
        redis_log="${log%error.log}redis/redis.log"
        if [ -f "$redis_log" ]; then
            grep -F 'Error accepting a client connection' "$redis_log" | tail -n 10 || :
        fi
    done
    exit "$rc"
fi

ac_rm_rf "$PREFIX"
echo "PASS: shared-store-client"
