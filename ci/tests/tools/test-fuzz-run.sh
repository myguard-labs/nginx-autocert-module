#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh with stub targets: a crash in the corpus, while fuzzing or during
# the merge must be red, a target without a binary or a corpus must not be passed
# over, and 0 seconds must not start a fuzzing run.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
cp "$root/ci/fuzz/run.sh" "$work/"
cd "$work"
mkdir corpus corpus_b
touch fuzz_json.c fuzz_b.c corpus/01 corpus_b/01 fuzz.dict
fail() { echo "FAIL: $1" >&2; cat calls out >&2; exit 1; }

# The stub logs its arguments and crashes on an argument that matches $CRASH_ON.
# Like libFuzzer it exits 0 when only the merge finds the crash.
stub() {
    cat >"$1" <<'STUB'
#!/usr/bin/env bash
args="$(basename "$0") $*"
echo "$args" >>calls
[ -n "${CRASH_ON:-}" ] && grep -q -- "$CRASH_ON" <<<"$args" || exit 0
touch "crash-$(basename "$0")-1"
grep -q -- -merge=1 <<<"$args"
STUB
    chmod +x "$1"
}
want() {
    local rc=0
    : >calls
    ./run.sh "${@:3}" >out 2>&1 || rc=$?
    rm -f crash-*
    [ "$rc" -eq "$2" ] || fail "$1: exit $rc, want $2"
}

stub fuzz_json
want "a missing binary" 2
stub fuzz_b
want "clean replay" 0
[ "$(grep -c -- -runs=0 calls)" -eq 2 ] || fail "replay every target"
grep -q '^fuzz_json .* corpus$' calls || fail "wrong corpus for fuzz_json"
grep -q '^fuzz_b .* corpus_b$' calls || fail "wrong corpus for fuzz_b"
! grep -q max_total_time calls || fail "0 seconds must not fuzz"
CRASH_ON='fuzz_b .*-runs=0' want "crash in one corpus" 1
want "fuzzing" 0 5
[ "$(grep -c -- '-max_len=32768 .*-max_total_time=5 -dict=fuzz.dict ' calls)" -eq 2 ] ||
    fail "every target must fuzz with the dictionary and long inputs"
CRASH_ON='fuzz_json .*-max_total_time' want "crash while fuzzing" 1 5
CRASH_ON='fuzz_b .*-merge=1' want "crash during the merge" 1 5
want "bad duration" 2 '5;id'
rm corpus_b/01
want "an empty corpus" 2
echo "fuzz run: ok"
