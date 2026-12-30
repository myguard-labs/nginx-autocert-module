#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/fuzz/run.sh -- replay what is known, then look for something new.
#
#   ci/fuzz/run.sh [SECONDS]    0 (default) replays only; more also fuzzes every
#                               target that long, all of them at the same time
#
# Replay runs the committed corpus once, so a reintroduced crash fails in seconds:
# the input of a fixed crash is in the corpus as regress_*. A target is a fuzz_*.c
# with a binary beside it (build.sh), its corpus is corpus_* (fuzz_json: corpus).
# A new crash is left here as crash-<target>-*. New units go to work/<target>/ and,
# minimized together with the corpus, to corpus-min/<target>/.
#
# Exit: 0 clean, 1 a target crashed, 2 nothing to run or bad usage.
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")" || exit 2
secs="${1:-0}"
[[ "$secs" =~ ^[0-9]{1,5}$ ]] || { echo "usage: run.sh [SECONDS, at most 99999]" >&2; exit 2; }

corpus_of() {
    if [ "$1" = fuzz_json ]; then echo corpus; else echo "corpus_${1#fuzz_}"; fi
}

shopt -s nullglob
targets=()
for src in fuzz_*.c; do
    t="${src%.c}"
    [ -x "$t" ] || { echo "$t is not built, run ci/fuzz/build.sh" >&2; exit 2; }
    [ -n "$(ls "$(corpus_of "$t")" 2>/dev/null)" ] || { echo "$t has no corpus" >&2; exit 2; }
    targets+=("$t")
done
[ "${#targets[@]}" -gt 0 ] || { echo "no fuzz targets in $PWD" >&2; exit 2; }

logs="$(mktemp -d)" || exit 2
trap 'rm -rf "${logs:?}"' EXIT

# The allocation limits in the shims fire only on a long input, and 4096 bytes, the
# default, is too short for that.
fuzz() { # fuzz TARGET ARGUMENT...
    "./$1" -max_len=32768 -artifact_prefix="crash-$1-" "${@:2}"
}

replay() { fuzz "$1" -runs=0 "$(corpus_of "$1")"; }

discover() {
    mkdir -p "work/$1" "corpus-min/$1"
    touch "$logs/$1.start"
    fuzz "$1" -max_total_time="$secs" -dict=fuzz.dict -print_final_stats=1 \
        "work/$1" "$(corpus_of "$1")" || return 1
    fuzz "$1" -merge=1 "corpus-min/$1" "$(corpus_of "$1")" "work/$1" || return 1
    # A merge passes over an input that crashes, saves it and exits 0.
    [ -z "$(find . -maxdepth 1 -name "crash-$1-*" -newer "$logs/$1.start")" ]
}

# all <replay|discover> <text>: every target at the same time; 1 if one failed.
all() {
    local i t pids=() rc=0
    for t in "${targets[@]}"; do
        "$1" "$t" >"$logs/$t" 2>&1 &
        pids+=("$!")
    done
    for i in "${!targets[@]}"; do
        t="${targets[$i]}"
        if wait "${pids[$i]}"; then
            echo "ok   $t: $2"
            grep -E '^stat::|^Done|^INFO: seed corpus' "$logs/$t" | sed 's/^/     /'
        else
            echo "FAIL $t: $2"
            tail -n 200 "$logs/$t" | sed 's/^/     | /'
            rc=1
        fi
    done
    return "$rc"
}

# All replays first: a known crash is reported now, not after an hour of fuzzing.
all replay "corpus" || exit 1
[ "$secs" -eq 0 ] || all discover "${secs}s of fuzzing" || exit 1
