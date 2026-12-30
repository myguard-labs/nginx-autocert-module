#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tests/tools/run.sh -- run every regression test for the CI tooling itself:
# the pin bumpers, the download verifier, the analyzer driver, the linter fetch.
#
#   ci/tests/tools/run.sh             run test-*.sh and test_*.py beside this file
#   ci/tests/tools/run.sh NAME...     run only these (file names, no path)
#
# No network, no root, no nginx tree: tools that would reach out are stubbed or
# pointed at a loopback fixture. Needs bash, python3, git, perl, curl, gpg,
# openssl, and gcc with its ASan and UBSan runtime.
#
# The tests share nothing, so they run at the same time and each transcript is
# printed whole. Exit: 0 all passed, 1 one or more failed, 2 nothing to run.
#
# Extend: drop a test-<name>.sh or test_<name>.py here; it is picked up by name.
set -uo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here/../../.." || exit 2

shopt -s nullglob
tests=("$here"/test-*.sh "$here"/test_*.py)
if [ "$#" -gt 0 ]; then
    tests=()
    for name in "$@"; do
        [ -f "$here/$name" ] || { echo "no such test: $name" >&2; exit 2; }
        tests+=("$here/$name")
    done
fi
[ "${#tests[@]}" -gt 0 ] || { echo "no tests found in $here" >&2; exit 2; }

out="$(mktemp -d)" || { echo "cannot create a scratch directory" >&2; exit 2; }
trap 'rm -rf "${out:?}"' EXIT

pids=()
for t in "${tests[@]}"; do
    case "$t" in
        *.py) python3 "$t" >"$out/$(basename "$t")" 2>&1 & ;;
        *)    bash "$t"    >"$out/$(basename "$t")" 2>&1 & ;;
    esac
    pids+=("$!")
done

rc=0
for i in "${!tests[@]}"; do
    name="$(basename "${tests[$i]}")"
    if wait "${pids[$i]}"; then
        echo "ok   $name"
    else
        echo "FAIL $name" >&2
        sed 's/^/       | /' "$out/$name" >&2
        rc=1
    fi
done
exit "$rc"
