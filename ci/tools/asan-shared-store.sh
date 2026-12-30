#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/asan-shared-store.sh TREE -- the reload cases of the shared store
# client, in a server built with ASan and UBSan (TREE, from `ci-build.sh asan`).
#
# The test removes the directory of a case that passed, so the reports go to one of
# their own, and any file there fails. A UBSan of GCC that ignores log_path writes
# to error.log, which shared-store-client.py reads before it removes it.
#
# Needs redis-server and python3-cryptography. Exit: 0 no report and all cases pass.
set -euo pipefail

tree="$(cd "${1:?usage: asan-shared-store.sh TREE}" && pwd)"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
reports="$(mktemp -d)"
trap 'rm -rf "${reports:?}"' EXIT

cases=(
    reload-with-master
    reload-single-process
    reload-single-process-observer-disabled
    reload-single-process-observer-reenabled
    reload-single-process-in-handshake
    reload-single-process-in-lookup
)
rc=0
ASAN_OPTIONS="detect_leaks=1:log_path=$reports/asan" \
UBSAN_OPTIONS="print_stacktrace=1:log_path=$reports/ubsan" \
SERVER_BIN="$tree/objs/nginx" NGX_BUILD_DIR="$tree" \
CASES="${cases[*]}" \
    bash "$root/ci/tests/e2e/shared-store-client.sh" || rc=$?

if [ -n "$(ls -A "$reports")" ]; then
    cat "$reports"/*
    echo "::error::sanitizer reports, see above" >&2
    exit 1
fi
exit "$rc"
