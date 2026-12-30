#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/clang-tidy.sh TREE [FILE...] -- clang-tidy over src/*.c, or over FILE,
# with the headers of a configured nginx tree (`ci-build.sh debug none`).
#
# Every finding of these checks fails. Four files at a time; also writes clang-tidy.log.
# Exit: 0 clean, 1 findings, 2 bad usage.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tree="${1:?usage: clang-tidy.sh NGINX_TREE [FILE...]}"
[ -f "$tree/objs/ngx_auto_config.h" ] || { echo "$tree is not configured" >&2; exit 2; }
shift
[ "$#" -gt 0 ] || set -- "$root"/src/*.c

flags=(-I"$root/src" -I/usr/include)
for dir in src/core src/event src/event/modules src/event/quic src/os/unix objs \
    src/http src/http/modules src/http/v2; do
    flags+=(-I"$tree/$dir")
done
checks='-*,cert-*,clang-analyzer-security.*,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling'

printf '%s\0' "$@" |
    xargs -0 -P 4 -I '{}' clang-tidy '{}' --checks="$checks" --warnings-as-errors='*' -- "${flags[@]}" \
        2>&1 | tee clang-tidy.log || { echo "::error::clang-tidy has findings" >&2; exit 1; }
echo "clang-tidy: $# files clean"
