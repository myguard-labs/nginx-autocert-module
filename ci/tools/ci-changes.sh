#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/ci-changes.sh -- which pull request checks does this change need?
#
#   ci/tools/ci-changes.sh [BASE]    compare HEAD with BASE (default: HEAD^1,
#                                    the base side of GitHub's merge commit)
#
# Prints, and appends to $GITHUB_OUTPUT when that is set:
#   code=true|false     anything but documentation: build, tests, scanners
#   source=true|false   the module or how it is built and tested: ASan, fuzz replay
#
# Both lists name what may be SKIPPED, so a path nobody thought of runs the
# check. Any event but pull_request has no base and selects everything.
# Exit: 0 decided, 1 the diff cannot be computed (never answered with "false").
#
# Extend: add a pattern below and a case to ci/tests/tools/test-ci-changes.sh.
set -euo pipefail

DOCS='(\.md|^CHANGES|^LICENSE)$'
NOT_SOURCE='^(ci/linter/|ci/pqc/|ci/tests/(e2e|freebsd|tools)/|\.githooks/|\.pre-commit-config\.yaml$|\.yamllint$|\.gitignore$|\.gitattributes$|\.gitleaks\.toml$|\.coderabbit\.yaml$|\.github/actionlint\.yaml$|\.github/dependabot\.yml$)'
# Neither are these: they run elsewhere, or not on a pull request at all.
NOT_SOURCE="$NOT_SOURCE"'|^ci/tools/(bump-versions|open-bump-pr|notify-discord|coverage|clang-tidy|guard-suite|build-clang|check-module|soak|soak-selftest|helgrind-selftest)\.sh$|^ci/tools/dependabot_automerge\.py$|^\.github/workflows/(bump|build-test|ci-deep|codeql|dependabot-automerge|e2e|lint|magnolia-live|notify-scheduled-failure|pqc|security-scanners|valgrind|windows-build)\.yml$'

emit() {
    echo "code=$1"
    echo "source=$2"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then
        printf 'code=%s\nsource=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
    fi
}

if [ "$#" -eq 0 ] && [ "${GITHUB_EVENT_NAME:-pull_request}" != pull_request ]; then
    emit true true
    exit 0
fi

base="${1:-HEAD^1}"
# --no-renames: moving a source file to a .md name must still count as source.
if ! changed="$(git diff --name-only --no-renames --end-of-options "$base" HEAD --)"; then
    echo "ci-changes: cannot diff $base..HEAD, refusing to guess" >&2
    exit 1
fi

code_paths="$(grep -vE "$DOCS" <<<"$changed" | grep . || true)"
source_paths="$(grep -vE "$NOT_SOURCE" <<<"$code_paths" | grep . || true)"
# sed reads to the end. `head` would close the pipe and end a large change here.
printf 'changed:\n%s\n' "${changed:-  (nothing)}" | sed -n '1,200p'
emit "$([ -n "$code_paths" ] && echo true || echo false)" \
     "$([ -n "$source_paths" ] && echo true || echo false)"
