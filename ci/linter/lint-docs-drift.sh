#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-docs-drift.sh -- .github/CI.md and .github/workflows/ describe the
# same pipeline.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `docs`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=docs-drift selects it.
#
# Both drift directions are silent and neither fails anything else:
#   * a workflow added with no CI.md row is a gate nobody knows exists, so
#     nobody notices when a later refactor deletes it;
#   * a CI.md row for a workflow that no longer exists is a documented guarantee
#     the repo does not actually have.
# The README keeps only its path-qualified dead-link check: a README link to a
# workflow that is gone is a badge that 404s.
# docs/README.md (the technical README) must name every file in src/, docs/ci.md
# every workflow, and each relative link of every docs/*.md must resolve.
# This is a TEMPLATE repo: its CI.md is the specification nine sibling modules
# are rolled out against, so a stale claim there propagates.
#
# Structural facts only -- no exact job counts, no durations, no subtest tallies.
# Those are the brittle claims that make a drift check annoying enough to delete,
# and the ones a lane-timing comment already owns.
#
# Usage: ci/linter/lint-docs-drift.sh [files...]   Env: LINT_MODE=staged|all
# Extend: add a structural fact to check_docs(); resist adding a count.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

# Besides the checked files: what docs/ names (src/) or links to.
docs_re='^(\.github/workflows/.*\.ya?ml|\.github/CI\.md|README\.md'
docs_re+='|CONTRIBUTING\.md|ci/linter/README\.md|docs/.*|src/.*)$'
lint_collect "$docs_re" "$@" || exit 2
# lint_collect lists only files that still exist; a staged deletion counts too.
if [ "${#FILES[@]}" -eq 0 ] && [ "$#" -eq 0 ] && [ "${LINT_MODE:-all}" = staged ]; then
    deleted=$(git diff --cached --name-only --no-renames --diff-filter=D) \
        || die "git diff --cached failed"
    # Any of them: a page may link to any file.
    mapfile -t FILES < <(grep . <<< "$deleted")
fi
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-docs-drift: no workflow, source or documentation changes"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: the check compares two SETS, so a narrowed file list
# would let a workflow deletion pass whenever CI.md was the only file staged.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" docs
