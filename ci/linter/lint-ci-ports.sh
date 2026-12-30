#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-ports.sh -- every runtime-bearing CI job owns a distinct
# test port band, actually binds the band it declared, and proves the band free
# BEFORE the first step that binds it.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `ports`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-ports selects it.
#
# The failure it prevents does not look like a port bug. Two jobs on one runner
# with the same port give an "Address already in use" in one of them and a missing
# response in the other, and a rerun usually hides it.
#
# Usage: ci/linter/lint-ci-ports.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the band width and the driver's default live in
# ci/tools/test_runtime.py and ci/tools/max-port.sh; this only checks the wiring.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

tmpfile="$(mktemp)" || exit 2
lint_files '^\.github/(workflows|actions)/.*\.ya?ml$|^ci/tools/.*\.sh$' "$@" > "$tmpfile" || { rm -f "$tmpfile"; exit 2; }
mapfile -t FILES < "$tmpfile"
rm -f "$tmpfile"
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-ports: no workflow, composite action or tool script to check"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: band UNIQUENESS is a property of the set of workflows,
# so the file list only decides whether this checker is relevant to the change.
lint_workflow_policy ports
