#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-inputs.sh -- a number typed into a manual run reaches the
# called workflow as a number. The rule lives in ci/linter/workflow_policy.py
# (subcommand `inputs`).
#
# Usage: ci/linter/lint-ci-inputs.sh [files...]   Env: LINT_MODE=staged|all

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_collect '^\.github/workflows/.*\.ya?ml$' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-inputs: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: it pairs callers with the members they call.
lint_workflow_policy inputs
