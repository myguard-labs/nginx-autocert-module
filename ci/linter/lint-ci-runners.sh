#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-runners.sh -- every job runs on a hosted runner or through the
# one approved selector, and pull_request_target is not used.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `runners`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-runners selects it, like every other checker here.
#
# The self-hosted runners are persistent and shared with package builds, and a job of
# a pull request runs scripts from it. The selector gives a pull request from a fork a
# hosted runner as long as it leaves the workflows alone; the rest is the approval
# setting of the repository, see .github/CI.md. A typo in the selector is found here
# too: actionlint checks a literal `runs-on` only.
#
# Usage: ci/linter/lint-ci-runners.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the approved selector is APPROVED_SELECTOR in workflow_policy.py.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_collect '^\.github/(workflows|actions)/.*\.ya?ml$' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-runners: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# The check is whole-tree by nature -- a runner policy is a property of the SET
# of workflows, not of one file -- so the file list above is only used to decide
# whether this checker is RELEVANT to the change, never to narrow what it reads.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" runners
