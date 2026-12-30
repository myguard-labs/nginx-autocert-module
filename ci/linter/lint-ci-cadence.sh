#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-cadence.sh -- a workflow that others call has no `push:` or
# `pull_request:` of its own.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `cadence`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-cadence selects it.
#
# The failure it prevents is invisible: the same tests run twice for one change, and
# both runs are green. `schedule:` is allowed, it does not repeat such a run.
#
# Usage: ci/linter/lint-ci-cadence.sh
# Always runs: arguments are ignored, because a staged deletion of a called
# workflow leaves no file to select. LINT_MODE=staged reads the index.
# Extend: the rule assumes that ci.yml and ci-deep.yml start everything else.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

need python3 "apt-get install python3"
# Whole-tree by nature: the question is which workflows others call.
lint_workflow_policy cadence
