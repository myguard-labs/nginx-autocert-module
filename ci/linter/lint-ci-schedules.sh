#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/linter/lint-ci-schedules.sh -- every scheduled workflow is watched by
# notify-scheduled-failure.yml or listed with a reason, and every watched name
# exists.
#
# The rule and the reasoning live in ci/linter/workflow_policy.py (subcommand
# `schedules`); this wrapper exists so run-all.sh picks the check up by glob and
# LINT_ONLY=ci-schedules selects it.
#
# The failure it prevents is silent: a scheduled run that loses its runner
# executes no reporting step, and a misspelled name under `workflow_run:` is
# ignored by GitHub.
#
# Usage: ci/linter/lint-ci-schedules.sh [files...]   Env: LINT_MODE=staged|all
# Extend: the unwatched list is SCHEDULE_UNWATCHED in workflow_policy.py.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_collect '^\.github/workflows/.*\.ya?ml$' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-ci-schedules: no workflow files to check"; exit 0; }

need python3 "apt-get install python3"
# Whole-tree by nature: it compares the set of scheduled workflows with the
# notifier's list, so the file list only decides whether the check is relevant.
exec python3 "$(git rev-parse --show-toplevel)/ci/linter/workflow_policy.py" schedules
