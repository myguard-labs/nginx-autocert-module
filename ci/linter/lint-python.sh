#!/usr/bin/env bash
# ci/linter/lint-python.sh -- ruff lint + format check over every tracked *.py.
#
# There is one Python file in this repo, and it is not a peripheral one:
# ci/linter/workflow_policy.py implements the rule for FIVE of the eleven
# checkers (ports, secrets, docs, cadence, runners) -- lint-ci-ports.sh and its
# four siblings are `exec python3 .../workflow_policy.py <subcommand>` and
# nothing else. Every policy verdict this linter tree produces about the
# workflows comes out of that file, and until this checker existed, the linter
# tree linted everything except the code doing the linting.
#
# ruff, not flake8/pylint: install-linters.sh already provisions it via pipx.
#
# PINNED on purpose, in install-linters.sh (the only place the version is
# written): an unpinned ruff changes its findings under you and local green
# stops predicting remote green. A ruff of another version on PATH is refused.
#
# --select is EXPLICIT. ruff's default set is only E4, E7, E9 and F; the list
# below also gates the rest of E, plus W, B, SIM, I, UP, PLE, RET and RUF059.
#
#   E,W  pycodestyle       F   pyflakes (unused imports/names, real bugs)
#   B    bugbear           SIM flake8-simplify
#   I    import sorting    UP  pyupgrade
#   PLE  pylint errors     RET return statements
#   RUF059 unused unpacked variable
#
# Three passes, all gating:
#   ruff check     -- the rule set above. This tree passes it clean today, so a
#                     finding here is a real regression rather than a backlog
#                     of pre-existing noise to triage.
#   ruff format    -- --check --diff, so a reformat is reported as a diff
#                     rather than silently applied. A checker must never
#                     rewrite the tree it is inspecting; that is the fixer
#                     hooks' job in .pre-commit-config.yaml, not this one's.
#   dup_module_names  -- a module-level name assigned twice; ruff F811 does not
#                        see plain reassignment.
#
# Usage: ci/linter/lint-python.sh [files...]   Env: LINT_MODE=staged|all
# Extend: add rule families to the --select below. A [tool.ruff] table in a
# pyproject.toml at the repo root would also be honoured, but the selection is
# kept HERE on purpose -- a reader of this script can see which rules gate
# without opening a second file, and a config that silently narrows the set is
# the failure mode documented above.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_collect '\.py$' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-python: no Python files to check"; exit 0; }

echo "lint-python: ${#FILES[@]} file(s)"
rc=0

pin="$(sed -n 's/^ *"ruff:ruff==\([0-9][0-9.]*\)".*/\1/p' \
    "$(dirname "${BASH_SOURCE[0]}")/install-linters.sh")"
[ -n "$pin" ] || die "no ruff pin found in install-linters.sh"
need ruff "pipx install ruff==$pin  (see install-linters.sh)"
have_ver="$(ruff --version)" || die "ruff --version failed"
[ "$have_ver" = "ruff $pin" ] ||
    die "found $have_ver, need ruff $pin. Install it: pipx install --force ruff==$pin"

say "ruff check (E,W,F,B,SIM,I,UP,PLE,RET,RUF059)"
ruff check --no-cache --select E,W,F,B,SIM,I,UP,PLE,RET,RUF059 "${FILES[@]}" || rc=1

say "ruff format (--check)"
ruff format --no-cache --check --diff "${FILES[@]}" || rc=1

need python3 "apt-get install python3"
say "duplicate module-level assignments"
python3 "$(dirname "${BASH_SOURCE[0]}")/dup_module_names.py" "${FILES[@]}" || rc=1

exit "$rc"
