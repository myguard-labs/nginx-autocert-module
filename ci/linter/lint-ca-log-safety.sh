#!/usr/bin/env bash
# ci/linter/lint-ca-log-safety.sh -- direct CA-controlled member logging safety.
#
# Uses the C-aware lexical guard in ca_log_safety.py. Actual ngx_log_debug*
# calls remain exempt; other ngx_log_* calls must wrap retained raw CA fields.
# The helper documents field provenance, validated exclusions and scope limits.
# Exit 0: inspected/clean (or no selected C files); 1: unsafe log; 2: cannot inspect.
# Usage: ci/linter/lint-ca-log-safety.sh [files...]  Env: LINT_MODE=staged|all

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

FILES_LIST="$(lint_files '^src/.*\.[ch]$' "$@")" || exit 2
[ -n "$FILES_LIST" ] || {
	echo "lint-ca-log-safety: no C files to check"
	exit 0
}
mapfile -t FILES <<<"$FILES_LIST"

echo "lint-ca-log-safety: ${#FILES[@]} file(s)"
need python3 "apt-get install python3"
exec python3 "$(dirname "${BASH_SOURCE[0]}")/ca_log_safety.py" "${FILES[@]}"
