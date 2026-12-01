#!/usr/bin/env bash
# Compare the tracked commit hook's lint selector with the PR workflow.
# Usage: bash ci/linter/test-hook-parity.sh
# Reads the current repository; writes nothing. Exits 1 on drift or missing
# selectors. Run directly for focused validation; selftest.sh also runs it.
# Extend alongside changes to the selector syntax in either owning file.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

hook=$(sed -n 's/^LINT_ONLY="\(.*\)"$/\1/p' .githooks/pre-commit)
ci=$(sed -n 's/^ *LINT_ONLY: *//p' .github/workflows/lint.yml)
if [ -z "$hook" ] || [ -z "$ci" ] ||
	[ "$(printf '%s\n' "$hook" | wc -l)" -ne 1 ] ||
	[ "$(printf '%s\n' "$ci" | wc -l)" -ne 1 ]; then
	echo "FAIL: expected one unconditional hook and CI lint selector" >&2
	exit 1
fi
if ! diff -u <(printf '%s\n' "$hook" | tr ' ' '\n' | sort) \
	<(printf '%s\n' "$ci" | tr ' ' '\n' | sort); then
	echo "FAIL: tracked hook lint selector differs from CI" >&2
	exit 1
fi
echo "PASS: tracked hook and CI lint selectors match"
