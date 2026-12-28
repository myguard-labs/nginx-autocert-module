#!/usr/bin/env bash
# ci/linter/lint-sh.sh -- shellcheck over every *.sh / *.bash in the tree.
#
# No -S floor, same as the Validation job's `shellcheck -x` in build-test.yml:
# info and style findings fail here too, so a gate that is green locally is
# green in CI. Sources are followed with -x. The actionlint hook's shellcheck
# runs inside `run:` blocks at -Swarning, a narrower check than this one.
#
# Usage: ci/linter/lint-sh.sh [files...]   Env: LINT_MODE=staged|all

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

# .githooks/* has no extension but is bash; an unchecked commit hook is the
# one script whose bug silently disables every other check here.
lint_collect '\.(sh|bash)$|^\.githooks/' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-sh: no shell files to check"; exit 0; }

echo "lint-sh: ${#FILES[@]} file(s)"
need shellcheck "apt-get install shellcheck"
shellcheck -x "${FILES[@]}"
say "clean"
