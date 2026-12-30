#!/usr/bin/env bash
# ci/linter/lib.sh -- shared helpers for the ci/linter/lint-*.sh scripts.
#
# Sourced, never executed. Provides:
#   repo_root            absolute path of the checkout
#   lint_files <regex>   emit the file list to lint, one per line, NUL-safe
#                        callers use `mapfile -t`. Honours LINT_MODE:
#                          staged (default in the git hook) -- staged files only
#                          all                              -- every tracked file
#                        and an explicit file list passed in "$@" by run-all.sh.
#   need <tool> <hint>   hard-fail with an install hint when a linter is absent
#   say / warn / die     consistent output
#
# Missing tools are a HARD FAILURE, never a silent skip: a gate that quietly
# disappears when its tool is uninstalled reports green while checking nothing.
# Run ci/linter/install-linters.sh to get them all.

set -euo pipefail

repo_root() { git rev-parse --show-toplevel; }

say()  { printf '  %s\n' "$*"; }
warn() { printf '  WARN: %s\n' "$*" >&2; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

need() {
    command -v "$1" >/dev/null 2>&1 && return 0
    die "$1 not found. Install it: $2   (or run ci/linter/install-linters.sh)"
}

# Paths never linted: byte-exact fuzz inputs, vendored trees, build output.
LINT_EXCLUDE_RE='^ci/fuzz/corpus/|^ci/fuzz/regressions/|^ci/vendor/|(^|/)objs/|(^|/)\.build/|(^|/)node_modules/|(^|/)\.venv/'

# lint_files <match-regex> [explicit files...]
lint_files() {
    local match_re="$1"; shift
    local list
    if [ "$#" -gt 0 ]; then
        list=$(printf '%s\n' "$@")
    elif [ "${LINT_MODE:-all}" = "staged" ]; then
        list=$(git diff --cached --name-only --diff-filter=ACMR) || die "git diff --cached failed"
    else
        list=$(git ls-files) || die "git ls-files failed"
    fi
    printf '%s\n' "$list" \
        | grep -Ev "$LINT_EXCLUDE_RE" \
        | grep -E "$match_re" \
        | while IFS= read -r f; do [ -f "$f" ] && printf '%s\n' "$f"; done \
        || true
}

# Collect only after the producer succeeds, so partial output is never accepted.
lint_collect() {
    local list
    list="$(lint_files "$@")" || return 2
    FILES=()
    if [ -n "$list" ]; then
        # FILES is consumed by the sourcing wrapper.
        # shellcheck disable=SC2034
        mapfile -t FILES <<< "$list"
    fi
}

# Run a workflow_policy.py check. In staged mode it reads a copy of the index,
# so a workflow removed only there is missing, as it is in the commit.
lint_workflow_policy() {
    local root tmp
    root=$(repo_root)
    if [ "${LINT_MODE:-all}" != staged ] || [ -n "${WORKFLOW_POLICY_ROOT:-}" ]; then
        exec python3 "$root/ci/linter/workflow_policy.py" "$1"
    fi
    tmp=$(mktemp -d) || die "mktemp failed"
    # shellcheck disable=SC2064  # tmp is local: expand it now
    trap "rm -rf -- '$tmp'" EXIT
    git -C "$root" ls-files -z -- .github ci/tools \
        | git -C "$root" checkout-index -z --stdin --prefix="$tmp/" \
        || die "cannot read the index"
    WORKFLOW_POLICY_ROOT="$tmp" python3 "$root/ci/linter/workflow_policy.py" "$1"
}
