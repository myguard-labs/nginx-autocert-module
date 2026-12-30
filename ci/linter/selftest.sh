#!/usr/bin/env bash
# ci/linter/selftest.sh -- negative controls for the lint gate itself.
#
# The gate is the thing that decides whether everything else is allowed to
# land, so "the gate ran and said clean" has to be distinguishable from "the
# gate ran nothing and said clean". That distinction is not observable from a
# green lint job: a selector typo used to make run-all.sh print
# "== all linters clean ==" and exit 0 having executed zero checkers.
#
# Every case here asserts the FAILING direction -- a check that only ever
# asserts the passing direction cannot detect its own disarming.
#
# Usage:  ci/linter/selftest.sh
# Exit:   0 all controls held, 1 one or more did not.
#
# Runs in about a second: no case invokes a real checker (LINT_ONLY values are
# either bogus or rejected before dispatch), so no linter needs to be installed.
#
# Extend: add a case() line. Keep each case asserting a specific exit status,
# and prefer a case where the OLD, broken behaviour would have passed.

set -uo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT" || exit 2

if [ "${1:-}" = "--ca-log-safety" ]; then
	exec python3 ci/tests/unit/test_ca_log_safety.py
fi

if [ "${1:-}" = "--hook-parity" ]; then
	exec bash ci/linter/test-hook-parity.sh
fi


rc=0

# case <expected-exit> <description> -- command...
case_() {
    local want="$1" desc="$2"; shift 2
    local out got
    out="$("$@" 2>&1)"; got=$?
    if [ "$got" -eq "$want" ]; then
        echo "ok   $desc (exit $got)"
    else
        echo "FAIL $desc: expected exit $want, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

# Exercise the real shell wrapper with a Git producer that can fail after output.
discoveryroot="$(mktemp -d)" || exit 2
mkdir -p "$discoveryroot/bin" "$discoveryroot/repo/ci/linter"
cp ci/linter/lib.sh "$discoveryroot/repo/ci/linter/lib.sh"
env -u GIT_INDEX_FILE -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR git -C "$discoveryroot/repo" init -q
printf '#!/bin/sh\n' > "$discoveryroot/repo/space name.sh"
env -u GIT_INDEX_FILE -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR git -C "$discoveryroot/repo" add 'space name.sh'
realgit="$(command -v git)"
cat > "$discoveryroot/bin/git" <<'EOF'
#!/usr/bin/env bash
if [[ ${1:-} == ls-files || ${1:-} == diff ]] && [[ ${DISCOVERY_FAIL:-} != '' ]]; then
    [[ $DISCOVERY_FAIL != partial ]] || printf '%s\n' 'space name.sh'
    exit 1
fi
exec "$REAL_GIT" "$@"
EOF
cat > "$discoveryroot/bin/shellcheck" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" > "$DISCOVERY_ARGS"
EOF
chmod +x "$discoveryroot/bin/git" "$discoveryroot/bin/shellcheck"
discovery_case() {
    local want="$1" desc="$2" mode="$3" fail="$4"; shift 4
    rm -f "$discoveryroot/args"
    # SC2016: the bash -c script stays single-quoted so $1 and $@ expand in the child shell.
    # shellcheck disable=SC2016
    case_ "$want" "$desc" env -u GIT_INDEX_FILE -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR PATH="$discoveryroot/bin:$PATH" REAL_GIT="$realgit" \
        DISCOVERY_ARGS="$discoveryroot/args" DISCOVERY_FAIL="$fail" LINT_MODE="$mode" \
        bash -c 'cd "$1" && shift && bash "$@"' _ "$discoveryroot/repo" "$ROOT/ci/linter/lint-sh.sh" "$@"
    if [[ $want == 2 || $desc == *empty* ]]; then
        [[ ! -e "$discoveryroot/args" ]] || { echo "FAIL $desc: checker ran" >&2; rc=1; }
    else
        grep -Fxq 'space name.sh' "$discoveryroot/args" || { echo "FAIL $desc: selected path missing" >&2; rc=1; }
    fi
}
discovery_case 2 'discovery zero error' all zero
discovery_case 2 'discovery partial error' all partial
discovery_case 2 'staged discovery partial error' staged partial
discovery_case 0 'discovery ordinary' all ''
discovery_case 0 'discovery staged' staged ''
discovery_case 0 'discovery explicit' all '' 'space name.sh'
discovery_case 0 'discovery empty' all '' absent.txt
rm -rf "$discoveryroot"

# lint-sh.sh has no severity floor: a style-only finding (SC2006, backticks) must fail it,
# and a clean file must pass it.
shroot="$(mktemp -d)" || exit 2
mkdir -p "$shroot/ci/linter"
cp ci/linter/lib.sh "$shroot/ci/linter/lib.sh"
env -u GIT_INDEX_FILE -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR git -C "$shroot" init -q
# shellcheck disable=SC2016  # single quotes keep $1, $2 and the backticks literal
printf '#!/bin/sh\nx=`date`\necho "$x"\n' > "$shroot/style.sh"
printf '#!/bin/sh\n{ echo a; echo b; } >> out\n' > "$shroot/clean.sh"
# shellcheck disable=SC2016  # single quotes keep $1, $2 and the backticks literal
case_ 1 'lint-sh: style-only SC2006 fails (no severity floor)' \
    bash -c 'cd "$1" && bash "$2" style.sh' _ "$shroot" "$ROOT/ci/linter/lint-sh.sh"
# shellcheck disable=SC2016  # single quotes keep $1, $2 and the backticks literal
case_ 0 'lint-sh: clean file passes' \
    bash -c 'cd "$1" && bash "$2" clean.sh' _ "$shroot" "$ROOT/ci/linter/lint-sh.sh"
rm -rf "$shroot"

case_ 0 "tracked hook and CI use the same selector" \
    bash ci/linter/test-hook-parity.sh

# The regression itself: an unmatched selector must be "could not run" (2),
# not "clean" (0).
case_ 2 "unknown LINT_ONLY exits 2" \
    env LINT_ONLY=nosuchchecker ci/linter/run-all.sh

# ...including when only SOME of the listed names are bogus in a way that
# leaves nothing selected.
case_ 2 "LINT_ONLY of only-bogus names exits 2" \
    env LINT_ONLY="c-lang shellscript" ci/linter/run-all.sh

# The error names the offending value and the known checkers, or nobody can
# act on it.
# Captured first, not piped into grep: `set -o pipefail` would otherwise hand
# the pipeline run-all.sh's exit 2 and the assertion would read as failed no
# matter what the message said.
msg="$(env LINT_ONLY=nosuchchecker ci/linter/run-all.sh 2>&1)"
if printf '%s\n' "$msg" | grep -q 'matched no checker; known: .*sh'; then
    echo "ok   unmatched-selector message names value and known checkers"
else
    echo "FAIL unmatched-selector message is not actionable" >&2
    rc=1
fi

# Positive control: the selector still selects. --list is used rather than a
# real run so this stays independent of which linters are installed.
case_ 0 "--list works" ci/linter/run-all.sh --list

# ----------------------------------------------------------------------------
# workflow_policy.py -- the red path of each policy check.
#
# Every fixture below encodes a bypass that VALID YAML used to walk straight
# through while the checks parsed workflows by regex. Each was verified in both
# directions when it was written: red on the current parser, green on the
# regex one. They are committed rather than planted in .github/workflows/ at
# runtime so no cleanup failure can leave a probe workflow in the live tree.
#
# Extend: add a fixture directory with its own .github/workflows/ and a README
# stating which bypass it encodes, then a policy_ line here.

policy_() {  # policy_ <expected-exit> <fixture> <subcommand>
    local want="$1" fixture="$2" cmd="$3"
    case_ "$want" "policy $cmd: $fixture" \
        env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd"
}

# policy_msg_ <fixture> <subcommand> <grep-ere> -- red, and red for the STATED
# reason.
#
# Exit status alone cannot tell a finding from a crash: an uncaught
# AttributeError also exits 1, so a fixture asserting only `1` stays green when
# the branch it covers is replaced by a traceback. That is not hypothetical --
# deleting the `isinstance(spec, dict)` guard in check_secrets() made
# secrets-untyped die on `None.get()` and every exit-1 control still passed.
# Use this wherever the guard under test is what stops a crash.
#
# Captured first, not piped: pipefail would hand the pipeline the checker's
# exit 1 and the assertion would read as failed whatever the message said.
policy_msg_() {
    local fixture="$1" cmd="$2" want_re="$3" out got
    out="$(env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd" 2>&1)"; got=$?
    if [ "$got" -eq 1 ] && printf '%s\n' "$out" | grep -qE "$want_re"; then
        echo "ok   policy $cmd: $fixture (finding, not a crash)"
    else
        echo "FAIL policy $cmd: $fixture: expected exit 1 matching /$want_re/, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

# policy_absent_ <fixture> <subcommand> <grep-ere> -- the pattern must NOT
# appear in the checker's output, whatever the exit code. Exit status alone
# cannot tell "no claimant" from "a claimant nobody collided with": if the
# name test ever degrades to a prefix match, a phantom band gets registered
# with a single, uncontested claimant, so exit and the primary message stay
# exactly as expected while a value that was supposed to be untouched shows
# up anyway. Assert its absence directly.
policy_absent_() {
    local fixture="$1" cmd="$2" absent_re="$3" out
    out="$(env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd" 2>&1)"
    if printf '%s\n' "$out" | grep -qE "$absent_re"; then
        echo "FAIL policy $cmd: $fixture: pattern /$absent_re/ unexpectedly present" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    else
        echo "ok   policy $cmd: $fixture (pattern absent: /$absent_re/)"
    fi
}

# policy_count_ <fixture> <subcommand> <grep-ere> <n> -- the pattern must match
# EXACTLY <n> output lines.
#
# Presence and absence both go blind to duplication: one real collision
# re-reported once per job matches a `policy_msg_` regex just as well as a
# single correct report, so the only assertion that separates the fixed state
# from the broken one is the count.
#
# `grep -c` prints a count on both matching paths, including no-match (`0`,
# exit 1), so neither of those needs defending against. Exit >= 2 is the case
# that does: a malformed ERE authored at a call site makes grep print a
# diagnostic and NOTHING on stdout, leaving `n` empty. Comparing an empty `n`
# would still fail the assertion, but with a blank count and the linter's
# output dumped, pointing the reader at the linter rather than at the typo in
# the pattern. Hence the explicit status check below. Assignment is kept off
# the `local` line because `local` would return its own status and mask the
# substitution's.
policy_count_() {
    local fixture="$1" cmd="$2" want_re="$3" want_n="$4" out n grep_rc
    out="$(env "WORKFLOW_POLICY_ROOT=ci/linter/fixtures/policy/$fixture" \
        python3 ci/linter/workflow_policy.py "$cmd" 2>&1)"
    n="$(printf '%s\n' "$out" | grep -cE "$want_re")"
    grep_rc=$?
    if [ "$grep_rc" -ge 2 ]; then
        echo "FAIL policy $cmd: $fixture: grep failed (rc=$grep_rc) on /$want_re/ -- bad pattern?" >&2
        rc=1
        return
    fi
    if [ "$n" = "$want_n" ]; then
        echo "ok   policy $cmd: $fixture (/$want_re/ x$n)"
    else
        echo "FAIL policy $cmd: $fixture: expected $want_n line(s) matching /$want_re/, got $n" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

# THE control that makes the rest mean anything: a fixture tree that is simply
# a valid workflow must be GREEN on all three. Without it, a red on any bypass
# fixture could be the fixture shape rather than the bypass.
policy_ 0 clean runners
policy_ 0 clean ports
policy_ 0 clean docs
# Deliberately NO `policy_ 0 clean cadence`: the clean fixture has no
# workflow_call member, so that line would assert green over an empty set --
# vacuous, and indistinguishable from the check being broken. The green control
# for cadence is member-with-push-ok below, which has a member to clear.

# A `.yaml` workflow was invisible to every check: unchecked runner, unchecked
# ports, undocumented gate.
policy_ 1 bypass-yaml-extension runners
policy_msg_ bypass-yaml-extension docs 'probe\.yaml exists under \.github/workflows/ but is not mentioned in \.github/CI\.md'

# An input expanded inside a composite action's run: is shell source.
# Step 1 is a `uses:` step and step 2 reads the value from env: neither counts.
for step in 3 4 5; do
    policy_msg_ action-inputs-in-run runners "x/action\.yml: step $step expands inputs inside run:"
done
policy_count_ action-inputs-in-run runners 'expands inputs inside run:' 3
# Forms that semgrep cannot parse in a fixture: 1 = expands inputs, 0 = does not.
while IFS='|' read -r want expr; do
    got=$(PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=ci/linter python3 -c \
        'import sys, workflow_policy as p; print(int(p._expands_inputs(sys.argv[1])))' "$expr")
    if [[ "$got" == "$want" ]]; then
        echo "ok   inputs matcher: $expr -> $want"
    else
        echo "FAIL inputs matcher: $expr: expected $want, got $got" >&2; rc=1
    fi
done <<'EXPRS'
1|${{ format('{0}}}/objs', inputs.dir) }}
1|${{ github.event['inputs'].dir }}
1|${{ github['event'].inputs['dir'] }}
0|${{ 'inputs' }}
0|${{ 'it''s inputs' }}
0|${{ env['inputs'] }}
EXPRS

# docs reads .github/CI.md, not README.md: a workflow named only in the README
# is still undocumented, a CI.md row for a missing workflow is a stale claim,
# and a README path to a missing workflow is still a dead link.
policy_msg_ docs-readme-only-mention docs 'extra\.yml exists under \.github/workflows/ but is not mentioned in \.github/CI\.md'
policy_msg_ docs-ci-dead-row docs '\.github/CI\.md references \.github/workflows/nosuch\.yml'
policy_msg_ docs-readme-dead-link docs 'README\.md references \.github/workflows/nosuch\.yml'
policy_msg_ docs-ci-dead-table-row docs '\.github/CI\.md references \.github/workflows/nosuch\.yml'
policy_msg_ docs-ci-dead-table-row docs '\.github/CI\.md references \.github/workflows/nospace\.yml'
policy_msg_ docs-readme-dead-badge docs 'README\.md references \.github/workflows/nosuch\.yml'

# docs/README.md names every source file, docs/ci.md every workflow, and the
# links of docs/*.md resolve. Each case is one change to a copy of the clean
# fixture.
techroot="$(mktemp -d)" || exit 2
tech_abort() { rm -rf "$techroot"; exit 2; }
tech_() {  # tech_ <expected-exit> <grep-ere> <what> <command run in the copy>
    local want="$1" want_re="$2" what="$3" out got=0
    rm -rf "$techroot/tree"
    cp -r ci/linter/fixtures/policy/clean "$techroot/tree" || tech_abort
    mkdir "$techroot/tree/src"
    (cd "$techroot/tree" && eval "$4") || tech_abort
    out="$(WORKFLOW_POLICY_ROOT="$techroot/tree" \
        python3 ci/linter/workflow_policy.py docs 2>&1)" || got=$?
    if [ "$got" = "$want" ] && printf '%s\n' "$out" | grep -qE "$want_re"; then
        echo "ok   technical readme: $what (exit $got)"
    else
        echo "FAIL technical readme: $what: expected exit $want matching /$want_re/, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}
tech_ 0 'all documented' "query string on a local link passes" \
    'printf "[q](ci.md?plain=1) [r](ci.md?plain=1#x)\n" >> docs/README.md'
tech_ 0 'all documented' "angle-bracket link with a space passes" \
    ': > "docs/a b.txt"; printf "[s](<a b.txt>)\n[t]: <a b.txt>\n" >> docs/README.md'
tech_ 0 'all documented' "reference link with parentheses passes" \
    ': > "docs/n(2).txt"; printf "[p]: n(2).txt\n[i](n(2).txt)\n" >> docs/README.md'
tech_ 0 'all documented' "directory named like a part is skipped" \
    'mkdir docs/old.md'
# The backticks are literal Markdown.
# shellcheck disable=SC2016
tech_ 0 'all documented' "anchor, URL and code links pass" \
    'printf "[a](#x) [b](https://e.invalid/n) [c](../README.md#x) \`[d](no.md)\`\n" >> docs/README.md'
tech_ 1 'ci\.yml is not mentioned in docs/ci\.md' "workflow name removed" \
    'sed -i "s/ci\.yml/x/g" docs/ci.md'
tech_ 1 'new\.c is not mentioned in docs/README\.md' "source file not named" \
    ': > src/new.c'
tech_ 1 'links to no\.md, which does not exist' "dead link" \
    'printf "[d](no.md)\n" >> docs/README.md'
tech_ 1 'links to gone\.md, which does not exist' "dead reference link" \
    'printf "[d]: gone.md\n" >> docs/README.md'
tech_ 1 'links to no file\.md, which does not exist' "dead angle-bracket link" \
    'printf "[d](<no file.md>)\n" >> docs/README.md'
tech_ 1 'links to ci\.md\(a\(b\)\)' "nested parentheses are not cut to a prefix" \
    'printf "[d](ci.md(a(b)))\n" >> docs/README.md'
tech_ 1 'docs/ci\.md links to no\.md, which does not exist' "dead link in a part" \
    'printf "[d](no.md)\n" >> docs/ci.md'
# shellcheck disable=SC2016
tech_ 0 'all documented' "wrapped and double-backtick code spans pass" \
    'printf "see \`a\nb\` and \`[x](no.md)\`, or \`\`[y](no.md)\`\`\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 0 'all documented' "indented and long fences pass" \
    'printf "\n  \`\`\`\n  [x](no.md)\n  \`\`\`\n\n\`\`\`\`\n\`\`\`\n[y](no.md)\n\`\`\`\`\n" >> docs/README.md'
tech_ 0 'all documented' "footnote and commented link pass" \
    'printf "\n[^1]: nothing here\n<!-- [x](no.md) -->\n" >> docs/README.md'
tech_ 0 'all documented' "encoded and root-relative links pass" \
    ': > "docs/p q.txt"; printf "[x](p%%20q.txt) [r](/README.md)\n" >> docs/README.md'
tech_ 1 'links to /etc/hostname, which does not exist' "link to a host path" \
    'printf "[x](/etc/hostname)\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 1 'links to gone\.md, which does not exist' "dead reference link with a code label" \
    'printf "\n[\`x\`]: gone.md\n" >> docs/README.md'
tech_ 1 'ci\.yml is not mentioned' "longer dotted names do not count" \
    'sed -i "s/ci\.yml/pre.ci.yml ci.yml.in/g" docs/ci.md'
tech_ 1 'ci\.yml is not mentioned' "a name in a comment does not count" \
    'sed -i "s/ci\.yml/<!-- ci.yml -->/g" docs/ci.md'
tech_ 1 'sub/deep\.c is not mentioned in docs/README\.md' "source file in a subdirectory" \
    'mkdir src/sub && : > src/sub/deep.c'
# shellcheck disable=SC2016
tech_ 0 'all documented' "fence after a list marker passes" \
    'printf "\n- \`\`\`\n  [x](no.md)\n  \`\`\`\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 1 'links to no\.md' "a list-marker fence does not swallow prose" \
    'printf "\n- \`\`\`\n  a\n  \`\`\`\n\n[x](no.md)\n\n\`\`\`\nb\n\`\`\`\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 1 'links to no\.md' "a line with text does not close a fence" \
    'printf "\n\`\`\`\n\`\`\`sh\n\`\`\`\n\n[x](no.md)\n\n\`\`\`\n\`\`\`\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 1 'links to no\.md' "a backtick in a comment opens no code span" \
    'printf "\n<!-- a \` -->\n[x](no.md) \`y\`\n" >> docs/README.md'
tech_ 1 'links to gone\.md' "reference target on the next line" \
    'printf "\n[x]:\n  gone.md\n" >> docs/README.md'
tech_ 1 'links to ci\.md>' "an unparsed target is not cut at a bracket" \
    'printf "[x](ci.md>)\n" >> docs/README.md'
# shellcheck disable=SC2016
tech_ 1 'which does not exist' "link that leaves the repository" \
    'printf "[x](%s/etc/hostname)\n" "$(printf "../%.0s" {1..20})" >> docs/README.md'
tech_ 1 'docs/README\.md is missing' "file removed" 'rm docs/README.md'
tech_ 1 'docs/ci\.md is missing' "ci.md removed" 'rm docs/ci.md'
rm -rf "$techroot"

# A commit that only deletes CI.md or a workflow must still run the check.
docsroot="$(mktemp -d)" || exit 2
docs_git_() {
    env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE git -C "$docsroot" \
        -c user.name=selftest -c user.email=selftest@example.invalid \
        -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}
docs_staged_() {
    local want="$1" what="$2" out got=0
    out="$(cd "$docsroot" && env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE \
        LINT_MODE=staged bash ci/linter/lint-docs-drift.sh 2>&1)" || got=$?
    if [ "$got" = "$want" ]; then
        echo "ok   docs-drift staged: $what (exit $got)"
    else
        echo "FAIL docs-drift staged: $what: expected exit $want, got $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}
mkdir -p "$docsroot/ci/linter" "$docsroot/.github/workflows"
cp ci/linter/lib.sh ci/linter/lint-docs-drift.sh ci/linter/workflow_policy.py "$docsroot/ci/linter/"
cp ci/linter/fixtures/policy/clean/README.md "$docsroot/"
cp ci/linter/fixtures/policy/clean/.github/CI.md "$docsroot/.github/"
cp -r ci/linter/fixtures/policy/clean/docs "$docsroot/"
cp ci/linter/fixtures/policy/clean/.github/workflows/*.yml "$docsroot/.github/workflows/"
cp "$docsroot/.github/workflows/ci.yml" "$docsroot/.github/workflows/extra.yml"
printf "\n| \`extra.yml\` | removed below |\n" >> "$docsroot/.github/CI.md"
mkdir -p "$docsroot/ci/pqc" && : > "$docsroot/ci/pqc/linked.txt"
printf '[p](../ci/pqc/linked.txt)\n' >> "$docsroot/docs/ci.md"
if docs_git_ init -q && docs_git_ add -A && docs_git_ commit -qm fixture; then
    docs_staged_ 0 "nothing staged"
    docs_git_ rm -q .github/CI.md
    docs_staged_ 2 "CI.md deleted"
    docs_git_ reset -q --hard
    docs_git_ rm -q .github/workflows/extra.yml
    docs_staged_ 1 "workflow deleted"
    docs_git_ reset -q --hard
    docs_git_ rm -q docs/README.md
    docs_staged_ 1 "technical readme deleted"
    docs_git_ reset -q --hard
    docs_git_ rm -q ci/pqc/linked.txt
    docs_staged_ 1 "linked file outside docs deleted"
else
    echo "FAIL docs-drift staged: cannot build the fixture repository" >&2
    rc=1
fi
rm -rf "$docsroot"

# `on: [pull_request]` / `on: pull_request` are the same trigger as the mapping
# form; both used to skip the runner-trust check, as did an inline
# pull_request_target.
policy_ 1 bypass-inline-events runners

# `runtime:  # comment` used to yield zero jobs, so a runtime-bearing job with
# no port band reported "no runtime-bearing jobs" and exit 0.
policy_ 1 bypass-commented-job-key ports

# A band verifier placed BELOW the first binder. Declaration, pass-through and
# uniqueness all hold, so the presence checks stay green -- this repo's own
# build-test.yml sat in exactly this shape until 2026-08-02.
policy_ 1 verify-after-bind ports

# A job whose only binder is `prove` (not ci/tools/test_runtime.py) used to be
# exempt from the "declare TEST_BASE_PORT" requirement, even though `prove` is
# already a BINDERS member and the ordering check already treats it as one.
# Found downstream as a failed negative control: deleting a prove-only job's
# band left this check green.
policy_ 1 prove-only-binder-exempt ports

# Composite-action port checking must be at ACTION granularity, mirroring the
# job-level treatment above -- not per-step, which cannot see an action-level
# `env:` or a declaration made in a sibling step, and cannot enforce the
# verifier-precedes-binder order rule inside `runs.steps` at all.
policy_msg_ action-level-env-declared ports \
    'actions/build/action\.yml binds a port .* without declaring TEST_BASE_PORT'
policy_ 0 action-cross-step-declare-bind ports

# Every --port must pass the declared band, not only the last one.
policy_msg_ port-earlier-literal ports \
    'ci\.yml:build passes --port with something other than'
policy_msg_ port-literal-then-mention ports \
    'ci\.yml:build passes --port with something other than'
policy_ 0 port-comment-and-longer-option ports
policy_msg_ port-trailing-comment ports \
    'ci\.yml:build declares TEST_BASE_PORT but never passes --port'
policy_msg_ port-single-quoted ports \
    'ci\.yml:build passes --port with something other than'
for t in port-echoed-only port-heredoc-comment; do
    policy_msg_ "$t" ports \
        'ci\.yml:build declares TEST_BASE_PORT but never passes --port'
done

# The action-cross-step-declare-bind false positive one level up: a WORKFLOW-level
# `env:` sits on `doc`, above every job node, so a job's own body dump alone
# cannot see it either.
policy_ 0 workflow-level-env-declared ports

# The trap in fixing the above: registering the shared workflow-level band
# once per JOB instead of once per FILE turns N jobs sharing one declaration
# into a self-collision generator. Two jobs, one workflow-level
# TEST_BASE_PORT, must stay clean.
policy_ 0 workflow-level-env-shared-two-jobs ports

# The same registration, one file over: when the port a workflow-level `env:`
# claims is ALREADY held by another FILE, the claimant recorded in `bands` is
# that other file, so a suppression keyed on "the claimant is me" never fires
# and every job in the LOSING file re-reports the one collision -- N+1 findings
# for that file's N jobs, while the winning file contributes none. b.yml is the
# loser and has two jobs, so the broken shape emits three lines and the fixed
# one emits a single file-level finding. Exit 1 and the message text are
# identical either way, which is why the assertion is a COUNT.
#
# The two lines below are deliberately NOT folded into one. Folding the exact
# wording into the count pattern anchors it on the bare "b.yml " prefix, which
# the per-job repeats do not carry -- so the count would read 1 in the broken
# shape too, and the control would go green on the very defect it exists for
# (measured). The wording check and the count therefore need different
# patterns: `policy_msg_` pins the message text and is green either way by
# design, `policy_count_` matches the prefix-agnostic tail and is the leg that
# discriminates.
policy_msg_ workflow-level-env-cross-file-collision ports \
    'b\.yml claims TEST_BASE_PORT 19900 and a\.yml claims TEST_BASE_PORT 19900'
policy_count_ workflow-level-env-cross-file-collision ports \
    'claims TEST_BASE_PORT 19900 and' 1
# The per-job repeats carried a "<file>:<job>" prefix; assert that shape is gone
# rather than only counting, so a future regression that duplicates under some
# other wording still trips something here.
policy_absent_ workflow-level-env-cross-file-collision ports \
    'b\.yml:[^ ]+ claims TEST_BASE_PORT'

# Workflow-level env names in the AC_TEST_PORT[0-9]* family claim bands too.
# Pin both claimant orderings: file-level env before inline for 19901, and
# inline before file-level env for 19902.
policy_msg_ workflow-level-ac-port-cross-file-collision ports \
    'b-inline\.yml:build claims AC_TEST_PORT 19901 and a-env\.yml claims AC_TEST_PORT 19901'
policy_msg_ workflow-level-ac-port-cross-file-collision ports \
    'd-env\.yml claims AC_TEST_PORT2 19902 and c-inline\.yml:build claims AC_TEST_PORT2 19902'

# Two composite actions are both named action.yml, so a `where` built from
# `path.name` alone names the same string for both sides of a collision and
# identifies neither. Assert the message actually distinguishes them by path.
policy_msg_ action-band-collision ports \
    'actions/second/action\.yml claims TEST_BASE_PORT 19830 and .*actions/first/action\.yml claims TEST_BASE_PORT 19830'

# A plain multi-line `run:` block, which an earlier version of this check
# could not reach: it scraped the node re-serialized by yaml.safe_dump, whose
# scalar style varies with the text's content. Also exercises the same-node
# "claims ... twice" wording for a collision between two steps of ONE action.
policy_msg_ action-inline-port-collision-plain ports \
    'claims AC_TEST_PORT 18500 twice across its steps'

# Only an assignment at the head of a line claims a band. A prefixed variable
# (SAVED_AC_TEST_PORT=), a diagnostic echo, a commented-out old band and a
# message string all mention the token without claiming the port; counting
# them folds phantom claimants into the uniqueness set and reddens a correct
# tree.
policy_ 0 action-inline-port-prefixed-identifier ports

# The jobs bind most ports through scripts, so a script counts as a claimant.
policy_msg_ script-port-collision ports \
    'ci/tools/check\.sh claims AC_TEST_PORT 18500 and ci\.yml:build claims AC_TEST_PORT 18500'

# `env VAR=val cmd` is idiomatic for setting a port for one invocation and
# must be counted. An assignment introduced by a shell keyword is the
# documented limitation of walking only each line's assignment prefix; the
# green control pins it so the gap stays reviewed rather than silent.
policy_ 1 action-inline-port-env-prefix ports

# A single-line `run:` scalar, and two assignments sharing one line. Both were
# invisible while this check scraped the re-serialized node body.
policy_ 1 action-inline-port-single-line-run ports

# A quoted value claims the same band; a longer name that merely starts with
# the token (AC_TEST_PORTABLE) is a different variable and claims nothing.
policy_msg_ action-inline-port-quoted-value ports \
    'claims AC_TEST_PORT 18501 and .*claims AC_TEST_PORT 18501'
# The fixture's README also promises 18500 (AC_TEST_PORTABLE's value) never
# registers as a band -- unasserted, that half degrades silently: if the name
# test ever slid to a prefix match, AC_TEST_PORTABLE would register a phantom
# 18500 band with one uncontested claimant, raise no collision, and leave
# exit and the 18501 message untouched.
policy_absent_ action-inline-port-quoted-value ports '\b18500\b'
policy_ 0 action-inline-port-keyword-lead ports

# A called workflow with a trigger of its own runs twice for the same change. The
# -ok fixture is the same file with `schedule:`, which is allowed.
policy_ 1 member-with-push cadence
policy_ 1 member-with-pull-request cadence
policy_ 0 member-with-push-ok cadence

# A manual run passes numbers as text, and the called workflow then never starts.
policy_msg_ inputs-number-as-text inputs '2 finding'
policy_ 0 inputs-number-ok inputs

# A scheduled workflow is watched by the notifier or listed with a reason, and
# a watched name that no workflow has is silently ignored by GitHub.
policy_ 0 schedules-ok schedules
policy_msg_ schedules-unwatched schedules '"Weekly" is not watched'
policy_msg_ schedules-unknown-name schedules 'watches "Nightyl", which no workflow'
# `types` without `completed` never reports a finished run; no `types` means all.
policy_msg_ schedules-types-requested schedules 'types lacks "completed"'
policy_ 0 schedules-types-absent schedules
policy_ 0 schedules-types-string schedules

# A commit that only deletes a watched workflow must still run the check.
schedroot="$(mktemp -d)" || exit 2
sched_git_() {
    env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE git -C "$schedroot" \
        -c user.name=selftest -c user.email=selftest@example.invalid \
        -c commit.gpgsign=false -c core.hooksPath=/dev/null "$@"
}
sched_staged_() {
    # shellcheck disable=SC2016  # $1 expands in the child shell
    case_ "$1" "ci-schedules staged: $2" env -u GIT_DIR -u GIT_WORK_TREE \
        -u GIT_INDEX_FILE -u WORKFLOW_POLICY_ROOT LINT_MODE=staged \
        bash -c 'cd "$1" && bash ci/linter/lint-ci-schedules.sh' _ "$schedroot"
}
mkdir -p "$schedroot/ci/linter"
cp ci/linter/lib.sh ci/linter/lint-ci-schedules.sh ci/linter/workflow_policy.py "$schedroot/ci/linter/"
cp -r ci/linter/fixtures/policy/schedules-ok/.github "$schedroot/"
if sched_git_ init -q && sched_git_ add -A && sched_git_ commit -qm fixture; then
    sched_staged_ 0 "nothing staged"
    sched_git_ rm -q .github/workflows/nightly.yml
    sched_staged_ 1 "watched workflow deleted"
    sched_git_ reset -q --hard
    sched_git_ rm -q --cached .github/workflows/nightly.yml
    sched_staged_ 1 "watched workflow deleted only in the index"
else
    echo "FAIL ci-schedules staged: cannot build the fixture repository" >&2
    rc=1
fi
rm -rf "${schedroot:?}"

# Cadence: a called workflow that the commit drops, in both kinds of deletion.
schedroot="$(mktemp -d)" || exit 2
cadence_staged_() {
    # shellcheck disable=SC2016  # $1 expands in the child shell
    case_ "$1" "ci-cadence staged: $2" env -u GIT_DIR -u GIT_WORK_TREE \
        -u GIT_INDEX_FILE -u WORKFLOW_POLICY_ROOT LINT_MODE=staged \
        bash -c 'cd "$1" && bash ci/linter/lint-ci-cadence.sh' _ "$schedroot"
}
mkdir -p "$schedroot/ci/linter"
cp ci/linter/lib.sh ci/linter/lint-ci-cadence.sh ci/linter/workflow_policy.py "$schedroot/ci/linter/"
cp -r ci/linter/fixtures/policy/member-with-push-ok/.github "$schedroot/"
printf 'on: pull_request\njobs:\n  build:\n    uses: ./.github/workflows/build-test.yml\n' \
    >"$schedroot/.github/workflows/ci.yml"
if sched_git_ init -q && sched_git_ add -A && sched_git_ commit -qm fixture; then
    cadence_staged_ 0 "nothing staged"
    sched_git_ rm -q --cached .github/workflows/build-test.yml
    cadence_staged_ 1 "called workflow deleted only in the index"
    sched_git_ reset -q --hard
    sched_git_ rm -q .github/workflows/build-test.yml
    cadence_staged_ 1 "called workflow deleted"
else
    echo "FAIL ci-cadence staged: cannot build the fixture repository" >&2
    rc=1
fi
rm -rf "${schedroot:?}"

# The three ways a secret goes missing between a caller and a member, none of
# which fails anything at the time it is introduced. `inherit` is green and
# merely over-broad; an untyped declaration starts the call with an empty
# string; an undeclared secret is dropped at the boundary while both halves
# read as correct in isolation. These run as a GROUP with secrets-typed-ok:
# this repo declares no secrets, so without a green fixture that DOES, the
# three reds would be equally consistent with "any mention of a secret is
# flagged" -- and the live check would be asserting green over an empty set.
policy_ 1 secrets-inherit secrets
# The same defect one repository over. The caller loop filtered to local
# members BEFORE judging `inherit`, so a call to
# `owner/repo/.github/workflows/x.yml@ref` was skipped -- the case where
# `inherit` is WORST, since the secret set crosses a repository boundary to a
# moving ref. Distinct from secrets-inherit: reordering that filter back below
# the inherit branch leaves the local fixture red and only this one green.
policy_ 1 secrets-inherit-external secrets
# The third case that filter used to swallow: an external call whose `secrets:`
# is neither a mapping nor `inherit`. `inherit` was hoisted above the filter,
# but the SHAPE check stayed below it, so `secrets: false` on an external member
# reported clean over a caller GitHub refuses to start. Exit 2, not 1 -- an
# uninterpretable `secrets:` means the check did not run over that call, so
# policy_msg_ (which hardcodes exit 1) cannot assert this one. Moving the shape
# check back below `if not local` turns this fixture green while every other
# secrets fixture stays exactly as it is.
policy_ 2 secrets-malformed-external secrets
# Message-asserted: a null spec is exactly the input that crashes `.get()` if
# the isinstance guard is removed, and a traceback also exits 1.
policy_msg_ secrets-untyped secrets 'declares secret .* untyped'
# secrets-optional is NOT redundant with secrets-untyped. Disarming the
# `required is not True` test left secrets-untyped red anyway -- it trips the
# missing-key branch -- so the value test had no control of its own. A mutant
# that survives is a branch nothing is gating.
policy_ 1 secrets-optional secrets
# ...and secrets-no-required-key is not redundant with EITHER. `NAME:` with
# nothing under it parses to null, and null `is not True`, so the value branch
# covers secrets-untyped even when the missing-key branch is deleted. Only a
# spec that is a real mapping without the key separates the two.
policy_ 1 secrets-no-required-key secrets
policy_ 1 secrets-undeclared secrets
# The mirror of secrets-undeclared, and the direction the check missed when
# first written: member requires it, caller wires nothing.
policy_ 1 secrets-required-not-wired secrets
policy_ 0 secrets-typed-ok secrets

# A mistyped selector in a workflow that no pull request can reach. Nothing else
# reads it (actionlint stays silent on an expression), and the job then waits for a
# runner that does not exist. The -ok fixture is the same file spelled right.
policy_ 1 schedule-only-runner-labels runners
policy_ 0 schedule-only-runner-labels-ok runners

# WIRING CONTROLS. These assert that a checker is reachable at all, which is a
# weaker claim than "it goes red on a defect" -- the red-direction probes need
# real tools and live in each checker's header instead, so this file keeps its
# no-linter-required property. They exist because both failures below were
# silent: a checker nobody dispatches and a hook nobody runs look exactly like a
# clean tree.
#
# core.hooksPath REPLACES .git/hooks/, so `pre-commit install` writes a file git
# never reads. Measured 2026-08-02: trailing whitespace and a missing final
# newline committed clean past the hooks whose only job is those two things.
# .githooks/pre-commit therefore has to invoke pre-commit itself.
case_ 0 "the commit hook invokes the pre-commit-config hooks" \
    grep -q '^ *pre-commit run' .githooks/pre-commit

# run-all.sh dispatches by glob, so a checker that is not executable, or is
# named outside the lint-*.sh pattern, is silently not run.
# Every glob-discovered checker is named in lint.yml's LINT_ONLY.
#
# run-all.sh picks checkers up by glob, but CI narrows the run to an explicit
# allowlist, and nothing connected the two: a checker added to ci/linter/ ran
# locally and in the pre-commit hook while being silently absent from every PR.
# That is not a hypothetical -- ci-cadence shipped in 2026-08-06 and had never
# run remotely when this control was written. A gate that runs everywhere except
# the merge path is the one place it is load-bearing.
missing=""
only="$(sed -n 's/^ *LINT_ONLY: *//p' .github/workflows/lint.yml)"

# Checkers knowingly absent from lint.yml's LINT_ONLY. Listed HERE, explicitly,
# so the control still fails on an ACCIDENTAL omission -- the case it exists
# for -- while a deliberate one costs an edit to this line and shows up in the
# diff. The reason is spelled out in lint.yml's header:
#   c  permanent -- security-scanners.yml already scans src/
# This list must only ever SHRINK.
staged_out="c"

for s in ci/linter/lint-*.sh; do
    n="${s#ci/linter/lint-}"; n="${n%.sh}"
    printf '%s\n' "$staged_out" | tr ' ' '\n' | grep -qx "$n" && continue
    printf '%s\n' "$only" | tr ' ' '\n' | grep -qx "$n" || missing="$missing $n"
done
if [ -z "$missing" ]; then
    echo "ok   every checker is named in lint.yml LINT_ONLY"
else
    echo "FAIL checkers absent from lint.yml LINT_ONLY:$missing" >&2
    echo "       | they run locally and in the hook, but never on a PR" >&2
    rc=1
fi

case_ 0 "lint-spelling is dispatched by run-all.sh" \
    bash -c 'ci/linter/run-all.sh --list | grep -q lint-spelling.sh'

# A split CodeQL upgrade must fail before analysis; matching pins pass.
pinroot="$(mktemp -d)"
mkdir -p "$pinroot/.github/workflows"
cat > "$pinroot/.github/workflows/codeql.yml" <<'EOF'
jobs:
  analyze:
    steps:
      - uses: github/codeql-action/init@new
      - uses: github/codeql-action/analyze@old
EOF
case_ 1 "CodeQL mismatched pins fail" env "WORKFLOW_POLICY_ROOT=$pinroot" \
    python3 ci/linter/workflow_policy.py cadence
sed -i 's/analyze@old/analyze@new/' "$pinroot/.github/workflows/codeql.yml"
case_ 0 "CodeQL matching pins pass" env "WORKFLOW_POLICY_ROOT=$pinroot" \
    python3 ci/linter/workflow_policy.py cadence
cat >> "$pinroot/.github/workflows/codeql.yml" <<'EOF'
  second:
    steps:
      - uses: github/codeql-action/init@other
      - uses: github/codeql-action/analyze@other
  init-only:
    steps:
      - uses: github/codeql-action/init@first
  analyze-only:
    steps:
      - uses: github/codeql-action/analyze@last
EOF
case_ 0 "CodeQL pins are compared within each job, including single-action jobs" \
    env "WORKFLOW_POLICY_ROOT=$pinroot" python3 ci/linter/workflow_policy.py cadence
rm -rf -- "${pinroot:?}"

# Unparsable YAML is "could not run" (2), never "clean" -- GitHub may still
# read a file this parser rejects, so a verdict over the rest of the tree would
# be unsupported. Fixture is generated: a committed broken-YAML file would trip
# yamllint on the real tree.
badroot="$(mktemp -d)"
trap 'rm -rf "$badroot"' EXIT
mkdir -p "$badroot/.github/workflows"
printf 'on: [pull_request\njobs: {\n' > "$badroot/.github/workflows/broken.yml"
case_ 2 "policy runners: unparsable YAML is exit 2, not clean" \
    env "WORKFLOW_POLICY_ROOT=$badroot" python3 ci/linter/workflow_policy.py runners

# lint-yaml gates on FINDING SEVERITY, not on yamllint's exit status: yamllint
# is unpinned and switches to `-f github` on a runner, and the exit code it
# pairs with a warnings-only run has differed between builds. Both directions
# are controlled here -- a warnings-only file must pass, an error-level file
# must fail -- so a future "|| rc=1" cannot quietly re-red the gate on
# warnings, and no rewrite can quietly stop blocking real errors.
yamlroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$yamlroot"' EXIT
# Long line + one-space comment: [warning] only under this repo's .yamllint.
{
    printf 'key: %s # one-space comment\n' "$(printf 'x%.0s' $(seq 1 130))"
} > "$yamlroot/warn.yml"
case_ 0 "lint-yaml: warning-only YAML passes the gate" \
    bash -c "cd '$PWD' && ci/linter/lint-yaml.sh '$yamlroot/warn.yml'"

printf 'a: 1\na: 2\n' > "$yamlroot/err.yml"
case_ 1 "lint-yaml: error-level YAML fails the gate" \
    bash -c "cd '$PWD' && ci/linter/lint-yaml.sh '$yamlroot/err.yml'"

# CodeQL's result can carry severity directly, identify a rule by ruleId, or
# identify it only by ruleIndex. Pin all three resolution paths and the count;
# a warning-only report is the green control for the gate's passing direction.
sarifroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$yamlroot" "$sarifroot"' EXIT
cat > "$sarifroot/blocking.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"security-by-id","properties":{"security-severity":"7.5"}},
  {"id":"error-by-default","defaultConfiguration":{"level":"error"}},
  {"id":"problem-by-index","defaultConfiguration":{"level":"warning"},
   "properties":{"problem.severity":"error"}}
]}},"results":[
  {"ruleId":"result-level","level":"error"},
  {"ruleId":"security-by-id"},
  {"ruleId":"error-by-default"},
  {"ruleIndex":2}
]}]}
EOF
cat > "$sarifroot/warning.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"ordinary-warning","defaultConfiguration":{"level":"warning"}}
]}},"results":[{"ruleId":"ordinary-warning","level":"warning"}]}]}
EOF
cat > "$sarifroot/rule-index.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"index-zero-decoy","defaultConfiguration":{"level":"warning"}},
  {"id":"index-one-decoy","defaultConfiguration":{"level":"note"}},
  {"id":"indexed-error","defaultConfiguration":{"level":"error"}}
]}},"results":[
  {"ruleIndex":0},
  {"ruleIndex":1},
  {"ruleIndex":2}
]}]}
EOF
cat > "$sarifroot/rule-index-negative.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"index-zero","defaultConfiguration":{"level":"warning"}}
]}},"results":[{"ruleIndex":-1}]}]}
EOF
cat > "$sarifroot/rule-index-out-of-range.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"index-zero","defaultConfiguration":{"level":"warning"}}
]}},"results":[{"ruleIndex":1}]}]}
EOF
cat > "$sarifroot/rule-index-duplicate-id.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"duplicate","defaultConfiguration":{"level":"warning"}},
  {"id":"duplicate","defaultConfiguration":{"level":"error"}}
]}},"results":[{"ruleId":"duplicate","ruleIndex":1}]}]}
EOF
cat > "$sarifroot/rule-index-mismatch.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"first","defaultConfiguration":{"level":"warning"}},
  {"id":"second","defaultConfiguration":{"level":"warning"}}
]}},"results":[{"ruleId":"first","ruleIndex":1}]}]}
EOF
cat > "$sarifroot/rule-index-hierarchical-id.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"security-family","defaultConfiguration":{"level":"error"}}
]}},"results":[{"ruleId":"security-family/subrule","ruleIndex":0}]}]}
EOF
cat > "$sarifroot/rule-index-multi-component-suffix.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[
  {"id":"security-family","defaultConfiguration":{"level":"error"}},
  {"id":"security-family/subrule/detail","defaultConfiguration":{"level":"warning"}}
]}},"results":[{"ruleId":"security-family/subrule/detail","ruleIndex":0}]}]}
EOF
cat > "$sarifroot/blocking-second.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[]}},"results":[
  {"ruleId":"second-file-error-a","level":"error"},
  {"ruleId":"second-file-error-b","level":"error"}
]}]}
EOF
printf '{' > "$sarifroot/malformed.sarif"
cat > "$sarifroot/null-results.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[]}},"results":null}]}
EOF
cat > "$sarifroot/absent-results.sarif" <<'EOF'
{"runs":[{"tool":{"driver":{"rules":[]}}}]}
EOF
cat > "$sarifroot/empty-runs.sarif" <<'EOF'
{"runs":[]}
EOF

codeql_case_() {
    local want_exit="$1" want_count="$2" desc="$3" out got
    shift 3
    out="$(ci/linter/codeql-sarif-verdict.sh "$@" 2>&1)"; got=$?
    if [ "$got" -eq "$want_exit" ] &&
       printf '%s\n' "$out" | grep -qx "blocking CodeQL findings: $want_count"; then
        echo "ok   $desc (count $want_count, exit $got)"
    else
        echo "FAIL $desc: expected count $want_count and exit $want_exit, got exit $got" >&2
        printf '%s\n' "$out" | sed 's/^/       | /' >&2
        rc=1
    fi
}

codeql_case_ 1 4 "CodeQL SARIF: all blocking severity paths resolve" \
    "$sarifroot/blocking.sarif"
codeql_case_ 0 0 "CodeQL SARIF: ordinary warning passes" \
    "$sarifroot/warning.sarif"
codeql_case_ 1 1 "CodeQL SARIF: ruleIndex selects the indexed rule" \
    "$sarifroot/rule-index.sarif"
case_ 2 "CodeQL SARIF: negative ruleIndex fails closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/rule-index-negative.sarif"
case_ 2 "CodeQL SARIF: out-of-range ruleIndex fails closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/rule-index-out-of-range.sarif"
codeql_case_ 1 1 "CodeQL SARIF: ruleIndex disambiguates duplicate rule IDs" \
    "$sarifroot/rule-index-duplicate-id.sarif"
case_ 2 "CodeQL SARIF: mismatched ruleId and ruleIndex fail closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/rule-index-mismatch.sarif"
codeql_case_ 1 1 "CodeQL SARIF: hierarchical ruleId agrees with ruleIndex" \
    "$sarifroot/rule-index-hierarchical-id.sarif"
case_ 2 "CodeQL SARIF: ruleIndex rejects more than one additional ruleId component" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/rule-index-multi-component-suffix.sarif"
codeql_case_ 1 6 "CodeQL SARIF: two blocking files are summed" \
    "$sarifroot/blocking.sarif" "$sarifroot/blocking-second.sarif"
codeql_case_ 1 4 "CodeQL SARIF: warning after blocking preserves count" \
    "$sarifroot/blocking.sarif" "$sarifroot/warning.sarif"
case_ 2 "CodeQL SARIF: malformed JSON fails closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/malformed.sarif"
case_ 2 "CodeQL SARIF: null results fail closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/null-results.sarif"
case_ 2 "CodeQL SARIF: absent results fail closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/absent-results.sarif"
case_ 2 "CodeQL SARIF: empty runs fail closed" \
    ci/linter/codeql-sarif-verdict.sh "$sarifroot/empty-runs.sarif"

# lint-ca-log-safety: whitespace-tolerant &r->url detection.
#
# lint_files() matches only '^src/.*\.[ch]$' and, given explicit args, filters
# on the string alone without consulting git -- so a fixture rooted under a
# throwaway '<tmp>/src/...' satisfies the selector as long as the linter's
# cwd resolves that tmp dir as its git toplevel (it sources lib.sh via
# `git rev-parse --show-toplevel`). Build a scratch git repo with its own
# src/ and a copied lib.sh so nothing here touches the real tree or git index.
calogroot="$(mktemp -d)"
trap 'rm -rf "$badroot" "$yamlroot" "$sarifroot" "$calogroot"' EXIT
mkdir -p "$calogroot/src" "$calogroot/ci/linter"
cp "$ROOT/ci/linter/lib.sh" "$calogroot/ci/linter/lib.sh"
git -C "$calogroot" init -q .

calog_case() {
    # calog_case <expected-exit> <description> <statement-body>
    local expect="$1" desc="$2" body="$3"
    cat > "$calogroot/src/fixture.c" <<EOF
void f(ngx_http_request_t *r) {
    $body
}
EOF
    case_ "$expect" "$desc" \
        bash -c "cd '$calogroot' && bash '$ROOT/ci/linter/lint-ca-log-safety.sh' src/fixture.c"
}

calog_case 1 "lint-ca-log-safety: literal &r->url is caught" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", &r->url);'
calog_case 1 "lint-ca-log-safety: '& r->url' spacing is caught" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", & r->url);'
calog_case 1 "lint-ca-log-safety: '&r -> url' spacing is caught" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", &r -> url);'
calog_case 1 "lint-ca-log-safety: '&r->    url' spacing is caught" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", &r->    url);'
calog_case 0 "lint-ca-log-safety: wrapped call still passes" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", ngx_autocert_acme_log_safe(&r->url));'
calog_case 0 "lint-ca-log-safety: debug level stays exempt" \
    'ngx_log_debug1(NGX_LOG_DEBUG_HTTP, r->connection->log, 0, "%V", &r->url);'
calog_case 1 "lint-ca-log-safety: 'not ngx_log_debug' comment does not exempt an ERROR call" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, /* not ngx_log_debug */
                  "%V", &r->url);'
calog_case 0 "lint-ca-log-safety: helper call with space before its paren is still stripped" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", ngx_autocert_acme_log_safe (r->pool, &r->url));'
calog_case 1 "lint-ca-log-safety: commented-out helper call does not mask a raw &r->url" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0,
                  "%V", /* ngx_autocert_acme_log_safe(r->pool, */ &r->url /* ) */);'
calog_case 1 "lint-ca-log-safety: legitimate trailing comment after ; still terminates the statement" \
    'ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", &r->url); /* trailing comment */
    ngx_log_error(NGX_LOG_ERR, r->log, 0, "%V", ngx_autocert_acme_log_safe(&r->url));'

case_ 0 "lint-ca-log-safety: C lexical and complete-field controls" \
	python3 ci/tests/unit/test_ca_log_safety.py

# lint-nginx pem-cb: same scratch-repo arrangement as the guard above.
pemcb_case() {
    # pemcb_case <expected-exit> <description> <statement-body>
    local expect="$1" desc="$2" body="$3"
    cat > "$calogroot/src/fixture.c" <<EOF
void f(BIO *bio) {
    $body
}
EOF
    case_ "$expect" "$desc" \
        bash -c "cd '$calogroot' && bash '$ROOT/ci/linter/lint-nginx.sh' src/fixture.c"
}

pemcb_case 1 "lint-nginx pem-cb: NULL certificate callback is caught" \
    'x = PEM_read_bio_X509(bio, NULL, NULL, NULL);'
pemcb_case 1 "lint-nginx pem-cb: call split over lines is caught" \
    'x = PEM_read_bio_X509(bio, NULL,
                          0, NULL);'
pemcb_case 1 "lint-nginx pem-cb: cast NULL key callback is caught" \
    'k = PEM_read_bio_PrivateKey(bio, NULL, (pem_password_cb *) NULL, NULL);'
pemcb_case 0 "lint-nginx pem-cb: refusing callback passes" \
    'x = PEM_read_bio_X509(bio, NULL, ngx_http_autocert_no_passphrase_cb, NULL);'
pemcb_case 1 "lint-nginx pem-cb: NULL in parentheses is caught" \
    'x = PEM_read_bio_X509(bio, NULL, ((pem_password_cb *) (0)), NULL);'
pemcb_case 1 "lint-nginx pem-cb: NULL behind a function pointer cast is caught" \
    'k = PEM_read_bio_PrivateKey(bio, NULL,
        (int (*)(char *, int, int, void *)) 0, NULL);'
pemcb_case 0 "lint-nginx pem-cb: callback chosen by a call passes" \
    'x = PEM_read_bio_X509(bio, NULL, select_callback(0), NULL);'
pemcb_case 0 "lint-nginx pem-cb: NOLINT-nginx suppresses a call" \
    'x = PEM_read_bio_X509(bio, NULL, NULL, NULL); /* NOLINT-nginx */'
pemcb_case 0 "lint-nginx pem-cb: raw block read takes no callback" \
    'n = PEM_read_bio(bio, &name, &header, &der, &len);'
pemcb_case 0 "lint-nginx pem-cb: parameter read takes no callback" \
    'p = PEM_read_bio_Parameters_ex(bio, NULL, NULL, NULL);'
pemcb_case 0 "lint-nginx pem-cb: comment and string are not calls" \
    '/* PEM_read_bio_X509(bio, NULL, NULL, NULL) */
    s = "PEM_read_bio_X509(bio, NULL, NULL, NULL)";'

# grep takes such a file for binary, so the line rules cannot be trusted to see it.
printf 'int x;\0\n' > "$calogroot/src/fixture.c"
case_ 0 "lint-nginx: a NUL byte is a finding" \
    bash -c "cd '$calogroot' && out=\$(bash '$ROOT/ci/linter/lint-nginx.sh' src/fixture.c); \
        [ \$? -eq 1 ] && grep -q 'fixture.c:.*NUL byte' <<<\"\$out\""

# A message with a slash in it once broke the report.
printf 'void f(void) {\n    p = malloc(1);\n}\n' > "$calogroot/src/fixture.c"
case_ 0 "lint-nginx: a finding names its file and line" \
    bash -c "cd '$calogroot' && bash '$ROOT/ci/linter/lint-nginx.sh' src/fixture.c \
        | grep -q '^  src/fixture.c:2:.*libc-alloc'"

# A scratch repository for the controls below, with only what they copy in.
gitless_() {
    env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR "$@"
}
tooldir="$(mktemp -d)" || exit 2
trap 'rm -rf "$badroot" "$yamlroot" "$sarifroot" "$calogroot" "${tooldir:?}"' EXIT
mkdir -p "$tooldir/repo/ci/linter" "$tooldir/bin" "$tooldir/tmp"
cp ci/linter/lib.sh "$tooldir/repo/ci/linter/lib.sh"
gitless_ git -C "$tooldir/repo" init -q
printf 'x = 1\n' > "$tooldir/repo/a.py"

# lint-python refuses a ruff other than the pinned one. The stub stands in for
# ruff, so no linter is needed here.
pin="$(sed -n 's/^ *"ruff:ruff==\([0-9][0-9.]*\)".*/\1/p' ci/linter/install-linters.sh)"
ruff_case_() {
    local want="$1" ver="$2" desc="$3"
    # shellcheck disable=SC2016  # $1 belongs to the stub
    printf '#!/bin/sh\n[ "$1" != --version ] || echo "ruff %s"\n' "$ver" > "$tooldir/bin/ruff"
    chmod +x "$tooldir/bin/ruff"
    # shellcheck disable=SC2016  # expanded by the inner shell
    case_ "$want" "lint-python: $desc" gitless_ env "PATH=$tooldir/bin:$PATH" \
        bash -c 'cd "$1" && bash "$2" a.py' _ "$tooldir/repo" "$ROOT/ci/linter/lint-python.sh"
}
ruff_case_ 0 "$pin" "the pinned ruff passes"
ruff_case_ 2 "0.0.1" "another ruff version is refused"

# lint-yaml: a yamllint that cannot run is red. Needs yamllint, as the two
# YAML controls above do.
printf 'rules:\n  no-such-rule: enable\n' > "$tooldir/repo/.yamllint"
printf 'a: 1\n' > "$tooldir/repo/a.yml"
# shellcheck disable=SC2016  # expanded by the inner shell
case_ 1 "lint-yaml: invalid .yamllint fails the gate" gitless_ \
    bash -c 'cd "$1" && bash "$2" a.yml' _ "$tooldir/repo" "$ROOT/ci/linter/lint-yaml.sh"

# Warnings alone pass, but a yamllint that printed one and then failed is red.
yaml_case_() {
    local want="$1" status="$2" desc="$3"
    printf '#!/bin/sh\necho "a.yml:1:1: [warning] stub"\nexit %s\n' "$status" > "$tooldir/bin/yamllint"
    chmod +x "$tooldir/bin/yamllint"
    # shellcheck disable=SC2016  # expanded by the inner shell
    case_ "$want" "lint-yaml: $desc" gitless_ env "PATH=$tooldir/bin:$PATH" \
        bash -c 'cd "$1" && bash "$2" a.yml' _ "$tooldir/repo" "$ROOT/ci/linter/lint-yaml.sh"
}
yaml_case_ 0 0 "warnings alone pass"
yaml_case_ 1 1 "a crash after a warning fails the gate"
rm "$tooldir/bin/yamllint"

# sync-stamp: no symlink under .github, and a failed restore keeps the copy.
mkdir -p "$tooldir/repo/.github/workflows" "$tooldir/repo/.github/actions/x"
printf 'name: x\n' > "$tooldir/repo/.github/actions/x/action.yml"
printf 'name: a\n' > "$tooldir/repo/.github/workflows/a.yml"
stamp_() {
    (cd "$tooldir/repo" && gitless_ env "TMPDIR=$tooldir/tmp" \
        bash "$ROOT/ci/tools/sync-stamp.sh" "$@")
}
case_ 0 "sync-stamp: a plain tree is stamped" stamp_
case_ 0 "sync-stamp: a plain tree checks clean" stamp_ --check

printf 'name: outside\n' > "$tooldir/outside.yml"
ln -s "$tooldir/outside.yml" "$tooldir/repo/.github/workflows/b.yml"
case_ 2 "sync-stamp: a symlinked workflow file is refused" stamp_
case_ 0 "sync-stamp: the symlink target is unchanged" \
    test "$(cat "$tooldir/outside.yml")" = "name: outside"
rm "$tooldir/repo/.github/workflows/b.yml"

mv "$tooldir/repo/.github/workflows" "$tooldir/realwf"
ln -s "$tooldir/realwf" "$tooldir/repo/.github/workflows"
case_ 2 "sync-stamp: a symlinked workflows directory is refused" stamp_ --check
rm "$tooldir/repo/.github/workflows"
mv "$tooldir/realwf" "$tooldir/repo/.github/workflows"

ln -s "$tooldir/bin" "$tooldir/repo/.github/actions/linked"
case_ 2 "sync-stamp: a symlinked action directory is refused" stamp_ --check
rm "$tooldir/repo/.github/actions/linked"

mv "$tooldir/repo/.github" "$tooldir/realgh"
ln -s "$tooldir/realgh" "$tooldir/repo/.github"
case_ 2 "sync-stamp: a symlinked .github is refused" stamp_ --check
rm "$tooldir/repo/.github"
mv "$tooldir/realgh" "$tooldir/repo/.github"

# A cat that always fails: the write and the restore both fail.
printf '#!/bin/sh\nexit 1\n' > "$tooldir/bin/cat"
chmod +x "$tooldir/bin/cat"
printf 'name: kept\n' > "$tooldir/repo/.github/workflows/a.yml"
out="$(PATH="$tooldir/bin:$PATH" stamp_ "" 2>&1)"; got=$?
if [ "$got" -ne 0 ] && printf '%s\n' "$out" | grep -q 'restore failed' &&
    grep -qx 'name: kept' "$tooldir"/tmp/* 2>/dev/null; then
    echo "ok   sync-stamp: a failed restore says so and keeps the copy"
else
    echo "FAIL sync-stamp: failed restore (exit $got)" >&2
    printf '%s\n' "$out" | sed 's/^/       | /' >&2
    rc=1
fi

# A cat that fails once: the write fails and the restore works.
printf '#!/bin/sh\n[ -e "%s" ] && exec /bin/cat "$@"\n: > "%s"\nexit 1\n' \
    "$tooldir/failed-once" "$tooldir/failed-once" > "$tooldir/bin/cat"
printf 'name: kept\n' > "$tooldir/repo/.github/workflows/a.yml"
out="$(PATH="$tooldir/bin:$PATH" stamp_ "" 2>&1)"; got=$?
if [ "$got" -ne 0 ] && printf '%s\n' "$out" | grep -q 'a\.yml -- retry succeeded' &&
    grep -qx 'name: kept' "$tooldir/repo/.github/workflows/a.yml"; then
    echo "ok   sync-stamp: a short write is restored and reported"
else
    echo "FAIL sync-stamp: restore after a short write (exit $got)" >&2
    printf '%s\n' "$out" | sed 's/^/       | /' >&2
    rc=1
fi
rm "$tooldir/bin/cat"

# Needs ruff: one control runs lint-python.sh itself.
case_ 0 "lint-python: duplicate module-level assignment controls" \
	python3 ci/linter/test_dup_module_names.py

if [ "$rc" -eq 0 ]; then
    echo "== lint gate selftest: all controls held =="
else
    echo "== lint gate selftest: FAILED ==" >&2
fi
exit "$rc"
