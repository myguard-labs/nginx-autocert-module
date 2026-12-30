#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# open-bump-pr.sh with a gh stub: a change larger than a command line may be arrives
# whole, a deletion is a deletion, and an unsigned commit opens no pull request.
set -euo pipefail
# A commit hook exports GIT_DIR: without this the fixture commits go to the real repository.
# shellcheck disable=SC2046 # one name for each word
unset $(git rev-parse --local-env-vars)

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

mkdir "$work/bin" "$work/repo"
cat >"$work/bin/gh" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$work/calls"
case "\$*" in
    'api graphql --input '*)
        cp "\$4" "$work/payload"
        echo "{\"data\":{\"createCommitOnBranch\":{\"commit\":{\"oid\":\"beef\",\"signature\":{\"isValid\":\${SIGNED:-true}}}}}}" ;;
    *'/commits/bump/'*)
        if [ -n "\${TIP2:-}" ] && grep -q graphql "$work/calls"; then echo "\$TIP2"; exit; fi
        echo "\${TIP:-0123 chore: bump server versions}"; exit "\${BRANCH_RC:-1}" ;;
    'pr list '*) echo "\${OPEN_PR:-}" ;;
esac
STUB
chmod +x "$work/bin/gh"

cd "$work/repo"
git init -q
git config user.name test
git config user.email test@example.invalid
git config commit.gpgsign false
echo old >"small file"
echo gone >deleted
head -c 3000000 /dev/zero | tr '\0' a >large
git add -A
git commit -qm base

run() {
    : >"$work/calls"
    PATH="$work/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_REF_NAME=master \
        "$root/ci/tools/open-bump-pr.sh" >"$work/out" 2>&1
}

run || fail "no change must not be an error"
[ ! -s "$work/calls" ] || fail "no change must not call GitHub"

echo new >"small file"
echo tail >>large
rm deleted
echo stray >untracked
run || { cat "$work/out" >&2; fail "a normal change"; }
python3 - "$work/payload" <<'PY' || fail "the payload does not match the working tree"
import base64
import json
import sys

changes = json.load(open(sys.argv[1], encoding="utf-8"))["variables"]["input"]["fileChanges"]
added = {a["path"]: base64.b64decode(a["contents"]) for a in changes["additions"]}
assert changes["deletions"] == [{"path": "deleted"}], changes["deletions"]
assert sorted(added) == ["large", "small file"], sorted(added)
for path, data in added.items():
    assert data == open(path, "rb").read(), path
PY
grep -q 'method POST .*refs/heads/bump/versions-[0-9]* .*sha=beef' "$work/calls" || fail "a new branch must start at the new commit"
grep -q 'method DELETE .*-next$' <(tail -n 1 "$work/calls") || fail "the working branch must go"
grep -q '^pr create ' "$work/calls" || fail "the pull request must be opened"

BRANCH_RC=0 OPEN_PR=7 run || fail "refresh of an open pull request"
grep -q 'method PATCH .*/bump/versions-[0-9]* .*sha=beef' "$work/calls" || fail "a branch from earlier today must move to the new commit"
# At the base GitHub closes the pull request.
! grep 'refs/heads/bump/versions-[0-9]* ' "$work/calls" | grep -qF "sha=$(git rev-parse HEAD)" || fail "the branch of the pull request was set to the base"
! grep -q '^pr create ' "$work/calls" || fail "a second pull request was opened"

BRANCH_RC=0 TIP="$(git rev-parse HEAD) base" run || fail "a branch that an earlier run left at the base"
if BRANCH_RC=0 TIP='0123 fix: by hand' run; then fail "a commit of somebody else was thrown away"; fi
! grep -q 'method\|graphql' "$work/calls" || fail "nothing may change on a branch with another commit"

if BRANCH_RC=0 TIP2='4567 fix: by hand' run; then fail "a commit pushed during the run was thrown away"; fi
! grep -q 'method PATCH' "$work/calls" || fail "a branch that changed during the run was moved"

if SIGNED=false run; then fail "an unsigned commit was accepted"; fi
! grep -q '^pr \|refs/heads/bump/versions-[0-9]* ' "$work/calls" || fail "an unsigned commit was published"

ln -sf /etc/hostname "small file"
if run; then fail "a link was published"; fi
[ ! -s "$work/calls" ] || fail "nothing may be sent for a link"
echo "all cases pass"
