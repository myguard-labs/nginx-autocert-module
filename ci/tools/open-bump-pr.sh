#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/open-bump-pr.sh -- commit the changed files to a branch of today and open a
# pull request, or refresh the one that is open. The commit goes through the
# createCommitOnBranch mutation, because GitHub signs that with its own key.
#
# Env: GH_TOKEN (a token that may create pull requests), GITHUB_REPOSITORY.
# Exit: 0 pull request open or nothing changed, 1 otherwise.
set -euo pipefail
shopt -s inherit_errexit

repo=${GITHUB_REPOSITORY:?}
cd "$(git rev-parse --show-toplevel)"

if git diff --quiet HEAD; then
    echo "nothing changed"
    exit 0
fi

branch="bump/versions-$(date -u +%Y%m%d)"
base="$(git rev-parse HEAD)"
headline="chore: bump server versions"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The contents go through files: on a command line they are too long.
git diff --no-renames --diff-filter=d --name-only -z HEAD |
    while IFS= read -r -d '' path; do
        [ ! -L "$path" ] || { echo "$path is a link, not a file to publish" >&2; exit 1; }
        base64 -w0 "$path" >"$work/contents"
        jq -n --arg path "$path" --rawfile contents "$work/contents" '{$path, $contents}'
    done | jq -s . >"$work/additions"
git diff --no-renames --diff-filter=D --name-only -z HEAD |
    jq -Rs 'split("\u0000") | map(select(. != "") | {path: .})' >"$work/deletions"

# A branch from earlier today is replaced, but never throw away what somebody else
# pushed to it.
exists=false
if tip="$(gh api "repos/$repo/commits/$branch" --jq '.sha + " " + (.commit.message | split("\n")[0])' 2>/dev/null)"; then
    [ "${tip#* }" = "$headline" ] || [ "${tip%% *}" = "$base" ] || { echo "$branch has another commit on top: $tip" >&2; exit 1; }
    exists=true
fi

# The commit is made on a branch of its own. GitHub closes a pull request whose branch
# is at the base, even for a moment.
next="$branch-next"
drop_next() { gh api --method DELETE "repos/$repo/git/refs/heads/$next" >/dev/null 2>&1 || true; }
drop_next # left by a run that was killed
trap 'drop_next; rm -rf "$work"' EXIT
gh api --method POST "repos/$repo/git/refs" -f ref="refs/heads/$next" -f sha="$base" >/dev/null

# shellcheck disable=SC2016 # the dollar signs belong to GraphQL
query='mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid signature { isValid } } }
}'
jq -n --arg query "$query" --arg repo "$repo" --arg branch "$next" --arg base "$base" --arg headline "$headline" \
    --slurpfile additions "$work/additions" --slurpfile deletions "$work/deletions" \
    '{$query, variables: {input: {
        branch: {repositoryNameWithOwner: $repo, branchName: $branch},
        expectedHeadOid: $base,
        message: {$headline,
                  body: "Weekly version check (ci/tools/bump-versions.sh)."},
        fileChanges: {additions: $additions[0], deletions: $deletions[0]}
    }}}' >"$work/payload"
gh api graphql --input "$work/payload" >"$work/response"

jq -e '.data.createCommitOnBranch.commit.signature.isValid == true' "$work/response" >/dev/null || {
    echo "GitHub reports no valid signature for the commit:" >&2
    head -c 2000 "$work/response" >&2
    exit 1
}
oid="$(jq -er .data.createCommitOnBranch.commit.oid "$work/response")"
if "$exists"; then
    now="$(gh api "repos/$repo/commits/$branch" --jq '.sha + " " + (.commit.message | split("\n")[0])')"
    [ "$now" = "$tip" ] || { echo "$branch changed during this run: $now" >&2; exit 1; }
    gh api --method PATCH "repos/$repo/git/refs/heads/$branch" -f sha="$oid" -F force=true >/dev/null
else
    gh api --method POST "repos/$repo/git/refs" -f ref="refs/heads/$branch" -f sha="$oid" >/dev/null
fi

if [ -n "$(gh pr list -R "$repo" --head "$branch" --state open --json number -q '.[0].number')" ]; then
    echo "refreshed the open pull request for $branch"
    exit 0
fi
gh pr create -R "$repo" --base "${GITHUB_REF_NAME:-master}" --head "$branch" \
    --title "$headline ($(date -u +%Y-%m-%d))" \
    --body 'New server releases, with digests from archives that the vendor signed. CI Deep has not run on them: start it on this branch when the change is more than a patch release.'
