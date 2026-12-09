# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Reconcile Dependabot stamps and merge only an independently checked head."""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys

REPO = "myguard-labs/nginx-autocert-module"
REPO_ID = 1272653477
BASE = "master"
BOT = "dependabot[bot]"
BOT_ID = 49699333
WINDOWS = ".github/workflows/windows-build.yml"
PATHS = frozenset(
    f".github/workflows/{name}.yml"
    for name in (
        "asan",
        "build-test",
        "ci",
        "codeql",
        "fuzzing",
        "lint",
        "security-scanners",
        "valgrind",
        "windows-build",
    )
) | frozenset(
    f".github/actions/{name}/action.yml"
    for name in ("build-module", "run-e2e", "setup")
)
ACTIONS = frozenset(
    f"actions/{name}"
    for name in (
        "cache",
        "checkout",
        "download-artifact",
        "setup-python",
        "upload-artifact",
    )
) | {"github/codeql-action/analyze", "github/codeql-action/init", "msys2/setup-msys2"}
SHA = re.compile(r"[0-9a-f]{40}")
BRANCH = re.compile(r"dependabot/github_actions/[a-zA-Z0-9_.\-/]+")
STAMP = re.compile(rb"\A# sync-sha: ([0-9a-f]{64})\n")
PIN = re.compile(
    rb"( *(?:- )?uses: )([a-z0-9_./-]+)@([0-9a-f]{40})"
    rb"( +# )(v[0-9]+(?:\.[0-9]+){0,2})\n"
)
CI_FIXED = frozenset(
    (
        "Build&Test / Validation",
        "Build&Test / Resolve nginx + angie versions",
        "Build&Test / Guard suite",
        "Build&Test / Unit tests",
        "Build&Test / Unit tests (ASan+UBSan)",
        "Build&Test / e2e suite (Pebble) [nginx]",
        "CodeQL / Analyze C",
        "Experimental PQC fixture",
        "Fuzzing / Fuzz regression (30s/target)",
        "Lint / Linters",
        "Security scanners / Security scanners",
        "Security scanners / gitleaks (full history)",
    )
)
CI_BUILD = re.compile(
    r"Build&Test / Build & load \((angie|nginx) [0-9]+(?:\.[0-9]+){1,2}\)"
)
CI_SKIPS = frozenset(
    (
        "Build&Test / Resolve nginx stable version (scheduled / opt-in)",
        (
            "Build&Test / Build & load (nginx stable "
            "${{ needs.resolve-stable.outputs.nginx_stable_version }})"
        ),
    )
)
WINDOWS_JOBS = {"MSVC x64 static-link build", "MinGW-w64 x64 build"}
REQUIRED_CHECK = {"context": "Build&Test / Validation", "integration_id": 15368}
COMMIT = """
mutation($input: CreateCommitOnBranchInput!) {
  createCommitOnBranch(input: $input) { commit { oid } }
}
"""
SIGNATURE = """
query($owner: String!, $name: String!, $oid: GitObjectID!) {
  repository(owner: $owner, name: $name) {
    object(oid: $oid) {
      ... on Commit {
        oid
        author { user { login databaseId } }
        signature { isValid state wasSignedByGitHub signer { login databaseId } }
      }
    }
  }
}
"""


class Hold(Exception):
    """The PR needs additional evidence or a human decision."""


class GitHubError(RuntimeError):
    def __init__(self, method, status):
        self.status = status
        suffix = f" (HTTP {status})" if status else ""
        super().__init__(f"GitHub {method} request failed{suffix}")


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def api(endpoint, *, method="GET", body=None, write=False):
    token = os.environ["AUTOMERGE_WRITE_TOKEN" if write else "AUTOMERGE_READ_TOKEN"]
    args = ["gh", "api", "--hostname", "github.com", "--method", method, endpoint]
    if body is not None:
        args += ["--input", "-"]
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("AUTOMERGE_")
    }
    env["GH_TOKEN"] = token
    result = subprocess.run(
        args,
        input=json.dumps(body) if body is not None else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    if result.returncode:
        # Do not log request data, GitHub responses, or tokens.
        status = re.search(r"\(HTTP ([0-9]{3})\)", result.stderr)
        raise GitHubError(method, int(status[1]) if status else None)
    return json.loads(result.stdout)


def get(path):
    return api(f"repos/{REPO}/{path}")


def stamp(body):
    return b"# sync-sha: " + hashlib.sha256(body).hexdigest().encode() + b"\n" + body


def split_stamp(data):
    header = STAMP.match(data)
    require(header and data.count(b"\n# sync-sha: ") == 0, "missing or duplicate stamp")
    return data[: header.end()], data[header.end() :]


def version_parts(tag):
    parts = tuple(map(int, tag[1:].split(b".")))
    return parts + (0,) * (3 - len(parts))


def release_pin(old, new):
    prev, bump = PIN.fullmatch(old), PIN.fullmatch(new)
    require(prev and bump, "not a pin-only change")
    prefix, action, sha, sep, version = bump.groups()
    require(
        (prefix, action, sep) == (prev[1], prev[2], prev[4])
        and action.decode() in ACTIONS
        and sha != prev[3]
        and version_parts(version) > version_parts(prev[5]),
        "action or pin change is outside the allowlist",
    )
    return action.decode(), version.decode(), sha.decode()


def pin_update(before, after):
    """Return exact release pins and the repair, without executing candidate content."""
    old_header, old_body = split_stamp(before)
    new_header, new_body = split_stamp(after)
    require(before == stamp(old_body), "default branch stamp is stale")
    require(
        new_header == old_header or after == stamp(new_body), "unexpected stamp change"
    )
    old_lines, new_lines = (
        old_body.splitlines(keepends=True),
        new_body.splitlines(keepends=True),
    )
    require(len(old_lines) == len(new_lines), "not a pin-only change")
    releases = {
        release_pin(old, new)
        for old, new in zip(old_lines, new_lines, strict=True)
        if old != new
    }
    require(releases, "no pins updated")
    return stamp(new_body), releases


def verify_release(action, version, sha):
    upstream = "/".join(action.split("/")[:2])
    try:
        target = api(f"repos/{upstream}/git/ref/tags/{version}")["object"]
        if target["type"] == "tag" and SHA.fullmatch(target["sha"]):
            target = api(f"repos/{upstream}/git/tags/{target['sha']}")["object"]
    except GitHubError as exc:
        if exc.status == 404:
            raise Hold("upstream release tag is missing") from exc
        raise
    require(
        target["type"] == "commit" and target["sha"] == sha,
        "pin does not match the upstream release tag",
    )


def verified(commit):
    verification = commit["commit"]["verification"]
    return (
        verification.get("verified") is True and verification.get("reason") == "valid"
    )


def signed_by(commit, login, actor_id=None):
    actor = commit.get("author") or {}
    if not (
        actor.get("login") == login
        and (actor_id is None or actor.get("id") == actor_id)
        and actor.get("type") == "Bot"
        and verified(commit)
    ):
        return False
    owner, name = REPO.split("/")
    sha = commit["sha"]
    data = api(
        "graphql",
        method="POST",
        body={
            "query": SIGNATURE,
            "variables": {"owner": owner, "name": name, "oid": sha},
        },
    )
    record = data["data"]["repository"]["object"]
    signature = record["signature"] or {}
    if record["oid"] != sha or record["author"]["user"] != {
        "login": login,
        "databaseId": actor["id"],
    }:
        return False
    return (
        signature.get("isValid") is True
        and signature.get("state") == "VALID"
        and signature.get("wasSignedByGitHub") is True
        and signature.get("signer") == {"login": "web-flow", "databaseId": 19864447}
    )


def parent_ids(commit):
    return [parent["sha"] for parent in commit["parents"]]


def trusted_pr(pr, base_sha):
    user, base, head = pr["user"], pr["base"], pr["head"]
    require(
        (user["id"], user["login"], user["type"]) == (BOT_ID, BOT, "Bot"),
        "not Dependabot",
    )
    require(pr["state"] == "open" and pr["draft"] is False, "not an open non-draft PR")
    require(
        base["ref"] == BASE
        and base["sha"] == base_sha
        and all((ref.get("repo") or {}).get("id") == REPO_ID for ref in (base, head))
        and BRANCH.fullmatch(head["ref"])
        and SHA.fullmatch(head["sha"]),
        "not a current same-repo Dependabot branch",
    )


def tree(sha):
    data = get(f"git/trees/{sha}?recursive=1")
    require(data["truncated"] is False, "incomplete Git tree")
    return {
        entry["path"]: (entry["mode"], entry["type"], entry["sha"])
        for entry in data["tree"]
        if entry["type"] != "tree"
    }


def touched(before, after):
    return {
        path
        for path in before.keys() | after.keys()
        if before.get(path) != after.get(path)
    }


def blob(entry):
    mode, kind, sha = entry or (None, None, None)
    require(
        mode == "100644" and kind == "blob" and SHA.fullmatch(sha),
        "not a regular tracked file",
    )
    data = get(f"git/blobs/{sha}")
    require(
        data["encoding"] == "base64" and data["size"] <= 256 * 1024,
        "unsupported file encoding or size",
    )
    content = base64.b64decode(data["content"].replace("\n", ""), validate=True)
    require(len(content) == data["size"], "incomplete file content")
    return content


def dependabot_parent(head, app_login):
    tip = get(f"commits/{head}")
    require(tip["sha"] == head, "wrong head commit")
    if signed_by(tip, BOT, BOT_ID):
        original = tip
    else:
        parents = parent_ids(tip)
        require(
            app_login and signed_by(tip, app_login) and len(parents) == 1,
            "unverified head or unexpected signer",
        )
        original = get(f"commits/{parents[0]}")
        require(
            original["sha"] == parents[0] and signed_by(original, BOT, BOT_ID),
            "unverified Dependabot parent",
        )
    return original


def stamp_repairs(before, proposed, paths):
    repairs = {}
    releases = set()
    for path in sorted(paths):
        update = blob(proposed.get(path))
        repaired, pins = pin_update(blob(before.get(path)), update)
        releases.update(pins)
        if repaired != update:
            repairs[path] = repaired
    require(len(releases) <= 16, "too many dependency pins")
    for release in sorted(releases):
        verify_release(*release)
    return repairs


def candidate(pr, base, app_login):
    """Bind the original bot commit and optional app repair to the exact PR tree."""
    trusted_pr(pr, base)
    head = pr["head"]["sha"]
    original = dependabot_parent(head, app_login)
    require(parent_ids(original) == [base], "Dependabot head is behind master")
    before, proposed = tree(base), tree(original["sha"])
    paths = touched(before, proposed)
    require(paths and paths <= PATHS, "changed paths are outside the allowlist")
    repairs = stamp_repairs(before, proposed, paths)
    if original["sha"] != head:
        corrected = tree(head)
        require(
            repairs and touched(proposed, corrected) == repairs.keys(),
            "app changes are not stamp-only",
        )
        for path, repaired in repairs.items():
            require(
                blob(corrected.get(path)) == repaired,
                "app repair differs from the computed stamp",
            )
        repairs = {}
    require(
        pr["changed_files"] == len(paths), "PR diff no longer matches the verified tree"
    )
    return paths, repairs


def job_gate(jobs, *, windows):
    names = {
        job["name"]: job["conclusion"] for job in jobs if job["status"] == "completed"
    }
    require(len(names) == len(jobs), "incomplete or duplicate job")
    if windows:
        require(
            names == dict.fromkeys(WINDOWS_JOBS, "success"),
            "Windows job missing or not successful",
        )
        return
    builds = {}
    for name in names.keys() - CI_FIXED - CI_SKIPS:
        match = CI_BUILD.fullmatch(name)
        require(match and match[1] not in builds, "unexpected CI job roster")
        builds[match[1]] = name
    require(set(builds) == {"angie", "nginx"}, "required CI build missing")
    for name in CI_FIXED | set(builds.values()):
        require(
            names.get(name) == "success", "required CI job missing or not successful"
        )
    require(
        all(names.get(name) == "skipped" for name in CI_SKIPS),
        "unexpected scheduled job result",
    )


def workflow_gate(pr, *, windows):
    name = "windows-build.yml" if windows else "ci.yml"
    sha, branch = pr["head"]["sha"], pr["head"]["ref"]
    runs = get(
        f"actions/workflows/{name}/runs?head_sha={sha}&event=pull_request&per_page=100"
    )
    require(
        0 < runs["total_count"] == len(runs["workflow_runs"]) < 100,
        "missing or incomplete workflow history",
    )
    run = max(runs["workflow_runs"], key=lambda item: item["id"])
    require(
        run["head_sha"] == sha
        and run["head_branch"] == branch
        and run["head_repository"]["id"] == REPO_ID
        and run["event"] == "pull_request"
        and run["path"] == f".github/workflows/{name}"
        and run["status"] == "completed"
        and run["conclusion"] == "success",
        "the latest exact-head workflow has not passed",
    )
    data = get(
        f"actions/runs/{run['id']}/attempts/{run['run_attempt']}/jobs?per_page=100"
    )
    require(data["total_count"] == len(data["jobs"]) < 100, "incomplete job roster")
    job_gate(data["jobs"], windows=windows)
    current = get(f"actions/runs/{run['id']}")
    require(
        current["head_sha"] == sha
        and current["run_attempt"] == run["run_attempt"]
        and current["status"] == "completed"
        and current["conclusion"] == "success",
        "CI was rerun during verification",
    )


def server_merge_gate():
    """Require GitHub to enforce both the current base and blocking reviews."""
    rules = get(f"rules/branches/{BASE}")
    require(
        any(rule["type"] == "pull_request" for rule in rules),
        "master lacks the required pull request rule",
    )
    require(
        all(rule["type"] != "required_linear_history" for rule in rules),
        "master requires linear history",
    )
    for rule in rules:
        if rule["type"] != "required_status_checks":
            continue
        params = rule["parameters"]
        if (
            params["strict_required_status_checks_policy"] is True
            and REQUIRED_CHECK in params["required_status_checks"]
        ):
            return
    raise Hold("master lacks the strict GitHub Actions Validation rule")


def review_gate(number):
    reviews = get(f"pulls/{number}/reviews?per_page=100")
    require(len(reviews) < 100, "incomplete review history")
    decisions = {}
    for review in reviews:
        if review["state"] not in {"APPROVED", "CHANGES_REQUESTED"}:
            continue
        reviewer = (review.get("user") or {}).get("id")
        submitted_at = review.get("submitted_at")
        require(reviewer and submitted_at, "unattributed review decision")
        decision = (submitted_at, review["id"], review["state"])
        if reviewer not in decisions or decision > decisions[reviewer]:
            decisions[reviewer] = decision
    require(
        all(state != "CHANGES_REQUESTED" for _, _, state in decisions.values()),
        "review blocks merge",
    )


def merge_gate(pr, paths):
    require(
        pr["mergeable"] is True and pr["mergeable_state"] == "clean",
        "not ready on GitHub",
    )
    server_merge_gate()
    workflow_gate(pr, windows=False)
    if WINDOWS in paths:
        workflow_gate(pr, windows=True)
    head = pr["head"]["sha"]
    checks = get(f"commits/{head}/check-runs?per_page=100")
    require(
        checks["total_count"] == len(checks["check_runs"]) < 100,
        "incomplete check rollup",
    )
    codeql = [
        check
        for check in checks["check_runs"]
        if check["name"] == "CodeQL"
        and check["app"]["slug"] == "github-advanced-security"
    ]
    require(
        len(codeql) == 1
        and codeql[0]["head_sha"] == head
        and codeql[0]["status"] == "completed"
        and codeql[0]["conclusion"] == "success",
        "exact-head CodeQL result is not successful",
    )
    review_gate(pr["number"])


def default_head():
    value = get(f"git/ref/heads/{BASE}")["object"]["sha"]
    require(SHA.fullmatch(value), "invalid default branch head")
    return value


def apply(pr, base, app_login, repairs):
    head = pr["head"]["sha"]
    number = pr["number"]
    fresh = get(f"pulls/{number}")
    trusted_pr(fresh, base)
    require(
        fresh["head"] == pr["head"] and default_head() == base,
        "PR or base moved during verification",
    )
    if repairs:
        additions = [
            {"path": path, "contents": base64.b64encode(data).decode()}
            for path, data in repairs.items()
        ]
        data = api(
            "graphql",
            method="POST",
            body={
                "query": COMMIT,
                "variables": {
                    "input": {
                        "branch": {
                            "repositoryNameWithOwner": REPO,
                            "branchName": pr["head"]["ref"],
                        },
                        "expectedHeadOid": head,
                        "message": {"headline": "ci: refresh Dependabot sync stamps"},
                        "fileChanges": {"additions": additions},
                    }
                },
            },
            write=True,
        )
        repaired = data["data"]["createCommitOnBranch"]["commit"]["oid"]
        require(SHA.fullmatch(repaired), "stamp repair did not return a commit")
        print(
            f"#{number}: requested signed stamp repair {repaired}; waiting for fresh CI"
        )
        return
    require(fresh["mergeable_state"] == "clean", "not ready on GitHub")
    server_merge_gate()
    review_gate(number)
    data = api(
        f"repos/{REPO}/pulls/{number}/merge",
        method="PUT",
        body={"sha": head, "merge_method": "merge"},
        write=True,
    )
    if data.get("merged") is not True or not SHA.fullmatch(data.get("sha", "")):
        raise RuntimeError("GitHub did not confirm the requested merge")
    merged = get(f"pulls/{number}")
    commit = get(f"commits/{data['sha']}")
    if (
        merged["merged"] is not True
        or merged["merge_commit_sha"] != data["sha"]
        or merged["merged_by"]["login"] != app_login
        or parent_ids(commit) != [base, head]
        or not verified(commit)
    ):
        raise RuntimeError("merge occurred but signed readback did not match")
    print(f"#{number}: merged verified head {head} as {data['sha']}")


def checked_candidate(pr, base, app_login):
    paths, repairs = candidate(pr, base, app_login)
    if not repairs:
        merge_gate(pr, paths)
    return repairs


def process_open_prs(base, app_login):
    prs = get(f"pulls?state=open&base={BASE}&per_page=100")
    require(len(prs) < 100, "too many open PRs for the bounded scan")
    for summary in prs:
        if (summary.get("user") or {}).get("id") != BOT_ID:
            continue
        number = summary["number"]
        pr = get(f"pulls/{number}")
        try:
            repairs = checked_candidate(pr, base, app_login)
        except Hold as exc:
            print(f"#{number}: held ({exc})")
            continue
        action = "refresh stamps" if repairs else "merge"
        sha = pr["head"]["sha"]
        print(f"#{number}: verified request to {action} for {sha} (read-only)")
        output = os.getenv("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as file:
                file.write(f"pr_number={number}\nhead_sha={sha}\n")
        return


def apply_plan(base, app_login):
    number = os.getenv("AUTOMERGE_PR_NUMBER", "")
    sha = os.getenv("AUTOMERGE_HEAD_SHA", "")
    require(
        re.fullmatch(r"[1-9][0-9]{0,9}", number) and SHA.fullmatch(sha),
        "invalid read-only plan",
    )
    pr = get(f"pulls/{number}")
    require(
        pr["number"] == int(number) and pr["head"]["sha"] == sha,
        "planned PR head moved",
    )
    apply(pr, base, app_login, checked_candidate(pr, base, app_login))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply", action="store_true", help="allow one verified repair or merge"
    )
    args = parser.parse_args()
    try:
        base = default_head()
        require(
            os.getenv("GITHUB_REPOSITORY") == REPO
            and os.getenv("GITHUB_REF") == f"refs/heads/{BASE}"
            and os.getenv("GITHUB_SHA") == base,
            "not running the current trusted default branch",
        )
        app_slug = os.getenv("AUTOMERGE_APP_SLUG", "")
        app_login = f"{app_slug}[bot]" if app_slug else None
        require(
            not args.apply
            or (app_login and app_slug == os.getenv("AUTOMERGE_EXPECTED_APP_SLUG")),
            "missing or unexpected App identity",
        )
        if args.apply:
            apply_plan(base, app_login)
        else:
            process_open_prs(base, app_login)
        return 0
    except Hold as exc:
        print(f"Auto-merge held ({exc})", file=sys.stderr)
        return 1
    except RuntimeError as exc:
        print(f"Auto-merge stopped ({exc})", file=sys.stderr)
        return 1
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
        print(
            "Auto-merge could not verify GitHub data or complete the request",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
