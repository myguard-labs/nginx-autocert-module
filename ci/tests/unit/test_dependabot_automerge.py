# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause

import copy
import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from ci.tools import dependabot_automerge as gate

ROOT = Path(__file__).resolve().parents[3]
BASE, BOT, HEAD, MERGED = (ch * 40 for ch in "abcd")
OLD = b"    uses: actions/cache@" + b"1" * 40 + b"  # v6.1.0\n"
NEW = b"    uses: actions/cache@" + b"2" * 40 + b"  # v6.1.1\n"
APP = "autocert-updates[bot]"
PATH = ".github/workflows/ci.yml"
STRICT_RULE = {
    "type": "required_status_checks",
    "parameters": {
        "strict_required_status_checks_policy": True,
        "required_status_checks": [
            {"context": "Build&Test / Validation", "integration_id": 15368}
        ],
    },
}
PR = {
    "number": 339,
    "user": {"id": gate.BOT_ID, "login": gate.BOT, "type": "Bot"},
    "state": "open",
    "draft": False,
    "mergeable": True,
    "mergeable_state": "clean",
    "base": {"sha": BASE, "ref": gate.BASE, "repo": {"id": gate.REPO_ID}},
    "head": {
        "sha": HEAD,
        "ref": "dependabot/github_actions/actions/cache-6.1.1",
        "repo": {"id": gate.REPO_ID},
    },
    "changed_files": 1,
}
PR_RULE = {"type": "pull_request"}
CI_JOBS = gate.CI_FIXED | set(gate.CI_SOURCE.values())
WINDOWS = ".github/workflows/windows-build.yml"


def commit(sha, parents, actor, actor_id=None, *, valid=True):
    return {
        "sha": sha,
        "parents": [{"sha": parent} for parent in parents],
        "author": {"login": actor, "id": actor_id, "type": "Bot"},
        "commit": {
            "verification": {
                "verified": valid,
                "reason": "valid" if valid else "unsigned",
            }
        },
    }


def jobs(names):
    return [
        {
            "name": name,
            "status": "completed",
            "conclusion": "skipped" if name in gate.CI_SOURCE else "success",
        }
        for name in sorted(names)
    ]


def signature_data(commit_record, *, github_signed=True):
    user = commit_record["author"]
    record = {
        "oid": commit_record["sha"],
        "author": {"user": {"login": user["login"], "databaseId": user["id"]}},
        "signature": {
            "isValid": True,
            "state": "VALID",
            "wasSignedByGitHub": github_signed,
            "signer": {"login": "web-flow", "databaseId": 19864447},
        },
    }
    return {"data": {"repository": {"object": record}}}


class PinTest(unittest.TestCase):
    def test_repairs_stale_stamp_without_changing_content(self):
        before = gate.stamp(OLD)
        repair, pins = gate.pin_update(
            before, before.splitlines(keepends=True)[0] + NEW
        )
        self.assertEqual(repair, gate.stamp(NEW))
        self.assertEqual(pins, {("actions/cache", "v6.1.1", "2" * 40)})

    def test_refuses_arbitrary_yaml_action_swaps_and_bad_stamps(self):
        cases = (
            gate.stamp(NEW + b"run: a-previously-absent-command\n"),
            gate.stamp(NEW.replace(b"actions/cache", b"actions/checkout")),
            gate.stamp(NEW.replace(b"v6.1.1", b"v6.1.0")),
            gate.stamp(NEW.replace(b"v6.1.1", b"v5.1.1")),
            b"# sync-sha: " + b"0" * 64 + b"\n" + NEW,
            gate.stamp(NEW) + b"# sync-sha: extra\n",
        )
        for case in cases:
            with self.subTest(case=case), self.assertRaises(gate.Hold):
                gate.pin_update(gate.stamp(OLD), case)

    def test_upstream_tag_must_match_pin(self):
        with (
            patch.object(
                gate,
                "api",
                return_value={"object": {"type": "commit", "sha": "1" * 40}},
            ),
            self.assertRaisesRegex(gate.Hold, "upstream"),
        ):
            gate.verify_release("actions/cache", "v6.1.1", "2" * 40)

    def test_upstream_lightweight_tag_resolves_to_pin(self):
        sha = "2" * 40
        with patch.object(
            gate, "api", return_value={"object": {"type": "commit", "sha": sha}}
        ) as read:
            gate.verify_release("actions/cache", "v6.1.1", sha)
        read.assert_called_once_with("repos/actions/cache/git/ref/tags/v6.1.1")

    def test_upstream_annotated_tag_uses_target_commit(self):
        sha, tag_sha = "2" * 40, "3" * 40
        tag_ref = "repos/actions/cache/git/ref/tags/v6.1.1"
        tag_object = f"repos/actions/cache/git/tags/{tag_sha}"
        for pin in (sha, tag_sha):
            with (
                self.subTest(pin=pin),
                patch.object(
                    gate,
                    "api",
                    side_effect={
                        tag_ref: {"object": {"type": "tag", "sha": tag_sha}},
                        tag_object: {"object": {"type": "commit", "sha": sha}},
                    }.__getitem__,
                ) as read,
            ):
                if pin == sha:
                    gate.verify_release("actions/cache", "v6.1.1", pin)
                else:
                    with self.assertRaisesRegex(gate.Hold, "upstream"):
                        gate.verify_release("actions/cache", "v6.1.1", pin)
            self.assertEqual(
                [call.args for call in read.call_args_list], [(tag_ref,), (tag_object,)]
            )

    def test_missing_tag_holds_only_this_update(self):
        for status, error in ((404, gate.Hold), (403, gate.GitHubError)):
            with (
                self.subTest(status=status),
                patch.object(gate, "api", side_effect=gate.GitHubError("GET", status)),
                self.assertRaises(error),
            ):
                gate.verify_release("actions/cache", "v6.1.1", "2" * 40)


class CandidateTest(unittest.TestCase):
    def setUp(self):
        self.pr = copy.deepcopy(PR)
        self.old = gate.stamp(OLD)
        self.stale = self.old.splitlines(keepends=True)[0] + NEW
        self.repaired = gate.stamp(NEW)
        self.trees = {
            BASE: {PATH: self.old},
            BOT: {PATH: self.stale},
            HEAD: {PATH: self.repaired},
        }
        self.commits = {
            HEAD: commit(HEAD, [BOT], APP, 1234),
            BOT: commit(BOT, [BASE], gate.BOT, gate.BOT_ID),
        }
        for name, effect in (
            ("get", lambda path: self.commits[path.split("/")[1]]),
            (
                "api",
                lambda endpoint, **kwargs: signature_data(
                    self.commits[kwargs["body"]["variables"]["oid"]]
                ),
            ),
            ("tree", lambda sha: self.trees[sha]),
            ("blob", lambda value: value),
            ("verify_release", lambda *args: None),
        ):
            override = patch.object(gate, name, side_effect=effect)
            override.start()
            self.addCleanup(override.stop)

    def test_bot_is_repaired_and_exact_app_repair_can_proceed(self):
        self.pr["head"]["sha"] = BOT
        self.assertEqual(
            gate.candidate(self.pr, BASE, APP), ({PATH}, {PATH: self.repaired})
        )
        self.pr["head"]["sha"] = HEAD
        self.assertEqual(gate.candidate(self.pr, BASE, APP), ({PATH}, {}))

    def test_human_fork_stale_and_unverified_controls(self):
        for mutation, reason in (
            (lambda pr: pr["user"].update(type="User"), "not Dependabot"),
            (lambda pr: pr["user"].update(id=7), "not Dependabot"),
            (lambda pr: pr["head"].update(repo={"id": 17}), "same-repo"),
            (lambda pr: pr["base"].update(sha=BOT), "same-repo"),
            (lambda pr: pr.update(draft=True), "non-draft"),
        ):
            pr = copy.deepcopy(self.pr)
            mutation(pr)
            with self.subTest(reason=reason), self.assertRaisesRegex(gate.Hold, reason):
                gate.candidate(pr, BASE, APP)
        self.commits[HEAD] = commit(HEAD, [BOT], APP, valid=False)
        with self.assertRaisesRegex(gate.Hold, "unverified head"):
            gate.candidate(self.pr, BASE, APP)
        self.commits[HEAD] = commit(HEAD, [BOT], APP)
        self.commits[BOT] = commit(BOT, [MERGED], gate.BOT, gate.BOT_ID)
        with self.assertRaisesRegex(gate.Hold, "behind master"):
            gate.candidate(self.pr, BASE, APP)

    def test_app_cannot_hide_extra_changes(self):
        self.trees[HEAD][PATH] = gate.stamp(NEW + b"different content\n")
        with self.assertRaisesRegex(gate.Hold, "repair differs"):
            gate.candidate(self.pr, BASE, APP)
        self.trees[HEAD]["ci/tools/dependabot_automerge.py"] = b"unauthorized"
        with self.assertRaisesRegex(gate.Hold, "not stamp-only"):
            gate.candidate(self.pr, BASE, APP)

    def test_attributed_bot_author_requires_github_service_signature(self):
        attributed = self.commits[BOT]
        counterfeit = signature_data(attributed, github_signed=False)
        with patch.object(gate, "api", return_value=counterfeit):
            self.assertFalse(gate.signed_by(attributed, gate.BOT, gate.BOT_ID))
        counterfeit["data"]["repository"]["object"]["signature"][
            "wasSignedByGitHub"
        ] = True
        counterfeit["data"]["repository"]["object"]["author"]["user"]["databaseId"] = 7
        with patch.object(gate, "api", return_value=counterfeit):
            self.assertFalse(gate.signed_by(attributed, gate.BOT, gate.BOT_ID))


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.ci = jobs(CI_JOBS)
        self.run = {
            "id": 28,
            "head_sha": HEAD,
            "head_branch": PR["head"]["ref"],
            "head_repository": {"id": gate.REPO_ID},
            "event": "pull_request",
            "status": "completed",
            "run_attempt": 3,
            "conclusion": "success",
        }
        self.responses = {
            "rules/branches/master": [copy.deepcopy(STRICT_RULE), PR_RULE]
        }
        self.run["path"] = ".github/workflows/ci.yml"
        self.deep = copy.deepcopy(self.run) | {
            "id": 29,
            "path": ".github/workflows/ci-deep.yml",
            "event": "workflow_dispatch",
            "display_title": "CI Deep (windows)",
        }
        self.deep_runs = {"total_count": 1, "workflow_runs": [self.deep]}
        query = f"runs?head_sha={HEAD}&event="
        self.responses |= {
            f"actions/workflows/ci.yml/{query}pull_request&per_page=100": {
                "total_count": 1,
                "workflow_runs": [self.run],
            },
            f"actions/workflows/ci-deep.yml/{query}workflow_dispatch&per_page=100": (
                self.deep_runs
            ),
            "actions/runs/28/attempts/3/jobs?per_page=100": {
                "total_count": len(self.ci),
                "jobs": self.ci,
            },
            "actions/runs/28": copy.deepcopy(self.run),
            "actions/runs/29": copy.deepcopy(self.deep),
        }
        self.responses["pulls/339/reviews?per_page=100"] = []
        override = patch.object(gate, "get", side_effect=self.responses.__getitem__)
        override.start()
        self.addCleanup(override.stop)

    def test_a_pin_that_only_ci_deep_uses_needs_a_run_of_that_part(self):
        gate.merge_gate(PR, {PATH, WINDOWS})
        self.deep["display_title"] = "CI Deep (all)"
        gate.merge_gate(PR, {WINDOWS})
        self.deep["display_title"] = "CI Deep (fuzz)"
        gate.merge_gate(PR, {PATH})
        with self.assertRaisesRegex(gate.Hold, r"needed: CI Deep \(windows\)"):
            gate.merge_gate(PR, {WINDOWS})
        self.deep |= {"display_title": "CI Deep (windows)", "conclusion": "failure"}
        with self.assertRaisesRegex(gate.Hold, "ci-deep.yml has not passed"):
            gate.merge_gate(PR, {WINDOWS})
        self.deep_runs.update(total_count=0, workflow_runs=[])
        with self.assertRaisesRegex(gate.Hold, "no run of ci-deep.yml"):
            gate.merge_gate(PR, {WINDOWS})

    def test_a_newer_failed_run_replaces_an_older_success(self):
        newer = self.deep | {"id": 30, "conclusion": "failure"}
        self.deep_runs.update(total_count=2, workflow_runs=[self.deep, newer])
        with self.assertRaisesRegex(gate.Hold, "has not passed"):
            gate.merge_gate(PR, {WINDOWS})

    def test_deep_attempt_that_changes_during_read_is_held(self):
        self.responses["actions/runs/29"]["run_attempt"] = 4
        with self.assertRaisesRegex(gate.Hold, "rerun"):
            gate.merge_gate(PR, {WINDOWS})

    def test_names_match_the_workflows(self):
        def load(name):
            text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
            return yaml.safe_load(text)

        deep = load("ci-deep.yml")
        self.assertEqual(deep["run-name"], "CI Deep (${{ inputs.part || 'all' }})")
        parts = deep[True]["workflow_dispatch"]["inputs"]["part"]["options"]
        self.assertLessEqual(set(gate.DEEP.values()), set(parts))
        for path in gate.PATHS | gate.DEEP.keys():
            self.assertTrue((ROOT / path).is_file(), path)

        expected = set()
        for caller in load("ci.yml")["jobs"].values():
            if "uses" not in caller:
                expected.add(caller["name"])
                continue
            member = load(caller["uses"].rsplit("/", 1)[1])
            for job in member["jobs"].values():
                name = job["name"].replace("${{ inputs.server }}", "NGINX_VERSION")
                if name.startswith("${{ inputs.fuzz_seconds"):
                    name = "Replay"
                expected.add(f"{caller['name']} / {name}")
        self.assertEqual(expected, CI_JOBS)

    def test_a_job_that_the_change_does_not_need_is_skipped(self):
        match = self.responses["actions/runs/28/attempts/3/jobs?per_page=100"]
        skipped = jobs(gate.CI_FIXED | gate.CI_SOURCE.keys())
        match.update(total_count=len(skipped), jobs=skipped)
        gate.merge_gate(PR, {PATH})
        caller = next(job for job in skipped if job["name"] == "A/UBSan")
        caller["conclusion"] = "failure"
        with self.assertRaisesRegex(gate.Hold, "roster"):
            gate.merge_gate(PR, {PATH})
        extra = jobs(CI_JOBS | {"Another job"})
        match.update(total_count=len(extra), jobs=extra)
        with self.assertRaisesRegex(gate.Hold, "roster"):
            gate.merge_gate(PR, {PATH})

    def test_missing_skipped_failed_or_pending_required_job(self):
        self.ci.pop()
        match = self.responses["actions/runs/28/attempts/3/jobs?per_page=100"]
        with self.assertRaisesRegex(gate.Hold, "incomplete"):
            gate.merge_gate(PR, {PATH})
        match["total_count"] = len(self.ci)
        with self.assertRaises(gate.Hold):
            gate.merge_gate(PR, {PATH})
        for conclusion in ("skipped", "failure", "neutral", None):
            with self.subTest(conclusion=conclusion):
                altered = jobs(CI_JOBS)
                next(job for job in altered if job["name"] == "Lint / Linters")[
                    "conclusion"
                ] = conclusion
                match.update(total_count=len(altered), jobs=altered)
                with self.assertRaisesRegex(gate.Hold, "not successful"):
                    gate.merge_gate(PR, {PATH})

    def test_stale_runs_and_a_blocking_review(self):
        self.run["head_sha"] = BOT
        with self.assertRaisesRegex(gate.Hold, "exact-head run"):
            gate.merge_gate(PR, {PATH})
        self.run["head_sha"] = HEAD
        self.responses["pulls/339/reviews?per_page=100"] = [
            {
                "id": 4,
                "user": {"id": 91},
                "submitted_at": "2026-12-09T12:00:00Z",
                "state": "CHANGES_REQUESTED",
            }
        ]
        with self.assertRaisesRegex(gate.Hold, "review blocks"):
            gate.merge_gate(PR, {PATH})
        self.responses["pulls/339/reviews?per_page=100"].insert(
            0,
            {
                "id": 5,
                "user": {"id": 91},
                "submitted_at": "2026-12-09T13:00:00Z",
                "state": "APPROVED",
            },
        )
        gate.merge_gate(PR, {PATH})

    def test_base_rule_must_enforce_strict_validation_from_actions(self):
        rule = self.responses["rules/branches/master"][0]["parameters"]
        rule["strict_required_status_checks_policy"] = False
        with self.assertRaisesRegex(gate.Hold, "strict"):
            gate.merge_gate(PR, {PATH})
        rule["strict_required_status_checks_policy"] = True
        rule["required_status_checks"][0]["integration_id"] = 1
        with self.assertRaisesRegex(gate.Hold, "strict"):
            gate.merge_gate(PR, {PATH})
        del rule["required_status_checks"][0]["integration_id"]
        with self.assertRaisesRegex(gate.Hold, "strict"):
            gate.merge_gate(PR, {PATH})
        self.responses["rules/branches/master"] = [PR_RULE]
        with self.assertRaisesRegex(gate.Hold, "strict"):
            gate.merge_gate(PR, {PATH})
        self.responses["rules/branches/master"] = [STRICT_RULE]
        with self.assertRaisesRegex(gate.Hold, "required pull request"):
            gate.merge_gate(PR, {PATH})


class MutationTest(unittest.TestCase):
    def test_missing_release_holds_one_pr_but_ambiguous_api_failure_stops_scan(self):
        later = {**PR, "number": PR["number"] + 1}
        list_endpoint = "pulls?state=open&base=master&per_page=100"

        def check(pr, *_):
            if pr is PR:
                gate.verify_release("actions/cache", "v6.1.1", HEAD)
            return {PATH: gate.stamp(NEW)}

        for status in (404, 403, 503):
            with (
                self.subTest(status=status),
                patch.object(
                    gate,
                    "get",
                    side_effect={
                        list_endpoint: [PR, later],
                        "pulls/339": PR,
                        "pulls/340": later,
                    }.__getitem__,
                ),
                patch.object(gate, "checked_candidate", side_effect=check) as checked,
                patch.object(gate, "api", side_effect=gate.GitHubError("GET", status)),
                patch.dict("os.environ", {}, clear=True),
                redirect_stdout(io.StringIO()),
            ):
                if status == 404:
                    gate.process_open_prs(BASE, APP)
                    self.assertEqual(checked.call_count, 2)
                else:
                    with self.assertRaisesRegex(gate.GitHubError, f"HTTP {status}"):
                        gate.process_open_prs(BASE, APP)
                    checked.assert_called_once_with(PR, BASE, APP)

    def test_plan_skips_deleted_author_and_does_not_transfer_to_new_head(self):
        opener = [{"user": None}, {"user": {"id": gate.BOT_ID}, "number": PR["number"]}]
        with (
            patch.object(gate, "get", side_effect=[opener, PR]),
            patch.object(gate, "checked_candidate", return_value={}) as checked,
            patch.dict("os.environ", {}, clear=True),
            redirect_stdout(io.StringIO()),
        ):
            gate.process_open_prs(BASE, APP)
        checked.assert_called_once_with(PR, BASE, APP)

        with (
            patch.dict(
                "os.environ", {"AUTOMERGE_PR_NUMBER": "339", "AUTOMERGE_HEAD_SHA": BOT}
            ),
            patch.object(gate, "get", return_value=PR),
            patch.object(gate, "apply") as write,
            self.assertRaisesRegex(gate.Hold, "planned PR head moved"),
        ):
            gate.apply_plan(BASE, APP)
        write.assert_not_called()

    def test_merge_ready_head_never_plans_or_performs_a_write(self):
        with (
            patch.object(gate, "get", side_effect=[[PR], PR]),
            patch.object(gate, "checked_candidate", return_value={}),
            patch.dict("os.environ", {"GITHUB_OUTPUT": "plan"}),
            patch("builtins.open") as plan,
            redirect_stdout(io.StringIO()) as out,
        ):
            gate.process_open_prs(BASE, APP)
        self.assertIn("manual merge", out.getvalue())
        plan.assert_not_called()

        with (
            patch.object(gate, "get") as read,
            patch.object(gate, "api") as write,
            self.assertRaisesRegex(gate.Hold, "automatic PR merging is disabled"),
        ):
            gate.apply(PR, BASE, {})
        read.assert_not_called()
        write.assert_not_called()

    def test_merge_ready_head_does_not_hide_later_repair(self):
        later = {**PR, "number": PR["number"] + 1}
        with (
            patch.object(gate, "get", side_effect=[[PR, later], PR, later]),
            patch.object(
                gate, "checked_candidate", side_effect=[{}, {PATH: gate.stamp(NEW)}]
            ),
            patch.dict("os.environ", {"GITHUB_OUTPUT": "plan"}),
            patch("builtins.open") as plan,
            redirect_stdout(io.StringIO()),
        ):
            gate.process_open_prs(BASE, APP)
        plan.assert_called_once_with("plan", "a", encoding="utf-8")
        plan.return_value.__enter__.return_value.write.assert_called_once_with(
            f"pr_number=340\nhead_sha={HEAD}\n"
        )

    def test_stamp_write_is_compare_and_swap(self):
        response = {"data": {"createCommitOnBranch": {"commit": {"oid": MERGED}}}}
        with (
            patch.object(gate, "get", return_value=PR),
            patch.object(gate, "default_head", return_value=BASE),
            patch.object(gate, "api", return_value=response) as write,
            redirect_stdout(io.StringIO()),
        ):
            gate.apply(PR, BASE, {PATH: gate.stamp(NEW)})
        payload = write.call_args.kwargs["body"]["variables"]["input"]
        self.assertEqual(payload["expectedHeadOid"], HEAD)
        self.assertEqual(payload["branch"]["branchName"], PR["head"]["ref"])

    def test_head_move_and_retarget_block_stamp_repair(self):
        moved = copy.deepcopy(PR)
        moved["head"]["sha"] = BOT
        retargeted = copy.deepcopy(PR)
        retargeted["base"]["ref"] = "other"
        for changed, message in ((moved, "moved"), (retargeted, "not a current")):
            with (
                self.subTest(message=message),
                patch.object(gate, "get", return_value=changed),
                patch.object(gate, "api") as write,
                self.assertRaisesRegex(gate.Hold, message),
            ):
                gate.apply(PR, BASE, {PATH: gate.stamp(NEW)})
            write.assert_not_called()

    def test_trusted_ref_and_matching_app_identity_required_for_writes(self):
        env = {
            "GITHUB_REPOSITORY": gate.REPO,
            "GITHUB_REF": "refs/heads/another",
            "GITHUB_SHA": BASE,
            "AUTOMERGE_APP_SLUG": "autocert-updates",
            "AUTOMERGE_EXPECTED_APP_SLUG": "autocert-updates",
        }
        with (
            patch.dict("os.environ", env, clear=True),
            patch.object(gate, "default_head", return_value=BASE),
            patch.object(gate, "get") as read,
            patch("sys.argv", [str(Path(gate.__file__)), "--apply"]),
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertEqual(gate.main(), 1)
            with patch.dict(
                "os.environ",
                {"GITHUB_REF": "refs/heads/master", "AUTOMERGE_APP_SLUG": "other"},
            ):
                self.assertEqual(gate.main(), 1)
            read.assert_not_called()
