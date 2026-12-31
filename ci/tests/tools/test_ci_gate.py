#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""ci-gate.py, and that ci.yml hands it every lane."""

import importlib.util
import pathlib
import re
import subprocess
import sys
import typing
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[3]
TOOL = ROOT / "ci/tools/ci-gate.py"
spec = importlib.util.spec_from_file_location("ci_gate", TOOL)
gate = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(gate)


def needs(selected, asan, lint="success"):
    """A needs context with one conditional lane."""
    return {
        "changes": {"result": "success", "outputs": {"source": selected}},
        "lint": {"result": lint, "outputs": {}},
        "asan": {"result": asan, "outputs": {}},
    }


class Verdict(unittest.TestCase):
    flags: typing.ClassVar = {"asan": "source"}

    def test_accepts(self):
        self.assertEqual(gate.verdict(needs("true", "success"), self.flags), [])
        self.assertEqual(gate.verdict(needs("false", "skipped"), self.flags), [])

    def test_refuses(self):
        for blob in (
            needs("true", "skipped"),  # selected, but did not run
            needs("true", "failure"),
            needs("true", "cancelled"),
            needs("false", "success"),  # ran although not selected: wrong `if:`
            needs("", "skipped"),  # change detection gave no answer
            needs("false", "skipped", lint="skipped"),
            needs("false", "skipped", lint="failure"),
        ):
            self.assertEqual(len(gate.verdict(blob, self.flags)), 1, blob)

    def test_failed_detection_is_red(self):
        blob = {
            "changes": {"result": "failure", "outputs": {}},
            "asan": {"result": "skipped"},
        }
        self.assertEqual(len(gate.verdict(blob, self.flags)), 2)

    def test_unusable_input(self):
        for text in ("", "not json", "[]", "{}"):
            done = subprocess.run(
                [TOOL], input=text, capture_output=True, text=True, check=False
            )
            self.assertEqual(done.returncode, 2, text)


class Workflow(unittest.TestCase):
    jobs: typing.ClassVar = yaml.safe_load(
        (ROOT / ".github/workflows/ci.yml").read_text()
    )["jobs"]

    def test_gate_needs_every_lane(self):
        # A job that needs only the gate repeats its verdict under an older name.
        # It must always run, because a skipped check counts as passed.
        repeats = {n: j for n, j in self.jobs.items() if j.get("needs") == "gate"}
        for name, job in repeats.items():
            with self.subTest(job=name):
                self.assertEqual(job["if"], "${{ always() }}")
                self.assertEqual(len(job["steps"]), 2)
                checkout, assertion = job["steps"]
                self.assertRegex(checkout["uses"], r"^actions/checkout@[0-9a-f]{40}$")
                self.assertIs(checkout["with"]["persist-credentials"], False)
                self.assertEqual(assertion["env"], {"GATE": "${{ needs.gate.result }}"})
                self.assertEqual(assertion["run"], 'test "$GATE" = success')
        self.assertEqual(
            set(self.jobs["gate"]["needs"]), set(self.jobs) - {"gate"} - set(repeats)
        )

    def test_flags_match_the_conditions(self):
        call = " ".join(s.get("run", "") for s in self.jobs["gate"]["steps"])
        flags = dict(re.findall(r"([\w-]+)=(\w+)", call.split("ci-gate.py", 1)[1]))
        used = {
            name: match.group(1)
            for name, job in self.jobs.items()
            if (
                match := re.search(
                    r"needs\.changes\.outputs\.(\w+)", str(job.get("if", ""))
                )
            )
        }
        self.assertEqual(flags, used)


if __name__ == "__main__":
    unittest.main()
