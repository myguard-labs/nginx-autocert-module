#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""One verdict for the whole pull request run: `CI / gate`.

    toJSON(needs) | ci/tools/ci-gate.py JOB=FLAG...

JOB=FLAG says that JOB may be skipped only when the `changes` job answered
FLAG=false. Every job that is not named must have succeeded, so a lane added to
ci.yml without a flag is required, and a job skipped for any other reason (a
failed dependency, a typo in an `if:`) is red instead of silently green.

Exit: 0 every lane agrees, 1 at least one does not, 2 unusable input.
"""

import json
import sys


def verdict(needs, flags):
    """Return one line per lane whose result is not the expected one."""
    outputs = needs.get("changes", {}).get("outputs") or {}
    problems = [f"{job}: not in needs" for job in sorted(set(flags) - set(needs))]
    for job, entry in sorted(needs.items()):
        want = "success"
        if job in flags:
            selected = outputs.get(flags[job])
            if selected not in ("true", "false"):
                problems.append(f"{job}: changes gave no answer for {flags[job]}")
                continue
            want = "success" if selected == "true" else "skipped"
        if entry.get("result") != want:
            problems.append(f"{job}: expected {want}, got {entry.get('result')}")
    return problems


def main(argv):
    if any(a in ("-h", "--help") for a in argv):
        print(__doc__)
        return 0
    try:
        flags = dict(a.split("=", 1) for a in argv)
        needs = json.load(sys.stdin)
        problems = verdict(needs, flags)
    except (ValueError, AttributeError) as exc:
        print(f"ci-gate: unusable input: {exc}", file=sys.stderr)
        return 2
    if not needs:
        print("ci-gate: no lanes to judge", file=sys.stderr)
        return 2
    for line in problems:
        print(f"::error::{line}")
    if not problems:
        print(f"ci-gate: {len(needs)} lanes passed or were not affected")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
