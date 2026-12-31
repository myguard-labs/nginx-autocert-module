#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Checks of the module-order scenario handling. Needs no build and no network."""

import hashlib
import importlib.util
import os
import re
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SPEC = importlib.util.spec_from_file_location("order", HERE / "test-module-order.py")
order = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(order)


def check_scenario_handling():
    member = next(iter(order.ARI_BAD_WINDOW))
    for selected in (
        ["ari-bad-window-local", member],
        [member, "ari-bad-window-local"],
    ):
        expanded = order.expand_scenarios(selected)
        assert sorted(expanded) == sorted(order.ARI_BAD_WINDOW), expanded

    assert order.log_pids("a] 7#7: needle\nother\n", "needle") == [7]
    try:
        order.log_pids("needle without prefix", "needle")
    except AssertionError as error:
        assert "without a PID prefix" in str(error), error
    else:
        raise AssertionError("a log line without a PID was accepted")


def check_partition(shards, full):
    merged = [name for shard in shards for name in shard]
    missing = set(full) - set(merged)
    assert not missing, ("scenarios in no shard", sorted(missing))
    assert sorted(merged) == sorted(full), "a scenario runs twice or is unknown"


def check_shards():
    full = order.DEFAULT_SCENARIOS
    assert len(set(full)) == len(full), "scenario listed twice"
    for total in range(1, 10):
        check_partition(
            [order.shard_scenarios(k, total) for k in range(1, total + 1)], full
        )
    # The check itself must notice a scenario that no shard runs.
    short = [order.shard_scenarios(k, 3) for k in range(1, 4)]
    dropped = short[1].pop()
    try:
        check_partition(short, full)
    except AssertionError as error:
        assert dropped in str(error), error
    else:
        raise AssertionError("a dropped scenario went unnoticed")


def check_workflow():
    """The matrix in the workflow is 1..N."""
    text = (ROOT / ".github/workflows/pqc.yml").read_text(encoding="utf-8")
    job = text.split("\n  fixture:\n")[1].split("\n  package:\n")[0]
    matrix = re.search(r"^        shard: \[([0-9, ]+)\]$", job, re.M)
    shards = [int(value) for value in matrix[1].split(",")]
    assert shards == list(range(1, len(shards) + 1)), shards
    assert "PQC_SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}" in job
    workflow = text
    fixture_job = workflow.split("\n  fixture:\n", 1)[1].split("\n  package:", 1)[0]
    assert fixture_job.count("uses: actions/upload-artifact@") == 1
    assert fixture_job.count("name: pqc-completed-${{ matrix.shard }}") == 1
    assert "name: pqc-completed-${{ matrix.shard }}" in workflow
    assert "path: ${{ runner.temp }}/pqc-completed-${{ matrix.shard }}.txt" in workflow
    assert "name: pqc-completed-package" in workflow
    assert "path: ${{ runner.temp }}/pqc-completed-package.txt" in workflow
    assert "needs: [fixture, package]" in workflow
    assert "if: ${{ !cancelled() }}" in workflow
    assert "FIXTURE_RESULT: ${{ needs.fixture.result }}" in workflow
    assert "PACKAGE_RESULT: ${{ needs.package.result }}" in workflow
    assert (
        'test "$FIXTURE_RESULT" = success && test "$PACKAGE_RESULT" = success'
        in workflow
    )
    assert "PQC_COMPLETION_REQUIRED: '1'" in workflow
    package_job = workflow.split("\n  package:\n", 1)[1]
    package_job = package_job.split("\n  acceptance:", 1)[0]
    assert "needs: fixture" not in package_job

    return shards


def check_completed(manifests, required, identities=None):
    completed = []
    for path in manifests:
        rows = Path(path).read_text(encoding="utf-8").splitlines()
        if identities is not None and any(
            row.partition(":")[0] != identities[Path(path)] for row in rows
        ):
            raise AssertionError(f"incorrect artifact identity: {path}")
        completed.extend(rows)
    seen = {identity: set() for identity in required}
    for row in completed:
        identity, separator, name = row.partition(":")
        if not separator or identity not in seen or name not in required[identity]:
            raise AssertionError(f"invalid completion row: {row}")
        seen[identity].add(name)
    missing = {
        identity: sorted(names - seen[identity]) for identity, names in required.items()
    }
    missing = {identity: names for identity, names in missing.items() if names}
    duplicates = sorted({name for name in completed if completed.count(name) > 1})
    if missing or duplicates:
        raise AssertionError(
            f"completion mismatch: missing={missing}, duplicates={duplicates}"
        )


# The functional fixture owns this complete scenario inventory. These strict
# cases are separate explicit invocations and must also produce completion.
DEFAULT_COUNT = 368
DEFAULT_SORTED_SHA256 = (
    "d5c2544172098fb9a6d9fe653b416cd56b3d377d520269124f54d95522c225c8"
)
REQUIRED_CASES = {
    "fixture": set(order.DEFAULT_SCENARIOS)
    | {
        "pq-strict-order",
        "pq-select-strict",
        "pq-strict-routing",
        "pq-strict-credentials",
        "pq-strict-lifecycle",
        "pq-strict-separate-listeners",
    },
    "package": {"pq-select", "pq-strict-landmark", "pq-strict-routing"},
}


def main():
    if not __debug__:
        raise SystemExit("checks require assertions")
    check_scenario_handling()
    check_shards()
    shards = check_workflow()
    census = "\n".join(sorted(order.DEFAULT_SCENARIOS)) + "\n"
    assert len(order.DEFAULT_SCENARIOS) == DEFAULT_COUNT
    assert hashlib.sha256(census.encode()).hexdigest() == DEFAULT_SORTED_SHA256
    # Validate that the independent acceptance inventory is still supplied by
    # the fixture scenario list, while runtime completion uses this inventory.
    if os.environ.get("PQC_COMPLETION_REQUIRED") == "1":
        directory = os.environ.get("PQC_COMPLETION_DIR")
        if not directory:
            raise AssertionError("required completion mode needs an artifact directory")
        names = [f"pqc-completed-{shard}" for shard in shards] + [
            "pqc-completed-package"
        ]
        manifests = [Path(directory) / name / f"{name}.txt" for name in names]
        if any(not path.is_file() for path in manifests):
            raise AssertionError(
                "every configured shard and package manifest is required"
            )
        if any(path.stat().st_size == 0 for path in manifests):
            raise AssertionError(
                "every configured shard and package manifest must be nonempty"
            )
        identities = {path: "fixture" for path in manifests[:-1]}
        identities[manifests[-1]] = "package"
        check_completed(manifests, REQUIRED_CASES, identities)
    elif os.environ.get("PQC_COMPLETION_MANIFESTS"):
        check_completed(
            os.environ["PQC_COMPLETION_MANIFESTS"].split(":"), REQUIRED_CASES
        )
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "completion"
        expected = {"fixture": {"ari-429-hold"}, "package": {"pq-select"}}
        path.write_text("fixture:ari-429-hold\npackage:pq-select\n", encoding="utf-8")
        check_completed([str(path)], expected)
        path.write_text(
            "fixture:ari-429-hold\npackage:pq-select\nfixture:extra\n",
            encoding="utf-8",
        )
        try:
            check_completed([str(path)], expected)
        except AssertionError as error:
            assert "fixture:extra" in str(error), error
        else:
            raise AssertionError("malformed extra completion row passed")
        path.write_text("package:pq-select\n", encoding="utf-8")
        try:
            check_completed([str(path)], expected)
        except AssertionError as error:
            assert "ari-429-hold" in str(error), error
        else:
            raise AssertionError("omitted required case passed completion gate")

        fixture_path = Path(temp) / "fixture-artifact"
        package_path = Path(temp) / "package-artifact"
        fixture_path.write_text("fixture:ari-429-hold\n", encoding="utf-8")
        package_path.write_text("package:pq-select\n", encoding="utf-8")
        identities = {fixture_path: "fixture", package_path: "package"}
        check_completed([fixture_path, package_path], expected, identities)
        fixture_path.write_text("package:pq-select\n", encoding="utf-8")
        package_path.write_text("fixture:ari-429-hold\n", encoding="utf-8")
        try:
            check_completed([fixture_path, package_path], expected, identities)
        except AssertionError as error:
            assert "incorrect artifact identity" in str(error), error
        else:
            raise AssertionError("swapped complete artifacts passed identity gate")
    print("PASS test-shards")


if __name__ == "__main__":
    main()
