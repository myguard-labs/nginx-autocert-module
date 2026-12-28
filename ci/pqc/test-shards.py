#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Checks of the module-order scenario handling. Needs no build and no network."""

import importlib.util
import re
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
    """The matrix is 1..N, and the roster names exactly these shard jobs."""
    text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    job = text.split("\n  pqc-shard:\n")[1].split("\n  pqc-fixture:\n")[0]
    matrix = re.search(r"^        shard: \[([0-9, ]+)\]$", job, re.M)
    shards = [int(value) for value in matrix[1].split(",")]
    assert shards == list(range(1, len(shards) + 1)), shards
    assert "PQC_SHARD: ${{ matrix.shard }}/${{ strategy.job-total }}" in job
    roster = (ROOT / "ci/tools/dependabot_automerge.py").read_text(encoding="utf-8")
    listed = re.findall(r'"Experimental PQC shard \((\d+)\)"', roster)
    assert [int(value) for value in listed] == shards, (listed, shards)
    for name in re.findall(r"^    name: (.*PQC.*)$", text, re.M):
        if name != "Experimental PQC shard":
            assert f'"{name}"' in roster, ("job not in the roster", name)
    aggregate = text.split("\n  pqc-fixture:\n")[1].split("\n  pqc-package:\n")[0]
    for line in (
        "    name: Experimental PQC fixture",
        "    needs: pqc-shard",
        "    if: ${{ always() }}",
        "          SHARDS: ${{ needs.pqc-shard.result }}",
        '        run: test "$SHARDS" = success',
    ):
        assert line in aggregate.split("\n"), line


def main():
    if not __debug__:
        raise SystemExit("checks require assertions")
    check_scenario_handling()
    check_shards()
    check_workflow()
    print("PASS test-shards")


if __name__ == "__main__":
    main()
