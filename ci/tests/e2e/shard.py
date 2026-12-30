#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Divide the e2e tasks over shards, and check that the shards ran them all.

  shard.py plan INDEX/COUNT WEIGHTS < tasks    print the tasks of one shard
  shard.py check RECORDS... < tasks            compare the shard records

The tasks are the lines of `run-all.sh --list`. WEIGHTS holds "seconds<TAB>task"
lines, the format of the timings file that run-all.sh writes. A record is what
run-all.sh writes to AC_E2E_RECORD: "shard<TAB>index<TAB>count", then one
"verdict<TAB>seconds<TAB>task" line per task.
"""

import re
import sys
from pathlib import Path


class Failure(Exception):
    """The division or the records are wrong."""


def read_tasks(lines):
    tasks = [line for line in (raw.rstrip("\n") for raw in lines) if line]
    if not tasks:
        raise Failure("the task list is empty")
    double = sorted({task for task in tasks if tasks.count(task) > 1})
    if double:
        raise Failure(f"task listed twice: {', '.join(double)}")
    return tasks


def read_weights(path):
    weights = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        seconds, tab, task = line.partition("\t")
        if not tab or not task or not re.fullmatch(r"[0-9]+", seconds):
            raise Failure(f"{path}: bad line {line!r}")
        if task in weights:
            raise Failure(f"{path}: {task} has two weights")
        weights[task] = int(seconds)
    return weights


def plan(tasks, weights, count):
    """Longest task first, each onto the shard with the least work so far."""
    known = [weights[task] for task in tasks if task in weights]
    # A task without a measurement counts as an average one.
    default = round(sum(known) / len(known)) if known else 1
    cost = {task: weights.get(task, default) for task in tasks}
    shards = [set() for _ in range(count)]
    load = [0] * count
    for task in sorted(tasks, key=lambda name: (-cost[name], name)):
        target = load.index(min(load))
        shards[target].add(task)
        load[target] += cost[task]
    # Inside a shard the declared order stays.
    return [[task for task in tasks if task in shard] for shard in shards], load


def parse_shard(text):
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", text)
    if not match or int(match[1]) > int(match[2]):
        raise Failure(f"bad shard {text!r}, expected INDEX/COUNT such as 1/3")
    return int(match[1]), int(match[2])


def command_plan(shard, weights_path):
    index, count = parse_shard(shard)
    tasks = read_tasks(sys.stdin)
    weights = read_weights(weights_path)
    for task in weights:
        if task not in tasks:
            print(f"shard.py: weight for unknown task {task}", file=sys.stderr)
    for task in tasks:
        if task not in weights:
            print(f"shard.py: no weight for {task}, using average", file=sys.stderr)
    shards, load = plan(tasks, weights, count)
    print(f"shard.py: expected seconds per shard: {load}", file=sys.stderr)
    for task in shards[index - 1]:
        print(task)


def read_record(path):
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    head = lines[0].split("\t") if lines else []
    if len(head) != 3 or head[0] != "shard":
        raise Failure(f"{path}: not a shard record")
    shard = parse_shard(f"{head[1]}/{head[2]}")
    rows = [line.split("\t") for line in lines[1:]]
    if any(len(row) != 3 for row in rows):
        raise Failure(f"{path}: incomplete record")
    return shard, rows


def check(tasks, records):
    """Return every reason why these records are not one full, green run."""
    problems = []
    if not records:
        return ["no shard record at all"]
    counts = {count for (_, count), _ in records}
    if len(counts) != 1:
        return [f"records of different divisions: {sorted(counts)}"]
    count = counts.pop()
    indexes = [index for (index, _), _ in records]
    for index in range(1, count + 1):
        if indexes.count(index) != 1:
            problems.append(
                f"shard {index}/{count} has {indexes.count(index)} records, expected 1"
            )
    ran = {}
    for (index, _), rows in records:
        for verdict, _, task in rows:
            ran.setdefault(task, []).append(index)
            if verdict not in ("pass", "skip"):
                problems.append(f"{task}: {verdict} in shard {index}")
    for task in tasks:
        if task not in ran:
            problems.append(f"{task}: ran in no shard")
    for task, where in ran.items():
        if len(where) > 1:
            problems.append(f"{task}: ran {len(where)} times, in shards {where}")
        if task not in tasks:
            problems.append(f"{task}: unknown task")
    return problems


def command_check(paths):
    tasks = read_tasks(sys.stdin)
    records = [read_record(path) for path in paths]
    problems = check(tasks, records)
    if problems:
        raise Failure("\n".join(problems))
    for (index, count), rows in sorted(records):
        seconds = sum(int(row[1]) for row in rows)
        print(f"shard {index}/{count}: {len(rows)} tasks, {seconds}s")
        for verdict, _, task in rows:
            if verdict == "skip":
                print(f"  skipped: {task}")
    print(f"all {len(tasks)} tasks ran exactly once")


def main(args):
    try:
        if len(args) == 3 and args[0] == "plan":
            command_plan(args[1], args[2])
        elif args and args[0] == "check":
            command_check(args[1:])
        else:
            sys.exit(__doc__)
    except (Failure, OSError, ValueError) as error:
        for line in str(error).splitlines():
            print(f"::error::shard.py: {line}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
