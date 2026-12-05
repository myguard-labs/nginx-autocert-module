"""Verify retry policy and dispatch against the nginx UTC error log."""

import datetime
import re
import sys
from typing import NamedTuple

DELAYS = (5, 10, 20)
ORDER = re.compile(r'(starting ACME order for|ACME order failed for) "([^"]+)"(?:$|, )')
BACKOFF_PREFIX = "backoff for name index"
BACKOFF = re.compile(r"backoff for name index ([0-9]+) fails:([0-9]+) until ([0-9]+)")
HEADER = re.compile(
    r"^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) "
    r"\[(notice|error|debug)\] ([0-9]+#[0-9]+): $"
)
START = "starting ACME order for"
FAIL = "ACME order failed for"
OTHER_ORDER = "other order"
LEVELS = {START: "notice", FAIL: "error", BACKOFF_PREFIX: "debug"}
SEQUENCE = (START, FAIL, BACKOFF_PREFIX) * len(DELAYS) + (START,)
INCOMPLETE = "missing or unordered bad-name order events or backoff records"


class Event(NamedTuple):
    stamp: int
    worker: str
    message: str


def event_kind(message, name):
    if message.startswith(BACKOFF_PREFIX):
        return BACKOFF_PREFIX
    order = ORDER.match(message)
    if order:
        return order[1] if order[2] == name else OTHER_ORDER
    return None


def parse_event(header, kind, message):
    match = HEADER.fullmatch(header)
    if not match or match[2] != LEVELS[kind]:
        raise ValueError("malformed bad-name event or backoff record")
    try:
        stamp = datetime.datetime.strptime(f"{match[1]} +0000", "%Y/%m/%d %H:%M:%S %z")
    except ValueError as exc:
        raise ValueError("malformed timestamp") from exc
    return Event(int(stamp.timestamp()), match[3], message)


def check_order(previous, event):
    if event.stamp < previous.stamp:
        raise ValueError("unordered bad-name timestamps")
    if event.worker != previous.worker:
        raise ValueError(
            "bad-name event or backoff record came from a different worker"
        )


def order_events(lines, name):
    # This fixture has one CA and serialized config-name orders. The driver
    # records backoff immediately after the named failure, before the next order.
    events = []
    for line in lines:
        header, _, message = line.rstrip("\n").partition("autocert: ")
        kind = event_kind(message, name)
        expected = SEQUENCE[len(events)]
        if kind is None or kind == OTHER_ORDER:
            if kind == OTHER_ORDER and expected == BACKOFF_PREFIX:
                raise ValueError(
                    "another order interrupted the bad-name backoff record"
                )
            continue
        event = parse_event(header, kind, message)
        if kind != expected:
            raise ValueError(INCOMPLETE)
        if events:
            check_order(events[-1], event)
        events.append(event)
        if len(events) == len(SEQUENCE):
            return events
    raise ValueError(INCOMPLETE)


def backoff_deadline(event, attempt, expected_delay):
    record = BACKOFF.fullmatch(event.message)
    if not record:
        raise ValueError("malformed backoff record")
    slot, count, deadline = map(int, record.groups())
    if count != attempt:
        raise ValueError(f"bad-name backoff failure count {count}, want {attempt}")
    delay = deadline - event.stamp
    if delay != expected_delay:
        raise ValueError(f"bad-name backoff policy {delay}s, want {expected_delay}s")
    return slot, deadline


def check(lines, name):
    events = order_events(lines, name)
    holds = []
    slot = None
    for attempt, delay in enumerate(DELAYS, start=1):
        start = 3 * attempt - 2
        failure, record, retry = events[start : start + 3]
        index, deadline = backoff_deadline(record, attempt, delay)
        if slot is not None and index != slot:
            raise ValueError("backoff record changed bad-name index")
        slot = index
        if retry.stamp < deadline:
            raise ValueError("bad-name retry started before its backoff deadline")
        holds.append(retry.stamp - failure.stamp)
    return holds


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as log:
            holds = check(log, sys.argv[2])
    except (OSError, ValueError, IndexError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    policy = " -> ".join(f"{delay}s" for delay in DELAYS)
    observed = " -> ".join(f"{hold}s" for hold in holds)
    print(f"✓ backoff policy {policy}, failure-to-next-start holds {observed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
