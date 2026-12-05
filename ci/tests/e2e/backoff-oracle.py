"""Check failure-to-next-start holds in the nginx error log."""

import datetime
import re
import sys


def check(lines, name):
    event = re.compile(
        r"^([0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) "
        r"\[(?:notice|error)\] [0-9]+#[0-9]+: autocert: "
        r'(starting ACME order for|ACME order failed for) "'
        + re.escape(name)
        + r'"(?:$|, )'
    )
    target = re.compile(
        r'autocert: (?:starting ACME order for|ACME order failed for) "'
        + re.escape(name)
        + r'"(?:$|, )'
    )
    events = []
    for line in lines:
        line = line.rstrip("\n")
        if not target.search(line):
            continue
        match = event.match(line)
        if not match:
            raise ValueError("malformed bad-name event")
        try:
            stamp = datetime.datetime.strptime(match[1], "%Y/%m/%d %H:%M:%S")
        except ValueError as exc:
            raise ValueError("malformed timestamp") from exc
        events.append((match[2], stamp))
        if len(events) == 7:
            break
    expected = [
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
    ]
    if [kind for kind, _ in events] != expected:
        raise ValueError("missing or unordered bad-name order events")
    times = [stamp for _, stamp in events]
    if any(b < a for a, b in zip(times, times[1:], strict=False)):
        raise ValueError("unordered bad-name timestamps")
    holds = [
        (times[2] - times[1]).total_seconds(),
        (times[4] - times[3]).total_seconds(),
        (times[6] - times[5]).total_seconds(),
    ]
    if not (
        4 <= holds[0] <= 9
        and 9 <= holds[1] <= 14
        and holds[1] > holds[0]
        and 19 <= holds[2] <= 24
    ):
        raise ValueError(
            f"backoff holds {holds[0]:g}s -> {holds[1]:g}s -> {holds[2]:g}s "
            "outside expected 5s -> 10s -> 20s"
        )
    return holds


def main():
    try:
        with open(sys.argv[1], encoding="utf-8") as log:
            holds = check(log, sys.argv[2])
    except (OSError, ValueError, IndexError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    print(
        f"✓ failure-to-next-start holds {holds[0]:g}s -> {holds[1]:g}s -> {holds[2]:g}s"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
