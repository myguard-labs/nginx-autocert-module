#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Keep e2e runs on one host away from each other's ports.

  port-lane.py claim --owner PID --first N --start PORT --size PORTS --lanes COUNT
  port-lane.py exclusive --port PORT -- COMMAND...

claim takes the first free block of ports, starting with block N, prints its
first port and holds it until process PID ends. The claim is a listener on the
last port of the block, so the kernel makes it atomic and drops it when the
process dies. A block with any other port in use, or that reaches the range for
outgoing connections, is not taken.

exclusive runs COMMAND while it holds PORT, and waits for another holder. It is
for the tests that need the real ports 80 and 443.
"""

import argparse
import contextlib
import errno
import os
import select
import socket
import subprocess
import sys
import time
from pathlib import Path

RANGE = Path("/proc/sys/net/ipv4/ip_local_port_range")
WAIT = 900


def listener(port):
    """A listening socket on PORT, or None. No SO_REUSEADDR: one holder only."""
    sock = socket.socket()
    try:
        sock.bind(("0.0.0.0", port))
        sock.listen(1)
    except OSError:
        sock.close()
        return None
    return sock


def in_use(port):
    for family, address in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                sock = socket.socket(family, kind)
            except OSError:
                continue  # no IPv6
            with contextlib.closing(sock):
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if kind == socket.SOCK_STREAM:
                    # Closed connections of an earlier run do not matter.
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind((address, port))
                except OSError as error:
                    if error.errno != errno.EADDRNOTAVAIL:  # IPv6 is off
                        return True
    return False


def claim(args):
    owner = os.pidfd_open(args.owner)
    floor = int(RANGE.read_text(encoding="ascii").split()[0])
    for step in range(args.lanes):
        start = args.start + (args.first + step) % args.lanes * args.size
        last = start + args.size - 1
        if last >= floor:
            print(f"port-lane: {start}-{last} is above {floor}", file=sys.stderr)
            continue
        guard = listener(last)
        if guard is None:
            print(f"port-lane: {start}-{last} belongs to a run", file=sys.stderr)
            continue
        busy = [port for port in range(start, last) if in_use(port)]
        if busy:
            print(f"port-lane: {start}-{last} has {busy} in use", file=sys.stderr)
            guard.close()
            continue
        print(start, flush=True)
        os.close(1)
        select.select([owner], [], [])
        return 0
    print("::error::port-lane: no free block of ports", file=sys.stderr)
    return 1


def exclusive(args):
    deadline = time.monotonic() + args.wait
    guard = listener(args.port)
    if guard is None:
        print(f"port-lane: waiting for port {args.port}", flush=True)
    while guard is None:
        if time.monotonic() > deadline:
            print(f"::error::port-lane: port {args.port} stayed in use")
            return 1
        time.sleep(0.5)
        guard = listener(args.port)
    with guard:
        status = subprocess.run(args.command, check=False).returncode
    return status if status >= 0 else 128 - status


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(required=True)
    sub = commands.add_parser("claim")
    for name in ("--owner", "--first", "--start", "--size", "--lanes"):
        sub.add_argument(name, type=int, required=True)
    sub.set_defaults(run=claim)
    sub = commands.add_parser("exclusive")
    sub.add_argument("--port", type=int, required=True)
    sub.add_argument("--wait", type=float, default=WAIT)
    sub.add_argument("command", nargs="+")
    sub.set_defaults(run=exclusive)
    args = parser.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
