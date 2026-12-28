#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""One HTTP/3 GET to 127.0.0.1 over "openssl s_client -quic".

Usage: h3-get.py PORT AUTHORITY PATH. Prints the body, a newline, the status.
No SNI is sent, so only :authority selects the virtual server.  The request
is a single HEADERS frame using the QPACK static table and plain literals.
"""

import os
import select
import subprocess
import sys
import time


def pint(value, bits, first=0):
    """Prefixed integer (RFC 7541 5.1) on top of the pattern bits."""
    top = (1 << bits) - 1
    if value < top:
        return bytes([first | value])
    out = bytearray([first | top])
    value -= top
    while value >= 128:
        out.append(value % 128 + 128)
        value //= 128
    out.append(value)
    return bytes(out)


def varint(value):
    """QUIC variable-length integer, up to two bytes."""
    if value < 64:
        return bytes([value])
    return (0x4000 | value).to_bytes(2, "big")


def read_pint(buf, pos, bits):
    top = (1 << bits) - 1
    value = buf[pos] & top
    pos += 1
    if value == top:
        shift = 0
        while True:
            value += (buf[pos] & 127) << shift
            shift += 7
            pos += 1
            if not buf[pos - 1] & 128:
                break
    return value, pos


def read_varint(buf, pos):
    size = 1 << (buf[pos] >> 6)
    if pos + size > len(buf):
        raise IndexError
    value = int.from_bytes(buf[pos : pos + size], "big")
    return value & ((1 << (size * 8 - 2)) - 1), pos + size


def read_fields(block):
    """Status and content-length from a field section without dynamic table.

    nginx sends both as static table references with raw digit values; every
    other field is only skipped over.
    """
    status = length = None
    pos = 2  # required insert count, delta base
    while pos < len(block):
        first = block[pos]
        index = value = None
        if first & 0xC0 == 0xC0:  # indexed, static
            index, pos = read_pint(block, pos, 6)
        elif first & 0xD0 == 0x50:  # literal value, static name
            index, pos = read_pint(block, pos, 4)
            size, start = read_pint(block, pos, 7)
            value = block[start : start + size]
            pos = start + size
        elif first & 0xE0 == 0x20:  # literal name and value
            size, pos = read_pint(block, pos, 3)
            size, pos = read_pint(block, pos + size, 7)
            pos += size
        else:
            sys.exit(f"h3-get: unexpected field line 0x{first:02x}")
        if index == 25:  # :status 200, or the name for another code
            status = 200 if value is None else int(value)
        elif index == 4:  # content-length, "0" when indexed
            length = 0 if value is None else int(value)
    return status, length


def parse(buf):
    """(status, body) once the whole response is in buf, else None."""
    status = length = None
    body = b""
    pos = 0
    try:
        while pos < len(buf):
            kind, pos = read_varint(buf, pos)
            size, pos = read_varint(buf, pos)
            if pos + size > len(buf):
                break
            if kind == 1:
                status, length = read_fields(buf[pos : pos + size])
            elif kind == 0:
                body += buf[pos : pos + size]
            pos += size
    except IndexError:
        return None
    if status is None or length is None or len(body) < length:
        return None
    return status, body


def exchange(cmd, request):
    """One connection: (parsed response or None, raw bytes, stderr)."""
    with subprocess.Popen(
        cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as proc:
        buf = b""
        result = None
        deadline = time.monotonic() + 10
        try:
            proc.stdin.write(request)
            proc.stdin.flush()
            while result is None:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    break
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                buf += chunk
                result = parse(buf)
        finally:
            proc.kill()
        return result, buf, proc.stderr.read().decode(errors="replace")


def main():
    port, authority, path = sys.argv[1], sys.argv[2].encode(), sys.argv[3].encode()
    # :method GET and :scheme https (indexed), then :authority and :path.
    fields = b"\x00\x00\xd1\xd7"
    fields += b"\x50" + pint(len(authority), 7) + authority
    fields += b"\x51" + pint(len(path), 7) + path
    request = b"\x01" + varint(len(fields)) + fields

    cmd = ["openssl", "s_client", "-quiet", "-quic", "-alpn", "h3"]
    cmd += ["-noservername", "-connect", f"127.0.0.1:{port}"]
    # When the server's control stream arrives before s_client has written, it
    # takes that receive-only stream as its default one and the write fails.
    # The request was not sent then, so a new connection is safe.
    for _ in range(10):
        result, buf, errors = exchange(cmd, request)
        if result is not None or "stream recv only" not in errors:
            break
    if result is None:
        sys.exit(f"h3-get: no complete response, got {buf!r}\n{errors}")
    sys.stdout.buffer.write(result[1] + b"\n" + str(result[0]).encode())


if __name__ == "__main__":
    main()
