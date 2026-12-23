#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Reject a NULL passphrase callback in OpenSSL PEM read calls.

With a NULL callback OpenSSL prompts on the console for an encrypted block,
also when the block is meant to be a certificate, so an unattended process
blocks. Calls are matched on C tokens and may span lines. Callbacks passed
through a variable or a macro are not followed. NOLINT-nginx on the line with
the function name suppresses a call.
"""

import re
import sys
from pathlib import Path

from ca_log_safety import ScanError, tokenize

# Zero-based position of the callback argument.
FIXED = {
    "PEM_ASN1_read": 4,
    "PEM_ASN1_read_bio": 4,
    "PEM_bytes_read_bio": 5,
    "PEM_bytes_read_bio_secmem": 5,
    "PEM_do_header": 3,
}
# These take no callback: raw block reads and key parameters.
NO_CALLBACK = frozenset(
    {
        "PEM_read",
        "PEM_read_bio",
        "PEM_read_bio_ex",
        "PEM_read_bio_Parameters_ex",
    }
)
TYPED_READ = re.compile(r"PEM_(read|X509_INFO_read)(_\w+)?\Z")


def callback_index(name: str) -> int | None:
    if name in FIXED:
        return FIXED[name]
    if name in NO_CALLBACK or not TYPED_READ.match(name):
        return None
    # PEM_read[_bio]_TYPE(source, out, cb, u)
    return 2


def arguments(tokens, start):
    """Split the call whose '(' is tokens[start] at its top-level commas."""
    args, depth = [[]], 0
    for tok in tokens[start:]:
        if tok.value in ("(", "[", "{"):
            depth += 1
            if depth == 1:
                continue
        elif tok.value in (")", "]", "}"):
            depth -= 1
            if depth == 0:
                return args
        elif tok.value == "," and depth == 1:
            args.append([])
            continue
        args[-1].append(tok.value)
    raise ScanError(tokens[start].line, "unterminated call")


def is_null(arg) -> bool:
    """True for NULL or 0, also behind a cast or in parentheses.

    Without types, a call written "(get_cb)(0)" looks like a cast and is
    reported too; write get_cb(0).
    """
    while len(arg) > 1 and arg[0] == "(":
        depth, end = 1, 0
        while depth and end < len(arg) - 1:
            end += 1
            depth += {"(": 1, ")": -1}.get(arg[end], 0)
        # Drop a cast before a value, or the parentheses around one.
        arg = arg[end + 1 :] or arg[1:end]
    return arg in (["NULL"], ["0"])


def scan(source: str):
    tokens = tokenize(source)
    lines = source.split("\n")
    for i, tok in enumerate(tokens[:-1]):
        index = callback_index(tok.value)
        if index is None or tokens[i + 1].value != "(":
            continue
        args = arguments(tokens, i + 1)
        if (
            len(args) > index
            and is_null(args[index])
            and "NOLINT-nginx" not in lines[tok.line - 1]
        ):
            yield tok.line, tok.value


def main(paths) -> int:
    rc = 0
    for path in paths:
        try:
            source = Path(path).read_text(encoding="utf-8", errors="replace")
            for line, name in scan(source):
                print(
                    f"{path}:{line}: {name}() with a NULL passphrase callback;"
                    " pass ngx_http_autocert_no_passphrase_cb"
                )
                rc = max(rc, 1)
        except (OSError, ScanError) as exc:
            print(f"{path}: cannot inspect: {exc}", file=sys.stderr)
            rc = 2
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
