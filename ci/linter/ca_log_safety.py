#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Check direct CA-controlled member uses in C log calls.

This is a lexical guard, not C type checking, preprocessing or alias/taint
analysis. Complete calls in external conditional branches are inspected;
preprocessor directives inside a call fail closed as uninspectable. Comments
and literals are recognized before call matching; line splicing happens first.
"""

import sys
from dataclasses import dataclass
from pathlib import Path

# Request URL/response bytes: ngx_autocert_acme.h (url, body_out).
# Account: account_directory_done/register_done/set_nonce/post copy CA values.
# Order: directory_done/new_done/authz_done/poll_done/download_done copy CA
# endpoints and response bytes, without making them bounded log-safe values.
CA_FIELDS = frozenset(
    {
        "url",
        "body_out",
        "nonce",
        "kid",
        "new_nonce_url",
        "new_account_url",
        "post_url",
        "new_order_url",
        "order_url",
        "finalize_url",
        "authz_url",
        "challenge_url",
        "cert_url",
        "cert_chain",
    }
)
# These helpers cap and escape bytes. A similarly named identifier is not one.
SAFE_WRAPPERS = frozenset(
    {
        "ngx_autocert_acme_log_safe",
        "ngx_autocert_account_log_safe",
        "ngx_autocert_account_kid_log_safe",
    }
)
# Excluded: method is local GET/POST; host/uri pass acme_url_part_safe before
# non-debug logging; token is bounded base64url (order_token_safe), keyauth
# and dns_txt_value derive from it. Status/Retry-After are numeric, directory
# URLs/config paths are operator inputs. Member .len accesses expose no bytes.


@dataclass(frozen=True)
class Token:
    value: str
    line: int


class ScanError(ValueError):
    def __init__(self, line: int, message: str):
        super().__init__(message)
        self.line = line


def tokenize(source: str) -> list[Token]:
    """Lex C comments, escaped string/character literals, names and punctuation."""
    chars, lines = [], []
    i, line = 0, 1
    while i < len(source):
        if source.startswith("\\\n", i):
            i += 2
            line += 1
            continue
        chars.append(source[i])
        lines.append(line)
        line += source[i] == "\n"
        i += 1
    text = "".join(chars)
    tokens = []
    i = 0
    line_start = True
    in_directive = False
    macro_parameters = False
    while i < len(text):
        ch, start = text[i], i
        if ch.isspace():
            if ch == "\n":
                if in_directive:
                    tokens.append(Token("<directive-end>", lines[i]))
                    in_directive = False
                    macro_parameters = False
                line_start = True
            i += 1
            continue
        if text.startswith("//", i):
            end = text.find("\n", i + 2)
            i = len(text) if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                raise ScanError(lines[i], "unterminated C comment")
            if "\n" in text[i:end]:
                # A block comment is whitespace within a directive/header.
                line_start = True
            i = end + 2
            continue
        if line_start and (ch == "#" or text.startswith("%:", i)):
            tokens.append(Token("<directive>", lines[i]))
            in_directive = True
            macro_parameters = False
            i += 1 if ch == "#" else 2
            line_start = False
            continue
        line_start = False
        if ch in "\"'":
            i += 1
            while i < len(text) and text[i] != ch:
                if text[i] == "\n":
                    raise ScanError(lines[start], "newline in C literal")
                i += 2 if text[i] == "\\" else 1
            if i >= len(text):
                raise ScanError(lines[start], "unterminated C literal")
            # Keep a token boundary, but never expose literal contents as code.
            tokens.append(Token("<literal>", lines[start]))
            i += 1
            continue
        if ch.isascii() and (ch.isalpha() or ch == "_"):
            i += 1
            while (
                i < len(text)
                and text[i].isascii()
                and (text[i].isalnum() or text[i] == "_")
            ):
                i += 1
        else:
            i += 2 if text.startswith("->", i) else 1
        value = text[start:i]
        tokens.append(Token(value, lines[start]))
        if (
            len(tokens) >= 3
            and tokens[-3].value == "<directive>"
            and tokens[-2].value == "define"
        ):
            # Only an adjacent '(' belongs to a function-like macro header.
            macro_parameters = text.startswith("(", i)
            if not macro_parameters:
                tokens.append(Token("<macro-body>", lines[start]))
        elif macro_parameters and value == ")":
            tokens.append(Token("<macro-body>", lines[start]))
            macro_parameters = False
    return tokens


def grouping_context(tokens: list[Token], opening: int, strict: bool) -> bool:
    """Separate name grouping from call/control operands without C type lookup."""
    if opening == 0:
        return True
    previous = tokens[opening - 1].value
    if previous == ")":
        # A completed control condition starts a statement; other postfix
        # expressions may be calls, and a cast is ambiguous without type lookup.
        depth = 1
        for i in range(opening - 2, -1, -1):
            value = tokens[i].value
            depth += (value == ")") - (value == "(")
            if depth == 0:
                before = tokens[i - 1].value if i else ""
                if before in {"if", "while", "for", "switch"}:
                    return True
                return not strict and (
                    not before
                    or before in {"return", "else", "do"}
                    or not (before[0].isalnum() or before[0] == "_")
                )
        return False
    if previous in {"]", "}", "<literal>"}:
        return not strict and previous == "}"
    return previous in {"return", "else", "do"} or not (
        previous[0].isalnum() or previous[0] == "_"
    )


def call_opening(tokens: list[Token], name: int, *, strict: bool = False) -> int | None:
    """Find grouped/unary log calls; strict permits only direct-name grouping."""
    start, end = name, name + 1
    while end < len(tokens) and tokens[end].value == ")":
        # & and * preserve a known function designator. Require enclosing
        # grouping so binary expressions and passed function pointers do not
        # become calls. These forms never grant a safe-wrapper exemption.
        while not strict and start and tokens[start - 1].value in {"&", "*"}:
            start -= 1
        if start == 0 or tokens[start - 1].value != "(":
            return None
        start -= 1
        if not grouping_context(tokens, start, strict):
            return None
        end += 1
    if strict and start and tokens[start - 1].value in {".", "->"}:
        return None
    if end < len(tokens) and tokens[end].value == "(":
        return end
    return None


def call_end(tokens: list[Token], opening: int) -> int:
    """Balance C delimiters, never statement terminators inside comments/strings."""
    stack = []
    closing = {")": "(", "]": "[", "}": "{"}
    for i in range(opening, len(tokens)):
        value = tokens[i].value
        if value == "<directive>":
            raise ScanError(tokens[i].line, "preprocessor directive inside log call")
        if value in ("(", "[", "{"):
            stack.append(value)
        elif value in closing:
            if not stack or stack.pop() != closing[value]:
                raise ScanError(tokens[i].line, "mismatched delimiter in log call")
            if not stack:
                return i
        elif value == ";" and stack == ["("]:
            raise ScanError(tokens[i].line, "unfinished log call before semicolon")
    raise ScanError(tokens[opening].line, "unfinished log call at EOF")


def unwrapped_fields(tokens: list[Token], opening: int, end: int) -> set[str]:
    fields = set()
    i = opening + 1
    while i < end:
        value = tokens[i].value
        if value in SAFE_WRAPPERS:
            wrapper_opening = call_opening(tokens, i, strict=True)
            if wrapper_opening is not None:
                i = call_end(tokens, wrapper_opening) + 1
                continue
        if value in (".", "->") and tokens[i + 1].value in CA_FIELDS:
            field = tokens[i + 1].value
            # Logging a string's numeric length does not emit its bytes.
            if [t.value for t in tokens[i + 2 : i + 4]] != [".", "len"]:
                fields.add(field)
        i += 1
    return fields


def scan_source(source: str, filename: str) -> list[str]:
    tokens = tokenize(source)
    findings = []
    for i, token in enumerate(tokens[:-1]):
        name = token.value
        if not name.startswith("ngx_log_"):
            continue
        opening = call_opening(tokens, i)
        if opening is None:
            continue
        end = call_end(tokens, opening)
        if name.startswith("ngx_log_debug"):
            continue
        for field in sorted(unwrapped_fields(tokens, opening, end)):
            findings.append(
                f"{filename}:{token.line}: unwrapped CA-controlled field {field} "
                f"in {name} (use a bounded log-safe wrapper)"
            )
    return findings


def main(paths: list[str]) -> int:
    if not paths:
        print("lint-ca-log-safety: cannot inspect C: no input files")
        return 2
    status = 0
    for name in paths:
        try:
            source = Path(name).read_text(encoding="utf-8")
            findings = scan_source(source, name)
        except (OSError, UnicodeError, ScanError) as exc:
            print(f"{name}:{getattr(exc, 'line', 1)}: cannot inspect C: {exc}")
            status = 2
            continue
        for finding in findings:
            print(finding)
        if findings:
            status = max(status, 1)
    if status == 0:
        print("lint-ca-log-safety: no unwrapped retained CA fields in non-debug logs")
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
