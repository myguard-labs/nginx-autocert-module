#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Controls for the duplicate module-level assignment check."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import dup_module_names as guard

ROOT = Path(__file__).resolve().parents[2]

DUPLICATES = {
    "plain": ("X = 1\nX = 2\n", 2, 1),
    "annotated": ("X: int = 1\nX: int = 2\n", 2, 1),
    "unpacked": ("X = 1\nY, *X = 2, 3\n", 2, 1),
    "unused function body": ("X = 1\ndef f():\n    return X\nX = 2\n", 4, 1),
    "unrelated compound": ("X = 1\nif a:\n    y = 2\nX = 2\n", 4, 1),
    # The shape that led to this check: a handler class reads the table.
    "handler class between": (
        "X = 1\nclass H(Base):\n    def m(self):\n        return X\nX = 2\n",
        5,
        1,
    ),
}

# Real duplicates that the simple rule leaves alone.
MISSED = {
    "branch-local read": "X = 1\nif a:\n    X = 2\n    print(X)\nX = 3\n",
    "same branch": "if a:\n    X = 1\n    X = 2\n",
    "after with": "with a:\n    X = 1\nX = 2\n",
}

ALLOWED = {
    "if branches": "if a:\n    X = 1\nelif b:\n    X = 2\nelse:\n    X = 3\n",
    "try branches": "try:\n    X = 1\nexcept E:\n    X = 2\n",
    "conditional override": "X = 1\nif a:\n    X = 2\n",
    "try override": "X = None\ntry:\n    X = f()\nexcept E:\n    pass\n",
    "throwaway": "_, a, _ = f()\n_, b = g()\n",
    "augmented": "X = 1\nX += 1\n",
    "after augmented": "X = 1\nX += 1\nX = 2\n",
    "self read": "X = 1\nX = f(X)\n",
    "read between": "X = 1\nprint(X)\nX = 2\n",
    "read in branch": "X = 1\nif a:\n    f(X)\nX = 2\n",
    "attribute write": "X = f()\nX.y = 1\nX = 2\n",
    "called function": "X = 1\ndef f():\n    return X\nf()\nX = 2\n",
    "called twice": "X = 1\ndef f():\n    return X\nf()\nX = 2\nf()\nX = 3\n",
    "indirect call": (
        "def g():\n    return f()\nh = g\ndef f():\n    return X\nX = 1\nh()\nX = 2\n"
    ),
    "method call": (
        "class C:\n    def m(self):\n        return X\no = C()\nX = 1\no.m()\nX = 2\n"
    ),
    "base call": (
        "class H(Base):\n    def m(self):\n        return X\nX = 1\nBase.run()\nX = 2\n"
    ),
    "grandchild override": (
        "class A(Base):\n    pass\nclass B(A):\n    def m(self):\n"
        "        return X\nX = 1\nBase.run()\nX = 2\n"
    ),
    "subclass hook call": (
        "class A:\n    def __init_subclass__(cls):\n        cls.m()\n"
        "class B(A):\n    pass\n"
        "X = 1\nclass C(B):\n    def m():\n        return X\nX = 2\n"
    ),
    "subclass hook registry": (
        "class A:\n    def __init_subclass__(cls):\n        R.append(cls)\n"
        "class C(A):\n    def m():\n        return X\n"
        "X = 1\nrun()\nX = 2\n"
    ),
    "base call in function": (
        "class H(Base):\n    def m(self):\n        return X\n"
        "def f():\n    Base.run()\nX = 1\nf()\nX = 2\n"
    ),
    "decorated function": ("@register\ndef f():\n    return X\nX = 1\nrun()\nX = 2\n"),
    "decorated method": (
        "class C:\n    @register\n    def m(self):\n        return X\n"
        "X = 1\nrun()\nX = 2\n"
    ),
    "lambda": "g = lambda: X\nX = 1\ng()\nX = 2\n",
    "class body read": "X = 1\nclass C:\n    y = X\nX = 2\n",
    "annotation first": "X: int\nX = 1\n",
    "annotation after": "X = 1\nX: int\n",
    "deleted": "X = 1\ndel X\nX = 2\n",
    "local scopes": "X = 1\ndef f():\n    X = 2\n    X = 3\n",
    "while test": "X = True\nwhile X:\n    X = step()\nX = False\n",
    "try finally": ("try:\n    X = 1\n    run()\n    X = 0\nfinally:\n    report(X)\n"),
    "suppress": "X = None\nwith contextlib.suppress(KeyError):\n    X = f()\n",
    "case guard": (
        "X = 10\nmatch size:\n    case n if n > X:\n        reject()\nX = 20\n"
    ),
    "method default": (
        "X = 3\nclass C:\n    def get(self, retries=X):\n        pass\nX = 5\n"
    ),
    "global augmented": ("X = 0\ndef add():\n    global X\n    X += 1\nadd()\nX = 0\n"),
}


class DuplicateNameTests(unittest.TestCase):
    def test_duplicates_fail(self):
        for label, (source, line, first) in DUPLICATES.items():
            with self.subTest(label):
                self.assertEqual(
                    guard.check(source, "f.py"),
                    [
                        (
                            f"f.py:{line}: module-level name 'X' assigned twice"
                            f" (first assigned at line {first})"
                        )
                    ],
                )

    def test_allowed_forms(self):
        for label, source in ALLOWED.items():
            if label == "case guard" and sys.version_info < (3, 10):
                continue
            with self.subTest(label):
                self.assertEqual(guard.check(source, "f.py"), [])

    def test_documented_misses(self):
        for label, source in MISSED.items():
            with self.subTest(label):
                self.assertEqual(guard.check(source, "f.py"), [])

    def test_unparsable_is_not_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "bad.py")
            path.write_text("X = (\n", encoding="utf-8")
            self.assertEqual(guard.main([str(path)]), 2)

    def test_lint_python_fails_on_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "dup.py")
            path.write_text("X = 1\nX = 2\n", encoding="utf-8")
            result = subprocess.run(
                ["bash", "ci/linter/lint-python.sh", str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("(first assigned at line 1)", result.stdout)


if __name__ == "__main__":
    unittest.main()
