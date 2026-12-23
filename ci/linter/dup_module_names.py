#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Fail when a module-level name is plainly assigned twice without a mention.

Only direct statements of the module body are compared. A function body counts
once its name, or a later base class name, is mentioned; a definition alone does
not clear a name, so a duplicate after an uncalled function is still reported.

Not seen: duplicates inside or across a compound statement, of a name that a
lambda, generator or reachable definition uses, or reads through globals().
Classes are followed by name, so a rebound class name keeps its old methods.
"""

import ast
import sys
from pathlib import Path

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
DEFINITIONS = (*FUNCTIONS, ast.ClassDef)


def mentions(*nodes):
    """Every identifier or string anywhere inside the nodes."""
    found = set()
    for node in filter(None, nodes):
        for item in ast.walk(node):
            for _, value in ast.iter_fields(item):
                for text in value if isinstance(value, list) else [value]:
                    if isinstance(text, str):
                        found.update(text.split("."))
    return found


def split_targets(targets):
    """Separate the plain names a statement binds from its other targets."""
    names, others = [], []
    todo = list(targets)
    while todo:
        target = todo.pop(0)
        if isinstance(target, (ast.Tuple, ast.List)):
            todo[:0] = target.elts
        elif isinstance(target, ast.Starred):
            todo.insert(0, target.value)
        elif isinstance(target, ast.Name):
            names.append(target)
        else:
            others.append(target)
    return names, others


class Module:
    def __init__(self):
        self.pending = {}  # name -> line of an assignment not yet mentioned
        self.bodies = {}  # definition name -> names its bodies mention
        self.live = set()  # names that running code has mentioned
        self.lazy = set()  # names a lambda or generator may read at any time
        self.heirs = {}  # base class or metaclass name -> classes using it
        self.hooked = set()  # classes that run code when they are subclassed

    def mention(self, names):
        todo = list(names)
        reached = set()
        while todo:
            item = todo.pop()
            if item not in reached:
                reached.add(item)
                todo += [*self.heirs.get(item, ()), *self.bodies.get(item, ())]
        self.live |= reached
        for name in names:
            self.pending.pop(name, None)

    def readable_later(self, name):
        """Whether a definition that code has mentioned may still read name."""
        todo = list(self.live)
        seen = set()
        while todo:
            item = todo.pop()
            if item not in seen:
                seen.add(item)
                todo.extend(self.bodies.get(item, ()))
        return name in self.lazy or any(name in self.bodies.get(d, ()) for d in seen)

    def statement(self, node):
        """Apply one module body statement and return its duplicates."""
        for item in ast.walk(node):
            if isinstance(item, (ast.Lambda, ast.GeneratorExp)):
                self.lazy |= mentions(item)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value:
            annotated = isinstance(node, ast.AnnAssign)
            names, others = split_targets([node.target] if annotated else node.targets)
            annotation = node.annotation if annotated else None
            self.mention(mentions(node.value, annotation, *others))
            found = []
            for target in names:
                first = self.pending.get(target.id)
                if target.id != "_" and first and not self.readable_later(target.id):
                    found.append((target.lineno, target.id, first))
                self.pending[target.id] = target.lineno
            return found
        if isinstance(node, DEFINITIONS):
            self.definition(node)
        else:
            self.mention(mentions(node))
        return []

    def definition(self, node):
        """The header runs now; function and method bodies may run later."""
        bases = []
        hooked = False
        decorated = bool(node.decorator_list)
        if isinstance(node, ast.ClassDef):
            bases = [*node.bases, *node.keywords]
            header = [*node.decorator_list, *bases]
            now, later = [], []
            for item in node.body:
                if isinstance(item, FUNCTIONS):
                    if item.name == "__init_subclass__":
                        self.hooked.add(node.name)
                    now += [*item.decorator_list, item.args, item.returns]
                    decorated = decorated or bool(item.decorator_list)
                    later += item.body
                else:
                    now.append(item)
            hooked = not self.hooked.isdisjoint(mentions(*bases))
            if hooked:
                self.hooked.add(node.name)
        else:
            header = [*node.decorator_list, node.args, node.returns]
            now, later = [], node.body
        self.bodies.setdefault(node.name, set()).update(mentions(*later))
        self.pending.pop(node.name, None)
        # The hook of a base class may call any method of the new class.
        self.mention(mentions(*header, *now, *(later if hooked else ())))
        # A decorator or hook may keep the definition and call it without naming it.
        if decorated or hooked:
            self.live.add(node.name)
        # Code that later names a base class may call an override.
        for name in mentions(*bases):
            self.heirs.setdefault(name, set()).add(node.name)


def check(source, filename):
    module = Module()
    return [
        f"{filename}:{line}: module-level name '{name}' assigned twice"
        f" (first assigned at line {first})"
        for node in ast.parse(source, filename).body
        for line, name, first in module.statement(node)
    ]


def main(paths):
    status = 0
    for name in paths:
        try:
            findings = check(Path(name).read_bytes(), name)
        except (OSError, SyntaxError, ValueError) as exc:
            print(f"{name}: cannot inspect: {exc}")
            status = 2
            continue
        for finding in findings:
            print(finding)
        if findings:
            status = max(status, 1)
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
