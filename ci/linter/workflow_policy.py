#!/usr/bin/env python3
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
"""Repo-policy checks over .github/workflows/ that no off-the-shelf linter makes.

    ci/linter/workflow_policy.py runners     runner trust boundary + pool labels
    ci/linter/workflow_policy.py ports       per-job test port bands
    ci/linter/workflow_policy.py docs        .github/CI.md <-> workflows drift
    ci/linter/workflow_policy.py cadence     called workflows have no own trigger
    ci/linter/workflow_policy.py secrets     typed per-member secrets, no inherit
    ci/linter/workflow_policy.py schedules   scheduled failures reach the notifier
    ci/linter/workflow_policy.py inputs      numbers of a manual run go through fromJSON

Each subcommand is wrapped by a ci/linter/lint-*.sh so run-all.sh picks it up by
glob and a human can select it with LINT_ONLY. Exit: 0 clean, 1 findings,
2 could not run.

WHY THESE ARE NOT actionlint OR zizmor RULES. Both of those read a workflow
against GENERAL knowledge -- syntax, and a catalogue of known attack shapes.
The checks here encode facts about THIS repo that no general tool can know:
which runner selector is approved, that the runners are persistent and shared
with package builds, which port band each job owns, which files document the
pipeline, that ci.yml and ci-deep.yml start everything else, and that a member's
secret surface is declared at the member. They are the checks that go red when a
NEW workflow is added without the property every existing one happens to have --
the case where
copying an existing file is the only thing standing between the repo and a
regression, and nothing enforces the copy.
"""

from __future__ import annotations

import os
import pathlib
import re
import sys
import urllib.parse

try:
    import yaml
except ModuleNotFoundError:  # pragma: no cover - exercised by the selftest doc
    print(
        "workflow_policy: PyYAML not installed (apt-get install python3-yaml).\n"
        "  Refusing to run rather than degrading to a regex scan: every check\n"
        "  here was bypassable by VALID YAML while it parsed workflows by\n"
        "  regex, which is the vacuous-gate shape this file exists to prevent.",
        file=sys.stderr,
    )
    raise SystemExit(2) from None

# WORKFLOW_POLICY_ROOT points the checks at a fixture tree instead of the repo.
# It exists so ci/linter/selftest.sh can assert the FAILING direction of every
# check against a committed, readable fixture -- rather than by planting a file
# in the live .github/workflows/ and hoping the cleanup runs. A check whose red
# path is never exercised is indistinguishable from one that cannot go red.
ROOT = pathlib.Path(
    os.environ.get("WORKFLOW_POLICY_ROOT")
    or pathlib.Path(__file__).resolve().parents[2]
)
WORKFLOWS = ROOT / ".github" / "workflows"
ACTIONS = ROOT / ".github" / "actions"


class PolicyError(Exception):
    """Could not run the check (exit 2) -- never confused with "clean"."""


# The pool label lives in the POOL variable, with a hosted fallback where it is not
# set. A pull request from a fork gets a hosted runner, as long as it leaves the
# workflows alone: GitHub runs its copy of them. So the approval setting for fork
# pull requests must be "all external contributors", and a reviewer reads the
# workflow changes before approving. `pull_request_target` stays forbidden below.
APPROVED_SELECTOR = (
    "${{ fromJSON(!github.event.pull_request.head.repo.fork && vars.POOL"
    " || '[\"ubuntu-latest\"]') }}"
)

# GitHub-hosted jobs never select the pool, so they need no selector.
HOSTED = re.compile(r"(?:ubuntu-(?:latest|[0-9]+\.[0-9]+)|windows-latest)")

# The runtime driver. A job that starts it is a "runtime-bearing" job and owes
# the port-band declaration checked below.
RUNTIME_DRIVER = "ci/tools/test_runtime.py"

# The band verifier, and everything that BINDS the band. The ordering check
# below needs both: a verify step is only a guard for the binders that come
# after it, and `prove` is a binder even though it is not the runtime driver.
BAND_VERIFIER = "ci/tools/max-port.sh"
# Word-bounded on purpose: a bare "prove" substring also matches `approve`,
# `improve` and `prover`, and a run block that merely says "improve the fixture"
# is not a binder. A shell comment inside a run block still counts -- treating a
# commented-out binder as absent is the safe direction here, since the finding is
# about the step that DOES bind.
BINDERS = (
    re.escape(RUNTIME_DRIVER),
    r"(?<![\w./-])prove(?![\w./-])",
    re.escape("ci/tools/coverage.sh"),
)
BINDER_RE = re.compile("|".join(BINDERS))


def workflows() -> list[pathlib.Path]:
    """Every workflow file, BOTH extensions.

    GitHub reads `*.yml` and `*.yaml` alike. Globbing one of them made all three
    checks below skip a `.yaml` workflow entirely -- an undocumented, unchecked,
    possibly self-hosted PR entry point that reported clean.
    """
    return sorted(
        [*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")],
        key=lambda p: p.name,
    )


def actions() -> list[pathlib.Path]:
    """Every composite action file, BOTH extensions.

    Composite actions (.github/actions/**/action.yml) can declare and use
    port bindings just as workflows do. Consistent port band uniqueness
    requires checking both.

    Sorted by full path, not `p.name`: every composite action file is named
    `action.yml`, so a `name`-keyed sort leaves every key equal and Python's
    stable sort just preserves raw glob (filesystem) order -- undefined
    across machines, so error messages that name two actions by ordinal
    position ("first ... and second ...") would flip depending on which box
    ran the check.
    """
    return sorted(
        [*ACTIONS.glob("**/action.yml"), *ACTIONS.glob("**/action.yaml")],
    )


def load(path: pathlib.Path) -> dict:
    """Parse a workflow. A file that will not parse is exit 2, never clean."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path.name}: unparsable YAML: {exc}") from exc
    if not isinstance(doc, dict):
        raise PolicyError(f"{path.name}: top level is not a mapping")
    return doc


def events(doc: dict) -> set[str]:
    """The trigger names, from any of the three legal `on:` spellings.

    `on: [pull_request]`, `on: pull_request` and the indented mapping form mean
    exactly the same thing to GitHub. Only the mapping form was recognised
    before, so the two others walked past the runner-trust check.

    PyYAML resolves the bare key `on` to the boolean True (YAML 1.1 truthiness),
    so the True key is where the node actually lands unless it was quoted.
    """
    node = doc.get("on", doc.get(True))
    if isinstance(node, str):
        return {node}
    if isinstance(node, list):
        return {str(e) for e in node}
    if isinstance(node, dict):
        return {str(k) for k in node}
    return set()


def jobs(doc: dict) -> list[tuple[str, dict]]:
    """(name, node) for every job. A non-mapping `jobs:` yields nothing."""
    node = doc.get("jobs")
    if not isinstance(node, dict):
        return []
    return [(str(k), v) for k, v in node.items() if isinstance(v, dict)]


def selector(node) -> str:
    """Render a `runs-on:` node back to one comparable string.

    The list and mapping forms are rendered rather than flattened so that a
    `runs-on: [self-hosted, builder02]` fails the membership test as ONE finding
    naming the whole selector, instead of one confusing finding per label.
    """
    if isinstance(node, str):
        return node.strip()
    if isinstance(node, list):
        return "[" + ", ".join(selector(v) for v in node) + "]"
    if isinstance(node, dict):
        return "{" + ", ".join(f"{k}: {selector(v)}" for k, v in node.items()) + "}"
    return str(node)


def report(name: str, errors: list[str], ok_msg: str) -> int:
    if errors:
        print(f"{name}: {len(errors)} finding(s)", file=sys.stderr)
        for e in errors:
            print(f"  {e}", file=sys.stderr)
        return 1
    print(f"{name}: {ok_msg}")
    return 0


# --------------------------------------------------------------------------
# runners


# One `${{ ... }}` up to its real end: a `}` or `}}` inside a quoted string does
# not close it. `''` is an escaped quote, which reads here as two strings.
EXPRESSION_RE = re.compile(r"\$\{\{((?:'[^']*'|\}(?!\})|[^'}])*)\}\}")
STRING_RE = re.compile(r"'[^']*'")
# `github.event['inputs']` is `github.event.inputs`.
INDEX_RE = re.compile(r"\s*\[\s*'([\w-]+)'\s*\]")
# Context names are case-insensitive. A property that happens to be called
# `inputs` is not the context, except `github.event.inputs`.
INPUTS_RE = re.compile(r"(?<![\w.-])(?:github\.event\.)?inputs(?![\w-])", re.IGNORECASE)


def _expands_inputs(run: str) -> bool:
    return any(
        INPUTS_RE.search(STRING_RE.sub("''", INDEX_RE.sub(r".\1", body)))
        for body in EXPRESSION_RE.findall(run)
    )


def _inputs_in_run() -> list[str]:
    """`${{ inputs.* }}` inside a composite action's `run:` is pasted into the
    script before the shell parses it. It has to travel through `env:`."""
    errors: list[str] = []
    for path in actions():
        runs = load(path).get("runs") or {}
        for index, run in enumerate(_steps(runs), 1):
            if _expands_inputs(run):
                errors.append(
                    f"{path.relative_to(ROOT)}: step {index} expands inputs "
                    "inside run: -- pass the value through env:"
                )
    return errors


def check_runners() -> int:
    errors: list[str] = []
    for path in workflows():
        doc = load(path)
        trigger = events(doc)

        # pull_request_target runs with the BASE repo's secrets against the
        # HEAD's code. There is no configuration of it that is safe here, so it
        # is refused outright rather than conditioned.
        if "pull_request_target" in trigger:
            errors.append(f"{path.name}: pull_request_target is forbidden")

        # PR-REACHABLE, not just pull_request-triggered. Every heavy workflow in
        # this repo is `workflow_call`-only and reached from ci.yml, whose sole
        # trigger IS pull_request -- and a called workflow inherits the caller's
        # event payload, so `github.event.pull_request.head.repo.fork` is
        # populated inside it. A check that only looked for a literal
        # `pull_request:` trigger would therefore pass every single one of them
        # while checking nothing, which is precisely the vacuous-gate shape this
        # repo keeps re-learning.
        pr_reachable = bool(trigger & {"pull_request", "workflow_call"})

        wf_jobs = jobs(doc)
        if not wf_jobs:
            if pr_reachable:
                errors.append(f"{path.name}: PR-reachable workflow declares no jobs")
            continue
        for job, node in wf_jobs:
            # A `uses:` job is a call into another workflow, which carries its
            # own runs-on and is checked as its own file. It owes no runner.
            if "uses" in node:
                continue
            if "runs-on" not in node:
                # Only a PR-reachable job OWES a runner declaration here: that is
                # the trust question. A schedule-only job without one is invalid
                # to GitHub itself and is not this check's business.
                if pr_reachable:
                    errors.append(
                        f"{path.name}:{job} is PR-reachable and declares no runs-on"
                    )
                continue
            runner = selector(node["runs-on"])
            if runner == APPROVED_SELECTOR or HOSTED.fullmatch(runner):
                continue
            if pr_reachable:
                errors.append(
                    f"{path.name}:{job} has runs-on: {runner} -- must be "
                    "GitHub-hosted or the approved vars.POOL selector "
                    "(see APPROVED_SELECTOR in ci/linter/workflow_policy.py)"
                )
                continue
            # NOT PR-reachable, so there is no fork-trust question to answer --
            # but the membership test still runs, because nothing else in the
            # toolchain checks these labels at all.
            #
            # actionlint validates runner labels only for a literal `runs-on`, so it
            # says nothing about a typo in an expression. Such a job is queued and
            # never starts.
            errors.append(
                f"{path.name}:{job} has runs-on: {runner} -- not an approved "
                "selector. This workflow is not PR-reachable, so the finding is "
                "about the LABELS, not fork trust: nothing else validates them "
                "(actionlint skips non-literal runs-on) and an unknown label is "
                "a job that never starts "
                "(see APPROVED_SELECTOR in ci/linter/workflow_policy.py)"
            )
    errors += _inputs_in_run()
    return report(
        "lint-ci-runners",
        errors,
        "no pull_request_target; every runs-on is hosted or the vars.POOL selector",
    )


# --------------------------------------------------------------------------
# ports


def _body(node: dict) -> str:
    """A job node re-serialised, for the substring questions asked below.

    The job SPLIT is structural (see jobs()); only the "does this job mention
    the driver" questions are textual, and those are asked of this
    normalised dump rather than of the file (--port is read from the `run:`
    text, see _steps). Two consequences, both wanted: a
    comment can no longer hide a job from the split -- `runtime: # note` used
    to yield ZERO jobs and a cheerful "no runtime-bearing jobs" -- and a port
    mentioned only in a comment no longer counts as a declaration.
    """
    return yaml.safe_dump(node, default_flow_style=False, sort_keys=False)


def _steps(node: dict) -> list[str]:
    """Each step's `run:` text, in declaration order. Non-run steps keep their
    slot as an empty string so an index comparison stays an ORDER comparison."""
    out: list[str] = []
    for step in node.get("steps") or []:
        if not isinstance(step, dict):
            out.append("")
            continue
        run = step.get("run")
        out.append(run if isinstance(run, str) else "")
    return out


def _order_finding(where: str, node: dict) -> str | None:
    """A band verifier that runs after something has already bound the band.

    The verify step is not a property of the job, it is a property of a
    POSITION: it can only speak for the steps below it. `build-test.yml` shipped
    it between `prove` and the runtime suite, which reads as guarded and left
    the first binder unguarded -- the failure max-port.sh exists to name still
    arrived inside `prove` as a bind error or a timeout with no cause attached.
    Only jobs that already carry the verifier are checked here; whether a
    binding job must carry one at all is the declaration check above.
    """
    runs = _steps(node)
    verify = next((i for i, r in enumerate(runs) if BAND_VERIFIER in r), None)
    if verify is None:
        return None
    first_bind = next((i for i, r in enumerate(runs) if BINDER_RE.search(r)), None)
    if first_bind is None or first_bind > verify:
        return None
    # Same step: a multi-line `run:` block may legitimately verify and then bind.
    # Index order cannot separate those, so fall back to position within the text.
    if first_bind == verify:
        run = runs[verify]
        bind = BINDER_RE.search(run)
        if bind is not None and run.index(BAND_VERIFIER) < bind.start():
            return None
        return (
            f"{where} binds the band earlier in the same step than it runs "
            f"{BAND_VERIFIER} (step {verify + 1}) -- verify first, then bind"
        )
    return (
        f"{where} runs {BAND_VERIFIER} at step {verify + 1}, after step "
        f"{first_bind + 1} has already bound the band -- the verifier only "
        "guards the steps below it, so move it above the FIRST binder"
    )


# Inline shell-assigned bands: `AC_TEST_PORT=18185 \` / `AC_TEST_PORT2=18191 \`
# ahead of a script invocation. These never go through a YAML `env:` mapping,
# so TEST_BASE_PORT's regex cannot see them -- but they claim a port exactly
# like a declared band does, and the one action that actually binds ports this
# way (build-module's e2e steps) must enter the uniqueness set or the whole
# check is vacuous for it.
#
# Matched against each step's RAW `run:` text from `_steps()`, never against
# `_body()`. `_body()` re-serializes the node with `yaml.safe_dump`, which
# picks among four scalar styles depending on the text's content: a bare
# single-line scalar, a single-quoted block, an escaped double-quoted block
# with newlines flattened to literal backslash-n, and a literal block. The
# shell text therefore lands at column 0, after `run: `, after `run: '`, or
# mid-string with no real newline anywhere -- so no line anchor can hold, and
# an unanchored match silently absorbs comments, diagnostics and longer
# identifiers as phantom claimants. The raw text has none of that ambiguity:
# `(?m)^` genuinely means start of line.
#
# What this deliberately does NOT do is tokenize the shell. A port mentioned
# inside a string that begins its own line (`msg="AC_TEST_PORT=1 in use"` is
# rejected by the leading-word rule, but a contrived line could still slip
# through) is an accepted limitation, not a defect to chase with a wider
# pattern -- correctness here needs a real parser, and the check is a
# uniqueness guard, not a shell linter.
# One line may set several bands: `VAR=1 VAR2=2 cmd` claims both. A single
# `findall` cannot report them, because matches may not overlap and the first
# one consumes the prefix the second needs -- so the prefix is walked
# iteratively instead, which is also what makes the leading-word rule exact
# rather than approximate.
_PREFIX_WORD_RE = re.compile(r"(?:export|env|sudo|time|command|nice)[ \t]+")
_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)=(\S*)[ \t]*")
_PORT_NAME_RE = re.compile(r"AC_TEST_PORT[0-9]*")
# The --port option itself, and the only argument allowed to follow it.
_PORT_OPT_RE = re.compile(r"(?<![\w-])--port(?![\w-])")
# Single quotes are left out: the shell would not expand the name.
_BAND_ARG_RE = re.compile(r"(?:[ \t=]|\\\n)+\"?\$\{?TEST_BASE_PORT(?!\w)")
# A heredoc body; group 3 keeps the rest of the line that opened it.
_HEREDOC_RE = re.compile(
    r"""(?<!<)<<-?[ \t]*\\?(["']?)([A-Za-z_]\w*)\1([^\n]*)\n.*?^[ \t]*\2$""",
    re.S | re.M,
)
# A quoted or escaped span (group 1, kept), else a shell comment (dropped).
_SHELL_COMMENT_RE = re.compile(
    r"""(\\.|'[^']*'|"(?:\\.|[^"\\])*")|(?<![^\s;&|()])#[^\n]*""", re.S
)


def _passes_port(run: str) -> bool:
    """True if `run` has a --port that is shell code: not in a comment, a
    heredoc body or a quoted string of several words (message text)."""
    code = _SHELL_COMMENT_RE.sub(r"\1", _HEREDOC_RE.sub(r"\3", run))
    text = [
        m.span()
        for m in _SHELL_COMMENT_RE.finditer(code)
        if m[1] and m[1][0] in "'\"" and len(m[1].split()) > 1
    ]
    return any(
        not any(start < opt.start() < end for start, end in text)
        for opt in _PORT_OPT_RE.finditer(code)
    )


def _inline_ports(run: str) -> list[tuple[str, str]]:
    """(name, value) pairs claimed by a shell assignment at the head of a
    line in `run`.

    Only the assignment prefix of each line is walked: leading whitespace,
    any command prefix words, then a run of `NAME=VALUE` pairs. The walk stops
    at the first token that is neither, so a port named anywhere else on the
    line -- inside a diagnostic string, a comment, or an argument -- is not a
    claim and is not counted. That is the whole rule; it needs no anchoring
    heuristics because `run` is the RAW step text, not a re-serialized dump.

    The name travels with the value so a collision message can report the
    ACTUAL variable each side used, rather than assuming every inline
    claimant is spelled AC_TEST_PORT.
    """
    out: list[tuple[str, str]] = []
    for line in run.splitlines():
        pos = len(line) - len(line.lstrip(" \t"))
        while True:
            word = _PREFIX_WORD_RE.match(line, pos)
            if word:
                pos = word.end()
                continue
            assign = _ASSIGN_RE.match(line, pos)
            if not assign:
                break
            name, value = assign.group(1), assign.group(2)
            # Quotes around the value are idiomatic and mean the same band.
            # A non-literal value ($PORT) has nothing to register, and a name
            # that merely starts with the token (AC_TEST_PORTABLE) is a
            # different variable, so the name match is exact plus an optional
            # numeric suffix.
            value = value.strip("\"'")
            if _PORT_NAME_RE.fullmatch(name) and value.isdigit():
                out.append((name, value))
            pos = assign.end()
    return out


def _check_port_node(
    where: str,
    node: dict,
    body: str,
    bands: dict[str, tuple[str, str]],
    errors: list[str],
    collision_scope: str,
    *,
    wf_env_ports: frozenset[str] = frozenset(),
) -> None:
    """The uniqueness/wiring checks shared by a workflow job and a composite
    action, run once against ONE body string covering the whole node.

    `where` identifies the node in error text; `collision_scope` is the tail
    of the uniqueness-collision message ("ALL workflows" vs "ALL workflows and
    actions") so the two call sites keep their existing wording.

    `bands` maps a port value to the (where, varname) that claimed it.
    AC_TEST_PORT and TEST_BASE_PORT deliberately share one keyspace -- port
    18500 collides no matter which variable named it -- but each claimant's
    OWN variable name is kept alongside it so a collision message reports what
    each side actually wrote, instead of hardcoding the reporting branch's
    variable name onto both sides.

    `wf_env_ports` holds the ports a WORKFLOW-level `env:` already accounted
    for at FILE level (see check_ports()); a job matching one of them adds
    nothing, so it is skipped. Membership, not claimant identity, is the test
    -- the fixture README under
    fixtures/policy/workflow-level-env-cross-file-collision/ has the case that
    distinguishes the two.
    """
    declared = re.search(r"(?m)^\s*TEST_BASE_PORT:\s*[\"']?(\d+)", body)
    starts_runtime = RUNTIME_DRIVER in body
    binds_band = BINDER_RE.search(body) is not None

    # Per raw step text, so a port on ANY line of ANY step is seen, including
    # a single-line `run:` and a second assignment sharing one line.
    inline_ports = [pair for run in _steps(node) for pair in _inline_ports(run)]
    # Two steps in the SAME node (job or action) can independently claim the
    # same port -- likelier now that one action can carry several inline
    # ports across sibling steps. `where` names the whole node, so a
    # cross-node collision message ("X and X both claim...") would repeat
    # the same file/job on both sides and identify neither step. De-dupe
    # first and report that shape distinctly.
    seen_here: set[str] = set()
    for name, port in inline_ports:
        if port in seen_here:
            errors.append(
                f"{where} claims {name} {port} twice across its steps "
                "-- bands must be disjoint within a node too"
            )
            continue
        seen_here.add(port)
        if port in bands:
            other_where, other_name = bands[port]
            errors.append(
                f"{where} claims {name} {port} and {other_where} claims "
                f"{other_name} {port} -- bands must be disjoint across "
                f"{collision_scope}"
            )
        else:
            bands[port] = (where, name)

    # THE CHECK THAT MATTERS MOST. A new runtime-bearing job added later
    # with no band is invisible to the uniqueness check below (it
    # declares nothing to collide), silently takes the driver's default
    # --port, and reintroduces exactly the cross-job collision the bands
    # exist to prevent: two jobs pinned to the same runner, disjoint
    # concurrency groups, nothing serialising them, both binding 18880.
    # Any BINDER (not just the runtime driver) owes this declaration --
    # `prove` and coverage.sh are binders too (see BINDERS above), and a
    # job whose only binder is `prove` was exempt here while still being
    # treated as a binder by the ordering check. That gap is a live
    # negative-control failure downstream: deleting a prove-only job's
    # band left this check GREEN.
    if binds_band and not declared and not inline_ports:
        errors.append(
            f"{where} binds a port (via "
            f"{RUNTIME_DRIVER if starts_runtime else 'prove/coverage.sh'}) "
            "without declaring TEST_BASE_PORT -- it would take the "
            "default port and collide with any other runtime job on "
            "the same runner"
        )
        return

    if not declared:
        return

    port = declared.group(1)
    if port in wf_env_ports:
        # The file-level pass already handled this port -- registering it as
        # this file's band, or reporting the one collision when another file
        # held it. Either way the job inherits that single declaration and has
        # nothing of its own to add. See check_ports().
        pass
    elif port in bands:
        other_where, other_name = bands[port]
        if other_where == where:
            # Same node: it declared TEST_BASE_PORT and also claims the same
            # port inline. That is the useless "X and X both claim" shape the
            # inline de-dup above exists to avoid -- name it plainly instead.
            errors.append(
                f"{where} declares TEST_BASE_PORT {port} and also claims "
                f"{other_name} {port} inline on the same node -- bands must "
                "be disjoint within a node too"
            )
        else:
            errors.append(
                f"{where} claims TEST_BASE_PORT {port} and {other_where} "
                f"claims {other_name} {port} -- bands must be disjoint "
                f"across {collision_scope}"
            )
    else:
        bands[port] = (where, "TEST_BASE_PORT")

    # A declared band that is not passed through is decoration: the
    # driver still binds its default. Read the raw step text without shell
    # comments: `body` cannot tell a comment or a longer option from a --port.
    if not starts_runtime:
        return
    code = "\n".join(_SHELL_COMMENT_RE.sub(r"\1", run) for run in _steps(node))
    if not any(_passes_port(run) for run in _steps(node)):
        errors.append(
            f"{where} declares TEST_BASE_PORT but never passes --port; "
            "the driver would bind its default anyway"
        )
    if any(
        not _BAND_ARG_RE.match(code, opt.end()) for opt in _PORT_OPT_RE.finditer(code)
    ):
        errors.append(
            f"{where} passes --port with something other than "
            "$TEST_BASE_PORT -- the declaration and the bind must be "
            "the same value or they drift"
        )


def _register_workflow_env_band(
    path: pathlib.Path, doc: dict, bands: dict[str, tuple[str, str]], errors: list[str]
) -> tuple[str, frozenset[str]]:
    """Register WORKFLOW-level `TEST_BASE_PORT` and `AC_TEST_PORT[0-9]*`
    bands ONCE under the file, and return the dumped env text plus inherited
    TEST_BASE_PORT values so callers can append the text to each job's own body
    without re-reporting that declaration.

    A workflow-level `env:` sits on `doc`, one level above every job node
    `jobs()` hands out, so a job's own `_body(node)` dump never contains it --
    a false positive on a shared declaration. Registering it here, once per
    FILE rather than once per JOB, is what keeps N jobs sharing one declaration
    from colliding with each other; `_check_port_node` recognizes a job's own
    match on an
    already-file-registered port as its inherited declaration (see its
    docstring) and neither re-registers nor collides on it.
    """
    wf_env = doc.get("env")
    if not isinstance(wf_env, dict):
        return "", frozenset()
    wf_env_body = yaml.safe_dump(
        {"env": wf_env}, default_flow_style=False, sort_keys=False
    )
    inherited_test_base_ports: set[str] = set()
    for name, raw_value in wf_env.items():
        if not isinstance(name, str) or not (
            name == "TEST_BASE_PORT" or _PORT_NAME_RE.fullmatch(name)
        ):
            continue
        port = str(raw_value)
        if not port.isdigit():
            continue
        if name == "TEST_BASE_PORT":
            inherited_test_base_ports.add(port)
        if port in bands:
            other_where, other_name = bands[port]
            errors.append(
                f"{path.name} claims {name} {port} and {other_where} "
                f"claims {other_name} {port} -- bands must be disjoint "
                "across ALL workflows"
            )
        else:
            bands[port] = (path.name, name)
    return wf_env_body, frozenset(inherited_test_base_ports)


def check_ports() -> int:
    errors: list[str] = []
    bands: dict[str, tuple[str, str]] = {}  # port value -> (where, varname)

    for path in workflows():
        doc = load(path)
        wf_env_body, wf_env_ports = _register_workflow_env_band(
            path, doc, bands, errors
        )

        for job, node in jobs(doc):
            where = f"{path.name}:{job}"

            order = _order_finding(where, node)
            if order:
                errors.append(order)

            _check_port_node(
                where,
                node,
                _body(node) + wf_env_body,
                bands,
                errors,
                "ALL workflows",
                wf_env_ports=wf_env_ports,
            )

    for path in actions():
        doc = load(path)
        runs = doc.get("runs")
        if not isinstance(runs, dict):
            continue
        steps = runs.get("steps")
        if not isinstance(steps, list):
            continue

        # Action-granularity, mirroring the job-level treatment above: a
        # declare-then-bind split across two sibling steps is invisible if
        # each step's body is checked in isolation, so the body dump covers
        # all of `runs.steps` at once. Action metadata has no top-level
        # `env:`, so one there declares nothing: GitHub would never set
        # TEST_BASE_PORT from it. The order check gets the same treatment:
        # `runs` carries exactly the `steps` list `_order_finding` wants, so
        # the verifier-precedes-binder rule applies to the action as a whole.
        rel = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
        where = str(rel)

        order = _order_finding(where, runs)
        if order:
            errors.append(order)

        _check_port_node(
            where, runs, _body(runs), bands, errors, "ALL workflows and actions"
        )

    # The scripts of ci/tools bind ports for the jobs that call them.
    for path in sorted((ROOT / "ci" / "tools").glob("*.sh")):
        rel = str(path.relative_to(ROOT))
        claims = _inline_ports(path.read_text(encoding="utf-8"))
        for name, port in dict.fromkeys(claims):
            if port in bands:
                other_where, other_name = bands[port]
                errors.append(
                    f"{rel} claims {name} {port} and {other_where} claims "
                    f"{other_name} {port} -- bands must be disjoint across "
                    "workflows, actions and scripts"
                )
            else:
                bands[port] = (rel, name)

    return report(
        "lint-ci-ports",
        errors,
        f"{len(bands)} port band(s), all distinct"
        if bands
        else "no runtime-bearing jobs",
    )


# --------------------------------------------------------------------------
# docs


def _technical_readme_errors(docs: pathlib.Path, names: set[str]) -> list[str]:
    """The technical README set names the sources and workflows; links resolve.

    docs/README.md names every source file, docs/ci.md every workflow, and the
    relative links of every docs/*.md resolve.
    """
    src = ROOT / "src"
    sources = (
        {p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()}
        if src.is_dir()
        else set()
    )
    errors: list[str] = []
    for part, wanted in (("README.md", sources), ("ci.md", names)):
        doc = docs / part
        if not doc.is_file():
            errors.append(f"docs/{part} is missing")
            continue
        text = re.sub(r"<!--.*?-->", "", doc.read_text(encoding="utf-8"), flags=re.S)
        errors += [
            f"{name} is not mentioned in docs/{part}"
            for name in sorted(wanted)
            # A longer name, dotted or not, does not mention this one.
            if not re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-]|\.\w)", text)
        ]
    for doc in sorted(docs.glob("*.md")):
        if not doc.is_file():
            continue
        text = doc.read_text(encoding="utf-8")
        # A link inside code or a comment is not a link. A fence may be long,
        # indented or follow a list marker; a code span may wrap, but not across
        # a blank line. Indented blocks are not recognised: fence a sample link.
        fence = (
            r"^[ \t]*(?:(?:[-*+]|\d+[.)]|>)[ \t]+)*(`{3,}(?=[^`\n]*$)|~{3,}(?!~))"
            r".*?^[ \t]*(?:>[ \t]*)*\1[`~]*[ \t]*$"
        )
        prose = re.sub(fence, "", text, flags=re.M | re.S)
        # One pass, so that the one which opens first wins.
        skip = r"<!--.*?-->|(?<!`)(`+)(?!`)(?:(?!\n[ \t]*\n).)+?(?<!`)\1(?!`)"
        prose = re.sub(skip, "", prose, flags=re.S)
        # A destination in angle brackets may contain spaces. An inline one
        # may hold balanced parentheses, a reference definition any. A form
        # this cannot parse is taken whole, so that it is reported, not passed.
        angle = r"<[^<>\n]*>"
        inline = r"(?:[^()\s>]|\([^()\s>]*\))+"
        targets = re.findall(rf"\]\(\s*({angle}|{inline}(?=[\s)])|\S+)", prose)
        # "[^1]:" is a footnote. A label that was code is empty by now.
        ref = rf"^[ \t]*\[(?!\^)[^\]]*\]:[ \t]*\n?[ \t]*({angle}|\S+)"
        targets += re.findall(ref, prose, re.M)
        for target in targets:
            target = target.removeprefix("<").removesuffix(">")
            if re.match(r"[A-Za-z][\w+.-]*:|#|//", target):
                continue
            path = urllib.parse.unquote(re.split(r"[?#]", target, maxsplit=1)[0])
            # A leading slash means the repository root, not that of the host.
            base = ROOT if path.startswith("/") else doc.parent
            found = (base / path.lstrip("/")).resolve()
            if not (found.is_relative_to(ROOT.resolve()) and found.exists()):
                errors.append(
                    f"docs/{doc.name} links to {target}, which does not exist"
                )
    return errors


def check_docs() -> int:
    """Every workflow is documented in .github/CI.md, and every documented one exists.

    docs/README.md also names every file in src/, docs/ci.md every workflow, and
    the relative links of docs/*.md resolve. Whether the text is still right is
    left to review.

    The drift this catches is silent in both directions and neither direction
    fails anything else: a workflow added without a CI.md row is a gate nobody
    knows exists (so nobody notices when it is later removed), and a CI.md row
    for a deleted workflow is a claim of coverage the repo does not have. The
    README keeps its own path-qualified dead-link check. Structural facts only
    -- deliberately NOT exact job counts or durations, which are the brittle
    claims that get a drift check deleted.
    """
    errors: list[str] = []
    ci_md = ROOT / ".github" / "CI.md"
    if not ci_md.is_file():
        print("lint-docs-drift: no .github/CI.md", file=sys.stderr)
        return 2
    text = ci_md.read_text(encoding="utf-8")
    readme = ROOT / "README.md"
    if not readme.is_file():
        print("lint-docs-drift: no README.md", file=sys.stderr)
        return 2
    readme_text = readme.read_text(encoding="utf-8")

    names = {p.name for p in workflows()}
    for name in sorted(names):
        if name not in text:
            errors.append(
                f"{name} exists under .github/workflows/ but is not mentioned "
                "in .github/CI.md -- an undocumented gate"
            )
    # Only PATH-QUALIFIED references. A bare "ci.yml" in prose could mean any
    # file; ".github/workflows/ci.yml" is unambiguously a claim that this repo
    # has that workflow, which is the claim worth checking.
    # A table row in CI.md is such a claim too: its first cell names a workflow.
    refs = set(re.findall(r"\.github/workflows/([\w.-]+\.ya?ml)", text))
    refs |= set(re.findall(r"^[ \t]*\|[ \t]*`([\w.-]+\.ya?ml)`[ \t]*\|", text, re.M))
    for ref in sorted(refs):
        if ref not in names:
            errors.append(
                f".github/CI.md references .github/workflows/{ref}, which does not "
                "exist -- a dead link or a stale claim"
            )
    errors += _technical_readme_errors(ROOT / "docs", names)
    for ref in sorted(
        set(re.findall(r"(?:\.github|actions)/workflows/([\w.-]+\.ya?ml)", readme_text))
    ):
        if ref not in names:
            errors.append(
                f"README.md references .github/workflows/{ref}, which does not "
                "exist -- a dead link or a stale badge"
            )
    return report(
        "lint-docs-drift",
        errors,
        f"{len(names)} workflow(s), all documented in .github/CI.md and docs/ci.md",
    )


# --------------------------------------------------------------------------
# cadence


def check_cadence() -> int:
    """A workflow that others call has no trigger of its own for a change.

    `workflow_call` does not suppress other triggers. With `pull_request:` as well,
    the same tests run twice for one pull request; with `push:` they run again on a
    merge, against a tree that already passed. The two runs have different concurrency
    keys, so neither cancels the other, and both are green.

    `schedule:` is allowed: it does not repeat the run of a change.
    """
    errors: list[str] = []
    for path in workflows():
        doc = load(path)
        for job_name, job in jobs(doc):
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                continue
            pins: dict[str, set[str]] = {"init": set(), "analyze": set()}
            for step in steps:
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses")
                if not isinstance(uses, str):
                    continue
                match = re.fullmatch(r"github/codeql-action/(init|analyze)@(.+)", uses)
                if match:
                    pins[match.group(1)].add(match.group(2))
            if (
                pins["init"]
                and pins["analyze"]
                and (len(pins["init"]) != 1 or pins["init"] != pins["analyze"])
            ):
                errors.append(
                    f"{path.name} job {job_name}: CodeQL init/analyze pins differ"
                )
            # A call into a workflow that is gone: the member never runs.
            uses = job.get("uses")
            local = "./.github/workflows/"
            if (
                isinstance(uses, str)
                and uses.startswith(local)
                and not (WORKFLOWS / uses[len(local) :]).is_file()
            ):
                errors.append(
                    f"{path.name} job {job_name}: calls {uses}, which does not exist"
                )
        trigger = events(doc)
        if "workflow_call" not in trigger:
            continue
        for dupe in sorted(trigger & {"push", "pull_request"}):
            errors.append(
                f"{path.name} is a workflow_call member and also carries "
                f"`{dupe}:` -- it would run twice per change, on two "
                "concurrency keys that cannot cancel each other. Reach it "
                "from ci.yml or ci-deep.yml only (schedule: is allowed)"
            )
    return report(
        "lint-ci-cadence",
        errors,
        "no called workflow has a push or pull_request trigger of its own",
    )


# --------------------------------------------------------------------------
# secrets


def check_secrets() -> int:
    """A member declares the secrets it needs, by name and typed; no `inherit`.

    `workflow_call: {}` with no `secrets:` stanza is not "this member needs no
    secrets" -- it is "this member can never receive one". An undeclared secret
    is simply not passed, so a member that starts needing a token gets an empty
    string and fails somewhere downstream of the cause: a checkout that 404s, a
    curl that 401s. Nothing says the secret was dropped at the call boundary.

    The stance this enforces is (a) of the two available: every member names the
    secrets it needs with `required: true`, and callers wire them explicitly.
    The rejected alternative is `secrets: inherit` at the caller, which is less
    boilerplate and widens every member's blast radius to the caller's FULL
    secret set -- including the ones that member has no business reading. A
    member's secret surface should be visible at the member.

    `required: true` over `required: false` is the load-bearing half. A false
    (or omitted) `required` restores exactly the silent-empty-string failure
    this check exists to prevent; true makes GitHub refuse to start the call.

    NOTE FOR AN ADOPTER: this repo declares no secrets, and that is the correct
    state for it -- every job is `contents: read` over a public tree. The check
    is therefore VACUOUSLY GREEN here by design, and its value is entirely in
    the moment an adopter adds the first one. It is not a no-op: the caller-side
    half below goes red on `secrets: inherit` and on a secret passed to a member
    that never declared it, both of which are reachable in this repo today.
    """
    errors: list[str] = []
    declared: dict[str, set[str]] = {}

    for path in workflows():
        data = load(path)
        # Same `on:`-spelling quirk events() documents: PyYAML resolves the bare
        # key to True. Only the mapping form can carry a secrets: block.
        node = data.get("on", data.get(True))
        # `workflow_call:` (null) and `workflow_call: {}` are the same workflow
        # to GitHub. Both must register as members, or a caller passing a secret
        # to a null-spelled member reads as "unknown member" and goes unchecked.
        if not isinstance(node, dict) or "workflow_call" not in node:
            continue
        call = node["workflow_call"]
        if call is not None and not isinstance(call, dict):
            raise PolicyError(f"{path.name}: workflow_call is not a mapping")
        secrets = (call or {}).get("secrets") or {}
        if not isinstance(secrets, dict):
            raise PolicyError(f"{path.name}: workflow_call.secrets is not a mapping")
        declared[path.name] = set(secrets)
        for name, spec in sorted(secrets.items()):
            # These two branches must not overlap. An earlier split tested
            # `"required" not in spec` here and the VALUE below, but every spec
            # missing the key yields None from .get(), and `None is not True`,
            # so the value branch decided both cases and deleting this one
            # changed no verdict -- a mutant that survived every fixture. This
            # branch now owns only the not-a-mapping shape, which .get() cannot
            # be asked about at all; the value branch owns every mapping.
            if not isinstance(spec, dict):
                errors.append(
                    f"{path.name} declares secret `{name}` untyped -- give it "
                    "`required: true`, or a member that stops being passed it "
                    "fails on an empty string instead of refusing to start"
                )
            elif spec.get("required") is not True:
                errors.append(
                    f"{path.name} declares secret `{name}` with "
                    # str(): a YAML-facing message must not print Python's
                    # `False` for what the author wrote as `false`.
                    f"`required: {str(spec.get('required')).lower()}` -- use "
                    "`required: true`; "
                    "an optional secret reintroduces the silent empty string"
                )

    # Caller side. `uses: ./.github/workflows/X.yml` with a `secrets:` block.
    for path in workflows():
        for job, spec in (load(path).get("jobs") or {}).items():
            if not isinstance(spec, dict):
                continue
            uses = spec.get("uses")
            if not isinstance(uses, str):
                continue
            passed = spec.get("secrets")
            local = uses.startswith("./.github/workflows/")
            # `inherit` is judged BEFORE the local-member filter, because the
            # blast radius it hands over is worst for the calls this filter used
            # to drop: `owner/repo/.github/workflows/x.yml@ref` sends the
            # caller's entire secret set to ANOTHER REPOSITORY. Everything below
            # this point compares against `declared`, which only knows local
            # members, so the rest of the loop stays local-only.
            if passed == "inherit":
                errors.append(
                    f"{path.name} job `{job}` uses `secrets: inherit` -- name "
                    "the secrets the member needs instead; inherit hands it the "
                    "caller's entire secret set, including ones it never reads"
                )
                continue
            if passed is not None and not isinstance(passed, dict):
                # Shape is judged BEFORE the local-member filter, for the same
                # reason `inherit` is: `secrets:` that is neither a mapping nor
                # `inherit` is a caller GitHub will refuse, and dropping it here
                # because the member happens to live in another repository
                # reports CLEAN over a call that cannot work. The filter below
                # exists only to gate `declared` lookups, which are meaningless
                # for an external member -- it was never meant to gate validity.
                #
                # Without this, a bare string reaching `set(passed)` below is
                # iterated CHARACTER by character, reporting a finding per
                # letter -- red for the wrong reason.
                raise PolicyError(
                    f"{path.name} job `{job}`: `secrets:` is neither a mapping "
                    f"nor `inherit` ({type(passed).__name__})"
                )
            if not local:
                continue
            member = uses.rsplit("/", 1)[-1]
            # The other direction: a member that REQUIRES a secret nobody wires.
            # GitHub refuses to start that call, which is the loud failure
            # `required: true` was chosen for -- but it fails on the first run
            # after merge, and the pairing is checkable here at review time.
            # `inherit` and every non-mapping shape have already been rejected
            # above, so `passed` here is a mapping or None -- None meaning the
            # caller wires nothing, which is exactly what this loop reports.
            supplied = set(passed) if passed is not None else set()
            for name in sorted(declared.get(member, set()) - supplied):
                errors.append(
                    f"{path.name} job `{job}` calls {member}, which requires "
                    f"secret `{name}`, but does not pass it -- GitHub refuses "
                    "to start the call"
                )
            if passed is None:
                continue
            if member not in declared:
                # Not our business here: `docs`/`cadence` cover missing members.
                continue
            for name in sorted(set(passed) - declared[member]):
                errors.append(
                    f"{path.name} job `{job}` passes secret `{name}` to "
                    f"{member}, which does not declare it -- it is silently "
                    "dropped at the call boundary"
                )

    total = sum(len(v) for v in declared.values())
    return report(
        "lint-ci-secrets",
        errors,
        f"{len(declared)} workflow_call member(s), {total} typed secret(s), no inherit",
    )


# --------------------------------------------------------------------------
# schedules


NOTIFIER = "notify-scheduled-failure.yml"

# Scheduled workflows the notifier deliberately does not watch, by `name:`, each
# with its reason.
SCHEDULE_UNWATCHED = {
    "Dependabot update verification": (
        "half-hourly cron, so a persisting API error would add a comment on "
        "every run; a held update stays visible as an open pull request"
    ),
}


def _watched_names(doc: dict) -> list[str]:
    """The notifier's `on.workflow_run.workflows` list; empty if it has none."""
    node = doc.get("on", doc.get(True))
    run = node.get("workflow_run") if isinstance(node, dict) else None
    listed = run.get("workflows") if isinstance(run, dict) else None
    return [str(w) for w in listed] if isinstance(listed, list) else []


def _reports_completed(doc: dict) -> bool:
    """False if `on.workflow_run.types` is set and leaves out `completed`.

    Without `types`, GitHub sends every activity type.
    """
    node = doc.get("on", doc.get(True))
    run = node.get("workflow_run") if isinstance(node, dict) else None
    if not isinstance(run, dict) or "types" not in run:
        return True
    types = run["types"]
    return "completed" in (types if isinstance(types, list) else [types])


def check_schedules() -> int:
    """Every scheduled workflow is watched by the notifier or listed with a reason.

    Nobody opens a scheduled run, and a step inside the run cannot report a lost
    runner. `workflow_run` matches by workflow `name:`, and a name that matches
    nothing is silently ignored by GitHub, so that fails too.
    """
    errors: list[str] = []
    names: set[str] = set()
    scheduled: list[tuple[str, str | None]] = []
    watched: list[str] = []
    for path in workflows():
        doc = load(path)
        name = doc.get("name")
        if isinstance(name, str):
            names.add(name)
        if "schedule" in events(doc):
            scheduled.append((path.name, name if isinstance(name, str) else None))
        if path.name == NOTIFIER:
            watched = _watched_names(doc)
            if not watched:
                errors.append(f"{NOTIFIER} has no on.workflow_run.workflows list")
            if not _reports_completed(doc):
                errors.append(
                    f'{NOTIFIER}: on.workflow_run.types lacks "completed", so no '
                    "finished run is reported"
                )
    for file, name in scheduled:
        if name is None:
            errors.append(f"{file} has a schedule trigger and no name:")
        elif name not in watched and name not in SCHEDULE_UNWATCHED:
            errors.append(
                f'{file}: scheduled workflow "{name}" is not watched by '
                f"{NOTIFIER} and has no reason in SCHEDULE_UNWATCHED"
            )
    errors += [
        f'{NOTIFIER} watches "{name}", which no workflow is named'
        for name in watched
        if name not in names
    ]
    return report(
        "lint-ci-schedules",
        errors,
        f"{len(scheduled)} scheduled workflow(s), all watched or listed",
    )


def check_inputs() -> int:
    """A number from `workflow_dispatch` reaches a member through fromJSON().

    GitHub hands the inputs of a manual run over as strings, `type: number`
    included. A member that declares the input as a number then refuses to
    start: the run shows no job and no log for that call.

    One shape only, a single fromJSON() around the whole value, also where an
    input is just a condition: an expression is not worth parsing here.
    """
    errors: list[str] = []
    numbers: dict[str, set[str]] = {}

    for path in workflows():
        node = (data := load(path)).get("on", data.get(True))
        call = node.get("workflow_call") if isinstance(node, dict) else None
        inputs = call.get("inputs") if isinstance(call, dict) else None
        numbers[path.name] = {
            name
            for name, spec in (inputs or {}).items()
            if isinstance(spec, dict) and spec.get("type") == "number"
        }

    for path in workflows():
        data = load(path)
        if "workflow_dispatch" not in events(data):
            continue
        for job, spec in jobs(data):
            uses = spec.get("uses")
            if not isinstance(uses, str) or not uses.startswith("./"):
                continue
            passed = spec.get("with") or {}
            for name in sorted(
                numbers.get(uses.rsplit("/", 1)[1], set()) & set(passed)
            ):
                value = str(passed[name])
                wrapped = re.fullmatch(r"\$\{\{\s*fromJSON\([^()]*\)\s*\}\}", value)
                if re.search(r"\binputs\b", value) and not wrapped:
                    errors.append(
                        f"{path.name} job `{job}` passes `{name}` as text -- "
                        "wrap the whole expression in fromJSON()"
                    )

    return report(
        "lint-ci-inputs", errors, "every number of a manual run goes through fromJSON"
    )


COMMANDS = {
    "runners": check_runners,
    "ports": check_ports,
    "docs": check_docs,
    "cadence": check_cadence,
    "secrets": check_secrets,
    "schedules": check_schedules,
    "inputs": check_inputs,
}


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in COMMANDS:
        print(f"usage: {argv[0]} {{{'|'.join(COMMANDS)}}}", file=sys.stderr)
        return 2
    if not WORKFLOWS.is_dir():
        print(f"no {WORKFLOWS} -- wrong tree?", file=sys.stderr)
        return 2
    try:
        return COMMANDS[argv[1]]()
    except PolicyError as exc:
        # 2, not 1: the check did not RUN. A workflow this file cannot parse is
        # also a workflow GitHub may read differently, so reporting "clean" or
        # even "findings" over the rest of the tree would be a claim the run
        # cannot support.
        print(f"workflow_policy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
