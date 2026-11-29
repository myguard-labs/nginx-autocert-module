"""Probe incremental module dependencies in configured nginx and Angie trees.

Usage: ci/tests/build-deps.py BUILD_DIR [BUILD_DIR...]
Each argument is a configured, fully built nginx or Angie tree using this checkout.
The test temporarily advances header mtimes and restores them on exit.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

NEW_HEADERS = (
    "ngx_autocert_ident.h",
    "ngx_autocert_ratecap.h",
    "ngx_autocert_timeconv.h",
)


def check_config() -> list[str]:
    config = Path(
        os.environ.get(
            "AUTOCERT_CONFIG", Path(__file__).resolve().parents[2] / "config"
        )
    )
    text = config.read_text(encoding="utf-8")
    block = text.split('AUTOCERT_DEPS="', 1)[1].split('"', 1)[0]
    configured = {Path(name).name for name in re.findall(r"src/(\S+\.h)", block)}
    source = Path(__file__).resolve().parents[2] / "src"
    production = {path.name for path in source.glob("*.h")}
    if configured != production:
        missing = sorted(production - configured)
        extra = sorted(configured - production)
        raise RuntimeError(
            f"AUTOCERT_DEPS/source header mismatch: missing={missing}, extra={extra}"
        )
    for header in NEW_HEADERS:
        if f"src/{header}" not in block:
            raise RuntimeError(f"config AUTOCERT_DEPS omits {header}")
    return sorted(configured)


def run(directory: Path, *command: str) -> str:
    result = subprocess.run(
        command, cwd=directory, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise RuntimeError(f"{command!r} failed in {directory}: {result.stderr}")
    return result.stdout


def rebuilds(directory: Path, targets: list[str]) -> set[str]:
    output = run(directory, "make", "-n", "-f", "objs/Makefile", *targets)
    return {target for target in targets if f"-o {target}" in output}


def rules(database: str) -> dict[str, str]:
    found: dict[str, str] = {}
    current: list[str] = []
    for line in database.splitlines():
        if (
            line
            and not line[0].isspace()
            and ":" in line
            and not line.startswith(("#", "MAKE", "SHELL"))
        ):
            if current:
                joined = " ".join(current)
                match = re.match(r"([^:]+):\s*(.*)", joined)
                if match:
                    for target in match.group(1).split():
                        found[target] = match.group(2)
            current = [line]
        elif current and line[:1].isspace():
            current.append(line.strip())
    if current:
        joined = " ".join(current)
        match = re.match(r"([^:]+):\s*(.*)", joined)
        if match:
            for target in match.group(1).split():
                found[target] = match.group(2)
    return found


def check_header(
    build: Path, database: str, graph: dict[str, str], header: str, targets: list[str]
) -> Path:
    match = re.search(r"(?:^|\s)(\S*/src/" + re.escape(header) + r")(?:\s|$)", database)
    if not match:
        raise RuntimeError(
            f"{header} absent from generated dependency graph in {build}"
        )
    dependency = match.group(1)
    path = build / dependency
    consumers = {target for target in targets if dependency in graph[target].split()}
    if not consumers:
        raise RuntimeError(f"no generated object depends on {dependency} in {build}")
    missing = sorted(set(targets) - consumers)
    if missing:
        raise RuntimeError(
            f"{header} missing from module objects in {build}: {missing}"
        )
    if rebuilds(build, targets):
        raise RuntimeError(f"build is not current before {header} probe in {build}")
    original = path.stat()
    try:
        newest_target = max((build / target).stat().st_mtime_ns for target in targets)
        probe_mtime = max(time.time_ns(), newest_target) + 2_000_000_000
        os.utime(path, ns=(original.st_atime_ns, probe_mtime))
        rebuilt = rebuilds(build, targets)
        if rebuilt != set(targets):
            missing = sorted(set(targets) - rebuilt)
            raise RuntimeError(
                f"touching {header} missed consumers in {build}: {missing}"
            )
        print(
            f"PASS: touching {header} schedules {len(targets)} consumers "
            f"in {build.name}"
        )
    finally:
        os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))

    return path.parent


def check(build: Path, headers: list[str]) -> None:
    makefile = build / "Makefile"
    if not makefile.is_file():
        raise RuntimeError(f"missing configured Makefile: {makefile}")
    database = run(build, "make", "-f", "objs/Makefile", "-pn", "modules")
    graph = rules(database)
    module_targets = [
        target
        for target in graph
        if target.startswith("objs/addon/src/") and target.endswith(".o")
    ]
    if not module_targets:
        raise RuntimeError(f"no module objects found in generated graph in {build}")
    source_root: Path | None = None
    for header in headers:
        source_root = check_header(build, database, graph, header, module_targets)

    assert source_root is not None
    with tempfile.NamedTemporaryFile(
        prefix="autocert-irrelevant-", dir=source_root
    ) as irrelevant:
        if rebuilds(build, module_targets):
            raise RuntimeError(
                f"build is not current before irrelevant-file control in {build}"
            )
        os.utime(irrelevant.name, None)
        if rebuilds(build, module_targets):
            raise RuntimeError(f"irrelevant file caused a rebuild in {build}")
        print(
            f"PASS: irrelevant file leaves {len(module_targets)} module objects "
            f"current in {build.name}"
        )


def main() -> int:
    headers = check_config()
    if sys.argv[1:] == ["--check-config"]:
        print("PASS: AUTOCERT_DEPS covers required production headers")
        return 0
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    for name in sys.argv[1:]:
        check(Path(name).resolve(), headers)
        print(f"PASS: incremental dependencies in {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
