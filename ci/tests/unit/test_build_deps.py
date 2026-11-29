"""Regression controls for the incremental dependency probe."""

import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "build_deps", Path(__file__).resolve().parents[1] / "build-deps.py"
)
if SPEC is None or SPEC.loader is None:
    raise ImportError("cannot load build dependency probe")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class DependencyProbeTest(unittest.TestCase):
    def test_relative_dependency_is_resolved_from_build_and_restored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build = root / "build"
            header = root / "module" / "src" / probe.NEW_HEADERS[0]
            target = build / "objs" / "addon" / "src" / "module.o"
            header.parent.mkdir(parents=True)
            target.parent.mkdir(parents=True)
            header.touch()
            target.touch()
            second = target.parent / "second.o"
            second.touch()
            original = header.stat().st_mtime_ns
            dependency = f"../module/src/{header.name}"
            target_name = "objs/addon/src/module.o"
            targets = [target_name, "objs/addon/src/second.o"]
            graph = dict.fromkeys(targets, dependency)
            with patch.object(
                probe, "rebuilds", side_effect=[set(), set(targets)]
            ) as rebuild:
                result = probe.check_header(
                    build, dependency, graph, header.name, targets
                )
            self.assertEqual(result.resolve(), header.parent)
            self.assertEqual(header.stat().st_mtime_ns, original)
            self.assertEqual(rebuild.call_args_list[0].args, (build, targets))

    def test_relative_dependency_without_consumer_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            header = probe.NEW_HEADERS[0]
            with self.assertRaisesRegex(RuntimeError, "no generated object depends"):
                probe.check_header(
                    Path(tmp),
                    f"../module/src/{header}",
                    {"a.o": "other"},
                    header,
                    ["a.o"],
                )

    def test_missing_one_module_object_fails_before_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp)
            header = build / "module" / "src" / probe.NEW_HEADERS[0]
            header.parent.mkdir(parents=True)
            header.touch()
            dependency = f"module/src/{header.name}"
            targets = ["objs/addon/src/a.o", "objs/addon/src/b.o"]
            for target in targets:
                path = build / target
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            graph = {targets[0]: dependency, targets[1]: "module/src/b.c"}
            with patch.object(
                probe, "rebuilds", side_effect=[set(), set(targets)]
            ) as rebuild:
                with self.assertRaisesRegex(
                    RuntimeError, "missing from module objects.*b.o"
                ):
                    probe.check_header(build, dependency, graph, header.name, targets)
                rebuild.assert_not_called()

    def test_header_timestamp_restored_when_rebuild_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp)
            header = build / "module" / "src" / probe.NEW_HEADERS[0]
            target = build / "objs" / "addon" / "src" / "module.o"
            header.parent.mkdir(parents=True)
            target.parent.mkdir(parents=True)
            header.touch()
            target.touch()
            original = header.stat()
            dependency = f"module/src/{header.name}"
            target_name = "objs/addon/src/module.o"
            with (
                patch.object(probe, "rebuilds", side_effect=[set(), set()]),
                self.assertRaisesRegex(RuntimeError, "missed consumers"),
            ):
                probe.check_header(
                    build,
                    dependency,
                    {target_name: dependency},
                    header.name,
                    [target_name],
                )
            restored = header.stat()
            self.assertEqual(restored.st_mtime_ns, original.st_mtime_ns)
            self.assertEqual(restored.st_atime_ns, original.st_atime_ns)

    def test_empty_module_targets_fail_before_irrelevant_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            build = Path(tmp)
            (build / "Makefile").touch()
            with (
                patch.object(probe, "run", return_value=""),
                patch.object(probe, "check_header", return_value=build),
                patch.object(probe, "rebuilds") as rebuild,
            ):
                with self.assertRaisesRegex(RuntimeError, "no module objects found"):
                    probe.check(build, list(probe.NEW_HEADERS))
                rebuild.assert_not_called()


if __name__ == "__main__":
    unittest.main()
