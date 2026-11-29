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
            original = header.stat().st_mtime_ns
            dependency = f"../module/src/{header.name}"
            target_name = "objs/addon/src/module.o"
            graph = {target_name: dependency}
            with patch.object(
                probe, "rebuilds", side_effect=[set(), {target_name}]
            ) as rebuild:
                result = probe.check_header(build, dependency, graph, header.name)
            self.assertEqual(result.resolve(), header.parent)
            self.assertEqual(header.stat().st_mtime_ns, original)
            self.assertEqual(rebuild.call_args_list[0].args, (build, [target_name]))

    def test_relative_dependency_without_consumer_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            header = probe.NEW_HEADERS[0]
            with self.assertRaisesRegex(RuntimeError, "no generated object depends"):
                probe.check_header(Path(tmp), f"../module/src/{header}", {}, header)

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
                    probe.check(build)
                rebuild.assert_not_called()


if __name__ == "__main__":
    unittest.main()
