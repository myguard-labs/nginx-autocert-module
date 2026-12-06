"""Check that the shared build artifact carries the SSL-order fixture."""

import unittest
from pathlib import Path, PurePosixPath

import yaml
from test_ssl_order import REQUIRED_AUTO_SCRIPTS

ROOT = Path(__file__).resolve().parents[3]


class BuildArtifactContractTest(unittest.TestCase):
    def test_ssl_order_scripts_are_uploaded(self):
        action = yaml.safe_load(
            (ROOT / ".github/actions/build-module/action.yml").read_text()
        )
        upload = next(
            step
            for step in action["runs"]["steps"]
            if step.get("name") == "Upload built tree"
        )
        paths = upload["with"]["path"].splitlines()
        for script in REQUIRED_AUTO_SCRIPTS:
            with self.subTest(script=script):
                required = PurePosixPath("auto") / script
                prefix = "${{ inputs.dir }}/"
                self.assertTrue(
                    any(
                        path.startswith(prefix)
                        and (
                            required == PurePosixPath(path[len(prefix) :])
                            or PurePosixPath(path[len(prefix) :]) in required.parents
                        )
                        for path in paths
                    ),
                    f"build artifact omits {required}",
                )

    def test_both_unit_jobs_use_shared_artifact(self):
        workflow = yaml.safe_load(
            (ROOT / ".github/workflows/build-test.yml").read_text()
        )
        for name in ("unit-tests", "unit-tests-asan"):
            with self.subTest(job=name):
                steps = workflow["jobs"][name]["steps"]
                download = next(
                    step for step in steps if step.get("name") == "Download nginx build"
                )
                self.assertEqual(download["with"]["name"], "build-nginx")
                self.assertTrue(
                    any("ci/tests/unit/run.sh" in step.get("run", "") for step in steps)
                )


if __name__ == "__main__":
    unittest.main()
