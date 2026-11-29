"""Check which build targets run the incremental dependency probe."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "ci-build.sh"


class BuildTargetsTest(unittest.TestCase):
    def test_target_dispatch(self):
        for target, expected_make, expected_probe in (
            (None, True, True),
            ("modules", True, True),
            ("none", False, False),
            ("objs/nginx", True, False),
            ("clean", True, False),
        ):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                build = Path(tmp) / "build"
                binaries = Path(tmp) / "bin"
                build.mkdir()
                binaries.mkdir()
                log = Path(tmp) / "calls"
                for name, content in {
                    "configure": '#!/bin/sh\nprintf "configure\\n" >> "$CALL_LOG"\n',
                    "make": '#!/bin/sh\nprintf "make %s\\n" "$*" >> "$CALL_LOG"\n',
                    "python3": '#!/bin/sh\nprintf "probe\\n" >> "$CALL_LOG"\n',
                }.items():
                    path = (build if name == "configure" else binaries) / name
                    path.write_text(content)
                    path.chmod(0o755)
                env = dict(
                    os.environ,
                    AC_BUILD_DIR=str(build),
                    CALL_LOG=str(log),
                    NGINX_VERSION="test",
                    NGINX_VERSION_SHA256="test",
                    PATH=f"{binaries}:{os.environ['PATH']}",
                )
                env.pop("AC_BUILD_PROFILE", None)
                env.pop("GITHUB_ENV", None)
                args = ["bash", str(SCRIPT), "debug"]
                if target is not None:
                    args.append(target)
                result = subprocess.run(
                    args, cwd=tmp, env=env, capture_output=True, text=True, check=False
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = log.read_text().splitlines()
                self.assertEqual(calls[0], "configure")
                self.assertEqual(
                    any(line.startswith("make ") for line in calls), expected_make
                )
                self.assertEqual("probe" in calls, expected_probe)
                if expected_make and target is not None:
                    self.assertTrue(any(line.endswith(f" {target}") for line in calls))


if __name__ == "__main__":
    unittest.main()
