"""Exercise the addon config with nginx's actual auto/module implementation."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


class SSLOrderTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(__file__).resolve().parents[3]
        self.nginx = Path(os.environ["NGX_BUILD_DIR"])
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "auto").mkdir()
        shutil.copyfile(self.nginx / "auto/module", self.root / "auto/module")

    def configure(self, link, modules, ssl="YES"):
        env = os.environ | {
            "ngx_module_link": link,
            "ngx_addon_dir": str(self.workspace),
            "HTTP_SSL": ssl,
            "HTTP_MODULES": modules,
            "AUTOCERT_CONFIG": str(self.workspace / "config"),
        }
        return subprocess.run(
            [
                "sh",
                "-c",
                (
                    '. "$AUTOCERT_CONFIG"; '
                    'printf "modules=%s\\norder=%s\\n" "$HTTP_MODULES" '
                    '"${ngx_http_autocert_module_ORDER:-}"'
                ),
            ],
            cwd=self.root,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

    def test_dynamic(self):
        result = self.configure("DYNAMIC", "core ngx_http_ssl_module tail")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("modules=core ngx_http_ssl_module tail\n", result.stdout)
        self.assertIn(
            "order=ngx_http_autocert_module ngx_http_ssl_module\n", result.stdout
        )

    def test_static_and_legacy(self):
        for link in ("ADDON", "YES", ""):
            with self.subTest(link=link):
                result = self.configure(link, "core ngx_http_ssl_module tail")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(
                    "modules= core ngx_http_autocert_module ngx_http_ssl_module tail\n",
                    result.stdout,
                )

    def test_missing_ssl(self):
        for link in ("DYNAMIC", "ADDON", ""):
            with self.subTest(link=link):
                result = self.configure(link, "core tail", ssl="NO")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("requires nginx HTTP SSL support", result.stdout)

    def test_missing_static_anchor(self):
        result = self.configure("ADDON", "core tail")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires ngx_http_ssl_module", result.stdout)


if __name__ == "__main__":
    unittest.main()
