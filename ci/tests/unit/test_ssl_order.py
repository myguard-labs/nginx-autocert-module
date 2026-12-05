"""Exercise the addon config with nginx's actual configure scripts."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REQUIRED_AUTO_SCRIPTS = ("feature", "have", "init", "module")


class SSLOrderTest(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(__file__).resolve().parents[3]
        self.nginx = Path(os.environ["NGX_BUILD_DIR"])
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "auto").mkdir()
        for script in REQUIRED_AUTO_SCRIPTS:
            shutil.copyfile(self.nginx / "auto" / script, self.root / "auto" / script)
        (self.root / "objs").mkdir()
        self.auto_config = self.root / "objs/ngx_auto_config.h"

    def configure(self, link, modules, ssl="YES", openssl="NONE", dl_libs=None):
        linux = sys.platform == "linux"
        if dl_libs is None:
            dl_libs = "-ldl" if linux else ""
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "TMPDIR": str(self.root),
            "LC_ALL": "C",
            "CC": "cc",
            "CC_AUX_FLAGS": "-D_GNU_SOURCE -D_FILE_OFFSET_BITS=64" if linux else "",
            "NGX_OBJS": "objs",
            "NGX_LIBDL": dl_libs,
            "OPENSSL": openssl,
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
                    '. auto/init; : > "$NGX_AUTO_CONFIG_H"; : > "$NGX_AUTOCONF_ERR"; '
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
        self.assertIn(
            "#define NGX_AUTOCERT_HAVE_DLADDR  1\n",
            self.auto_config.read_text(),
            (self.root / "objs/autoconf.err").read_text(),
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

    def test_bundled_static_backend(self):
        result = self.configure(
            "ADDON", "core ngx_http_ssl_module tail", openssl="bundled"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "modules= core ngx_http_autocert_module ngx_http_ssl_module tail\n",
            result.stdout,
        )
        header = self.auto_config.read_text()
        self.assertIn("#define NGX_AUTOCERT_STATIC_OPENSSL  1\n", header)
        self.assertNotIn("NGX_AUTOCERT_HAVE_DLADDR", header)

    def test_unavailable_dladdr_preserves_order(self):
        result = self.configure(
            "DYNAMIC",
            "core ngx_http_ssl_module tail",
            dl_libs="-lautocert_test_missing_libdl",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("not found", result.stdout)
        self.assertIn("modules=core ngx_http_ssl_module tail\n", result.stdout)
        self.assertIn(
            "order=ngx_http_autocert_module ngx_http_ssl_module\n", result.stdout
        )
        self.assertNotIn("NGX_AUTOCERT_HAVE_DLADDR", self.auto_config.read_text())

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
