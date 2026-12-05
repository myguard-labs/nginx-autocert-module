"""Exercise CA self-signing and issuance in OpenSSL-sensitive paths."""

import importlib.util
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "fixture", Path(__file__).with_name("acme-fixture.py")
)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
real_openssl = fixture.openssl


def rsa_openssl(*args, **kwargs):
    if args[:3] == ("genpkey", "-algorithm", "ML-DSA-65"):
        args = (
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            *args[3:],
        )
    return real_openssl(*args, **kwargs)


with tempfile.TemporaryDirectory(prefix="pqc-ca-paths-") as temp:
    executable = Path(temp) / "openssl-link"
    executable.symlink_to(shutil.which("openssl"))
    relative_executable = os.path.relpath(executable)
    with patch.dict(os.environ, {"PQC_OPENSSL": relative_executable}):
        assert real_openssl("version", cwd=temp)
    with patch.dict(os.environ, {"PQC_OPENSSL": "./missing-openssl"}):
        try:
            real_openssl("version", cwd=temp)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("missing OpenSSL executable was accepted")
    for name in ("ordinary", "hash#name", "café $quote' \\backslash"):
        path = Path(temp) / name
        path.mkdir()
        with (
            patch.object(fixture, "openssl", side_effect=rsa_openssl),
            patch.object(fixture, "has_algorithm", return_value=True),
        ):
            ca = fixture.Authority(path)
            real_openssl(
                "req",
                "-new",
                "-key",
                path / "ca.key",
                "-subj",
                "/CN=Leaf",
                "-out",
                path / "leaf-request.csr",
            )
            certificate = ca.issue((path / "leaf-request.csr").read_bytes())
            assert b"BEGIN CERTIFICATE" in certificate
            subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-no_check_time",
                    "-CAfile",
                    str(path / "ca.pem"),
                    str(path / "leaf.pem"),
                ],
                check=True,
                capture_output=True,
            )
