"""Loopback-only ACME-shaped issuance fixture; deliberately not an ACME server."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

CLOCK = 1767225600  # 2026-01-01T00:00:00Z
BEFORE_LEAF_VALIDITY = 1748736000  # 2025-06-01T00:00:00Z
PROFILE = "test-mldsa65"
if not __debug__:
    raise RuntimeError("fixture requires Python assertions")


def has_algorithm(text, field):
    return (
        re.search(rb"^\s*" + field + rb":\s*ML-DSA-65\s*$", text, re.MULTILINE)
        is not None
    )


def openssl(*args, input_bytes=None, cwd=None):
    executable = os.environ.get("PQC_OPENSSL", "openssl")
    if cwd is not None:
        resolved = shutil.which(executable)
        if resolved is not None:
            executable = os.path.abspath(resolved)
        elif os.path.dirname(executable):
            executable = os.path.abspath(executable)
    return subprocess.run(
        [executable, *map(str, args)],
        input=input_bytes,
        cwd=cwd,
        capture_output=True,
        check=True,
        timeout=30,
    ).stdout


class Authority:
    def __init__(self, path):
        self.path = Path(path).absolute()
        (self.path / "newcerts").mkdir()
        (self.path / "index").write_text("", encoding="ascii")
        (self.path / "serial").write_text("01\n", encoding="ascii")
        self.config = self.path / "ca.cnf"
        self.config.write_text(
            "[ ca ]\ndefault_ca = test\n[test]\n"
            "database = index\nnew_certs_dir = newcerts\n"
            "serial = serial\nprivate_key = ca.key\ncertificate = ca.pem\n"
            "default_md = default\npolicy = policy\nunique_subject = no\n"
            "copy_extensions = copy\n"
            "[policy]\ncommonName = optional\n"
            "[v3_ca]\nbasicConstraints = critical,CA:true\n"
            "keyUsage = critical,keyCertSign,cRLSign\n"
            "[v3_leaf]\nbasicConstraints = critical,CA:false\n"
            "keyUsage = critical,digitalSignature\n",
            encoding="utf-8",
        )
        openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", self.path / "ca.key")
        openssl(
            "req",
            "-new",
            "-key",
            self.path / "ca.key",
            "-subj",
            "/CN=Fixture CA",
            "-out",
            self.path / "ca.csr",
        )
        openssl(
            "ca",
            "-batch",
            "-selfsign",
            "-config",
            self.config,
            "-in",
            self.path / "ca.csr",
            "-out",
            self.path / "ca.pem",
            "-startdate",
            "20250101000000Z",
            "-enddate",
            "20350101000000Z",
            "-extensions",
            "v3_ca",
            "-notext",
            cwd=self.path,
        )
        self.orders = 0
        self.order = None

    def issue(self, csr):
        csr_file = self.path / "leaf.csr"
        csr_file.write_bytes(csr)
        # Retain the CLI fixture preflight, but accept the DER used by ACME.
        encoding = "PEM" if csr.startswith(b"-----BEGIN ") else "DER"
        try:
            description = openssl(
                "req",
                "-inform",
                encoding,
                "-in",
                csr_file,
                "-noout",
                "-text",
                "-verify",
            )
        except subprocess.CalledProcessError as error:
            raise ValueError("CSR cannot be parsed or verified") from error
        if not (
            has_algorithm(description, b"Public Key Algorithm")
            and has_algorithm(description, b"Signature Algorithm")
        ):
            raise ValueError("CSR key and signature must both be ML-DSA-65")
        openssl(
            "ca",
            "-batch",
            "-config",
            self.config,
            "-inform",
            encoding,
            "-in",
            csr_file,
            "-out",
            self.path / "leaf.pem",
            "-startdate",
            "20251201000000Z",
            "-enddate",
            "20270101000000Z",
            "-extensions",
            "v3_leaf",
            "-notext",
            cwd=self.path,
        )
        return (self.path / "leaf.pem").read_bytes()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def reply(self, status, body, content_type="application/json", **headers):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(body)

    def json_reply(self, status, value, **headers):
        self.reply(status, json.dumps(value).encode(), **headers)

    def do_GET(self):
        ca = self.server.authority
        if self.path == "/directory":
            self.json_reply(
                200,
                {
                    "meta": {"profiles": {PROFILE: "Test ML-DSA-65 X.509"}},
                    "newOrder": "/order",
                },
            )
        elif self.path == "/certificate" and ca.order and ca.order.get("certificate"):
            headers = (
                {"Link": '</alternate>; rel="acme-optional-alternate"'}
                if ca.order["alternate"]
                else {}
            )
            self.reply(
                200,
                ca.order["certificate"],
                "application/pem-certificate-chain",
                **headers,
            )
        elif (
            self.path == "/alternate"
            and ca.order
            and ca.order.get("certificate")
            and ca.order["alternate"]
        ):
            ca.order["alternate_polls"] += 1
            if ca.order["alternate_polls"] == 1:
                self.reply(202, b"", Retry_After="1")
            else:
                self.reply(
                    200,
                    ca.order["alternate_certificate"],
                    "application/pem-certificate-chain",
                )
        elif self.path == "/bad-alternate":
            self.reply(202, b"invalid", Retry_After="not-a-number")
        else:
            self.json_reply(404, {"error": "not found"})

    def do_POST(self):
        ca = self.server.authority
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 65536:
                raise ValueError("invalid request length")
            data = json.loads(self.rfile.read(length))
            if self.path == "/order":
                if (
                    not isinstance(data, dict)
                    or set(data) - {"profile", "key_type", "alternate"}
                    or data.get("profile") != PROFILE
                    or data.get("key_type") != "ML-DSA-65"
                    or not isinstance(data.get("alternate", False), bool)
                ):
                    raise ValueError("unsupported profile or key type")
                ca.orders += 1
                ca.order = {
                    "certificate": None,
                    "alternate": data.get("alternate", False),
                    "alternate_polls": 0,
                }
                self.json_reply(201, {"status": "ready", "finalize": "/finalize"})
            elif (
                self.path == "/finalize"
                and ca.order
                and ca.order["certificate"] is None
            ):
                csr = base64.b64decode(data["csr"], validate=True)
                certificate = ca.issue(csr)
                if ca.order["alternate"]:
                    ca.order["alternate_certificate"] = ca.issue(csr)
                ca.order["certificate"] = certificate
                self.json_reply(200, {"status": "valid", "certificate": "/certificate"})
            else:
                self.json_reply(404, {"error": "not found"})
        except subprocess.TimeoutExpired:
            self.json_reply(500, {"error": "OpenSSL timed out"})
        except subprocess.CalledProcessError:
            self.json_reply(500, {"error": "OpenSSL failed"})
        except (ValueError, KeyError, TypeError):
            self.json_reply(400, {"error": "malformed request"})


class Client:
    def __init__(self, base):
        self.base = base
        self.opener = build_opener(ProxyHandler({}))

    def request(self, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        request = Request(
            self.base + path, data=data, headers={"Content-Type": "application/json"}
        )
        try:
            response = self.opener.open(request, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.headers, response.read()

    def alternate(self, path):
        for _ in range(2):
            status, headers, body = self.request(path)
            if status == 202:
                if body or headers.get("Retry-After") != "1":
                    raise ValueError("nonconforming 202 response")
            elif (
                status == 200
                and headers.get_content_type() == "application/pem-certificate-chain"
            ):
                if not body.startswith(b"-----BEGIN CERTIFICATE-----"):
                    raise ValueError("nonconforming certificate")
                return body
            else:
                raise ValueError("unexpected alternate response")
        raise ValueError("alternate still pending")


def run():
    print(
        "fixture-sha256=" + hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        flush=True,
    )
    with tempfile.TemporaryDirectory(
        prefix="pqc-acme-", dir=os.environ.get("PQC_TMPDIR")
    ) as tmp:
        ca = Authority(tmp)
        server = HTTPServer(("127.0.0.1", 0), Handler)
        server.authority = ca
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            client = Client(f"http://127.0.0.1:{server.server_port}")
            status, _, body = client.request("/directory")
            directory = json.loads(body)
            assert status == 200 and directory["meta"]["profiles"] == {
                PROFILE: "Test ML-DSA-65 X.509"
            }
            assert (
                client.request(
                    "/order", {"profile": "unknown", "key_type": "ML-DSA-65"}
                )[0]
                == 400
            )
            assert (
                client.request("/order", {"profile": PROFILE, "key_type": "EC"})[0]
                == 400
            )
            assert ca.orders == 0
            assert (
                client.request(
                    directory["newOrder"],
                    {"profile": PROFILE, "key_type": "ML-DSA-65", "alternate": True},
                )[0]
                == 201
            )
            assert client.request("/finalize", {"csr": "!"})[0] == 400
            openssl(
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                ca.path / "ec.key",
            )
            openssl(
                "req",
                "-new",
                "-key",
                ca.path / "ec.key",
                "-subj",
                "/CN=ML-DSA-65",
                "-out",
                ca.path / "ec.csr",
            )
            ec_csr = base64.b64encode((ca.path / "ec.csr").read_bytes()).decode()
            assert client.request("/finalize", {"csr": ec_csr})[0] == 400
            openssl("genpkey", "-algorithm", "ML-DSA-65", "-out", ca.path / "leaf.key")
            openssl(
                "req",
                "-new",
                "-key",
                ca.path / "leaf.key",
                "-subj",
                "/CN=fixture.example",
                "-out",
                ca.path / "request.pem",
            )
            csr = (ca.path / "request.pem").read_bytes()
            status, _, body = client.request(
                "/finalize", {"csr": base64.b64encode(csr).decode()}
            )
            result = json.loads(body)
            assert status == 200 and result["status"] == "valid"
            assert ca.orders == 1
            cert_status, cert_headers, cert_body = client.request(result["certificate"])
            assert (
                cert_status == 200
                and cert_headers.get_content_type()
                == "application/pem-certificate-chain"
            )
            assert cert_headers["Link"] == '</alternate>; rel="acme-optional-alternate"'
            (ca.path / "download.pem").write_bytes(cert_body)
            assert (
                client.request("/finalize", {"csr": base64.b64encode(csr).decode()})[0]
                == 404
            )
            try:
                client.alternate("/bad-alternate")
            except ValueError as error:
                assert str(error) == "nonconforming 202 response"
            else:
                raise AssertionError("nonconforming alternate accepted")
            certificate = client.alternate(
                cert_headers["Link"].split(";", 1)[0].strip("<>")
            )
            assert ca.order["alternate_polls"] == 2
            (ca.path / "download-alternate.pem").write_bytes(certificate)
            assert openssl("x509", "-outform", "DER", input_bytes=certificate) != (
                openssl("x509", "-outform", "DER", input_bytes=cert_body)
            ), "primary and alternate certificates have identical DER"
            cert_public = openssl(
                "x509", "-in", ca.path / "download.pem", "-pubkey", "-noout"
            )
            csr_public = openssl(
                "req", "-in", ca.path / "request.pem", "-pubkey", "-noout"
            )
            assert cert_public == csr_public
            assert (
                openssl(
                    "x509",
                    "-in",
                    ca.path / "download-alternate.pem",
                    "-pubkey",
                    "-noout",
                )
                == csr_public
            )
            text = openssl("x509", "-in", ca.path / "download.pem", "-text", "-noout")
            assert has_algorithm(text, b"Public Key Algorithm")
            assert has_algorithm(text, b"Signature Algorithm")
            for downloaded in ("download.pem", "download-alternate.pem"):
                openssl(
                    "verify",
                    "-attime",
                    str(CLOCK),
                    "-CAfile",
                    ca.path / "ca.pem",
                    "-no-CApath",
                    "-no-CAstore",
                    ca.path / downloaded,
                )
            try:
                openssl(
                    "verify",
                    "-attime",
                    str(BEFORE_LEAF_VALIDITY),
                    "-CAfile",
                    ca.path / "ca.pem",
                    "-no-CApath",
                    "-no-CAstore",
                    ca.path / "download.pem",
                )
            except subprocess.CalledProcessError as error:
                assert (
                    b"at 0 depth lookup: certificate is not yet valid" in error.stderr
                ), "verification did not reject the leaf before its validity period"
            else:
                raise AssertionError("certificate accepted before validity")
            assert (
                client.request("/order", {"profile": PROFILE, "key_type": "ML-DSA-65"})[
                    0
                ]
                == 201
            )
            status, _, body = client.request(
                "/finalize", {"csr": base64.b64encode(csr).decode()}
            )
            assert status == 200
            cert_status, headers, cert_body = client.request(
                json.loads(body)["certificate"]
            )
            assert cert_status == 200
            assert headers.get_content_type() == "application/pem-certificate-chain"
            assert cert_body == ca.order["certificate"]
            assert cert_body.startswith(b"-----BEGIN CERTIFICATE-----")
            assert "Link" not in headers
            assert ca.orders == 2 and ca.order["alternate_polls"] == 0
            assert client.request("/alternate")[0] == 404
            print(
                "PASS profile/key selection, one order per scenario, "
                "ML-DSA CSR-bound issuance, fixed-clock verification"
            )
            print(
                "PASS malformed CSR, unsupported profile/key, duplicate finalize, "
                "202/Retry-After, malformed alternate"
            )
        finally:
            server.shutdown()
            worker.join()
            server.server_close()


if __name__ == "__main__":
    run()
