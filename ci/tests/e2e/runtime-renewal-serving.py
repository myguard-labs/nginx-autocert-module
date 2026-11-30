#!/usr/bin/env python3
"""Keep the issued runtime leaf while the real driver requests/retries renewal."""

import datetime
import hashlib
import itertools
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

HOST = "renewal.example.com"
BIN = os.environ["SERVER_BIN"]
BUILD = Path(os.environ.get("NGX_BUILD_DIR", str(Path(BIN).parent.parent)))
MODULE = BUILD / "objs/ngx_http_autocert_module.so"


def wait_for(predicate, label):
    """Bound readiness waits and fail with the actual missing condition."""
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out: {label}")


def certificate(root, name, *, expired=False, marker=True, identity=None, seconds=None):
    """Write a pair and optional prior-issuance marker in the real store layout."""
    directory = root / "store" / name
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity or name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=2))
        .not_valid_after(
            now + datetime.timedelta(seconds=-60)
            if expired
            else now + datetime.timedelta(seconds=seconds)
            if seconds is not None
            else now + datetime.timedelta(days=2)
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(identity or name)]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    (directory / "privkey.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (directory / "privkey.pem").chmod(0o600)
    (directory / "fullchain.pem").write_bytes(
        leaf.public_bytes(serialization.Encoding.PEM)
    )
    if marker:
        (directory / ".autocert-runtime").write_text(name)
    return leaf.fingerprint(hashes.SHA256()).hex()


def run():
    """Use actual TLS, actual shared memory and a true master stop/start."""
    with tempfile.TemporaryDirectory(prefix="ac-renewal-serving-") as directory:
        root = Path(directory)
        (root / "logs").mkdir()
        (root / "store").mkdir(mode=0o700)
        wanted = certificate(root, HOST)
        certificate(root, "expired.example.com", expired=True)
        certificate(root, "wrong.example.com", identity="other.example.com")
        certificate(root, "never.example.com", marker=False)
        isolated = certificate(root, "isolated.example.com", marker=False)
        # The mock CA's verified HTTPS transport is independent of the stored leaf.
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                str(root / "ca.key"),
                "-out",
                str(root / "ca.pem"),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        allow_directory = threading.Event()
        order_seen = threading.Event()
        fail_order = threading.Event()
        nonces = itertools.count()

        class Handler(BaseHTTPRequestHandler):
            """Hold an actual newOrder response, then fail it deterministically."""

            def log_message(self, *_args):
                pass

            def reply(self, code, payload=None, location=None):
                body = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(code)
                self.send_header("Replay-Nonce", f"nonce-{next(nonces)}")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if location:
                    self.send_header("Location", base + location)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/dir":
                    if not allow_directory.wait(25):
                        return
                    self.reply(
                        200,
                        {
                            "newNonce": base + "/nonce",
                            "newAccount": base + "/account",
                            "newOrder": base + "/order",
                        },
                    )
                else:
                    self.reply(204)

            do_HEAD = do_GET

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/account":
                    self.reply(201, {"status": "valid"}, "/account/1")
                elif self.path == "/order":
                    order_seen.set()
                    if not fail_order.wait(25):
                        return
                    self.reply(
                        400,
                        {
                            "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                            "detail": "renewal failure control",
                        },
                    )
                else:
                    self.reply(200, {"status": "valid"})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        base = f"https://127.0.0.1:{server.server_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "ca.pem", root / "ca.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        conf = root / "nginx.conf"
        process = None

        def write_config(renew, seed):
            conf.write_text(f"""load_module {MODULE};
{("user root;" if os.geteuid() == 0 else "")}
master_process on;
daemon off;
pid {root}/nginx.pid;
error_log {root}/logs/error.log notice;
events {{}}
http {{
    access_log off;
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca {base}/dir;
    autocert_ca_trusted_certificate {root}/ca.pem;
    autocert_store_path {root}/store;
    autocert_renew_before {renew};
    autocert_runtime_ttl 10s;
    {f"autocert_test_runtime_request {HOST};" if seed else ""}
    server {{ listen 127.0.0.1:{port} ssl; server_name ~^.+$; autocert on; }}
    server {{
        listen 127.0.0.1:{port} ssl; server_name isolated.example.com; autocert off;
        ssl_certificate {root}/store/isolated.example.com/fullchain.pem;
        ssl_certificate_key {root}/store/isolated.example.com/privkey.pem;
    }}
}}
""")

        def logs():
            path = root / "logs/error.log"
            return path.read_text() if path.exists() else ""

        def start():
            return subprocess.Popen(
                [BIN, "-p", str(root), "-c", str(conf)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )

        def stop(proc):
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise AssertionError("master did not stop cleanly") from None
            assert proc.returncode == 0, proc.stderr.read().decode()

        def peer(name):
            client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            client.check_hostname = False
            client.verify_mode = ssl.CERT_NONE
            with (
                socket.create_connection(("127.0.0.1", port), timeout=3) as raw,
                client.wrap_socket(raw, server_hostname=name) as tls,
            ):
                der = tls.getpeercert(binary_form=True)
            leaf = x509.load_der_x509_certificate(der)
            cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            return hashlib.sha256(der).hexdigest(), cn

        def same(label):
            actual, cn = peer(HOST)
            assert actual == wanted, (
                f"{label}: fingerprint mismatch; "
                f"CN={cn}, expected={wanted}, actual={actual}"
            )
            print(f"PASS {label}: {actual}", flush=True)

        try:
            write_config("60s", True)
            process = start()
            wait_for(
                lambda: f'seeded test runtime request "{HOST}"' in logs(),
                "fresh restore then REQUESTED publication",
            )
            same("fresh valid leaf while REQUESTED")
            for name in (
                "expired.example.com",
                "wrong.example.com",
                "never.example.com",
            ):
                actual, cn = peer(name)
                assert cn == "localhost" and actual != wanted, (name, cn, actual)
                print(f"PASS rejected {name}: CN={cn}", flush=True)
            assert peer("isolated.example.com")[0] == isolated
            print("PASS isolated vhost retains its own leaf", flush=True)
            allow_directory.set()
            wait_for(order_seen.is_set, "real driver PENDING newOrder")
            same("pending renewal")
            fail_order.set()
            wait_for(
                lambda: f'ACME order failed for "{HOST}"' in logs(), "failed renewal"
            )
            same("failed renewal")
            old_pid = process.pid
            stop(process)
            process = None
            (root / "logs/error.log").write_text("")
            allow_directory.clear()
            order_seen.clear()
            fail_order.clear()
            write_config("3d", False)
            process = start()
            assert process.pid != old_pid
            wait_for(
                lambda: f'A6 restored runtime name "{HOST}"' in logs(),
                "restart restore of due-but-unexpired leaf",
            )
            same("restart inside renewal window")
            allow_directory.set()
            wait_for(order_seen.is_set, "restart renewal reaches PENDING")
            same("restart pending renewal")
            fail_order.set()
            wait_for(
                lambda: f'ACME order failed for "{HOST}"' in logs(), "restart failure"
            )
            same("restart failed renewal")
            # Warm a real short-lived replacement in the same cache entry,
            # then cross notAfter without restarting or clearing the registry.
            short = certificate(root, HOST, seconds=5)
            wait_for(lambda: peer(HOST)[0] == short, "warm short-lived cached leaf")
            print("PASS warmed unexpired replacement leaf", flush=True)
            expiry = x509.load_pem_x509_certificate(
                (root / "store" / HOST / "fullchain.pem").read_bytes()
            ).not_valid_after_utc.timestamp()
            wait_for(lambda: time.time() > expiry + 1, "cross cached leaf expiry")
            actual, cn = peer(HOST)
            assert cn == "localhost" and actual != short, (
                f"cached expired leaf was served: CN={cn}, fingerprint={actual}"
            )
            print("PASS cached expired leaf falls back to bootstrap", flush=True)
        except BaseException:
            print(logs(), flush=True)
            raise
        finally:
            allow_directory.set()
            fail_order.set()
            if process is not None:
                stop(process)
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    run()
