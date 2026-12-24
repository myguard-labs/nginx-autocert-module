#!/usr/bin/env python3
"""Exercise TLS serving, renewal and TTL re-learning with a loopback CA."""

import base64
import datetime
import hashlib
import itertools
import json
import os
import signal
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
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

HOST = "renewal.example.com"
BIN = os.environ["SERVER_BIN"]
BUILD = Path(os.environ.get("NGX_BUILD_DIR", str(Path(BIN).parent.parent)))
MODULE = BUILD / "objs/ngx_http_autocert_module.so"
REUSE_CASES = (
    "fresh",
    "complete-intermediate",
    "missing-anchor",
    "expired",
    "future",
    "wrong-name",
    "wrong-key",
    "missing-intermediate",
    "bad-intermediate",
    "client-auth-only",
    "permissive-key",
    "unreadable",
    "renew-window",
)


def wait_for(predicate, label):
    """Bound readiness waits and fail with the actual missing condition."""
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(f"timed out: {label}")


def certificate(
    root,
    name,
    *,
    expired=False,
    marker=True,
    identity=None,
    seconds=None,
    issuer=None,
    starts_at=None,
    client_auth_only=False,
):
    """Write a pair and optional prior-issuance marker in the real store layout."""
    directory = root / "store" / name
    directory.mkdir(parents=True, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity or name)])
    issuer_name, issuer_key = issuer if issuer is not None else (subject, key)
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            starts_at if starts_at is not None else now - datetime.timedelta(days=2)
        )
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
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if client_auth_only:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    leaf = builder.sign(issuer_key, hashes.SHA256())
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


def sign_order(body, issuer):
    """Issue a classical leaf for the one permitted fixture host."""
    payload = json.loads(body)["payload"]
    request = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    raw_csr = request["csr"]
    csr = x509.load_der_x509_csr(
        base64.urlsafe_b64decode(raw_csr + "=" * (-len(raw_csr) % 4))
    )
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert csr.is_signature_valid and list(san) == [x509.DNSName(HOST)]
    issuer_name, issuer_key = issuer
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)]))
        .issuer_name(issuer_name)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(san, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
    )


def run():
    """Use actual TLS, actual shared memory and a true master stop/start."""
    selected_reuse_case = os.environ.get("AUTOCERT_REUSE_CASE")
    if selected_reuse_case is not None and selected_reuse_case not in REUSE_CASES:
        raise ValueError(f"unknown AUTOCERT_REUSE_CASE: {selected_reuse_case!r}")

    with tempfile.TemporaryDirectory(prefix="ac-renewal-serving-") as directory:
        root = Path(directory)
        (root / "logs").mkdir()
        (root / "store").mkdir(mode=0o700)
        # 12d lifetime with 2d left: not due under renew_before 60s, due under
        # 3d (the window is at most a third of the lifetime, here 4d).
        wanted = certificate(
            root,
            HOST,
            starts_at=datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=10),
        )
        certificate(root, "expired.example.com", expired=True)
        certificate(root, "wrong.example.com", identity="other.example.com")
        certificate(root, "never.example.com", marker=False)
        isolated = certificate(root, "isolated.example.com", marker=False)
        # The loopback server and issued test leaves share this fixture-owned anchor.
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
                "7",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "subjectKeyIdentifier=hash",
                "-addext",
                "keyUsage=critical,digitalSignature,keyCertSign,cRLSign",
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
        directory_seen = threading.Event()
        order_seen = threading.Event()
        fail_order = threading.Event()
        orders = []
        issue_orders = False
        issued_pem = None
        nonces = itertools.count()
        issuer = (
            x509.load_pem_x509_certificate((root / "ca.pem").read_bytes()).subject,
            serialization.load_pem_private_key((root / "ca.key").read_bytes(), None),
        )
        issuance_anchor = root / "issuance.pem"
        issuance_anchor.write_bytes((root / "ca.pem").read_bytes())
        intermediate_key = ec.generate_private_key(ec.SECP256R1())
        intermediate_subject = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "fixture intermediate")]
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        intermediate_cert = (
            x509.CertificateBuilder()
            .subject_name(intermediate_subject)
            .issuer_name(issuer[0])
            .public_key(intermediate_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(
                    intermediate_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer[1].public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(issuer[1], hashes.SHA256())
        )
        intermediate = (intermediate_cert.subject, intermediate_key)

        class Handler(BaseHTTPRequestHandler):
            """Record actual newOrder requests and issue only in the TTL cases."""

            def log_message(self, *_args):
                pass

            def reply(self, code, payload=None, location=None):
                pem = isinstance(payload, bytes)
                body = (
                    payload
                    if pem
                    else (json.dumps(payload).encode() if payload is not None else b"")
                )
                self.send_response(code)
                nonce = base64.urlsafe_b64encode(
                    f"nonce-{next(nonces)}".encode("ascii")
                ).rstrip(b"=")
                self.send_header("Replay-Nonce", nonce.decode("ascii"))
                self.send_header(
                    "Content-Type",
                    "application/pem-certificate-chain" if pem else "application/json",
                )
                self.send_header("Content-Length", str(len(body)))
                if location:
                    self.send_header("Location", base + location)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/dir":
                    directory_seen.set()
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
                nonlocal issued_pem
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if self.path == "/account":
                    self.reply(201, {"status": "valid"}, "/account/1")
                elif self.path == "/order":
                    orders.append(self.path)
                    if issue_orders:
                        self.reply(
                            201,
                            {
                                "status": "ready",
                                "authorizations": [base + "/authz"],
                                "finalize": base + "/finalize",
                            },
                            "/order/1",
                        )
                        return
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
                elif issue_orders and self.path == "/finalize":
                    issued_pem = sign_order(body, issuer)
                    self.reply(200, {"status": "valid"})
                elif issue_orders and self.path == "/order/1":
                    self.reply(200, {"status": "valid", "certificate": base + "/cert"})
                elif issue_orders and self.path == "/cert":
                    assert issued_pem is not None
                    self.reply(200, issued_pem)
                elif self.path == "/authz":
                    self.reply(200, {"status": "valid"})
                else:
                    self.reply(404)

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

        def write_config(renew, seed, ttl="1h"):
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
    autocert_ca_issuance_certificate {issuance_anchor};
    autocert_store_path {root}/store;
    autocert_renew_before {renew};
    autocert_runtime_ttl {ttl};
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

        def peer(name, *, trusted=False):
            if trusted:
                client = ssl.create_default_context(cafile=str(root / "ca.pem"))
            else:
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

        def trusted_leaf(label, expected):
            # The marker is written just before publishing availability.
            # Wait out that narrow window without accepting a bootstrap leaf.
            def ready():
                try:
                    observed, _ = peer(HOST, trusted=True)
                except ssl.SSLCertVerificationError:
                    return False
                return observed == expected

            wait_for(ready, label)

        def ordered_fingerprint():
            assert issued_pem is not None, "the loopback CA did not issue a leaf"
            leaf = x509.load_pem_x509_certificate(issued_pem)
            return leaf.fingerprint(hashes.SHA256()).hex()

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

            stop(process)
            process = None
            issue_orders = True
            store = root / "store" / HOST
            marker = store / ".autocert-runtime"
            chain = store / "fullchain.pem"
            key = store / "privkey.pem"
            provisioned = f'certificate provisioned for "{HOST}"'
            evicted = f'runtime request "{HOST}" evicted'

            for case in REUSE_CASES:
                if selected_reuse_case not in (None, case):
                    continue
                # Start each scenario with actual issuance via the live driver.
                for path in (marker, chain, key):
                    path.unlink(missing_ok=True)
                (root / "logs/error.log").write_text("")
                before = len(orders)
                # Give the first real handshake room on a busy CI runner.
                # Each scenario still waits for idle eviction before relearning.
                write_config("60s", True, ttl="6s")
                process = start()
                wait_for(
                    lambda: marker.is_file() and provisioned in logs(),
                    "initial issuance",
                )
                issued = ordered_fingerprint()
                trusted_leaf(f"{case}: initial trusted handshake", issued)
                assert len(orders) == before + 1, (
                    case,
                    "initial order count",
                    len(orders),
                )
                wait_for(
                    lambda: evicted in logs() and not marker.exists(),
                    "TTL eviction removed the marker",
                )
                assert peer(HOST)[1] == "localhost", (
                    "eviction did not close the serve gate"
                )
                retained = x509.load_pem_x509_certificate(chain.read_bytes())
                assert retained.fingerprint(hashes.SHA256()).hex() == issued
                assert key.is_file()
                retained_fingerprint = issued
                print(
                    f"PASS {case}: initial issuance and TTL eviction "
                    "left the pair on disk",
                    flush=True,
                )

                if case == "complete-intermediate":
                    retained_fingerprint = certificate(
                        root, HOST, marker=False, issuer=intermediate
                    )
                    with chain.open("ab") as fullchain:
                        fullchain.write(
                            intermediate_cert.public_bytes(serialization.Encoding.PEM)
                        )
                elif case == "expired":
                    certificate(root, HOST, expired=True, marker=False, issuer=issuer)
                elif case == "future":
                    certificate(
                        root,
                        HOST,
                        marker=False,
                        issuer=issuer,
                        starts_at=datetime.datetime.now(datetime.timezone.utc)
                        + datetime.timedelta(hours=1),
                    )
                elif case == "wrong-name":
                    certificate(
                        root,
                        HOST,
                        identity="other.example.com",
                        marker=False,
                        issuer=issuer,
                    )
                elif case == "wrong-key":
                    key.write_bytes(
                        (root / "store/isolated.example.com/privkey.pem").read_bytes()
                    )
                elif case == "missing-intermediate":
                    # The retained leaf and key match, but the pinned issuance
                    # root cannot verify a leaf signed by this absent CA cert.
                    certificate(root, HOST, marker=False, issuer=intermediate)
                elif case == "bad-intermediate":
                    # Preserve the matching leaf and key. The trailing PEM block
                    # has a certificate label but cannot decode as an X.509 cert.
                    with chain.open("ab") as fullchain:
                        fullchain.write(
                            b"-----BEGIN CERTIFICATE-----\n"
                            b"MAEA\n"
                            b"-----END CERTIFICATE-----\n"
                        )
                elif case == "client-auth-only":
                    certificate(
                        root,
                        HOST,
                        marker=False,
                        issuer=issuer,
                        client_auth_only=True,
                    )
                elif case == "permissive-key":
                    key.chmod(0o644)
                elif case == "unreadable":
                    if os.geteuid() == 0:
                        chain.unlink()  # root can read a chmod 000 file
                    else:
                        chain.chmod(0)
                elif case == "renew-window":
                    certificate(root, HOST, marker=False, seconds=45, issuer=issuer)

                # The new worker uses ensure() against the same zone and store.
                # The old node and marker are already gone, so A6 cannot mask
                # the re-learning path by restoring an ISSUED node on reload.
                # The retained cases must perform their trusted handshake before the
                # second GC pass. Keep the same bounded wait for that eviction.
                write_config("60s", True, ttl="10s")
                before = len(orders)
                if case == "missing-anchor":
                    # The anchor must load with the config, so remove it from a
                    # new master before its first use. The held directory keeps
                    # the account, and so reuse, waiting until it is gone.
                    stop(process)
                    marker.unlink(missing_ok=True)
                    (root / "logs/error.log").write_text("")
                    allow_directory.clear()
                    directory_seen.clear()
                    process = start()
                    wait_for(directory_seen.is_set, "new worker asks the directory")
                    issuance_anchor.unlink()
                    allow_directory.set()
                    assert peer(HOST)[1] == "localhost", "pair served before reuse"
                else:
                    process.send_signal(signal.SIGHUP)
                if case == "missing-anchor" or (
                    case == "unreadable" and os.geteuid() != 0
                ):
                    failure_log = (
                        "cannot check retained issuance chain"
                        if case == "missing-anchor"
                        else "cannot read stored key/chain"
                    )
                    wait_for(
                        lambda failure_log=failure_log: failure_log in logs(),
                        f"{case} defers reuse",
                    )
                    assert len(orders) == before, f"{case} read failure ordered"
                    assert not marker.exists(), "unverified pair was published"
                    if case == "missing-anchor":
                        issuance_anchor.write_bytes((root / "ca.pem").read_bytes())
                    else:
                        chain.chmod(0o600)
                    wait_for(
                        lambda before=before: marker.is_file() or len(orders) > before,
                        f"restored {case} input allows retained pair",
                    )
                    assert len(orders) == before, f"{case} recovery ordered"
                    trusted_leaf(f"{case} recovery serves retained leaf", issued)
                    print(
                        f"PASS {case}: deferred, then reused without order",
                        flush=True,
                    )
                elif case in ("fresh", "complete-intermediate"):
                    wait_for(
                        lambda before=before: marker.is_file() or len(orders) > before,
                        "fresh leaf republished or an unexpected newOrder",
                    )
                    assert len(orders) == before, (
                        f"fresh re-learn posted {len(orders) - before} "
                        "extra local CA order(s)"
                    )
                    assert marker.read_text() == HOST
                    trusted_leaf(
                        f"{case} leaf served after relearning",
                        expected=retained_fingerprint,
                    )
                    wait_for(
                        lambda: logs().count(evicted) == 2 and not marker.exists(),
                        "next live GC pass removes the restored marker",
                    )
                    assert len(orders) == before
                    print(
                        f"PASS {case} re-learn: fingerprint "
                        f"{retained_fingerprint}, newOrder delta 0",
                        flush=True,
                    )
                else:
                    wait_for(
                        lambda before=before: (
                            marker.is_file()
                            and (
                                len(orders) == before or logs().count(provisioned) == 2
                            )
                        ),
                        f"{case} reissued through the local CA",
                    )
                    assert len(orders) == before + 1, (
                        case,
                        f"expected one reorder, saw {len(orders) - before}",
                    )
                    assert logs().count(provisioned) == 2, case
                    replacement = ordered_fingerprint()
                    assert replacement != issued, "the replacement leaf is unchanged"
                    trusted_leaf(f"{case}: replacement leaf served", replacement)
                    print(
                        f"PASS {case} re-learn: newOrder delta 1, replacement served",
                        flush=True,
                    )
                stop(process)
                process = None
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
