"""PQ transport to the ACME CA under "autocert_pqc require" (PQC-16).

A CA group with a "require" vhost must prove, on every connection and before
the client writes a request byte, that the handshake used a hybrid ML-KEM
group, an ML-DSA CertificateVerify and an ML-DSA issuer path to the
configured trust anchor. Nothing is read from the directory and no JWS
(account key, EAB or order) reaches a CA that fails one of these checks.
"auto" and "off" CA groups keep today's classical transport.

Build: "autocert_pqc require" is still rejected in configuration until PQC-18,
so this needs the key-exchange-only test build:

    AUTOCERT_TEST=1 AUTOCERT_TEST_PQC_REQUIRE=1 ./configure \\
        --with-http_ssl_module --with-threads --add-module=<module>

Run: python3 ci/pqc/test-acme-transport.py <nginx> [scenario ...]
The openssl CLI and Python's ssl module must use OpenSSL 3.5 or newer
(ML-KEM and ML-DSA). PQC_OPENSSL selects the CLI and PQC_TMPDIR the scratch
parent. Each loopback mock CA runs in its own Python process, so its
OPENSSL_CONF selects the TLS groups it offers. The mock logs every TLS
handshake and HTTP request; the assertions rely on those logs and on the
module's error log.

Scenarios (all require, unless stated):
  pq-valid              hybrid group, ML-DSA leaf and path: account POST is
                        sent; every connection is a full handshake although
                        the CA issues session tickets (resumption)
  group-missing         CA offers only classical groups: refused, no request
  classical-leaf        ECDSA leaf under the ML-DSA CA: refused, no request
  classical-chain       ML-DSA leaf under a classical CA chain: refused at
                        depth 1, no request
  classical-root        ML-DSA leaf and intermediate under a classical root:
                        refused at depth 2, no request
  wrong-san             ML-DSA leaf for another address: name mismatch
  partial-chain         CA sends the leaf without its intermediate: verify
                        fails, no request
  downgrade-later       first connection is PQ, later ones present an ECDSA
                        leaf: the directory is read, the next connection is
                        refused, no account POST (checked per connection)
  redirect              directory answers 302 to another PQ origin: never
                        followed
  cross-origin          directory names a second PQ origin: never contacted
  multi-ca              require (PQ CA), auto (classical CA), off (classical
                        CA) and a require+auto group on a classical CA in one
                        nginx: per-CA isolation, auto/off unchanged, the mixed
                        group fails closed
"""

import argparse
import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

if not __debug__:
    raise RuntimeError("test requires Python assertions")

PQ_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSIC_GROUPS = "X25519:P-256:P-384"
REFUSAL = "refusing (autocert_pqc require)"


def conf(value):
    """One nginx configuration argument, quoted so a path may hold spaces."""
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{text}"'


def openssl(*args):
    return subprocess.run(
        [os.environ.get("PQC_OPENSSL", "openssl"), *map(str, args)],
        capture_output=True,
        check=True,
        timeout=60,
    ).stdout


# --- loopback mock CA (child process) -------------------------------------


class MockCA(HTTPServer):
    timeout = 0.2

    def __init__(self, spec):
        super().__init__(("127.0.0.1", 0), Handler)
        self.spec = spec
        self.base = f"https://127.0.0.1:{self.server_port}"
        self.nonce = 0
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(spec["chain"], spec["key"])
        # TLS 1.3 tickets are on by default; keep them, so a client that
        # tried to resume would be visible.
        self.context.num_tickets = 2
        self.later = None
        if spec.get("later"):
            self.later = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.later.load_cert_chain(*spec["later"])
        self.accepted = 0

    def record(self, **event):
        with open(self.spec["events"], "a", encoding="ascii") as events:
            events.write(json.dumps(event) + "\n")

    def get_request(self):
        raw, address = self.socket.accept()
        raw.settimeout(3)
        try:
            context = self.context
            self.accepted += 1
            if self.later is not None and self.accepted > 1:
                context = self.later
            tls = context.wrap_socket(raw, server_side=True)
        except (OSError, ssl.SSLError) as error:
            self.record(
                event="handshake",
                ok=False,
                errtype=type(error).__name__,
                error=str(error)[:200],
            )
            raw.close()
            raise
        self.record(
            event="handshake",
            ok=True,
            version=tls.version(),
            reused=tls.session_reused,
        )
        return tls, address

    def handle_error(self, _request, _client_address):
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def parse_request(self):
        # Any bytes after the handshake, even a partial request line.
        self.server.record(event="bytes", size=len(self.raw_requestline))
        return super().parse_request()

    def reply(self, status, value=None, location=None, extra=None):
        ca = self.server
        ca.nonce += 1
        body = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce", f"mock-{ca.server_port}-{ca.nonce}")
        if value is not None:
            self.send_header(
                "Content-Type",
                "application/problem+json" if status >= 400 else "application/json",
            )
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", location)
        for name, field in (extra or {}).items():
            self.send_header(name, field)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def note(self, size=0):
        self.server.record(
            event="request", method=self.command, path=self.path, size=size
        )

    def do_HEAD(self):
        self.note()
        self.reply(200)

    def do_GET(self):
        ca, spec = self.server, self.server.spec
        self.note()
        if self.path == "/nonce":
            self.reply(204)
            return
        assert self.path == "/directory", self.path
        if spec.get("mode") == "redirect":
            self.reply(302, location=spec["other"] + "/directory")
            return
        base = spec["other"] if spec.get("mode") == "cross-origin" else ca.base
        self.reply(
            200,
            {
                "newNonce": base + "/nonce",
                "newAccount": base + "/account",
                "newOrder": base + "/new-order",
            },
        )

    def do_POST(self):
        ca = self.server
        size = int(self.headers.get("Content-Length", "0"))
        assert 0 < size < 65536, size
        self.rfile.read(size)
        self.note(size)
        if self.path == "/account":
            self.reply(
                201,
                {"status": "valid", "orders": ca.base + "/orders"},
                location=ca.base + "/acct/1",
            )
            return
        self.reply(
            403,
            {"type": "urn:ietf:params:acme:error:unauthorized", "detail": "mock"},
        )


def serve(spec_path):
    spec = json.loads(Path(spec_path).read_text(encoding="ascii"))
    with MockCA(spec) as ca:
        Path(spec["ready"]).write_text(str(ca.server_port), encoding="ascii")
        while True:
            ca.handle_request()


# --- PKI ---------------------------------------------------------------------


class PKI:
    def __init__(self, root):
        self.root = root
        self.serial = 0
        self.servers = {}
        self.trust = {}

    def key(self, name, algorithm):
        path = self.root / f"{name}.key"
        if algorithm == "ec":
            openssl(
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                path,
            )
        else:
            openssl("genpkey", "-algorithm", algorithm, "-out", path)
        return path

    def root_ca(self, name, algorithm):
        key = self.key(name, algorithm)
        cert = self.root / f"{name}.pem"
        openssl(
            "req",
            "-x509",
            "-key",
            key,
            "-subj",
            f"/CN={name}",
            "-days",
            2,
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-out",
            cert,
        )
        return cert, key

    def issue(self, name, algorithm, issuer, ca=False, san="IP:127.0.0.1"):
        key = self.key(name, algorithm)
        csr = self.root / f"{name}.csr"
        cert = self.root / f"{name}.pem"
        ext = self.root / f"{name}.ext"
        if ca:
            ext.write_text(
                "basicConstraints=critical,CA:TRUE\n"
                "keyUsage=critical,keyCertSign,cRLSign\n",
                encoding="ascii",
            )
        else:
            ext.write_text(
                f"basicConstraints=critical,CA:FALSE\nsubjectAltName={san}\n"
                "keyUsage=critical,digitalSignature\n"
                "extendedKeyUsage=serverAuth\n",
                encoding="ascii",
            )
        openssl("req", "-new", "-key", key, "-subj", f"/CN={name}", "-out", csr)
        self.serial += 1
        openssl(
            "x509",
            "-req",
            "-in",
            csr,
            "-CA",
            issuer[0],
            "-CAkey",
            issuer[1],
            "-days",
            2,
            "-set_serial",
            self.serial,
            "-extfile",
            ext,
            "-out",
            cert,
        )
        return cert, key

    def chain(self, name, *certs):
        path = self.root / f"{name}.chain.pem"
        path.write_bytes(b"".join(Path(c).read_bytes() for c in certs))
        return path

    def build(self):
        pq_root = self.root_ca("pq-root", "ML-DSA-65")
        ec_root = self.root_ca("ec-root", "ec")
        pq_int = self.issue("pq-int", "ML-DSA-65", pq_root, ca=True)
        ec_int = self.issue("ec-int", "ec", ec_root, ca=True)
        # An ML-DSA intermediate certified by the classical root.
        pq_int_ec = self.issue("pq-int-ec", "ML-DSA-65", ec_root, ca=True)
        leaves = {
            "pq": self.issue("pq-leaf", "ML-DSA-65", pq_int),
            "pq-other": self.issue("pq-other", "ML-DSA-65", pq_int),
            "wrong-san": self.issue(
                "wrong-san", "ML-DSA-65", pq_int, san="IP:127.0.0.2"
            ),
            "ec-under-pq": self.issue("ec-under-pq", "ec", pq_int),
            "pq-under-ec": self.issue("pq-under-ec", "ML-DSA-65", ec_int),
            "pq-under-ec-root": self.issue("pq-under-ec-root", "ML-DSA-65", pq_int_ec),
            "ec": self.issue("ec-leaf", "ec", ec_int),
        }
        intermediates = {
            "pq": pq_int,
            "pq-other": pq_int,
            "wrong-san": pq_int,
            "ec-under-pq": pq_int,
            "pq-under-ec": ec_int,
            "pq-under-ec-root": pq_int_ec,
            "ec": ec_int,
        }
        for name, (cert, key) in leaves.items():
            chain = self.chain(name, cert, intermediates[name][0])
            self.servers[name] = (chain, key)
        self.servers["partial"] = (leaves["pq"][0], leaves["pq"][1])
        self.trust = {"pq": pq_root[0], "ec": ec_root[0]}


# --- harness -----------------------------------------------------------------


class CA:
    """A mock CA child process and the events it logged."""

    def __init__(self, root, label, server, groups, mode=None, other=None, later=None):
        self.label = label
        self.dir = root / f"ca-{label}"
        self.dir.mkdir()
        self.events = self.dir / "events.jsonl"
        self.events.touch()
        ready = self.dir / "port"
        conf = self.dir / "openssl.cnf"
        conf.write_text(
            "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\n"
            "system_default = tls\n[tls]\n"
            f"Groups = {groups}\n",
            encoding="ascii",
        )
        spec = self.dir / "spec.json"
        spec.write_text(
            json.dumps(
                {
                    "chain": str(server[0]),
                    "key": str(server[1]),
                    "events": str(self.events),
                    "ready": str(ready),
                    "mode": mode,
                    "other": other.base if other else None,
                    "later": [str(path) for path in later] if later else None,
                }
            ),
            encoding="ascii",
        )
        env = dict(os.environ, OPENSSL_CONF=str(conf))
        with open(self.dir / "stderr", "wb") as stderr:
            self.proc = subprocess.Popen(
                [sys.executable, "-I", os.path.abspath(__file__), "--serve", str(spec)],
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=stderr,
            )
        deadline = time.monotonic() + 10
        try:
            while not ready.exists() or not ready.read_text(encoding="ascii"):
                assert self.proc.poll() is None, (self.dir / "stderr").read_text()
                assert time.monotonic() < deadline, f"mock CA {label} did not start"
                time.sleep(0.05)
        except BaseException:
            self.stop()
            raise
        self.base = f"https://127.0.0.1:{ready.read_text(encoding='ascii')}"

    def log(self):
        return [
            json.loads(line)
            for line in self.events.read_text(encoding="ascii").splitlines()
        ]

    def received(self):
        return [e for e in self.log() if e["event"] in ("bytes", "request")]

    def requests(self):
        return [e for e in self.log() if e["event"] == "request"]

    def handshakes(self):
        return [e for e in self.log() if e["event"] == "handshake"]

    def posted(self, path):
        return any(e["method"] == "POST" and e["path"] == path for e in self.requests())

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=10)


class Nginx:
    def __init__(self, binary, root, servers):
        self.root = root
        self.log = root / "error.log"
        (root / "store").mkdir()
        blocks = []
        for index, (name, ca, trust, mode) in enumerate(servers):
            blocks.append(
                f"    server {{ listen {conf(f'unix:{root}/s{index}.sock')} ssl;\n"
                f"        server_name {name}; autocert on; autocert_pqc {mode};\n"
                f"        autocert_ca {ca.base}/directory;\n"
                f"        autocert_ca_trusted_certificate {conf(trust)}; }}\n"
            )
        config = root / "nginx.conf"
        config.write_text(
            f"daemon off;\nmaster_process off;\npid {conf(root / 'nginx.pid')};\n"
            f"error_log {conf(self.log)} debug;\n"
            "events { worker_connections 64; }\n"
            "http {\n    access_log off;\n"
            f"    autocert_store_path {conf(root / 'store')};\n"
            "    autocert_renew_before 1h;\n" + "".join(blocks) + "}\n",
            encoding="ascii",
        )
        args = [binary, "-p", str(root), "-c", str(config), "-e", str(self.log)]
        checked = subprocess.run(
            [*args, "-t"], capture_output=True, timeout=20, check=False
        )
        assert checked.returncode == 0, checked.stderr.decode()[-2000:]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL)

    def text(self):
        return self.log.read_text(encoding="utf-8", errors="replace")

    def wait(self, predicate, explanation, timeout=20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            assert self.proc.poll() is None, f"nginx exited: {self.text()[-2500:]}"
            if predicate():
                return
            time.sleep(0.05)
        events = [line for line in self.text().splitlines() if "autocert:" in line]
        raise AssertionError(f"{explanation}: {events[-12:]}")

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def handshake_reached(ca):
    """A TLS handshake completed at the mock, or nginx closed right after it.

    nginx refuses after the client handshake and closes the socket, which can
    reset the mock while it is still writing session tickets. That surfaces as
    BrokenPipeError/ConnectionResetError, not as a failed handshake. A TLS
    alert, timeout or other SSLError stays a failure.
    """
    shakes = ca.handshakes()
    assert shakes, "no TLS handshake reached the mock"
    assert any(
        h["ok"] or h.get("errtype") in ("BrokenPipeError", "ConnectionResetError")
        for h in shakes
    ), shakes


def refused(nginx, ca, needle):
    """The handshake completed, the module refused, and no request was sent."""
    nginx.wait(lambda: needle in nginx.text(), f"{ca.label}: no refusal {needle!r}")
    # The first bootstrap ends after the refusal; any later request would be
    # visible within the same log read.
    time.sleep(0.5)
    assert ca.received() == [], ca.received()
    handshake_reached(ca)


def account_created(nginx, ca):
    nginx.wait(lambda: ca.posted("/account"), f"{ca.label}: no newAccount POST")
    assert REFUSAL not in nginx.text(), nginx.text()[-2000:]


def run(binary, root, pki, scenario):
    path = root / scenario
    path.mkdir()
    with contextlib.ExitStack() as stack:

        def ca(label, server, groups=PQ_GROUPS, mode=None, other=None, later=None):
            later = pki.servers[later] if later else None
            mock = CA(path, label, pki.servers[server], groups, mode, other, later)
            stack.callback(mock.stop)
            return mock

        def nginx(*servers):
            proc = Nginx(binary, path, servers)
            stack.callback(proc.stop)
            return proc

        pq, ec = pki.trust["pq"], pki.trust["ec"]
        if scenario == "pq-valid":
            mock = ca("pq", "pq")
            n = nginx(("a.test", mock, pq, "require"))
            account_created(n, mock)
            shakes = mock.handshakes()
            assert len(shakes) >= 3 and all(h["ok"] for h in shakes), shakes
            assert all(h["version"] == "TLSv1.3" for h in shakes), shakes
            assert not any(h["reused"] for h in shakes), shakes
            # One snapshot of the live log: nginx may send more requests
            # while the assertions run. The mock records "bytes" before the
            # matching "request", so the prefix through the first newAccount
            # POST holds complete pairs only; later events are ignored.
            events = mock.log()
            end = next(
                i
                for i, e in enumerate(events)
                if e["event"] == "request"
                and e["method"] == "POST"
                and e["path"] == "/account"
            )
            prefix = events[: end + 1]
            paths = [e["path"] for e in prefix if e["event"] == "request"]
            assert paths[0] == "/directory", paths
            # The raw byte receipt that the refusal scenarios rely on works.
            seen = [e for e in prefix if e["event"] == "bytes"]
            assert len(seen) == len(paths) and all(e["size"] > 0 for e in seen), seen
            print(
                f"PASS pq-valid: {len(shakes)} full TLS 1.3 handshakes, "
                f"requests {paths[:3]}; resumption: none reused"
            )
        elif scenario == "group-missing":
            mock = ca("classic-groups", "pq", groups=CLASSIC_GROUPS)
            n = nginx(("a.test", mock, pq, "require"))
            refused(n, mock, 'negotiated key exchange "x25519"')
            print("PASS group-missing: x25519 refused before any request")
        elif scenario == "classical-leaf":
            mock = ca("ec-leaf", "ec-under-pq")
            n = nginx(("a.test", mock, pq, "require"))
            refused(n, mock, 'signed the handshake with "ecdsa_secp256r1_sha256"')
            print("PASS classical-leaf: ECDSA CertificateVerify refused")
        elif scenario == "classical-chain":
            mock = ca("ec-chain", "pq-under-ec")
            n = nginx(("a.test", mock, ec, "require"))
            refused(n, mock, "classical issuer key at depth 1")
            print("PASS classical-chain: ML-DSA leaf under ECDSA CA refused")
        elif scenario == "classical-root":
            mock = ca("ec-root", "pq-under-ec-root")
            n = nginx(("a.test", mock, ec, "require"))
            refused(n, mock, "classical issuer key at depth 2")
            print("PASS classical-root: ML-DSA path to ECDSA root refused")
        elif scenario == "downgrade-later":
            mock = ca("downgrade", "pq", later="ec-under-pq")
            n = nginx(("a.test", mock, pq, "require"))
            n.wait(
                lambda: (
                    'signed the handshake with "ecdsa_secp256r1_sha256"' in n.text()
                ),
                "later classical connection not refused",
            )
            time.sleep(0.5)
            paths = [e["path"] for e in mock.requests()]
            assert paths == ["/directory"], paths
            events = [e["event"] for e in mock.received()]
            assert events == ["bytes", "request"], events
            assert len(mock.handshakes()) >= 2, mock.handshakes()
            print(
                "PASS downgrade-later: PQ directory read, classical reconnect refused"
            )
        elif scenario == "wrong-san":
            mock = ca("wrong-san", "wrong-san")
            n = nginx(("a.test", mock, pq, "require"))
            n.wait(lambda: "certificate name mismatch" in n.text(), "no mismatch")
            time.sleep(0.5)
            assert mock.received() == [], mock.received()
            assert REFUSAL not in n.text()
            print("PASS wrong-san: host check still refuses under require")
        elif scenario == "partial-chain":
            mock = ca("partial", "partial")
            n = nginx(("a.test", mock, pq, "require"))
            n.wait(lambda: "certificate verify failed" in n.text(), "no failure")
            time.sleep(0.5)
            assert mock.received() == [], mock.received()
            print("PASS partial-chain: missing intermediate fails verification")
        elif scenario in {"redirect", "cross-origin"}:
            other = ca("other", "pq-other")
            mock = ca("primary", "pq", mode=scenario, other=other)
            n = nginx(("a.test", mock, pq, "require"))
            n.wait(
                lambda: any(e["path"] == "/directory" for e in mock.requests()),
                "no directory request",
            )
            if scenario == "cross-origin":
                n.wait(
                    lambda: "leaves the configured CA origin" in n.text(),
                    "cross-origin URL not refused",
                )
            else:
                n.wait(
                    lambda: "no ACME account came up" in n.text(),
                    "redirect bootstrap did not end",
                )
            time.sleep(0.5)
            assert other.received() == [], other.received()
            assert other.handshakes() == [], other.handshakes()
            assert [e["method"] for e in mock.requests()] == ["GET"], mock.requests()
            print(f"PASS {scenario}: second origin never contacted, no JWS sent")
        elif scenario == "multi-ca":
            pq_ca = ca("require-pq", "pq")
            auto_ca = ca("auto-classic", "ec", groups=CLASSIC_GROUPS)
            off_ca = ca("off-classic", "ec", groups=CLASSIC_GROUPS)
            mixed_ca = ca("mixed-classic", "ec", groups=CLASSIC_GROUPS)
            n = nginx(
                ("a.test", pq_ca, pq, "require"),
                ("b.test", auto_ca, ec, "auto"),
                ("c.test", off_ca, ec, "off"),
                ("d.test", mixed_ca, ec, "require"),
                ("e.test", mixed_ca, ec, "auto"),
            )
            for mock in (pq_ca, auto_ca, off_ca):
                n.wait(lambda m=mock: m.posted("/account"), f"{mock.label}: no POST")
            n.wait(
                lambda: (
                    "no ACME account came up" in n.text()
                    or "some ACME accounts did not come up" in n.text()
                ),
                "bootstrap chain did not finish",
            )
            assert mixed_ca.received() == [], mixed_ca.received()
            handshake_reached(mixed_ca)
            assert n.text().count(REFUSAL) >= 1
            print(
                "PASS multi-ca: require CA over PQ, auto and off CAs classical, "
                "require+auto group on a classical CA refused"
            )
        else:
            raise SystemExit(f"unknown scenario {scenario}")


SCENARIOS = (
    "pq-valid",
    "group-missing",
    "classical-leaf",
    "classical-chain",
    "classical-root",
    "wrong-san",
    "partial-chain",
    "downgrade-later",
    "redirect",
    "cross-origin",
    "multi-ca",
)


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--serve":
        serve(sys.argv[2])
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("nginx", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("scenarios", nargs="*")
    args = parser.parse_args()
    unknown = set(args.scenarios) - set(SCENARIOS)
    assert not unknown, f"unknown scenarios {sorted(unknown)}"
    assert ssl.OPENSSL_VERSION_INFO >= (3, 5), ssl.OPENSSL_VERSION
    with tempfile.TemporaryDirectory(
        prefix="pqc-acme-transport-", dir=os.environ.get("PQC_TMPDIR")
    ) as temp:
        root = Path(temp)
        pki = PKI(root)
        pki.build()
        for scenario in args.scenarios or SCENARIOS:
            run(args.nginx, root, pki, scenario)


if __name__ == "__main__":
    socket.setdefaulttimeout(10)
    main()
