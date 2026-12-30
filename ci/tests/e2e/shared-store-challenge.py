"""Two independent stores, with Pebble's validation ports on the peer only."""
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause

import argparse
import concurrent.futures
import contextlib
import ipaddress
import json
import os
import re
import runpy
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

SERVER = Path(os.environ["SERVER_BIN"]).resolve()
MODULE = (
    Path(os.environ["NGX_BUILD_DIR"]).resolve() / "objs/ngx_http_autocert_module.so"
)
ALPN = "acme-tls/1"
STOP = threading.Event()
REJECTED = "the shared store holds a challenge answer that was rejected"


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def wait_for(description, probe, seconds=45):
    deadline = time.monotonic() + seconds
    while True:
        result = probe()
        if result:
            return result
        require(time.monotonic() < deadline, description)
        require(not STOP.wait(0.08), "fixture interrupted")


def run(*args, **kwargs):
    result = subprocess.run(
        args, check=False, capture_output=True, timeout=60, **kwargs
    )
    require(result.returncode == 0, f"{args[0]} exited {result.returncode}")
    return result


def ports(count):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind(("0.0.0.0", 0))
        udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        udp.bind(sockets[0].getsockname())
        return [sock.getsockname()[1] for sock in sockets]


def http(address, port, path, host="localhost"):
    conn = HTTPConnection(address, port, timeout=1)
    try:
        conn.request("GET", path, headers={"Host": host})
        response = conn.getresponse()
        return response.status, response.read()
    except OSError:
        return 0, b""
    finally:
        conn.close()


def alpn(address, port, name):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # This fixture probes the temporary self-signed ACME listener certificate.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols([ALPN])
    try:
        with (
            socket.create_connection((address, port), timeout=1) as conn,
            context.wrap_socket(conn, server_hostname=name) as tls,
        ):
            return tls.selected_alpn_protocol() == ALPN
    except OSError:
        return False


class Containers:
    def __init__(self, path, stack):
        self.path = path
        self.stack = stack
        self.tag = f"ac-chal-{os.getpid()}-{secrets.token_hex(4)}"
        self.labels = (
            "--label",
            f"myguard.run={self.tag}",
            "--label",
            f"myguard.e2e.owner={os.environ['AC_E2E_OWNER']}",
        )
        self.network = (
            run("docker", "network", "create", *self.labels, self.tag)
            .stdout.decode()
            .strip()
        )
        stack.callback(run, "docker", "network", "rm", self.network)
        self.gateway = self.inspect(
            "network", self.network, "{{(index .IPAM.Config 0).Gateway}}"
        )
        self.dns, self.management = ports(2)
        dns = self.start(
            "resolver",
            os.environ["CHALLTESTSRV_IMAGE"],
            [
                "-p",
                f"127.0.0.1:{self.dns}:53/udp",
                "-p",
                f"127.0.0.1:{self.dns}:53/tcp",
                "-p",
                f"127.0.0.1:{self.management}:8055",
            ],
            "-dnsserver",
            ":53",
            "-management",
            ":8055",
            "-http01",
            "",
            "-https01",
            "",
            "-tlsalpn01",
            "",
            "-doh",
            "",
            "-defaultIPv4",
            self.gateway,
            "-defaultIPv6",
            "",
        )
        self.dns_ip = self.inspect(
            "container", dns, "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        )
        wait_for(
            "challenge DNS API never started",
            lambda: self.ready("http", self.management),
        )
        self.dns_post("add-a", {"host": "pebble.", "addresses": ["127.0.0.1"]})

    @staticmethod
    def inspect(kind, target, template):
        return (
            run("docker", kind, "inspect", "-f", template, target)
            .stdout.decode()
            .strip()
        )

    @staticmethod
    def ready(scheme, port, path="/dir"):
        return (
            subprocess.run(
                [
                    "curl",
                    "-ksS",
                    "--noproxy",
                    "*",
                    "--max-time",
                    "1",
                    f"{scheme}://127.0.0.1:{port}{path}",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )

    def dns_post(self, action, body):
        run(
            "curl",
            "-fsS",
            "--noproxy",
            "*",
            "--max-time",
            "2",
            "-X",
            "POST",
            f"http://127.0.0.1:{self.management}/{action}",
            "-d",
            json.dumps(body),
        )

    def start(self, name, image, options, *args, stack=None):
        container = (
            run(
                "docker",
                "run",
                "-d",
                "--name",
                f"{self.tag}-{name}",
                *self.labels,
                "--network",
                self.network,
                *options,
                image,
                *args,
            )
            .stdout.decode()
            .strip()
        )
        (stack or self.stack).callback(run, "docker", "rm", "-f", container)
        return container


def terminate(proc):
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGCONT)
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)


def launch(stack, log, *args):
    with log.open("ab") as output:
        proc = subprocess.Popen(
            args, stdout=output, stderr=output, start_new_session=True
        )
    stack.callback(terminate, proc)
    return proc


class Fixture:
    def __init__(self, docker, case, stack):
        self.stack = stack
        self.docker = docker
        self.path = docker.path / case
        self.path.mkdir()
        self.sock = self.path / "redis.sock"
        self.redis_proc = launch(
            stack,
            self.path / "redis.log",
            "redis-server",
            "--port",
            "0",
            "--unixsocket",
            str(self.sock),
            "--unixsocketperm",
            "700",
            "--dir",
            str(self.path),
            "--save",
            "",
            "--appendonly",
            "no",
        )
        wait_for("Redis Unix socket never appeared", self.sock.exists)
        self.key = self.path / "shared.key"
        run("openssl", "rand", "-base64", "-out", str(self.key), "32")
        self.key.chmod(0o600)
        self.prefix = "challenge"
        self.chal = f"{self.prefix}:v1:chal"
        self.ca_port, self.http_port, self.tls_port = ports(3)
        self.hosts = []
        self.ca = self.path / "ca.pem"
        self.pebble = None
        if case == "fallback":
            self.mock_ca()
            return
        config = self.path / "pebble.json"
        config.write_text(
            json.dumps(
                {
                    "pebble": {
                        "listenAddress": "0.0.0.0:14000",
                        "managementListenAddress": "0.0.0.0:15000",
                        "certificate": "test/certs/localhost/cert.pem",
                        "privateKey": "test/certs/localhost/key.pem",
                        "httpPort": self.http_port,
                        "tlsPort": self.tls_port,
                        "externalAccountBindingRequired": False,
                    }
                }
            )
        )
        self.pebble = docker.start(
            case,
            os.environ["PEBBLE_IMAGE"],
            [
                "-p",
                f"127.0.0.1:{self.ca_port}:14000",
                "-e",
                "PEBBLE_VA_NOSLEEP=1",
                "-e",
                "PEBBLE_WFE_NONCEREJECT=0",
                "-v",
                f"{config}:/test/config/pebble-config.json:ro",
            ],
            "-config",
            "/test/config/pebble-config.json",
            "-dnsserver",
            f"{docker.dns_ip}:53",
            "-strict",
            stack=stack,
        )
        run("docker", "cp", f"{self.pebble}:/test/certs/pebble.minica.pem", self.ca)
        wait_for(
            "Pebble directory never started",
            lambda: docker.ready("https", self.ca_port),
        )
        self.directory = f"https://pebble:{self.ca_port}/dir"

    def mock_ca(self):
        launch(
            self.stack,
            self.path / "mock.log",
            sys.executable,
            "-I",
            "-B",
            __file__,
            "--mock-ca",
            self.path,
            str(self.ca_port),
            self.docker.gateway,
            str(self.http_port),
        )
        self.directory = f"https://127.0.0.1:{self.ca_port}/fallback/dir"
        wait_for(
            "fallback mock CA never started",
            lambda: (
                Containers.ready("https", self.ca_port, "/fallback/dir")
                and self.ca.exists()
            ),
        )

    def redis(self, *args, value=None):
        # --raw integer replies and -x bulk input keep binary members out of argv.
        cmd = ["redis-cli", "-s", str(self.sock), "--raw"]
        if value is not None:
            cmd += ["-x"]
        return run(*cmd, *args, input=value).stdout

    def size(self):
        return int(self.redis("ZCARD", self.chal))

    def member(self, key=None):
        # DUMP is Redis-specific serialization. Use a single raw ZRANGE
        # element instead and remove only redis-cli's final record delimiter.
        result = self.redis("ZRANGE", key or self.chal, "0", "0")
        return result[:-1] if result != b"\n" else b""

    def insert(self, payload, score=None, key=None):
        if score is None:
            score = int(time.time()) + 90
        require(
            self.redis("ZADD", key or self.chal, str(score), value=payload) == b"1\n",
            "Redis did not add the fixture member",
        )

    def remove(self, payload):
        require(
            self.redis("ZREM", self.chal, value=payload) == b"1\n",
            "Redis did not remove the fixture member",
        )

    def host(self, label, name, challenge="http-01", *, peer=False, **kwargs):
        host = Host(self, label, name, challenge, peer=peer, **kwargs)
        self.hosts.append(host)
        return host

    def debug(self):
        for host in self.hosts:
            for log in (host.error, host.path / "start.log"):
                if not log.exists():
                    continue
                lines = [
                    line
                    for line in log.read_text().splitlines()
                    if "autocert:" in line and "while SSL handshaking" not in line
                ]
                report = "\n".join(lines[-30:])
                report = re.sub(r"https?://[^\s\"]+", "<fixture URL>", report)
                print(f"--- {log.relative_to(self.path)}\n{report}")
        if not self.pebble:
            print((self.path / "mock.log").read_text())


class Host:
    def __init__(
        self,
        fixture,
        label,
        name,
        challenge,
        *,
        peer,
        key_type="p256",
        extra="",
        prefix=None,
        key=None,
        master=True,
        default_tls=None,
    ):
        self.path = fixture.path / label
        self.path.mkdir()
        self.store = self.path / "store"
        self.store.mkdir(mode=0o700)
        self.name = name
        self.error = self.path / "error.log"
        self.access = self.path / "access.log"
        self.config = self.path / "nginx.conf"
        self.addr = fixture.docker.gateway if peer else "127.0.0.1"
        self.http_port, self.tls_port = (
            (fixture.http_port, fixture.tls_port) if peer else ports(2)
        )
        listen = f"listen {self.addr}:{self.http_port} default_server;"
        tls = f"listen {self.addr}:{self.tls_port} ssl default_server;"
        if default_tls:
            tls += f" listen {default_tls}:443 ssl;"
        mode = f"autocert_challenge {challenge};" if challenge else ""
        user = "user root;" if master and os.geteuid() == 0 else ""
        single = "" if master else "master_process off;"
        self.config.write_text(f"""
load_module {MODULE};
daemon off;
{user}
{single}
pid {self.path}/nginx.pid;
error_log {self.error} info;
events {{}}
http {{
    log_format challenge '$status $uri';
    access_log {self.access} challenge;
    autocert on;
    autocert_contact admin@example.test;
    autocert_ca {fixture.directory};
    autocert_resolver 127.0.0.1:{fixture.docker.dns};
    autocert_ca_trusted_certificate {fixture.ca};
    autocert_store_path {self.store};
    autocert_shared_store unix:{fixture.sock};
    autocert_shared_store_key_file {key or fixture.key};
    autocert_shared_store_prefix {prefix or fixture.prefix};
    autocert_key_type {key_type};
    {mode}
    {extra}
    server {{
        {listen}
        {tls}
        server_name {name};
        location = / {{ return 200 ok; }}
        location = /metrics {{ autocert_metrics; }}
    }}
}}
""")
        (self.path / "logs").mkdir()
        self.stack = fixture.stack
        self.proc = None

    def log(self):
        return self.error.read_text() if self.error.exists() else ""

    def start(self):
        self.proc = launch(
            self.stack,
            self.path / "start.log",
            SERVER,
            "-p",
            self.path,
            "-c",
            self.config,
        )
        return self

    def stop(self):
        terminate(self.proc)

    def reload(self):
        # No separate wait for the old worker: it holds the driver lock until
        # exit_process, after its listeners closed. Armed means it has left.
        marker = self.log().count("ACME driver armed on worker 0")
        self.proc.send_signal(signal.SIGHUP)
        wait_for(
            "replacement nginx worker never armed its ACME driver",
            lambda: self.log().count("ACME driver armed on worker 0") > marker,
        )

    def seen(self, message):
        wait_for(f"{self.path.name}: missing {message}", lambda: message in self.log())

    def issued(self, name=None, family=ec.EllipticCurvePublicKey):
        name = name or self.name
        wait_for(
            f"{self.path.name}: Pebble did not issue {name} via the validation peer",
            lambda: f'certificate provisioned for "{name}"' in self.log(),
            38,
        )
        directory = self.store / name
        suffix = ".rsa.pem" if family is rsa.RSAPublicKey else ".pem"
        leaf = x509.load_pem_x509_certificate(
            (directory / f"fullchain{suffix}").read_bytes()
        )
        key = serialization.load_pem_private_key(
            (directory / f"privkey{suffix}").read_bytes(), None
        )
        require(
            isinstance(leaf.public_key(), family),
            f"{name}: wrong certificate key family",
        )
        require(
            leaf.public_key().public_numbers() == key.public_key().public_numbers(),
            f"{name}: certificate and private key differ",
        )
        names = leaf.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        if re.fullmatch(r"[\d.]+", name):
            require(
                ipaddress.ip_address(name) in names.get_values_for_type(x509.IPAddress),
                f"{name}: IP SAN missing",
            )
        else:
            require(
                name in names.get_values_for_type(x509.DNSName),
                f"{name}: DNS SAN missing",
            )

    def shared(self, name=None):
        self.seen(f'challenge answer for "{name or self.name}" shared, waiting 5000 ms')

    def copied(self, name):
        self.seen(f'serving a challenge answer of another host for "{name}"')

    def alpn(self, name):
        return alpn(self.addr, self.tls_port, name)

    def failure_count(self, name=None):
        status, body = http(self.addr, self.http_port, "/metrics")
        require(status == 200 and b"autocert_" in body, "order metrics are unavailable")
        pattern = (
            rf'^autocert_orders_total\{{name="{re.escape(name or self.name)}",'
            r'[^\n]*result="failure"\} (\d+)$'
        )
        return sum(map(int, re.findall(pattern, body.decode(), re.MULTILINE)))


def pair(fixture, challenge, *, name=None, start_issuer=True, **options):
    a = fixture.host("a", name or "issuer.example.test", challenge, **options)
    b = fixture.host("b", "peer.example.test", challenge, peer=True).start()
    require(
        a.http_port != b.http_port and a.tls_port != b.tls_port,
        "issuer and peer listeners overlap",
    )
    b.issued()
    if start_issuer:
        a.start()
    return a, b


def routed(f, challenge, ip=False):
    a, b = pair(f, challenge, name=f.docker.gateway if ip else None)
    a.shared()
    a.seen(f'authorization for "{a.name}" is valid')
    wait_for("valid authorization left a Redis answer behind", lambda: f.size() == 0, 4)
    if challenge == "http-01":
        requests = re.findall(
            r"^200 (/.well-known/acme-challenge/\S+)$",
            b.access.read_text(),
            re.MULTILINE,
        )
        require(
            len(set(requests)) == 2,
            "peer access log lacks both Pebble HTTP-01 validations",
        )
        token_path = requests[-1]
        wait_for(
            "peer still served the authorized HTTP-01 token",
            lambda: http(b.addr, b.http_port, token_path, a.name)[0] == 404,
            4,
        )
    else:
        sni = ipaddress.ip_address(a.name).reverse_pointer if ip else a.name
        wait_for(
            "peer still served the authorized TLS-ALPN-01 answer",
            lambda: not b.alpn(sni),
            4,
        )
    a.issued()
    b.copied(a.name)


def same_name(f):
    b = f.host("b", "same.example.test", "tls-alpn-01", peer=True).start()
    b.shared()
    a = f.host("a", b.name, "tls-alpn-01", key_type="rsa2048").start()
    b.issued()
    a.issued(family=rsa.RSAPublicKey)
    b.copied(a.name)
    require(
        a.failure_count() == b.failure_count() == 0,
        "same-name slot contention counted as failure",
    )


def full(f):
    for number in range(64):
        f.insert(f"fixture foreign answer {number}".encode())
    a = f.host("a", "full.example.test").start()
    a.seen("the shared store has no room for a challenge answer")
    require(f.size() == 64, "full answer list was not preserved")
    require(
        a.failure_count() == 0, "an order held by a full answer list counted as failure"
    )
    require("authorization for" not in a.log(), "full-store order reached validation")


def unavailable(f, *, before_copy=False):
    a, b = pair(f, "tls-alpn-01", start_issuer=False, master=False)
    if before_copy:
        b.stop()
    a.start()
    a.shared()
    wait_for(
        "claim missing before Redis outage",
        lambda: f.redis("KEYS", "challenge:v1:claim:*").strip(),
    )
    if before_copy:
        # Keep the peer available for validation but unable to load the
        # new answer: it starts again only after our Redis stops.
        f.redis_proc.send_signal(signal.SIGSTOP)
        b.start()
    else:
        wait_for("peer did not serve before Redis outage", lambda: b.alpn(a.name), 4)
        # Hold the issuer's next timer until its claim can no longer be
        # extended. Its peer has a previously copied answer.
        a.proc.send_signal(signal.SIGSTOP)
        f.redis_proc.send_signal(signal.SIGSTOP)
        try:
            require(not STOP.wait(9.25), "fixture interrupted")
        finally:
            a.proc.send_signal(signal.SIGCONT)

    unavailable_answer = (
        f'shared challenge answer for "{a.name}" could not be confirmed, holding order'
    )
    wait_for(
        "order did not settle after Redis outage",
        lambda: any(
            marker in a.log()
            for marker in (
                f'order for "{a.name}" stopped before it was committed',
                f'ACME order failed for "{a.name}"',
                unavailable_answer,
            )
        ),
        25,
    )
    require(
        a.failure_count() == 0, "claimed order counted a failure after Redis stopped"
    )
    if before_copy:
        a.seen(unavailable_answer)
    else:
        a.seen(f'lost the claim of "{a.name}" in the shared store, not ordering it')
    require(
        f'certificate provisioned for "{a.name}"' not in a.log(),
        "issuer published a certificate after losing its claim",
    )
    require(
        http(b.addr, b.http_port, "/")[0] == 200, "peer stopped serving during outage"
    )


def lifecycle(f):
    a, b = pair(f, "tls-alpn-01")
    a.shared()
    original = f.member()
    require(original, "could not capture the peer reload answer")
    a.issued()
    wait_for("issuer did not retire the peer reload answer", lambda: f.size() == 0)
    wait_for("peer did not retire the completed order", lambda: not b.alpn(a.name), 4)

    f.insert(original)
    wait_for("peer did not serve before reload", lambda: b.alpn(a.name), 4)
    f.redis_proc.send_signal(signal.SIGSTOP)
    try:
        b.reload()
        require(not b.alpn(a.name), "old TLS-ALPN answer survived peer worker reload")
    finally:
        f.redis_proc.send_signal(signal.SIGCONT)
    wait_for(
        "replacement worker did not copy the live answer", lambda: b.alpn(a.name), 6
    )
    b.stop()
    require(not b.alpn(a.name), "peer listener survived stop")
    f.remove(original)
    b.start()

    # Start a new order and reload its issuer while its own answer is live.
    pending = f.host("pending", "reload-issuer.example.test", "tls-alpn-01").start()
    pending.shared()
    require(f.size() == 1, "original answer missing before issuer reload")
    pending.config.write_text(
        pending.config.read_text().replace(pending.name, "~^unused$")
    )
    pending.reload()
    wait_for("issuer reload left its old answer in Redis", lambda: f.size() == 0, 4)
    require(
        f'authorization for "{pending.name}" is valid' not in pending.log(),
        "issuer reload took place after successful validation",
    )


def crash(f):
    a, b = pair(f, "tls-alpn-01", master=False)
    a.shared()
    original = f.member()
    require(
        original and f.size() == 1, "crash setup did not publish exactly one answer"
    )
    a.proc.kill()
    a.proc.wait(timeout=5)
    wait_for(
        "peer did not see the dead issuer's leased answer", lambda: b.alpn(a.name), 4
    )
    remaining = float(f.redis("ZSCORE", f.chal, value=original)) - time.time()
    require(0 < remaining <= 90, f"invalid crash lease duration {remaining:.1f} s")
    wait_for(
        "peer did not prune the dead issuer's lease",
        lambda: f.size() == 0,
        remaining + 4,
    )
    wait_for(
        "peer still served the dead issuer's expired answer",
        lambda: not b.alpn(a.name),
        4,
    )
    b.config.write_text(b.config.read_text().replace(b.name, a.name))
    b.reload()
    b.issued(a.name)


def rejection(f):
    a, b = pair(f, "tls-alpn-01")
    a.shared()
    published = time.monotonic()
    original = f.member()
    require(original, "could not capture the issuer's test answer")
    a.issued()
    wait_for("issuer did not retire the test answer", lambda: f.size() == 0)
    wait_for("peer did not retire the test answer", lambda: not b.alpn(a.name), 4)

    # Prove the probe sees the same authentic record while it is still live.
    f.insert(original)
    wait_for(
        "peer rejected an authentic live control record", lambda: b.alpn(a.name), 4
    )
    require(
        not b.alpn("unused.example.test"),
        "a copied TLS answer was served for another SNI",
    )
    f.remove(original)
    wait_for("peer did not retire the control record", lambda: not b.alpn(a.name), 4)

    def rejected(label, payload, name, message=None):
        f.insert(payload)
        if message:
            b.seen(message)
        until = time.monotonic() + 2.5
        while time.monotonic() < until:
            require(not b.alpn(name), f"peer served {label} fixture")
            require(not STOP.wait(0.1), "fixture interrupted")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Compare the serving peer's leaf to the pair already checked at issue.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with (
            socket.create_connection((b.addr, b.tls_port), timeout=1) as conn,
            context.wrap_socket(conn, server_hostname=b.name) as tls,
        ):
            leaf = x509.load_pem_x509_certificate(
                (b.store / b.name / "fullchain.pem").read_bytes()
            )
            require(
                tls.getpeercert(binary_form=True)
                == leaf.public_bytes(serialization.Encoding.DER),
                f"peer served another leaf after {label} fixture",
            )
        f.remove(payload)

    rejected("random", os.urandom(13), a.name, REJECTED)
    changed = original[:-1] + bytes([original[-1] ^ 1])
    rejected("damaged", changed, a.name)

    for label, kwargs, source in (
        ("wrong-prefix", {"prefix": "foreign"}, "foreign:v1:chal"),
        ("wrong-key", {"prefix": "foreign"}, "foreign:v1:chal"),
    ):
        name = f"{label}.example.test"
        if label == "wrong-key":
            key = f.path / "foreign.key"
            run("openssl", "rand", "-base64", "-out", str(key), "32")
            key.chmod(0o600)
            kwargs = {"key": key}
            source = f.chal
            # Keep B from observing the independent producer until we select
            # its member ourselves. The authentic key still differs from B's.
            b.stop()
        producer = f.host(label, name, "tls-alpn-01", **kwargs).start()
        producer.shared()
        payload = f.member(source)
        require(payload, f"could not capture {label} answer")
        producer.stop()
        wait_for(
            f"{label} fixture producer did not retire its answer",
            lambda source=source: not f.member(source),
            4,
        )
        if label == "wrong-key":
            b.start()
        message = (
            "a challenge answer sealed with another key"
            if label == "wrong-key"
            else None
        )
        rejected(label, payload, name, message)

    # Score the truly expired record as live in Redis. The peer must enforce
    # the authenticated end even though Redis still returns the member.
    require(
        not STOP.wait(max(0, published + 601 - time.monotonic())), "fixture interrupted"
    )
    rejected("expired with a live Redis score", original, a.name)


def fallback(f):
    b = f.host("b", "fallback-peer.example.test", peer=True).start()
    b.issued()
    # The default selects ALPN only when the enabled name has a TLS listener
    # on 443. Use a private loopback address for that classification listener.
    address = f"127.1.{secrets.randbelow(254) + 1}.{secrets.randbelow(254) + 1}"
    a = f.host("a", "fallback-issuer.example.test", None, default_tls=address).start()
    a.seen(f'offers no tls-alpn-01 for "{a.name}", using http-01')
    a.shared()
    a.issued()
    b.copied(a.name)
    require(
        "200 /.well-known/acme-challenge/token-2" in b.access.read_text(),
        "fallback did not validate via the peer listener",
    )


def mock_ca(directory, port, address, http_port):
    # Reuse the shared-store mock CA with its existing HTTP-01/DNS-01 offer.
    # This fixture adds an independent VA check on the peer's listener.
    helper = Path(__file__).with_name("shared-store-order.py")
    sys.argv = [str(helper), str(SERVER), str(MODULE), directory, port, ""]
    shared = runpy.run_path(str(helper))

    class Validate(shared["Request"]):
        def do_POST(self):
            if "/chal/" in self.path:
                _, orders = self.base()
                number = self.path.rsplit("/", 1)[-1]
                token = f"token-{number}"
                status, keyauth = http(
                    address,
                    int(http_port),
                    f"/.well-known/acme-challenge/{token}",
                    orders.names[number],
                )
                if status != 200 or not keyauth.startswith(f"{token}.".encode()):
                    self.reply(400, {"type": "urn:ietf:params:acme:error:unauthorized"})
                    return
            super().do_POST()

    with shared["CA"]() as ca:
        ca.cases["fallback"] = shared["Orders"]()
        ca.RequestHandlerClass = Validate
        ca.serve_forever()


def dns(f):
    hooks = []
    for action in ("set-txt", "clear-txt"):
        hook = f.path / action
        payload = (
            '{"host":"%s.","value":"%s"}' if action == "set-txt" else '{"host":"%s."}'
        )
        values = '"$1" "$2"' if action == "set-txt" else '"$1"'
        hook.write_text(f"""#!/bin/sh
set -eu
printf '{payload}' {values} | curl --noproxy '*' -fsS -X POST -d @- \
    http://127.0.0.1:{f.docker.management}/{action}
""")
        hook.chmod(0o700)
        hooks.append(hook)
    common = f"""
    autocert_dns_hook_add {hooks[0]};
    autocert_dns_hook_remove {hooks[1]};
    autocert_dns_propagation_delay 0;
    """
    b = f.host("b", "dns-peer.example.test", "dns-01", peer=True, extra=common).start()
    b.issued()
    require(
        f.size() == 0 and "shared, waiting" not in b.log(),
        "static DNS order entered the share wait",
    )
    runtime = "dns-runtime.example.test"
    a = f.host(
        "a",
        "dns-issuer.example.test",
        "dns-01",
        extra=f"{common} autocert_test_runtime_request {runtime};",
    ).start()
    a.issued()
    require(
        f'challenge answer for "{a.name}" shared' not in a.log(),
        "configured DNS name shared an answer",
    )
    a.issued(runtime)
    a.shared(runtime)
    b.copied(runtime)
    require(
        "200 /.well-known/acme-challenge/" in b.access.read_text(),
        "runtime name was not validated through peer HTTP",
    )


CASES = {
    "rejection": rejection,
    "http": lambda f: routed(f, "http-01"),
    "alpn": lambda f: routed(f, "tls-alpn-01"),
    "http-ip": lambda f: routed(f, "http-01", ip=True),
    "alpn-ip": lambda f: routed(f, "tls-alpn-01", ip=True),
    "same-name": same_name,
    "full": full,
    "unavailable": unavailable,
    "lifecycle": lifecycle,
    "crash": crash,
    "dns": dns,
    "fallback": fallback,
}


# Keep the pre-copy outage regression selectable for live verification.
DIAGNOSTICS = {"unavailable-before-copy": lambda f: unavailable(f, before_copy=True)}


def execute(docker, name):
    require(not STOP.is_set(), "fixture interrupted")
    with contextlib.ExitStack() as stack:
        fixture = None
        try:
            fixture = Fixture(docker, name, stack)
            (CASES | DIAGNOSTICS)[name](fixture)
        except (
            AssertionError,
            OSError,
            subprocess.SubprocessError,
            ValueError,
        ) as error:
            message = (
                str(error)
                if isinstance(error, AssertionError)
                else type(error).__name__
            )
            print(f"FAIL shared-store-challenge: {name}: {message}", flush=True)
            if fixture and not STOP.is_set():
                fixture.debug()
            return False
    print(f"PASS shared-store-challenge: {name}", flush=True)
    return True


def main():
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: STOP.set())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "cases", nargs="*", metavar="CASE", help=", ".join(CASES | DIAGNOSTICS)
    )
    cases = parser.parse_args().cases or list(CASES)
    unknown = set(cases) - (CASES | DIAGNOSTICS).keys()
    if unknown:
        parser.error(f"unknown cases: {', '.join(sorted(unknown))}")
    with (
        tempfile.TemporaryDirectory(prefix="ac-chal-") as directory,
        contextlib.ExitStack() as stack,
    ):
        docker = Containers(Path(directory), stack)
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(lambda name: execute(docker, name), cases))
    return 0 if all(outcomes) else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--mock-ca"]:
        mock_ca(*sys.argv[2:])
    else:
        sys.exit(main())
