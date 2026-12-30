"""Cases for shared-store.sh: the orders of hosts that share a certificate store.

Each case runs one or two nginx, each with its own prefix and certificate store,
against its own redis-server. One mock CA on the loopback serves all cases, each
under its own path, and counts the newOrder and finalize requests. The names are
answered without a validation, and the hosts listen on unix sockets, so the CA
is the only TCP port. Redis listens on a private Unix socket. Needs a build
with AUTOCERT_TEST=1 for its short waits.

Usage: shared-store-order.py SERVER MODULE DIRECTORY PORT "USER-DIRECTIVE"

Env: CASES, only these cases, separated by spaces (default: all).
"""

import base64
import concurrent.futures
import contextlib
import datetime
import grp
import http.server
import ipaddress
import itertools
import json
import os
import pwd
import re
import select
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

SERVER, MODULE, TOP, PORT, USER_LINE = sys.argv[1:]
LIMIT = 60  # s, for every wait
JOBS = 4
HOUR = datetime.timedelta(hours=1)
DAY = datetime.timedelta(days=1)

TAKEN = 'certificate for "{}" taken from the shared store'
PUBLISHED = 'certificate for "{}" published to the shared store'
ISSUED = 'certificate issued and stored for "{}"'
BUSY = 'another host has the claim of "{}", looking again at'
NOCERT = (
    '"{}" has no certificate and is not ordered while the shared store cannot be used'
)
DOWN = 'shared store is down, ordering "{}" without a claim'
FOREIGN = (
    'cannot open the record of "{}" in the shared store: '
    "it was sealed with another key or by a later version"
)
REJECTED = 'record of "{}" in the shared store was rejected'
LOST = 'lost the claim of "{}" in the shared store, not ordering it'


def expect(true, what):
    if not true:
        raise AssertionError(what)


def wait_for(what, ready):
    """The first true value of ready(), within the limit."""
    end = time.monotonic() + LIMIT
    while True:
        value = ready()
        if value:
            return value
        expect(time.monotonic() < end, f"not within {LIMIT} s: {what}")
        time.sleep(0.05)


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def private_file(path, flags):
    return os.open(path, flags, 0o600)


def key_pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def common_name(value):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])


def certificate(name, public_key, issuer_key, before, after, san=None, *, ca=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(common_name(name))
        .issuer_name(common_name("mock CA"))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + before)
        .not_valid_after(now + after)
        .add_extension(x509.SubjectAlternativeName([san or x509.DNSName(name)]), False)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .sign(issuer_key, hashes.SHA256())
    )


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Orders:
    """What the mock CA saw of one case."""

    def __init__(self):
        self.new = []  # (name, time) of each newOrder
        self.issued = []  # time of each certificate download
        self.finalizes = 0
        self.refuse = False
        self.names = {}
        self.leaves = {}
        self.validity = (-HOUR, 90 * DAY)
        self.issuer = None
        self.answered = set()
        self.number = itertools.count(1)
        self.finalize_open = threading.Event()
        self.finalize_open.set()

    def count(self, name=None):
        return sum(1 for order, _ in self.new if name in (None, order))


class CA(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        address = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        self.cert = certificate(
            "mock CA", self.key.public_key(), self.key, -HOUR, DAY, address, ca=True
        )
        self.cases = {}
        self.nonces = itertools.count()
        with open(f"{TOP}/ca.pem", "wb") as f:
            f.write(pem(self.cert))
        key = f"{TOP}/ca-key.pem"
        with open(key, "wb", opener=private_file) as f:
            f.write(key_pem(self.key))
        expect(os.stat(key).st_mode & 0o077 == 0, "CA fixture key is not private")
        super().__init__(("127.0.0.1", int(PORT)), Request)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{TOP}/ca.pem", f"{TOP}/ca-key.pem")
        self.socket = context.wrap_socket(
            self.socket, server_side=True, do_handshake_on_connect=False
        )

    def handle_error(self, request, client_address):
        # nginx that stops breaks its connection off.
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


class Request(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", location=None):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        nonce = next(self.server.nonces).to_bytes(8, "big")
        self.send_header(
            "Replay-Nonce", base64.urlsafe_b64encode(nonce).rstrip(b"=").decode()
        )
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def base(self):
        case = self.path.split("/")[1]
        return f"https://127.0.0.1:{PORT}/{case}", self.server.cases[case]

    def do_GET(self):
        base, _ = self.base()
        if self.path.endswith("/dir"):
            urls = {"newNonce": "nonce", "newAccount": "acct", "newOrder": "order"}
            self.reply(200, {key: f"{base}/{url}" for key, url in urls.items()})
        else:
            self.reply(204)

    do_HEAD = do_GET

    def do_POST(self):
        base, orders = self.base()
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        payload = unb64(json.loads(raw)["payload"]) if raw else b""
        step, _, number = self.path.split("/", 2)[2].partition("/")
        if step == "nonce":
            self.reply(204)
        elif step == "acct":
            self.reply(201, {"status": "valid"}, f"{base}/acct/1")
        elif step == "order" and not number:
            number = str(next(orders.number))
            name = json.loads(payload)["identifiers"][0]["value"]
            orders.names[number] = name
            orders.new.append((name, time.monotonic()))
            if orders.refuse:
                self.reply(
                    400, {"type": "urn:ietf:params:acme:error:rejectedIdentifier"}
                )
                return
            self.reply(
                201,
                {
                    "status": "pending",
                    "finalize": f"{base}/finalize/{number}",
                    "authorizations": [f"{base}/authz/{number}"],
                },
                f"{base}/order/{number}",
            )
        elif step == "order":
            done = {"status": "valid", "certificate": f"{base}/cert/{number}"}
            self.reply(200, done if number in orders.leaves else {"status": "ready"})
        elif step == "authz":
            challenges = [
                {
                    "type": kind,
                    "status": "pending",
                    "token": f"token-{number}",
                    "url": f"{base}/chal/{number}",
                }
                for kind in ("http-01", "dns-01")
            ]
            status = "valid" if number in orders.answered else "pending"
            self.reply(200, {"status": status, "challenges": challenges})
        elif step == "chal":
            orders.answered.add(number)
            self.reply(200, {"status": "valid"})
        elif step == "finalize":
            orders.finalizes += 1
            orders.finalize_open.wait(LIMIT)
            csr = x509.load_der_x509_csr(unb64(json.loads(payload)["csr"]))
            key, issuer = orders.issuer or (self.server.key, self.server.cert)
            leaf = certificate(
                orders.names[number], csr.public_key(), key, *orders.validity
            )
            orders.leaves[number] = pem(leaf) + pem(issuer)
            self.reply(200, {"status": "valid", "certificate": f"{base}/cert/{number}"})
        elif step == "cert":
            orders.issued.append(time.monotonic())
            self.reply(200, orders.leaves[number])
        else:
            self.reply(404)


class Redis:
    def __init__(self, directory):
        socket_dir = f"{directory}/redis"
        os.mkdir(socket_dir, 0o700)
        self.path = f"{socket_dir}/s"
        self.proc = subprocess.Popen(
            [
                "redis-server",
                *("--port", "0", "--unixsocket", self.path),
                *("--unixsocketperm", "600", "--dir", socket_dir),
                *("--save", "", "--appendonly", "no"),
            ],
            stdout=subprocess.DEVNULL,
        )
        try:
            wait_for("redis-server", lambda: os.path.exists(self.path))
            if os.getuid() == 0 and USER_LINE:
                _, user, group = USER_LINE.rstrip(";").split()
                uid = pwd.getpwnam(user).pw_uid
                gid = grp.getgrnam(group).gr_gid
                os.chown(self.path, uid, gid)
                os.chown(socket_dir, -1, gid)
                os.chmod(socket_dir, 0o710)
        except Exception:
            self.stop()
            raise

    def keys(self, pattern):
        """The keys that match; only for replies without CR or LF in a key."""
        return self.ask("KEYS", pattern)[2::2]

    def bulk(self, key):
        header, _, body = self.ask("GET", key, raw=True).partition(b"\r\n")
        expect(header.startswith(b"$") and body, "Redis key has no bulk value")
        return body[: int(header[1:])]

    def command(self, *args):
        reply = self.ask(*args)
        expect(reply == [b"+OK"], f"Redis {args[0]} did not return OK")

    def ask(self, *args, raw=False):
        request = b"*%d\r\n" % len(args)
        for arg in args:
            arg = arg if isinstance(arg, bytes) else arg.encode()
            request += b"$%d\r\n%s\r\n" % (len(arg), arg)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(LIMIT)
            sock.connect(self.path)
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            reply = b""
            while True:
                part = sock.recv(65536)
                if not part:
                    return reply if raw else reply.split(b"\r\n")[:-1]
                reply += part

    def ttl(self, key):
        return int(self.ask("PTTL", key)[0][1:]) / 1000

    def pause(self):
        self.proc.send_signal(signal.SIGSTOP)
        wait_for(
            "Redis to stop",
            lambda: os.waitid(os.P_PID, self.proc.pid, os.WSTOPPED | os.WNOHANG),
        )

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGCONT)
            self.proc.kill()
            self.proc.wait()


class Host:
    """One nginx with its own prefix and certificate store."""

    def __init__(
        self, case, label, names, key=None, extra="", main="", tls=False, ca=None
    ):
        self.case = case
        self.dir = f"{case.dir}/{label}"
        self.store = f"{self.dir}/autocert"
        self.proc = None
        self.group = None
        os.makedirs(self.dir, exist_ok=True)
        self.conf = f"{self.dir}/nginx.conf"
        ssl_flag = " ssl" if tls else ""
        servers = "".join(
            f"    server {{ listen unix:{self.dir}/http.sock{ssl_flag}; "
            f"server_name {name}; autocert on; }}\n"
            for name in names
        )
        ca = ca or f"https://127.0.0.1:{PORT}/{case.name}/dir"
        if key:
            extra += f"\n    autocert_shared_store_key_file {key};"
        with open(self.conf, "w", encoding="ascii") as f:
            f.write(
                f"""load_module {MODULE};
daemon off;
{main}
{USER_LINE}
pid {self.dir}/nginx.pid;
error_log {self.dir}/error.log info;
events {{}}
http {{
    access_log off;
    client_body_temp_path {self.dir}/t1;
    proxy_temp_path {self.dir}/t2;
    fastcgi_temp_path {self.dir}/t3;
    uwsgi_temp_path {self.dir}/t4;
    scgi_temp_path {self.dir}/t5;
    autocert_ca {ca};
    autocert_ca_trusted_certificate {TOP}/ca.pem;
    autocert_contact a@example.com;
    autocert_shared_store unix:{case.redis.path};
    {extra}
{servers}}}
"""
            )

    def start(self):
        # Keep the group ID reserved until cleanup, even if nginx is reaped.
        self.group = subprocess.Popen(
            ["cat"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            process_group=0,
        )
        self.case.hosts.append(self)
        with open(f"{self.dir}/out", "ab") as out:
            self.proc = subprocess.Popen(
                [
                    SERVER,
                    *("-p", self.dir, "-e", f"{self.dir}/error.log"),
                    *("-c", f"{self.dir}/nginx.conf"),
                ],
                stdout=out,
                stderr=out,
                process_group=self.group.pid,
            )
        return self

    def log(self):
        try:
            with open(f"{self.dir}/error.log", encoding="utf-8", errors="replace") as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def count(self, message):
        return self.log().count(message)

    def wait_log(self, message, count=1):
        def ready():
            expect(self.proc.poll() is None, f"{self.dir}: nginx ended")
            return self.count(message) >= count

        wait_for(f"{self.dir}: {message}", ready)

    def wait_order(self, name):
        """Its first order is stored and published. A refill also publishes."""
        issued = ISSUED.format(name)
        self.wait_log(issued)
        wait_for(
            f"{self.dir}: the publish of the order",
            lambda: PUBLISHED.format(name) in self.log().partition(issued)[2],
        )

    def serial(self, name):
        with open(f"{self.store}/{name}/fullchain.pem", "rb") as f:
            return x509.load_pem_x509_certificate(f.read()).serial_number

    def reload(self, old, new):
        with open(self.conf, encoding="ascii") as f:
            config = f.read()
        expect(config.count(old) == 1, f"reload directive not unique: {old}")
        with open(self.conf, "w", encoding="ascii") as f:
            f.write(config.replace(old, new))
        self.proc.send_signal(signal.SIGHUP)

    def handshake(self, name):
        context = ssl.create_default_context(cafile=f"{TOP}/ca.pem")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(1)
            sock.connect(f"{self.dir}/http.sock")
            with context.wrap_socket(sock, server_hostname=name) as tls:
                return x509.load_der_x509_certificate(
                    tls.getpeercert(binary_form=True)
                ).serial_number

    def wait_serving(self, name, serial):
        def ready():
            # Until its certificate is loaded, a name has the bootstrap one.
            with contextlib.suppress(ssl.SSLCertVerificationError):
                return self.handshake(name) == serial
            return False

        wait_for(f"{self.dir}: serving the expected certificate", ready)

    def stop(self, *, allow_connection_alert=False):
        """Expect a graceful shutdown with no unexpected alerts."""
        self.proc.send_signal(signal.SIGQUIT)
        try:
            code = self.proc.wait(LIMIT)
        except subprocess.TimeoutExpired:
            raise AssertionError(f"{self.dir}: nginx does not exit") from None
        expect(code == 0, f"{self.dir}: nginx exit code {code}")
        bad = re.findall(r".*(?:exited on signal|SIGKILL|\[alert\]).*", self.log())
        if allow_connection_alert:
            bad = [
                line
                for line in bad
                if not line.endswith(" worker_connections are not enough")
            ]
        expect(not bad, f"{self.dir}: {bad[:3]}")

    def kill(self):
        if self.group is None:
            return

        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.group.pid, signal.SIGKILL)
        if self.proc is not None:
            self.proc.wait()
        self.group.wait()
        self.group.stdin.close()
        self.group = None


class Case:
    def __init__(self, ca, name):
        self.name = name
        self.dir = f"{TOP}/{name}"
        os.mkdir(self.dir)
        self.hosts = []
        self.orders = ca.cases[name] = Orders()
        self.redis = Redis(self.dir)

    def key_file(self, label):
        path = f"{self.dir}/{label}.key"
        with open(path, "wb", opener=private_file) as f:
            f.write(base64.b64encode(os.urandom(32)) + b"\n")
        return path


CASES: dict[str, Any] = {}


def case(func):
    CASES[func.__name__.replace("_", "-")] = func
    return func


@case
def same_serial(ca, c):
    """B starts while A holds the claim, and takes over what A ordered."""
    name = "same.example.com"
    key = c.key_file("shared")
    c.orders.finalize_open.clear()
    a = Host(c, "a", [name], key=key).start()
    wait_for("the finalize of A", lambda: c.orders.finalizes)
    b = Host(c, "b", [name], key=key).start()
    wait_for(
        "B observes the claim or orders",
        lambda: BUSY.format(name) in b.log() or c.orders.count() > 1,
    )
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    c.orders.finalize_open.set()

    def settled():
        return TAKEN.format(name) in b.log() or c.orders.count() > 1

    wait_for("B takes over or orders", settled)
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.wait_log(PUBLISHED.format(name))
    expect(a.serial(name) == b.serial(name), "another serial on B")
    wait_for("the claim is gone", lambda: not c.redis.keys("*:claim:*"))
    a.stop()
    b.stop()


@case
def import_after_publish(ca, c):
    name = "import.example.com"
    key = c.key_file("shared")
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(PUBLISHED.format(name))
    b = Host(c, "b", [name], key=key).start()

    def settled():
        return TAKEN.format(name) in b.log() or c.orders.count() > 1

    wait_for("B takes over or orders", settled)
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    expect(a.serial(name) == b.serial(name), "another serial on B")
    a.stop()
    b.stop()


def publish_older(ca, c, *, reject_import):
    name = "observed.example.com"
    key = c.key_file("shared")
    # The window is capped at one quarter of the certificate's total lifetime.
    c.orders.validity = (-DAY, HOUR)
    a = Host(c, "a", [name], key=key, extra="autocert_renew_before 60s;").start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    original = c.redis.bulk(target)
    serial = a.serial(name)
    a.stop()

    c.orders.validity = (-2 * DAY, 90 * DAY)
    extra = ""
    if reject_import:
        issuer_key = ec.generate_private_key(ec.SECP256R1())
        issuer = certificate(
            "mock CA", issuer_key.public_key(), issuer_key, -HOUR, DAY, ca=True
        )
        c.orders.issuer = (issuer_key, issuer)
        anchor = f"{c.dir}/issuance.pem"
        with open(anchor, "wb") as f:
            f.write(pem(issuer))
        extra = f"autocert_ca_issuance_certificate {anchor};"

    b = Host(c, "b", [name], key=key, extra=extra).start()
    if reject_import:
        b.wait_log("in the shared store cannot be used, ordering another")
        b.wait_log(PUBLISHED.format(name))
    else:
        # The record starts later than the new certificate, but it is due.
        b.wait_order(name)
    expect(c.orders.count(name) == 2, "the newer observed certificate was not due")
    expect(b.serial(name) != serial, "the second certificate was not stored locally")
    expect(c.redis.bulk(target) != original, "the due record is still in the store")
    b.stop()


@case
def observed_newer(ca, c):
    publish_older(ca, c, reject_import=False)


@case
def observed_unusable(ca, c):
    publish_older(ca, c, reject_import=True)


@case
def two_names(ca, c):
    """The second name waits a second for the publish, not for the next sweep."""
    names = ["one.example.com", "two.example.com"]
    a = Host(c, "a", names).start()
    for name in names:
        a.wait_log(PUBLISHED.format(name))
    expect(c.orders.count() == 2, f"{c.orders.count()} newOrder, not 2")
    gap = c.orders.new[1][1] - c.orders.issued[0]
    print(f"two-names: second newOrder {gap:.2f} s after the first certificate")
    expect(gap < 4, f"the second newOrder came {gap:.2f} s after the first")
    a.stop()


def seed(ca, a, pairs):
    os.mkdir(a.store, 0o700)
    made = [a.store]
    for name, before, after in pairs:
        directory = f"{a.store}/{name}"
        os.mkdir(directory, 0o700)
        key = ec.generate_private_key(ec.SECP256R1())
        leaf = certificate(name, key.public_key(), ca.key, before * HOUR, after * HOUR)
        for file, data in (
            ("fullchain.pem", pem(leaf) + pem(ca.cert)),
            ("privkey.pem", key_pem(key)),
        ):
            with open(f"{directory}/{file}", "wb", opener=private_file) as f:
                f.write(data)
            made.append(f"{directory}/{file}")
        made.append(directory)
    if USER_LINE:
        user = pwd.getpwnam(USER_LINE.split()[1].rstrip(";"))
        for path in made:
            os.chown(path, user.pw_uid, user.pw_gid)


def outage(ca, c, extra="", error=None):
    """No certificate and a fresh one wait; a near-expiry one is renewed."""
    nocert, fresh, old = "none.example.com", "fresh.example.com", "old.example.com"
    a = Host(
        c,
        "a",
        [nocert, fresh, old],
        extra=f"autocert_challenge http-01; {extra}",
        tls=True,
    )
    # Both are due: the renewal window is a third of their 100-hour lifetime.
    seed(ca, a, [(fresh, -80, 20), (old, -99, 1)])
    original = a.serial(old)
    a.start()
    if error:
        a.wait_log(error)
    wait_for("the newOrder of the old certificate", lambda: c.orders.count(old))
    a.wait_log(NOCERT.format(nocert))
    expect(a.count(DOWN.format(old)) == 1, "no warning for the old certificate")
    expect(a.count(DOWN.format(fresh)) == 0, "warning for the fresh certificate")
    expect(a.count(NOCERT.format(nocert)) == 1, "not one error without certificate")
    expect(c.orders.count(nocert) == 0, "newOrder without a certificate")
    expect(c.orders.count(fresh) == 0, "newOrder for the fresh certificate")
    expect(c.orders.count(old) == 1, "not one newOrder for the old certificate")
    a.wait_log(f'certificate issued and stored for "{old}"')
    expect(
        a.serial(old) != original, "emergency order did not replace the old certificate"
    )
    expect(
        a.handshake(fresh) == a.serial(fresh), "fresh local certificate was not served"
    )
    a.stop()


@case
def store_down(ca, c):
    c.redis.stop()
    outage(ca, c, error="is down:")


@case
def wrong_password(ca, c):
    password_file = f"{c.dir}/password"
    with open(password_file, "w", encoding="ascii", opener=private_file) as f:
        f.write("fixture-" + os.urandom(16).hex() + "\n")
    c.redis.command("CONFIG", "SET", "requirepass", os.urandom(16).hex())
    outage(ca, c, f"autocert_shared_store_password_file {password_file};", "WRONGPASS")


@case
def no_permission(ca, c):
    c.redis.command("ACL", "SETUSER", "default", "-eval")
    outage(ca, c, error="NOPERM")


@case
def no_eviction(ca, c):
    c.redis.command("CONFIG", "SET", "maxmemory-policy", "noeviction")
    c.redis.command("CONFIG", "SET", "maxmemory", "1")
    outage(ca, c, error="OOM")


@case
def redis_stopped(ca, c):
    """A host that waits for the claim of another exits without the store."""
    name = "stopped.example.com"
    key = c.key_file("shared")
    c.orders.finalize_open.clear()
    holder = Host(c, "holder", [name], key=key).start()
    wait_for("the finalize of the holder", lambda: c.orders.finalizes)
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(BUSY.format(name))
    # A also reads the answers and the records. Such a request times out after 5 s
    # and then the retry is not sent, so stop Redis shortly before the retry.
    retry = int(re.findall(re.escape(BUSY.format(name)) + r" (\d+)", a.log())[-1])
    wait_for("the time of the retry", lambda: time.time() > retry - 2)
    c.redis.pause()
    queued = f'autocert: shared store claim of "{name}" queued'
    expect(a.count(queued) == 1, "the retry queued before Redis was stopped")
    a.wait_log(queued, count=2)
    a.stop()
    expect("is down: no answer in time" not in a.log(), "the retry timed out")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    c.orders.finalize_open.set()
    holder.stop()


def park_order(c, name, **options):
    hooks = (
        "autocert_challenge dns-01;\n"
        "    autocert_dns_hook_add /bin/true;\n"
        "    autocert_dns_hook_remove /bin/true;\n"
        "    autocert_dns_propagation_delay 30s;"
    )
    extra = options.pop("extra", "")
    a = Host(c, "a", [name], extra=f"{hooks}\n{extra}", **options).start()
    a.wait_log(f'dns-01 challenge for "{name}": publish TXT')
    return a


def only_key(redis, pattern):
    keys = redis.keys(pattern)
    expect(len(keys) == 1, f"expected one Redis key for {pattern}, found {len(keys)}")
    return keys[0]


@case
def owner_killed(ca, c):
    name = "crash.example.com"
    key = c.key_file("shared")
    a = park_order(c, name, key=key)
    b = Host(c, "b", [name], key=key).start()
    b.wait_log(BUSY.format(name))
    claim = only_key(c.redis, "*:claim:*")
    a.kill()
    ttl = c.redis.ttl(claim)
    expect(0 < ttl <= 12, f"crashed owner's claim TTL: {ttl} s")
    expect(c.orders.count() == 1, "B ordered while A owned the claim")
    b.wait_log(PUBLISHED.format(name))
    expect(c.orders.count() == 2, f"{c.orders.count()} newOrder after takeover")
    expect(c.orders.finalizes == 1, "both hosts finalized")
    b.stop()


@case
def cleanup_after_master_exit(ca, c):
    a = Host(c, "a", ["cleanup.example.com"]).start()
    a.wait_log("start worker process ")
    match = re.search(r"start worker process (\d+)", a.log())
    expect(match, "worker PID is missing")
    pid = int(match[1])
    worker = os.pidfd_open(pid)
    try:
        exited = select.poll()
        exited.register(worker, select.POLLIN)
        expect(os.getpgid(pid) == a.group.pid, "worker is outside its host group")
        a.proc.kill()
        expect(a.proc.wait(LIMIT) == -signal.SIGKILL, "master did not exit")
        expect(not exited.poll(0), "worker exited with the master")
        a.kill()
        expect(exited.poll(5000), "worker survived its host cleanup")
    finally:
        os.close(worker)


@case
def worker_stop(ca, c):
    a = park_order(c, "stop.example.com")
    claim = only_key(c.redis, "*:claim:*")
    start = time.monotonic()
    ttl = c.redis.ttl(claim)
    a.stop()
    expect(c.redis.ask("EXISTS", claim) == [b":0"], "claim remained after stop")
    expect(time.monotonic() - start < ttl, "stop took as long as claim expiry")
    expect(c.orders.finalizes == 0, "parked order finalized during stop")


def reload_order(c, *, single=False):
    name = "reload.example.com"
    key = c.key_file("shared")
    a = park_order(
        c,
        name,
        key=key,
        extra="autocert_shared_store_prefix before;",
        main="master_process off;" if single else "",
    )
    claim = only_key(c.redis, "before:*:claim:*")
    start = time.monotonic()
    ttl = c.redis.ttl(claim)
    a.reload(
        "autocert_shared_store_prefix before;", "autocert_shared_store_prefix after;"
    )
    wait_for(
        "the old claim is released", lambda: c.redis.ask("EXISTS", claim) == [b":0"]
    )
    expect(time.monotonic() - start < ttl, "reload took as long as claim expiry")
    expect(c.orders.finalizes == 0, "parked order finalized during reload")
    if single:
        # nginx does not initialize new connection pools on a single-process
        # reload. Independently verify the old namespace is usable by a peer.
        b = Host(c, "b", [name], key=key, extra="autocert_shared_store_prefix before;")
        b.start()
        b.wait_log(PUBLISHED.format(name))
        expect(a.proc.poll() is None, "single-process host exited during peer takeover")
        expect(c.orders.finalizes == 1, "expected only the peer to finalize")
        b.stop()
    else:
        wait_for(
            "the reloaded session acquires a claim",
            lambda: c.redis.keys("after:*:claim:*"),
        )
    a.stop(allow_connection_alert=single)


@case
def worker_reload(ca, c):
    reload_order(c)


@case
def single_reload(ca, c):
    reload_order(c, single=True)


@case
def claim_lost(ca, c):
    name = "lost.example.com"
    a = park_order(c, name)
    claims = c.redis.keys("*:claim:*")
    expect(len(claims) == 1, f"claim keys: {claims}")
    c.redis.ask("DEL", claims[0])

    def settled():
        return LOST.format(name) in a.log() or c.orders.finalizes

    wait_for("the order ends", settled)
    expect(c.orders.finalizes == 0, "finalize without the claim")
    a.wait_log(LOST.format(name))
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()


@case
def other_key(ca, c):
    """A record that B cannot open."""
    name = "sealed.example.com"
    a = Host(c, "a", [name], key=c.key_file("a")).start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    original = c.redis.bulk(target)
    a.stop()
    foreign_key = c.key_file("b")
    b = Host(c, "b", [name], key=foreign_key, tls=True)
    seed(ca, b, [(name, -80, 20)])
    serial = b.serial(name)
    b.start()

    def settled():
        return FOREIGN.format(name) in b.log() or c.orders.count() > 1

    wait_for("B refuses or orders", settled)
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    expect(b.count(FOREIGN.format(name)) == 1, "not one error for the record")
    expect(c.redis.bulk(target) == original, "record under another key was overwritten")
    expect(
        b.handshake(name) == serial,
        "local certificate was not served with a foreign record",
    )
    b.stop()

    empty = Host(c, "empty", [name], key=foreign_key).start()
    empty.wait_log(NOCERT.format(name))
    expect(
        c.orders.count() == 1,
        "host without a certificate ordered over a foreign record",
    )
    expect(c.redis.bulk(target) == original, "record under another key was overwritten")
    empty.stop()


def damaged_record(ca, c, kind):
    name = "fixture.example.com"
    key = c.key_file("shared")
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    original = c.redis.bulk(target)
    serial = a.serial(name)
    a.stop()
    if kind == "cut":
        fixture = original[:27]
    elif kind == "bit":
        fixture = original[:-1] + bytes([original[-1] ^ 1])
    else:
        donor = "donor.example.com"
        source = Host(c, "source", [donor], key=key).start()
        source.wait_log(PUBLISHED.format(donor))
        (donor_key,) = set(c.redis.keys("*:cert:*")) - {target}
        fixture = c.redis.bulk(donor_key)
        source.stop()
    c.redis.command("SET", target, fixture, "PX", "60000")
    b = Host(c, "b", [name], key=key, tls=True, extra="autocert_challenge http-01;")
    seed(ca, b, [(name, -80, 20)])
    local_serial = b.serial(name)
    c.orders.finalize_open.clear()
    b.start()
    b.wait_log(REJECTED.format(name))
    expect(
        b.handshake(name) == local_serial,
        "record rejection displaced the local certificate",
    )
    c.orders.finalize_open.set()
    # Before its order, B may replace the record with its own valid certificate.
    b.wait_order(name)
    expect(
        c.orders.count(name) == 2,
        "rejected record did not cause exactly one replacement order",
    )
    expect(b.count(TAKEN.format(name)) == 0, "rejected record was imported")
    expect(
        b.serial(name) not in (serial, local_serial),
        "replacement did not install a new serial",
    )
    expect(c.redis.bulk(target) != fixture, "fixture remained after publish")
    b.stop()


@case
def cut_record(ca, c):
    damaged_record(ca, c, "cut")


@case
def flipped_record(ca, c):
    damaged_record(ca, c, "bit")


@case
def moved_record(ca, c):
    damaged_record(ca, c, "move")


@case
def shared_failure(ca, c):
    name = "backoff.example.com"
    key = c.key_file("shared")
    c.orders.refuse = True
    b = Host(c, "b", [name], key=key)
    a = Host(c, "a", [name], key=key).start()
    wait_for(
        "A writes a hold",
        lambda: any(
            c.redis.ask("GET", claim) == [b"$4", b"hold"]
            for claim in c.redis.keys("*:claim:*")
        ),
    )
    fails = only_key(c.redis, "*:fails:*")
    expect(c.redis.bulk(fails) == b"1", "first failure count is not 1")
    a.stop()
    b.start()
    b.wait_log(BUSY.format(name))
    expect(c.orders.count() == 1, "B ordered before the hold expired")
    wait_for("B records the next failure", lambda: c.redis.bulk(fails) == b"2")
    expect(c.orders.count() == 2, "unexpected retry count after the hold")
    b.stop()


def store_script(name):
    """A Lua script of the module, as its source has it."""
    source = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "../../../src/ngx_autocert_shared_store.c",
    )
    with open(source, encoding="utf-8") as f:
        body = re.search(
            rf"ngx_autocert_shared_{name}_script = (.*?);\n", f.read(), re.DOTALL
        )
    expect(body, f"no {name} script in the source")
    return "".join(re.findall(r'"([^"\n]*)"', body[1]))


@case
def success_ends_failures(ca, c):
    name = "recovers.example.com"
    c.orders.refuse = True
    a = Host(c, "a", [name]).start()
    wait_for("A counts a failure", lambda: c.redis.keys("*:fails:*"))
    fails = only_key(c.redis, "*:fails:*")
    claim = only_key(c.redis, "*:claim:*")
    c.orders.refuse = False
    a.wait_log(PUBLISHED.format(name))
    wait_for("A ends its claim", lambda: c.redis.ask("EXISTS", claim) == [b":0"])
    expect(
        c.redis.ask("EXISTS", fails) == [b":0"],
        "the failure count outlives a published certificate",
    )
    a.stop()

    script = store_script("success")
    c.redis.command("SET", claim, "theirs")
    c.redis.command("SET", fails, "2")
    expect(
        c.redis.ask("EVAL", script, "2", claim, fails, "ours") == [b":0"]
        and c.redis.bulk(claim) == b"theirs"
        and c.redis.bulk(fails) == b"2",
        "a foreign token changed the claim or the failure count",
    )
    expect(
        c.redis.ask("EVAL", script, "2", claim, fails, "theirs") == [b":1"]
        and c.redis.ask("EXISTS", claim, fails) == [b":0"],
        "the owner's token left the claim or the failure count",
    )


@case
def runtime_name(ca, c):
    name = "runtime.example.com"
    key = c.key_file("shared")
    extra = f"autocert_challenge http-01; autocert_test_runtime_request {name};"
    a = Host(c, "a", ["~^.+$"], key=key, extra=extra).start()
    a.wait_log(PUBLISHED.format(name))
    b = Host(c, "b", ["~^.+$"], key=key, extra=extra).start()
    b.wait_log(TAKEN.format(name))
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    expect(a.serial(name) == b.serial(name), "another runtime serial on B")
    for host in (a, b):
        expect(
            os.path.isfile(f"{host.store}/{name}/.autocert-runtime"),
            "runtime marker is missing",
        )
        host.stop()


@case
def early_replacement(ca, c):
    """B takes a replacement that A ordered long before B would order one."""
    name = "early.example.com"
    key = c.key_file("shared")
    short = "autocert_renew_before 60s;"
    extra = f"autocert_challenge http-01; {short}"
    c.orders.validity = (-80 * HOUR, 20 * HOUR)
    a = Host(c, "a", [name], key=key, extra=extra).start()
    a.wait_log(PUBLISHED.format(name))
    b = Host(c, "b", [name], key=key, extra=extra, tls=True).start()
    b.wait_log(TAKEN.format(name))
    first = a.serial(name)
    b.wait_serving(name, first)

    # Now only A is within its renewal window.
    c.orders.validity = (-HOUR, 90 * DAY)
    a.reload(short, "")
    a.wait_log(PUBLISHED.format(name), 2)
    expect(a.serial(name) != first, "A has no replacement")
    b.wait_log(TAKEN.format(name), 2)
    expect(b.serial(name) == a.serial(name), "another serial on B")
    b.wait_serving(name, a.serial(name))
    expect(c.orders.count() == 2, f"{c.orders.count()} newOrder, not 2")
    expect(b.count(ISSUED.format(name)) == 0, "B ordered a certificate")
    a.stop()
    b.stop()


@case
def older_record(ca, c):
    """B keeps its newer certificate and replaces the older record with it."""
    name = "older.example.com"
    key = c.key_file("shared")
    c.orders.validity = (-2 * DAY, 90 * DAY)
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    older = c.redis.bulk(target)
    a.stop()

    b = Host(c, "b", [name], key=key)
    seed(ca, b, [(name, -1, 2000)])
    local = b.serial(name)
    b.start()
    b.wait_log(PUBLISHED.format(name))
    expect(c.redis.bulk(target) != older, "the older record is still in the store")
    # As after a restore of the store from a backup.
    c.redis.command("SET", target, older, "PX", "600000")
    b.wait_log(PUBLISHED.format(name), 2)
    expect(c.redis.bulk(target) != older, "the restored record is still in the store")
    expect(b.serial(name) == local, "the older certificate replaced the local one")
    expect(b.count(TAKEN.format(name)) == 0, "the older record was taken")

    # A has the older certificate on its disk and takes the one of B.
    a.start()
    a.wait_log(TAKEN.format(name))
    expect(a.serial(name) == local, "A did not get the certificate of B")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()
    b.stop()


@case
def backdated_replacement(ca, c):
    """B keeps a fresh certificate, though the due record starts later."""
    name = "backdated.example.com"
    key = c.key_file("shared")
    c.orders.validity = (-DAY, HOUR)
    a = Host(c, "a", [name], key=key, extra="autocert_renew_before 60s;").start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    due = c.redis.bulk(target)
    a.stop()

    b = Host(c, "b", [name], key=key)
    seed(ca, b, [(name, -48, 2160)])
    local = b.serial(name)
    b.start()
    published = PUBLISHED.format(name)
    taken = TAKEN.format(name)
    wait_for(
        f"{b.dir}: the due record is taken or replaced",
        lambda: b.count(published) or b.count(taken),
    )
    expect(b.count(taken) == 0, "the due certificate came back")
    expect(b.serial(name) == local, "the due certificate replaced the local one")
    expect(c.redis.bulk(target) != due, "the due record is still in the store")

    # A has the due certificate on its disk and takes the one of B.
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(TAKEN.format(name))
    expect(a.serial(name) == local, "A did not get the certificate of B")
    record = c.redis.bulk(target)
    time.sleep(12)  # two more walks of each host
    expect(c.redis.bulk(target) == record, "the hosts replace each other's record")
    expect(a.serial(name) == b.serial(name) == local, "a certificate changed again")
    expect(b.count(taken) == 0, "B took a certificate")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()
    b.stop()


@case
def early_local(ca, c):
    """A certificate that is not valid yet does not block the shared one."""
    name = "early.example.com"
    key = c.key_file("shared")
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(PUBLISHED.format(name))
    b = Host(c, "b", [name], key=key)
    seed(ca, b, [(name, 24, 2160)])
    b.start()
    b.wait_log(TAKEN.format(name))
    expect(b.serial(name) == a.serial(name), "B did not get the certificate of A")
    time.sleep(7)  # one more walk
    expect(b.count(TAKEN.format(name)) == 1, "B took the certificate twice")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()
    b.stop()


@case
def damaged_settled(ca, c):
    """A replaces the record of its own certificate after damage to its end."""
    name = "settled.example.com"
    a = Host(c, "a", [name], key=c.key_file("shared")).start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    record = c.redis.bulk(target)
    serial = a.serial(name)
    broken = record[:-1] + bytes([record[-1] ^ 1])
    c.redis.command("SET", target, broken, "PX", "600000")
    a.wait_log(PUBLISHED.format(name), 2)
    a.wait_log(REJECTED.format(name))
    expect(c.redis.bulk(target) != broken, "the damaged record stayed")
    expect(a.serial(name) == serial, "the files of A changed")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()


@case
def emptied_store(ca, c):
    """A fills an emptied store from its files, and B needs no order either."""
    name = "emptied.example.com"
    key = c.key_file("shared")
    a = Host(c, "a", [name], key=key).start()
    a.wait_log(PUBLISHED.format(name))
    target = only_key(c.redis, "*:cert:*")
    serial = a.serial(name)
    # Redis 8 gives no reply to a FLUSHALL without ASYNC on a half-closed socket.
    c.redis.command("FLUSHALL", "ASYNC")
    a.wait_log(PUBLISHED.format(name), 2)
    expect(only_key(c.redis, "*:cert:*") == target, "the record has another key")
    b = Host(c, "b", [name], key=key).start()
    b.wait_log(TAKEN.format(name))
    expect(b.serial(name) == serial, "another serial on B")
    expect(a.serial(name) == serial, "the files of A changed")
    expect(c.orders.count() == 1, f"{c.orders.count()} newOrder, not 1")
    a.stop()
    b.stop()


@case
def no_ca(ca, c):
    """Without a CA that answers, A still fills the store and B still takes it."""
    name = "alone.example.com"
    key = c.key_file("shared")
    nobody = "https://127.0.0.1:1/dir"
    a = Host(c, "a", [name], key=key, ca=nobody)
    seed(ca, a, [(name, -1, 2000)])
    a.start()
    a.wait_log(PUBLISHED.format(name))
    b = Host(
        c,
        "b",
        [name],
        key=key,
        ca=nobody,
        tls=True,
        extra="autocert_challenge http-01;",
    ).start()
    b.wait_log(TAKEN.format(name))
    expect(b.serial(name) == a.serial(name), "another serial on B")
    b.wait_serving(name, a.serial(name))
    for host in (a, b):
        host.wait_log("127.0.0.1:1")
        expect(host.count("ACME account registered") == 0, "a CA answered")
        host.stop()


@case
def responsive_tls(ca, c):
    name = "serving.example.com"
    a = Host(c, "a", [name], tls=True)
    seed(ca, a, [(name, -80, 20)])
    expected = a.serial(name)
    c.redis.pause()
    a.start()

    def tls_ready():
        try:
            serial = a.handshake(name)
        except OSError:
            return False
        expect(serial == expected, "TLS listener presented another certificate")
        return True

    wait_for("working TLS listener", tls_ready)
    timings = []

    def store_timed_out():
        start = time.monotonic()
        expect(
            a.handshake(name) == expected,
            "served another certificate while Redis was paused",
        )
        timings.append(time.monotonic() - start)
        expect(timings[-1] < 1, "TLS handshake exceeded 1 s with Redis paused")
        expired = "is down:" in a.log()
        if len(timings) == 1:
            expect(not expired, "Redis timed out before the first timed handshake")
        return expired

    wait_for("responsive TLS through the Redis timeout", store_timed_out)
    print(f"responsive-tls: {len(timings)} handshakes, max {max(timings):.3f} s")
    expect(c.orders.count() == 0, "fresh certificate provoked an order")
    a.stop()


def run(ca, name):
    c = None
    try:
        c = Case(ca, name)
        CASES[name](ca, c)
        print(f"PASS shared-store-order: {name}", flush=True)
        return True
    except (
        AssertionError,
        AttributeError,
        KeyError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
    ):
        print(f"::error::shared-store-order: {name}\n{traceback.format_exc()}")
        for host in c.hosts if c else []:
            print(f"---- {host.dir}\n" + "\n".join(host.log().splitlines()[-30:]))
        return False
    finally:
        if c:
            for host in c.hosts:
                host.kill()
            c.redis.stop()


def main():
    names = os.environ.get("CASES", "").split() or list(CASES)
    for tool in ("redis-server", "cat"):
        expect(shutil.which(tool), f"{tool} is not installed")
    os.makedirs(TOP)
    ca = CA()
    threading.Thread(target=ca.serve_forever, daemon=True).start()
    try:
        with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
            passed = list(pool.map(lambda name: run(ca, name), names))
    finally:
        ca.shutdown()
        ca.server_close()
    sys.exit(not all(passed))


if __name__ == "__main__":
    main()
