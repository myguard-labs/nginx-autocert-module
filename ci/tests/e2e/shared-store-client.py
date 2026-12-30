"""Cases for shared-store-client.sh: the Redis client on nginx's event loop.

A test build has the directive autocert_test_kv, which sends requests through
the client and logs every answer. Each case runs its own nginx against a real
redis-server or a small fake server, and then checks what holds for all cases:
every accepted request got exactly one answer, nginx ended by itself, nothing
was logged as a crash or a leak, and the password is in no log.

Usage: shared-store-client.py <work directory> [case ...]
"""

import ast
import concurrent.futures
import glob
import grp
import itertools
import os
import pwd
import random
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

SERVER = os.environ["SERVER_BIN"]
MODULE = os.environ.get("MODULE_SO", "")
JOBS = int(os.environ.get("JOBS", "8"))
NAME = "store.test"
LIVE, HANGS, REFUSES = "127.0.0.1", "127.0.0.2", "127.0.0.3"
OK, ERROR, ABORT = 0, -1, -6
REPLY_MAX = 256 * 1024
BIG = 200000

CASES: list[tuple[str, Any]] = []
port_lock = threading.Lock()
port_next = [int(os.environ.get("PORT_BASE", "21000"))]


def case(func):
    CASES.append((func.__name__.replace("_", "-"), func))
    return func


def free_port():
    """A port below the range that the system uses for clients."""
    with port_lock:
        while True:
            port_next[0] += 1
            with socket.socket() as sock:
                # A child that another thread starts holds this socket for a
                # moment. With this option the port can be used regardless.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    sock.bind(("0.0.0.0", port_next[0]))
                except OSError:
                    continue
                return port_next[0]


def expect(true, what):
    if not true:
        raise AssertionError(what)


def make_certs(top):
    """Two CAs, server certificates, and a client signed by an intermediate."""

    def run(*args):
        subprocess.run(
            ("openssl",) + args,
            cwd=top,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    new = (
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "2",
    )
    for ca in ("ca", "ca2"):
        run(
            *new,
            "-subj",
            "/CN=" + ca,
            "-keyout",
            ca + ".key",
            "-out",
            ca + ".pem",
            "-addext",
            "keyUsage=critical,keyCertSign",
        )
    for name, ca, san in (
        ("good", "ca", "DNS:store.test,IP:127.0.0.1"),
        ("other", "ca", "DNS:other.test,IP:127.0.0.9"),
        ("untrusted", "ca2", "DNS:store.test,IP:127.0.0.1"),
    ):
        run(
            *new,
            "-subj",
            "/CN=" + name,
            "-keyout",
            name + ".key",
            "-out",
            name + ".pem",
            "-CA",
            ca + ".pem",
            "-CAkey",
            ca + ".key",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
            "-addext",
            "subjectAltName=" + san,
        )
    run(
        *new,
        "-subj",
        "/CN=client intermediate",
        "-keyout",
        "intermediate.key",
        "-out",
        "intermediate.pem",
        "-CA",
        "ca.pem",
        "-CAkey",
        "ca.key",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign",
    )
    run(
        *new,
        "-subj",
        "/CN=redis client",
        "-keyout",
        "client.key",
        "-out",
        "client.pem",
        "-CA",
        "intermediate.pem",
        "-CAkey",
        "intermediate.key",
        "-addext",
        "basicConstraints=critical,CA:FALSE",
        "-addext",
        "extendedKeyUsage=clientAuth",
    )
    path = Path(top)
    (path / "client-fullchain.pem").write_bytes(
        (path / "client.pem").read_bytes() + (path / "intermediate.pem").read_bytes()
    )
    (path / "client.key").chmod(0o600)


def nginx_env(top):
    """Uses the suppression that main() wrote, before the first case."""
    return dict(
        os.environ,
        LSAN_OPTIONS=os.environ.get("LSAN_OPTIONS", "")
        + f":suppressions={top}/lsan.supp:print_suppressions=0",
    )


def server_tls(run, cert):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f"{run.top}/{cert}.pem", f"{run.top}/{cert}.key")
    return tls


class Conn:
    """One connection of the fake server."""

    def __init__(self, sock, number):
        self.sock = sock
        self.number = number
        self.data = b""

    def fill(self):
        more = self.sock.recv(65536)
        if not more:
            raise EOFError
        self.data += more

    def line(self):
        while b"\r\n" not in self.data:
            self.fill()
        line, self.data = self.data.split(b"\r\n", 1)
        return line

    def command(self):
        """The next command as a list; EOFError when the client is gone."""
        args = []
        for _ in range(int(self.line()[1:])):
            size = int(self.line()[1:])
            while len(self.data) < size + 2:
                self.fill()
            args.append(self.data[:size])
            self.data = self.data[size + 2 :]
        return args

    def send(self, data):
        self.sock.sendall(data)

    def login(self):
        while True:
            if self.command()[0] == b"PING":
                self.send(b"+PONG\r\n")
                return
            self.send(b"+OK\r\n")

    def hold(self):
        """Say nothing until the client goes away."""
        while True:
            self.fill()


class Fake:
    """Runs script(conn) in a thread for each connection."""

    def __init__(self, run, script, cert=None, *, addr=LIVE, port=None):
        self.port = free_port() if port is None else port
        self.script = script
        self.times = []
        self.errors = []
        self.gone = []
        self.tls = None
        if cert:
            self.tls = server_tls(run, cert)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
        self.sock.bind((addr, self.port))
        self.sock.listen(16)
        run.cleanups.append(self.sock.close)
        run.fakes.append(self)
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                sock, _ = self.sock.accept()
            except OSError:
                return
            self.times.append(time.monotonic())
            threading.Thread(
                target=self.serve, daemon=True, args=(sock, len(self.times) - 1)
            ).start()

    def serve(self, sock, number):
        try:
            if self.tls:
                sock = self.tls.wrap_socket(sock, server_side=True)
            self.script(Conn(sock, number))
        except (EOFError, OSError):
            self.gone.append(time.monotonic())
        except Exception as err:  # noqa: BLE001 - a fault of the test itself
            self.errors.append(repr(err))
        sock.close()


class Dns:
    """answer: a list of addresses, "nx" or "silent"; sent after delay."""

    def __init__(self, run, answer, delay=0):
        self.answer = answer
        self.delay = delay
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((LIVE, 0))
        self.port = self.sock.getsockname()[1]
        run.cleanups.append(self.sock.close)
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                query, peer = self.sock.recvfrom(512)
                if self.answer == "silent":
                    continue
                time.sleep(self.delay)
                addrs = [] if self.answer == "nx" else self.answer
                flags = 0x8183 if self.answer == "nx" else 0x8180
                reply = (
                    query[:2]
                    + struct.pack("!HHHHH", flags, 1, len(addrs), 0, 0)
                    + query[12:]
                )
                for addr in addrs:
                    reply += struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
                    reply += socket.inet_aton(addr)
                self.sock.sendto(reply, peer)
            except OSError:
                return


class Redis:
    def __init__(
        self,
        run,
        password=None,
        tls=False,
        extra=(),
        port=None,
        *,
        client_auth=False,
        cert="good",
    ):
        self.run = run
        self.port = port or free_port()
        self.password = password
        self.dir = f"{run.dir}/redis"
        os.makedirs(self.dir, exist_ok=True)
        lines = [
            "bind 127.0.0.1",
            'save ""',
            f"dir {self.dir}",
            f"logfile {self.dir}/redis.log",
            f"unixsocket {self.dir}/s",
        ] + list(extra)
        self.plain = self.port
        if tls:
            self.plain = free_port()
            lines += [
                f"tls-port {self.port}",
                f"tls-auth-clients {'yes' if client_auth else 'no'}",
                f"tls-ca-cert-file {run.top}/ca.pem",
                f"tls-cert-file {run.top}/{cert}.pem",
                f"tls-key-file {run.top}/{cert}.key",
            ]
        lines.append(f"port {self.plain}")
        if password:
            lines.append(f"requirepass {password}")
        with open(f"{self.dir}/redis.conf", "w", encoding="utf-8") as conf:
            conf.write("\n".join(lines) + "\n")
        self.start()

    def start(self):
        self.proc = subprocess.Popen(
            ("redis-server", f"{self.dir}/redis.conf"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.STDOUT,
        )
        self.run.cleanups.append(self.kill)
        for _ in range(100):
            expect(self.proc.poll() is None, "redis-server ended early")
            try:
                self.command("PING")
                return
            except OSError:
                time.sleep(0.1)
        raise AssertionError("redis-server did not start")

    def kill(self):
        self.proc.kill()
        self.proc.wait()

    def command(self, *args, db=0):
        """The first line of the last reply, and the line after it.

        Through the socket in our own directory: another server can have taken
        the port. Redis answers here only after it has bound its ports.
        """
        todo = [args]
        if db:
            todo.insert(0, ("SELECT", str(db)))
        if self.password:
            todo.insert(0, ("AUTH", self.password))
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(5)
            sock.connect(f"{self.dir}/s")
            files = sock.makefile("rb")
            for cmd in todo:
                sock.sendall(
                    b"*%d\r\n" % len(cmd)
                    + b"".join(
                        b"$%d\r\n%s\r\n" % (len(arg), arg.encode()) for arg in cmd
                    )
                )
                line = files.readline().decode().strip()
            if line[0] == "$" and line != "$-1":
                line = files.readline().decode().strip()
            return line


def own_resolver():
    """Angie 1.12+ reads resolv.conf itself, unless http{} turns that off."""
    out = subprocess.run(
        (SERVER, "-v"), capture_output=True, text=True, check=False
    ).stderr
    found = re.search(r"Angie/(\d+)\.(\d+)", out)
    return bool(found) and (int(found[1]), int(found[2])) >= (1, 12)


class Run:
    """One case: its directory, servers, nginx and log."""

    def __init__(self, top, name):
        self.top = top
        self.name = name
        self.dir = f"{top}/{name}"
        self.password = f"pw-{name}-S3cret"
        self.cleanups = []
        self.fakes = []
        self.nginx = None
        self.allowed = None  # a pattern of alerts that belong to the case
        os.makedirs(self.dir)

    def start(
        self,
        master=True,
        dns=None,
        no_resolver=False,
        store="",
        no_server=False,
        **conf,
    ):
        conf.setdefault("host", LIVE)
        conf.setdefault("mode", "get")
        conf.setdefault("password", self.password)
        conf.setdefault("ca", f"{self.top}/ca.pem")
        args = " ".join(f'"{key}={value}"' for key, value in conf.items())
        resolver = f"resolver 127.0.0.1:{dns.port} ipv6=off;" if dns else ""
        if no_resolver and own_resolver():
            resolver = "resolver off;"
        server = "" if no_server else f"server {{ listen unix:{self.dir}/http.sock; }}"
        with open(f"{self.dir}/nginx.conf", "w", encoding="utf-8") as out:
            if MODULE:
                out.write(f"load_module {MODULE};\n")
            if store and os.getuid() == 0:
                # The worker must use the parsed key after dropping root.
                group = grp.getgrgid(pwd.getpwnam("nobody").pw_gid)
                out.write(f"user nobody {group.gr_name};\n")
            out.write(f"""daemon off;
master_process {"on" if master else "off"};
worker_processes 1;
pid {self.dir}/nginx.pid;
error_log {self.dir}/error.log debug;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {self.dir}/t1;
    proxy_temp_path {self.dir}/t2;
    fastcgi_temp_path {self.dir}/t3;
    uwsgi_temp_path {self.dir}/t4;
    scgi_temp_path {self.dir}/t5;
    {resolver}
    {store}
    autocert_ca https://127.0.0.1:1/directory;  # no server orders: never used
    autocert_test_kv {args};
    {server}
}}
""")
        with open(f"{self.dir}/out.log", "a", encoding="utf-8") as out:
            self.nginx = subprocess.Popen(
                (
                    SERVER,
                    "-p",
                    self.dir,
                    "-e",
                    f"{self.dir}/error.log",
                    "-c",
                    f"{self.dir}/nginx.conf",
                ),
                stdout=out,
                stderr=subprocess.STDOUT,
                env=nginx_env(self.top),
            )
        self.wait(r"kvtest: (start|no client)")

    def log(self, file="error.log"):
        with open(f"{self.dir}/{file}", encoding="utf-8", errors="replace") as log:
            return log.read()

    def wait(self, pattern, timeout=15, count=1):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if (
                os.path.exists(f"{self.dir}/error.log")
                and len(re.findall(pattern, self.log())) >= count
            ):
                return
            expect(self.nginx.poll() is None, "nginx ended early")
            time.sleep(0.05)
        raise AssertionError(f"not in the log: {count}x {pattern}")

    def answers(self):
        """The code of each request, in the order of the answers."""
        return [
            int(rc) for rc in re.findall(r"kvtest: #\d+ \S+ rc=(-?\d+)", self.log())
        ]

    def downs(self):
        return re.findall(r"shared store \"[^\"]*\" is down: (.*)", self.log())

    def backs(self):
        return self.log().count("is back")

    def hup(self):
        self.nginx.send_signal(signal.SIGHUP)

    def quit(self, *, observer_disabled=False):
        """End nginx and check what holds for every case."""
        self.nginx.send_signal(signal.SIGQUIT)
        try:
            code = self.nginx.wait(15)
        except subprocess.TimeoutExpired:
            raise AssertionError("nginx did not end") from None
        log = self.log()
        for text in (log, self.log("out.log")):
            bad = re.search(
                r".*(Sanitizer|runtime error|exited on signal|"
                r"exited with code [^0]|kvtest: bad).*",
                text,
            )
            expect(not bad, bad and bad.group(0))
        expect(code == 0, f"nginx ended with {code}")
        for bad in re.findall(r".*\[(?:alert|crit|emerg)\].*", log):
            expect(self.allowed and re.search(self.allowed, bad), bad)
        pids = set(re.findall(r"kvtest: start, pid (\d+)", log))
        ends = re.findall(
            r"kvtest: end, pid (\d+) accepted=(\d+) calls=(\d+) "
            r"declined=\d+ refused=\d+ not-once=(\d+)\.",
            log,
        )
        if observer_disabled:
            expect(len(pids) == 1, "disabled observer had no enabled run")
            expect(not ends, "disabled observer retained previous-run counters")
        else:
            expect(pids <= {end[0] for end in ends}, "a worker has no end line")
        for _, accepted, calls, wrong in ends:
            expect(
                accepted == calls and wrong == "0",
                f"accepted={accepted} calls={calls} not-once={wrong}",
            )
        for file in glob.glob(f"{self.dir}/**/*.log", recursive=True):
            with open(file, encoding="utf-8", errors="replace") as text:
                expect(self.password not in text.read(), f"the password is in {file}")
        for fake in self.fakes:
            expect(not fake.errors, f"fake server: {fake.errors}")

    def close(self):
        if self.nginx and self.nginx.poll() is None:
            self.nginx.send_signal(signal.SIGTERM)
            try:
                self.nginx.wait(5)
            except subprocess.TimeoutExpired:
                self.nginx.kill()
        for func in reversed(self.cleanups):
            func()


# ---- a real server ---------------------------------------------------------


@case
def fixture_with_a_taken_port(run):
    """The fixture must not take another server on its port for its own."""
    other = Fake(run, Conn.login)
    try:
        Redis(run, port=other.port)
    except AssertionError as err:
        expect(str(err) == "redis-server ended early", err)
        return
    raise AssertionError("another server passed as redis-server")


@case
def publish_preserves_foreign_record(run):
    # Execute the shipped script, not a second implementation of its rules.
    source = (
        Path(__file__).resolve().parents[3] / "src" / "ngx_autocert_shared_store.c"
    ).read_text()
    body = re.search(
        r"static ngx_str_t\s+ngx_autocert_shared_publish_script = ngx_string\((.*?)\);",
        source,
        re.DOTALL,
    )
    expect(body is not None, "publication script not found in shared-store source")
    script = "".join(
        ast.literal_eval(part) for part in re.findall(r'"(?:[^"\\]|\\.)*"', body[1])
    )
    expect(bool(script), "empty publication script")
    redis = Redis(run)
    key, replacement = "owned:k4", "private-probe-replacement"
    current = "AC1" + "x" * 24
    for name, value, seen, present, prefix, published in (
        ("missing", None, "", "0", "", True),
        ("changed-generation", current, "g" * 16, "1", current[:11], False),
        ("matched-generation", current, "x" * 16, "1", current[:11], True),
        ("short-foreign", "AC2", "", "0", "", False),
        ("appeared-empty", "", "", "0", "", False),
        ("observed-empty", "", "", "1", "", True),
        ("observed-short-bad", "AC1", "", "1", "AC1", True),
        ("disappeared-short-bad", None, "", "1", "AC1", False),
        ("foreign-after-short-bad", "AC2", "", "1", "AC1", False),
        ("foreign-after-empty", "AC2", "", "1", "", False),
    ):
        redis.command("DEL", key)
        expect(redis.command("GET", key) == "$-1", f"{name}: key was not missing")
        # A nil read observes no generation. A different writer can then leave
        # a short future-format record, which publication must preserve.
        if value is not None:
            expect(redis.command("SET", key, value) == "+OK", f"{name}: SET failed")
            expect(redis.command("PEXPIRE", key, "60000") == ":1", "expiry setup")
        redis.command("SET", "owned:claim", "another-owner", "PX", "60000")
        redis.command("SET", "owned:fails", "7", "PX", "60000")
        # shared_publish_next passes seen, record, ttl, presence, prefix.
        result = redis.command(
            "EVAL", script, "1", key, seen, replacement, "1000", present, prefix
        )
        after = redis.command("GET", key)
        ttl = int(redis.command("PTTL", key)[1:])
        print(
            f"publish {name}: result={result}, value={after!r}, ttl={ttl}", flush=True
        )
        expect(
            after == (replacement if published else "$-1" if value is None else value),
            f"{name}: publication replaced protected record: "
            f"{after!r}; result={result}",
        )
        expect(result == (":1" if published else ":0"), f"{name}: result={result}")
        expect(
            0 < ttl <= 1000
            if published
            else ttl == -2
            if value is None
            else ttl > 1000,
            f"{name}: publication changed retention: {ttl}",
        )
        expect(redis.command("GET", "owned:claim") == "another-owner", "owner changed")
        expect(redis.command("GET", "owned:fails") == "7", "failure count changed")

    # No version of the module stores a list. One that was read, and so observed as
    # empty, is damage and is replaced. One that came later is not.
    for name, seen, present, prefix, published in (
        ("list-after-missing", "", "0", "", False),
        ("list-after-record", "x" * 16, "1", current[:11], False),
        ("list-after-short-bad", "", "1", "AC1", False),
        ("observed-list", "", "1", "", True),
    ):
        redis.command("DEL", key)
        expect(redis.command("RPUSH", key, "opaque") == ":1", "wrong-type setup")
        result = redis.command(
            "EVAL", script, "1", key, seen, replacement, "1000", present, prefix
        )
        expect(result == (":1" if published else ":0"), f"{name}: result={result}")
        if published:
            expect(redis.command("GET", key) == replacement, f"{name}: list kept")
            ttl = int(redis.command("PTTL", key)[1:])
            expect(0 < ttl <= 1000, f"{name}: retention {ttl}")
        else:
            expect(redis.command("TYPE", key) == "+list", f"{name}: list replaced")
            expect(redis.command("LLEN", key) == ":1", f"{name}: list changed")


def check_ops(run, redis, **conf):
    redis.command("SET", "t:claim", "mine", db=conf.get("db", 0))
    run.start(mode="ops", port=redis.port, **conf)
    run.wait(r"kvtest: #11 ")
    run.quit()
    log = run.log()
    for line in (
        r"#0 SET rc=0 type=\+ nil=0 len=2 ",
        r"#1 GET rc=0 type=\$ nil=0 len=5 ",
        r"#2 GET rc=0 type=\$ nil=1 len=0 ",
        r"#3 SET rc=0 type=\+ nil=0 len=2 ",
        rf"#4 GET rc=0 type=\$ nil=0 len={BIG} ",
        rf"#4 sum={BIG * ord('B')}\b",
        r"#5 TIME rc=0 type=\* nil=0 len=0 num=\S+ n=2 ",
        r"#6 ZADD rc=0 type=: nil=0 len=0 num=1 ",
        r"#7 ZRANGE rc=0 type=\* nil=0 len=0 num=\S+ n=1 ",
        r"#8 EVAL rc=0 type=\* nil=0 len=0 num=\S+ n=4 ",
        r"#9 SET rc=0 type=\+ nil=0 len=2 ",
        r"#10 GET rc=0 type=\$ nil=0 len=0 ",
        r"#11 NOSUCH rc=0 type=- .*code=ERR\.",
    ):
        expect(re.search("kvtest: " + line, log), f"not in the log: {line}")
    expect("refused=3 " in log, "a bad request was accepted")
    expect(not run.downs(), run.downs())
    # The DEL of the last moment must have arrived.
    time.sleep(0.2)
    expect(
        redis.command("GET", "t:claim", db=conf.get("db", 0)) == "$-1",
        "the last request was lost",
    )


@case
def ops_tcp(run):
    check_ops(run, Redis(run, run.password))


@case
def ops_single_process(run):
    check_ops(run, Redis(run, run.password), master=False)


@case
def shutdown_at_tracking_capacity(run):
    redis = Redis(run, run.password)
    expect(redis.command("SET", "t:claim", "held") == "+OK", "claim setup failed")
    capacity = 4096  # NGX_HTTP_AUTOCERT_TEST_KV_MAX ordinary requests
    run.start(port=redis.port, count=capacity + 1)
    run.wait(rf"kvtest: #{capacity - 1} GET rc=0")
    run.quit()
    log = run.log()
    expect(
        f"kvtest: #{capacity} DEL rc={ABORT}" in log, "shutdown lost its final request"
    )
    expect(run.answers() == [OK] * capacity + [ABORT], "unexpected request accounting")
    for _ in range(50):
        if redis.command("GET", "t:claim") == "$-1":
            break
        time.sleep(0.02)
    else:
        raise AssertionError("shutdown did not release claim")


@case
def test_count_range(run):
    path = Path(run.dir) / "nginx.conf"
    module = f"load_module {MODULE};" if MODULE else ""
    # Include the one extra attempt used by shutdown_at_tracking_capacity.
    for count, why in (
        (None, None),
        ("0", None),
        ("1", None),
        ("4096", None),
        ("4097", None),
        ("4098", "count exceeds the request limit"),
        ("1000000000", "count exceeds the request limit"),
        ("-1", "has an invalid number"),
        ("abc", "has an invalid number"),
        ("", "has an invalid number"),
        ("999999999999999999999", "has an invalid number"),
    ):
        option = f'"count={count}"' if count is not None else ""
        path.write_text(f"""{module}
pid {run.dir}/nginx.pid;
events {{}}
http {{
    autocert_ca https://127.0.0.1:1/directory;  # no server orders: never used
    autocert_test_kv host={LIVE} {option};
}}
""")
        proc = subprocess.run(
            (SERVER, "-t", "-p", run.dir, "-e", "stderr", "-c", str(path)),
            capture_output=True,
            text=True,
            check=False,
        )
        expect(
            proc.returncode == (0 if why is None else 1),
            f"count {count!r}: status {proc.returncode}: {proc.stderr}",
        )
        if why is None:
            expect(
                f"configuration file {path} test is successful" in proc.stderr,
                proc.stderr,
            )
        else:
            diagnostic = f'"autocert_test_kv" directive {why} in {path}:6'
            expect(diagnostic in proc.stderr, proc.stderr)


@case
def test_port_range(run):
    path = Path(run.dir) / "nginx.conf"
    module = f"load_module {MODULE};" if MODULE else ""
    for port in ("", "1", "65535", "0", "65536", "999999999999999999999", "-1"):
        option = f"port={port}" if port else ""
        path.write_text(f"""{module}
pid {run.dir}/nginx.pid;
events {{}}
http {{
    autocert_ca https://127.0.0.1:1/directory;  # no server orders: never used
    autocert_test_kv host={LIVE} {option};
}}
""")
        proc = subprocess.run(
            (SERVER, "-t", "-p", run.dir, "-e", "stderr", "-c", str(path)),
            capture_output=True,
            text=True,
            check=False,
        )
        valid = port in ("", "1", "65535")
        expect((proc.returncode == 0) == valid, f"port {port!r}: {proc.stderr}")
        if not valid:
            expect("autocert_test_kv" in proc.stderr, proc.stderr)
            why = (
                "requires a port from 1 to 65535"
                if port in ("0", "65536")
                else ("has an invalid number")
            )
            expect(why in proc.stderr, proc.stderr)


def password_file(run):
    path = f"{run.dir}/store-password"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as out:
        out.write(run.password + "\n")
    return path


@case
def no_http_server(run):
    check_ops(run, Redis(run, run.password), master=False, no_server=True)


@case
def no_http_server_password_file(run):
    redis = Redis(run, run.password)
    check_ops(
        run,
        redis,
        no_server=True,
        password="",
        store=f"""
    autocert_shared_store redis://{LIVE}:{redis.port};
    autocert_shared_store_password_file {password_file(run)};
""",
    )


@case
def ops_unix(run):
    redis = Redis(run, run.password)
    check_ops(run, redis, host=f"{redis.dir}/s", unix=1)


@case
def ops_tls_name(run):
    check_ops(
        run, Redis(run, run.password, tls=True), tls=1, host=NAME, dns=Dns(run, [LIVE])
    )


@case
def ops_tls_address(run):
    check_ops(run, Redis(run, run.password, tls=True), tls=1)


@case
def ops_tls_client_certificate(run):
    redis = Redis(run, tls=True, client_auth=True, extra=("loglevel verbose",))
    expect(redis.command("SET", "t:a", "before") == "+OK", "Redis has no test data")
    key = f"{run.top}/client.key"
    run.start(
        mode="get",
        period=200,
        password="",
        store=f"""
    autocert_shared_store rediss://{NAME}:{redis.port};
    autocert_shared_store_trusted_certificate {run.top}/ca.pem;
    autocert_shared_store_certificate {run.top}/client-fullchain.pem {key};
""",
        dns=Dns(run, [LIVE]),
    )
    run.wait(r"kvtest: #0 GET rc=")
    expect(run.answers()[0] == OK, "Redis refused the configured client certificate")

    conf = Path(run.dir) / "nginx.conf"
    original = conf.read_text()
    conf.write_text(original.replace(key, f"{run.top}/other.key"))
    run.allowed = r"shared store client key .* does not match the client certificate"
    run.hup()
    run.wait(run.allowed)
    answered = len(run.answers())
    run.wait(r"kvtest: #\d+ GET rc=0", count=answered + 1)
    expect(run.log().count("kvtest: start") == 1, "bad reload replaced the worker")

    conf.write_text(original)
    run.hup()
    run.wait(r"kvtest: #0 GET rc=0", count=2)
    expect(run.log().count("kvtest: start") == 2, "good reload did not start a worker")
    run.quit()
    expect(not run.downs(), run.downs())


@case
def ops_user_and_database(run):
    redis = Redis(run, extra=(f"user u on >{run.password} ~t:* +@all",))
    check_ops(run, redis, user="u", db=3)
    expect(redis.command("GET", "t:big", db=3)[:3] == "BBB", "not in db 3")
    expect(redis.command("GET", "t:big") == "$-1", "also in db 0")


@case
def login_wrong_password(run):
    redis = Redis(run, "another")
    run.start(port=redis.port, count=2, period=200)
    run.wait(r"the login failed: WRONGPASS")
    time.sleep(3.5)
    expect(len(run.downs()) == 1, run.downs())
    expect(set(run.answers()) == {ERROR}, run.answers())
    redis.command("CONFIG", "SET", "requirepass", run.password)
    run.wait(r"is back")
    run.wait(r"rc=0")
    run.quit()
    expect(run.backs() == 1, "it is back more than once")
    expect(not re.search(r"declined=0 ", run.log()), "nothing was declined")


@case
def login_wrong_user(run):
    run.start(port=Redis(run, run.password).port, user="nobody")
    run.wait(r"the login failed: WRONGPASS")
    run.quit()


@case
def login_missing_password(run):
    run.start(port=Redis(run, "another").port, password="")
    run.wait(r"it is not ready: NOAUTH")
    run.quit()


@case
def login_wrong_database(run):
    run.start(port=Redis(run, run.password).port, db=99)
    run.wait(r"the database cannot be selected: ERR")
    run.quit()


@case
def login_error_repeats_password(run):
    def script(conn):
        args = conn.command()
        conn.send(b"-ERR unknown command 'AUTH', args '%s'\r\n" % args[1])
        conn.hold()

    run.start(port=Fake(run, script).port)
    run.wait(r"the login failed: ERR\n")
    run.quit()


@case
def login_unknown_error(run):
    def script(conn):
        conn.command()
        conn.send(b"-CUSTOM custom store error\r\n")
        conn.hold()

    run.start(port=Fake(run, script).port)
    run.wait(r"the login failed: unknown error\n")
    run.quit()
    expect("CUSTOM" not in run.log(), "an unrecognized error token was logged")


@case
def restart(run):
    redis = Redis(run, run.password)
    run.start(port=redis.port, period=100)
    run.wait(r"rc=0")
    redis.kill()
    run.wait(r"rc=-1")
    time.sleep(1.5)
    redis.start()
    before = run.answers().count(OK)
    run.wait(r"is back")
    run.wait(r"rc=0", count=before + 5)
    run.quit()
    expect(run.backs() == 1, "it is back more than once")


@case
def restart_without_application_reply(run):
    recovery_closed = []

    def script(conn):
        if conn.number < 2:
            expect(conn.command() == [b"PING"], "expected login PING")
            conn.send(b"-LOADING waiting for data\r\n")
            conn.hold()
        elif conn.number == 2:
            conn.login()
            expect(conn.command()[0] == b"GET", "missing application request")
            recovery_closed.append(time.monotonic())
        else:
            conn.login()
            conn.hold()

    fake = Fake(run, script)
    run.start(port=fake.port, password="", period=100)
    run.wait(r"kvtest: #0 GET rc=-1")
    run.wait(r"is back", count=2)
    expect(fake.times[1] - fake.times[0] >= 0.9, "first retry was too soon")
    expect(fake.times[2] - fake.times[1] >= 1.8, "retry delay did not grow")
    expect(0.9 <= fake.times[3] - recovery_closed[0] < 2.8, "retry did not reset")
    run.quit()


@case
def handler_sends_again(run):
    run.start(port=Redis(run, run.password).port, mode="again", count=3)
    run.wait(r"kvtest: #202 ")
    run.quit()
    # The last one is the request that is sent when nginx ends.
    expect(run.answers() == [OK] * 203 + [ABORT], "a request failed")


# ---- TLS and names ---------------------------------------------------------


def check_not_trusted(run, cert, why, **conf):
    """No byte of a request may reach a server that did not prove its name."""
    run.allowed = r"SSL_do_handshake\(\) failed .*certificate verify failed"
    got = []

    def script(conn):
        got.append(conn.sock.recv(1))

    fake = Fake(run, script, cert)
    run.start(port=fake.port, tls=1, period=100, **conf)
    run.wait("is down: " + why)
    run.wait(r"rc=-1")
    run.quit()
    expect(not any(got), "the client sent a request")
    expect(set(run.answers()) == {ERROR}, run.answers())


@case
def tls_wrong_name(run):
    check_not_trusted(
        run,
        "other",
        "its certificate is for another name",
        host=NAME,
        dns=Dns(run, [LIVE]),
    )


@case
def tls_wrong_address(run):
    check_not_trusted(run, "other", "its certificate is for another name")


@case
def tls_untrusted_ca(run):
    check_not_trusted(run, "untrusted", "the TLS handshake failed")


@case
def tls_client_certificate_wrong_name(run):
    redis = Redis(run, tls=True, client_auth=True, cert="other")
    run.allowed = r"SSL_do_handshake\(\) failed .*certificate verify failed"
    run.start(
        password="",
        store=f"""
    autocert_shared_store rediss://{NAME}:{redis.port};
    autocert_shared_store_trusted_certificate {run.top}/ca.pem;
    autocert_shared_store_certificate {run.top}/client-fullchain.pem
                                       {run.top}/client.key;
""",
        dns=Dns(run, [LIVE]),
    )
    run.wait(r"its certificate is for another name")
    run.wait(r"kvtest: #0 GET rc=-1")
    run.quit()
    expect(run.answers() == [ERROR], run.answers())


@case
def tls_to_plain_server(run):
    run.start(port=Redis(run, run.password).port, tls=1)
    run.wait(r"is down: ")
    run.quit()


def check_tls_address_failover(run, *, cancel=False):
    first = threading.Event()
    lock = threading.Lock()
    accepted = []
    tls = server_tls(run, "good")

    def script(conn):
        with lock:
            address = conn.sock.getsockname()[0]
            accepted.append((address, time.monotonic()))
            stall = len(accepted) == 1
        if stall:
            conn.fill()  # wait for the ClientHello before signaling readiness
            first.set()
            conn.hold()
            return

        with tls.wrap_socket(conn.sock, server_side=True) as sock:
            ready = Conn(sock, conn.number)
            ready.login()
            expect(ready.command()[0] == b"GET", "missing application request")
            ready.send(b"$2\r\nok\r\n")
            ready.hold()

    fake = Fake(run, script)
    Fake(run, script, addr=REFUSES, port=fake.port)
    run.start(port=fake.port, host=NAME, tls=1, dns=Dns(run, [LIVE, REFUSES]))
    expect(first.wait(5), "the first TLS connection did not reach a listener")
    if cancel:
        run.quit()
        expect(len(accepted) == 1, "shutdown tried the other address")
        expect(run.answers() == [ABORT, ABORT], run.answers())
        expect("kvtest: #1 DEL rc=-6" in run.log(), "shutdown lost its final request")
        return

    run.wait(r"kvtest: #0 GET rc=", timeout=7)
    expect(run.answers()[0] == OK, "the first request did not survive address failover")
    expect(len(accepted) == 2, "did not use exactly two addresses")
    expect(accepted[0][0] != accepted[1][0], "did not advance to the other address")
    expect(1.0 <= accepted[1][1] - accepted[0][1] < 4.5, "wrong address budget")
    run.quit()
    expect(not run.downs(), run.downs())


@case
def tls_address_failover(run):
    check_tls_address_failover(run)


@case
def tls_address_failover_cancelled(run):
    check_tls_address_failover(run, cancel=True)


def start_with_two_addresses(run, first):
    """first(conn) has the first connection. A good server has the others."""
    lock = threading.Lock()
    accepted = []

    def script(conn):
        with lock:
            accepted.append((conn.sock.getsockname()[0], time.monotonic()))
            number = len(accepted)
        if number == 1:
            first(conn)
            return
        with server_tls(run, "good").wrap_socket(conn.sock, server_side=True) as sock:
            ready = Conn(sock, conn.number)
            ready.login()
            while ready.command():
                ready.send(b"+a\r\n")

    fake = Fake(run, script)
    Fake(run, script, addr=REFUSES, port=fake.port)
    run.start(port=fake.port, host=NAME, tls=1, dns=Dns(run, [LIVE, REFUSES]))
    run.wait(r"kvtest: #0 GET rc=", timeout=7)
    return accepted


def check_failed_handshake(run, answer):
    """The first address ends the handshake: the request uses the other one."""

    def first(conn):
        conn.fill()
        conn.send(answer)

    accepted = start_with_two_addresses(run, first)
    expect(run.answers()[0] == OK, "a failed handshake ended the attempt")
    expect(len(accepted) == 2, f"connections: {accepted}")
    expect(accepted[0][0] != accepted[1][0], "did not advance to the other address")
    expect(accepted[1][1] - accepted[0][1] < 1, "waited before the other address")
    run.quit()
    expect(not run.downs(), run.downs())


@case
def tls_closed_then_other_address(run):
    check_failed_handshake(run, b"")


@case
def tls_plain_then_other_address(run):
    check_failed_handshake(run, b"-ERR no TLS here\r\n")


@case
def tls_closed_by_all_addresses(run):
    fake = Fake(run, Conn.fill)
    other = Fake(run, Conn.fill, addr=REFUSES, port=fake.port)
    run.start(port=fake.port, host=NAME, tls=1, dns=Dns(run, [LIVE, REFUSES]))
    run.wait(r"kvtest: #0 GET rc=", timeout=7)
    tries = (len(fake.times), len(other.times))
    run.quit()
    expect(run.answers()[0] == ERROR, run.answers())
    expect(tries == (1, 1), f"connections to each address: {tries}")
    expect(run.downs() == ["the TLS handshake failed"], run.downs())


def check_refused_certificate(run, cert, why):
    """A certificate that is refused ends the attempt, with an address left."""
    run.allowed = r"SSL_do_handshake\(\) failed .*certificate verify failed"

    def first(conn):
        server_tls(run, cert).wrap_socket(conn.sock, server_side=True).close()

    accepted = start_with_two_addresses(run, first)
    tries = len(accepted)
    expect(run.answers()[0] == ERROR, "tried on after a refused certificate")
    expect(tries == 1, f"connections: {accepted}")
    expect(run.downs() == [why], run.downs())
    run.quit()


@case
def tls_wrong_name_with_other_address(run):
    check_refused_certificate(run, "other", "its certificate is for another name")


@case
def tls_untrusted_ca_with_other_address(run):
    check_refused_certificate(run, "untrusted", "the TLS handshake failed")


@case
def plain_to_tls_server(run):
    run.start(port=Redis(run, run.password, tls=True).port)
    run.wait(r"is down: ")
    run.quit()


def hanging_port(run, port):
    """A full accept queue: the system drops every new connection."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HANGS, port))
    sock.listen(0)
    run.cleanups.append(sock.close)
    for _ in range(3):
        client = socket.socket()
        client.setblocking(False)
        client.connect_ex((HANGS, port))
        run.cleanups.append(client.close)
    time.sleep(0.1)


@case
def name_with_dead_addresses(run):
    redis = Redis(run, run.password)
    hanging_port(run, redis.port)
    for turn in range(4):
        run.start(
            port=redis.port, host=NAME, count=2, dns=Dns(run, [REFUSES, HANGS, LIVE])
        )
        run.wait(r"rc=0", count=2 * turn + 2)
        run.quit()
    expect(not run.downs(), run.downs())


@case
def name_with_only_dead_addresses(run):
    port = free_port()
    hanging_port(run, port)
    run.start(port=port, host=NAME, dns=Dns(run, [REFUSES, HANGS]))
    run.wait(r"rc=-1", timeout=7)
    run.quit()
    expect(
        re.match("cannot connect|the connect timed out", run.downs()[0]), run.downs()
    )


@case
def name_from_autocert_resolver(run):
    """A configured store is looked up with autocert_resolver, as the driver does."""
    redis = Redis(run, run.password, tls=True)
    found = Dns(run, [LIVE])
    run.start(
        store=f"""
    autocert_resolver {LIVE}:{found.port} ipv6=off;
    autocert_shared_store rediss://{NAME}:{redis.port};
    autocert_shared_store_trusted_certificate {run.top}/ca.pem;
    autocert_shared_store_password_file {password_file(run)};
""",
        password="",
        dns=Dns(run, "nx"),
    )
    run.wait(r"kvtest: #0 GET rc=")
    expect(run.answers()[0] == OK, run.downs())
    run.quit()
    expect(not run.downs(), run.downs())


@case
def name_not_found(run):
    run.start(port=1, host=NAME, dns=Dns(run, "nx"))
    run.wait(r"its name cannot be looked up: Host not found")
    run.quit()


@case
def name_lookup_silent(run):
    run.start(port=1, host=NAME, dns=Dns(run, "silent"))
    run.wait(r"the lookup of its name timed out|cannot be looked up", 7)
    run.quit()


@case
def create_refused(run):
    run.allowed = "shared store|" + re.escape(f"{run.dir}/none")
    run.start(port=1, host=NAME, no_resolver=True)
    run.wait(r"no resolver for shared store \"store.test:1\"")
    run.quit()
    run.start(port=1, host=f"{run.dir}/none", unix=1, tls=1)
    run.wait(r"shared store \"unix:[^\"]*\" cannot be used")
    run.quit()
    run.start(port=1, tls=1, ca=f"{run.dir}/none")
    run.wait(r"kvtest: no client", count=3)
    run.quit()


# ---- a server that is silent, wrong or gone --------------------------------


@case
def silent_after_accept(run):
    run.start(port=Fake(run, Conn.hold).port, count=3, period=500)
    run.wait(r"is down: no answer in time", 7)
    run.quit()
    expect(run.answers().count(ERROR) >= 3, run.answers())


@case
def silent_in_handshake(run):
    run.start(port=Fake(run, Conn.hold).port, tls=1, count=3)
    run.wait(r"is down: the TLS handshake timed out", 7)
    run.quit()
    expect(run.answers() == [ERROR] * 3, run.answers())


@case
def silent_after_one_answer(run):
    def script(conn):
        conn.login()
        conn.command()
        conn.send(b"$1\r\nx\r\n")
        conn.hold()

    run.start(port=Fake(run, script).port, count=3)
    run.wait(r"is down: no answer in time", 7)
    run.quit()
    expect(run.answers() == [OK, ERROR, ERROR], run.answers())


def check_bad_reply(run, reply, answers, why):
    def script(conn):
        conn.login()
        conn.command()
        conn.send(reply)
        conn.hold()

    run.start(port=Fake(run, script).port, count=1)
    run.wait("is down: " + why)
    run.quit()
    expect(run.answers() == answers, run.answers())


@case
def reply_malformed(run):
    check_bad_reply(run, b"?x\r\n", [ERROR], "it sent a malformed")


@case
def reply_nested(run):
    check_bad_reply(run, b"*1\r\n*1\r\n:1\r\n", [ERROR], "it sent a malformed")


@case
def reply_announces_too_much(run):
    check_bad_reply(run, b"$300000\r\n", [ERROR], "it sent a malformed")


@case
def reply_one_too_many(run):
    check_bad_reply(run, b"+a\r\n+b\r\n", [OK], "it sent a reply without a request")


@case
def reply_nobody_asked_for(run):
    def script(conn):
        conn.login()
        conn.command()
        conn.send(b"+a\r\n")
        time.sleep(0.5)
        conn.send(b"+b\r\n")
        conn.hold()

    run.start(port=Fake(run, script).port)
    run.wait(r"is down: it sent a reply without a request")
    run.quit()
    expect(run.answers() == [OK], run.answers())


def check_pieces(run, cert, **conf):
    """The largest reply that is allowed, with small ones around it."""
    body = REPLY_MAX - len(f"${REPLY_MAX}\r\n\r\n")

    def script(conn):
        conn.login()
        for _ in range(3):
            conn.command()
        data = b"$1\r\nx\r\n$%d\r\n%s\r\n:7\r\n" % (body, b"B" * body)
        rand = random.Random(1)
        pos = 0
        while pos < len(data):
            size = rand.choice((1, 2, 3, 1000, 9000))
            conn.send(data[pos : pos + size])
            time.sleep(0.002)
            pos += size
        conn.hold()

    run.start(port=Fake(run, script, cert).port, count=3, **conf)
    run.wait(r"kvtest: #2 GET rc=0 type=: nil=0 len=0 num=7 ")
    run.quit()
    expect(f"kvtest: #1 sum={body * ord('B')}" in run.log(), "a wrong reply")


@case
def reply_in_pieces(run):
    check_pieces(run, None)


@case
def reply_in_pieces_tls(run):
    check_pieces(run, "good", tls=1)


@case
def closed_at_accept(run):
    def script(conn):
        if conn.number in (0, 1, 2):
            return
        conn.login()
        for _ in range(2 if conn.number == 3 else 1000):
            conn.command()
            if conn.number != 3 or _ == 0:
                conn.send(b"+a\r\n")

    fake = Fake(run, script)
    run.start(port=fake.port, period=100)
    run.wait(r"is back", 12)
    # One answer sets the delay back to 1 s; then the connection is cut again.
    run.wait(r"rc=0", count=5)
    run.quit()
    gaps = [b - a for a, b in itertools.pairwise(fake.times)]
    expect(len(gaps) == 4, f"times between tries: {gaps}")
    for gap, want in zip(gaps, (1, 2, 4, 1), strict=True):
        expect(want - 0.1 < gap < want + 0.9, f"times between tries: {gaps}")
    expect(len(run.downs()) == 1 and run.backs() == 1, "logged too often")


@case
def closed_when_idle(run):
    """Not a failure: the next request takes a new connection."""

    def script(conn):
        conn.login()
        conn.command()
        conn.send(b"+a\r\n")

    fake = Fake(run, script)
    # The close must arrive before the next request. On a busy host the thread
    # of the fake server can be some hundred ms late with it.
    run.start(port=fake.port, period=1000)
    run.wait(r"rc=0", count=4)
    run.quit()
    expect(not run.downs() and len(fake.times) >= 4, run.downs())
    expect(ERROR not in run.answers(), run.answers())


@case
def closed_by_client_when_idle(run):
    def script(conn):
        conn.login()
        while True:
            conn.command()
            conn.send(b"+a\r\n")

    fake = Fake(run, script)
    run.start(port=fake.port, period=4500)
    run.wait(r"rc=0", count=2)
    expect(len(fake.times) == 2 and len(fake.gone) == 1, "it was not closed")
    run.quit()
    expect(2.5 < fake.gone[0] - fake.times[0] < 4.4, "closed at a wrong time")
    expect(not run.downs(), run.downs())


@case
def closed_with_requests(run):
    def script(conn):
        conn.login()
        conn.command()

    run.start(port=Fake(run, script).port, count=5)
    run.wait(r"is down: the connection was lost")
    run.quit()
    expect(run.answers() == [ERROR] * 5, run.answers())


@case
def reset_with_requests(run):
    def script(conn):
        conn.login()
        conn.command()
        conn.sock.setsockopt(
            socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
        )

    run.start(port=Fake(run, script).port, count=5)
    run.wait(r"is down: the connection was lost")
    run.quit()
    expect(run.answers() == [ERROR] * 5, run.answers())


def check_slow_reader(run, cert, **conf):
    """More than the socket buffers hold: the client must send in parts."""

    def script(conn):
        conn.login()
        time.sleep(1.5)
        for _ in range(40):
            expect(conn.command()[2] == b"B" * BIG, "wrong bytes")
            conn.send(b"+OK\r\n")
        conn.hold()

    run.start(port=Fake(run, script, cert).port, mode="big", count=40, **conf)
    run.wait(r"rc=0", count=40)
    run.quit()


@case
def slow_reader(run):
    check_slow_reader(run, None)


@case
def slow_reader_tls(run):
    check_slow_reader(run, "good", tls=1)


@case
def reader_that_stops(run):
    def script(conn):
        conn.login()
        time.sleep(10)

    run.start(port=Fake(run, script).port, mode="big", count=40)
    run.wait(r"is down: no answer in time", 8)
    run.quit()
    expect(run.answers() == [ERROR] * 40, run.answers())


# ---- the end of the client in every state ----------------------------------


def check_destroy(run, **conf):
    run.start(stop=700, count=3, **conf)
    run.wait(r"kvtest: stop")
    time.sleep(1.5)
    run.quit()
    expect(run.answers() == [ABORT] * 3, run.answers())
    expect(not run.downs(), run.downs())


@case
def destroy_in_lookup(run):
    # The answer comes when the client is gone.
    check_destroy(run, port=1, host=NAME, dns=Dns(run, [LIVE], 1.2))


@case
def destroy_in_connect(run):
    port = free_port()
    hanging_port(run, port)
    check_destroy(run, port=port, host=HANGS)


@case
def destroy_in_handshake(run):
    check_destroy(run, port=Fake(run, Conn.hold).port, tls=1)


@case
def destroy_in_login(run):
    check_destroy(run, port=Fake(run, Conn.hold).port)


@case
def destroy_with_requests(run):
    def script(conn):
        conn.login()
        conn.hold()

    check_destroy(run, port=Fake(run, script).port)


@case
def destroy_when_down(run):
    run.start(port=free_port(), stop=500, count=3)
    run.wait(r"kvtest: stop")
    time.sleep(1)
    run.quit()
    expect(run.answers() == [ERROR] * 3, run.answers())
    expect(len(run.downs()) == 1, run.downs())


def check_destroy_in_handler(run, at, **conf):
    run.start(
        port=Redis(run, run.password, **conf).port,
        count=10,
        at=at,
        tls=int("tls" in conf),
    )
    run.wait(r"kvtest: #9 ")
    time.sleep(0.5)
    run.quit()
    expect(run.answers() == [OK] * (at + 1) + [ABORT] * (9 - at), run.answers())


@case
def destroy_in_first_handler(run):
    check_destroy_in_handler(run, 0)


@case
def destroy_in_a_handler(run):
    check_destroy_in_handler(run, 4, tls=True)


@case
def destroy_in_last_handler(run):
    check_destroy_in_handler(run, 9)


@case
def destroy_in_handler_of_failure(run):
    def script(conn):
        conn.login()
        conn.command()

    run.start(port=Fake(run, script).port, count=10, at=3)
    run.wait(r"kvtest: #9 ")
    time.sleep(1.5)
    run.quit()
    expect(run.answers() == [ERROR] * 4 + [ABORT] * 6, run.answers())


@case
def reload_with_master(run):
    redis = Redis(run, run.password)
    run.start(port=redis.port, count=3, period=20)
    for turn in range(4):
        run.wait(r"kvtest: start", count=turn + 1)
        time.sleep(0.4)
        redis.command("SET", "t:claim", "mine")
        run.hup()
        run.wait(r"kvtest: start", count=turn + 2)
        time.sleep(0.4)
        expect(redis.command("GET", "t:claim") == "$-1", "a request was lost")
    run.quit()
    expect(set(run.answers()) <= {OK, ABORT}, "a request failed")
    expect(run.answers().count(OK) > 50, "too few answers")
    expect(not run.downs(), run.downs())


@case
def replace_worker_after_rejected_reload(run):
    redis = Redis(run, run.password)
    run.start(port=redis.port, period=50)
    run.wait(r"kvtest: #0 GET rc=0")
    worker = int(re.search(r"kvtest: start, pid (\d+)", run.log())[1])
    path = Path(run.dir) / "nginx.conf"
    with path.open("a") as out:
        out.write("kvtest_rejected_reload;\n")
    run.allowed = r'unknown directive "kvtest_rejected_reload"'
    run.hup()
    run.wait(run.allowed)
    os.kill(worker, signal.SIGTERM)
    run.wait(r"kvtest: #0 GET rc=0", count=2)
    run.quit()
    expect(run.log().count("kvtest: start") == 2, "wrong number of worker starts")
    expect(not run.downs(), run.downs())


class Spares:
    """Connections for nginx after a reload without a master process.

    There nginx itself does not set up the connections of the new
    configuration, so every new connection fails with this alert. Connections
    that are still open from before the reload are used again once they close.
    """

    ALERT = "64 worker_connections are not enough"

    def __init__(self, run, turns):
        run.allowed = self.ALERT
        self.socks = []
        for _ in range(4 * turns):
            sock = socket.socket(socket.AF_UNIX)
            run.cleanups.append(sock.close)
            sock.connect(f"{run.dir}/http.sock")
            self.socks.append(sock)

    def release(self):
        for _ in range(4):
            self.socks.pop().close()


@case
def single_process_observer_enabled(run):
    redis = Redis(run, run.password)
    run.start(port=redis.port, count=3, master=False)
    run.wait(r"kvtest: #2 GET rc=0")
    run.quit()
    expect(run.answers() == [OK] * 3 + [ABORT], run.answers())
    expect(run.log().count("kvtest: end") == 1, "missing enabled observer counters")


def check_single_process_observer_reload(run, *, enabled):
    redis = Redis(run, run.password)
    run.start(port=redis.port, count=3, master=False)
    run.wait(r"kvtest: #2 GET rc=0")
    path = Path(run.dir) / "nginx.conf"
    conf = path.read_text()
    if enabled:
        conf = conf.replace('"count=3"', '"count=1"')
        # Single-process nginx has no fresh connections after a reload.
        run.allowed = Spares.ALERT
    else:
        conf = re.sub(r"^    autocert_test_kv .*;\n", "", conf, flags=re.MULTILINE)
    path.write_text(conf)
    run.hup()
    # Teardown's final DEL proves the old observer drained during the reload.
    # The single-process loop cannot handle QUIT until module init returns.
    run.wait(r"kvtest: #3 DEL rc=-6")
    if enabled:
        run.wait(r"kvtest: #0 GET rc=", count=2)
    run.quit(observer_disabled=not enabled)
    expect(
        run.log().count("kvtest: start") == (2 if enabled else 1),
        "wrong number of observer starts",
    )
    if enabled:
        expect(run.log().count("kvtest: end") == 1, "wrong number of observer ends")
        expect(
            "accepted=1 calls=1 declined=1 refused=0 not-once=0." in run.log(),
            "re-enabled observer did not report only its own requests",
        )
    else:
        expect(
            run.answers() == [OK] * 3 + [ABORT], "disabled observer sent new requests"
        )


@case
def reload_single_process_observer_disabled(run):
    check_single_process_observer_reload(run, enabled=False)


@case
def reload_single_process_observer_reenabled(run):
    check_single_process_observer_reload(run, enabled=True)


@case
def reload_single_process(run):
    redis = Redis(run, run.password)
    run.start(port=redis.port, count=3, period=20, master=False)
    spares = Spares(run, 4)
    for turn in range(4):
        run.wait(r"rc=0", count=run.answers().count(OK) + 9)
        redis.command("SET", "t:claim", "mine")
        run.hup()
        run.wait(r"kvtest: start", count=turn + 2)
        run.wait(r"is down: cannot connect", count=turn + 1)
        run.wait(r"kvtest: #0 GET rc=", count=turn + 2)
        expect(redis.command("GET", "t:claim") == "$-1", "a request was lost")
        spares.release()
        run.wait(r"is back", count=turn + 1)
    run.wait(r"rc=0", count=run.answers().count(OK) + 9)
    run.quit()
    # Only the first requests after each reload fail.
    expect(run.answers().count(ERROR) == 4 * 3, run.answers())
    expect(len(run.downs()) == 4 and run.backs() == 4, run.downs())


@case
def reload_single_process_in_handshake(run):
    fake = Fake(run, Conn.hold)
    run.start(port=fake.port, count=3, tls=1, master=False)
    spares = Spares(run, 3)
    for turn in range(3):
        time.sleep(0.4)
        expect(len(fake.times) == turn + 1, "not in the handshake")
        run.hup()
        run.wait(r"kvtest: start", count=turn + 2)
        run.wait(r"is down: cannot connect", count=turn + 1)
        spares.release()
        time.sleep(1.2)  # it connects again by itself
    run.quit()
    expect(len(fake.times) == 4, "not in the handshake")
    # The fourth one is the request that the reload itself sends.
    expect(run.answers() == [ABORT] * 4 + [ERROR] * 9, run.answers())


@case
def reload_single_process_in_lookup(run):
    run.start(port=1, host=NAME, dns=Dns(run, [LIVE], 0.7), count=3, master=False)
    spares = Spares(run, 1)
    time.sleep(0.4)
    run.hup()
    run.wait(r"kvtest: start", count=2)
    spares.release()
    run.wait(r"is down: cannot connect")
    run.quit()
    expect(run.answers() == [ABORT] * 4 + [ERROR] * 3, run.answers())


def run_case(top, name, func):
    begin = time.monotonic()
    run = Run(top, name)
    why = None
    try:
        func(run)
    except Exception as err:  # noqa: BLE001 - must not hide other cases
        why = f"{type(err).__name__}: {err}"
    finally:
        run.close()
    spent = time.monotonic() - begin
    print(
        f"{'FAIL' if why else 'ok'} {name} ({spent:.1f} s)"
        + (f": {why}" if why else ""),
        flush=True,
    )
    if not why:
        shutil.rmtree(run.dir)
    return why is None


def main():
    top = os.path.abspath(sys.argv[1])
    names = sys.argv[2:]
    unknown = set(names) - {name for name, _ in CASES}
    if unknown:
        sys.exit(f"unknown case: {' '.join(sorted(unknown))}")
    todo = [(name, func) for name, func in CASES if not names or name in names]
    make_certs(top)
    # nginx never frees the connections of a worker: not a leak of ours.
    with open(f"{top}/lsan.supp", "w", encoding="utf-8") as out:
        out.write("leak:^ngx_event_process_init$\n")
    with concurrent.futures.ThreadPoolExecutor(JOBS) as pool:
        results = list(pool.map(lambda job: run_case(top, *job), todo))
    print(f"{results.count(True)} of {len(results)} cases passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
