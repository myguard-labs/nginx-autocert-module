#!/usr/bin/env python3
"""CA replies cut off by a bare close, the time limit of one CA request, the
reason logged for a failed one, and the nonce used after a lost one.

Needs a module built with -DNGX_AUTOCERT_READ_TOTAL=2000 and
-DNGX_AUTOCERT_REQUEST_TOTAL=4000. Each case starts its own server and its own
CA on loopback; nothing else is contacted.

Inputs (env): SERVER_BIN, and NGX_BUILD_DIR when it is not SERVER_BIN/../..
"""

import base64
import itertools
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path

TOTAL = 4.0
LONG_URL = 100_000
CUT_OFF = "may be cut off"
LIMIT = "exceeded its total time limit"
# Any of these means that something else than the total limit ended a request.
OTHER_TIMERS = ("timed out", "exceeded the total time budget")
CRASHES = ("exited on signal", "[alert]", "[emerg]")
# Stands for a CA token in a query or fragment; no log line may hold it. Every
# case also has it in the query of autocert_ca.
SECRET = "s3cr3t"
# No two replies carry the same nonce, so that a stale one shows.
NONCES = map("nonce{}".format, itertools.count())


class CA:
    """A loopback CA whose directory and nonce replies a case can replace."""

    def __init__(self, root, case):
        self.case = case
        self.seen = []
        # By position in seen: the nonce a newNonce reply gave and the one a
        # POST was signed with.
        self.issued = {}
        self.signed = {}
        self.started = None
        self.unread = None
        self.seeding = False
        self.stop = threading.Event()
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(root / "ca.pem", root / "ca.key")
        version = case.get("tls")
        if version:
            self.context.minimum_version = version
            self.context.maximum_version = version
        self.sock = socket.socket()
        self.fillers = []
        if case.get("stall") == "send":
            # Keep the peer's send buffer smaller than the long request.
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 88)
        self.sock.bind(("127.0.0.1", 0))
        port = self.sock.getsockname()[1]
        host = "ca.invalid" if case.get("stall") == "dns" else "127.0.0.1"
        self.base = f"https://{host}:{port}"
        self.dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.dns.bind(("127.0.0.1", 0))
        if case.get("stall") == "connect":
            self.sock.listen(0)
            for _ in range(4):
                filler = socket.socket()
                filler.setblocking(False)
                filler.connect_ex(("127.0.0.1", port))
                self.fillers.append(filler)
        else:
            self.sock.listen(16)
            threading.Thread(target=self.accept, daemon=True).start()

    def close(self):
        self.stop.set()
        # close() alone does not wake a thread blocked in accept().
        with suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        for sock in (self.sock, self.dns, *self.fillers):
            sock.close()

    def accept(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            self.started = self.started or time.monotonic()
            threading.Thread(target=self.serve, args=(raw,), daemon=True).start()

    def serve(self, raw):
        with suppress(OSError), raw:
            first = not self.seen
            if first and self.case.get("stall") == "tls":
                self.stop.wait()
                return
            if first:
                time.sleep(self.case.get("before_tls", 0))
            with self.context.wrap_socket(raw, server_side=True) as conn:
                if self.seen and self.case.get("stall") == "send":
                    if "next" not in self.case:
                        self.hold_request(conn)
                        return
                    # The peer now waits to send, with session tickets unread.
                    time.sleep(1)
                self.answer(conn)

    def answer(self, conn):
        # One byte per read takes about a second of CPU on the long request,
        # most of the module's read budget on a loaded host.
        data = bytearray()
        while (end := data.find(b"\r\n\r\n")) < 0:
            chunk = conn.recv(65536)
            if not chunk:
                return
            data += chunk
        head = data[:end].decode()
        path = head.split(" ")[1].split("?")[0]
        self.seen.append(path)
        length = 0
        for line in head.split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":")[1])
        sent = data[end + 4 :]
        while len(sent) < length:
            chunk = conn.recv(length - len(sent))
            if not chunk:
                return
            sent += chunk
        if head.startswith("POST "):
            protected = json.loads(sent)["protected"] + "=="
            header = json.loads(base64.urlsafe_b64decode(protected))
            self.signed[len(self.seen) - 1] = header["nonce"]

        body = json.dumps(
            {
                name: f"{self.base}/{name[3:].lower()}"
                for name in ("newNonce", "newAccount", "newOrder")
            }
        ).encode()
        if "nonce_url" in self.case:
            url = self.case["nonce_url"].format(base=self.base)
            urls = json.loads(body) | {"newNonce": url}
            body = json.dumps(urls).encode()
        if path == "/directory":
            self.case["reply"](self, conn, body)
        elif path.startswith("/nonce"):
            self.case.get("nonce", nonce_ok)(self, conn, body)
        elif path == "/account":
            self.case.get("account", account_ok)(self, conn, body)
        elif path == "/order":
            self.case.get("order", refused)(self, conn, body)
        elif path == "/authz":
            self.case.get("authz", refused)(self, conn, body)
        else:
            refused(self, conn, body)

    def hold_request(self, conn):
        """Read nothing until the case ends, then count what was sent."""
        self.seen.append("held")
        self.stop.wait()
        got = 0
        with suppress(OSError):
            conn.settimeout(5)
            while chunk := conn.recv(65536):
                got += len(chunk)
        self.unread = got


def framed(body, status="200 OK", location=None, nonce=None):
    head = f"HTTP/1.1 {status}\r\nReplay-Nonce: {nonce or next(NONCES)}\r\n"
    if location:
        head += f"Location: {location}\r\n"
    return f"{head}Content-Length: {len(body)}\r\n\r\n".encode() + body


OPEN = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"


def nonce_ok(ca, conn, _body):
    nonce = ca.issued[len(ca.seen) - 1] = next(NONCES)
    conn.sendall(framed(b"", nonce=nonce))


def bare_204():
    head = f"HTTP/1.1 204 No Content\r\nReplay-Nonce: {next(NONCES)}\r\n\r\n"
    return head.encode()


def nonce_204_held(ca, conn, _body):
    conn.sendall(bare_204())
    ca.stop.wait()


def nonce_204_raw(_ca, conn, _body):
    conn.sendall(bare_204())


# SSLSocket.close() sends no close_notify, so returning is the bare close.
def ok(_ca, conn, body):
    conn.sendall(framed(body))


def no_length_raw(_ca, conn, body):
    conn.sendall(OPEN + b"\r\n" + body)


def no_length_clean(_ca, conn, body):
    conn.sendall(OPEN + b"\r\n" + body)
    conn.unwrap()


def chunked_raw(_ca, conn, body):
    conn.sendall(
        OPEN
        + b"Transfer-Encoding: chunked \r\n\r\n"
        + b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    )


def short_length_clean(_ca, conn, body):
    conn.sendall(OPEN + b"Content-Length: %d\r\n\r\n" % (len(body) + 1) + body)
    conn.unwrap()


def interim(_ca, conn, body):
    conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: <x>\r\n\r\n")
    time.sleep(0.2)
    conn.sendall(framed(body))


def unavailable(_ca, conn, _body):
    conn.sendall(framed(b"{}", "503 Service Unavailable"))


def nonce_missing(_ca, conn, _body):
    conn.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")


def bad_chunk(_ca, conn, _body):
    conn.sendall(OPEN + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n")


def account_ok(ca, conn, _body):
    conn.sendall(framed(b'{"status":"valid"}', "201 Created", f"{ca.base}/account/1"))


def refused(_ca, conn, _body):
    conn.sendall(framed(b'{"type":"x"}', "400 Bad Request"))


def order_pending(ca, conn, _body):
    order = {"status": "pending", "authorizations": [f"{ca.base}/authz"]}
    order["finalize"] = f"{ca.base}/finalize"
    body = json.dumps(order).encode()
    conn.sendall(framed(body, "201 Created", f"{ca.base}/order/1"))


def authz_with(kind):
    def reply(ca, conn, _body):
        challenge = {"type": kind, "url": f"{ca.base}/chall", "token": "dG9rZW4"}
        authz = {
            "status": "pending",
            "identifier": {"type": "dns", "value": "limits0.example.invalid"},
            "challenges": [challenge],
        }
        conn.sendall(framed(json.dumps(authz).encode()))

    return reply


BAD_NONCE = b'{"type":"urn:ietf:params:acme:error:badNonce"}'


def bad_nonce_bare(conn):
    head = b"HTTP/1.1 400 Bad Request\r\nContent-Length: %d\r\n\r\n"
    conn.sendall(head % len(BAD_NONCE) + BAD_NONCE)


def order_bad_nonce_once(ca, conn, body):
    if ca.seen.count("/order") == 1:
        bad_nonce_bare(conn)
    else:
        refused(ca, conn, body)


def nonce_fails_second(ca, conn, body):
    if ca.seen.count("/nonce") == 2:
        unavailable(ca, conn, body)
    else:
        nonce_ok(ca, conn, body)


def probe_bad_nonce_once(ca, conn, body):
    if ca.seeding:
        account_ok(ca, conn, body)
    elif ca.seen.count("/account") == 1:
        bad_nonce_bare(conn)
    else:
        conn.sendall(framed(b'{"status":"valid"}', "200 OK", f"{ca.base}/account/1"))


def long_nonce_url(_ca, conn, body):
    directory = json.loads(body)
    directory["newNonce"] += "/" + "a" * LONG_URL
    conn.sendall(framed(json.dumps(directory).encode()))


def silent(ca, _conn, _body):
    ca.stop.wait()


def slow(_ca, conn, body):
    time.sleep(1)
    conn.sendall(framed(body))


V12 = ssl.TLSVersion.TLSv1_2
V13 = ssl.TLSVersion.TLSv1_3

# "next": the request that proves the reply was accepted.
# "log": the error that must end the request, with no request after it.
# "requests": what the CA must receive first, in this order.
CASES = {
    "no length, bare close, TLS 1.2": dict(reply=no_length_raw, tls=V12, log=CUT_OFF),
    "no length, bare close, TLS 1.3": dict(reply=no_length_raw, tls=V13, log=CUT_OFF),
    "no length, clean close, TLS 1.2": dict(
        reply=no_length_clean, tls=V12, next="/nonce"
    ),
    "no length, clean close, TLS 1.3": dict(
        reply=no_length_clean, tls=V13, next="/nonce"
    ),
    "length, bare close": dict(reply=ok, next="/nonce"),
    "chunked, bare close": dict(reply=chunked_raw, next="/nonce"),
    "short body, clean close": dict(
        reply=short_length_clean, log="closed before full body"
    ),
    "204 nonce, connection held": dict(
        reply=ok, nonce=nonce_204_held, next="/account", within=2
    ),
    "204 nonce, bare close": dict(reply=ok, nonce=nonce_204_raw, next="/account"),
    "103 before the reply": dict(reply=interim, next="/nonce"),
    "reason: directory 503": dict(
        reply=unavailable,
        log='GET "/directory" from "127.0.0.1" returned HTTP status 503',
    ),
    "reason: nonce 503": dict(
        reply=ok,
        nonce=unavailable,
        nonce_url=f"{{base}}/nonce?token={SECRET}",
        log='GET "/nonce" from "127.0.0.1" returned HTTP status 503',
    ),
    "reason: URL off the CA origin": dict(
        reply=ok,
        nonce_url=f"https://other.invalid/nonce?token={SECRET}",
        log='ACME URL "https://other.invalid/nonce" leaves',
    ),
    "reason: invalid URL": dict(
        reply=ok,
        nonce_url=f"https://127.0.0.1:x/nonce#{SECRET}",
        log='invalid CA URL "https://127.0.0.1:x/nonce"',
    ),
    "reason: unusable directory URL": dict(
        ca_url="https://127.0.0.1:x/directory",
        log="cannot pin ACME origin for https://127.0.0.1:x/directory;",
    ),
    "reason: no usable challenge": dict(
        reply=ok,
        order=order_pending,
        authz=authz_with("dns-01"),
        log='/directory" offers no usable http-01 challenge',
    ),
    "config: conflicting contacts": dict(
        contacts=("a@example.invalid", "b@example.invalid"),
        log='/directory" is configured with conflicting account contacts',
    ),
    "config: unknown CA": dict(
        ca_url="no-such-ca",
        log='unknown CA "no-such-ca" in "autocert_ca"',
    ),
    "reason: nonce without Replay-Nonce": dict(
        reply=ok, nonce=nonce_missing, log="no Replay-Nonce from newNonce"
    ),
    "reason: malformed chunk": dict(
        reply=bad_chunk, log='cannot decode the chunked body from "127.0.0.1"'
    ),
    "nonce: next POST after a failed refresh": dict(
        reply=ok,
        nonce=nonce_fails_second,
        order=order_bad_nonce_once,
        names=2,
        # Each order reads the directory first; the first newNonce after the
        # badNonce fails, so the second order's POST has to fetch one.
        requests=["/directory", "/nonce", "/account"]
        + ["/directory", "/order", "/nonce"]
        + ["/directory", "/nonce", "/order"],
    ),
    "nonce: key recovery after a bare badNonce": dict(
        reply=ok,
        account=probe_bad_nonce_once,
        pending=True,
        requests=["/directory", "/nonce", "/account", "/nonce", "/account"],
    ),
    "limit: DNS": dict(stall="dns", log=LIMIT),
    "limit: connect": dict(stall="connect", log=LIMIT),
    "limit: TLS handshake": dict(stall="tls", log=LIMIT),
    "limit: send": dict(reply=long_nonce_url, stall="send", log=LIMIT),
    "slow start of a long request": dict(
        reply=long_nonce_url, stall="send", tls=V13, next="/account"
    ),
    # The read phase alone would end 2 s after the handshake, at 5 s.
    "limit: handshake and read": dict(reply=silent, before_tls=3, log=LIMIT),
    # Slow in two phases but complete; the timers of its requests must be gone.
    "slow but complete": dict(
        reply=slow, before_tls=1, next="/order", linger=TOTAL + 1
    ),
    "quit while stalled": dict(stall="tls", quit=True),
}


def config(root, module, ca, case):
    names = range(case.get("names", 1))
    server_names = " ".join(f"limits{n}.example.invalid" for n in names)
    ca_url = f"{case.get('ca_url', ca.base + '/directory')}?token={SECRET}"
    others = "".join(
        f'server {{ listen "unix:{root}/{n}.sock"; autocert_contact {contact}; '
        f"server_name other{n}.example.invalid; }}\n"
        for n, contact in enumerate(case.get("contacts", ()))
    )
    (root / "store").mkdir(mode=0o700)
    (root / "logs").mkdir()
    (root / "nginx.conf").write_text(f"""load_module "{module}";
daemon off;
worker_processes 1;
{"user root;" if os.geteuid() == 0 else ""}
pid nginx.pid;
error_log stderr info;
events {{}}
http {{
    access_log off;
    autocert on;
    autocert_challenge http-01;
    autocert_contact admin@example.invalid;
    autocert_ca {ca_url};
    autocert_ca_trusted_certificate "{root / "ca.pem"}";
    autocert_store_path "{root / "store"}";
    autocert_resolver 127.0.0.1:{ca.dns.getsockname()[1]};
    autocert_resolver_timeout 30s;
    server {{ listen "unix:{root}/http.sock"; server_name {server_names}; }}
    {others}
}}
""")


def make_cert(root):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt"]
        + ["ec_paramgen_curve:prime256v1", "-nodes", "-days", "1"]
        + ["-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"]
        + ["-keyout", root / "ca.key", "-out", root / "ca.pem"],
        check=True,
        capture_output=True,
    )


def wait_for(predicate, timeout, server, what):
    deadline = time.monotonic() + timeout
    while not predicate():
        if server.poll() is not None:
            raise AssertionError(f"server exited with status {server.returncode}")
        if time.monotonic() >= deadline:
            raise AssertionError(f"no {what} within {timeout} s")
        time.sleep(0.02)


def start(root, stream):
    return subprocess.Popen(
        [os.environ["SERVER_BIN"], "-p", root, "-c", root / "nginx.conf"],
        stdout=stream,
        stderr=stream,
        start_new_session=True,
    )


def seed_pending_key(root, ca):
    """Register once, then leave a second account key as if a change stopped."""
    ca.seeding = True
    with (root / "seed.log").open("wb") as stream:
        server = start(root, stream)
    try:
        wait_for(lambda: "/order" in ca.seen, 15, server, "seed order")
        server.send_signal(signal.SIGQUIT)
        server.wait(timeout=10)
    finally:
        with suppress(ProcessLookupError):
            os.killpg(server.pid, signal.SIGKILL)
        server.wait()
    (key,) = (root / "store" / "accounts").glob("*/account.key")
    pending = key.with_name("account.key.next")
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt"]
        + ["ec_paramgen_curve:P-384", "-out", pending],
        check=True,
        capture_output=True,
    )
    pending.chmod(0o600)
    ca.seeding = False
    ca.seen.clear()
    ca.issued.clear()
    ca.signed.clear()
    return pending


def check_config(case, root):
    """nginx -t must refuse the configuration and name the CA without query."""
    run = subprocess.run(
        [os.environ["SERVER_BIN"], "-t", "-p", root, "-c", root / "nginx.conf"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if run.returncode != 1 or case["log"] not in run.stderr:
        raise AssertionError(f"status {run.returncode}: {run.stderr}")
    if SECRET in run.stderr:
        raise AssertionError("a query or fragment reached the log")


def check(case, ca, server, log):
    started = time.monotonic()
    if "requests" in case:
        wanted = case["requests"]
        # The POSTs that follow a newNonce reply must be signed with its nonce.
        posts = [
            i
            for i in range(1, len(wanted))
            if wanted[i - 1] == "/nonce" and wanted[i] != "/directory"
        ]
        wait_for(
            lambda: len(ca.seen) >= len(wanted) and all(i in ca.signed for i in posts),
            20,
            server,
            "requests",
        )
        if ca.seen[: len(wanted)] != wanted:
            raise AssertionError(f"requests differ from {wanted}")
        for i in posts:
            if ca.signed[i] != ca.issued.get(i - 1):
                raise AssertionError(
                    f"request {i} {wanted[i]} signed with {ca.signed[i]}, "
                    f"newNonce gave {ca.issued.get(i - 1)}"
                )
        return
    if case.get("quit"):
        wait_for(lambda: ca.started, 15, server, "connection")
        return
    if "next" in case:
        wait_for(lambda: "/directory" in ca.seen, 15, server, "directory request")
        wait_for(
            lambda: case["next"] in ca.seen,
            case.get("within", 10),
            server,
            f"{case['next']} request",
        )
        time.sleep(case.get("linger", 0))
        for text in (CUT_OFF, LIMIT):
            if text in log.read_text():
                raise AssertionError(f"unexpected error: {text}")
        return

    wait_for(lambda: case["log"] in log.read_text(), 15, server, f'"{case["log"]}"')
    elapsed = time.monotonic() - (ca.started or started)
    if case["log"] == LIMIT:
        if not TOTAL - 1 <= elapsed <= TOTAL + 4:
            raise AssertionError(f"limit reached after {elapsed:.1f} s")
        for text in OTHER_TIMERS:
            if text in log.read_text():
                raise AssertionError(f"another timer ended the request: {text}")
    elif not {"nonce", "order"} & case.keys() and "/nonce" in ca.seen:
        raise AssertionError("the reply was used")


def run_case(name, module):
    case = CASES[name]
    with tempfile.TemporaryDirectory(prefix="ac-limits-") as temporary:
        root = Path(temporary)
        make_cert(root)
        ca = CA(root, case)
        log = root / "error.log"
        try:
            config(root, module, ca, case)
            if name.startswith("config:"):
                check_config(case, root)
                return None
            pending = seed_pending_key(root, ca) if case.get("pending") else None
            with log.open("wb") as stream:
                server = start(root, stream)
            try:
                check(case, ca, server, log)
                # A graceful quit must end, and end cleanly, in every state.
                server.send_signal(signal.SIGQUIT)
                if server.wait(timeout=10) != 0:
                    raise AssertionError(f"exit status {server.returncode}")
            finally:
                with suppress(ProcessLookupError):
                    os.killpg(server.pid, signal.SIGKILL)
                server.wait()
            if pending and pending.exists():
                raise AssertionError("the key recovery did not finish")
            for text in CRASHES:
                if text in log.read_text():
                    raise AssertionError(f"server log has {text}")
            if SECRET in log.read_text():
                raise AssertionError("a query or fragment reached the log")
            if case.get("stall") == "send" and "log" in case:
                ca.stop.set()
                deadline = time.monotonic() + 10
                while ca.unread is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                if ca.unread is None or ca.unread >= LONG_URL:
                    raise AssertionError(f"not a send stall: {ca.unread} bytes sent")
        except (AssertionError, subprocess.TimeoutExpired) as error:
            tail = "\n".join(log.read_text().splitlines()[-25:]) if log.exists() else ""
            return f"{error}\n  requests: {ca.seen}\n{tail}"
        finally:
            ca.close()
    return None


def main():
    binary = Path(os.environ["SERVER_BIN"]).resolve()
    os.environ["SERVER_BIN"] = str(binary)
    build = Path(os.environ.get("NGX_BUILD_DIR", binary.parent.parent)).resolve()
    module = build / "objs/ngx_http_autocert_module.so"
    names = [name for name in CASES if all(arg in name for arg in sys.argv[1:])]
    if not names:
        sys.exit("no such case")
    failed = 0
    with ThreadPoolExecutor(4) as pool:
        errors = pool.map(lambda n: run_case(n, module), names)
        for name, error in zip(names, errors, strict=True):
            print(f"{'FAIL' if error else 'ok'}: {name}{': ' + error if error else ''}")
            failed += error is not None
    print(f"{len(names) - failed} of {len(names)} cases passed")
    sys.exit(failed != 0)


if __name__ == "__main__":
    main()
