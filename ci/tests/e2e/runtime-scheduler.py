#!/usr/bin/env python3
"""Exercise the real idle scheduler with a loopback CA and shared-zone peer."""

import base64
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIRST = "first.example.invalid"
SECOND = "second.example.invalid"
RETRY = "retry.example.invalid"
PARKED = "parked.example.invalid"
HOLD = 12  # Retry-After after finalize; over the 10s an order waits in its slot
LONG_HOLD = 30  # outlasts the HOLD + BOUND another name gets to start
SWEEP_DONE = "scheduler sweep completed; next in "
SWEEP = SWEEP_DONE + "43200000 ms"
BOUND = 8  # 5s timer, plus scheduling and loopback request headroom.
DUE_INTERVAL = 10  # half of the 20s autocert_renew_before in due_sweep


def say(text):
    # One write per line: the checks run in parallel threads.
    sys.stdout.write(text + "\n")


def wait_for(predicate, label, timeout=BOUND):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise AssertionError(f"{label} (within {timeout}s)")


def request(sock_path, message):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(1)
        sock.connect(str(sock_path))
        sock.sendall(message)
        with sock.makefile("rb") as response:
            return response.readline().split()[1]


def enqueue(sock_path, host):
    return request(sock_path, f"POST /enqueue?host={host} HTTP/1.0\r\n\r\n".encode())


def listening(sock_path):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(0.2)
        try:
            sock.connect(str(sock_path))
        except OSError:
            return False
        return True


def decoded(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def issue(root):
    """Sign the CSR of the parked order with the fixture CA."""
    (root / "san.ext").write_text(f"subjectAltName=DNS:{PARKED}\n")
    return subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-inform",
            "DER",
            "-in",
            root / "parked.csr",
            "-CA",
            root / "ca.pem",
            "-CAkey",
            root / "ca.key",
            "-set_serial",
            "2",
            "-days",
            "2",
            "-extfile",
            root / "san.ext",
        ],
        check=True,
        capture_output=True,
    ).stdout


def date_in(secs):
    """An HTTP-date `secs` from the moment of the reply."""
    return lambda: formatdate(time.time() + secs, usegmt=True)


def public_key(*command):
    return subprocess.run(["openssl", *command], check=True, capture_output=True).stdout


@contextmanager
def mock_ca(root, script=None):
    """A loopback CA. `script` maps a path to its (HTTP status, ACME status,
    Retry-After) answers, used in order; arrivals are then (path, time), or
    (host, time) for a newOrder of SECOND."""
    cert, key = root / "ca.pem", root / "ca.key"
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
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            key,
            "-out",
            cert,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    release_first = threading.Event()
    primary_ready = threading.Event()
    orders = Counter()
    lock = threading.Lock()
    retry_at = []
    retry_arrivals = []

    def save_csr(body):
        payload = json.loads(decoded(json.loads(body)["payload"]))
        (root / "parked.csr").write_bytes(decoded(payload["csr"]))
        orders["finalize"] += 1  # Counter keys beside the host names.

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def reply(self, status, payload=None, **headers):
            if isinstance(payload, bytes):
                body = payload
            else:
                body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            self.send_header("Replay-Nonce", "local-nonce")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path in ("/dir", "/primary/dir", "/secondary/dir"):
                issuer = base + self.path.removesuffix("/dir")
                self.reply(
                    200,
                    {
                        "newNonce": issuer + "/nonce",
                        "newAccount": issuer + "/account",
                        "newOrder": issuer + "/order",
                    },
                )
            else:
                self.reply(204)

        do_HEAD = do_GET

        def scripted(self, arrived, body):
            with lock:
                retry_arrivals.append((self.path, arrived))
                left = script[self.path]
                # One request too many fails the order and the arrival count.
                status, state, wait = left.pop(0) if left else (400, "invalid", None)
            payload = {"status": state}
            if self.path == "/authz" and state == "pending":
                payload["challenges"] = [
                    {"type": "http-01", "url": base + "/challenge", "token": "t0"}
                ]
            elif self.path == "/finalize":
                save_csr(body)
            elif self.path == "/order/parked" and state == "valid":
                payload["certificate"] = base + "/cert"
            headers = {}
            if wait is not None:
                headers["Retry-After"] = wait() if callable(wait) else wait
            self.reply(status, payload, **headers)

        def do_POST(self):
            arrived = time.time()
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path in ("/account", "/primary/account", "/secondary/account"):
                if self.path == "/primary/account" and not primary_ready.is_set():
                    self.reply(400, {"type": "urn:ietf:params:acme:error:malformed"})
                else:
                    self.reply(
                        201, {"status": "valid"}, Location=base + self.path + "/1"
                    )
                return
            if script is not None and self.path in script:
                self.scripted(arrived, body)
                return
            if self.path == "/authz":
                self.reply(200, {"status": "valid"})
                return
            if self.path == "/finalize":
                save_csr(body)
                self.reply(200, {"status": "processing"})
                return
            if self.path == "/order/parked":
                retry_arrivals.append(arrived)
                if len(retry_arrivals) == 1:
                    limited = {"type": "urn:ietf:params:acme:error:rateLimited"}
                    self.reply(429, limited, **{"Retry-After": str(HOLD)})
                else:
                    valid = {"status": "valid", "certificate": base + "/cert"}
                    self.reply(200, valid)
                return
            if self.path == "/cert":
                orders["cert"] += 1
                self.reply(200, issue(root))
                return
            assert self.path in ("/order", "/primary/order", "/secondary/order")
            order = json.loads(decoded(json.loads(body)["payload"]))
            host = order["identifiers"][0]["value"]
            with lock:
                if host == RETRY:
                    retry_arrivals.append(arrived)
                elif script is not None and host == SECOND:
                    retry_arrivals.append((host, arrived))
                orders[host] += 1
                if host == RETRY and orders[host] == 1:
                    retry_at.append(int(time.time()) + 8)
                    self.reply(
                        429, **{"Retry-After": formatdate(retry_at[0], usegmt=True)}
                    )
                    return
            if host == PARKED:
                self.reply(
                    201,
                    {
                        "status": "pending",
                        "authorizations": [base + "/authz"],
                        "finalize": base + "/finalize",
                    },
                    Location=base + "/order/parked",
                )
                return
            if host == FIRST and not release_first.wait(25):
                return
            self.reply(400, {"type": "urn:ietf:params:acme:error:rejectedIdentifier"})

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        base = f"https://127.0.0.1:{server.server_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield base, release_first, orders, retry_at, retry_arrivals, primary_ready
        finally:
            release_first.set()
            server.shutdown()
            thread.join()


@contextmanager
def instance(
    root, consumer, base, *, disabled=False, two_issuers=False, renew_before=None
):
    binary = Path(os.environ["SERVER_BIN"]).resolve()
    module = (
        Path(os.environ["NGX_BUILD_DIR"]).resolve() / "objs/ngx_http_autocert_module.so"
    )
    sock, config, log = root / "http.sock", root / "nginx.conf", root / "error.log"
    (root / "logs").mkdir()
    (root / "store").mkdir(mode=0o700)
    directory = f"{base}/primary/dir" if two_issuers else f"{base}/dir"
    names = "primary.example.invalid" if two_issuers else "~^.+$"
    secondary = (
        f'server {{ listen "unix:{sock}"; server_name secondary.example.invalid; '
        f"autocert_ca {base}/secondary/dir; "
        f'autocert_ca_trusted_certificate "{root / "ca.pem"}"; return 204; }}'
        if two_issuers
        else ""
    )
    renewal = f"autocert_renew_before {renew_before}s;" if renew_before else ""
    config.write_text(f"""
load_module "{module}";
load_module "{consumer}";
daemon off;
master_process off;
error_log stderr debug;
pid nginx.pid;
events {{}}
http {{
    access_log off;
    autocert on;
    autocert_contact admin@example.invalid;
    {renewal}
    autocert_ca {directory};
    autocert_ca_trusted_certificate "{root / "ca.pem"}";
    autocert_store_path "{root / "store"}";
    server {{
        listen "unix:{sock}";
        server_name {names};
        autocert {"off" if disabled else "on"};
        location /enqueue {{ runtime_scheduler_test_enqueue; }}
        location = /completion-barrier {{ return 204; }}
    }}
    {secondary}
}}
""")
    with (
        log.open("wb") as stream,
        subprocess.Popen([binary, "-p", root, "-c", config], stderr=stream) as proc,
    ):
        try:
            wait_for(lambda: listening(sock), "local nginx listener did not start")
            yield sock, log.read_text
        except Exception:
            say(
                "\n".join(
                    line
                    for line in log.read_text().splitlines()
                    if "autocert:" in line or "[emerg]" in line
                )[-3200:]
            )
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def launches(log, host):
    return log().count(f'starting ACME order for "{host}" (runtime)')


def post_idle(sock, log, release, orders, _retry_at, _retry_arrivals, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    start = time.monotonic()
    assert enqueue(sock, FIRST) == b"204"
    wait_for(lambda: orders[FIRST] == 1, "post-idle enqueue did not reach newOrder")
    say(f"PASS post-idle enqueue reached local CA in {time.monotonic() - start:.2f}s")
    assert enqueue(sock, SECOND) == b"204"
    time.sleep(5.25)  # Cover a full runtime tick while FIRST owns the slot.
    assert launches(log, FIRST) == 1 and launches(log, SECOND) == 0, "orders overlapped"
    release.set()
    wait_for(lambda: orders[SECOND] == 1, "second order did not get the released slot")
    wait_for(
        lambda: f'ACME order failed for "{SECOND}"' in log(),
        "second order did not reach its completion callback",
    )
    # The failure line is written inside the callback. A new request on this
    # single-process server cannot return until that callback has returned.
    assert request(sock, b"GET /completion-barrier HTTP/1.0\r\n\r\n") == b"204"
    snapshot = log()
    assert snapshot.count("scheduler sweep starting") == 1, (
        "runtime poll restarted renewal"
    )
    assert snapshot.count(SWEEP_DONE) == 1, "runtime completion rearmed renewal"
    assert "runtime scheduler armed in 5000 ms" in snapshot, (
        "wrong runtime poll interval"
    )
    say("PASS serial slot and independent 12h renewal timer")


def retry(sock, log, _release, _orders, retry_at, retry_arrivals, _primary_ready):
    # Seed before the original sweep so this control reaches a real 429 on
    # both the baseline and the repaired module, independent of post-idle enqueue.
    assert enqueue(sock, RETRY) == b"204"
    wait_for(
        lambda: retry_at and SWEEP in log(),
        "retry fixture did not reach idle after 429",
    )
    eligible = retry_at[0]
    while time.time() < eligible:
        assert launches(log, RETRY) == 1, "runtime retry ignored future Retry-After"
        time.sleep(0.05)
    wait_for(
        lambda: len(retry_arrivals) == 2, "elapsed runtime retry did not reach newOrder"
    )
    delay = retry_arrivals[1] - eligible
    assert delay >= 0, "mock CA received a runtime retry before Retry-After"
    say("PASS no retry before the CA-supplied eligibility deadline")
    say(f"PASS elapsed retry reached local CA {delay:.2f}s after eligibility")


def due_sweep(sock, log, release, orders, *_unused):
    def sweeps():
        return log().count("scheduler sweep starting")

    armed = f"{SWEEP_DONE}{DUE_INTERVAL * 1000} ms"
    wait_for(lambda: armed in log(), "initial sweep did not arm the short timer")
    due = time.monotonic() + DUE_INTERVAL  # the timer expires no later than this
    assert enqueue(sock, FIRST) == b"204"
    wait_for(lambda: orders[FIRST] == 1, "held order did not reach newOrder")
    assert sweeps() == 1 and time.monotonic() < due - 1, (
        "order was not held before the renewal timer fell due"
    )
    assert enqueue(sock, SECOND) == b"204"
    # Observe past the expiry, which also covers another runtime poll.
    time.sleep(max(0, due + 1 - time.monotonic()))
    assert sweeps() == 1, "a sweep started while the order was held"
    assert launches(log, FIRST) == 1 and launches(log, SECOND) == 0, "orders overlapped"
    released = time.monotonic()
    release.set()
    # Far below DUE_INTERVAL: a rearmed regular timer cannot satisfy this.
    wait_for(lambda: sweeps() == 2, "due sweep did not start on release", timeout=2)
    delay = time.monotonic() - released
    wait_for(lambda: orders[SECOND] == 1, "queued order did not run after release")
    wait_for(lambda: log().count(armed) == 2, "due sweep did not rearm the timer")
    say(f"PASS sweep due during a runtime order started {delay:.2f}s after release")


def disabled(sock, log, _release, orders, _retry_at, _retry_arrivals, _primary_ready):
    assert enqueue(sock, FIRST) == b"409", "inactive registry accepted an enqueue"
    time.sleep(5.25)
    assert not orders and "scheduler armed" not in log(), (
        "disabled runtime started a timer/order"
    )
    say("PASS disabled runtime rejected enqueue and did not arm scheduling")


def late_issuer(sock, log, release, orders, _retry_at, _retry_arrivals, primary_ready):
    renewal_armed = "renewal scheduler armed in "
    runtime_armed = "runtime scheduler armed in "
    wait_for(lambda: renewal_armed in log(), "secondary CA did not start renewal")
    assert runtime_armed not in log(), "runtime polling started without primary CA"
    primary_ready.set()
    wait_for(
        lambda: runtime_armed in log(),
        "runtime polling did not arm after primary CA recovery",
        timeout=40,
    )
    assert log().count(renewal_armed) == 1, "primary recovery restarted renewal"
    assert log().count(runtime_armed) == 1, "runtime polling armed more than once"
    release.set()
    assert enqueue(sock, FIRST) == b"204"
    wait_for(lambda: orders[FIRST] == 1, "recovered primary did not serve runtime")
    say("PASS primary recovery armed runtime polling without restarting renewal")


def parked(sock, log, _release, orders, _retry_at, polls, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    assert enqueue(sock, PARKED) == b"204"
    waiting = f'order for "{PARKED}" is waiting for the CA until '
    wait_for(lambda: waiting in log(), "a wait after finalize did not park the order")
    held = polls[0]
    assert enqueue(sock, SECOND) == b"204"
    wait_for(lambda: orders[SECOND] == 1, "another name did not get the slot")
    assert time.time() < held + HOLD - 1, "the other name ran only after the wait"
    assert orders[PARKED] == orders["finalize"] == 1, f"order repeated: {orders}"
    wait_for(
        lambda: f'certificate provisioned for "{PARKED}"' in log(),
        "the waiting order did not finish",
        timeout=HOLD + BOUND,
    )
    seen = (orders[PARKED], orders["finalize"], orders["cert"])
    assert seen == (1, 1, 1), f"newOrder, finalize, download: {seen}"
    # The deadline is in whole seconds: up to one is lost.
    assert polls[1] - held >= HOLD - 1, "polled before Retry-After elapsed"
    stored_certificate(sock, log, continued=1)
    say(f"PASS runtime order finished after a {HOLD}s wait; one newOrder, one finalize")


def stored_certificate(sock, log, continued):
    snapshot = log()
    assert launches(log, PARKED) == 1
    seen = snapshot.count(f'continuing ACME order for "{PARKED}" (runtime)')
    assert seen == continued, f"order continued {seen} times, not {continued}"
    assert f'ACME order failed for "{PARKED}"' not in snapshot
    stored = sock.parent / "store" / PARKED
    assert public_key(
        "x509", "-in", stored / "fullchain.pem", "-noout", "-pubkey"
    ) == public_key("pkey", "-in", stored / "privkey.pem", "-pubout"), (
        "stored certificate does not match the stored key"
    )


def finish_scripted(log, orders, arrivals, expected, timeout=BOUND):
    """Wait for the certificate; return the arrival times per path."""
    try:
        wait_for(
            lambda: f'certificate provisioned for "{PARKED}"' in log(),
            "the order did not finish",
            timeout=timeout,
        )
    except AssertionError as error:
        counts = Counter(path for path, _ in arrivals)
        raise AssertionError(f"{error}: {counts}") from None
    times = {path: [t for p, t in arrivals if p == path] for path in expected}
    seen = {path: len(times[path]) for path in expected}
    assert seen == expected, f"requests per path: {seen}"
    assert (orders[PARKED], orders["finalize"], orders["cert"]) == (1, 1, 1), (
        f"order repeated: {orders}"
    )
    return times


def short_waits(sock, log, _release, orders, _retry_at, arrivals, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    assert enqueue(sock, PARKED) == b"204"
    expected = {"/challenge": 1, "/authz": 3, "/finalize": 1, "/order/parked": 3}
    times = finish_scripted(log, orders, arrivals, expected, 15 + BOUND)
    authz, polls = times["/authz"], times["/order/parked"]
    # A date in whole seconds loses up to one of the 3; without a wait it is 1s.
    for label, start, end in (
        ("challenge, seconds", times["/challenge"][0], authz[1]),
        ("authorization, date", authz[1], authz[2]),
        ("finalize, seconds", times["/finalize"][0], polls[0]),
        ("order, date", polls[0], polls[1]),
        ("order 503", polls[1], polls[2]),
    ):
        assert end - start >= 1.8, f"{label}: polled after {end - start:.2f}s"
    stored_certificate(sock, log, continued=0)
    say("PASS short waits on successful answers and a 503 set the poll timer")


def long_waits(sock, log, _release, orders, _retry_at, arrivals, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    assert enqueue(sock, PARKED) == b"204"
    waiting = f'order for "{PARKED}" is waiting for the CA until '
    wait_for(lambda: waiting in log(), "a long processing wait did not park the order")
    held = next(t for path, t in arrivals if path == "/finalize")
    assert enqueue(sock, SECOND) == b"204"
    wait_for(
        lambda: orders[SECOND] == 1,
        "another name did not get the slot",
        timeout=HOLD + BOUND,
    )
    other = next(t for path, t in arrivals if path == SECOND)
    expected = {"/finalize": 1, "/order/parked": 2}
    times = finish_scripted(log, orders, arrivals, expected, 2 * (LONG_HOLD + BOUND))
    first, second = times["/order/parked"]
    assert first - held >= LONG_HOLD - 1, "polled before the wait in seconds elapsed"
    assert other < first, "the other name ran only after the wait"
    # The date and the deadline are both in whole seconds.
    assert second - first >= HOLD - 2, "polled before the date"
    stored_certificate(sock, log, continued=2)
    say("PASS long processing waits parked the order twice and freed the slot")


def authz_wait(sock, log, _release, orders, _retry_at, arrivals, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    assert enqueue(sock, PARKED) == b"204"
    expected = {"/challenge": 1, "/authz": 3, "/finalize": 1, "/order/parked": 1}
    times = finish_scripted(log, orders, arrivals, expected, 10 + 2 * BOUND)
    gap = times["/authz"][2] - times["/authz"][1]
    assert 9 <= gap < 10 + BOUND, f"authorization polled after {gap:.2f}s, not 10s"
    stored_certificate(sock, log, continued=0)
    say("PASS a 3600s authorization wait is cut to 10s")


def no_wait(sock, log, _release, orders, _retry_at, arrivals, _primary_ready):
    wait_for(lambda: SWEEP in log(), "initial sweep did not arm the 12h renewal timer")
    assert enqueue(sock, PARKED) == b"204"
    expected = {"/finalize": 1, "/order/parked": 2}
    times = finish_scripted(log, orders, arrivals, expected)
    first, second = times["/order/parked"]
    for label, gap in (
        ("missing", first - times["/finalize"][0]),
        ("invalid", second - first),
    ):
        assert 0.8 <= gap < 1 + BOUND, f"{label} Retry-After: polled after {gap:.2f}s"
    stored_certificate(sock, log, continued=0)
    say("PASS a missing or invalid Retry-After keeps the 1s poll")


# The answers of each scripted check; a run consumes a copy.
SCRIPTS = {
    short_waits: {
        "/authz": [
            (200, "pending", None),
            (200, "pending", date_in(3)),
            (200, "valid", None),
        ],
        "/challenge": [(200, "processing", "3")],
        "/finalize": [(200, "processing", "3")],
        "/order/parked": [
            (200, "processing", date_in(3)),
            (503, None, "3"),
            (200, "valid", None),
        ],
    },
    long_waits: {
        "/finalize": [(200, "processing", str(LONG_HOLD))],
        "/order/parked": [(200, "processing", date_in(HOLD)), (200, "valid", None)],
    },
    authz_wait: {
        "/authz": [
            (200, "pending", None),
            (200, "pending", "3600"),
            (200, "valid", None),
        ],
        "/challenge": [(200, "processing", None)],
        "/finalize": [(200, "processing", None)],
        "/order/parked": [(200, "valid", None)],
    },
    no_wait: {
        "/finalize": [(200, "processing", None)],
        "/order/parked": [(200, "processing", "soon"), (200, "valid", None)],
    },
}


def run_check(check, consumer):
    script = SCRIPTS.get(check)
    if script is not None:
        script = {path: list(answers) for path, answers in script.items()}
    # Keep the UNIX socket below sun_path even with a long inherited TMPDIR.
    with tempfile.TemporaryDirectory(prefix="ac-sched-", dir="/tmp") as directory:
        root = Path(directory)
        try:
            with (
                mock_ca(root, script) as (
                    base,
                    release,
                    orders,
                    retry_at,
                    arrivals,
                    ready,
                ),
                instance(
                    root,
                    consumer,
                    base,
                    disabled=check is disabled,
                    two_issuers=check is late_issuer,
                    renew_before=2 * DUE_INTERVAL if check is due_sweep else None,
                ) as (
                    sock,
                    log,
                ),
            ):
                check(sock, log, release, orders, retry_at, arrivals, ready)
        except AssertionError as error:
            return f"{check.__name__}: {error}"
    return None


def main(consumer):
    # Each check has its own directory, server and CA port, so they run together.
    checks = (post_idle, retry, due_sweep, disabled, late_issuer, parked, *SCRIPTS)
    with ThreadPoolExecutor(len(checks)) as pool:
        results = pool.map(lambda check: run_check(check, consumer), checks)
        failed = [result for result in results if result]
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("runtime-scheduler checks require Python assertions")
    main(Path(sys.argv[1]).resolve())
