#!/usr/bin/env python3
"""Recover a first order lost with its worker while consumer interest persists."""

import base64
import http.client
import itertools
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from contextlib import contextmanager, suppress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "pending.example.invalid"
PENDING = 2
IDLE_TTL = 3
MAX_HEARTBEAT_GAP = IDLE_TTL - 1
ACQUIRED = re.compile(r"acquired driver lock, pid (\d+)")
EXITED = "worker process {} exited on signal 9"


@contextmanager
def mock_ca(root):
    """Use loopback HTTPS only and hold newOrder open until fixture cleanup."""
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
            root / "ca.key",
            "-out",
            root / "ca.pem",
        ],
        check=True,
        capture_output=True,
    )
    release = threading.Event()
    orders = []
    nonces = itertools.count()

    class Handler(BaseHTTPRequestHandler):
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
            self.reply(
                200,
                {
                    "newNonce": base + "/nonce",
                    "newAccount": base + "/account",
                    "newOrder": base + "/order",
                },
            )

        def do_HEAD(self):
            self.reply(204)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if self.path == "/account":
                self.reply(201, {"status": "valid"}, "/account/1")
            elif self.path == "/order":
                payload = json.loads(body)["payload"]
                order = json.loads(base64.urlsafe_b64decode(payload + "==="))
                orders.append(order["identifiers"])
                release.wait()
            else:
                self.reply(200, {"status": "valid"})

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        base = f"https://127.0.0.1:{server.server_port}"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "ca.pem", root / "ca.key")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield base, orders
        finally:
            release.set()
            server.shutdown()
            thread.join()


def ensure(sock_path):
    """Reassert the same name through a worker's real registry API."""
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(0.5)
        sock.connect(str(sock_path))
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {HOST}\r\n\r\n".encode())
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            if response.status != 200:
                raise AssertionError(f"consumer returned HTTP {response.status}")
            return tuple(map(int, response.read().split()))


def retry_and_exit_observed(orders, count, log, pid):
    # The replacement can send its order between reap and the exit log.
    return len(orders) >= count and EXITED.format(pid) in log.read_text()


def master_exit_status(master):
    # Keep the child unreaped until its private process group is cleaned up.
    # Its PID is also the group ID and cannot be reused while it is unreaped.
    return os.waitid(os.P_PID, master.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)


def shutdown_master(master):
    try:
        with suppress(ProcessLookupError):
            os.killpg(master.pid, signal.SIGTERM)
        with suppress(ProcessLookupError):
            os.killpg(master.pid, signal.SIGCONT)
        deadline = time.monotonic() + 5
        while master_exit_status(master) is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(master.args, 5)
            time.sleep(0.05)
    finally:
        # A dead master might have left workers. Clear the group before
        # reaping the leader, even when it exited before teardown started.
        with suppress(ProcessLookupError):
            os.killpg(master.pid, signal.SIGKILL)
        master.wait(timeout=5)


def exercise(root, base, orders):
    binary = Path(os.environ["SERVER_BIN"]).resolve()
    build = Path(os.environ.get("NGX_BUILD_DIR", binary.parent.parent)).resolve()
    module = build / "objs/ngx_http_autocert_module.so"
    conf, log, sock = (root / name for name in ("nginx.conf", "error.log", "http.sock"))
    (root / "logs").mkdir()

    def write_config(store):
        (root / store).mkdir(mode=0o700)
        conf.write_text(f"""load_module "{module}";
daemon off;
master_process on;
worker_processes 2;
{("user root;" if os.geteuid() == 0 else "")}
pid nginx.pid;
error_log stderr debug;
events {{}}
http {{
    access_log off;
    autocert on;
    autocert_contact admin@example.invalid;
    autocert_ca {base}/directory;
    autocert_ca_trusted_certificate "{root / "ca.pem"}";
    autocert_store_path "{root / store}";
    autocert_runtime_ttl {IDLE_TTL}s;
    server {{
        listen "unix:{sock}";
        server_name ~^.+$;
        return 200 "$pid $autocert_test_runtime_ensure";
    }}
}}
""")

    write_config("store-first")
    # Own the process explicitly so teardown never falls through to the
    # Popen context manager's implicit unbounded wait.
    with log.open("wb") as stream:
        master = subprocess.Popen(
            [binary, "-p", root, "-c", conf],
            stdout=stream,
            stderr=stream,
            start_new_session=True,
        )
        last_heartbeat = None
        heartbeat_count = 0
        max_heartbeat_gap = 0.0
        holding_claim = False

        def pulse():
            nonlocal last_heartbeat, heartbeat_count, max_heartbeat_gap
            status = master_exit_status(master)
            if status is not None:
                raise AssertionError(
                    f"test master exited with status {status.si_status}"
                )
            started = time.monotonic()
            try:
                pid, state = ensure(sock)
            except OSError:
                pid = state = None

            # Bound the time between registry writes, including the time spent
            # inside ensure() on a successful request. Leave room for nginx's
            # whole-second idle accounting. GC cannot expire this node within
            # that gap, and a fresh insert would return REQUESTED, not PENDING.
            if last_heartbeat is not None:
                gap = time.monotonic() - last_heartbeat
                if gap >= MAX_HEARTBEAT_GAP:
                    raise AssertionError(f"consumer heartbeat gap {gap:.3f}s")
                max_heartbeat_gap = max(max_heartbeat_gap, gap)
            if state is None:
                return None, None
            if holding_claim and state != PENDING:
                raise AssertionError(f"held registry node changed state to {state}")
            last_heartbeat = started
            heartbeat_count += 1
            return pid, state

        def wait_until(predicate, label, timeout=12):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                pid, state = pulse()
                if pid and predicate(pid, state):
                    return
                time.sleep(0.1)
            raise AssertionError(
                f"{label}; orders={len(orders)} heartbeats={heartbeat_count}"
            )

        def owners():
            return [int(pid) for pid in ACQUIRED.findall(log.read_text())]

        expected = [{"type": "dns", "value": HOST}]
        try:
            wait_until(
                lambda _, state: orders and state == PENDING, "first order missing"
            )
            holding_claim = True
            if orders != [expected]:
                raise AssertionError(f"expected one first order, got {orders}")
            [first] = owners()

            # Keep the old worker alive across reload. Changing the store means
            # the new driver acquires a different lock but inherits the same zone.
            os.kill(first, signal.SIGSTOP)
            write_config("store-second")
            # Popen.send_signal() may poll and reap an exited leader.
            os.kill(master.pid, signal.SIGHUP)
            wait_until(
                lambda *_: len(owners()) == 2, "new driver did not take its store lock"
            )
            second = owners()[1]
            wait_until(
                lambda *_: any(
                    f" {second}#" in line and "scheduler sweep completed" in line
                    for line in log.read_text().splitlines()
                ),
                "contender never completed a sweep while the owner was live",
            )
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                pulse()
                if orders != [expected]:
                    raise AssertionError("live owner was reclaimed or duplicated")
                time.sleep(0.1)
            print(f"LIVE: one order with contender and {heartbeat_count} heartbeats")

            os.kill(first, signal.SIGKILL)
            wait_until(
                lambda *_: retry_and_exit_observed(orders, 2, log, first),
                "replacement retry or first owner exit missing",
            )
            if orders != [expected] * 2:
                raise AssertionError("expected one retry after the first owner exited")
            print(f"RELOAD: one retry after owner exit, {heartbeat_count} heartbeats")

            # Now exercise ordinary respawn without a config or store change.
            os.kill(second, signal.SIGKILL)
            wait_until(
                lambda *_: retry_and_exit_observed(orders, 3, log, second),
                "respawned worker retry or second owner exit missing",
            )
            if len(set(owners())) != 3 or orders != [expected] * 3:
                raise AssertionError("expected one retry by the respawned driver")
            print(f"RESPAWN: one retry after owner exit, {heartbeat_count} heartbeats")
            print(f"TTL: PENDING throughout, heartbeat gap <= {max_heartbeat_gap:.3f}s")
        except Exception:
            print("\n".join(log.read_text().splitlines()[-80:]), flush=True)
            raise
        finally:
            shutdown_master(master)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ac-pending-") as temporary:
        path = Path(temporary)
        with mock_ca(path) as (url, arrivals):
            exercise(path, url, arrivals)
