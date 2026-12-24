#!/usr/bin/env python3
"""Runtime names across reloads that swap modules or fail.

The requests zone survives a reload, but the module that created it may not.
The consumer creates the zone here, then autocert is enabled, then the modules
are loaded from other paths. A reload that fails after the zone was set up must
not switch runtime names on or off in the workers that stay. No CA is contacted:
the configured one is a closed loopback port.
"""

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BOUND = 10
CARRIED = ("one", "two", "three")
FRESH = ("four", "five", "six", "seven")
OLD_WORKER = "eight"


def wait_for(predicate, label):
    deadline = time.monotonic() + BOUND
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise AssertionError(f"{label} (within {BOUND}s)")


def connect(sock_path):
    sock = socket.socket(socket.AF_UNIX)
    sock.settimeout(5)
    try:
        sock.connect(str(sock_path))
    except OSError:
        sock.close()
        raise
    return sock


def finish(sock, message):
    """Send the rest of a request; an empty reply means the worker died."""
    with sock:
        try:
            sock.sendall(message)
            with sock.makefile("rb") as response:
                return response.read().decode()
        except ConnectionError:
            return ""


def enqueue_message(name):
    return f"POST /enqueue?host={name}.example.invalid HTTP/1.0\r\n\r\n".encode()


def status(reply):
    return reply.split(" ", 2)[1] if reply else "no reply"


class Server:
    def __init__(self, root, consumer):
        self.root = root
        self.sock = root / "http.sock"
        self.log = root / "error.log"
        self.config = root / "nginx.conf"
        module = Path(os.environ["NGX_BUILD_DIR"]) / "objs/ngx_http_autocert_module.so"
        (root / "logs").mkdir()
        (root / "store").mkdir(mode=0o700)
        for copy in ("a", "b"):
            (root / copy).mkdir()
            shutil.copy(module, root / copy / "autocert.so")
            shutil.copy(consumer, root / copy / "consumer.so")
        self.configure(None, "a")
        binary = Path(os.environ["SERVER_BIN"]).resolve()
        with (root / "stderr").open("wb") as stderr:
            self.master = subprocess.Popen(
                [binary, "-p", root, "-c", self.config], stderr=stderr
            )

    def configure(self, autocert, consumer, listen=""):
        load = f'load_module "{self.root}/{consumer}/consumer.so";'
        enable = metrics = ""
        if autocert:
            load = f'load_module "{self.root}/{autocert}/autocert.so";\n{load}'
            enable = (
                "autocert on; autocert_contact admin@example.invalid; "
                f'autocert_store_path "{self.root / "store"}";'
            )
            metrics = "location = /metrics { autocert_metrics; }"
        ca = "autocert_ca https://127.0.0.1:1/dir;" if autocert else ""
        self.config.write_text(f"""
{load}
daemon off;
master_process on;
worker_processes 1;
error_log "{self.log}" notice;
pid nginx.pid;
events {{}}
http {{
    access_log off;
    {enable}
    {ca}
    server {{
        listen "unix:{self.sock}";
        {listen}
        server_name ~^.+$;
        location /enqueue {{ runtime_scheduler_test_enqueue; }}
        {metrics}
    }}
}}
""")

    def logged(self, pattern):
        text = self.log.read_text() if self.log.exists() else ""
        return re.findall(pattern, text)

    def workers(self):
        return self.logged(r"start worker process (\d+)")

    def start(self):
        wait_for(lambda: self.workers() and self.sock.exists(), "nginx did not start")

    def reload(self, autocert, consumer):
        """Return once the old worker has stopped accepting connections."""
        before = self.workers()
        self.configure(autocert, consumer)
        self.master.send_signal(signal.SIGHUP)
        wait_for(
            lambda: (
                len(self.workers()) > len(before)
                and self.logged(rf" {before[-1]}#.*gracefully shutting down")
            ),
            "reload did not replace the worker",
        )

    def fail_reload(self, autocert, consumer):
        """Fail on a busy port, which nginx opens after it set up the zones."""
        failures = len(self.logged("still could not bind"))
        workers = self.workers()
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            busy.listen()
            port = busy.getsockname()[1]
            self.configure(autocert, consumer, f"listen 127.0.0.1:{port};")
            self.master.send_signal(signal.SIGHUP)
            wait_for(
                lambda: len(self.logged("still could not bind")) > failures,
                "the reload did not fail on the busy port",
            )
        assert self.workers() == workers, "the failed reload replaced the worker"

    def enqueue(self, name, expected="204"):
        reply = finish(connect(self.sock), enqueue_message(name))
        assert status(reply) == expected, f"enqueue {name}: {status(reply)}"

    def names(self):
        reply = finish(connect(self.sock), b"GET /metrics HTTP/1.0\r\n\r\n")
        return dict(
            re.findall(
                r"autocert_runtime_request_state\{"
                r'name="(\w+)\.example\.invalid",state="(\w+)"\} 1',
                reply,
            )
        )

    def stop(self):
        if self.master.poll() is None:
            self.master.terminate()
            try:
                self.master.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.master.kill()
                self.master.wait()


def check(server, autocert, consumer):
    server.start()
    server.reload("a", "a")
    for name in CARRIED:
        server.enqueue(name)
    carried = dict.fromkeys(CARRIED, "requested")
    assert server.names() == carried, "names were not stored before the reload"

    # Keep the old worker, with the old modules mapped, alive in mid-request.
    message = enqueue_message(OLD_WORKER)
    held = connect(server.sock)
    held.sendall(message[:-2])
    assert server.names() == carried, "worker did not take the held request"

    server.reload(autocert, consumer)
    workers = server.workers()
    assert server.names() == carried, "names did not survive the reload"
    for name in FRESH:
        server.enqueue(name)
    reply = finish(held, message[-2:])
    assert status(reply) == "204", f"enqueue in the old worker: {status(reply)}"

    expected = dict.fromkeys((*CARRIED, *FRESH, OLD_WORKER), "requested")
    assert server.names() == expected, f"wrong names: {server.names()}"
    assert server.workers() == workers, "a worker was restarted"


def check_failed_reload(server):
    server.start()
    server.enqueue("early", "409")
    server.fail_reload("a", "a")
    server.enqueue("early", "409")

    server.reload("a", "a")
    server.enqueue("one")
    server.fail_reload(None, "a")
    server.enqueue("two")
    expected = dict.fromkeys(("one", "two"), "requested")
    assert server.names() == expected, f"wrong names: {server.names()}"

    server.reload(None, "a")
    server.enqueue("late", "409")


def main(consumer):
    failed = []
    for label, run in (
        ("same paths", lambda server: check(server, "a", "a")),
        ("consumer from another path", lambda server: check(server, "a", "b")),
        ("both modules from another path", lambda server: check(server, "b", "b")),
        ("failed reloads", check_failed_reload),
    ):
        # Keep the UNIX socket below sun_path even with a long inherited TMPDIR.
        with tempfile.TemporaryDirectory(prefix="ac-path-", dir="/tmp") as directory:
            server = Server(Path(directory), consumer)
            try:
                run(server)
                crash = server.logged(r"worker process \d+ exited on signal \d+")
                assert not crash, crash
                print(f"PASS {label}: names as expected, no worker crash")
            except AssertionError as error:
                time.sleep(0.5)  # Let the master log a crash it is still reaping.
                crash = server.logged(r"\[(?:alert|emerg)\] .*")
                failed.append("\n  ".join([f"FAIL {label}: {error}", *crash[-4:]]))
            finally:
                server.stop()
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("runtime-reload-path checks require Python assertions")
    main(Path(sys.argv[1]).resolve())
