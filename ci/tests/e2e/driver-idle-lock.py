#!/usr/bin/env python3
"""Exercise worker-0 ownership with local nginx/Angie instances and no CA."""

import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

ACQUIRED = "autocert: acquired driver lock"
WAITING = "autocert: ACME driver lock held"


def serves(sock_path):
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(0.2)
            sock.connect(str(sock_path))
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
            with sock.makefile("rb") as response:
                return response.readline().split()[1:2] == [b"204"]
    except OSError:
        return False


def eventually(predicate, description):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise AssertionError(description)


@contextmanager
def instance(server, root, label, vhost, fixture=""):
    binary, module = server
    prefix = root / label
    prefix.mkdir()
    (prefix / "logs").mkdir()
    sock = prefix / "http.sock"
    config = prefix / "nginx.conf"
    config.write_text(
        f"""
load_module "{module}";
daemon off;
master_process off;
error_log stderr notice;
pid nginx.pid;
events {{}}
http {{
    access_log off;
    autocert on;
    autocert_contact admin@example.invalid;
    autocert_ca https://127.0.0.1:1/directory;
    autocert_store_path "{root / "store"}";
    {fixture}
    server {{ listen "unix:{sock}"; {vhost} return 204; }}
}}
"""
    )
    log = prefix / "error.log"
    with (
        log.open("wb") as stream,
        subprocess.Popen(
            [binary, "-p", prefix, "-c", config], stdout=stream, stderr=stream
        ) as process,
    ):

        def ready():
            if (rc := process.poll()) is not None:
                raise AssertionError(f"{label} exited with status {rc}")
            return serves(sock)

        try:
            eventually(ready, f"{label} did not serve HTTP")
            yield sock, log
        except Exception:
            print(f"{label} log:\n{log.read_text()}", file=sys.stderr)
            raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise


def lock_state(log):
    contents = log.read_text()
    if ACQUIRED in contents:
        return ACQUIRED
    if WAITING in contents:
        return WAITING
    return None


def wait_for_log(log, marker, description):
    eventually(lambda: marker in log.read_text(), description)


def require(condition, description):
    if not condition:
        raise AssertionError(description)


DISABLED = "autocert off;"


def check_lock(server, root):
    enabled = "server_name enabled.example.invalid;"
    with ExitStack() as active:
        with instance(server, root, "idle", DISABLED) as (idle, idle_log):
            idle_created_lock = (root / "store" / ".driver.lock").exists()
            _, active_log = active.enter_context(
                instance(server, root, "enabled", enabled)
            )
            state = eventually(lambda: lock_state(active_log), "no lock decision")
            require(serves(idle), "idle instance stopped serving")
            require(state == ACQUIRED, "idle instance blocked the enabled driver")
            require(not idle_created_lock, "idle instance created the lock file")
            require(ACQUIRED not in idle_log.read_text(), "idle instance took the lock")
        with instance(server, root, "contender", enabled) as (_, log):
            state = eventually(lambda: lock_state(log), "no contention decision")
            require(state == WAITING, "two enabled instances acquired the lock")
    print("idle remained live, enabled acquired, second enabled waited")


def check_duties(server, root):
    # A regex supplies no static name. Bootstrap therefore proves the
    # CA group created for runtime-only work still activates the driver.
    runtime = 'server_name "~^.+$";'
    controls = (
        ("runtime", runtime, "", "1 CA engine(s) to bootstrap"),
        (
            "runtime-seed",
            runtime,
            "autocert_test_runtime_request runtime.example.invalid;",
            "seeded test runtime request",
        ),
        (
            "http-seed",
            DISABLED,
            "autocert_test_challenge lock-test lock-test.key;",
            "seeded test challenge token",
        ),
        (
            "alpn-seed",
            DISABLED,
            "autocert_test_alpn fixture.example.invalid lock-test.key;",
            "seeded test tls-alpn-01 cert",
        ),
    )
    for label, vhost, fixture, expected in controls:
        with instance(server, root, label, vhost, fixture) as (_, log):
            wait_for_log(log, ACQUIRED, f"{label} did not acquire")
            wait_for_log(log, expected, f"{label} lost its duty")
        print(f"{label} retained its driver duty")


def main():
    server = tuple(Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    # Keep UNIX socket paths short even when the runner sets a long TMPDIR.
    with tempfile.TemporaryDirectory(prefix="ac-lock-", dir="/tmp") as tmp:
        check_lock(server, Path(tmp))
        check_duties(server, Path(tmp))


if __name__ == "__main__":
    main()
