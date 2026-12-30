#!/usr/bin/env python3
"""Exercise worker-0 ownership with local nginx/Angie instances and no CA."""

import os
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path

ACQUIRED = "autocert: acquired driver lock"
WAITING = "autocert: ACME driver lock held"
ARMED = "autocert: ACME driver armed"
STILL_HELD = "autocert: ACME driver relock still held"
NOT_STARTED = "autocert: ACME driver not started"
# Logged once the new cycle of a single-process reload has the driver.
RELOADED = "autocert: reload (master_process off)"
# Below the 4s lock retry of a test build: a worker that waits for a pending
# retry before it exits misses this limit.
PROMPT_EXIT = 3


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


def eventually(predicate, description, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.05)
    raise AssertionError(description)


@contextmanager
def instance(
    server, root, label, vhost, fixture="", master=False, autocert=True, env=None
):
    binary, module = server
    prefix = root / label
    prefix.mkdir()
    (prefix / "logs").mkdir()
    sock = prefix / "http.sock"
    config = prefix / "nginx.conf"
    process_model = "worker_processes 2;" if master else "master_process off;"
    if autocert:
        fixture = f"""
    autocert on;
    autocert_contact admin@example.invalid;
    autocert_ca https://127.0.0.1:1/directory;
    autocert_store_path "{root / "store"}";
    {fixture}"""
    config.write_text(
        f"""
load_module "{module}";
daemon off;
{process_model}
error_log stderr notice;
pid nginx.pid;
events {{}}
http {{
    access_log off;
    {fixture}
    server {{ listen "unix:{sock}"; {vhost} return 204; }}
}}
"""
    )
    log = prefix / "error.log"
    with (
        log.open("wb") as stream,
        subprocess.Popen(
            [binary, "-p", prefix, "-c", config],
            stdout=stream,
            stderr=stream,
            env=env,
        ) as process,
    ):

        def ready():
            if (rc := process.poll()) is not None:
                raise AssertionError(f"{label} exited with status {rc}")
            return serves(sock)

        try:
            eventually(ready, f"{label} did not serve HTTP")
            yield sock, log, process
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


def wait_for_log(log, marker, description, timeout=15):
    eventually(lambda: marker in log.read_text(), description, timeout)


def require(condition, description):
    if not condition:
        raise AssertionError(description)


DISABLED = "autocert off;"


def check_lock(server, root):
    enabled = "server_name enabled.example.invalid;"
    with ExitStack() as active:
        with instance(server, root, "idle", DISABLED) as (idle, idle_log, _):
            idle_created_lock = (root / "store" / ".driver.lock").exists()
            _, active_log, _ = active.enter_context(
                instance(server, root, "enabled", enabled)
            )
            state = eventually(lambda: lock_state(active_log), "no lock decision")
            require(serves(idle), "idle instance stopped serving")
            require(state == ACQUIRED, "idle instance blocked the enabled driver")
            require(not idle_created_lock, "idle instance created the lock file")
            require(ACQUIRED not in idle_log.read_text(), "idle instance took the lock")
        with instance(server, root, "contender", enabled) as (_, log, _):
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
        with instance(server, root, label, vhost, fixture) as (_, log, _):
            wait_for_log(log, ACQUIRED, f"{label} did not acquire")
            wait_for_log(log, expected, f"{label} lost its duty")
        print(f"{label} retained its driver duty")


class LockFault:
    """Make one instance fail to take the driver lock until cleared."""

    def __init__(self, shim, root, label, call):
        self.control = root / f"{label}.fault"
        self.hits_file = root / f"{label}.fault.hits"
        self.control.write_text(call)
        self.env = os.environ | {
            "LD_PRELOAD": str(shim),
            "AC_LOCK_FAULT": str(self.control),
        }

    def hits(self):
        return self.hits_file.stat().st_size if self.hits_file.exists() else 0

    def wait_hits(self, count, timeout=15):
        eventually(
            lambda: self.hits() >= count, f"fewer than {count} lock attempts", timeout
        )

    def switch(self, call):
        # A half-written file means no fault, so replace it atomically.
        new = self.control.with_suffix(".new")
        new.write_text(call)
        new.replace(self.control)

    def clear(self):
        self.control.unlink()


ENABLED = "server_name enabled.example.invalid;"


def count(log, marker):
    return log.read_text().count(marker)


def check_transient(server, shim, root, call, error):
    """One failed attempt, a reload while the retry is pending, then success."""
    fault = LockFault(shim, root, call, call)
    with instance(server, root, call, ENABLED, env=fault.env) as (_, log, process):
        fault.wait_hits(1)
        wait_for_log(log, error, f"{call} error was not logged")
        process.send_signal(signal.SIGHUP)
        # The pending retry alone also reaches two attempts.
        wait_for_log(log, RELOADED, f"reload ignored during the {call} retry")
        fault.wait_hits(2)
        require(ACQUIRED not in log.read_text(), f"{call} fault was not injected")
        fault.clear()
        wait_for_log(log, ARMED, f"driver never armed after a transient {call} error")
        require(count(log, ARMED) == 1, "driver armed more than once")
    print(f"transient {call} error: driver armed on retry")


def check_persistent(server, shim, root):
    """Bounded logging, no delayed worker exit, unconfigured workers idle."""
    error = "open lock file in store"
    exited = "exited with code 0"
    fault = LockFault(shim, root, "failing", "openat")
    idle = {
        "off": LockFault(shim, root, "off", "openat"),
        "absent": LockFault(shim, root, "absent", "openat"),
    }
    with (
        instance(server, root, "off", DISABLED, env=idle["off"].env),
        instance(server, root, "absent", "", autocert=False, env=idle["absent"].env),
        instance(server, root, "failing", ENABLED, master=True, env=fault.env) as (
            _,
            log,
            process,
        ),
    ):
        fault.wait_hits(5, timeout=40)
        # The test build repeats the message every 10s, so with a 4s retry some
        # but not all of the attempts are logged.
        require(
            1 < count(log, error) < fault.hits(),
            f"{count(log, error)} error lines for {fault.hits()} failures",
        )

        # The worker has just armed its next retry.
        fault.wait_hits(fault.hits() + 1)
        failed = fault.hits()
        process.send_signal(signal.SIGHUP)
        eventually(
            lambda: count(log, exited) == 2,
            "a pending lock retry delayed the reload",
            PROMPT_EXIT,
        )
        fault.wait_hits(failed + 1)
        process.send_signal(signal.SIGHUP)
        eventually(lambda: count(log, exited) == 4, "second reload hung", PROMPT_EXIT)
        fault.clear()
        wait_for_log(log, ARMED, "driver never armed after the reload")
        require(count(log, ARMED) == 1, "driver armed more than once")

        for label, unused in idle.items():
            require(unused.hits() == 0, f"{label}: idle worker tried the lock")
    print("persistent error: bounded log, prompt reload, idle workers stayed idle")


def check_changed_error(server, shim, root):
    """A different error is logged at once; two alternating ones stay bounded."""
    opened = "(24: Too many open files)"
    locked = "(37: No locks available)"
    fault = LockFault(shim, root, "changed", "openat")
    with instance(server, root, "changed", ENABLED, env=fault.env) as (_, log, _):
        fault.wait_hits(1)
        wait_for_log(log, opened, "openat error was not logged")
        fault.switch("flock")
        fault.wait_hits(2)
        # Not later: the 10s repeat time would let a muted line through.
        wait_for_log(log, locked, "a different error was muted", 3)
        # Within the 10s repeat time of a test build both stay muted.
        for hit, call in ((3, "openat"), (4, "flock")):
            fault.switch(call)
            fault.wait_hits(hit)
        fault.clear()
        wait_for_log(log, ARMED, "driver never armed")
        for error in (opened, locked):
            require(count(log, error) == 1, f"{count(log, error)} lines of {error}")
        require(count(log, NOT_STARTED) == 2, "expected one summary per error")
    print("changed error logged at once, alternating errors stayed bounded")


def check_refusals(server, shim, root):
    """The mode and owner refusals do not hide each other or a later errno."""
    store = root / "store"
    store.mkdir()
    store.chmod(0o777)
    fault = LockFault(shim, root, "refused", "")
    with instance(server, root, "refused", ENABLED, env=fault.env) as (_, log, _):
        wait_for_log(log, "writable by group/other", "mode refusal not logged")
        # Below, each line must come with the next 4s retry, before the 10s
        # repeat time would let a muted one through.
        # Only root can give the directory away.
        if os.geteuid() == 0:
            os.chown(store, 65534, -1)
            store.chmod(0o700)
            wait_for_log(log, "not owned by the worker euid", "owner refusal muted", 6)
            fault.switch("openat")
            os.chown(store, 0, -1)
        else:
            print("owner refusal not exercised: not root")
            fault.switch("openat")
            store.chmod(0o700)
        wait_for_log(log, "(24: Too many open files)", "errno after refusal muted", 6)
        fault.clear()
        wait_for_log(log, ARMED, "driver never armed")
    print("refusals and a later errno were each logged")


def check_single_driver(server, shim, root):
    """Two instances that both retry still end up with one driver."""
    faults = [LockFault(shim, root, label, "openat") for label in ("one", "two")]
    with (
        instance(server, root, "one", ENABLED, env=faults[0].env) as (_, one, _),
        instance(server, root, "two", ENABLED, env=faults[1].env) as (_, two, _),
    ):
        for fault in faults:
            fault.wait_hits(1)
        for fault in faults:
            fault.clear()
        eventually(
            lambda: any(STILL_HELD in log.read_text() for log in (one, two)),
            "no retrying instance found the lock held",
        )
        # The winner can log this after the loser has seen the lock held.
        eventually(lambda: count(one, ARMED) + count(two, ARMED) > 0, "no driver armed")
        require(count(one, ARMED) + count(two, ARMED) == 1, "expected one driver")
    print("two retrying instances: one driver")


def check_lock_errors(server, root):
    shim = root / "lock-fault.so"
    source = Path(__file__).with_name("driver-lock-fault.c")
    compiler = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run(
        [*compiler, "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared"]
        + [source, "-o", shim, "-ldl"],
        check=True,
    )
    checks = (
        (check_transient, "openat", "(24: Too many open files)"),
        (check_transient, "flock", "(37: No locks available)"),
        (check_persistent,),
        (check_changed_error,),
        (check_refusals,),
        (check_single_driver,),
    )
    # Mostly waiting for retry timers, so run side by side.
    with ThreadPoolExecutor() as pool:
        results = []
        for index, (check, *args) in enumerate(checks):
            work = root / str(index)
            work.mkdir()
            results.append(pool.submit(check, server, shim, work, *args))
        for result in results:
            result.result()


def main():
    server = tuple(Path(arg).resolve(strict=True) for arg in sys.argv[1:])
    # Keep UNIX socket paths short even when the runner sets a long TMPDIR.
    with tempfile.TemporaryDirectory(prefix="ac-lock-", dir="/tmp") as tmp:
        check_lock(server, Path(tmp))
        check_duties(server, Path(tmp))
        check_lock_errors(server, Path(tmp))


if __name__ == "__main__":
    main()
