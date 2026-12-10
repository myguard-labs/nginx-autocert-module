#!/usr/bin/env python3
"""Prove the certificate callback belongs to the TLS configuration using it."""

import grp
import hashlib
import os
import pwd
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, suppress
from pathlib import Path

HOST = "callback.example.com"
REJECTED = "callback cycle fixture rejected after registration"


def certificate(cert, key, label):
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
            "90",
            "-subj",
            f"/CN={label}",
            "-addext",
            f"subjectAltName=DNS:{HOST}",
            "-out",
            str(cert),
            "-keyout",
            str(key),
        ],
        check=True,
        capture_output=True,
    )
    return ssl.PEM_cert_to_DER_cert(cert.read_text())


class Nginx:
    def __init__(self, root, module, consumer, *, single):
        self.root = root
        self.module = module
        self.consumer = consumer
        self.single = single
        self.worker = pwd.getpwnam("nobody") if os.geteuid() == 0 else None
        self.log = root / "error.log"
        self.conf = root / "nginx.conf"
        self.pid = root / "nginx.pid"
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.tls.check_hostname = False
        self.tls.verify_mode = ssl.CERT_NONE  # Compare exact fixture leaves.
        root.mkdir()
        if self.worker:
            root.chmod(0o755)
        (root / "logs").mkdir()
        store = root / "store"
        store.mkdir(mode=0o700)
        name = store / HOST
        name.mkdir(mode=0o700)
        self.fallback = certificate(
            name / "fullchain.pem", name / "privkey.pem", "fallback"
        )
        self.leaves = {}
        for label in ("boot", "reloaded", "rejected"):
            pem = root / f"{label}.pem"
            key = root / f"{label}.key"
            self.leaves[label] = certificate(pem, key, label)
            with pem.open("a") as out:
                out.write(key.read_text())
            pem.chmod(0o600)
            if self.worker:
                os.chown(pem, self.worker.pw_uid, self.worker.pw_gid)
        if self.worker:
            for path in (store, name, name / "fullchain.pem", name / "privkey.pem"):
                os.chown(path, self.worker.pw_uid, self.worker.pw_gid)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            self.port = reservation.getsockname()[1]

    def configure(self, registration=None, *, reject=False, remove=False):
        load = f'load_module "{self.module}";\n'
        if not remove:
            load += f'load_module "{self.consumer}";\n'
        register = ""
        if registration is not None:
            register = f'callback_test_pem "{self.root}/{registration}.pem";'
        if reject:
            register += " callback_test_reject on;"
        mode = "off" if self.single else "on"
        user = (
            f"user {self.worker.pw_name} {grp.getgrgid(self.worker.pw_gid).gr_name};"
            if self.worker
            else ""
        )
        self.conf.write_text(f"""
{load}
{user}
daemon off;
master_process {mode};
worker_processes 1;
pid "{self.pid}";
error_log "{self.log}" notice;
events {{}}
http {{
    access_log off;
    autocert_store_path "{self.root}/store";
    autocert_ca https://127.0.0.1:1/directory;
    {register}
    server {{
        listen 127.0.0.1:{self.port} ssl;
        server_name {HOST};
        autocert on;
        location / {{ return 200 ok; }}
    }}
}}
""")

    def occurrences(self, marker):
        with suppress(FileNotFoundError):
            return self.log.read_text().count(marker)
        return 0

    def wait(self, process, condition, phase):
        deadline = time.monotonic() + 15
        while not condition():
            if process.poll() is not None:
                raise AssertionError(f"nginx exited during {phase}")
            if time.monotonic() >= deadline:
                raise AssertionError(f"nginx timed out during {phase}")
            time.sleep(0.02)

    def handshake(self, expected, phase):
        with (
            socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn,
            self.tls.wrap_socket(conn, server_hostname=HOST) as tls,
        ):
            actual = tls.getpeercert(binary_form=True)
            expected_sha256 = hashlib.sha256(expected).hexdigest()
            actual_sha256 = hashlib.sha256(actual).hexdigest()
            if actual != expected:
                raise AssertionError(
                    f"{phase}: expected leaf sha256={expected_sha256}, "
                    f"got sha256={actual_sha256}"
                )
        print(f"PASS {phase} leaf-sha256={actual_sha256}", flush=True)

    def reload(self, process, *, rejected=False):
        started = "start worker process "  # The singular log line includes a PID.
        exited = "exited with code 0"
        new_worker = self.occurrences(started) + 1
        old_worker = self.occurrences(exited) + 1
        rejection = self.occurrences(REJECTED) + 1
        process.send_signal(signal.SIGHUP)
        if rejected:
            self.wait(
                process,
                lambda: self.occurrences(REJECTED) == rejection,
                "rejection after registration",
            )
        else:
            self.wait(
                process,
                lambda: (
                    self.occurrences(started) >= new_worker
                    and self.occurrences(exited) >= old_worker
                ),
                "worker turnover",
            )

    @contextmanager
    def running(self):
        command = [os.environ["SERVER_BIN"], "-p", str(self.root), "-c", str(self.conf)]
        with (
            (self.root / "startup.log").open("w+") as startup,
            subprocess.Popen(command, stdout=startup, stderr=subprocess.STDOUT) as proc,
        ):
            try:
                self.wait(
                    proc,
                    self.pid.exists
                    if self.single
                    else lambda: self.occurrences("start worker process ") >= 1,
                    "startup",
                )
                yield proc
            except BaseException:
                startup.seek(0)
                print(startup.read(), file=sys.stderr)
                with suppress(FileNotFoundError):
                    print(self.log.read_text(), file=sys.stderr)
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def main():
    build = Path(os.environ["NGX_BUILD_DIR"]).resolve()
    module = build / "objs/ngx_http_autocert_module.so"
    consumer = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="ac-callback-cycle-") as scratch:
        root = Path(scratch)
        if os.geteuid() == 0:
            root.chmod(0o755)
        master = Nginx(root / "master", module, consumer, single=False)
        master.configure("boot")
        with master.running() as process:
            master.handshake(master.leaves["boot"], "first handshake after startup")
            master.configure("reloaded")
            master.reload(process)
            master.handshake(master.leaves["reloaded"], "first handshake after reload")
            master.configure()
            master.reload(process)
            master.handshake(master.fallback, "loaded consumer with no registration")
            master.configure("boot")
            master.reload(process)
            master.handshake(master.leaves["boot"], "consumer registered again")
            master.configure(remove=True)
            master.reload(process)
            master.handshake(master.fallback, "consumer module removed")

        # A failed reload here shares the server process, unlike a master-only
        # failure where old workers already have independent address spaces.
        single = Nginx(root / "single", module, consumer, single=True)
        single.configure("boot")
        with single.running() as process:
            single.handshake(single.leaves["boot"], "single-process startup")
            single.configure("rejected", reject=True)
            single.reload(process, rejected=True)
            single.handshake(
                single.leaves["boot"], "rejected reload preserves callback"
            )


if __name__ == "__main__":
    main()
