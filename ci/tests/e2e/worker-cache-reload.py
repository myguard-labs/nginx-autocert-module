#!/usr/bin/env python3
"""Debug-nginx first handshake/disconnect/reload, with an SSL held over reload."""

import os
import signal
import socket
import ssl
import subprocess
import tempfile
import time
from contextlib import suppress
from pathlib import Path


def wait_for(predicate):
    """Wait for readiness with a finite failure deadline."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("nginx did not reach the expected reload state")


def prepare(root, build, port):
    """Write a private certificate store and a single-process nginx config."""
    (root / "logs").mkdir()
    store = root / "store" / "cache.example.com"
    store.mkdir(parents=True, mode=0o700)
    (root / "store").chmod(0o700)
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
            "2",
            "-subj",
            "/CN=cache.example.com",
            "-addext",
            "subjectAltName=DNS:cache.example.com",
            "-keyout",
            str(store / "privkey.pem"),
            "-out",
            str(store / "fullchain.pem"),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    (store / "privkey.pem").chmod(0o600)
    config = root / "nginx.conf"
    config.write_text(f"""
load_module {build}/objs/ngx_http_autocert_module.so;
daemon off;
master_process off;
pid {root}/nginx.pid;
error_log {root}/logs/error.log debug;
events {{}}
http {{
access_log off;
autocert_store_path {root}/store;
autocert_ca https://127.0.0.1:1/directory;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name cache.example.com;
        autocert on;
        location / {{ return 200 'cache alive'; }}
    }}
}}
""")
    return config


def probe(process, root, port):
    """Prime the cache, disconnect, and keep another SSL alive over reload."""
    held = None
    try:
        wait_for(lambda: (root / "nginx.pid").exists() or process.poll() is not None)
        assert process.poll() is None, "nginx exited before startup"
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        wanted = ssl.PEM_cert_to_DER_cert(
            (root / "store/cache.example.com/fullchain.pem").read_text()
        )
        # This is the FIRST handshake: its log must not own cache state.
        with tls.wrap_socket(
            socket.create_connection(("127.0.0.1", port), timeout=10),
            server_hostname="cache.example.com",
        ) as first:
            assert first.getpeercert(binary_form=True) == wanted, (
                "first connection did not receive the stored leaf"
            )
            first.sendall(b"GET / HTTP/1.0\r\n\r\n")
            assert b"200 OK" in first.recv(4096)
            while first.recv(4096):
                pass
        # The server closed that connection; a second SSL remains live.
        held = tls.wrap_socket(
            socket.create_connection(("127.0.0.1", port), timeout=10),
            server_hostname="cache.example.com",
        )
        assert held.getpeercert(binary_form=True) == wanted, (
            "held connection did not receive the stored leaf"
        )
        before = (root / "logs/error.log").read_text().count("dropping per-worker")
        process.send_signal(signal.SIGHUP)
        wait_for(lambda: "reconfiguring" in (root / "logs/error.log").read_text())
        wait_for(
            lambda: (
                (root / "logs/error.log").read_text().count("dropping per-worker")
                > before
            )
        )
        held.sendall(b"GET / HTTP/1.0\r\n\r\n")
        assert b"200 OK" in held.recv(4096), "held SSL failed after reload"
        held.close()
        held = None
        # nginx's single-process core can corrupt the listening socket
        # on reload (single-process-reload.sh documents this). The held
        # connection is the refcount oracle; unit tests drive rebuilding
        # the cache against the new cycle without that listener quirk.
        process.send_signal(signal.SIGQUIT)
        process.wait(timeout=20)
    finally:
        if held is not None:
            held.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def print_diagnostic(path):
    """Print an available diagnostic without obscuring the probe failure."""
    with suppress(OSError, UnicodeError):
        print(path.read_text())


def run():
    """Use a real debug build; Valgrind is enabled by CACHE_VALGRIND=1."""
    binary = Path(os.environ["SERVER_BIN"])
    build = Path(os.environ.get("NGX_BUILD_DIR", str(binary.parent.parent)))
    with tempfile.TemporaryDirectory(prefix="ac-worker-cache-reload-") as scratch:
        root = Path(scratch)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        config = prepare(root, build, port)
        command = [str(binary), "-p", str(root), "-c", str(config)]
        if os.environ.get("CACHE_VALGRIND") == "1":
            command = [
                "valgrind",
                "--quiet",
                "--error-exitcode=97",
                "--leak-check=no",
                "--log-file=" + os.environ["CACHE_VALGRIND_LOG"],
                *command,
            ]
        try:
            with (
                (root / "process.log").open("w") as output,
                subprocess.Popen(command, stdout=output, stderr=output) as process,
            ):
                probe(process, root, port)
            assert process.returncode == 0, (
                f"nginx/Valgrind exit {process.returncode}; see CACHE_VALGRIND_LOG"
            )
        except BaseException:
            print_diagnostic(root / "process.log")
            print_diagnostic(root / "logs/error.log")
            if os.environ.get("CACHE_VALGRIND") == "1":
                log = os.environ.get("CACHE_VALGRIND_LOG")
                if log:
                    print_diagnostic(Path(log))
            raise
        print("PASS first handshake/disconnect/SIGHUP and held SSL across reload")


if __name__ == "__main__":
    run()
