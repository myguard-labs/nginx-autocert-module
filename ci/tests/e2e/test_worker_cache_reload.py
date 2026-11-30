"""Regression checks for the reload probe's failure cleanup."""

import importlib.util
import io
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "worker_cache_reload", Path(__file__).with_name("worker-cache-reload.py")
)
if SPEC is None or SPEC.loader is None:
    raise ImportError("cannot load worker-cache-reload.py")
reload_probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reload_probe)


class ReloadProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        store = self.root / "store/cache.example.com"
        store.mkdir(parents=True)
        (store / "fullchain.pem").write_text("certificate")
        (self.root / "nginx.pid").touch()
        (self.root / "process.log").write_text("")
        self.process = mock.Mock(returncode=0)
        self.process.poll.return_value = None
        self.cert = mock.patch.object(ssl, "PEM_cert_to_DER_cert", return_value=b"cert")
        self.cert.start()
        self.addCleanup(self.cert.stop)

    def test_stalled_handshake_times_out(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            accepted = threading.Event()
            release = threading.Event()

            def stall():
                conn, _ = server.accept()
                with conn:
                    accepted.set()
                    release.wait(3)

            thread = threading.Thread(target=stall, daemon=True)
            thread.start()
            real_connect = socket.create_connection

            def fast_connect(address, timeout):
                self.assertEqual(timeout, 10)
                return real_connect(address, timeout=0.1)

            try:
                with (
                    mock.patch.object(
                        socket, "create_connection", side_effect=fast_connect
                    ),
                    self.assertRaises(TimeoutError),
                ):
                    reload_probe.probe(self.process, self.root, server.getsockname()[1])
                self.assertTrue(accepted.is_set())
                self.process.terminate.assert_called_once()
                self.process.wait.assert_called_once_with(timeout=10)
            finally:
                release.set()
                thread.join(3)
            self.assertFalse(thread.is_alive())

    def test_second_connection_has_timeout_and_stubborn_child_is_reaped(self):
        first = mock.MagicMock()
        first.getpeercert.return_value = b"cert"
        first.recv.side_effect = [b"200 OK", b""]
        tls = mock.Mock()
        tls.wrap_socket.side_effect = [first, OSError("second handshake failed")]
        first.__enter__.return_value = first
        self.process.wait.side_effect = [subprocess.TimeoutExpired("nginx", 10), 0]
        with (
            mock.patch.object(ssl, "SSLContext", return_value=tls),
            mock.patch.object(socket, "create_connection") as connect,
            self.assertRaisesRegex(OSError, "second handshake failed"),
        ):
            reload_probe.probe(self.process, self.root, 1234)
        self.assertEqual(
            connect.call_args_list, [mock.call(("127.0.0.1", 1234), timeout=10)] * 2
        )
        self.process.terminate.assert_called_once()
        self.process.kill.assert_called_once()
        self.assertEqual(
            self.process.wait.call_args_list, [mock.call(timeout=10), mock.call()]
        )
        self.process.send_signal.assert_not_called()

    def test_stubborn_child_is_killed_and_reaped(self):
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import signal,time; "
                    "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "print('ready', flush=True); time.sleep(30)"
                ),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        self.addCleanup(child.stdout.close)
        self.assertEqual(child.stdout.readline().strip(), "ready")
        real_wait = child.wait

        def short_wait(timeout=None):
            return real_wait(timeout=0.1 if timeout == 10 else timeout)

        try:
            with (
                mock.patch.object(child, "wait", side_effect=short_wait),
                mock.patch.object(
                    socket, "create_connection", side_effect=OSError("connect failed")
                ),
                self.assertRaisesRegex(OSError, "connect failed"),
            ):
                reload_probe.probe(child, self.root, 1234)
            self.assertEqual(child.returncode, -signal.SIGKILL)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()

    def test_exited_child_is_not_terminated(self):
        self.process.poll.return_value = 1
        with self.assertRaisesRegex(AssertionError, "exited before startup"):
            reload_probe.probe(self.process, self.root, 1234)
        self.process.terminate.assert_not_called()
        self.process.kill.assert_not_called()
        self.process.wait.assert_not_called()


class RunDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.log = Path(self.tmp.name) / "valgrind.log"
        self.log.write_text("Valgrind stack trace")
        self.output = io.StringIO()
        self.nginx_log = b"nginx debug trace"
        self.process = mock.MagicMock(returncode=0)
        self.process.__enter__.return_value = self.process

    def run_probe(self, failure=None, enabled=True):
        def prepare(root, build, port):
            logs = root / "logs"
            logs.mkdir()
            if self.nginx_log is not None:
                (logs / "error.log").write_bytes(self.nginx_log)
            return Path("config")

        def popen(command, stdout, stderr):
            stdout.write("process output")
            stdout.flush()
            return self.process

        env = {"SERVER_BIN": "/fake/nginx", "CACHE_VALGRIND_LOG": str(self.log)}
        if enabled:
            env["CACHE_VALGRIND"] = "1"
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(reload_probe, "prepare", side_effect=prepare),
            mock.patch.object(subprocess, "Popen", side_effect=popen),
            mock.patch.object(reload_probe, "probe", side_effect=failure),
            redirect_stdout(self.output),
        ):
            reload_probe.run()

    def test_probe_failure_prints_valgrind_log_and_preserves_exception(self):
        with self.assertRaisesRegex(RuntimeError, "probe failed"):
            self.run_probe(RuntimeError("probe failed"))
        self.assertIn("Valgrind stack trace", self.output.getvalue())
        self.assertIn("process output", self.output.getvalue())
        self.assertIn("nginx debug trace", self.output.getvalue())

    def test_nonzero_exit_prints_valgrind_log(self):
        self.process.returncode = 97
        with self.assertRaisesRegex(AssertionError, "exit 97"):
            self.run_probe()
        self.assertIn("Valgrind stack trace", self.output.getvalue())
        self.assertIn("nginx debug trace", self.output.getvalue())

    def test_success_does_not_print_diagnostics(self):
        self.run_probe()
        self.assertNotIn("Valgrind stack trace", self.output.getvalue())
        self.assertNotIn("process output", self.output.getvalue())
        self.assertNotIn("nginx debug trace", self.output.getvalue())
        self.assertIn("PASS", self.output.getvalue())

    def test_missing_or_unreadable_log_does_not_mask_failure(self):
        for log in (self.log.parent / "missing", self.log.parent):
            with self.subTest(log=log):
                self.log = log
                with self.assertRaisesRegex(RuntimeError, "probe failed"):
                    self.run_probe(RuntimeError("probe failed"))

    def test_disabled_valgrind_does_not_print_stale_log(self):
        with self.assertRaisesRegex(RuntimeError, "probe failed"):
            self.run_probe(RuntimeError("probe failed"), enabled=False)
        self.assertNotIn("Valgrind stack trace", self.output.getvalue())
        self.assertIn("nginx debug trace", self.output.getvalue())

    def test_missing_or_invalid_nginx_log_does_not_mask_failure(self):
        for content in (None, b"\xff"):
            with self.subTest(content=content):
                self.nginx_log = content
                with self.assertRaisesRegex(RuntimeError, "probe failed"):
                    self.run_probe(RuntimeError("probe failed"))
                self.assertIn("Valgrind stack trace", self.output.getvalue())

    def test_unreadable_nginx_log_does_not_mask_failure(self):
        original_read_text = Path.read_text

        def read_text(path, *args, **kwargs):
            if path.name == "error.log":
                raise PermissionError("unreadable")
            return original_read_text(path, *args, **kwargs)

        with (
            mock.patch.object(Path, "read_text", read_text),
            self.assertRaisesRegex(RuntimeError, "probe failed"),
        ):
            self.run_probe(RuntimeError("probe failed"))
        self.assertIn("Valgrind stack trace", self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
