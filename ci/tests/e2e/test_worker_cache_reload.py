"""Regression checks for the reload probe's failure cleanup."""

import importlib.util
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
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


if __name__ == "__main__":
    unittest.main()
