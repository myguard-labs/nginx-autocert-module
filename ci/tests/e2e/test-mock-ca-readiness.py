"""Exercise the same readiness helper used by the mock-CA e2e scripts."""

import http.server
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOSTS = (
    "mockca.example.com",
    "mockca-dnsfake.example.com",
    "mockca-timeout.example.com",
)


class Handler(http.server.BaseHTTPRequestHandler):
    connect_requests = 0

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_CONNECT(self):
        type(self).connect_requests += 1
        self.send_error(403)

    def log_message(self, *_args):
        pass


class ReadinessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.ca = Path(cls.tmp.name) / "ca.pem"
        key = Path(cls.tmp.name) / "key.pem"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cls.ca),
                "-days",
                "1",
                "-subj",
                "/CN=mockca.example.com",
                "-addext",
                "subjectAltName=DNS:" + ",DNS:".join(HOSTS),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        cls.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        cls.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.ctx.load_cert_chain(cls.ca, key)
        cls.server.socket = cls.ctx.wrap_socket(cls.server.socket, server_side=True)
        cls.proxy = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        for server in (cls.server, cls.proxy):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.env = os.environ.copy()
        proxy = f"http://127.0.0.1:{cls.proxy.server_port}"
        cls.env.update(
            {
                k: proxy
                for k in (
                    "http_proxy",
                    "https_proxy",
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "all_proxy",
                )
            }
        )
        cls.env.update(no_proxy="", NO_PROXY="")

    @classmethod
    def tearDownClass(cls):
        for server in (cls.server, cls.proxy):
            server.shutdown()
            server.server_close()
        cls.tmp.cleanup()

    def probe(self, host, port, ca, pid, mode, sudo=False, stalled=False):
        cmd = [
            "bash",
            "-c",
            'source "$1"; sleep() { :; }; '
            + ("seq() { echo 30; }; " if stalled else "")
            + 'wait_for_mock_ca "$2" "$3" "$4" "$5" "$6"',
            "probe",
            str(HERE / "mock-ca-readiness.sh"),
            host,
            str(port),
            str(ca),
            str(pid),
            mode,
        ]
        if sudo:
            cmd = [
                "sudo",
                "-n",
                "--preserve-env=http_proxy,https_proxy,HTTP_PROXY,HTTPS_PROXY,ALL_PROXY,all_proxy,no_proxy,NO_PROXY",
                *cmd,
            ]
        return subprocess.run(
            cmd,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
            timeout=8 if stalled else None,
        )

    def test_proxy_and_tls(self):
        for host in HOSTS:
            for mode in ("verify", "insecure"):
                for sudo in (False, True):
                    with self.subTest(host=host, mode=mode, sudo=sudo):
                        result = self.probe(
                            host,
                            self.server.server_port,
                            self.ca,
                            os.getpid(),
                            mode,
                            sudo,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.probe(
            HOSTS[0], self.server.server_port, "/dev/null", os.getpid(), "verify"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("category=tls", result.stderr)
        self.assertIn("state=alive", result.stderr)

    def test_closed_port_and_dead_process(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        dead = subprocess.Popen(["true"])
        dead.wait()
        result = self.probe(HOSTS[0], port, self.ca, dead.pid, "verify")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("category=connection", result.stderr)
        self.assertIn("state=dead", result.stderr)
        self.assertIn(f"{HOSTS[0]}:{port}", result.stderr)
        self.assertNotIn(self.env["https_proxy"], result.stderr)

    def test_stalled_peer_times_out(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(8)
            done = threading.Event()
            requests = []

            def stall():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(8)
                        with self.ctx.wrap_socket(conn, server_side=True) as tls:
                            request = tls.recv(4096)
                            requests.append(request)
                            if request.startswith(b"GET /dir "):
                                print(
                                    "stalled peer received GET /dir",
                                    file=sys.stderr,
                                    flush=True,
                                )
                            done.wait(10)
                except TimeoutError:
                    pass

            thread = threading.Thread(target=stall)
            thread.start()
            try:
                result = self.probe(
                    HOSTS[0],
                    listener.getsockname()[1],
                    self.ca,
                    os.getpid(),
                    "verify",
                    stalled=True,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("curl exit=28 category=timeout", result.stderr)
                self.assertIn("state=alive", result.stderr)
            finally:
                done.set()
                thread.join()
            self.assertTrue(requests and requests[0].startswith(b"GET /dir "))

    def test_original_probe_rejected_by_proxy(self):
        # Run the original curl command directly; its HTTPS CONNECT gets a 403.
        before = Handler.connect_requests
        result = subprocess.run(
            [
                "curl",
                "-ksf",
                "--resolve",
                f"{HOSTS[0]}:{self.server.server_port}:127.0.0.1",
                "--cacert",
                str(self.ca),
                f"https://{HOSTS[0]}:{self.server.server_port}/dir",
            ],
            env=self.env,
            capture_output=True,
            check=False,
        )
        # Curl releases report failed CONNECT as an HTTP or tunnel error.
        self.assertIn(result.returncode, (22, 56))
        self.assertEqual(Handler.connect_requests, before + 1)


if __name__ == "__main__":
    unittest.main()
