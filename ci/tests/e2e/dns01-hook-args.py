#!/usr/bin/env python3
"""dns-01 hook arguments for a TXT value that starts with "-".

A loopback CA picks its token so that the value starts with a dash.  The hook
records its arguments and parses them with getopt: the default form must stay
<name> <value>, which getopt takes for options, and end_of_options must give
-- <name> <value>, which it reads correctly.  Run by dns01-exec-hook.sh.
"""

import base64
import hashlib
import itertools
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BIN = os.environ["SERVER_BIN"]
BUILD = Path(os.environ.get("NGX_BUILD_DIR", str(Path(BIN).parent.parent)))
MODULE = BUILD / "objs/ngx_http_autocert_module.so"
NAME = "dash.example.com"

HOOK = """#!{python}
import getopt, json, os, sys
try:
    parsed = getopt.gnu_getopt(sys.argv[1:], "v")[1]
except getopt.GetoptError as exc:
    parsed = str(exc)
out = sys.argv[0] + ".json"
with open(out + ".tmp", "w") as f:
    json.dump([sys.argv[1:], parsed], f)
os.rename(out + ".tmp", out)
"""


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def dash_token(jwk):
    """A token whose TXT value starts with "-", and that value."""
    members = {k: jwk[k] for k in ("crv", "e", "kty", "n", "x", "y") if k in jwk}
    canon = json.dumps(members, sort_keys=True, separators=(",", ":"))
    thumb = b64(hashlib.sha256(canon.encode()).digest())
    n = 0
    while True:
        token = f"dash-token-{n}"
        txt = b64(hashlib.sha256(f"{token}.{thumb}".encode()).digest())
        if txt.startswith("-"):
            return token, txt
        n += 1


class CA(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=None, location=None):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Replay-Nonce", f"nonce-{next(self.server.nonces)}")
        if location:
            self.send_header("Location", self.server.base + location)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        base = self.server.base
        if self.path == "/dir":
            self.reply(
                200,
                {
                    "newNonce": base + "/nonce",
                    "newAccount": base + "/acct",
                    "newOrder": base + "/order",
                },
            )
        else:
            self.reply(204 if self.path == "/nonce" else 404)

    do_HEAD = do_GET

    def do_POST(self):
        srv = self.server
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/acct":
            jwk = json.loads(unb64(json.loads(raw)["protected"]))["jwk"]
            srv.token, srv.txt = dash_token(jwk)
            self.reply(201, {"status": "valid"}, "/acct/1")
        elif self.path == "/order":
            self.reply(
                201,
                {
                    "status": "pending",
                    "finalize": srv.base + "/finalize",
                    "authorizations": [srv.base + "/authz"],
                },
                "/order/1",
            )
        elif self.path == "/authz":
            # "invalid" after the answer ends the order; the remove hook runs.
            state = "invalid" if srv.answered else "pending"
            challenge = {
                "type": "dns-01",
                "status": state,
                "token": srv.token,
                "url": srv.base + "/chal",
            }
            self.reply(200, {"status": state, "challenges": [challenge]})
        elif self.path == "/chal":
            srv.answered = True
            self.reply(200, {"type": "dns-01", "status": "pending"})
        else:
            self.reply(404)


def run_hooks(root, parameter):
    """Drive one order; return the TXT value and what both hooks recorded."""
    (root / "store").mkdir(mode=0o700)
    (root / "logs").mkdir()
    for hook in ("add", "remove"):
        (root / hook).write_text(HOOK.format(python=sys.executable))
        (root / hook).chmod(0o755)

    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        cwd=root,
        check=True,
        capture_output=True,
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(root / "ca.pem", root / "ca.key")
    ca = ThreadingHTTPServer(("127.0.0.1", 0), CA)
    ca.socket = ctx.wrap_socket(ca.socket, server_side=True)
    ca.base = f"https://127.0.0.1:{ca.server_address[1]}"
    ca.nonces, ca.answered, ca.txt = itertools.count(), False, None
    threading.Thread(target=ca.serve_forever, daemon=True).start()

    conf = root / "nginx.conf"
    conf.write_text(f"""load_module {MODULE};
user root;
daemon off;
pid {root}/nginx.pid;
error_log {root}/logs/error.log info;
events {{}}
http {{
    access_log off;
    autocert_ca {ca.base}/dir;
    autocert_ca_trusted_certificate {root}/ca.pem;
    autocert_store_path {root}/store;
    autocert_challenge dns-01;
    autocert_dns_hook_add {root}/add{parameter};
    autocert_dns_hook_remove {root}/remove{parameter};
    autocert_dns_propagation_delay 0;
    server {{
        listen unix:{root}/http.sock;
        server_name {NAME};
        autocert on;
    }}
}}
""")
    records = [root / "add.json", root / "remove.json"]
    server = subprocess.Popen([BIN, "-p", str(root), "-c", str(conf)])
    try:
        end = time.monotonic() + 40
        while not all(r.exists() for r in records):
            if server.poll() is not None or time.monotonic() > end:
                print((root / "logs/error.log").read_text()[-4000:])
                raise AssertionError("the hooks did not both run")
            time.sleep(0.05)
    finally:
        if server.poll() is None:
            server.terminate()
        server.wait(timeout=20)
        ca.shutdown()
        ca.server_close()
    return ca.txt, [json.loads(r.read_text()) for r in records]


def main():
    for parameter in ("", " end_of_options"):
        with tempfile.TemporaryDirectory(prefix="ac-dns01-args-") as tmp:
            txt, records = run_hooks(Path(tmp), parameter)
        assert txt.startswith("-"), txt
        values = [f"_acme-challenge.{NAME}", txt]
        for hook, (argv, parsed) in zip(("add", "remove"), records, strict=True):
            label = f"{hook}{parameter}"
            print(f"{label}: argv={argv} getopt={parsed}")
            if parameter:
                assert argv == ["--", *values], f"{label}: arguments {argv}"
                assert parsed == values, f"{label}: getopt read {parsed}"
            else:
                assert argv == values, f"{label}: arguments {argv}"
                assert parsed != values, f"{label}: no dash problem shown"
    print("OK dns-01 hook arguments, default and end_of_options")


if __name__ == "__main__":
    main()
