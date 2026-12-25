#!/usr/bin/env python3
"""win32 dns-01 hook-timeout reset, driven for real (windows-build.yml).

The add hook outlives autocert_dns_hook_timeout and is terminated with its
child; the cleanup remove hook then exits 0.  On win32 the hook result reads
order->dns_hook_timed_out, so without the reset before the spawn the good
remove hook is reported as "hook failed (exit 0)".

The remove hook is configured with end_of_options, so the run also checks the
arguments of both forms as CreateProcessW delivers them.

Loopback Pebble only; the order dies before any validation.  --runner wine
runs the same checks on a MinGW cross build.
"""

import argparse
import glob
import os
import re
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request

NAME = "dnshooktimeout.example.com"
CA_PORT = 14020
MGMT_PORT = 15020
HTTP_PORT = 5022
# Also bounds the remove hook, so leave room for a slow process start.
HOOK_TIMEOUT = 10


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def write(path, text):
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(text)


def wait_for(what, check, proc, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return
        if proc.poll() is not None:
            raise AssertionError(f"{what}: process exited {proc.returncode}")
        time.sleep(0.2)
    raise AssertionError(f"timed out after {seconds}s waiting for {what}")


def ca_up():
    try:
        urllib.request.urlopen(
            f"https://127.0.0.1:{CA_PORT}/dir",
            timeout=2,
            context=ssl._create_unverified_context(),  # readiness probe only
        ).close()
        return True
    except OSError:
        return False


def check(log, events):
    lines = log.splitlines()
    timeouts = [x for x in lines if "autocert: dns-01 hook timed out after" in x]
    failed = [x for x in lines if "autocert: dns-01 hook failed" in x]
    removes = [x for x in lines if "autocert: dns-01 exec remove hook" in x]

    assert not any("hook failed (exit 0)" in x for x in failed), (
        "the remove hook exited 0 but was reported failed: the add hook's "
        "timeout leaked into it (dns_hook_timed_out was not reset)"
    )
    assert len(timeouts) == 1, f"expected 1 timeout line, got {len(timeouts)}"
    assert len(failed) == 1 and "hook failed (exit 1)" in failed[0], (
        f"expected only the terminated add hook to fail, got {failed}"
    )
    assert len(removes) == 1, f"expected 1 remove hook run, got {len(removes)}"
    assert events == ["add start", "remove add=dead child=dead"], (
        f"unexpected hook events: {events}"
    )


def check_args(log, add, remove):
    published = re.search(r'publish TXT (\S+) = "([^"]+)"', log)
    assert published, "no published TXT value in the log"
    record = list(published.groups())
    assert add == record, f"default hook arguments: {add}"
    assert remove == ["--", *record], f"end_of_options arguments: {remove}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--nginx", required=True)
    p.add_argument("--pebble", required=True, help="binary, or its unpacked dir")
    p.add_argument("--certs", required=True, help="ca.pem, pebble-{cert,key}.pem")
    p.add_argument("--hook-exe", required=True)
    p.add_argument("--work", required=True)
    p.add_argument("--runner", default="", help="e.g. wine")
    a = p.parse_args()

    work = os.path.abspath(a.work)
    nginx = os.path.abspath(a.nginx)
    certs = os.path.abspath(a.certs).replace("\\", "/")
    pebble_bin = os.path.abspath(a.pebble)
    if os.path.isdir(pebble_bin):
        found = glob.glob(os.path.join(pebble_bin, "**", "pebble*.exe"), recursive=True)
        assert found, f"no pebble*.exe under {pebble_bin}"
        pebble_bin = found[0]
    run = [a.runner] if a.runner else []
    # nginx.exe wants a drive letter; wine maps the host root to Z:.
    win = ("Z:" if a.runner else "") + work.replace("\\", "/")

    shutil.rmtree(work, ignore_errors=True)
    for sub in ("conf", "logs", "temp", "hooks"):
        os.makedirs(os.path.join(work, sub))
    for hook in ("add.exe", "remove.exe"):
        shutil.copy(a.hook_exe, os.path.join(work, "hooks", hook))
    shutil.copy(os.path.join(certs, "ca.pem"), os.path.join(work, "ca.pem"))

    write(
        os.path.join(work, "pebble.json"),
        '{"pebble": {'
        f'"listenAddress": "127.0.0.1:{CA_PORT}",'
        f'"managementListenAddress": "127.0.0.1:{MGMT_PORT}",'
        f'"certificate": "{certs}/pebble-cert.pem",'
        f'"privateKey": "{certs}/pebble-key.pem",'
        '"httpPort": 5002, "tlsPort": 5998, "ocspResponderURL": "",'
        '"externalAccountBindingRequired": false}}\n',
    )
    write(
        os.path.join(work, "conf", "nginx.conf"),
        f"""error_log logs/error.log info;
events {{}}
http {{
    autocert on;
    autocert_contact admin@example.com;
    autocert_ca https://127.0.0.1:{CA_PORT}/dir;
    autocert_ca_trusted_certificate "{win}/ca.pem";
    autocert_store_path "{win}/store";
    autocert_challenge dns-01;
    autocert_dns_hook_add "{win}/hooks/add.exe";
    autocert_dns_hook_remove "{win}/hooks/remove.exe" end_of_options;
    autocert_dns_propagation_delay 0;
    autocert_dns_hook_timeout {HOOK_TIMEOUT};
    server {{
        listen 127.0.0.1:{HTTP_PORT};
        server_name {NAME};
        autocert on;
    }}
}}
""",
    )

    ngx = [*run, nginx, "-p", win, "-c", "conf/nginx.conf"]
    error_log = os.path.join(work, "logs", "error.log")
    events_log = os.path.join(work, "hooks", "events.log")
    pebble_log = os.path.join(work, "pebble.log")
    procs = []
    ok = False

    try:
        with open(pebble_log, "wb") as out:
            pebble = subprocess.Popen(
                [
                    pebble_bin,
                    "-config",
                    os.path.join(work, "pebble.json"),
                    "-strict",
                ],
                env={**os.environ, "PEBBLE_WFE_NONCEREJECT": "0"},
                stdout=out,
                stderr=subprocess.STDOUT,
            )
        procs.append(pebble)
        wait_for("Pebble", ca_up, pebble, 30)

        subprocess.run([*ngx, "-t"], check=True, timeout=60)
        # nginx does not daemonize on win32
        master = subprocess.Popen(ngx)
        procs.append(master)

        # Logged only after the cleanup remove hook has been judged.
        done = f'autocert: ACME order failed for "{NAME}"'
        wait_for(
            "the order to fail",
            lambda: done in read(error_log),
            master,
            HOOK_TIMEOUT + 60,
        )
        check(read(error_log), read(events_log).splitlines())
        check_args(
            read(error_log),
            read(os.path.join(work, "hooks", "add.exe.args")).splitlines(),
            read(os.path.join(work, "hooks", "remove.exe.args")).splitlines(),
        )
        ok = True

    finally:
        if len(procs) == 2:
            try:
                subprocess.run([*ngx, "-s", "stop"], timeout=30)
                procs[1].wait(timeout=10)
            except subprocess.TimeoutExpired:
                print("nginx did not stop; killing")
            if procs[1].poll() is None and os.name == "nt":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(procs[1].pid)])
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        if not ok:
            for path in (error_log, events_log, pebble_log):
                print(f"== {path} ==")
                print("\n".join(read(path).splitlines()[-60:]))

    print("OK add hook timed out and was killed with its child; remove hook succeeded")


if __name__ == "__main__":
    sys.exit(main())
