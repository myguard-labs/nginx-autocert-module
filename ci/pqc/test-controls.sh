#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d "$root/.pqc-controls.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
printf 'fixture\n' >"$scratch/source #percent%"
sha=$(cd "$scratch" && sha256sum 'source #percent%' | cut -d ' ' -f1)
fetch="$root/.github/scripts/fetch-verify.sh"
source_url=$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).as_uri())' "$scratch/source #percent%")
(cd "$scratch" && bash "$fetch" "$source_url" "$sha" download)
if (cd "$scratch" && bash "$fetch" "$source_url" \
  0000000000000000000000000000000000000000000000000000000000000000 \
  download) >"$scratch/error" 2>&1; then
  echo 'incorrect pin unexpectedly accepted' >&2
  exit 1
fi
grep -q 'sha256 MISMATCH' "$scratch/error"
if (cd "$scratch" && bash "$fetch" "$source_url" - harvest nginx) >"$scratch/error" 2>&1; then
  echo 'a digest was taken from a local file' >&2
  exit 1
fi
grep -q 'a digest is required' "$scratch/error"
python3 "$root/ci/pqc/test-shards.py"
for shard in 0/3 4/3 1 bad; do
  if PQC_SHARD="$shard" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
    echo "invalid PQC_SHARD accepted: $shard" >&2
    exit 1
  fi
  grep -q 'PQC_SHARD must be K/N' "$scratch/error"
done
for jobs in 0 9 bad; do
  if PQC_JOBS="$jobs" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
    echo "invalid PQC_JOBS accepted: $jobs" >&2
    exit 1
  fi
  grep -q 'PQC_JOBS must be between 1 and 8' "$scratch/error"
done
mkdir "$scratch/offline"
unicode_root="$scratch/checkout-café"
mkdir -p "$unicode_root/ci/pqc" "$unicode_root/.github"
cp -- "$root/ci/pqc/run.sh" "$unicode_root/ci/pqc/run.sh"
cp -- "$root/.github/versions.env" "$unicode_root/.github/versions.env"
rc=0
PQC_SOURCE_DIR="$scratch/offline" bash "$unicode_root/ci/pqc/run.sh" >"$scratch/error" 2>&1 || rc=$?
test "$rc" -ne 0
grep -q 'openssl.tar.gz' "$scratch/error"
test -z "$(find "$unicode_root" -maxdepth 1 -name '.pqc-build*' -print -quit)"
if PQC_SOURCE_DIR="$scratch/offline" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
  echo 'missing offline inputs unexpectedly accepted' >&2
  exit 1
fi
grep -q 'openssl.tar.gz' "$scratch/error"
if grep -q 'downloading:' "$scratch/error"; then
  echo 'missing offline inputs triggered a network fallback' >&2
  exit 1
fi
for source in openssl ietf nginx; do
  cp "$scratch/source #percent%" "$scratch/offline/$source.tar.gz"
done
if PQC_SOURCE_DIR="$scratch/offline" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
  echo 'incorrect offline inputs unexpectedly accepted' >&2
  exit 1
fi
grep -q 'FAILED' "$scratch/error"
if grep -q 'downloading:' "$scratch/error"; then
  echo 'invalid offline inputs triggered a network fallback' >&2
  exit 1
fi
# Checkout whitespace/punctuation and TMPDIR must not affect the build path or
# offline mode.
offline_root="$scratch/checkout #café\\offline"
mkdir -p "$offline_root/ci/pqc" "$offline_root/.github/scripts" "$scratch/bin"
cp "$root/ci/pqc/run.sh" "$offline_root/ci/pqc/run.sh"
cp "$root/.github/versions.env" "$offline_root/.github/versions.env"
python3 - "$offline_root" "$sha" <<'PY'
import pathlib, re, sys
root, sha = pathlib.Path(sys.argv[1]), sys.argv[2]
runner = root / 'ci/pqc/run.sh'
text = runner.read_text()
text = re.sub(r'^(openssl_sha|ietf_sha)=[0-9a-f]{64}$',
              lambda m: m.group(1) + '=' + sha, text, flags=re.MULTILINE)
runner.write_text(text)
versions = root / '.github/versions.env'
text = re.sub(r'^NGINX_VERSION_SHA256=.*$', 'NGINX_VERSION_SHA256=' + sha,
              versions.read_text(), flags=re.MULTILINE)
versions.write_text(text)
PY
# The variables must expand when the generated stubs run, not here.
# shellcheck disable=SC2016
printf '#!/bin/sh\ntouch "$PQC_FETCH_CALLED"\nexit 1\n' >"$offline_root/.github/scripts/fetch-verify.sh"
# shellcheck disable=SC2016
printf '#!/bin/sh\nwhile [ "$1" != -C ]; do shift; done\nshift\ndirname "$1" >"$PQC_TAR_CALLED"\nexit 1\n' >"$scratch/bin/tar"
chmod +x "$scratch/bin/tar"
mkdir "$scratch/empty"
if PQC_FETCH_CALLED="$scratch/fetch-called" PQC_SOURCE_DIR="$scratch/empty" \
  bash "$offline_root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
  echo 'missing offline inputs unexpectedly accepted' >&2
  exit 1
fi
grep -q 'openssl.tar.gz' "$scratch/error"
test ! -e "$scratch/fetch-called"
if TMPDIR="$offline_root" PATH="$scratch/bin:$PATH" PQC_FETCH_CALLED="$scratch/fetch-called" \
  PQC_TAR_CALLED="$scratch/tar-called" PQC_SOURCE_DIR="$scratch/offline" \
  bash "$offline_root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
  echo 'stub extraction unexpectedly succeeded' >&2
  exit 1
fi
test -e "$scratch/tar-called"
build_path=$(cat "$scratch/tar-called")
[[ "$build_path" =~ ^/tmp/pqc-build\.[[:alnum:]]{8}$ ]]
test ! -e "$build_path"
test ! -e "$scratch/fetch-called"
PYTHONDONTWRITEBYTECODE=1 python3 - "$root/ci/pqc/acme-fixture.py" "$scratch" <<'PY'
import importlib.util
import json
import pathlib
import subprocess
import sys
import threading
from http.server import HTTPServer
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('fixture', sys.argv[1])
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
with patch.object(fixture.subprocess, 'run', side_effect=subprocess.TimeoutExpired('openssl', 30)) as run:
    try:
        fixture.openssl('version')
    except subprocess.TimeoutExpired:
        assert run.call_args.kwargs['timeout'] == 30
    else:
        raise AssertionError('OpenSSL timeout was not propagated')
path = pathlib.Path(sys.argv[2]) / 'caf\u00e9'
path.mkdir()
with patch.object(fixture, 'openssl', return_value=b''):
    ca = fixture.Authority(path)
assert 'database = index\n' in ca.config.read_text(encoding='utf-8')
ca.order = {'certificate': None}
def timeout_issue(_csr):
    raise subprocess.TimeoutExpired('openssl', 30)

ca.issue = timeout_issue
server = HTTPServer(('127.0.0.1', 0), fixture.Handler)
server.authority = ca
thread = threading.Thread(target=server.serve_forever)
thread.start()
try:
    client = fixture.Client(f'http://127.0.0.1:{server.server_port}')
    status, _, body = client.request('/finalize', {'csr': 'YQ=='})
    assert status == 500 and json.loads(body)['error'] == 'OpenSSL timed out'
    del ca.issue
    failure = subprocess.CalledProcessError(1, 'openssl')
    # A CSR that OpenSSL rejects is the client's fault; a failed signature is not.
    with patch.object(fixture, 'openssl', side_effect=failure):
        status, _, body = client.request('/finalize', {'csr': 'YQ=='})
    assert status == 400 and json.loads(body)['error'] == 'malformed request'
    with (
        patch.object(fixture, 'openssl', side_effect=[b'', failure]) as run,
        patch.object(fixture, 'has_algorithm', return_value=True),
    ):
        status, _, body = client.request('/finalize', {'csr': 'YQ=='})
    assert run.call_count == 2
    assert status == 500 and json.loads(body)['error'] == 'OpenSSL failed'
finally:
    server.shutdown()
    thread.join()
    server.server_close()
PY
PYTHONDONTWRITEBYTECODE=1 python3 "$root/ci/pqc/test-ca-paths.py"
echo 'pin, checkout path, offline input and build-parallelism controls passed'
