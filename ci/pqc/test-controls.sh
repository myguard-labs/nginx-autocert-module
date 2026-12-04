#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
scratch=$(mktemp -d "$root/.pqc-controls.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
printf 'fixture\n' >"$scratch/source"
sha=$(sha256sum "$scratch/source" | cut -d ' ' -f1)
fetch="$root/.github/scripts/fetch-verify.sh"
bash "$fetch" "file://$scratch/source" "$sha" "$scratch/download"
if bash "$fetch" "file://$scratch/source" \
  0000000000000000000000000000000000000000000000000000000000000000 \
  "$scratch/download" >"$scratch/error" 2>&1; then
  echo 'incorrect pin unexpectedly accepted' >&2
  exit 1
fi
grep -q 'sha256 MISMATCH' "$scratch/error"
space_root="$scratch/checkout with spaces"
mkdir -p "$space_root/ci/pqc"
cp -- "$root/ci/pqc/run.sh" "$space_root/ci/pqc/run.sh"
rc=0
PQC_JOBS=1 bash "$space_root/ci/pqc/run.sh" >"$scratch/error" 2>&1 || rc=$?
test "$rc" -eq 2
grep -q 'PQC fixture requires a checkout path without whitespace' "$scratch/error"
test ! -e "$space_root/.pqc-build"
for jobs in 0 9 bad; do
  if PQC_JOBS="$jobs" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
    echo "invalid PQC_JOBS accepted: $jobs" >&2
    exit 1
  fi
  grep -q 'PQC_JOBS must be between 1 and 8' "$scratch/error"
done
mkdir "$scratch/offline"
if PQC_SOURCE_DIR="$scratch/offline" bash "$root/ci/pqc/run.sh" >"$scratch/error" 2>&1; then
  echo 'missing offline inputs unexpectedly accepted' >&2
  exit 1
fi
grep -q 'openssl.tar.gz' "$scratch/error"
for source in openssl ietf nginx; do
  cp "$scratch/source" "$scratch/offline/$source.tar.gz"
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
echo 'pin, checkout path, offline input and build-parallelism controls passed'
