#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/pqc-package-controls.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/inputs" "$work/bin"
if PQC_PACKAGE_SOURCE_DIR="$work/inputs" bash "$root/ci/pqc/run-package.sh" >"$work/log" 2>&1; then
  echo 'missing package accepted' >&2; exit 1
fi
grep -q 'libssl-myguard4_' "$work/log"
printf 'changed\n' > "$work/inputs/libssl-myguard4_4.1.1+mtc.20261220-1myguard3~resolute_amd64.deb"
if LC_ALL=C PQC_PACKAGE_SOURCE_DIR="$work/inputs" bash "$root/ci/pqc/run-package.sh" >"$work/log" 2>&1; then
  echo 'changed package accepted' >&2; exit 1
fi
grep -q FAILED "$work/log" || { echo "changed package was not rejected by digest" >&2; exit 1; }
if grep -q downloading "$work/log"; then
  echo "offline input triggered download" >&2; exit 1
fi
# Exercise the exact checker using a deterministic loader report.
cat >"$work/bin/ldd" <<'SH'
#!/bin/sh
cat "$PQC_LINK_REPORT"
SH
chmod +x "$work/bin/ldd"
export PATH="$work/bin:$PATH" PQC_LINK_REPORT="$work/report"
lib=/verified/lib
# shellcheck source=ci/pqc/shared-link-check.sh
source "$root/ci/pqc/shared-link-check.sh"
printf '%s\n' "libssl-myguard.so.4 => $lib/libssl-myguard.so.4 (0x1)" "libcrypto-myguard.so.4 => $lib/libcrypto-myguard.so.4 (0x2)" >"$PQC_LINK_REPORT"
check_link unused "$lib" >"$work/log"
sed 's@/verified/lib/libssl@/wrong/lib/libssl@' "$PQC_LINK_REPORT" >"$work/wrong"
cp "$work/wrong" "$PQC_LINK_REPORT"
if check_link unused "$lib" >"$work/log" 2>&1; then
  echo 'wrong library path accepted' >&2; exit 1
fi
# Both expected libraries must not mask an additional system OpenSSL library.
for system_lib in libssl.so.3 libcrypto.so.3; do
  printf '%s\n' "libssl-myguard.so.4 => $lib/libssl-myguard.so.4 (0x1)" "libcrypto-myguard.so.4 => $lib/libcrypto-myguard.so.4 (0x2)" >"$PQC_LINK_REPORT"
  check_link unused "$lib" >"$work/log"
  printf '%s\n' "$system_lib => /usr/lib/$system_lib (0x3)" >>"$PQC_LINK_REPORT"
  if check_link unused "$lib" >"$work/log" 2>&1; then
    echo "mixed system library accepted: $system_lib" >&2; exit 1
  fi
  grep -q 'unexpected system OpenSSL linkage' "$work/log"
done
printf '%s\n' 'package input and linkage controls passed'
