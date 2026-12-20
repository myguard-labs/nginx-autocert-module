#!/usr/bin/env bash
# Second argument is the extracted, verified package library directory.
check_link() {
  local deps lib=$2
  deps=$(ldd "$1") || return 1
  grep -F "libssl-myguard.so.4 => $lib/libssl-myguard.so.4 " <<<"$deps" || return 1
  grep -F "libcrypto-myguard.so.4 => $lib/libcrypto-myguard.so.4 " <<<"$deps" || return 1
  if grep -E 'lib(ssl|crypto)\.so' <<<"$deps"; then
    echo "unexpected system OpenSSL linkage: $1" >&2; return 1
  fi
}
