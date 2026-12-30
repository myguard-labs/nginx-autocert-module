#!/usr/bin/env bash
#
# Self-test for magnolia-handshake.sh against a local openssl s_server.

set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$here/prefix-guard.sh"
# shellcheck source=ci/tests/e2e/magnolia-handshake.sh
. "$here/magnolia-handshake.sh"

fail=0
server=
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ac-handshake.XXXXXX") || exit 1
stop_server() {
    [ -z "$server" ] || { kill "$server" && wait "$server"; } 2>/dev/null
    server=
}
trap 'stop_server; ac_rm_rf "$tmp"' EXIT

for name in ours other; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$tmp/$name.key" -out "$tmp/$name.pem" -subj "/CN=$name" \
        -days 2 2>/dev/null || { echo "FAIL: no test certificate" >&2; exit 1; }
done

# check_handshake calls these two: the verdict is given, retries do not wait.
library_verdict() { echo "$library"; }
sleep() { :; }

# expect LABEL WANT VERDICT SIGALGS SERVED_CERTIFICATE [S_SERVER_OPTION...]
expect() {
    local label=$1 want=$2 library=$3 sigalgs=$4 cert=$5 port="" got out
    shift 5
    openssl s_server -accept 127.0.0.1:0 -www -cert "$tmp/$cert.pem" \
        -key "$tmp/$cert.key" "$@" >"$tmp/server.log" 2>&1 &
    server=$!
    for _ in $(seq 100); do
        port=$(sed -n 's/^ACCEPT .*:\([0-9]*\)$/\1/p' "$tmp/server.log")
        [ -z "$port" ] || break
        command sleep 0.1
    done
    HANDSHAKE=
    if [ -z "$port" ]; then
        got="no server"
    elif check_handshake "$port" localhost "$tmp/ours.pem" "$tmp/ours.key" \
        "$sigalgs" >"$tmp/out" 2>&1; then
        got=$HANDSHAKE
    elif grep -q '^::error::' "$tmp/out"; then
        got=failed
    else
        got=broken
    fi
    stop_server
    if [ "$got" = "$want" ]; then
        echo "PASS: $label"
    else
        out=$(cat "$tmp/server.log" "$tmp/out" 2>/dev/null)
        echo "FAIL: $label: want $want, got $got: $out" >&2
        fail=1
    fi
}

expect "TLS 1.3" served accepts ECDSA+SHA256 ours -tls1_3
expect "TLS 1.2" served accepts ECDSA+SHA256 ours -tls1_2
expect "another certificate" failed accepts ECDSA+SHA256 other
# The server wants a client certificate, which it asks for after its own: the
# client prints that and the cipher, and then gets an alert.
expect "failed after the certificate" failed accepts ECDSA+SHA256 ours \
    -tls1_2 -Verify 1
expect "refused with an alert" refused refuses rsa_pss_rsae_sha256 ours
expect "refused by the library, but served" failed refuses ECDSA+SHA256 ours

exit "$fail"
