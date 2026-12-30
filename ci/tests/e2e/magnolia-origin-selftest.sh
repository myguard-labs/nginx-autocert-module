#!/usr/bin/env bash
#
# Self-test for magnolia-origin.sh with one-origin and two-origin fixtures.

set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/tests/e2e/magnolia-origin.sh
. "$here/magnolia-origin.sh"

fail=0
dir=https://acme.insecure.exp.magnolia-ca.dev/directory
one=https://acme.insecure.exp.magnolia-ca.dev
two=https://insecure.exp.magnolia-ca.dev

# expect LABEL WANT RENEWAL_INFO_URL [CERTIFICATE_URL...]
expect() {
    local label=$1 want=$2 out rc
    shift 2
    out=$(magnolia_origin_check "$dir" "$@")
    rc=$?
    case "$out" in
        "second-origin allowance $two is still needed") got=needed ;;
        "::warning::second-origin allowance $two is not used by the certificate and renewalInfo URLs;"*) got=needless ;;
        "::warning::second-origin allowance not checked"*) got=unchecked ;;
        *) got=unknown ;;
    esac
    if [ "$rc" -eq 0 ] && [ "$got" = "$want" ]; then
        echo "PASS: $label"
    else
        echo "FAIL: $label: want $want, got $got (status $rc): $out" >&2
        fail=1
    fi
}

expect "one origin" needless "$one/renewal-info" "$one/certificate/1"
expect "one origin, no renewalInfo" needless "" "$one/certificate/1"
expect "one origin, port 443 and upper case" needless \
    "$one:443/renewal-info" "HTTPS://ACME.insecure.exp.magnolia-ca.dev/certificate/1"
expect "two origins" needed "$two/renewal-info" "$two/certificate/1"
expect "two origins, certificate only" needed "$one/renewal-info" "$two/certificate/1"
expect "two origins, renewalInfo only" needed "$two/renewal-info" "$one/certificate/1"
expect "two origins, second certificate" needed "" \
    "$one/certificate/1" "$two:443/certificate/2"
expect "another port is not the allowance" needless "" "$two:8443/certificate/1"
expect "no certificate URL" unchecked "$two/renewal-info"

exit "$fail"
