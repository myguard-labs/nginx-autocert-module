#!/usr/bin/env bash
#
# The TLS handshake check of magnolia-live.sh; magnolia-handshake-selftest.sh
# covers it. The sourcing script defines library_verdict().

# handshake_completed <s_client output>
# The certificate and the cipher are also printed when the handshake fails after
# them. "DONE" follows only when s_client got to its input, so after a complete
# handshake. The exit status can be nonzero then as well.
handshake_completed() {
    grep -qE '^New, .*, Cipher is [^(]' <<<"$1" && grep -qx 'DONE' <<<"$1"
}

# check_handshake <port> <name> <chain> <key> <sigalgs>
# Sets HANDSHAKE to "served" or "refused"; fails when the server does not do
# what its library allows. The server may need a moment to load a new file.
# shellcheck disable=SC2034  # HANDSHAKE is read by the sourcing script
check_handshake() {
    local verdict want got out try
    verdict=$(library_verdict "$3" "$4") || return 1
    want=$(openssl x509 -in "$3" -noout -fingerprint -sha256)
    for try in 1 2 3 4 5 6 7 8 9 10; do
        out=$(timeout 15 openssl s_client -connect "127.0.0.1:$1" \
            -servername "$2" -sigalgs "$5" </dev/null 2>&1) || true
        got=$(printf '%s\n' "$out" |
            openssl x509 -noout -fingerprint -sha256 2>/dev/null) || got=""
        if [ "$verdict" = accepts ] && [ "$got" = "$want" ] &&
            handshake_completed "$out"; then
            HANDSHAKE=served
            return 0
        fi
        if [ "$verdict" = refuses ] && [ -z "$got" ] &&
            grep -q 'alert' <<<"$out"; then
            HANDSHAKE=refused
            return 0
        fi
        sleep 2
    done
    echo "::error::$3: the library $verdict this certificate, but after" \
        "$try handshakes none ended as expected; the last one showed" \
        "${got:-no certificate}"
    tail -n 15 <<<"$out"
    return 1
}
