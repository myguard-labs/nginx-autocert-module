#!/usr/bin/env bash
#
# Opt-in live issuance against the Magnolia Insecure test CA
# (autocert_ca magnolia). That CA validates nothing, so the runner needs
# outbound HTTPS, with no public address, DNS records or port 80.
# The local certificate checks use Python 3 with the cryptography package.
#
# Each issued certificate then gets a real TLS handshake. What it must do
# depends on the TLS library, which is asked first (Python's ssl module, which
# must use the same libssl as the server; a mismatch fails the run):
#   accepts the MTC leaf - the server presents exactly that leaf
#   refuses it ("ca md too weak", OpenSSL without MTC support) - the handshake
#   ends in a TLS alert; reported as issued and NOT served, with a warning
#
# The service is best effort, so this script is not in run-all.sh. It skips
# (exit 0) when the directory is unreachable unless MAGNOLIA_STRICT=1.
#
# Inputs (env):
#   SERVER_BIN      - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR   - build dir holding objs/*.so (defaults to dir of SERVER_BIN)
#   MAGNOLIA_STRICT - 1 = fail instead of skip when the CA is unreachable
#   ISSUE_TIMEOUT   - seconds to wait for both certificates (default 180)
#   MAGNOLIA_RESOLV_CONF - resolver file (default /etc/resolv.conf)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
# shellcheck source=ci/tests/e2e/magnolia-origin.sh
. "$(dirname "${BASH_SOURCE[0]}")/magnolia-origin.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

DIRECTORY="https://acme.insecure.exp.magnolia-ca.dev/directory"
ISSUE_TIMEOUT="${ISSUE_TIMEOUT:-180}"
PORT="${PORT:-${AC_PORT_8443:-8443}}"

if ! directory_json=$(curl -fsS -m 15 "$DIRECTORY"); then
    if [ "${MAGNOLIA_STRICT:-0}" = 1 ]; then
        echo "::error::Magnolia directory unreachable: $DIRECTORY"
        exit 1
    fi
    echo "SKIP: Magnolia directory unreachable: $DIRECTORY"
    exit 0
fi

# nginx sends DNS queries directly; its resolver does not use libc NSS.
# Parse literal addresses only, so resolver file contents cannot inject config.
RESOLVERS=$(python3 - "${MAGNOLIA_RESOLV_CONF:-/etc/resolv.conf}" <<'PYTHON'
import ipaddress
import sys

try:
    with open(sys.argv[1], encoding="ascii") as config:
        addresses = []
        for line in config:
            fields = line.split("#", 1)[0].split(";", 1)[0].split()
            if len(fields) != 2 or fields[0] != "nameserver":
                continue
            if "%" in fields[1]:
                continue
            try:
                address = ipaddress.ip_address(fields[1])
            except ValueError:
                continue
            if address.is_unspecified:
                continue
            addresses.append(f"[{address}]" if address.version == 6 else str(address))
except (OSError, UnicodeError) as error:
    print(f"::error::cannot read resolver configuration: {error}", file=sys.stderr)
    sys.exit(1)
if not addresses:
    print("::error::no usable literal nameservers in resolver configuration", file=sys.stderr)
    sys.exit(1)
print(" ".join(addresses))
PYTHON
)

if ! python3 -c 'from cryptography import x509'; then
    echo "::error::Magnolia fixture requires Python 3 with cryptography"
    exit 1
fi

certificate_matches_profile() {
    # Text output is comma-separated even when a SAN value contains a comma.
    python3 - "$1" "$2" "$3" <<'PYTHON'
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

try:
    cert = x509.load_pem_x509_certificate(Path(sys.argv[1]).read_bytes())
    extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    key = cert.public_key()
except (OSError, ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
    sys.exit(1)

profile = sys.argv[3]
profile_matches = (
    (profile == "ec" and isinstance(key, ec.EllipticCurvePublicKey)
     and isinstance(key.curve, ec.SECP256R1))
    or (profile == "rsa" and isinstance(key, rsa.RSAPublicKey)
        and key.key_size == 2048)
)
sys.exit(0 if profile_matches and sys.argv[2] in
         extension.value.get_values_for_type(x509.DNSName) else 1)
PYTHON
}

# Prints "accepts" or "refuses" for this pair, at the library's own level.
library_verdict() {
    python3 - "$1" "$2" <<'PYTHON'
import ssl
import sys

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
try:
    context.load_cert_chain(sys.argv[1], sys.argv[2])
except ssl.SSLError as error:
    if error.reason != "CA_MD_TOO_WEAK":
        sys.exit(f"::error::TLS library cannot load {sys.argv[1]}: {error}")
    print("refuses")
else:
    print("accepts")
PYTHON
}

# check_handshake <port> <name> <chain> <key> <sigalgs>
# Sets HANDSHAKE to "served" or "refused"; fails when the server does not do
# what its library allows. The server may need a moment to load a new file.
check_handshake() {
    local verdict want got out try
    verdict=$(library_verdict "$3" "$4") || return 1
    want=$(openssl x509 -in "$3" -noout -fingerprint -sha256)
    for try in 1 2 3 4 5 6 7 8 9 10; do
        out=$(timeout 15 openssl s_client -connect "127.0.0.1:$1" \
            -servername "$2" -sigalgs "$5" </dev/null 2>&1) || true
        got=$(printf '%s\n' "$out" |
            openssl x509 -noout -fingerprint -sha256 2>/dev/null) || got=""
        if [ "$verdict" = accepts ] && [ "$got" = "$want" ]; then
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
        "$try handshakes the server sent ${got:-no certificate}"
    tail -n 15 <<<"$out"
    return 1
}

PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-magnolia.XXXXXX")
stop_server() {
    if [ -f "$PREFIX/logs/nginx.pid" ]; then
        "$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" -s stop \
            2>/dev/null || true
        sleep 0.5
    fi
}
trap 'stop_server; ac_rm_rf "$PREFIX"' EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
chmod 0700 "$PREFIX/store"

# A fresh random name per run keeps runs independent of each other.
NAME="ac-ci-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n').example.com"

cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
user root;
error_log $PREFIX/logs/error.log info;
# Only the debug level names the certificate URL (second-origin check below).
error_log $PREFIX/logs/debug.log debug;
pid $PREFIX/logs/nginx.pid;
events {}
http {
    resolver $RESOLVERS ipv6=off;   # the CA host is dual-stack; most runners lack IPv6
    autocert on;
    autocert_ca magnolia;
    autocert_renew_before 2d;
    autocert_store_path $PREFIX/store;
    autocert_key_type p256 rsa2048;
    server {
        listen $PORT ssl;
        server_name $NAME;
        autocert on;
    }
}
EOF

"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf"

dir="$PREFIX/store/$NAME"
deadline=$((SECONDS + ISSUE_TIMEOUT))
until [ -s "$dir/fullchain.pem" ] && [ -s "$dir/fullchain.rsa.pem" ]; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "::error::no certificates for $NAME after ${ISSUE_TIMEOUT}s"
        tail -n 40 "$PREFIX/logs/error.log"
        exit 1
    fi
    sleep 2
done

for kt in "" ".rsa"; do
    chain="$dir/fullchain$kt.pem"
    key="$dir/privkey$kt.pem"
    if ! count=$(grep -c 'BEGIN CERTIFICATE' "$chain") || [ "$count" -ne 1 ]; then
        echo "::error::$chain: expected 1 MTC leaf, found $count"; exit 1
    fi
    text=$(openssl x509 -in "$chain" -noout -text)
    profile=ec
    [ "$kt" = ".rsa" ] && profile=rsa
    if ! certificate_matches_profile "$chain" "$NAME" "$profile"; then
        echo "::error::$chain: SAN or $profile public-key profile mismatch"
        exit 1
    fi
    # Older OpenSSL prints the OID, a newer one may print the draft name.
    # Match the complete line and escape OID dots so punctuation is literal.
    grep -qxE '[[:blank:]]*Signature Algorithm: (1\.3\.6\.1\.5\.5\.7\.6\.67|id-alg-mtcProof)' \
        <<<"$text" || {
        echo "::error::$chain: not an MTC proof signature"; exit 1; }
    cert_pub=$(openssl x509 -in "$chain" -noout -pubkey)
    key_pub=$(openssl pkey -in "$key" -pubout)
    [ "$cert_pub" = "$key_pub" ] || {
        echo "::error::$chain does not match $key"; exit 1; }
    echo "✓ fullchain$kt.pem: MTC leaf for $NAME matches its key"
done

echo "✓✓ Magnolia live issuance (EC + RSA) verified"

not_served=0
for kt in "" ".rsa"; do
    sigalgs=ECDSA+SHA256
    [ "$kt" = ".rsa" ] && sigalgs=rsa_pss_rsae_sha256
    check_handshake "$PORT" "$NAME" "$dir/fullchain$kt.pem" \
        "$dir/privkey$kt.pem" "$sigalgs" || {
        tail -n 40 "$PREFIX/logs/error.log"; exit 1; }
    if [ "$HANDSHAKE" = served ]; then
        echo "✓ fullchain$kt.pem: served in a TLS handshake"
    else
        grep -q 'ca md too weak' "$PREFIX/logs/error.log" || {
            echo "::error::handshake refused without the reason in the log"
            tail -n 40 "$PREFIX/logs/error.log"; exit 1; }
        echo "::warning::fullchain$kt.pem: issued but NOT served; this TLS" \
            "library refuses the MTC leaf (ca md too weak)"
        not_served=$((not_served + 1))
    fi
done
echo "Magnolia handshakes: $((2 - not_served)) served, $not_served refused" \
    "by the TLS library"

# Report a needless second-origin allowance; never fail the issuance for it.
if renewal_info=$(python3 -c \
    'import json,sys; print(json.load(sys.stdin).get("renewalInfo", ""))' \
    <<<"$directory_json") &&
    sed -n 's/.*order valid, certificate URL "\([^"]*\)".*/\1/p' \
        "$PREFIX/logs/debug.log" >"$PREFIX/logs/cert-urls"; then
    mapfile -t cert_urls <"$PREFIX/logs/cert-urls"
    magnolia_origin_check "$DIRECTORY" "$renewal_info" "${cert_urls[@]}"
else
    echo "::warning::second-origin allowance not checked: unreadable directory or log"
fi
