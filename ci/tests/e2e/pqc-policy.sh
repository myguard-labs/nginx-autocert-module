#!/usr/bin/env bash
# Config-only PQC policy checks against the linked nginx/Angie module.
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
load_module=
if [ "${PQC_POLICY_STATIC:-0}" != 1 ]; then
    HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
    test -f "$HTTP_SO"
    load_module="load_module \"$HTTP_SO\";"
fi

PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-pqc-policy.XXXXXX")
trap 'ac_rm_rf "$PREFIX"' EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/store"
chmod 0700 "$PREFIX/store"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PREFIX/key.pem" -out "$PREFIX/cert.pem" -days 1 \
    -subj /CN=static.example.test > "$PREFIX/logs/openssl.log" 2>&1
PORT="${AC_PORT_8443:-8443}"
CONF="$PREFIX/nginx.conf"
LOG="$PREFIX/logs/error.log"
checks_run=0

check() {
    local label="$1" verdict="$2" body="$3" rc=0 want
    shift 3
    if [ -n "${PQC_POLICY_CASE:-}" ] && [ "$PQC_POLICY_CASE" != "$label" ]; then
        return
    fi
    checks_run=$((checks_run + 1))
    : > "$LOG"
    cat > "$CONF" <<EOF
$load_module
error_log $LOG notice;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_store_path $PREFIX/store;
$body
}
EOF
    "$SERVER_BIN" -t -p "$PREFIX" -c "$CONF" > "$PREFIX/output" 2>&1 || rc=$?
    if { [ "$verdict" = accept ] && [ "$rc" -ne 0 ]; } ||
       { [ "$verdict" = reject ] && [ "$rc" -eq 0 ]; }; then
        printf 'FAIL %s: expected %s, nginx -t exited %s\n' "$label" "$verdict" "$rc"
        cat "$PREFIX/output" "$LOG"
        exit 1
    fi
    for want in "$@"; do
        case "$want" in
            regex:*) grep -Eq -- "${want#regex:}" "$PREFIX/output" "$LOG" && continue ;;
            *) grep -Fq -- "$want" "$PREFIX/output" "$LOG" && continue ;;
        esac
        printf 'FAIL %s: missing %s\n' "$label" "$want"
        cat "$PREFIX/output" "$LOG"
        exit 1
    done
    printf 'PASS %s (%s)\n' "$label" "$verdict"
}

static="ssl_certificate $PREFIX/cert.pem; ssl_certificate_key $PREFIX/key.pem;"
managed="listen $PORT ssl; server_name managed.example.test;"
tls_status='(hybrid-groups-configured|unchanged\((backend-algorithms-unavailable|early-sni-hook-unavailable)\))'
acme_fallback='classic('
if [ "${PQC_POLICY_LEGACY:-0}" = 1 ]; then
    tls_status='unchanged\(backend-algorithms-unavailable\)'
    acme_fallback='classic(backend-algorithms-unavailable)'
elif [ "${PQC_POLICY_HYBRID:-0}" = 1 ]; then
    tls_status='hybrid-groups-configured'
fi

check_count() {
    if [ "$checks_run" -eq 0 ]; then
        printf 'Unknown PQC policy check %s\n' "${PQC_POLICY_CASE:-}" >&2
        exit 1
    fi
}

# The pinned standalone test build has HTTP/3 and the strict TLS backend.
if [ "${PQC_POLICY_QUIC:-0}" = 1 ]; then
    quic="listen 127.0.0.1:$PORT quic;"
    tcp="listen 127.0.0.1:$PORT ssl;"
    strict='server_name strict.example.test; autocert_pqc require;'
    refused='"autocert_pqc require" cannot be enforced for server "strict.example.test" on QUIC listener'
    check quic-only-require reject "$static server { $quic $strict }" \
        "$refused \"127.0.0.1:$PORT\""
    check quic-mixed-require reject "$static server { $tcp $quic $strict }" \
        "$refused \"127.0.0.1:$PORT\""
    check quic-ipv6-require reject "$static
        server { listen [::1]:$PORT quic; $strict }" "$refused \"[::1]:$PORT\""
    check quic-ipv6-wildcard-require reject "$static
        server { listen [::]:$PORT quic ipv6only=off; $strict }" "$refused \"[::]:$PORT\""
    check quic-shared-inherited-require reject "$static autocert_pqc require;
        server { listen $PORT quic default_server; server_name auto.example.test;
                 autocert_pqc auto; }
        server { listen $PORT quic; server_name strict.example.test; }" "$refused \"0.0.0.0:$PORT\""
    check quic-auto accept "$static
        server { $quic server_name auto.example.test; autocert_pqc auto; }" \
        'pqc server "auto.example.test" mode=auto'
    check quic-unmanaged-require accept "$static
        server { $quic $strict autocert off; }" 'test is successful'
    check quic-separate-transport accept "$static
        server { $tcp $quic server_name auto.example.test; autocert_pqc auto; }
        server { $tcp $strict }" \
        'pqc server "strict.example.test" mode=require' \
        'full managed HTTP TLS handshakes over TCP' \
        'pqc server "auto.example.test" mode=auto'
    check_count
    exit 0
fi

check default-auto accept "$static server { $managed }" \
    'pqc server "managed.example.test" mode=auto tls=unchanged(hybrid-opt-in-off) acme=' \
    "pqc CA group 1 mode=auto acme=$acme_fallback"
check explicit-auto accept "$static server { $managed autocert_pqc auto; }" \
    'pqc server "managed.example.test" mode=auto tls=unchanged(hybrid-opt-in-off) acme='
check server-hybrid accept "$static autocert_pqc auto;
    server { $managed autocert_pqc hybrid; }" \
    "regex:pqc server \"managed[.]example[.]test\" mode=hybrid tls=$tls_status acme=" \
    "pqc CA group 1 mode=auto acme=$acme_fallback"
check hybrid-group-reason accept "$static server { $managed autocert_pqc hybrid;
    autocert_ca https://custom.example.test/directory; }" \
    'pqc CA group 1 mode=auto acme=classic(custom-ca-unqualified)'
check inherited-hybrid accept "$static autocert_pqc hybrid;
    server { $managed }
    server { listen $PORT ssl; server_name native.example.test; autocert_pqc auto; }
    server { listen $PORT ssl; server_name off.example.test; autocert_pqc off; }" \
    "regex:pqc server \"managed[.]example[.]test\" mode=hybrid tls=$tls_status acme=" \
    'pqc server "native.example.test" mode=auto tls=unchanged(hybrid-opt-in-off) acme=' \
    'pqc server "off.example.test" mode=off tls=disabled acme=disabled' \
    'pqc CA group 1 mode=auto+off acme=classic('

check server-hybrid-over-off accept "$static autocert_pqc off;
    server { $managed autocert_pqc hybrid; }" \
    'pqc server "managed.example.test" mode=hybrid'

old='"autocert_pqc_prefer_hybrid" directive is replaced by "autocert_pqc hybrid;"'
for value in ' on' ' off' ''; do
    check "old-http-directive$value" reject \
        "$static autocert_pqc_prefer_hybrid$value; server { $managed }" "$old"
    check "old-server-directive$value" reject \
        "$static server { $managed autocert_pqc_prefer_hybrid$value; }" "$old"
done
check mixed-vhosts-and-cas accept "$static
    autocert_pqc off;
    server { listen $PORT ssl; server_name inherited.example.test; }
    server { listen $PORT ssl; server_name override.example.test; autocert_pqc auto; }
    server { listen $PORT ssl; server_name custom.example.test; autocert_pqc auto;
             autocert_ca https://custom.example.test/directory; }
    server { listen $PORT ssl; server_name staging.example.test; autocert_ca letsencrypt-staging; }
    server { listen $PORT ssl; server_name static.example.test; autocert off;
             autocert_pqc require; }" \
    'pqc server "inherited.example.test" mode=off tls=disabled acme=disabled' \
    'pqc server "override.example.test" mode=auto tls=unchanged(hybrid-opt-in-off) acme=' \
    'acme=classic(custom-ca-unqualified)' \
    'pqc CA group 1 mode=auto+off acme=classic(' \
    'pqc CA group 2 mode=auto acme=classic(custom-ca-unqualified)' \
    'pqc CA group 3 mode=off acme=disabled' \
    '4 name(s) enabled for issuance across 3 CA(s)'
check shared-ca-auto-first accept "$static
    server { $managed }
    server { listen $PORT ssl; server_name off.example.test; autocert_pqc off; }" \
    'pqc CA group 1 mode=auto+off acme=classic('
check same-ca-catch-all-auto accept "$static
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name \"\"; autocert_pqc auto;
             autocert_ca_trusted_certificate $PREFIX/unused-ca.pem; }" \
    'pqc CA group 1 mode=auto+off acme=classic(' \
    '1 name(s) enabled for issuance across 1 CA(s)'
check distinct-unused-ca-catch-all accept "$static
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name \"\"; autocert_pqc auto;
             autocert_ca https://unused.example.test/directory; }" \
    'pqc CA group 1 mode=off acme=disabled' \
    '1 name(s) enabled for issuance across 1 CA(s)'
check inherited-require-overridden accept "$static autocert_pqc require;
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name static.example.test; autocert off; }" \
    'pqc server "managed.example.test" mode=off tls=disabled acme=disabled' \
    '1 name(s) enabled for issuance across 1 CA(s)'
check inherited-require-fails-closed reject "$static autocert_pqc require;
    server { $managed }" \
    '"autocert_pqc require" cannot be enforced for server "managed.example.test"' \
    'strict PQC is not implemented'
check inherited-hybrid-require-fails-closed reject "$static autocert_pqc hybrid;
    server { $managed autocert_pqc require; }" \
    '"autocert_pqc require" cannot be enforced for server "managed.example.test"' \
    'strict PQC is not implemented'
check shared-listener-and-ca-require reject "$static
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name strict.example.test; autocert_pqc require; }" \
    '"autocert_pqc require" cannot be enforced for server "strict.example.test"'
check unmanaged-location reject 'server {
    location / { autocert_pqc off; }
}' '"autocert_pqc" directive is not allowed here'
check unknown-mode reject 'autocert_pqc maybe;' 'invalid value "maybe"'
check missing-mode reject 'autocert_pqc;' \
    'invalid number of arguments in "autocert_pqc" directive'
check duplicate-mode reject 'autocert_pqc auto; autocert_pqc off;' \
    '"autocert_pqc" directive is duplicate'
check no-tls-context reject "autocert_pqc require;
    server { listen $PORT; server_name plaintext.example.test; }" \
    'TLS: no-tls-context'
check explicit-curves accept "$static autocert_pqc hybrid;
    ssl_ecdh_curve prime256v1;
    server { $managed }" 'tls=unchanged(operator-groups)'
check explicit-groups-require reject "$static ssl_conf_command Groups P-256;
    server { $managed autocert_pqc require; }" 'TLS: operator-groups'
check explicit-curves-alias accept "$static autocert_pqc hybrid;
    server { $managed ssl_conf_command Curves P-256; }" \
    'tls=unchanged(operator-groups)'
check tls12-only accept "$static autocert_pqc hybrid;
    server { $managed ssl_protocols TLSv1.2; }" \
    'tls=unchanged(tls13-disabled)'
check custom-ca-require reject "$static server { $managed autocert_pqc require;
    autocert_ca https://custom.example.test/directory; }" \
    'ACME: custom-ca-unqualified'
check classic-profile-auto accept "$static autocert_profile shortlived;
    server { $managed }" 'pqc CA group 1 mode=auto acme=classic(classic-profile)'
check classic-profile-require reject "$static autocert_profile shortlived;
    server { $managed autocert_pqc require; }" 'ACME: classic-profile'
check runtime-only-group accept "$static
    server { listen $PORT ssl; server_name \"\"; autocert_pqc off; }
    server { listen $PORT ssl; server_name .example.test; autocert_pqc auto;
             autocert_ca https://unused.example.test/directory; }" \
    'pqc CA group 1 mode=off acme=disabled' \
    '0 name(s) enabled for issuance across 1 CA(s)'

check_count
