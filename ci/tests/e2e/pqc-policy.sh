#!/usr/bin/env bash
# PQC policy checks against the linked nginx/Angie module.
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
server_pid=
cleanup() {
    if [ -n "$server_pid" ]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" || true
    fi
    ac_rm_rf "$PREFIX"
}
trap cleanup EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/store"
chmod 0700 "$PREFIX/store"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$PREFIX/key.pem" -out "$PREFIX/cert.pem" -days 1 \
    -subj /CN=static.example.test > "$PREFIX/logs/openssl.log" 2>&1
PORT="${AC_PORT_8443:-8443}"
plain_port="${AC_PORT_8080:-8080}"
CONF="$PREFIX/nginx.conf"
LOG="$PREFIX/logs/error.log"
checks_run=0

serve_plain_http() {
    local address expected actual
    "$SERVER_BIN" -p "$PREFIX" -c "$CONF" \
        -g "daemon off; master_process off; pid $PREFIX/nginx.pid;" \
        > "$PREFIX/server.out" 2>&1 &
    server_pid=$!
    for address in 127.0.0.1 '[::1]'; do
        expected="http-only $address"
        if ! actual=$(curl -gfsS --noproxy '*' --max-time 2 --retry 5 \
                           --retry-delay 1 --retry-connrefused \
                           "http://$address:$plain_port/") \
           || [ "$actual" != "$expected" ]; then
            printf 'FAIL http-only-auto: %s returned %s, expected %s\n' \
                "$address" "$actual" "$expected"
            cat "$PREFIX/server.out" "$LOG"
            exit 1
        fi
        printf 'PASS http-only-auto (%s returned %s)\n' "$address" "$actual"
    done
    kill "$server_pid"
    wait "$server_pid"
    server_pid=
}

check() {
    local label="$1" verdict="$2" body="$3" rc=0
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
    check_log "$label" "$@"
    printf 'PASS %s (%s)\n' "$label" "$verdict"
}

check_log() {
    local label="$1" want rc
    shift
    for want in "$@"; do
        case "$want" in
            regex:*) grep -Eq -- "${want#regex:}" "$PREFIX/output" "$LOG" && continue ;;
            absent:*)
                rc=0
                grep -Fq -- "${want#absent:}" "$PREFIX/output" "$LOG" || rc=$?
                [ "$rc" -eq 1 ] && continue ;;
            # count:<lines>:<regex>, in the error log only
            count:*)
                want=${want#count:}
                [ "$(grep -Ec -- "${want#*:}" "$LOG")" = "${want%%:*}" ] && continue ;;
            *) grep -Fq -- "$want" "$PREFIX/output" "$LOG" && continue ;;
        esac
        printf 'FAIL %s: expected %s\n' "$label" "$want"
        cat "$PREFIX/output" "$LOG"
        exit 1
    done
}

static="ssl_certificate $PREFIX/cert.pem; ssl_certificate_key $PREFIX/key.pem;"
managed="listen $PORT ssl; server_name managed.example.test;"
# The start-up notice texts.
k_hybrid='TLS 1[.]3 prefers the post-quantum hybrid key exchange X25519MLKEM768'
k_cnf='key exchange unchanged, as openssl[.]cnf sets the groups [(]"autocert_pqc hybrid" replaces them[)]'
k_lib='key exchange unchanged, as the OpenSSL library offers no X25519MLKEM768'
k_hook='key exchange unchanged, as this server lacks the ClientHello hook [(]nginx 1[.]29[.]2[+] or Angie 1[.]12[.]0[+][)]'
kept_status="($k_cnf|$k_lib|$k_hook)"
tls_status="($k_hybrid|$k_lib|$k_hook)"
classic='classical [(]RSA or ECDSA[)] certificates are ordered, as '
c_le="${classic}the module orders no post-quantum certificates from Let's Encrypt"
c_lib="${classic}the OpenSSL library lacks ML-KEM or ML-DSA"
c_custom="${classic}this CA is not set up for post-quantum orders"
c_profile="${classic}autocert_profile is set"
c_off="${classic}autocert_pqc is off"
acme_fallback="($c_le|$c_lib)"
if [ "${PQC_POLICY_LEGACY:-0}" = 1 ]; then
    tls_status=$k_lib
    kept_status=$k_lib
    acme_fallback=$c_lib
elif [ "${PQC_POLICY_HYBRID:-0}" = 1 ]; then
    tls_status=$k_hybrid
    kept_status=$k_cnf
fi
# server_line <name> <mode> <key regex>; group_line <number> <cert regex>
server_line() {
    printf 'regex:pqc server "%s" [(]autocert_pqc %s[)]: %s; ' \
        "${1//./[.]}" "$2" "$3"
}
group_line() {
    printf 'regex:pqc CA group %s [(]"[^"]*"[)]: %s' "$1" "$2"
}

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
        'pqc server "auto.example.test" (autocert_pqc auto)'
    check quic-unmanaged-require accept "$static
        server { $quic $strict autocert off; }" 'test is successful'
    check quic-separate-transport accept "$static
        server { $tcp $quic server_name auto.example.test; autocert_pqc auto; }
        server { $tcp $strict }" \
        'pqc server "strict.example.test" mode=require' \
        'full managed HTTP TLS handshakes over TCP' \
        'pqc server "auto.example.test" (autocert_pqc auto)'
    check_count
    exit 0
fi

# The start-up line: once per load, and only when a server has autocert on.
report='autocert: (Open|Boring|Libre)SSL .*: X25519MLKEM768 (not )?available, ML-DSA-65 (not )?available, P-384 (not )?available'
report_count() {
    local want="$1" got
    if [ -n "${PQC_POLICY_CASE:-}" ] && [ "$PQC_POLICY_CASE" != "$2" ]; then
        return
    fi
    got=$(grep -Ec -- "$report" "$LOG") || true
    if [ "$got" != "$want" ]; then
        printf 'FAIL %s: %s start-up lines, want %s\n' "$2" "$got" "$want"
        cat "$LOG"
        exit 1
    fi
    printf 'PASS %s (%s start-up line)\n' "$2" "$want"
}

check report-once accept "$static server { $managed }
    server { listen $PORT ssl; server_name second.example.test; autocert_pqc off; }" \
    'test is successful'
report_count 1 report-once
check report-all-off accept "$static autocert_pqc off; server { $managed }" \
    'test is successful'
report_count 1 report-all-off
check report-no-autocert accept \
    "$static server { $managed autocert off; }" 'test is successful'
report_count 0 report-no-autocert

# A library without these algorithms: hide them from a dynamic module's
# fetches with a preload. A static build binds them at link time.
if [ "${PQC_POLICY_STATIC:-0}" != 1 ]; then
    cat > "$PREFIX/hide.c" <<'C'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

static int
hidden(const char *name)
{
    const char *list = getenv("AC_HIDE_ALGORITHM");
    return list != NULL && strcmp(list, name) == 0;
}

EVP_KEM *
EVP_KEM_fetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    EVP_KEM *(*next)(OSSL_LIB_CTX *, const char *, const char *);

    *(void **) &next = dlsym(RTLD_NEXT, "EVP_KEM_fetch");
    return hidden(name) ? NULL : next(ctx, name, propq);
}

EVP_SIGNATURE *
EVP_SIGNATURE_fetch(OSSL_LIB_CTX *ctx, const char *name, const char *propq)
{
    EVP_SIGNATURE *(*next)(OSSL_LIB_CTX *, const char *, const char *);

    *(void **) &next = dlsym(RTLD_NEXT, "EVP_SIGNATURE_fetch");
    return hidden(name) ? NULL : next(ctx, name, propq);
}

int
EVP_PKEY_CTX_set_group_name(EVP_PKEY_CTX *ctx, const char *name)
{
    int (*next)(EVP_PKEY_CTX *, const char *);

    *(void **) &next = dlsym(RTLD_NEXT, "EVP_PKEY_CTX_set_group_name");
    return hidden(name) ? 0 : next(ctx, name);
}
C
    "${CC:-cc}" -shared -fPIC -Wall -Werror -o "$PREFIX/hide.so" \
        "$PREFIX/hide.c" -ldl

    # check_hidden <algorithm> <check arguments...>
    check_hidden() {
        local algorithm="$1"
        shift
        AC_HIDE_ALGORITHM="$algorithm" LD_PRELOAD="$PREFIX/hide.so" \
            ASAN_OPTIONS="${ASAN_OPTIONS:-}:verify_asan_link_order=0" check "$@"
    }

    check_hidden X25519MLKEM768 report-no-hybrid accept \
        "$static server { $managed }" 'X25519MLKEM768 not available'
    check_hidden ML-DSA-65 report-no-mldsa accept \
        "$static server { $managed }" 'ML-DSA-65 not available'
    check_hidden ECDSA report-no-p384 accept \
        "$static server { $managed }" 'P-384 not available'
    check_hidden ECDSA key-type-no-p384 reject \
        "$static autocert_key_type p384; server { $managed }" \
        '"autocert_key_type p384" needs P-384 ECDSA, which '
    check_hidden ECDSA key-type-p256-without-p384 accept \
        "$static autocert_key_type p256; server { $managed }" 'test is successful'
    # ECDSA alone is not enough: hide only the curve's group.
    check_hidden secp384r1 report-no-p384-group accept \
        "$static server { $managed }" 'P-384 not available'
    check_hidden secp384r1 key-type-no-p384-group reject \
        "$static autocert_key_type p384; server { $managed }" \
        '"autocert_key_type p384" needs P-384 ECDSA, which '
    # Only an experimental build knows the profile directive.
    if [ "${PQC_POLICY_EXPERIMENTAL:-0}" = 1 ]; then
        check_hidden ML-DSA-65 profile-no-mldsa reject \
            "$static autocert_pqc_profile https://acme.example.test/directory p ML-DSA-65;
             server { $managed autocert_ca https://acme.example.test/directory; }" \
            '"autocert_pqc_profile" needs ML-DSA-65, which '
        check_hidden ML-DSA-44 profile-no-mldsa44 reject \
            "$static autocert_pqc_profile https://acme.example.test/directory p ML-DSA-44;
             server { $managed autocert_ca https://acme.example.test/directory; }" \
            '"autocert_pqc_profile" needs ML-DSA-44, which '
        check_hidden ML-DSA-65 profile44-without-mldsa65 accept \
            "$static autocert_pqc_profile https://acme.example.test/directory p ML-DSA-44;
             server { $managed autocert_ca https://acme.example.test/directory; }" \
            'test is successful'
        # The account key stays ML-DSA-65.
        check_hidden ML-DSA-65 rollover44-no-mldsa65 reject \
            "$static autocert_pqc_profile https://acme.example.test/directory p ML-DSA-44;
             autocert_pqc_account_rollover on;
             server { $managed autocert_ca https://acme.example.test/directory; }" \
            '"autocert_pqc_account_rollover" needs ML-DSA-65, which '
    fi
fi

# Landmarks need MTC APIs that released libraries lack. This is refused
# without any server using the CA. Set PQC_POLICY_MTC=1 for a library with them.
if [ "${PQC_POLICY_EXPERIMENTAL:-0}" = 1 ] && [ "${PQC_POLICY_MTC:-0}" != 1 ]; then
    check landmarks-no-api reject \
        "$static autocert_pqc_profile https://acme.example.test/directory p ML-DSA-65;
         autocert_pqc_mtc_ca $PREFIX/mtc-ca.pem landmarks=$PREFIX/landmarks
             subtrees=$PREFIX/subtrees;
         server { $managed }" \
        'landmark-relative MTC proofs require' \
        '"autocert_pqc_mtc_ca" landmarks='
fi

check default-auto accept "$static server { $managed }" \
    "$(server_line managed.example.test auto "$tls_status")" \
    "$(group_line 1 "$acme_fallback")"
check explicit-auto accept "$static server { $managed autocert_pqc auto; }" \
    "$(server_line managed.example.test auto "$tls_status")"
# Groups set in openssl.cnf stay with "auto"; an explicit "hybrid" replaces them.
cat > "$PREFIX/groups.cnf" <<'EOF'
openssl_conf = fixture
[fixture]
ssl_conf = ssl_fixture
[ssl_fixture]
system_default = server_defaults
[server_defaults]
Groups = X25519:X25519MLKEM768
EOF
OPENSSL_CONF="$PREFIX/groups.cnf" check openssl-conf-groups-auto accept \
    "$static server { $managed }" \
    "$(server_line managed.example.test auto "$kept_status")"
OPENSSL_CONF="$PREFIX/groups.cnf" check openssl-conf-groups-hybrid accept \
    "$static server { $managed autocert_pqc hybrid; }" \
    "$(server_line managed.example.test hybrid "$tls_status")"
check server-hybrid accept "$static autocert_pqc auto;
    server { $managed autocert_pqc hybrid; }" \
    "$(server_line managed.example.test hybrid "$tls_status")" \
    "$(group_line 1 "$acme_fallback")"
check hybrid-group-reason accept "$static server { $managed autocert_pqc hybrid;
    autocert_ca https://custom.example.test/directory; }" \
    "$(group_line 1 "$c_custom")"
check inherited-hybrid accept "$static autocert_pqc hybrid;
    server { $managed }
    server { listen $PORT ssl; server_name native.example.test; autocert_pqc auto; }
    server { listen $PORT ssl; server_name off.example.test; autocert_pqc off; }" \
    "$(server_line managed.example.test hybrid "$tls_status")" \
    "$(server_line native.example.test auto "$tls_status")" \
    "$(server_line off.example.test off 'key exchange unchanged')$c_off" \
    "$(group_line 1 "$acme_fallback")"

check server-hybrid-over-off accept "$static autocert_pqc off;
    server { $managed autocert_pqc hybrid; }" \
    'pqc server "managed.example.test" (autocert_pqc hybrid)'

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
    "$(server_line inherited.example.test off 'key exchange unchanged')$c_off" \
    "$(server_line override.example.test auto "$tls_status")" \
    "regex:$c_custom" \
    "$(group_line 1 "$acme_fallback")" \
    "$(group_line 2 "$c_custom")" \
    "$(group_line 3 "$c_off")" \
    '4 name(s) enabled for issuance across 3 CA(s)'
check shared-ca-auto-first accept "$static
    server { $managed }
    server { listen $PORT ssl; server_name off.example.test; autocert_pqc off; }" \
    "$(group_line 1 "$acme_fallback")"
check same-ca-catch-all-auto accept "$static
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name \"\"; autocert_pqc auto;
             autocert_ca_trusted_certificate $PREFIX/unused-ca.pem; }" \
    "$(group_line 1 "$acme_fallback")" \
    '1 name(s) enabled for issuance across 1 CA(s)'
check distinct-unused-ca-catch-all accept "$static
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name \"\"; autocert_pqc auto;
             autocert_ca https://unused.example.test/directory; }" \
    "$(group_line 1 "$c_off")" \
    '1 name(s) enabled for issuance across 1 CA(s)'
check inherited-require-overridden accept "$static autocert_pqc require;
    server { $managed autocert_pqc off; }
    server { listen $PORT ssl; server_name static.example.test; autocert off; }" \
    "$(server_line managed.example.test off 'key exchange unchanged')$c_off" \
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
    server { listen $PORT; server_name strict.example.test; autocert_pqc require; }" \
    '"autocert_pqc require" cannot be enforced for server "strict.example.test"'
check unmanaged-location reject 'server {
    location / { autocert_pqc off; }
}' '"autocert_pqc" directive is not allowed here'
check unknown-mode reject 'autocert_pqc maybe;' 'invalid value "maybe"'
check missing-mode reject 'autocert_pqc;' \
    'invalid number of arguments in "autocert_pqc" directive'
check duplicate-mode reject 'autocert_pqc auto; autocert_pqc off;' \
    '"autocert_pqc" directive is duplicate'
check plaintext-inherited-require accept "autocert_pqc require;
    server { listen $plain_port; server_name plaintext.example.test; }" \
    'test is successful' 'absent:autocert: pqc server "plaintext.example.test"' \
    'absent:autocert: pqc CA group '
check explicit-curves accept "$static autocert_pqc hybrid;
    ssl_ecdh_curve prime256v1;
    server { $managed }" 'key exchange unchanged, as ssl_ecdh_curve or ssl_conf_command sets the groups'
check explicit-groups-require reject "$static ssl_conf_command Groups P-256;
    server { $managed autocert_pqc require; }" 'TLS: operator-groups'
check explicit-curves-alias accept "$static autocert_pqc hybrid;
    server { $managed ssl_conf_command Curves P-256; }" \
    'key exchange unchanged, as ssl_ecdh_curve or ssl_conf_command sets the groups'
check tls12-only accept "$static autocert_pqc hybrid;
    server { $managed ssl_protocols TLSv1.2; }" \
    'key exchange unchanged, as TLS 1.3 is disabled'
check custom-ca-require reject "$static server { $managed autocert_pqc require;
    autocert_ca https://custom.example.test/directory; }" \
    'ACME: custom-ca-unqualified'
check classic-profile-auto accept "$static autocert_profile shortlived;
    server { $managed }" "$(group_line 1 "$c_profile")"
check classic-profile-require reject "$static autocert_profile shortlived;
    server { $managed autocert_pqc require; }" 'ACME: classic-profile'
check runtime-only-group accept "$static
    server { listen $PORT ssl; server_name \"\"; autocert_pqc off; }
    server { listen $PORT ssl; server_name .example.test; autocert_pqc auto;
             autocert_ca https://unused.example.test/directory; }" \
    "$(group_line 1 "$c_off")" \
    '0 name(s) enabled for issuance across 1 CA(s)'

# Both loopback listener families serve their own response and both names
# still participate in CA setup. The only configured CA is on loopback.
if [ -z "${PQC_POLICY_CASE:-}" ] || [ "$PQC_POLICY_CASE" = http-only-auto ]; then
    checks_run=$((checks_run + 1))
    : > "$LOG"
    : > "$PREFIX/output"
    cat > "$CONF" <<EOF
$load_module
error_log $LOG notice;
events {}
http {
    autocert on;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:1/directory;
    autocert_ca_trusted_certificate $PREFIX/cert.pem;
    server { listen 127.0.0.1:$plain_port; server_name plain4.example.test;
             autocert_pqc auto; return 200 'http-only 127.0.0.1'; }
    server { listen [::1]:$plain_port; server_name plain6.example.test;
             autocert_pqc auto; return 200 'http-only [::1]'; }
}
EOF
    serve_plain_http
    check_log http-only-auto \
        'absent:no HTTPS listener in this block, so no key exchange to set' \
        'absent:autocert: pqc server "plain4.example.test"' \
        'absent:autocert: pqc server "plain6.example.test"' \
        'absent:autocert: pqc CA group ' \
        '2 name(s) enabled for issuance across 1 CA(s)'
fi

# HTTPS-only and mixed blocks keep their notices. The later HTTP-only block
# for the same name must not affect the shared CA's PQC status.
two="server_name two.example.test;"
check notice-one-block accept "$static server { $managed }" \
    'count:1:autocert: pqc server ' \
    "$(server_line managed.example.test auto "$tls_status").*certificate choice: [^;[:space:]][^;]*" \
    "$(server_line managed.example.test auto "$tls_status").*configured certificate types: [^;[:space:]][^;]*" \
    "$(server_line managed.example.test auto "$tls_status").*runtime certificate availability: not observed; active certificate: not observed;" \
    "regex:; listens on 0[.]0[.]0[.]0:$PORT default_server, server at .*nginx[.]conf:[0-9]+"
check notice-two-ports accept "$static
    server { listen $PORT ssl; $two }
    server { listen $PORT ssl; listen $plain_port; server_name mixed.example.test; }
    server { listen $plain_port; $two }" \
    'count:2:autocert: pqc server ' \
    "$(server_line two.example.test auto "$tls_status")$classic.*listens on 0[.]0[.]0[.]0:$PORT" \
    "$(server_line mixed.example.test auto "$tls_status")$classic.*listens on 0[.]0[.]0[.]0:$PORT.*0[.]0[.]0[.]0:$plain_port" \
    "$(group_line 1 "$acme_fallback")"
check notice-same-blocks-once accept "$static
    server { listen $PORT ssl; server_name first.example.test; autocert_pqc off; }
    server { listen $PORT ssl; $two }
    server { listen $PORT ssl; $two }" \
    'count:1:pqc server "two[.]example[.]test"' \
    'count:2:autocert: pqc server '
check notice-different-result accept "$static
    server { listen $PORT ssl; server_name first.example.test; autocert_pqc off; }
    server { listen $PORT ssl; $two }
    server { listen $PORT ssl; $two autocert_pqc off; }" \
    'count:2:pqc server "two[.]example[.]test"'
check notice-custom-ca accept "$static autocert_key_type p256; server { $managed
    autocert_ca https://custom.example.test/directory; }" \
    "$(server_line managed.example.test auto "$tls_status")$c_custom" \
    "$(server_line managed.example.test auto "$tls_status").*associated CA: \"https://custom[.]example[.]test/directory\"; certificate choice: [^;[:space:]][^;]*" \
    "$(server_line managed.example.test auto "$tls_status").*configured certificate types: ECDSA [(]p256[)];" \
    "$(server_line managed.example.test auto "$tls_status").*runtime certificate availability: not observed; active certificate: not observed;"
check notice-profile accept "$static autocert_profile shortlived;
    server { $managed }" \
    "$(server_line managed.example.test auto "$tls_status")$c_profile"

check_count
