#!/usr/bin/env bash
# Focused PQC handshakes. Run in an offline container, not on a shared host.
# See ci/pqc/README.md for the exact candidate, baseline and legacy inputs.
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

if (( $# < 2 || $# > 3 )); then
    printf 'Usage: %s /abs/candidate /abs/unchanged-baseline [/abs/legacy-candidate]\n' "$0" >&2
    exit 2
fi

candidate=$1
baseline=$2
legacy=${3:-}
here=$(cd -- "$(dirname -- "$0")" && pwd)
prefix=$(mktemp -d "${TMPDIR:-/tmp}/ac-pqc-groups.XXXXXX")
conf=$prefix/nginx.conf
log=$prefix/error.log
probe_log=$prefix/probe.log
port_a=${PQC_GROUPS_PORT_A:-28443}
port_b=${PQC_GROUPS_PORT_B:-28444}
pid=

stop() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" || true
        pid=
    fi
}

cleanup() {
    stop
    ac_rm_rf "${prefix:?}"
}
trap cleanup EXIT

fail() {
    printf 'FAIL %s\n' "$*" >&2
    for file in "$probe_log" "$prefix/server.out" "$log"; do
        if [[ -f $file ]]; then
            tail -n 25 "$file" >&2
        fi
    done
    exit 1
}

identify() {
    local bin=$1 module=$2
    [[ $bin = /* && -x $bin ]] || fail "expected an exact executable path ($bin)"
    printf '\nserver artifact\n'
    sha256sum -- "$bin"
    "$bin" -V 2>&1
    if [[ -n $module ]]; then
        [[ $module = /* && -f $module ]] || fail "expected an exact module path ($module)"
        sha256sum -- "$module"
    fi
}

if ! [[ $port_a =~ ^[1-9][0-9]{0,4}$ && $port_b =~ ^[1-9][0-9]{0,4}$ ]] \
    || (( port_a > 65535 || port_b > 65535 || port_a == port_b )); then
    fail 'choose two distinct loopback ports between 1 and 65535'
fi

# Keep the backend default in the fixture, independent of nginx directives.
# Leave the hybrid group implemented so the candidate can select it explicitly.
cat > "$prefix/openssl.cnf" <<'EOF'
openssl_conf = fixture
config_diagnostics = 1
[fixture]
ssl_conf = ssl_fixture
[ssl_fixture]
system_default = server_defaults
[server_defaults]
Groups = P-256
EOF
server_cnf=$prefix/openssl.cnf

mkdir -m 0700 "$prefix/store"
for name in auto off unmanaged override tls12; do
    OPENSSL_CONF=/dev/null openssl req -x509 -newkey ec \
        -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$prefix/$name.key" -out "$prefix/$name.pem" -days 30 \
        -subj "/CN=$name.example.test" -addext "subjectAltName=DNS:$name.example.test" \
        > "$prefix/openssl.log" 2>&1
    # A managed server ignores ssl_certificate and serves the leaf in the store,
    # or its bootstrap certificate to a client without SNI.
    mkdir -m 0700 "$prefix/store/$name.example.test"
    install -m 0600 "$prefix/$name.key" "$prefix/store/$name.example.test/privkey.pem"
    install -m 0644 "$prefix/$name.pem" "$prefix/store/$name.example.test/fullchain.pem"
done
"${CC:-cc}" -std=c99 -Wall -Wextra -Werror "$here/pqc-groups-client.c" \
    -o "$prefix/client" -lssl -lcrypto
"${CC:-cc}" -std=c99 -Wall -Wextra -Werror -fPIC -shared -DPQC_GROUPS_NO_HYBRID \
    "$here/pqc-groups-client.c" -o "$prefix/no-hybrid.so" -ldl
OPENSSL_CONF=/dev/null openssl version

begin_config() {
    local module=$1 http_directives=$2
    : > "$conf"
    if [[ -n $module ]]; then
        printf 'load_module "%s";\n' "$module" >> "$conf"
    fi
    cat >> "$conf" <<EOF
daemon off;
master_process off;
pid "$prefix/nginx.pid";
error_log "$log" info;
events {}
http {
    access_log off;
    autocert on;
    autocert_store_path "$prefix/store";
    autocert_ca https://127.0.0.1:1/directory;
    autocert_profile shortlived;
    # Nothing listens on the CA port, and the trust file is unrelated to any CA.
    # In startup checks we require the failed registration, not a timeout.
    autocert_ca_trusted_certificate "$prefix/unmanaged.pem";
    autocert_challenge tls-alpn-01;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache off;
    ssl_session_tickets off;
    $http_directives
EOF
}

vhost() {
    local name=$1 listeners=$2 directives=${3:-}
    cat >> "$conf" <<EOF
    server {
        $listeners
        server_name $name.example.test;
        ssl_certificate "$prefix/$name.pem";
        ssl_certificate_key "$prefix/$name.key";
        $directives
    }
EOF
}

mixed_config() {
    begin_config "$1" "$2"
    vhost unmanaged "listen 127.0.0.1:$port_a ssl default_server;
                     listen 127.0.0.1:$port_b ssl;" 'autocert off;'
    vhost auto "listen 127.0.0.1:$port_a ssl;
                listen 127.0.0.1:$port_b ssl default_server;" "${3:-}"
    vhost off "listen 127.0.0.1:$port_a ssl;
               listen 127.0.0.1:$port_b ssl;" 'autocert_pqc off;'
    if [[ -n ${4:-} ]]; then
        vhost override "listen 127.0.0.1:$port_a ssl;
                        listen 127.0.0.1:$port_b ssl;" "$4"
    fi
    printf '}\n' >> "$conf"
}

probe() {
    local port=$1 sni=$2 version=$3 offers=$4 group=$5 leaf=$6 alpn=${7:--}
    local -a keyauth_arg=()
    case $leaf in
        challenge) keyauth_arg=("${8:?expected synthetic key authorization}") ;;
        bootstrap) ;;
        *) leaf=$prefix/$leaf.pem ;;
    esac
    OPENSSL_CONF=/dev/null timeout 5 "$prefix/client" "$port" "$sni" "$version" \
        "$offers" "$group" "$leaf" "$alpn" "${keyauth_arg[@]}" > "$probe_log" 2>&1
}

check() {
    local label=$1
    shift
    probe "$@" || fail "$label"
    printf 'PASS %s (%s)\n' "$label" "$(<"$probe_log")"
}

start() {
    local bin=$1 ready_leaf=$2 ready_group=$3 version=${4:-13} preload=${5:-}
    local rc attempts
    : > "$log"
    OPENSSL_CONF="$server_cnf" LD_PRELOAD="$preload" \
        "$bin" -p "$prefix/" -c "$conf" > "$prefix/server.out" 2>&1 &
    pid=$!
    for ((attempts=0; attempts<50; attempts++)); do
        kill -0 "$pid" 2>/dev/null || fail "server exited during startup"
        rc=0
        probe "$port_a" - "$version" 'P-256:P-384:X25519' "$ready_group" "$ready_leaf" || rc=$?
        if [[ $rc = 0 ]]; then
            if grep -Fq 'autocert: ACME account registration failed for https://127.0.0.1:1/directory' "$log"; then
                if grep -Fq 'autocert: ACME account ready' "$log"; then
                    fail "unexpected ACME account"
                fi
                return
            fi
        elif [[ $rc != 2 ]]; then
            fail "readiness could not prove the expected fixture leaf and group"
        fi
        sleep .1
    done
    fail "server or ACME isolation check did not become ready"
}

hybrid=X25519MLKEM768
both=P-256:$hybrid
classical=secp256r1
candidate_so=${PQC_GROUPS_CANDIDATE_SO:-}
baseline_so=${PQC_GROUPS_BASELINE_SO:-}
legacy_so=${PQC_GROUPS_LEGACY_SO:-}
keyauth=fixture-token.0123456789abcdef0123456789abcdef0123456789ab
seed=
if [[ ${PQC_GROUPS_TEST_ALPN:-0} = 1 ]]; then
    seed="autocert_test_alpn auto.example.test $keyauth;"
fi

# PQC_GROUPS_REQUIRE_ALL=1 (CI): a part that would be left out is a failure.
if [[ ${PQC_GROUPS_REQUIRE_ALL:-0} = 1 ]]; then
    [[ -n ${PQC_GROUPS_REQUIRE_BIN:-} ]] || fail 'part skipped: require (no PQC_GROUPS_REQUIRE_BIN)'
    [[ -n $legacy ]] || fail 'part skipped: legacy backend (no third argument)'
    [[ -n $seed ]] || fail 'part skipped: seeded ACME ALPN (PQC_GROUPS_TEST_ALPN is not 1)'
fi

identify "$baseline" "$baseline_so"
identify "$candidate" "$candidate_so"
[[ $(sha256sum < "$candidate") != "$(sha256sum < "$baseline")" || \
    ( -n $candidate_so && -n $baseline_so && \
      $(sha256sum < "$candidate_so") != "$(sha256sum < "$baseline_so")" ) ]] \
    || fail "candidate and baseline artifacts are identical"

preferred() {
    probe "$port_a" auto.example.test 13 "$both" "$hybrid" auto http/1.1
}

compare_classical() {
    local run=$1
    check "$run unmanaged default without SNI" "$port_a" - 13 "$both" "$classical" unmanaged
    check "$run unmanaged SNI on auto-default listener" \
        "$port_b" unmanaged.example.test 13 "$both" "$classical" unmanaged
    check "$run off SNI on unmanaged-default listener" \
        "$port_a" off.example.test 13 "$both" "$classical" off
    check "$run off SNI on auto-default listener" \
        "$port_b" off.example.test 13 "$both" "$classical" off
    # Offer X25519 first. With TLS 1.2, the backend fixture must still win.
    check "$run TLS 1.2 on auto SNI" \
        "$port_a" auto.example.test 12 X25519:P-256 "$classical" auto
    grep -Eq 'acme=classic[(]classic-profile[)]|as autocert_profile is set' "$log" "$prefix/server.out" || fail "$run classic profile status"
}

mixed_config "$baseline_so" ''
start "$baseline" unmanaged "$classical"
rc=0
preferred || rc=$?
if [[ $rc != 3 ]] || ! grep -Fxq \
    "TLSv1.3 group-mismatch expected=$hybrid actual=$classical leaf=verified" "$probe_log"; then
    fail "baseline did not fail the exact candidate assertion on group alone"
fi
printf 'PASS baseline negative control (%s)\n' "$(<"$probe_log")"
check 'baseline hybrid-only fails at TLS' \
    "$port_a" auto.example.test 13 "$hybrid" alert auto
grep -Fq 'no suitable key share' "$log" || fail "baseline failure was not group negotiation"
compare_classical baseline
stop

for policy in '' 'autocert_pqc auto;'; do
    mixed_config "$candidate_so" '' "$policy"
    start "$candidate" unmanaged "$classical"
    check "candidate ${policy:-implicit auto} keeps OpenSSL groups with SNI" \
        "$port_a" auto.example.test 13 "$both" "$classical" auto
    check "candidate ${policy:-implicit auto} keeps OpenSSL groups without SNI" \
        "$port_b" - 13 "$both" "$classical" bootstrap
    grep -Fq '(autocert_pqc auto): key exchange unchanged, as openssl.cnf sets the groups' "$log" "$prefix/server.out" \
        || fail "candidate ${policy:-implicit auto} openssl.cnf status"
    stop
done

# Without groups in openssl.cnf the default prefers the hybrid. The built-in
# list of OpenSSL 3.5+ does so too, so the baseline differs in its status only.
server_cnf=/dev/null
mixed_config "$baseline_so" ''
start "$baseline" unmanaged "$classical"
if grep -Eq 'tls=hybrid-groups-configured|TLS 1[.]3 prefers the post-quantum' "$log" "$prefix/server.out"; then
    fail 'baseline already configures hybrid groups by default'
fi
stop
for policy in '' 'autocert_pqc auto;'; do
    label="candidate ${policy:-implicit auto} without openssl.cnf groups"
    mixed_config "$candidate_so" '' "$policy"
    start "$candidate" unmanaged "$classical"
    grep -Fq '(autocert_pqc auto): TLS 1.3 prefers the post-quantum hybrid key exchange X25519MLKEM768' "$log" "$prefix/server.out" \
        || fail "$label status"
    check "$label, SNI" "$port_a" auto.example.test 13 "$both" "$hybrid" auto
    check "$label, no SNI" "$port_b" - 13 "$both" "$hybrid" bootstrap
    check "$label, classical-only client" "$port_a" auto.example.test 13 P-256 "$classical" auto
    check "$label, TLS 1.2 client" "$port_a" auto.example.test 12 P-256 "$classical" auto
    stop
done

# A listener's unmanaged default and its managed siblings have independent
# group policies, even though they share the same listening socket.
begin_config "$candidate_so" ''
vhost unmanaged "listen 127.0.0.1:$port_a ssl default_server;" \
    'autocert off; ssl_ecdh_curve secp384r1;'
vhost auto "listen 127.0.0.1:$port_a ssl;" 'autocert_pqc auto;'
vhost override "listen 127.0.0.1:$port_a ssl;" \
    'autocert_pqc hybrid; ssl_ecdh_curve secp384r1;'
printf '}\n' >> "$conf"
start "$candidate" unmanaged secp384r1
check 'unmanaged default without SNI preserves P-384' \
    "$port_a" - 13 "P-384:$hybrid" secp384r1 unmanaged
check 'auto sibling selects hybrid behind P-384 default' \
    "$port_a" auto.example.test 13 "P-384:$hybrid" "$hybrid" auto
check 'hybrid sibling preserves explicit P-384 behind default' \
    "$port_a" override.example.test 13 "P-384:$hybrid" secp384r1 override
stop

# A system group policy makes auto abstain; nginx's explicit group still
# determines the negotiated group when both are configured.
server_cnf=$prefix/openssl.cnf
begin_config "$candidate_so" ''
vhost unmanaged "listen 127.0.0.1:$port_a ssl default_server;" \
    'autocert off; ssl_ecdh_curve secp384r1;'
vhost auto "listen 127.0.0.1:$port_a ssl;" \
    'autocert_pqc auto; ssl_ecdh_curve secp384r1;'
printf '}\n' >> "$conf"
start "$candidate" unmanaged secp384r1
check 'auto with system P-256 and nginx P-384 uses nginx groups' \
    "$port_a" auto.example.test 13 "P-256:P-384:$hybrid" secp384r1 auto
grep -Fq '(autocert_pqc auto): key exchange unchanged, as openssl.cnf sets the groups' "$log" "$prefix/server.out" \
    || fail 'auto with system and nginx groups status'
stop
server_cnf=/dev/null

# autocert_metrics tells the configured policy from what handshakes negotiated.
port_c=${PQC_GROUPS_PORT_C:-28445}
scrape() {
    exec 3<>"/dev/tcp/127.0.0.1/$port_c"
    printf 'GET /metrics HTTP/1.0\r\n\r\n' >&3
    timeout 5 cat <&3 > "$prefix/metrics.txt"
    exec 3<&- 3>&-
    grep -Fq 'autocert_metrics_names_omitted 0' "$prefix/metrics.txt" || fail 'metrics scrape'
}
handshakes() {
    local line="autocert_tls_handshakes_total{group=\"$1\",authentication=\"$2\"} "
    awk -v want="$line" 'index($0, want) == 1 { print $2; found = 1 } END { exit !found }' \
        "$prefix/metrics.txt" || fail "no handshake series $1/$2"
}
all_handshakes() {
    awk '/^autocert_tls_handshakes_total[{]/ { sum += $2 } END { print sum + 0 }' "$prefix/metrics.txt"
}
mixed_config "$candidate_so" "server {
        listen 127.0.0.1:$port_c;
        autocert off;
        location = /metrics { autocert_metrics; }
    }
    ssl_early_data on;" 'ssl_session_tickets on;'
start "$candidate" unmanaged "$classical"
scrape
hybrid_before=$(handshakes hybrid ecdsa)
classical_before=$(handshakes classical ecdsa)
check 'metrics: hybrid handshake' "$port_a" auto.example.test 13 "$both" "$hybrid" auto
check 'metrics: classical TLS 1.3 fallback' "$port_a" auto.example.test 13 P-256 "$classical" auto
check 'metrics: classical TLS 1.2 fallback' "$port_a" auto.example.test 12 P-256 "$classical" auto
scrape
managed=$(all_handshakes)
check 'metrics: unmanaged handshake' "$port_a" - 13 "$both" "$hybrid" unmanaged
check 'metrics: unmanaged server behind a managed default' \
    "$port_b" unmanaged.example.test 13 "$both" "$hybrid" unmanaged
scrape
(( $(all_handshakes) == managed )) || fail 'an unmanaged handshake was counted'
hybrid_after=$(handshakes hybrid ecdsa)
classical_after=$(handshakes classical ecdsa)
(( hybrid_after - hybrid_before == 1 && classical_after - classical_before == 2 )) \
    || fail "handshake counts: hybrid $hybrid_before->$hybrid_after classical $classical_before->$classical_after"
# OpenSSL reports a handshake twice when it pauses for early data, and once
# only when nginx closes after answering that data. Each still counts once.
printf 'GET / HTTP/1.0\r\nHost: auto.example.test\r\n\r\n' > "$prefix/closing"
printf 'GET / HTTP/1.1\r\nHost: auto.example.test\r\n\r\n' > "$prefix/keepalive"
# counts_once LABEL GROUP AUTHENTICATION EXPECTED_CLIENT_OUTPUT INPUT [s_client arguments]
counts_once() {
    local label="metrics: $1" group=$2 authentication=$3 expected=$4 input=$5 series total
    shift 5
    scrape
    series=$(handshakes "$group" "$authentication")
    total=$(all_handshakes)
    OPENSSL_CONF=/dev/null timeout 5 openssl s_client -connect "127.0.0.1:$port_a" \
        -servername auto.example.test -ign_eof "$@" < "$input" > "$probe_log" 2>&1 \
        || fail "$label: handshake"
    grep -Fq "$expected" "$probe_log" || fail "$label: client did not report '$expected'"
    scrape
    series=$(( $(handshakes "$group" "$authentication") - series ))
    total=$(( $(all_handshakes) - total ))
    (( series == 1 && total == 1 )) \
        || fail "$label: counted $series times as $group/$authentication, $total times in all"
    printf 'PASS %s counts once\n' "$label"
}
ticket=$prefix/session.pem
counts_once 'full TLS 1.3 handshake' classical ecdsa 'New, TLSv1.3' "$prefix/closing" \
    -tls1_3 -groups P-256 -sess_out "$ticket"
counts_once 'resumption without early data' classical resumed 'Early data was not sent' "$prefix/closing" \
    -tls1_3 -groups P-256 -sess_in "$ticket"
counts_once 'accepted early data, then close' classical resumed 'Early data was accepted' /dev/null \
    -tls1_3 -groups P-256 -sess_in "$ticket" -early_data "$prefix/closing"
counts_once 'accepted early data, then a second request' classical resumed 'Early data was accepted' \
    "$prefix/closing" -tls1_3 -groups P-256 -sess_in "$ticket" -early_data "$prefix/keepalive"
# The key share of the first group makes the server ask for another one.
counts_once 'rejected early data' classical resumed 'Early data was rejected' "$prefix/closing" \
    -tls1_3 -groups brainpoolP256r1tls13:P-256 -sess_in "$ticket" -early_data "$prefix/closing"
counts_once 'full TLS 1.2 handshake' classical ecdsa 'New, TLSv1.2' "$prefix/closing" \
    -tls1_2 -groups P-256 -sess_out "$ticket"
counts_once 'TLS 1.2 resumption' other resumed 'Reused, TLSv1.2' "$prefix/closing" \
    -tls1_2 -groups P-256 -sess_in "$ticket"
for line in 'autocert_pqc_servers{mode="auto",key_exchange="hybrid-groups-configured"} 1' \
            'autocert_pqc_servers{mode="off",key_exchange="disabled"} 1' \
            'autocert_pqc_ca_groups{certificates="classic-profile"} 1'; do
    grep -Fxq "$line" "$prefix/metrics.txt" || fail "missing metric: $line"
done
if grep -Eq '^autocert_(pqc|tls)_.*example[.]test' "$prefix/metrics.txt"; then
    fail 'a server name became a post-quantum label'
fi
printf 'PASS handshake and policy metrics\n'
stop
server_cnf=$prefix/openssl.cnf

opt_in='autocert_pqc hybrid;'
mixed_config "$candidate_so" "$opt_in $seed" '' 'autocert_pqc auto;'
start "$candidate" unmanaged "$classical"
grep -Fq '(autocert_pqc hybrid): TLS 1.3 prefers the post-quantum hybrid key exchange X25519MLKEM768' "$log" "$prefix/server.out" || fail "candidate hybrid status"
preferred || fail "candidate hybrid SNI on unmanaged-default listener"
printf 'PASS candidate hybrid SNI on unmanaged-default listener (%s)\n' "$(<"$probe_log")"
check 'candidate hybrid default without SNI' "$port_b" - 13 "$both" "$hybrid" bootstrap
check 'candidate hybrid SNI on auto-default listener' \
    "$port_b" auto.example.test 13 "$both" "$hybrid" auto
check 'candidate server auto on hybrid default listener' \
    "$port_b" override.example.test 13 "$both" "$classical" override
check 'candidate hybrid with classical-only client' \
    "$port_a" auto.example.test 13 P-256 "$classical" auto
check 'candidate hybrid with hybrid-only client' \
    "$port_a" auto.example.test 13 "$hybrid" "$hybrid" auto
check 'candidate disjoint groups fail at TLS' \
    "$port_a" auto.example.test 13 brainpoolP256r1tls13 alert auto
grep -Fq 'no suitable key share' "$log" || fail "candidate failure was not group negotiation"
compare_classical candidate
check 'candidate TLS 1.2 on auto default without SNI' \
    "$port_b" - 12 X25519:P-256 "$classical" bootstrap
if [[ -n $seed ]]; then
    check 'seeded ACME ALPN through auto SNI' \
        "$port_a" auto.example.test 13 P-256 "$classical" challenge acme-tls/1 "$keyauth"
    # Keep the handshake inputs identical and change only the expected digest.
    rc=0
    probe "$port_a" auto.example.test 13 P-256 "$classical" challenge acme-tls/1 \
        "${keyauth%?}c" || rc=$?
    if [[ $rc != 4 ]] || ! grep -Fxq \
        "TLSv1.3 group=$classical leaf=challenge alpn=acme-tls/1 acmeIdentifier-mismatch" "$probe_log"; then
        fail 'wrong key authorization did not fail on acmeIdentifier alone'
    fi
    printf 'PASS seeded ACME ALPN wrong-authorization control (%s)\n' "$(<"$probe_log")"
    rc=0
    probe "$port_a" auto.example.test 13 P-256 "$hybrid" challenge acme-tls/1 \
        "${keyauth%?}c" || rc=$?
    if [[ $rc != 1 ]] || ! grep -Fxq \
        'invalid acmeIdentifier and unexpected TLS group' "$probe_log"; then
        fail 'wrong group and authorization were not distinguished from a group-only mismatch'
    fi
    printf 'PASS seeded ACME ALPN wrong-group and wrong-authorization control\n'
else
    check 'unseeded ACME ALPN fails without an ordinary leaf' \
        "$port_a" auto.example.test 13 P-256 internal auto acme-tls/1
fi
check 'ACME ALPN without SNI fails without an ordinary leaf' \
    "$port_b" - 13 P-256 internal auto acme-tls/1
stop

# Auto owns group selection even when an operator configured native groups.
# The prior candidate is optional locally, but supplies the exact regression
# control when comparing the repaired build to the immediately preceding one.
server_cnf=/dev/null
prior=${PQC_GROUPS_PRIOR_BIN:-}
prior_so=${PQC_GROUPS_PRIOR_SO:-}
if [[ -n $prior ]]; then
    identify "$prior" "$prior_so"
    [[ $(sha256sum < "$candidate") != "$(sha256sum < "$prior")" || \
        ( -n $candidate_so && -n $prior_so && \
          $(sha256sum < "$candidate_so") != "$(sha256sum < "$prior_so")" ) ]] \
        || fail 'candidate and prior artifacts are identical'
else
    printf 'NOT RUN prior auto directive regression control (no PQC_GROUPS_PRIOR_BIN supplied)\n'
fi
for policy in '' 'autocert_pqc auto;' "$opt_in" 'autocert_pqc off;'; do
    for directive in 'ssl_ecdh_curve secp384r1;' 'ssl_conf_command Groups P-384;' \
                     'ssl_conf_command Curves P-384;' \
                     'ssl_conf_command ECDHParameters P-384;'; do
        for scope in http server; do
            label="${policy:-implicit auto} $scope $directive"
            for version in prior candidate; do
                if [[ $version = prior ]]; then
                    [[ -n $prior && ( -z $policy || $policy = 'autocert_pqc auto;' ) ]] || continue
                    bin=$prior module=$prior_so expected=secp384r1
                else
                    bin=$candidate module=$candidate_so expected=$hybrid
                    [[ $policy != "$opt_in" && $policy != 'autocert_pqc off;' ]] || expected=secp384r1
                fi
                if [[ $scope = http ]]; then
                    begin_config "$module" "$policy $directive ssl_conf_command MinProtocol TLSv1.3;"
                    vhost override "listen 127.0.0.1:$port_a ssl;"
                else
                    begin_config "$module" "$policy"
                    vhost override "listen 127.0.0.1:$port_a ssl;" \
                        "$directive ssl_conf_command MinProtocol TLSv1.3;"
                fi
                printf '}\n' >> "$conf"
                ready=secp384r1
                [[ $expected != "$hybrid" ]] || ready=$classical
                start "$bin" bootstrap "$ready"
                if [[ $version = prior ]]; then
                    rc=0
                    probe "$port_a" override.example.test 13 "P-384:$hybrid" "$hybrid" override || rc=$?
                    if [[ $rc != 3 ]] || ! grep -Fxq \
                        "TLSv1.3 group-mismatch expected=$hybrid actual=secp384r1 leaf=verified" "$probe_log"; then
                        fail "prior $label did not fail the hybrid assertion on group alone"
                    fi
                fi
                check "$version $label" \
                    "$port_a" override.example.test 13 "P-384:$hybrid" "$expected" override
                check "$version $label preserves MinProtocol" \
                    "$port_a" override.example.test 12 P-384 protocol override
                if [[ $version = prior || $policy = "$opt_in" ]]; then
                    grep -Fq 'key exchange unchanged, as ssl_ecdh_curve or ssl_conf_command sets the groups' "$log" "$prefix/server.out" || fail "$version $label status"
                elif [[ $policy != 'autocert_pqc off;' ]]; then
                    grep -Fq 'TLS 1.3 prefers the post-quantum hybrid key exchange X25519MLKEM768' "$log" "$prefix/server.out" || fail "$version $label hybrid status"
                fi
                stop
            done
        done
    done
done

# These ECDHParameters values set no group, so the default still applies.
for value in automatic +AutoMatic; do
    begin_config "$candidate_so" "ssl_conf_command ECDHParameters $value;"
    vhost auto "listen 127.0.0.1:$port_a ssl;"
    printf '}\n' >> "$conf"
    start "$candidate" bootstrap "$classical"
    check "default with ECDHParameters $value" \
        "$port_a" auto.example.test 13 "$both" "$hybrid" auto
    stop
done
server_cnf=$prefix/openssl.cnf

begin_config "$candidate_so" "$opt_in"
vhost tls12 "listen 127.0.0.1:$port_a ssl;" 'ssl_protocols TLSv1.2;'
printf '}\n' >> "$conf"
start "$candidate" bootstrap "$classical" 12
check 'TLS 1.2-only auto server' "$port_a" tls12.example.test 12 X25519:P-256 "$classical" tls12
grep -Fq 'key exchange unchanged, as TLS 1.3 is disabled' "$log" "$prefix/server.out" || fail "TLS 1.2-only policy status"
stop

mixed_config "$candidate_so" 'autocert_pqc require;'
if OPENSSL_CONF="$prefix/openssl.cnf" "$candidate" -t -p "$prefix/" -c "$conf" \
    > "$prefix/server.out" 2>&1; then
    fail 'require must reject configuration'
fi
grep -Fq '"autocert_pqc require" cannot be enforced for server "auto.example.test"' \
    "$prefix/server.out" "$log" || fail 'require rejected for an unexpected reason'
printf 'PASS strict require rejected at config time\n'

unsupported() {
    local run=$1 mode=${2:-hybrid}
    grep -Fq "(autocert_pqc $mode): key exchange unchanged, as the OpenSSL library offers no X25519MLKEM768" "$log" "$prefix/server.out" \
        || fail "$run did not report hybrid group unavailable"
    # Only an explicit "hybrid" warns; the default stays at notice.
    if grep -Fq '"autocert_pqc hybrid" has no effect' "$log" "$prefix/server.out"; then
        [[ $mode = hybrid ]] || fail "$run warned for mode=$mode"
    else
        [[ $mode = auto ]] || fail "$run did not warn for mode=$mode"
    fi
    check "$run auto falls back" "$port_a" auto.example.test 13 "$both" "$classical" auto
    check "$run auto default without SNI falls back" "$port_b" - 13 "$both" "$classical" bootstrap
    check "$run hybrid-only fails at TLS" "$port_a" auto.example.test 13 "$hybrid" alert auto
    grep -Fq 'no suitable key share' "$log" || fail "$run failure was not group negotiation"
}

mixed_config "$candidate_so" "$opt_in"
start "$candidate" unmanaged "$classical" 13 "$prefix/no-hybrid.so"
grep -Fq 'PQC fixture: backend rejected requested hybrid group list' "$prefix/server.out" \
    || fail "simulated unsupported backend did not intercept the candidate probe"
unsupported 'simulated unsupported backend'
stop

mixed_config "$candidate_so" ''
start "$candidate" unmanaged "$classical" 13 "$prefix/no-hybrid.so"
unsupported 'simulated unsupported backend, default policy' auto
stop

# Key-exchange-only require needs a build configured with AUTOCERT_TEST=1 and
# AUTOCERT_TEST_PQC_REQUIRE=1. The candidate above must still reject it.
require_so=${PQC_GROUPS_REQUIRE_SO:-}
require_bin=${PQC_GROUPS_REQUIRE_BIN:-}
strict_rejected() {
    local label=$1 reason=$2
    : > "$log"
    if OPENSSL_CONF="$prefix/openssl.cnf" LD_PRELOAD="${3:-}" "$require_bin" -t \
        -p "$prefix/" -c "$conf" > "$prefix/server.out" 2>&1; then
        fail "$label must reject configuration"
    fi
    grep -Fq "\"autocert_pqc require\" cannot be enforced for server \"auto.example.test\" (TLS: $reason," \
        "$prefix/server.out" "$log" || fail "$label rejected for an unexpected reason"
    printf 'PASS %s rejected (%s)\n' "$label" "$reason"
}

if [[ -n $require_bin ]]; then
    identify "$require_bin" "$require_so"
    strict='autocert_pqc require;'
    mixed_config "$require_so" '' "$strict" 'autocert_pqc auto;'
    start "$require_bin" unmanaged "$classical"
    grep -Fq 'mode=require tls=require-groups-enforced' "$log" "$prefix/server.out" \
        || fail 'require test build status'
    # The client sends only a P-256 share first; require the HelloRetryRequest.
    PQC_GROUPS_EXPECT_HRR=1 check 'require SNI on unmanaged-default listener via HRR' \
        "$port_a" auto.example.test 13 "$both" "$hybrid" auto
    check 'require hybrid share first needs no HRR' \
        "$port_a" auto.example.test 13 "$hybrid:P-256" "$hybrid" auto
    rc=0
    PQC_GROUPS_EXPECT_HRR=1 probe "$port_a" auto.example.test 13 "$hybrid:P-256" "$hybrid" auto || rc=$?
    if [[ $rc != 1 ]] || ! grep -Fq "group=$hybrid without HelloRetryRequest" "$probe_log"; then
        fail 'HRR assertion accepted a handshake without a retry'
    fi
    printf 'PASS HRR assertion negative control\n'
    check 'require default without SNI' "$port_b" - 13 "$both" "$hybrid" bootstrap
    check 'require SNI on require-default listener' \
        "$port_b" auto.example.test 13 "$both" "$hybrid" auto
    check 'require hybrid-only client' "$port_a" auto.example.test 13 "$hybrid" "$hybrid" auto
    check 'require classical-only client fails at TLS' \
        "$port_a" auto.example.test 13 P-256:X25519 alert auto
    check 'require classical-only client without SNI fails at TLS' \
        "$port_b" - 13 P-256:X25519 alert auto
    check 'require TLS 1.2 client fails' "$port_a" auto.example.test 12 X25519:P-256 protocol auto
    check 'require TLS 1.2 client without SNI fails' "$port_b" - 12 X25519:P-256 protocol auto
    check 'require leaves unmanaged default classical' "$port_a" - 13 "$both" "$classical" unmanaged
    check 'require leaves unmanaged SNI classical' \
        "$port_b" unmanaged.example.test 13 "$both" "$classical" unmanaged
    check 'require leaves off vhost classical' "$port_a" off.example.test 13 "$both" "$classical" off
    check 'require leaves auto vhost classical' \
        "$port_b" override.example.test 13 "$both" "$classical" override
    check 'require leaves classical-only client on off vhost' \
        "$port_a" off.example.test 13 P-256 "$classical" off
    check 'require leaves TLS 1.2 on off vhost' "$port_b" off.example.test 12 X25519:P-256 "$classical" off
    stop

    # Operator groups on the listener default must not bypass a strict vhost.
    begin_config "$require_so" ''
    vhost unmanaged "listen 127.0.0.1:$port_a ssl default_server;" \
        'autocert off; ssl_ecdh_curve secp384r1;'
    vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict"
    printf '}\n' >> "$conf"
    start "$require_bin" unmanaged secp384r1
    check 'require SNI behind operator-groups default' \
        "$port_a" auto.example.test 13 "P-384:$hybrid" "$hybrid" auto
    check 'require classical-only client behind operator-groups default fails' \
        "$port_a" auto.example.test 13 P-384 alert auto
    check 'operator-groups default keeps its groups' "$port_a" - 13 "P-384:$hybrid" secp384r1 unmanaged
    stop

    # A TLS 1.2-only listener default switches to the strict vhost's protocols.
    begin_config "$require_so" ''
    vhost tls12 "listen 127.0.0.1:$port_a ssl default_server;" 'autocert off; ssl_protocols TLSv1.2;'
    vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict"
    printf '}\n' >> "$conf"
    start "$require_bin" tls12 "$classical" 12
    check 'require SNI behind TLS 1.2-only default' \
        "$port_a" auto.example.test 13 "$both" "$hybrid" auto
    check 'TLS 1.2-only default unchanged' "$port_a" - 12 X25519:P-256 "$classical" tls12
    stop

    # A listener-level maximum below TLS 1.3 fails closed with protocol_version.
    begin_config "$require_so" ''
    vhost unmanaged "listen 127.0.0.1:$port_a ssl default_server;" \
        'autocert off; ssl_conf_command MaxProtocol TLSv1.2;'
    vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict"
    printf '}\n' >> "$conf"
    start "$require_bin" unmanaged "$classical" 12
    check 'require SNI behind TLS 1.2-capped default fails' \
        "$port_a" auto.example.test 13 "$both" protocol auto
    grep -Fq 'strict PQ key exchange needs TLS 1.3' "$log" || fail 'capped listener reason'
    stop

    # The strict route overrides ticket and early-data settings on both
    # listener defaults. The ordinary route still resumes on the same host.
    begin_config "$require_so" ''
    vhost off "listen 127.0.0.1:$port_a ssl default_server;" \
        'autocert_pqc off; ssl_session_tickets on; ssl_early_data on;'
    vhost auto "listen 127.0.0.1:$port_a ssl;
                listen 127.0.0.1:$port_b ssl default_server;" \
        "$strict ssl_session_tickets on; ssl_early_data on;"
    printf '}\n' >> "$conf"
    start "$require_bin" bootstrap "$classical"
    PQC_GROUPS_NO_TICKET=1 check 'require default issues no ticket' \
        "$port_b" auto.example.test 13 "$hybrid:P-256" "$hybrid" auto
    PQC_GROUPS_NO_TICKET=1 check 'require SNI behind off default issues no ticket' \
        "$port_a" auto.example.test 13 "$hybrid:P-256" "$hybrid" auto
    PQC_GROUPS_RESUME=1 PQC_GROUPS_EARLY_DATA=1 probe "$port_a" off.example.test 13 \
        "$both" "$classical" off || fail 'early data control on off vhost'
    grep -Fq 'early-data=accepted' "$probe_log" || fail 'off vhost did not accept early data'
    printf 'PASS early data control on off vhost (%s)\n' "$(<"$probe_log")"
    stop

    for directive in 'ssl_ecdh_curve X25519MLKEM768;' 'ssl_conf_command Groups X25519MLKEM768;' \
                     'ssl_conf_command ECDHParameters X25519MLKEM768;'; do
        begin_config "$require_so" ''
        vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict $directive"
        printf '}\n' >> "$conf"
        strict_rejected "require with $directive" operator-groups
    done

    # "ECDHParameters automatic" sets no group, so "require" still accepts it.
    begin_config "$require_so" ''
    vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict ssl_conf_command ECDHParameters automatic;"
    printf '}\n' >> "$conf"
    OPENSSL_CONF="$prefix/openssl.cnf" "$require_bin" -t -p "$prefix/" -c "$conf" \
        > "$prefix/server.out" 2>&1 || fail 'require rejected ECDHParameters automatic'
    printf 'PASS require accepts ECDHParameters automatic\n'

    begin_config "$require_so" ''
    vhost auto "listen 127.0.0.1:$port_a ssl;" "$strict ssl_protocols TLSv1.2;"
    printf '}\n' >> "$conf"
    strict_rejected 'require on a TLS 1.2-only server' tls13-disabled

    mixed_config "$require_so" '' "$strict"
    strict_rejected 'require with an unsupported backend' backend-algorithms-unavailable \
        "$prefix/no-hybrid.so"
else
    printf 'NOT RUN key-exchange-only require (no PQC_GROUPS_REQUIRE_BIN supplied)\n'
fi

if [[ -n $legacy ]]; then
    identify "$legacy" "$legacy_so"
    mixed_config "$legacy_so" "$opt_in"
    start "$legacy" unmanaged "$classical"
    unsupported 'real legacy backend'
    stop
    mixed_config "$legacy_so" ''
    start "$legacy" unmanaged "$classical"
    unsupported 'real legacy backend, default policy' auto
    stop
else
    printf 'NOT RUN optional real legacy backend (no exact legacy binary supplied)\n'
fi
