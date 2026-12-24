#!/usr/bin/env bash
#
# Config-time rejection tests (nginx -t only, no network/docker). Asserts the
# module fails configuration — rather than misbehaving at runtime — for invalid
# directive values.
#
# Covers config-time rejection and acceptance boundaries for directives whose
# invalid values would otherwise fail later during issuance or runtime.
#
# Inputs (env):
#   SERVER_BIN   - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR- build dir holding objs/*.so (defaults to dir of SERVER_BIN)

set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-cfgreject.XXXXXX")
trap 'ac_rm_rf "$PREFIX"' EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
# store mode must not depend on the caller's umask (the driver refuses a
# group/other-writable store, and mkdir's mode is umask-filtered).
chmod 0700 "$PREFIX/store"

# Port 8443 avoids the privileged-bind failure that would make every `-t` fail
# regardless of the directive under test (the reason we grep for the SPECIFIC
# rejection message below, not just a non-zero exit).
PORT="${PORT:-${AC_PORT_8443:-8443}}"

# Asserts `nginx -t` rejects the body AND logs the expected reason substring.
expect_reject() {
    local label="$1" body="$2" want="$3"
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
$body
    server { listen $PORT; server_name x.example.com; }
}
EOF
    # Detect rejection by `-t` exit status, not by the absence of the
    # "syntax is ok" line: angie prints "syntax is ok" for the *parse* phase
    # and only then fails the init test (init_main_conf), so the string-based
    # heuristic wrongly read a rejected angie config as accepted. The high
    # PORT above means no privileged bind can make `-t` fail spuriously, so a
    # non-zero exit reliably means "config rejected" on both nginx and angie.
    local out rc=0
    out=$("$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "::error::$label: config was ACCEPTED (-t exit 0) but should be rejected"
        printf '%s\n' "$out" | sed 's/^/    /'
        return 1
    fi
    if ! grep -q "$want" <<< "$out"; then
        echo "::error::$label: rejected, but not for the expected reason ($want)"
        printf '%s\n' "$out" | sed 's/^/    /'
        return 1
    fi
    echo "✓ $label rejected at config time"
}

# Asserts `nginx -t` accepts a complete config. Capture the output so a failure
# is diagnosable without piping the server through an early-exiting `grep -q`.
expect_accept() {
    local label="$1" out rc=0
    out=$("$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" 2>&1) || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "::error::$label was rejected"
        printf '%s\n' "$out" | sed 's/^/    /'
        return 1
    fi
    echo "✓ $label accepted"
}

# 0 is the value ngx_conf_set_sec_slot accepts but the driver cannot use; our
# explicit post-parse check rejects it with this message. (A negative value is
# already rejected by the sec parser itself, with a generic "invalid value".)
expect_reject "autocert_dns_hook_timeout 0" "    autocert_dns_hook_timeout 0;" \
    "autocert_dns_hook_timeout must be greater than 0"
expect_reject "autocert_dns_hook_timeout -1" "    autocert_dns_hook_timeout -1;" \
    "invalid value"

# D5 (#16): autocert_wildcard must be a sole leading-label wildcard. A concrete
# name (or any non "*." form) is rejected at parse by the directive setter.
expect_reject "autocert_wildcard non-wildcard arg" \
    "    autocert_wildcard example.com;" \
    "is not a leading-label wildcard"
expect_reject "autocert_wildcard embedded star" \
    "    autocert_wildcard *.ex*ple.com;" \
    "is not a leading-label wildcard"
# Codex LOW: an empty label ("*..example.com") or trailing dot must be rejected
# at config time, not silently suppress a concrete name then fail at issuance.
expect_reject "autocert_wildcard empty label" \
    "    autocert_wildcard *..example.com;" \
    "is not a leading-label wildcard"
expect_reject "autocert_wildcard trailing dot" \
    "    autocert_wildcard *.example.com.;" \
    "is not a leading-label wildcard"

# D5: a wildcard cert is unissuable over http-01 / tls-alpn-01, so an
# autocert_wildcard with a non-dns-01 challenge is rejected at postconfig. The
# default is never dns-01, so leaving autocert_challenge unset is rejected too.
expect_reject "autocert_wildcard with autocert_challenge unset" \
    "    autocert_wildcard *.example.com;" \
    "autocert_wildcard requires \"autocert_challenge dns-01\""
expect_reject "autocert_wildcard under http-01" \
    "    autocert_challenge http-01;
    autocert_wildcard *.example.com;" \
    "autocert_wildcard requires \"autocert_challenge dns-01\""

# Sanity: a positive timeout is accepted (config syntax ok).
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_dns_hook_timeout 15s;
    server { listen $PORT; server_name x.example.com; }
}
EOF
expect_accept "valid autocert_dns_hook_timeout"

# Phase B dual-cert: autocert_key_type is a 1-4 element list. Two ECDSA types
# collide on the flat privkey.pem/fullchain.pem name; two RSA types collide on
# the .rsa. name; a repeated value and >4 are rejected.
expect_reject "autocert_key_type two ECDSA" \
    "    autocert_key_type p256 p384;" \
    "more than one ECDSA"
expect_reject "autocert_key_type two RSA" \
    "    autocert_key_type rsa2048 rsa4096;" \
    "more than one RSA"
expect_reject "autocert_key_type duplicate value" \
    "    autocert_key_type rsa3072 rsa3072;" \
    "duplicate key type"
expect_reject "autocert_key_type over cap" \
    "    autocert_key_type p256 p384 rsa2048 rsa3072 rsa4096;" \
    "at most 4 key types"

# The renewal window is min(renew_before, lifetime / 3), so a large value cannot
# make every sweep reissue. The <= 89d config limit (LE certs live 90d) still
# rejects nonsense values up front.
expect_reject "autocert_renew_before over 89d" \
    "    autocert_renew_before 90d;" \
    "autocert_renew_before must be > 0 and <= 89d"
expect_reject "autocert_renew_before absurd" \
    "    autocert_renew_before 999999999;" \
    "autocert_renew_before must be > 0 and <= 89d"

# Sanity: a normal renew_before window is accepted.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_renew_before 30d;
    server { listen $PORT; server_name x.example.com; }
}
EOF
expect_accept "valid autocert_renew_before"

# autocert_handshake_load_limit is parsed by the hand-rolled uint setter
# (ngx_http_autocert_uint_slot), which rejects non-numeric values and duplicate
# directives. Either guard must fire at config time, not silently drop the check.
expect_reject "autocert_handshake_load_limit non-numeric" \
    "    autocert_handshake_load_limit abc;" \
    "invalid number \"abc\""
expect_reject "autocert_handshake_load_limit negative" \
    "    autocert_handshake_load_limit -1;" \
    "invalid number \"-1\""
expect_reject "autocert_handshake_load_limit duplicate" \
    "    autocert_handshake_load_limit 100;
    autocert_handshake_load_limit 200;" \
    "\"autocert_handshake_load_limit\" directive is duplicate"

# Sanity: a valid handshake_load_limit is accepted.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_handshake_load_limit 0;
    server { listen $PORT; server_name x.example.com; }
}
EOF
expect_accept "autocert_handshake_load_limit 0 (unlimited)"

# ngx_autocert_sec_to_msec_clamped() silently caps resolver_timeout above
# 3600s to 3600000ms at runtime; reject the confusing gap at config load
# instead (same reasoning as autocert_renew_before above).
expect_reject "autocert_resolver_timeout over 3600s" \
    "    autocert_resolver_timeout 3601s;" \
    "autocert_resolver_timeout must be <= 3600s"
expect_reject "autocert_resolver_timeout absurd" \
    "    autocert_resolver_timeout 999999999;" \
    "autocert_resolver_timeout must be <= 3600s"

# Sanity: an in-range resolver_timeout, including the cap itself, is accepted.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_resolver_timeout 3600s;
    server { listen $PORT; server_name x.example.com; }
}
EOF
expect_accept "valid autocert_resolver_timeout"

# --- IP-address certs (RFC 8738) ---------------------------------------------

# An IP identifier can only be validated over http-01 / tls-alpn-01; dns-01 is
# meaningless for an address (no zone to place a TXT under). The name loop
# rejects an IP server_name under dns-01 at postconfig. The reject template
# hardcodes a dns server_name, so these use a bespoke config with an IP name.
expect_reject_ip() {
    local label="$1" name="$2" chal="$3" want="$4"
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_challenge $chal;
    autocert_dns_hook_add /bin/true;
    autocert_dns_hook_remove /bin/true;
    server { listen $PORT; server_name $name; }
}
EOF
    local out rc=0
    out=$("$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" 2>&1) || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "::error::$label: config ACCEPTED but should be rejected"
        printf '%s\n' "$out" | sed 's/^/    /'; return 1
    fi
    grep -q "$want" <<< "$out" || {
        echo "::error::$label: rejected, but not for expected reason ($want)"
        printf '%s\n' "$out" | sed 's/^/    /'; return 1; }
    echo "✓ $label rejected at config time"
}

expect_reject_ip "IPv4 server_name under dns-01" "192.0.2.1" "dns-01" \
    "cannot issue a certificate for IP address"
# nginx stores an IPv6 server_name unbracketed, e.g. "2001:db8::1".
expect_reject_ip "IPv6 server_name under dns-01" "2001:db8::1" "dns-01" \
    "cannot issue a certificate for IP address"

# autocert_profile is emitted verbatim into the newOrder JSON, so a value with a
# JSON-special / out-of-charset byte is rejected at config load. Use a quoted
# value so the out-of-charset byte reaches our check rather than tripping the
# nginx tokenizer first (a bare '"' or '{' is a config metacharacter).
expect_reject "autocert_profile with slash" \
    '    autocert_profile "a/b";' \
    "autocert_profile .* contains an invalid character"
expect_reject "autocert_profile with space" \
    '    autocert_profile "a b";' \
    "autocert_profile .* contains an invalid character"

# Sanity: an IP server_name under http-01 and a valid profile are accepted.
cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    autocert_challenge http-01;
    autocert_profile shortlived;
    server { listen $PORT; server_name 192.0.2.1; }
    server { listen $PORT; server_name 2001:db8::1; }
}
EOF
expect_accept "IP server_names + autocert_profile under http-01"

# --- Catch-all placeholders "_" and "" ---------------------------------------

# Under an inherited http{} `autocert on`, "_" and "" are skipped with one
# NOTICE per server instead of the LDH emerg; a server{} that enables autocert
# itself with only placeholders, one of them "_", is an emerg.
# Postconfiguration logs to the startup error log, not to the config's
# error_log, and the notice and the "N name(s) enabled" summary never reach
# stderr, so these cases pin that log with -e and read it. $1 is one
# http-level line, so the first server is line 8.
write_catchall() {
    cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log notice;
events {}
http {  # ca-guard: -t only
    autocert_contact a@b.com;
    autocert_store_path $PREFIX/store;
    $1
$2
}
EOF
}

# Runs `-t` on the written config and leaves its error log in $CATCHALL_LOG,
# stripped of the timestamp and pid, one "[level] message" per line.
CATCHALL_RC=0
CATCHALL_LOG=
run_catchall() {
    : > "$PREFIX/logs/error.log"
    CATCHALL_RC=0
    "$SERVER_BIN" -t -p "$PREFIX" -e "$PREFIX/logs/error.log" \
        -c "$PREFIX/conf/nginx.conf" > "$PREFIX/logs/t.out" 2>&1 \
        || CATCHALL_RC=$?
    CATCHALL_LOG=$(sed -E 's/^[0-9/]+ [0-9:]+ \[([a-z]+)\] [0-9]+#[0-9]+: /[\1] /' \
        "$PREFIX/logs/error.log")
}

catchall_fail() {
    echo "::error::$1"
    printf '%s\n' "$CATCHALL_LOG" | sed 's/^/    /'
    sed 's/^/    out: /' "$PREFIX/logs/t.out"
    return 1
}

# $1 label, $2 expected count, $3 exact log line.
expect_line_count() {
    local got
    got=$(grep -cxF -- "$3" <<<"$CATCHALL_LOG" || true)
    [ "$got" = "$2" ] || catchall_fail "$1: want $2 x [$3], got $got"
}

# $1 label, $2 expected count, $3 basic regex.
expect_match_count() {
    local got
    got=$(grep -c -- "$3" <<<"$CATCHALL_LOG" || true)
    [ "$got" = "$2" ] || catchall_fail "$1: want $2 x /$3/, got $got"
}

# $1 listen text, $2 line of the server block.
catchall_notice() {
    printf '%s' '[notice] autocert: catch-all server_name "_" or "" gets no' \
        " certificate (listen $1); catch-all matching comes from" \
        ' "listen ... default_server", not from "_": add the listen IP' \
        ' address to server_name to issue an IP certificate for direct-IP' \
        ' clients without SNI, or a hostname for clients that send it in' \
        " $PREFIX/conf/nginx.conf:$2"
}

# Accepted, no emerg, $2 notices in total, $3 names collected.
expect_catchall_ok() {
    local label="$1" notices="$2" names="$3"
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "$label: rejected (rc=$CATCHALL_RC)"
    expect_match_count "$label emerg" 0 '^\[emerg\]'
    expect_match_count "$label notices" "$notices" \
        '^\[notice\] autocert: catch-all'
    expect_line_count "$label names" 1 \
        "[notice] autocert: $names name(s) enabled for issuance across 1 CA(s)"
}

V4A="127.0.0.1:$PORT"
V4B="127.0.0.2:$PORT"

# (a) http-level on + `server_name _;` only: accepted, one notice naming both
# listen addresses, "_" not collected (0 names).
write_catchall "autocert on;" \
"    server { listen $V4A default_server; listen $V4B; server_name _; }"
run_catchall
expect_catchall_ok "catch-all (a) _ only" 1 0
expect_line_count "catch-all (a) notice" 1 \
    "$(catchall_notice "$V4A default_server, $V4B default_server" 8)"
echo "✓ catch-all (a): server_name _ under http-level autocert on skipped"

# (b) "_" or "" next to real names: the real names are issued, the placeholder
# is skipped, one notice per server; the second server is not the default.
write_catchall "autocert on;" \
"    server { listen $V4A default_server; server_name _ a.example.com; }
    server { listen $V4A; server_name \"\" b.example.com; }"
run_catchall
expect_catchall_ok "catch-all (b) mixed" 2 2
expect_line_count "catch-all (b) notice 1" 1 \
    "$(catchall_notice "$V4A default_server" 8)"
expect_line_count "catch-all (b) notice 2" 1 "$(catchall_notice "$V4A" 9)"
echo "✓ catch-all (b): real names kept next to _ and \"\""

# (c) `server_name "";` and a server with no server_name (nginx's default "")
# behave like (a); a server that turns autocert off logs nothing.
write_catchall "autocert on;" \
"    server { listen $V4A; server_name \"\"; }
    server { listen $V4B; }
    server { listen 127.0.0.3:$PORT; server_name _; autocert off; }"
run_catchall
expect_catchall_ok "catch-all (c) empty name" 2 0
expect_line_count "catch-all (c) notice 1" 1 \
    "$(catchall_notice "$V4A default_server" 8)"
expect_line_count "catch-all (c) notice 2" 1 \
    "$(catchall_notice "$V4B default_server" 9)"
echo "✓ catch-all (c): server_name \"\" and no server_name skipped"

# (d) `autocert on` inside a server with a "_" and no name that can be issued
# (only placeholders, regex, leading-dot or non-dns-01 wildcard names) asks for
# a certificate that cannot be issued: emerg. "_" already failed the LDH gate
# before, so no config that loaded breaks.
CATCHALL_EMERG='[emerg] autocert: "autocert on" is set in a server whose'\
' server_name includes "_" but has no name to issue (only placeholders,'\
' regex, leading-dot or non-dns-01 wildcard names); add a hostname or the'\
" listen IP address to server_name in $PREFIX/conf/nginx.conf:8"
for sn in _ '_ ""' '_ ~^re\.example\.com$' '_ .example.com' \
    '_ *.example.com' '_ ~^re\.example\.com$ .example.com'; do
    write_catchall "" "    server { listen $V4A; server_name $sn; autocert on; }"
    run_catchall
    [ "$CATCHALL_RC" -ne 0 ] \
        || catchall_fail "catch-all (d) server_name $sn: accepted"
    expect_line_count "catch-all (d) server_name $sn" 1 "$CATCHALL_EMERG"
    echo "✓ catch-all (d): server-level autocert on + server_name $sn rejected"
done

# (d2) server-level `autocert on` + `server_name "";` only was accepted before
# (a runtime-only catch-all gateway): still accepted, with exactly one notice.
write_catchall "" "    server { listen $V4A; server_name \"\"; autocert on; }"
run_catchall
expect_catchall_ok "catch-all (d2) local + \"\" only" 1 0
expect_line_count "catch-all (d2) notice" 1 \
    "$(catchall_notice "$V4A default_server" 8)"
echo "✓ catch-all (d2): server-level autocert on + server_name \"\" accepted"

# (d3) the same without a server_name directive (nginx's default ""): accepted.
write_catchall "" "    server { listen $V4A; autocert on; }"
run_catchall
expect_catchall_ok "catch-all (d3) local + no server_name" 1 0
expect_line_count "catch-all (d3) notice" 1 \
    "$(catchall_notice "$V4A default_server" 8)"
echo "✓ catch-all (d3): server-level autocert on without server_name accepted"

# (d4) the same "_" + regex under an inherited http-level enable is not the
# server's own request: accepted with the notice, nothing collected.
write_catchall "autocert on;" \
"    server { listen $V4A; server_name _ ~^re\\.example\\.com\$; }"
run_catchall
expect_catchall_ok "catch-all (d4) inherited + _ regex" 1 0
echo "✓ catch-all (d4): inherited autocert on with _ and a regex name accepted"

# (d) boundaries: a server-level enable with one real name next to "_", or
# with an autocert_wildcard to issue, is accepted with the notice.
write_catchall "" \
"    server { listen $V4A; server_name _ a.example.com; autocert on; }"
run_catchall
expect_catchall_ok "catch-all (d) local + real name" 1 1
write_catchall "" \
"    server { listen $V4A; server_name _ 192.0.2.1; autocert on; }"
run_catchall
expect_catchall_ok "catch-all (d) local + _ IP literal" 1 1
write_catchall "autocert_challenge dns-01; autocert_dns_hook_add /bin/true;
    autocert_dns_hook_remove /bin/true;" \
"    server { listen $V4A; server_name _; autocert on;
        autocert_wildcard *.example.com; }"
run_catchall
expect_catchall_ok "catch-all (d) local + wildcard" 1 1
# "_" + a leading-label wildcard server_name under dns-01: that wildcard
# reaches add_name, so it is the name to issue and there is no emerg.
write_catchall "autocert_challenge dns-01; autocert_dns_hook_add /bin/true;
    autocert_dns_hook_remove /bin/true;" \
"    server { listen $V4A; server_name _ *.example.com; autocert on; }"
run_catchall
expect_catchall_ok "catch-all (d) local + _ dns-01 wildcard name" 1 1
# "_" + a regex name next to a server autocert_wildcard: the wildcard is the
# name to issue, so no emerg.
write_catchall "autocert_challenge dns-01; autocert_dns_hook_add /bin/true;
    autocert_dns_hook_remove /bin/true;" \
"    server { listen $V4A; server_name _ ~^re\\.example\\.com\$; autocert on;
        autocert_wildcard *.example.com; }"
run_catchall
expect_catchall_ok "catch-all (d) local + _ regex + wildcard" 1 1
echo "✓ catch-all (d): server-level enable with a name to issue accepted"

# (e) Negative control: any other non-LDH, non-IP name still fails the LDH
# gate, so a typo is never silently dropped like a placeholder. nginx reports
# the closing brace (line 9). Angie's deferred postconfiguration restores the
# location of the opening brace (line 4).
http_context_line=9
if [[ $("$SERVER_BIN" -v 2>&1) == *"Angie version: "* ]]; then
    http_context_line=4
fi
for bad in exa..mple.com -- _foo __; do
    write_catchall "autocert on;" "    server { listen $V4A; server_name $bad; }"
    run_catchall
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "catch-all (e) $bad: accepted"
    expect_line_count "catch-all (e) $bad" 1 \
        "[emerg] autocert: \"$bad\" is not a valid DNS name or IP address (bad or oversized LDH label, illegal character, or leading/trailing hyphen) in $PREFIX/conf/nginx.conf:$http_context_line"
    echo "✓ catch-all (e): server_name $bad still rejected"
done

# autocert_staging presets: off | on | letsencrypt | magnolia. "on" stays the
# Let's Encrypt staging alias; "magnolia" selects the Magnolia Insecure MTC CA.
expect_reject "autocert_staging unknown preset" \
    "    autocert_staging bogus;" \
    "invalid value \"bogus\""
expect_reject "autocert_staging duplicate" \
    "    autocert_staging magnolia; autocert_staging on;" \
    "is duplicate"
expect_reject "autocert_staging magnolia + autocert_ca" \
    "    autocert_staging magnolia; autocert_ca https://127.0.0.1:1/ca;" \
    "mutually exclusive"

# Write two vhosts with separate CA selectors. By default they claim the
# same name so a conflict reports both effective URLs.
write_staging_pair() {
    write_catchall "autocert on;" \
"    server { listen $PORT; server_name s.example.com; $1; }
    server { listen $PORT; server_name ${3:-s.example.com}; $2; }"
}

MAGNOLIA_URL="https://acme.insecure.exp.magnolia-ca.dev/directory"
LE_STAGING_URL="https://acme-staging-v02.api.letsencrypt.org/directory"

write_staging_pair "autocert_staging magnolia" "autocert_staging letsencrypt"
rc=0
out=$("$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" 2>&1) || rc=$?
if [ "$rc" -eq 0 ]; then
    echo "::error::autocert_staging magnolia vs letsencrypt: same name accepted"
    exit 1
fi
for want in "\"$MAGNOLIA_URL\"" "\"$LE_STAGING_URL\""; do
    if ! grep -qF "$want" <<<"$out"; then
        echo "::error::autocert_staging preset did not resolve to $want"
        printf '%s\n' "$out" | sed 's/^/    /'
        exit 1
    fi
done
echo "✓ autocert_staging magnolia and letsencrypt resolve to their directories"

# "on" and "letsencrypt" are one CA URL, so the shared name is not a conflict.
write_staging_pair "autocert_staging on" "autocert_staging letsencrypt"
expect_accept "autocert_staging on == letsencrypt"
write_staging_pair "autocert_staging letsencrypt" "autocert_ca $LE_STAGING_URL"
expect_accept "autocert_staging letsencrypt == explicit LE staging"
write_staging_pair "autocert_staging magnolia" "autocert_staging magnolia"
expect_accept "autocert_staging magnolia"
write_staging_pair "autocert_staging off" "autocert_staging off"
expect_accept "autocert_staging off"

for first in "autocert_staging magnolia" "autocert_ca $MAGNOLIA_URL"; do
    if [ "$first" = "autocert_staging magnolia" ]; then
        second="autocert_ca $MAGNOLIA_URL"
    else
        second="autocert_staging magnolia"
    fi
    write_staging_pair "$first" "$second" explicit.example.com
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "mixed Magnolia: $first first"
    expect_line_count "mixed Magnolia: $first first" 1 \
        "[notice] autocert: 2 name(s) enabled for issuance across 2 CA(s)"
done
echo "✓ Magnolia preset and explicit directory use separate CA groups in both orders"

write_staging_pair "autocert_staging magnolia" "autocert_ca $MAGNOLIA_URL"
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "mixed Magnolia: shared name accepted"
expect_match_count "mixed Magnolia: shared name conflict" 1 \
    "different origin policies for CA"
echo "✓ Magnolia preset and explicit directory cannot claim the same name"

# autocert_ca names: letsencrypt | google | magnolia.
LE_URL="https://acme-v02.api.letsencrypt.org/directory"
GTS_URL="https://dv.acme-v02.api.pki.goog/directory"
GTS_STAGING_URL="https://dv.acme-v02.test-api.pki.goog/directory"
EAB="autocert_eab_kid k; autocert_eab_hmac_key aG1hYw;"

# $1 label, $2 http{} lines, $3 server lines, $4 lines of a second vhost with
# the same server_name. It is accepted only if both land in the same CA group.
write_ca_pair() {
    write_catchall "autocert on; $2" \
"    server { listen $PORT; server_name n.example.com; $3 }
    server { listen $PORT; server_name n.example.com; $4 }"
}
expect_ca() {
    write_ca_pair "$1" "$2" "$3" "$4"
    expect_accept "$1"
}
expect_ca_reject() {
    local label="$1" want="$4"
    write_catchall "autocert on; $2" \
"    server { listen $PORT; server_name n.example.com; $3 }"
    run_catchall
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "$label: accepted"
    grep -qF -- "$want" <<<"$CATCHALL_LOG" \
        || catchall_fail "$label: not rejected for: $want"
    echo "✓ $label rejected at config time"
}

# The probe tells different directories apart.
write_ca_pair probe "" "autocert_ca letsencrypt;" "autocert_ca $LE_STAGING_URL;"
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "CA probe: two CAs share a name"

# A name and its URL, in both contexts.
for spec in "letsencrypt|$LE_URL|" "google|$GTS_URL|$EAB"; do
    IFS='|' read -r name url eab <<<"$spec"
    expect_ca "http autocert_ca $name" "autocert_ca $name; $eab" "" \
        "autocert_ca $url; $eab"
    expect_ca "server autocert_ca $name" "" "autocert_ca $name; $eab" \
        "autocert_ca $url; $eab"
done
expect_ca "http autocert_ca magnolia" "autocert_ca magnolia;" "" \
    "autocert_staging magnolia;"
expect_ca "server autocert_ca magnolia" "" "autocert_ca magnolia;" \
    "autocert_staging magnolia;"
write_ca_pair magnolia "" "autocert_ca magnolia;" "autocert_ca $MAGNOLIA_URL;"
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "autocert_ca magnolia == URL"
expect_match_count "autocert_ca magnolia vs its URL" 1 \
    "different origin policies for CA"
echo "✓ autocert_ca magnolia keeps the preset's separate group"

# Server over http.
expect_ca "server letsencrypt over http google" "autocert_ca google; $EAB" \
    "autocert_ca letsencrypt;" "autocert_ca $LE_URL;"
expect_ca "server google over http letsencrypt" "autocert_ca letsencrypt;" \
    "autocert_ca google; $EAB" "autocert_ca $GTS_URL; $EAB"
expect_ca "server URL over http name" "autocert_ca magnolia;" \
    "autocert_ca $LE_URL;" "autocert_ca letsencrypt;"
expect_ca "server staging google over http name" "autocert_ca letsencrypt;" \
    "autocert_staging google; $EAB" "autocert_ca $GTS_STAGING_URL; $EAB"
expect_ca "server staging letsencrypt over http google" \
    "autocert_ca google; $EAB" "autocert_staging letsencrypt;" \
    "autocert_ca $LE_STAGING_URL;"

# Staging with each name, same and different levels.
for spec in "letsencrypt|$LE_STAGING_URL|" "google|$GTS_STAGING_URL|$EAB"; do
    IFS='|' read -r name url eab <<<"$spec"
    for st in on "$name"; do
        expect_ca "server autocert_ca $name + staging $st" "" \
            "autocert_ca $name; autocert_staging $st; $eab" \
            "autocert_ca $url; $eab"
        expect_ca "http autocert_ca $name + staging $st" \
            "autocert_ca $name; autocert_staging $st; $eab" "" \
            "autocert_ca $url; $eab"
    done
    expect_ca "autocert_staging $name alone" "" "autocert_staging $name; $eab" \
        "autocert_ca $url; $eab"
done
for st in on magnolia; do
    expect_ca "autocert_ca magnolia + staging $st" "" \
        "autocert_ca magnolia; autocert_staging $st;" \
        "autocert_staging magnolia;"
done

# Conflicts.
for pair in "letsencrypt google" "google letsencrypt" "letsencrypt magnolia" \
    "google magnolia" "magnolia letsencrypt" "magnolia google"; do
    read -r name st <<<"$pair"
    expect_ca_reject "autocert_ca $name + staging $st" "" \
        "autocert_ca $name; autocert_staging $st; $EAB" \
        "\"autocert_ca $name\" and \"autocert_staging $st\" name different CAs"
done
expect_ca_reject "http autocert_ca google + staging letsencrypt" \
    "autocert_ca google; autocert_staging letsencrypt; $EAB" "" \
    "name different CAs"
expect_ca_reject "autocert_ca URL + staging google" "" \
    "autocert_ca $GTS_URL; autocert_staging google; $EAB" "mutually exclusive"

# A server with one of the two lines must not depend on how it merges with http.
split="ambiguous CA: this server block alone selects"
# $1 http{} lines, $2 server line
reject_split() {
    expect_ca_reject "http '$1', server '$2'" "$1" "$2 $EAB" "$split"
}
for st in off on; do
    reject_split "autocert_ca google; $EAB" "autocert_staging $st;"
    reject_split "autocert_ca magnolia;" "autocert_staging $st;"
    reject_split "autocert_staging google; $EAB" "autocert_staging $st;"
done
for st in google letsencrypt on; do
    for name in google letsencrypt; do
        [ "$st" = on ] || [ "$st" = "$name" ] || continue
        reject_split "autocert_staging $st; $EAB" "autocert_ca $name;"
    done
done
expect_ca "http letsencrypt, server staging on" "autocert_ca letsencrypt;" \
    "autocert_staging on;" "autocert_ca $LE_STAGING_URL;"
expect_ca "http letsencrypt, server staging off" "autocert_ca letsencrypt;" \
    "autocert_staging off;" "autocert_ca $LE_URL;"
expect_ca "http staging on, server magnolia" "autocert_staging on;" \
    "autocert_ca magnolia;" "autocert_staging magnolia;"
expect_ca "http staging on, server URL" "autocert_staging on;" \
    "autocert_ca $LE_URL;" "autocert_ca letsencrypt; autocert_staging off;"
expect_ca "http staging letsencrypt, server google" \
    "autocert_staging letsencrypt;" "autocert_ca google; $EAB" \
    "autocert_ca $GTS_URL; $EAB"
expect_ca "http google, server staging magnolia" "autocert_ca google; $EAB" \
    "autocert_staging magnolia;" "autocert_ca magnolia;"
expect_ca "http staging google, server staging google" \
    "autocert_staging google; $EAB" "autocert_staging google; $EAB" \
    "autocert_ca $GTS_STAGING_URL; $EAB"
expect_ca "http URL, server staging off" "autocert_ca $GTS_URL;" \
    "autocert_staging off;" "autocert_ca $LE_URL;"
write_catchall "autocert on; autocert_ca google; $EAB" \
"    server { listen $PORT; server_name n.example.com; }
    server { listen $PORT; server_name off.example.com; autocert off; autocert_staging off; }"
expect_accept "disabled server is not checked"

# google needs EAB.
need="CA \"google\" requires External Account Binding"
expect_ca_reject "http google without EAB" "autocert_ca google;" "" "$need"
expect_ca_reject "server google without EAB" "" "autocert_ca google;" "$need"
expect_ca_reject "staging google without EAB" "" "autocert_staging google;" \
    "$need"
expect_ca_reject "google staging on without EAB" "" \
    "autocert_ca google; autocert_staging on;" "$need"
expect_ca_reject "google with kid only" "" \
    "autocert_ca google; autocert_eab_kid k;" "$need"
expect_ca_reject "server google does not inherit http EAB" "$EAB" \
    "autocert_ca google;" "$need"
expect_ca "server EAB with http google" "autocert_ca google;" "$EAB" \
    "autocert_ca $GTS_URL; $EAB"

# Unknown words.
unknown="unknown CA \"zerossl\" in \"autocert_ca\": use a directory URL,"
unknown="$unknown \"letsencrypt\", \"google\" or \"magnolia\""
expect_ca_reject "http autocert_ca unknown word" "autocert_ca zerossl;" "" \
    "$unknown"
expect_ca_reject "server autocert_ca unknown word" "" "autocert_ca zerossl;" \
    "$unknown"

# A CA URL must be https, at http{} and at server{} level.
for url in "http://127.0.0.1:1/directory" "ftp://127.0.0.1/directory" \
    "https://" "://127.0.0.1/directory"; do
    want="\"autocert_ca\" requires an https:// URL, not \"$url\""
    expect_ca_reject "http autocert_ca $url" "autocert_ca $url;" "" "$want"
    expect_ca_reject "server autocert_ca $url" "" "autocert_ca $url;" "$want"
done
expect_ca_reject "autocert_ca without a scheme" "" \
    "autocert_ca 127.0.0.1/directory;" \
    "unknown CA \"127.0.0.1/directory\" in \"autocert_ca\""
expect_ca_reject "http:// CA URL with a query" "" \
    "autocert_ca http://127.0.0.1:1/d?token=c2VjcmV0;" \
    "requires an https:// URL, not \"http://127.0.0.1:1/d\""
expect_match_count "CA URL query in the log" 0 'c2VjcmV0'
write_catchall "autocert on; autocert_ca http://127.0.0.1:1/directory;" ""
expect_accept "CA URL that no server uses is not checked"
write_catchall "autocert on; autocert_ca HTTPS://127.0.0.1:1/directory;" \
"    server { listen $PORT; server_name n.example.com; }"
expect_accept "autocert_ca with an upper case scheme"
write_catchall "autocert on; autocert_ca http://127.0.0.1:1/directory;" \
"    server { listen $PORT; server_name n.example.com; autocert_ca letsencrypt; }"
expect_accept "http{} CA URL that every server overrides is not checked"
write_catchall "autocert on;" \
"    server { listen $PORT; server_name ~^r; autocert_ca http://127.0.0.1:1/d; }"
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "http:// CA without static names"
expect_match_count "http:// CA without static names" 1 \
    '^\[emerg\] "autocert_ca" requires an https:// URL'
echo "✓ http:// CA for runtime names only rejected at config time"

# The EAB key must be unpadded base64url. It must never reach the log. The
# last value has a length that no encoder produces.
for key in "c2VjcmV0MQ==" "c2Vj+mV0" "c2Vj/mV0" "c2VjcmV0M"; do
    want="\"autocert_eab_hmac_key\" is not valid base64url without padding"
    for ca in "" "autocert_ca google;"; do
        lines="$ca autocert_eab_kid k; autocert_eab_hmac_key $key;"
        expect_ca_reject "http EAB key $key, ${ca:-default CA}" "$lines" "" \
            "$want"
        expect_match_count "EAB key in the log" 0 'c2Vj'
        expect_ca_reject "server EAB key $key, ${ca:-default CA}" "" "$lines" \
            "$want"
        expect_match_count "EAB key in the log" 0 'c2Vj'
    done
done
write_catchall "autocert on; autocert_eab_kid k; autocert_eab_hmac_key c2V-_mV0MQ;" \
"    server { listen $PORT; server_name n.example.com; }"
expect_accept "unpadded base64url EAB key"

# A trust file must load. A relative path is taken from the nginx prefix.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days 1 -subj "/CN=trust" -keyout "$PREFIX/trust.key" \
    -out "$PREFIX/conf/trust.pem" 2>/dev/null
: > "$PREFIX/empty.pem"
echo "not a certificate" > "$PREFIX/text.pem"
for dir in autocert_ca_trusted_certificate autocert_ca_issuance_certificate; do
    for file in absent.pem empty.pem text.pem store; do
        want="cannot load \"$PREFIX/$file\" from \"$dir\""
        expect_ca_reject "http $dir $file" "$dir $PREFIX/$file;" "" "$want"
        expect_ca_reject "server $dir $file" "" "$dir $PREFIX/$file;" "$want"
    done
    for file in trust.pem "$PREFIX/conf/trust.pem"; do
        write_catchall "autocert on; $dir $file;" \
"    server { listen $PORT; server_name n.example.com; }"
        expect_accept "$dir $file"
    done
    write_catchall "autocert on;" \
"    server { listen $PORT; server_name n.example.com; }
    server { listen $PORT; server_name \"\"; $dir $PREFIX/absent.pem; }"
    expect_accept "$dir of a server that issues nothing is not checked"
done

echo "✓✓ config-time rejection checks verified"
