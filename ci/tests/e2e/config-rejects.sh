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
#   AC_PRODUCTION- 1: the module was built without AUTOCERT_TEST
#   AC_EXPERIMENTAL- 1: it was built with AUTOCERT_EXPERIMENTAL=1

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
        if [ "${account_diagnostics:-0}" != 1 ]; then
            printf '%s\n' "$out" | sed 's/^/    /'
        else
            echo "    server exit status: $rc"
        fi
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

for hook in autocert_dns_hook_add autocert_dns_hook_remove; do
    for bad in "--" "END_OF_OPTIONS" "end_of_options=on" '""'; do
        expect_reject "$hook parameter $bad" "    $hook /bin/true $bad;" \
            "invalid parameter .* in \"$hook\" directive, expected \"end_of_options\""
    done
    expect_reject "$hook extra argument" \
        "    $hook /bin/true end_of_options end_of_options;" \
        "invalid number of arguments"
    expect_reject "$hook duplicate" \
        "    $hook /bin/true; $hook /bin/true end_of_options;" "is duplicate"
    expect_reject "$hook relative path with end_of_options" \
        "    $hook bin/true end_of_options;" "must be a non-empty absolute path"
done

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

cat > "$PREFIX/conf/nginx.conf" <<EOF
load_module $HTTP_SO;
error_log $PREFIX/logs/error.log;
events {}
http {  # ca-guard: -t only
    autocert on;
    autocert_store_path $PREFIX/store;
    autocert_challenge dns-01;
    autocert_dns_hook_add /bin/true end_of_options;
    autocert_dns_hook_remove /bin/true;
    server { listen $PORT; server_name x.example.com; }
}
EOF
expect_accept "autocert_dns_hook_add end_of_options"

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
sed -i 's/autocert_profile shortlived;/autocert_profile "";/' \
    "$PREFIX/conf/nginx.conf"
grep -q 'autocert_profile "";' "$PREFIX/conf/nginx.conf"
expect_accept "empty autocert_profile"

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
    if [ "${account_diagnostics:-0}" != 1 ]; then
        printf '%s\n' "$CATCHALL_LOG" | sed 's/^/    /'
        sed 's/^/    out: /' "$PREFIX/logs/t.out"
    else
        echo "    server exit status: $CATCHALL_RC"
    fi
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

# The same for a server that has other names to issue.
catchall_notice_issued() {
    printf '%s' '[notice] autocert: catch-all server_name "_" or "" gets no' \
        " certificate (listen $1); the other names of this server are" \
        " issued as usual in $PREFIX/conf/nginx.conf:$2"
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
    "$(catchall_notice_issued "$V4A default_server" 8)"
expect_line_count "catch-all (b) notice 2" 1 \
    "$(catchall_notice_issued "$V4A" 9)"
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
expect_line_count "catch-all (d) IP literal notice" 1 \
    "$(catchall_notice_issued "$V4A default_server" 8)"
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

LE_URL="https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING_URL="https://acme-staging-v02.api.letsencrypt.org/directory"
GTS_URL="https://dv.acme-v02.api.pki.goog/directory"
GTS_STAGING_URL="https://dv.acme-v02.test-api.pki.goog/directory"
MAGNOLIA_URL="https://acme.insecure.exp.magnolia-ca.dev/directory"
EAB="autocert_eab_kid k; autocert_eab_hmac_key aG1hYw;"

# $1 label, $2 http{} lines, $3 server lines, $4 lines of a second vhost with
# the same server_name. It is accepted only if both land in the same CA group.
# $5 gives the second vhost another name.
write_ca_pair() {
    write_catchall "autocert on; $2" \
"    server { listen $PORT; server_name n.example.com; $3 }
    server { listen $PORT; server_name ${5:-n.example.com}; $4 }"
}
expect_ca() {
    write_ca_pair "$1" "$2" "$3" "$4"
    expect_accept "$1"
}
account_scalar_hex() {
    openssl pkey -in "$1" -noout -text 2>/dev/null \
        | LC_ALL=C awk -v bytes="$2" '
            /^priv:$/ { private = 1; next }
            /^pub:$/  { private = 0; public = 1; next }
            private  { gsub(/[[:space:]:]/, ""); hex = hex $0 }
            END {
                if (!public || length(hex) != bytes * 2 || hex !~ /^[[:xdigit:]]+$/) {
                    exit 1
                }
                print hex
            }'
}
expect_no_key_data() {
    local label="$1" key_file="$2" body='' rc=0

    if [ -f "$key_file" ]; then
        body=$(grep -xE '[A-Za-z0-9+/=]{16,}' "$key_file") || rc=$?
        if [ "$rc" -gt 1 ]; then
            echo "::error::$label: could not read key fixture (grep exit $rc)"
            return 1
        fi
    fi

    rc=0
    grep -qF -f <(printf '%s\n' 'PRIVATE KEY-' 'Private-Key:' 'priv:' ${body:+"$body"}) -- \
        "$PREFIX/logs/error.log" "$PREFIX/logs/t.out" || rc=$?
    if [ "$rc" = 1 ]; then
        rc=0
        LC_ALL=C grep -qiFw -f "$PREFIX/account-scalars" -- \
            "$PREFIX/logs/error.log" "$PREFIX/logs/t.out" || rc=$?
    fi
    if [ "$rc" != 1 ]; then
        echo "::error::$label: key data in config output, or scan failed" \
            "(grep exit $rc)"
        return 1
    fi
}
# $1 label, $2 fixture path (a missing file adds no PEM body patterns).
expect_account_accept() {
    local label="$1" key_file="$2"
    run_catchall
    expect_no_key_data "$label" "$key_file" || return 1
    if [ "$CATCHALL_RC" -ne 0 ]; then
        catchall_fail "$label: rejected"
        return 1
    fi
    echo "✓ $label accepted"
}
expect_ca_reject() {
    local label="$1" want="$4" key_file="${5:-}"
    write_catchall "autocert on; $2" \
"    server { listen $PORT; server_name n.example.com; $3 }"
    run_catchall
    if [ -n "$key_file" ]; then
        # Both captured streams must pass before any failure can print them.
        expect_no_key_data "$label" "$key_file" || return 1
    fi
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "$label: accepted"
    grep -qF -- "$want" <<<"$CATCHALL_LOG" \
        || catchall_fail "$label: not rejected for: $want"
    echo "✓ $label rejected at config time"
}

# The probe tells different directories apart.
write_ca_pair probe "" "autocert_ca letsencrypt;" \
    "autocert_ca letsencrypt-staging;"
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "CA probe: two CAs share a name"
for want in "\"$LE_URL\"" "\"$LE_STAGING_URL\""; do
    grep -qF "$want" <<<"$CATCHALL_LOG" \
        || catchall_fail "CA probe: no $want in the conflict"
done

# A name and its URL, in both contexts.
for spec in "letsencrypt|$LE_URL|" "letsencrypt-staging|$LE_STAGING_URL|" \
    "google|$GTS_URL|$EAB" "google-staging|$GTS_STAGING_URL|$EAB"; do
    IFS='|' read -r name url eab <<<"$spec"
    expect_ca "http autocert_ca $name" "autocert_ca $name; $eab" "" \
        "autocert_ca $url; $eab"
    expect_ca "server autocert_ca $name" "" "autocert_ca $name; $eab" \
        "autocert_ca $url; $eab"
done
expect_ca "http autocert_ca magnolia" "autocert_ca magnolia;" "" \
    "autocert_ca magnolia;"

# The name magnolia keeps its own CA group, apart from its URL.
for pair in "magnolia $MAGNOLIA_URL" "$MAGNOLIA_URL magnolia"; do
    read -r first second <<<"$pair"
    write_ca_pair mixed "" "autocert_ca $first;" "autocert_ca $second;" \
        explicit.example.com
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "mixed Magnolia: $first first"
    expect_line_count "mixed Magnolia: $first first" 1 \
        "[notice] autocert: 2 name(s) enabled for issuance across 2 CA(s)"
done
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

# autocert_staging on|off still works, with a warning per use.
warn='^\[warn\] the "autocert_staging" directive is deprecated, '
warn_on="${warn}use \"autocert_ca letsencrypt-staging;\" instead in "
warn_off="${warn}remove it, or use \"autocert_ca letsencrypt;\" to override"
# expect_old <label> <http lines> <server lines> <same CA> <on|off warnings>
expect_old() {
    write_ca_pair "$1" "$2" "$3" "$4"
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "$1: rejected"
    expect_match_count "$1: on warning" "${5% *}" "$warn_on"
    expect_match_count "$1: off warning" "${5#* }" "$warn_off"
    echo "✓ $1 accepted with a warning"
}
expect_old "http staging on" "autocert_staging on;" "" \
    "autocert_ca $LE_STAGING_URL;" "1 0"
expect_old "http staging off" "autocert_staging off;" "" \
    "autocert_ca $LE_URL;" "0 1"
expect_old "server staging on" "" "autocert_staging on;" \
    "autocert_ca $LE_STAGING_URL;" "1 0"
expect_old "server staging off" "" "autocert_staging off;" \
    "autocert_ca $LE_URL;" "0 1"
expect_old "server staging on over http URL" "autocert_ca $GTS_URL;" \
    "autocert_staging on;" "autocert_ca $LE_STAGING_URL;" "1 0"
expect_old "server staging off over http URL" "autocert_ca $GTS_URL;" \
    "autocert_staging off;" "autocert_ca $LE_URL;" "0 1"
expect_old "server staging off over http staging on" "autocert_staging on;" \
    "autocert_staging off;" "autocert_ca $LE_URL;" "1 1"
expect_old "server URL over http staging on" "autocert_staging on;" \
    "autocert_ca $GTS_URL;" "autocert_ca $GTS_URL;" "1 0"
expect_old "staging off before a URL" "" \
    "autocert_staging off; autocert_ca $GTS_URL;" "autocert_ca $GTS_URL;" "0 1"
expect_old "staging off after a URL" "" \
    "autocert_ca $GTS_URL; autocert_staging off;" "autocert_ca $GTS_URL;" "0 1"
expect_old "http staging off with a URL" \
    "autocert_staging off; autocert_ca $GTS_URL;" "" "autocert_ca $GTS_URL;" \
    "0 1"
# Like autocert_ca, it stops the http EAB lines from being inherited.
for spec in "on letsencrypt-staging" "off letsencrypt"; do
    read -r st ca <<<"$spec"
    write_ca_pair eab "$EAB" "autocert_staging $st;" "autocert_ca $ca; $EAB"
    run_catchall
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "staging $st inherits http EAB"
    expect_match_count "staging $st does not inherit http EAB" 1 \
        'is configured with conflicting'
    echo "✓ server staging $st does not inherit http EAB"
done
both="\"autocert_staging\" and \"autocert_ca\" are mutually exclusive"
for ca in "$GTS_URL" letsencrypt; do
    expect_ca_reject "server staging on + autocert_ca $ca" "" \
        "autocert_staging on; autocert_ca $ca;" "$both"
    expect_ca_reject "server autocert_ca $ca + staging on" "" \
        "autocert_ca $ca; autocert_staging on;" "$both"
    expect_ca_reject "http staging on + autocert_ca $ca" \
        "autocert_staging on; autocert_ca $ca;" "" "$both"
done
write_catchall "autocert_staging on; autocert_ca $GTS_URL;" ""
run_catchall
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "staging on + URL without a server"
expect_match_count "staging on + URL without a server" 1 'mutually exclusive'
echo "✓ http staging on + autocert_ca rejected without any server"
write_catchall "autocert on;" \
"    server { listen $PORT; server_name n.example.com; }
    server { listen $PORT; server_name off.example.com; autocert off;
             autocert_staging on; autocert_ca $GTS_URL; }"
expect_accept "staging on + autocert_ca on a server with autocert off"
expect_ca_reject "autocert_staging magnolia" "" "autocert_staging magnolia;" \
    "invalid value \"magnolia\""
expect_ca_reject "autocert_staging duplicate" "" \
    "autocert_staging off; autocert_staging on;" "is duplicate"

# google and google-staging need EAB.
for name in google google-staging; do
    need="CA \"$name\" requires External Account Binding"
    expect_ca_reject "http $name without EAB" "autocert_ca $name;" "" "$need"
    expect_ca_reject "server $name without EAB" "" "autocert_ca $name;" "$need"
    expect_ca_reject "$name with kid only" "" \
        "autocert_ca $name; autocert_eab_kid k;" "$need"
    expect_ca_reject "server $name does not inherit http EAB" "$EAB" \
        "autocert_ca $name;" "$need"
done
expect_ca "server EAB with http google" "autocert_ca google;" "$EAB" \
    "autocert_ca $GTS_URL; $EAB"

# Unknown words.
unknown="unknown CA \"zerossl\" in \"autocert_ca\": use a directory URL,"
unknown="$unknown \"letsencrypt\", \"letsencrypt-staging\", \"google\","
unknown="$unknown \"google-staging\" or \"magnolia\""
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

vhost="    server { listen $PORT; server_name n.example.com; }"

# autocert_account_key is read while the config loads, by the user who starts
# nginx. No reason in the log may show key data.
account_diagnostics=1
mkdir "$PREFIX/keys"
chmod 0700 "$PREFIX/keys"
new_key() {  # $1 file, $2... openssl genpkey arguments
    local file="$PREFIX/keys/$1"
    shift
    (umask 077; openssl genpkey "$@" -out "$file" 2>/dev/null)
}
new_key p256.pem -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1
new_key p384.pem -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1
# SEC1 and the relative account fixture reuse P-256. Read only the original
# generated keys and keep the scan patterns in the private test prefix.
if ! (
    umask 077
    {
        account_scalar_hex "$PREFIX/keys/p256.pem" 32 &&
        account_scalar_hex "$PREFIX/keys/p384.pem" 48
    } > "$PREFIX/account-scalars"
); then
    echo "::error::could not read EC account key fixture scalars"
    exit 1
fi
new_key p521.pem -algorithm EC -pkeyopt ec_paramgen_curve:secp521r1
new_key rsa.pem -algorithm RSA -pkeyopt rsa_keygen_bits:2048
new_key locked.pem -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -aes-256-cbc -pass pass:test
(
    umask 077
    cd "$PREFIX/keys"
    openssl ec -in p256.pem -out sec1.pem 2>/dev/null
    openssl pkey -in p256.pem -pubout -out public.pem
    : > empty.pem
    echo "not a key" > text.pem
    cp p256.pem group.pem
    cp p256.pem world.pem
    cp p256.pem foreign.pem
    cp p256.pem ../conf/account.pem
    mkdir dir
    cp p256.pem dir
    mkfifo fifo.pem
    ln -s p256.pem link.pem
    ln -s . linkdir
)
grep -q 'BEGIN EC PRIVATE KEY' "$PREFIX/keys/sec1.pem"
grep -q 'ENCRYPTED' "$PREFIX/keys/locked.pem"
chmod 0640 "$PREFIX/keys/group.pem"
chmod 0604 "$PREFIX/keys/world.pem"
chmod 0400 "$PREFIX/keys/text.pem"
key_reasons=("absent.pem|open account key"
    "dir|is not a regular file"
    "fifo.pem|is not a regular file"
    "empty.pem|bad size"
    "text.pem|parse account key"
    "group.pem|has group/other permissions (use 0600 or 0400)"
    "world.pem|has group/other permissions (use 0600 or 0400)"
    "link.pem|open account key"
    "linkdir/p256.pem|open account key"
    "public.pem|parse account key"
    "locked.pem|parse account key"
    "rsa.pem|parse account key"
    "p521.pem|parse account key")
if [ "$(id -u)" = 0 ]; then
    chown 65534 "$PREFIX/keys/foreign.pem"
    key_reasons+=("foreign.pem|is not owned by the helper user")
else
    echo "- autocert_account_key of another owner: not run, needs root"
fi
for spec in "${key_reasons[@]}"; do
    IFS='|' read -r file reason <<<"$spec"
    line="autocert_account_key $PREFIX/keys/$file;"
    want="cannot use \"$PREFIX/keys/$file\" from \"autocert_account_key\""
    for level in http server; do
        if [ "$level" = http ]; then
            expect_ca_reject "http account key $file" "$line" "" "$want" \
                "$PREFIX/keys/$file"
        else
            expect_ca_reject "server account key $file" "" "$line" "$want" \
                "$PREFIX/keys/$file"
        fi
        grep -qF -- 'with no group or other permissions' <<<"$CATCHALL_LOG" \
            || catchall_fail "$level account key $file: wrong permission guidance"
        grep -qF -- "$reason" <<<"$CATCHALL_LOG" \
            || catchall_fail "$level account key $file: reason not logged"
    done
done
want="\"autocert_account_key\" must not be empty"
expect_ca_reject "http account key empty argument" \
    "autocert_account_key \"\";" "" "$want"
expect_ca_reject "server account key empty argument" "" \
    "autocert_account_key \"\";" "$want"
p256="autocert_account_key $PREFIX/keys/p256.pem;"
p384="autocert_account_key $PREFIX/keys/p384.pem;"
want="\"autocert_account_key\" directive is duplicate"
expect_ca_reject "http account key twice" "$p256 $p256" "" "$want" "$PREFIX/keys/p256.pem"
expect_ca_reject "server account key twice" "" "$p256 $p256" "$want" "$PREFIX/keys/p256.pem"

# One CA group has one account key. A server with its own autocert_ca does not
# take the http{} key, like the EAB values.
for spec in "two account keys|$p256|$p384|p384.pem" \
    "account key on one server|$p256||" "account key on the other server||$p256|"; do
    IFS='|' read -r label first second other_key <<<"$spec"
    write_ca_pair "$label" "" "$first" "$second" m.example.com
    run_catchall
    expect_no_key_data "$label" "$PREFIX/keys/p256.pem"
    if [ -n "$other_key" ]; then
        expect_no_key_data "$label" "$PREFIX/keys/$other_key"
    fi
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "$label: accepted"
    grep -qF 'is configured with conflicting' <<<"$CATCHALL_LOG" \
        || catchall_fail "$label: no conflict"
    grep -qF '"autocert_account_key" across servers' <<<"$CATCHALL_LOG" \
        || catchall_fail "$label: directive not named"
    echo "✓ $label in one CA group rejected at config time"
done
write_ca_pair "" "$p256" "autocert_ca letsencrypt;" "" m.example.com
run_catchall
expect_no_key_data "http account key past autocert_ca" "$PREFIX/keys/p256.pem"
[ "$CATCHALL_RC" -ne 0 ] || catchall_fail "http account key inherited past autocert_ca"
grep -qF 'is configured with conflicting' <<<"$CATCHALL_LOG" \
    || catchall_fail "http account key past autocert_ca: no conflict"
grep -qF '"autocert_account_key" across servers' <<<"$CATCHALL_LOG" \
    || catchall_fail "http account key past autocert_ca: directive not named"
echo "✓ http account key not inherited by a server with its own autocert_ca"

if [ "${AC_EXPERIMENTAL:-0}" = 1 ]; then
    profile="autocert_ca https://127.0.0.1:1/d;
    autocert_pqc_profile https://127.0.0.1:1/d p ML-DSA-65;
    autocert_pqc_account_rollover on;"
    expect_ca_reject "account key with rollover" "$profile $p256" "" \
        "cannot be used with \"autocert_pqc_account_rollover\"" "$PREFIX/keys/p256.pem"

    account_diagnostics=0
    # What the ACME client cannot use as a directory URL.
    for url in unix:/tmp/acme.sock:/d UNIX:sock unix:1.sock:/d unix:443:/d \
        unix:1.sock/d unix:0/d unix:65536/d unix:443x/d \
        user@127.0.0.1:1/d 127.0.0.1:1/d#top; do
        expect_ca_reject "pqc directory https://$url" \
            "autocert_pqc_profile https://$url p ML-DSA-65;" "" \
            "without \"unix:\" socket, user name or fragment"
    done
    # nginx's URL parser can reject these colons as invalid ports before
    # the module checks for user information or a unix socket.
    for url in user:dummy@127.0.0.1:1/d https@unix:/d unix: unix::/d \
        unix:1.sock:bad 127.0.0.1:0/d 127.0.0.1:65536/d \
        '[::1]:65536/d'; do
        expect_ca_reject "pqc directory https://$url" \
            "autocert_pqc_profile https://$url p ML-DSA-65;" "" \
            "requires an exact HTTPS directory URL"
    done
    # Exactly ML-DSA-44 and ML-DSA-65, and one profile.
    for algorithm in ML-DSA-87 ml-dsa-44 ml-dsa-65 ML-DSA-4 MLDSA44 '""'; do
        expect_ca_reject "pqc algorithm $algorithm" \
            "autocert_pqc_profile https://127.0.0.1:1/d p $algorithm;" "" \
            "supports only ML-DSA-44 and ML-DSA-65"
    done
    expect_ca_reject "duplicate pqc profile" \
        "autocert_pqc_profile https://127.0.0.1:1/d p ML-DSA-44;
    autocert_pqc_profile https://127.0.0.1:1/d p ML-DSA-65;" "" "is duplicate"
    write_catchall "autocert on;
    autocert_pqc_profile https://127.0.0.1:1/d p ML-DSA-44;" "$vhost"
    expect_accept "pqc algorithm ML-DSA-44"
    # A host named unix, and "@" behind the host. The long paths do not fit
    # in a socket path.
    long=$(printf 'd%.0s' {1..200})
    for url in unix/d unix:443/d unix:1/d unix:65535/d UNIX:443/d \
        "unix/$long" "unix:443/$long" "UNIX:65535/$long" unix:443/d:e \
        unix:443 'unix:443/d@x?to=a@b' example.com:443/d \
        '127.0.0.1:1/d@x?to=a@b' '[::1]:1/d' '[::1]/d'; do
        write_catchall "autocert on;
    autocert_pqc_profile https://$url p ML-DSA-65;" "$vhost"
        expect_accept "pqc directory https://$url"
    done
    # CI greps for this line: a skipped block must not pass its step.
    echo "experimental pqc directory cases ran"
fi

account_diagnostics=1
for file in "$PREFIX/keys/p256.pem" "$PREFIX/keys/p384.pem" \
    "$PREFIX/keys/sec1.pem" account.pem; do
    fixture="$file"
    [ "$file" != account.pem ] || fixture="$PREFIX/conf/account.pem"
    write_catchall "autocert on; autocert_account_key $file;" "$vhost"
    expect_account_accept "http autocert_account_key $file" "$fixture"
    write_catchall "autocert on;" \
"    server { listen $PORT; server_name n.example.com;
        autocert_account_key $file; }"
    expect_account_accept "server autocert_account_key $file" "$fixture"
done
write_ca_pair "" "" "autocert_ca letsencrypt; $p256" \
    "autocert_ca letsencrypt-staging; $p256" m.example.com
expect_account_accept "one account key for two CAs" "$PREFIX/keys/p256.pem"
write_ca_pair "" "" "$p256" "$p256" m.example.com
expect_account_accept "one account key on two servers of one CA" "$PREFIX/keys/p256.pem"
write_catchall "autocert on;" \
"$vhost
    server { listen $PORT; server_name \"\";
        autocert_account_key $PREFIX/keys/absent.pem; }"
expect_account_accept "account key of a server that issues nothing is not checked" \
    "$PREFIX/keys/absent.pem"

account_diagnostics=0

# Deprecated spellings load with a warning; the lab directives need their switch.
secure='^\[warn\] "autocert_store_layout secure" is deprecated, use "default" in '
for spec in "secure 1" "default 0"; do
    read -r layout count <<<"$spec"
    write_catchall "autocert on; autocert_store_layout $layout;" "$vhost"
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "layout $layout: rejected"
    expect_match_count "layout $layout warning" "$count" "$secure"
    echo "✓ autocert_store_layout $layout accepted, $count warning(s)"
done

# Test builds still set the TTL; others ignore it and say so.
ignored='^\[warn\] "autocert_runtime_ttl" has no effect and can be removed in '
want=0
[ "${AC_PRODUCTION:-0}" != 1 ] || want=2
write_catchall "autocert on; autocert_runtime_ttl 1d;" "$vhost"
run_catchall
[ "$CATCHALL_RC" -eq 0 ] || catchall_fail "autocert_runtime_ttl: rejected"
expect_match_count "autocert_runtime_ttl warning" "$((want / 2))" "$ignored"
if [ "$want" != 0 ]; then
    write_catchall "autocert on; autocert_runtime_ttl 1d;
    autocert_runtime_ttl 0;" "$vhost"
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "autocert_runtime_ttl x2: rejected"
    expect_match_count "autocert_runtime_ttl x2 warnings" "$want" "$ignored"
fi
echo "✓ autocert_runtime_ttl accepted"

if [ "${AC_EXPERIMENTAL:-0}" != 1 ]; then
    for line in "autocert_pqc_profile https://127.0.0.1:1/d p ML-DSA-65" \
        "autocert_pqc_account_rollover on" "autocert_pqc_mtc_ca ca.pem"; do
        name=${line%% *}
        want="\"$name\" directive is experimental: build the module with"
        expect_ca_reject "$name without the switch" "$line;" "" \
            "$want AUTOCERT_EXPERIMENTAL=1 to use it"
    done
fi

# Shared certificate store: the address and its options. Nothing is contacted,
# so the hosts need not exist. Configured credentials are checked locally.
store_conf() {
    write_catchall "autocert on; $1" \
        "    server { listen $PORT; server_name n.example.com; }"
    run_catchall
}

store_accept() {
    store_conf "$2"
    [ "$CATCHALL_RC" -eq 0 ] || catchall_fail "$1: rejected"
}

# $1 label, $2 lines of http{}, $3 part of the expected message.
store_reject() {
    store_conf "$2"
    [ "$CATCHALL_RC" -ne 0 ] || catchall_fail "$1: accepted"
    grep -qF -- "$3" <<<"$CATCHALL_LOG" \
        || catchall_fail "$1: not rejected for: $3"
}

store="autocert_shared_store"
pass="${store}_password_file pw"
client="${store}_certificate"
key_line=$(printf '%032d' 1 | base64)
mkdir "$PREFIX/conf/keys"
(umask 077; echo secret >"$PREFIX/conf/pw"
    echo "$key_line" >"$PREFIX/conf/keys/shared.key")
for url in redis://127.0.0.1 redis://127.1.2.3:6380/5 "redis://[::1]" \
    "redis://[::1]:65535/65535" unix:/run/redis/redis.sock; do
    store_accept "$url" "$store $url;"
done
for url in rediss://127.0.0.1 "rediss://[2001:db8::1]:6380/0" \
    rediss://192.0.2.1:1; do
    store_accept "$url" "$store $url; $pass;"
done
long=abcdefghijklmnopqrstuvwxyzABCD_-
store_accept "all shared store options" "$store rediss://127.0.0.1;
    ${store}_key_file keys/shared.key; $pass;
    ${store}_trusted_certificate ca.pem; ${store}_prefix ${long};"
store_accept "a store host name with a resolver" \
    "autocert_resolver 127.0.0.1; $store rediss://redis.example.com; $pass;"
echo "✓ shared store addresses and options accepted"

invalid="\"$store\" has an invalid address: "
for spec in '""|expected rediss://' 'http://127.0.0.1|expected rediss://' \
    'REDIS://127.0.0.1|expected rediss://' '127.0.0.1:6379|expected rediss://' \
    'memcached://127.0.0.1|memcached is not supported' \
    'memcacheds://cache|memcached is not supported' \
    'redis://|no host' 'redis://:6379|no host' 'redis://::1|no host' \
    'redis://[::1|invalid IPv6 address' 'redis://[zz]|invalid IPv6 address' \
    'redis://127.0.0.1:0|invalid port' 'redis://127.0.0.1:65536|invalid port' \
    'redis://127.0.0.1:|invalid port' 'redis://127.0.0.1:6379x|invalid port' \
    'redis://127.0.0.1/|invalid database number' \
    'redis://127.0.0.1/65536|invalid database number' \
    'redis://127.0.0.1/1/2|invalid database number' \
    'redis://[::1]x|unexpected text after the host' \
    'redis://127.0.0.1%0|unexpected text after the host' \
    'redis://127.0.0.1?db=1|"?" and "#" are not allowed' \
    'redis://127.0.0.1#1|"?" and "#" are not allowed' \
    'unix:|expected unix:/path' 'unix:run/redis.sock|expected unix:/path' \
    "unix:/$(printf '%0200d' 0)|the socket path is too long"; do
    store_reject "address ${spec%%|*}" "$store ${spec%%|*};" \
        "$invalid${spec#*|}"
done
echo "✓ invalid shared store addresses rejected"

# A password in the address is refused, and no message repeats it.
secret=s3cretPassw0rd
for url in "redis://user:$secret@127.0.0.1" "rediss://:$secret@redis" \
    "http://u:$secret@h" "redis://u:$secret@h?x#y" "unix:/tmp/$secret@s"; do
    store_reject "a password in the address" "$store $url;" \
        "$invalid\"@\" is not allowed"
    if grep -qF -- "$secret" "$PREFIX/logs/t.out" "$PREFIX/logs/error.log"; then
        catchall_fail "a password in the address: it was printed"
    fi
done
echo "✓ a password in the shared store address is refused, not printed"

for url in redis://10.0.0.1 redis://localhost redis://127.0.0.1.example.com \
    redis://126.255.255.255 redis://128.0.0.1 "redis://[::2]" \
    "redis://[::ffff:127.0.0.1]"; do
    store_reject "plain text to $url" "$store $url; $pass;" \
        "\"$store\" must use rediss:// for a remote host"
done
for url in rediss://redis.example.com rediss://127.0.0.1; do
    store_reject "$url without credentials" "$store $url;" \
        "\"$store\" with rediss:// needs \"${store}_password_file\" or \"$client\""
done
for url in redis://127.0.0.1 'redis://[::1]' unix:/run/redis/redis.sock; do
    store_reject "trust bundle with $url" \
        "$store $url; ${store}_trusted_certificate ca.pem;" \
        "\"${store}_trusted_certificate\" requires rediss://"
done
for bad in '""' "${long}x" a:b '"a b"' 'a*'; do
    store_reject "prefix $bad" \
        "$store redis://127.0.0.1; ${store}_prefix $bad;" \
        "\"${store}_prefix\" must be 1 to 32 of"
done
for opt in key_file password_file trusted_certificate; do
    store_reject "empty ${store}_$opt" \
        "$store redis://127.0.0.1; ${store}_$opt \"\";" \
        "\"${store}_$opt\" must not be empty"
done
for line in "key_file k" "password_file p" "trusted_certificate c" "prefix a"; do
    store_reject "${store}_${line%% *} alone" "${store}_$line;" \
        "\"${store}_${line%% *}\" needs \"$store\""
done
for line in " unix:/s" "_key_file k" "_password_file p" \
    "_trusted_certificate c" "_prefix a"; do
    store_reject "$store${line%% *} twice" \
        "$store redis://127.0.0.1; $store$line; $store$line;" "is duplicate"
done
# Also with no server that uses it.
write_catchall "$store redis://10.0.0.1;" \
    "    server { listen $PORT; server_name n.example.com; }"
run_catchall
grep -qF "must use rediss:// for a remote host" <<<"$CATCHALL_LOG" \
    || catchall_fail "shared store without autocert on: not checked"
echo "✓ shared store directives checked"

# The two files, under the rules for private keys.
# try_file key|password <function> <label> <content for printf %b> [message]: a
# file of that kind with this content, mode 0600.
try_file() {
    rm -rf "$PREFIX/conf/$1"
    (umask 077; printf '%b' "$4" >"$PREFIX/conf/$1")
    "$2" "$1 file: $3" "$store redis://127.0.0.1; ${store}_$1_file $1;" \
        ${5+"$5"}
    # No message quotes the file.
    if grep -qF -- S3cret "$PREFIX/logs/t.out" "$PREFIX/logs/error.log"; then
        catchall_fail "$1 file: $3: its content was printed"
    fi
}

other_line=$(printf '%032d' 2 | base64)
try_file key store_accept "one line" "$key_line\n"
try_file key store_accept "two lines" "$key_line\n$other_line\n"
invalid="shared store key file \"$PREFIX/conf/key\" is not valid"
try_file key store_reject "empty" "" "$invalid"
try_file key store_reject "not a key" "S3cret\n" "$invalid"
try_file key store_reject "three lines" "$key_line\n$other_line\n$key_line\n" \
    "shared store key file \"$PREFIX/conf/key\" is too long"

long=$(printf '%01024d' 0)
for text in S3cret 'S3cret\n' 'S3cret\r\n' 'user:S3cret\n' ':S3:cret' \
    "$long"; do
    try_file password store_accept "${text:0:20}" "$text"
done
invalid="shared store password file \"$PREFIX/conf/password\" is not valid: "
for text in '' '\n' ':' 'user:\n'; do
    try_file password store_reject "\"$text\"" "$text" \
        "${invalid}the password is empty"
done
for text in 'S3cret\nS3cret\nS3cret\n' 'S3cret\n\n'; do
    try_file password store_reject "\"$text\"" "$text" \
        "${invalid}more than one line"
done
try_file password store_accept "1024 bytes including CRLF" "${long:2}\r\n"
try_file password store_reject "1025 bytes" "${long}0" \
    "is longer than 1024 bytes"
try_file password store_reject "1025 bytes including newline" "${long}\n" \
    "is longer than 1024 bytes"

for kind in key password; do
    line="$store redis://127.0.0.1; ${store}_${kind}_file $kind;"
    file="$PREFIX/conf/$kind"
    cannot="cannot open shared store $kind file \"$file\""
    text="$key_line\n"

    try_file "$kind" store_accept "mode 0600" "$text"
    chmod 0640 "$file"
    store_reject "$kind file: mode 0640" "$line" \
        "shared store $kind file is accessible by group/other"
    chmod 0600 "$file"
    if [ "$(id -u)" -eq 0 ]; then
        chown nobody "$file"
        store_reject "$kind file of another user" "$line" \
            "shared store $kind file is not owned by"
    fi
    mv "$file" "$file.real"
    store_reject "$kind file: missing" "$line" "$cannot"
    [ ! -e "$file" ] || catchall_fail "$kind file: missing: it was made"
    ln -s "$file.real" "$file"
    store_reject "$kind file: a symlink" "$line" "$cannot"
    rm "$file"
    mkdir -m 0700 "$file"
    store_reject "$kind file: a directory" "$line" "is not a regular file"
    rmdir "$file"
    mkfifo -m 0600 "$file"
    store_reject "$kind file: a FIFO" "$line" "is not a regular file"
    rm "$file"
    # Without a server that uses the store nothing is read.
    write_catchall "$line" \
        "    server { listen $PORT; server_name n.example.com; }"
    run_catchall
    [ "$CATCHALL_RC" -eq 0 ] \
        || catchall_fail "$kind file: read without autocert on"
done
echo "✓ shared store key and password files checked"

(cd "$PREFIX/conf"
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -nodes -days 1 -subj /CN=redis-client -out client.pem -keyout client.key \
        >/dev/null 2>&1
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
        -out other.key)
tls="$store rediss://127.0.0.1;"
creds="$client client.pem client.key;"
store_accept "certificate only" "$tls $creds"
store_accept "certificate and password" "$tls $creds $pass;"
store_reject "certificate without a store" "$creds" "\"$client\" needs \"$store\""
store_reject "certificate twice" "$tls $creds $creds" "is duplicate"
store_reject "empty certificate path" "$tls $client \"\" client.key;" \
    "requires non-empty certificate and key paths"
store_reject "empty client key path" "$tls $client client.pem \"\";" \
    "requires non-empty certificate and key paths"
for url in redis://127.0.0.1 unix:/tmp/shared-store.sock; do
    store_reject "certificate over $url" "$store $url; $creds" \
        "\"$client\" requires rediss://"
done
store_reject "mismatched client key" "$tls $client client.pem other.key;" \
    "does not match the client certificate"
chmod 0640 "$PREFIX/conf/client.key"
store_reject "client key mode 0640" "$tls $creds" \
    "serving key is accessible by group/other"
chmod 0600 "$PREFIX/conf/client.key"
if [ "$(id -u)" -eq 0 ]; then
    chown nobody "$PREFIX/conf/other.key"
    store_reject "client key of another user" "$tls $client client.pem other.key;" \
        "serving key is not owned by"
fi
ln -s client.key "$PREFIX/conf/link.key"
store_reject "symlinked client key" "$tls $client client.pem link.key;" \
    "cannot read shared store client key"
store_reject "missing client certificate" "$tls $client missing.pem client.key;" \
    "cannot open shared store client certificate"
cat "$PREFIX/conf/client.pem" >"$PREFIX/conf/broken.pem"
printf '\n-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n' \
    >>"$PREFIX/conf/broken.pem"
store_reject "malformed intermediate" "$tls $client broken.pem client.key;" \
    "invalid shared store client certificate chain"
echo "✓ shared store client certificate and key checked"

# The default key file may be missing: the start makes it, never -t.
file="$PREFIX/store/shared-store.key"
store_accept "no default key file" "$store redis://127.0.0.1;"
grep -qF "[notice] autocert: shared store key file \"$file\" does not exist yet" \
    <<<"$CATCHALL_LOG" || catchall_fail "no default key file: not said"
[ ! -e "$file" ] || catchall_fail "no default key file: -t made it"
(umask 077; echo S3cret >"$file")
store_reject "a bad default key file" "$store redis://127.0.0.1;" "is not valid"
rm "$file"
ln -s "$PREFIX/conf/keys/shared.key" "$file"
store_reject "a symlink as default key file" "$store redis://127.0.0.1;" \
    "cannot open shared store key file \"$file\""
rm "$file"
echo "✓ default shared store key file checked"

# The test directive makes a host without name servers.
if [ "${AC_PRODUCTION:-0}" != 1 ]; then
    bare="autocert_test_resolv_conf $PREFIX/no-resolv.conf;"
    # Angie 1.12+ reads resolv.conf itself, unless http{} has a resolver.
    none=$bare
    version=$("$SERVER_BIN" -v 2>&1)
    if [[ $version =~ Angie/([0-9]+)\.([0-9]+) ]] \
        && ((BASH_REMATCH[1] * 100 + BASH_REMATCH[2] >= 112)); then
        none="$bare resolver off;"
    fi
    want='no resolver for the shared store host "redis.example.com"'
    store_reject "a store host name without a resolver" \
        "$none $store rediss://redis.example.com; $pass;" "$want"
    store_reject "the same with a CA that needs no resolver" \
        "$none autocert_ca https://127.0.0.1:1/dir;
    $store rediss://redis.example.com; $pass;" "$want"
    for url in redis://127.0.0.1 unix:/s; do
        store_accept "$url without a resolver" "$none $store $url;"
    done
    store_accept "a store address without a resolver" \
        "$none $store rediss://192.0.2.1; $pass;"
    store_accept "the resolver of http{}" \
        "$bare resolver 127.0.0.1; $store rediss://redis.example.com; $pass;"
    echo "✓ a store host name needs a resolver"
fi

echo "✓✓ config-time rejection checks verified"
