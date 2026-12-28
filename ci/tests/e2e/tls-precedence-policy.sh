#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Identity precedence, reload diagnostics and client verification on loopback.
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
PORT="${AC_TEST_PORT:-${AC_PORT_8443:-8443}}"
PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-tls-policy.XXXXXX")
CONF="$PREFIX/nginx.conf"
LOG="$PREFIX/logs/error.log"
MANAGED=served.example.com
NATIVE=native.example.com
CLEAN=clean.example.com
IGNORED="$PREFIX/unopened-native-input"
pid=

cleanup() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
	fi
	ac_rm_rf "${PREFIX:?}"
}
trap cleanup EXIT
mkdir "$PREFIX/logs"
mkdir -m 700 "$PREFIX/store"

cert() {
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-nodes -keyout "$PREFIX/$1.key" -out "$PREFIX/$1.pem" -days 2 \
		-subj "/CN=$1" -addext "$2" 2>"$PREFIX/openssl.err"
}
cert "$NATIVE" "subjectAltName=DNS:$NATIVE"
cert "$MANAGED" "subjectAltName=DNS:$MANAGED"
cert client-ca 'basicConstraints=critical,CA:TRUE'
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
	-nodes -subj /CN=fixture-client -keyout "$PREFIX/client.key" \
	-out "$PREFIX/client.csr" 2>>"$PREFIX/openssl.err"
openssl x509 -req -in "$PREFIX/client.csr" -CA "$PREFIX/client-ca.pem" \
	-CAkey "$PREFIX/client-ca.key" -set_serial 1 -days 2 \
	-out "$PREFIX/client.pem" 2>>"$PREFIX/openssl.err"

fail() {
	echo "FAIL $*" >&2
	cat "$PREFIX/start.out" "$LOG" >&2
	exit 1
}

write_config() {
	cat >"$CONF" <<EOF
load_module $HTTP_SO;
daemon off;
pid $PREFIX/nginx.pid;
error_log $LOG notice;
events {}
http {
    access_log off;
    autocert on;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_certificate $PREFIX/$NATIVE.pem;
    ssl_certificate_key $PREFIX/$NATIVE.key;
    map \$ssl_server_name \$native_path { default $IGNORED; }
    server {
        listen 127.0.0.1:$PORT ssl default_server;
        server_name $NATIVE;
        autocert off;
        ssl_protocols TLSv1 TLSv1.2 TLSv1.3;
        ssl_conf_command MinProtocol TLSv1.2;
        ssl_conf_command CipherString ECDHE-ECDSA-AES128-GCM-SHA256:eNULL:@SECLEVEL=2;
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        listen 127.0.0.2:$PORT ssl default_server;
        server_name $MANAGED;
        ssl_certificate \$native_path;
        ssl_certificate_cache max=5;
        ssl_password_file $IGNORED.passwords;
        ssl_stapling on;
        ssl_stapling_file $IGNORED.ocsp;
        ssl_conf_command Certificate $IGNORED.cert;
        ssl_conf_command certificate $IGNORED.othercert;
        ssl_conf_command PrivateKey $IGNORED.key;
        ssl_conf_command ServerInfoFile $IGNORED.info;
        ssl_conf_command ChainCAPath $IGNORED.chain;
        ssl_conf_command MinProtocol TLSv1.3;
        ssl_conf_command VerifyCAStore file:$PREFIX/client-ca.pem;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_verify_client on;
        ssl_trusted_certificate $PREFIX/$NATIVE.pem;
        location / { return 204; }
    }
    server {
        listen 127.0.0.2:$PORT ssl;
        server_name $NATIVE;
        autocert off;
    }
}
EOF
}

peer() {
	local out args=(-noservername)
	[ -z "$2" ] || args=(-servername "$2")
	out=$(timeout 3 openssl s_client -connect "$1:$PORT" "${args[@]}" \
		</dev/null 2>/dev/null || true)
	openssl x509 -noout "$3" -nameopt RFC2253 <<<"$out" 2>/dev/null
}

count() {
	local label="$1" want="$2" needle="$3" found
	found=$(grep -Ec "$needle" <<<"$PHASE" || true)
	[ "$found" = "$want" ] || fail "$label: wanted $want matching log lines, got $found"
}

diagnostics() {
	local phase="$1" setting
	count "$phase local certificate" 1 'TLS override.*served\.example\.com.*: ssl_certificate \(local\)'
	count "$phase inherited key" 1 'TLS override.*served\.example\.com.*: ssl_certificate_key \(inherited\)'
	count "$phase duplicate SSL_CONF certificate suppressed" 1 'TLS override.*: ssl_conf_command Certificate \(local\)'
	for setting in 'ssl_conf_command PrivateKey' 'ssl_conf_command ChainCAPath' \
		'ssl_conf_command ServerInfoFile' ssl_password_file ssl_certificate_cache \
		ssl_stapling ssl_stapling_file; do
		count "$phase $setting" 1 "TLS override.*: $setting \\(local\\)"
	done
	count "$phase opt-out" 0 'TLS override.*native\.example\.com'
	count "$phase peer verification store" 0 'TLS override.*VerifyCAStore'
	count "$phase managed weak protocol" 1 'weak TLS policy.*served\.example\.com.*ssl_protocols.*status=overridden'
	count "$phase default weak protocol" 1 'weak TLS policy.*native\.example\.com.*ssl_protocols.*status=overridden'
	count "$phase default weak cipher rule" 1 'weak TLS policy.*native\.example\.com.*CipherString.*status=effective'
	count "$phase suppressed path or policy value" 0 'unopened-native-input|@SECLEVEL|ECDHE-ECDSA-AES128-GCM-SHA256'
	echo "PASS $phase: override counts, redaction and weak-policy status"
}

write_config
"$SERVER_BIN" -p "$PREFIX" -c "$CONF" >"$PREFIX/start.out" 2>&1 &
pid=$!
ready=0
for _ in {1..100}; do
	# The worker can serve before the master writes its startup notice.
	if peer 127.0.0.1 '' -fingerprint >"$PREFIX/native" &&
	   old_worker=$(awk '/start worker process [0-9]+$/ { print $NF; exit }' "$LOG") &&
	   [[ $old_worker =~ ^[1-9][0-9]*$ ]]; then
		ready=1
		break
	fi
	kill -0 "$pid" 2>/dev/null || break
	sleep 0.05
done
[ "$ready" = 1 ] || fail 'startup did not confirm both the TLS listener and worker PID'
PHASE=$(cat "$LOG")
diagnostics startup

native=$(openssl x509 -in "$PREFIX/$NATIVE.pem" -noout -fingerprint)
[ "$(cat "$PREFIX/native")" = "$native" ] || fail 'opted-out default identity'
[ "$(peer 127.0.0.2 "$NATIVE" -fingerprint)" = "$native" ] || fail 'opted-out SNI identity'
[ "$(peer 127.0.0.2 '' -subject)" = 'subject=CN=localhost' ] || fail 'managed default bootstrap'
[ "$(peer 127.0.0.1 "$MANAGED" -subject)" = 'subject=CN=localhost' ] || fail 'managed SNI bootstrap'
echo 'PASS both shared listener directions preserve ownership'

mkdir "$PREFIX/store/$MANAGED"
install -m 600 "$PREFIX/$MANAGED.key" "$PREFIX/store/$MANAGED/privkey.pem"
cp "$PREFIX/$MANAGED.pem" "$PREFIX/store/$MANAGED/fullchain.pem"
line_count=$(wc -l <"$LOG")
kill -HUP "$pid"
for _ in {1..100}; do
	PHASE=$(tail -n "+$((line_count + 1))" "$LOG")
	if [[ $PHASE == *'start worker process '* &&
	      $PHASE == *"worker process $old_worker exited with code 0"* ]]; then
		break
	fi
	kill -0 "$pid" 2>/dev/null || break
	sleep 0.05
done
[[ $PHASE == *'start worker process '* ]] || fail 'reload did not start a worker'
[[ $PHASE == *"worker process $old_worker exited with code 0"* ]] \
	|| fail 'old worker did not exit after reload'
diagnostics reload

managed=$(openssl x509 -in "$PREFIX/$MANAGED.pem" -noout -fingerprint)
[ "$(peer 127.0.0.1 "$MANAGED" -fingerprint)" = "$managed" ] || fail 'managed leaf after reload'
[ "$(peer 127.0.0.2 "$NATIVE" -fingerprint)" = "$native" ] || fail 'native SNI leaf after reload'
echo 'PASS managed and native leaves after reload'

url="https://$MANAGED:$PORT/"
request() {
	local endpoint=$1
	shift
	curl --silent --noproxy '*' --max-time 4 --cacert "$PREFIX/$MANAGED.pem" \
		--resolve "$MANAGED:$PORT:$endpoint" -o "$PREFIX/response" -w '%{http_code}' \
		"$@" "$url"
}
client=(--cert "$PREFIX/client.pem" --key "$PREFIX/client.key")
[ "$(request 127.0.0.1 --tlsv1.3 "${client[@]}")" = 204 ] || fail 'trusted mTLS client'
code=$(request 127.0.0.1 --tlsv1.3) || fail 'missing client transport failed'
[ "$code" = 400 ] || fail "missing client: expected HTTP 400, got $code"
grep -q 'No required SSL certificate was sent' "$PREFIX/response" || fail 'missing client denial reason'
code=$(request 127.0.0.1 --tlsv1.3 --cert "$PREFIX/$NATIVE.pem" --key "$PREFIX/$NATIVE.key") \
	|| fail 'untrusted client transport failed'
[ "$code" = 400 ] || fail "untrusted client: expected HTTP 400, got $code"
grep -q 'The SSL certificate error' "$PREFIX/response" || fail 'untrusted client denial reason'
# Native SSL selects versions on the initial listener context. Exercise the
# floor on the address where this vhost owns that context.
[ "$(request 127.0.0.2 --tlsv1.3 "${client[@]}")" = 204 ] || fail 'managed default TLS 1.3'
if timeout 4 openssl s_client -connect "127.0.0.2:$PORT" -servername "$MANAGED" \
	-tls1_2 -cert "$PREFIX/client.pem" -key "$PREFIX/client.key" \
	</dev/null >"$PREFIX/tls12.out" 2>&1; then
	fail 'managed default accepted TLS 1.2'
fi
grep -q 'alert protocol version' "$PREFIX/tls12.out" || fail 'managed default TLS 1.3 floor: no protocol version alert'
echo 'PASS mTLS verification and unrelated MinProtocol survive identity override'

kill "$pid"
wait "$pid"
pid=

check_config() {
	local servers="server { listen 127.0.0.1:$PORT ssl; server_name $CLEAN; autocert on; }"
	if [ "$#" -gt 1 ]; then
		servers=$2
	fi
	: >"$LOG"
	cat >"$CONF" <<EOF
load_module $HTTP_SO;
error_log $LOG notice;
events {}
http {
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    ssl_protocols TLSv1.2 TLSv1.3;
    $1
    $servers
}
EOF
	"$SERVER_BIN" -t -p "$PREFIX" -c "$CONF" >"$PREFIX/start.out" 2>&1 \
		|| fail 'configuration test rejected'
	PHASE=$(cat "$LOG")
}

# The inherited settings are parsed by OpenSSL, then superseded before any
# listener runs. The production context keeps TLS 1.2+ and security level 2.
check_config "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=1;
    ssl_conf_command CipherString ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=2;
    ssl_conf_command MinProtocol TLSv1.1;
    ssl_conf_command MinProtocol TLSv1.2;
    ssl_conf_command MaxProtocol TLSv1.1;
    ssl_conf_command MaxProtocol TLSv1.3;
    ssl_conf_command Protocol +TLSv1.1,-TLSv1.1;
    ssl_conf_command Certificate $IGNORED.inherited-cert;"
count 'inherited weak security level' 1 'weak TLS policy.*ssl_ciphers.*security level below 2.*status=overridden'
count 'inherited superseded MinProtocol' 1 'weak TLS policy.*MinProtocol.*status=overridden'
count 'inherited superseded MaxProtocol' 1 'weak TLS policy.*MaxProtocol.*status=overridden'
count 'inherited disabled Protocol' 1 'weak TLS policy.*ssl_conf_command Protocol.*status=overridden'
count 'inherited SSL_CONF identity' 1 'TLS override.*ssl_conf_command Certificate \(inherited\)'
count 'inherited diagnostic redaction' 0 'unopened-native-input|@SECLEVEL|ECDHE-ECDSA-AES128-GCM-SHA256'
echo 'PASS inherited weak settings and SSL_CONF override through configuration test'

# OpenSSL may register a store URI without opening it at configuration time.
# Require actual ignore diagnostics for both managed sources.
check_config "ssl_conf_command ChainCAStore file:$IGNORED.inherited-store;" "
    server { listen 127.0.0.1:$PORT ssl; server_name $CLEAN; autocert on; }
    server {
        listen 127.0.0.1:$PORT ssl;
        server_name local-chain.example.com; autocert on;
        ssl_conf_command ChainCAStore file:$IGNORED.local-store;
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        server_name $NATIVE; autocert off;
        ssl_certificate $PREFIX/$NATIVE.pem;
        ssl_certificate_key $PREFIX/$NATIVE.key;
        ssl_conf_command ChainCAStore file:$PREFIX/$NATIVE.pem;
    }"
count 'managed ChainCAStore overrides' 2 'TLS override.*ssl_conf_command ChainCAStore'
count 'managed inherited ChainCAStore' 1 'TLS override.*clean\.example\.com.*ChainCAStore \(inherited\)'
count 'managed local ChainCAStore' 1 'TLS override.*local-chain\.example\.com.*ChainCAStore \(local\)'
count 'native ChainCAStore retained' 0 'TLS override.*native\.example\.com.*ChainCAStore'
count 'ChainCAStore redaction' 0 'unopened-native-input'
echo 'PASS managed ChainCAStore is ignored and native ChainCAStore is retained'

# In these configuration-only probes the server never starts. A cipher list
# without a level assignment leaves the most recent explicit level in place.
check_config 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=1;
    ssl_conf_command CipherString ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0;
    ssl_conf_command CipherString ECDHE-ECDSA-AES128-GCM-SHA256;'
count 'superseded weak ssl_ciphers level' 1 'weak TLS policy.*ssl_ciphers.*security level below 2.*status=overridden'
count 'superseded ssl_ciphers level remains visible only as overridden' 0 'weak TLS policy.*ssl_ciphers.*security level below 2.*status=effective'
count 'weak CipherString level survives a later list' 1 'weak TLS policy.*CipherString.*security level below 2.*status=effective'

check_config 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=1;
    ssl_conf_command CipherString ECDHE-ECDSA-AES128-GCM-SHA256;'
count 'weak ssl_ciphers level survives a later list' 1 'weak TLS policy.*ssl_ciphers.*security level below 2.*status=effective'
count 'cipher list alone has no level diagnostic' 0 'weak TLS policy.*CipherString.*security level below 2'
echo 'PASS security-level warning follows the last explicit setter'

# These weak protocol cases only use configuration checks. Named protocol
# options combine with the initial default's bounds on each TCP address.
check_listener_protocols() {
	check_config '' "
    server {
        listen 127.0.0.1:$PORT ssl default_server;
        server_name $NATIVE; autocert off;
        ssl_certificate $PREFIX/$NATIVE.pem;
        ssl_certificate_key $PREFIX/$NATIVE.key;
        $1
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        ${2:-}
        server_name $CLEAN; autocert on;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_conf_command Protocol +TLSv1.1;
        ssl_conf_command MinProtocol TLSv1.1;
        ssl_conf_command MaxProtocol TLSv1.1;
    }"
}

count_protocol() {
	local host="$1" setting="$2" expected="$3"
	count "$host $setting is $expected" 1 "weak TLS policy.*\"$host\\.example\\.com\".*: $setting \\(protocol below TLS 1\\.2\\); status=$expected"
	count "$host $setting has one warning" 1 "weak TLS policy.*\"$host\\.example\\.com\".*: $setting \\(protocol below TLS 1\\.2\\)"
}

check_listener_protocols 'ssl_conf_command MinProtocol TLSv1.2;'
count_protocol clean ssl_protocols overridden
count_protocol clean 'ssl_conf_command Protocol' overridden
count_protocol clean 'ssl_conf_command MinProtocol' overridden
count_protocol clean 'ssl_conf_command MaxProtocol' overridden
echo 'PASS secure initial minimum masks named weak protocol options'

check_listener_protocols 'ssl_conf_command MaxProtocol TLSv1;'
count_protocol clean ssl_protocols overridden
count_protocol clean 'ssl_conf_command Protocol' overridden
echo 'PASS initial maximum masks the named TLS 1.1 option'

check_listener_protocols 'ssl_conf_command MinProtocol TLSv1.1;
    ssl_conf_command MaxProtocol TLSv1.1;'
count_protocol clean ssl_protocols effective
count_protocol clean 'ssl_conf_command Protocol' effective
count_protocol clean 'ssl_conf_command MinProtocol' overridden
count_protocol clean 'ssl_conf_command MaxProtocol' overridden
count_protocol native 'ssl_conf_command MinProtocol' effective
count_protocol native 'ssl_conf_command MaxProtocol' effective
echo 'PASS named weak options use the permissive initial bounds'

check_listener_protocols 'ssl_conf_command MinProtocol TLSv1.2;' \
	"listen 127.0.0.2:$PORT ssl default_server;"
count_protocol clean ssl_protocols effective
count_protocol clean 'ssl_conf_command Protocol' effective
count_protocol clean 'ssl_conf_command MinProtocol' effective
count_protocol clean 'ssl_conf_command MaxProtocol' effective
echo 'PASS one applicable address makes the managed protocol setting effective'

# A selected vhost may allow a legacy option on one address and have it masked
# on another. A native default can also supply bounds on several addresses.
check_config '' "
    server {
        listen 127.0.0.3:$PORT ssl default_server;
        listen 127.0.0.1:$PORT ssl default_server;
        server_name $NATIVE; autocert off;
        ssl_certificate $PREFIX/$NATIVE.pem;
        ssl_certificate_key $PREFIX/$NATIVE.key;
        ssl_conf_command MinProtocol TLSv1.1;
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        listen 127.0.0.2:$PORT ssl default_server;
        server_name $CLEAN; autocert on;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_conf_command MinProtocol TLSv1.2;
    }
    server {
        listen 127.0.0.2:$PORT ssl;
        listen 127.0.0.3:$PORT ssl;
        server_name other.example.com; autocert on;
    }"
count_protocol clean ssl_protocols effective
count_protocol native 'ssl_conf_command MinProtocol' effective
count 'aggregate protocol warnings have vhost scope' 0 'weak TLS policy.*on shared listener.*: (ssl_protocols|ssl_conf_command (MinProtocol|MaxProtocol|Protocol)) \(protocol below TLS 1\.2\)'
echo 'PASS aggregate protocol warnings identify the vhost'

check_config 'ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;'
count 'clean managed configuration' 0 'TLS override|weak TLS policy'
echo 'PASS clean managed configuration has no TLS diagnostics'
