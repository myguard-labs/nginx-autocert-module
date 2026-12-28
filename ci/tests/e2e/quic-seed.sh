#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# With "autocert on" at http level, a quic-only server and a mixed ssl + quic
# server override native identities: nginx starts and a QUIC client
# completes an h3 handshake with the bootstrap certificate (CN=localhost).
# Loopback only.
#
# Exits 77 when the build lacks http_v3 or openssl lacks "s_client -quic".
#
# Inputs (env):
#   SERVER_BIN    - built nginx/angie binary (required)
#   NGX_BUILD_DIR - dir holding objs/*.so (defaults from SERVER_BIN)
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

# Not piped into grep -q: the early exit would fail the pipe under pipefail.
if [[ $("$SERVER_BIN" -V 2>&1) != *--with-http_v3_module* ]]; then
	echo "SKIP: built without --with-http_v3_module"
	exit 77
fi
if [[ $(openssl s_client -help 2>&1) != *" -quic "* ]]; then
	echo "SKIP: openssl s_client has no -quic"
	exit 77
fi

PREFIX="${PREFIX:-/tmp/ac-quic-seed}"
ac_prefix_require "$PREFIX"
QUIC_PORT="${AC_PORT_8443:-8443}"
MIXED_PORT="${AC_PORT_8444:-8444}"
pid=

stop_server() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
		pid=
	fi
}
trap stop_server EXIT

ac_rm_rf "${PREFIX:?}"
mkdir -p "$PREFIX/logs" "$PREFIX/conf" "$PREFIX/store"
chmod 0700 "$PREFIX/store"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout "$PREFIX/native.key" -out "$PREFIX/native.pem" -days 2 \
	-subj /CN=native.example.com >/dev/null 2>&1

# These weak settings are used only by the configuration test. The running
# QUIC/TCP servers below use their regular secure fixture settings.
weak_list=ECDHE-ECDSA-AES128-GCM-SHA256:eNULL
cipher_log="$PREFIX/logs/error.log"
cat >"$PREFIX/conf/cipher-policy.conf" <<CONF
load_module $HTTP_SO;
error_log $cipher_log notice;
events {}
http {
    autocert on;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    server {
        listen 127.0.0.1:$QUIC_PORT quic;
        server_name quic-list.example.com;
        ssl_ciphers $weak_list:@SECLEVEL=2;
    }
    server {
        listen 127.0.0.1:$QUIC_PORT quic;
        server_name quic-command.example.com;
        ssl_conf_command CipherString $weak_list:@SECLEVEL=1;
    }
    server {
        listen 127.0.0.1:$MIXED_PORT ssl default_server;
        server_name tls13-default.example.com;
        ssl_conf_command MinProtocol TLSv1.3;
    }
    server {
        listen 127.0.0.1:$MIXED_PORT ssl;
        server_name tls13-named.example.com;
        ssl_ciphers $weak_list:@SECLEVEL=2;
    }
    server {
        listen 127.0.0.2:$MIXED_PORT ssl default_server;
        server_name mixed-default.example.com;
        ssl_protocols TLSv1.3;
        ssl_conf_command MinProtocol TLSv1.1;
    }
    server {
        listen 127.0.0.2:$MIXED_PORT ssl;
        listen 127.0.0.2:$MIXED_PORT quic;
        server_name mixed-named.example.com;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_conf_command MinProtocol TLSv1.3;
        ssl_conf_command CipherString $weak_list:@SECLEVEL=2;
    }
}
CONF
"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/conf/cipher-policy.conf"

expect_policy() {
	local name="$1" setting="$2" reason="$3" expected="$4" matches
	matches=$(grep -F "weak TLS policy for server \"$name.example.com\"" "$cipher_log" \
		| grep -F ": $setting ($reason); status=" || true)
	if [[ $matches != *"status=$expected" || $matches == *$'\n'* ]]; then
		echo "FAIL $name $setting ($reason): expected one $expected warning" >&2
		printf '%s\n' "$matches" >&2
		exit 1
	fi
	echo "PASS $name $setting ($reason) is $expected"
}

expect_policy quic-list ssl_ciphers 'legacy or weak cipher suite' overridden
expect_policy quic-command 'ssl_conf_command CipherString' 'legacy or weak cipher suite' overridden
expect_policy quic-command 'ssl_conf_command CipherString' 'security level below 2' effective
expect_policy tls13-named ssl_ciphers 'legacy or weak cipher suite' overridden
expect_policy mixed-named 'ssl_conf_command CipherString' 'legacy or weak cipher suite' effective
expect_policy mixed-default 'ssl_conf_command MinProtocol' 'protocol below TLS 1.2' overridden

cat >"$PREFIX/conf/nginx.conf" <<CONF
load_module $HTTP_SO;
daemon off;
pid $PREFIX/nginx.pid;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    access_log off;
    autocert on;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
    ssl_certificate $PREFIX/ignored.pem;
    ssl_certificate_key $PREFIX/ignored.key;
    server {
        listen 127.0.0.1:$QUIC_PORT quic;
        server_name a.example.com;
    }
    server {
        listen 127.0.0.1:$QUIC_PORT quic;
        server_name native.example.com;
        autocert off;
        ssl_certificate $PREFIX/native.pem;
        ssl_certificate_key $PREFIX/native.key;
    }
    server {
        listen 127.0.0.1:$MIXED_PORT ssl;
        listen 127.0.0.1:$MIXED_PORT quic;
        server_name b.example.com;
        ssl_certificate $PREFIX/mixed-ignored.pem;
    }
}
CONF

"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/conf/nginx.conf" \
	>"$PREFIX/logs/start.out" 2>&1 &
pid=$!

fail() {
	echo "::error::$1"
	sed 's/^/    /' "$PREFIX/out" "$PREFIX/logs/start.out" "$PREFIX/logs/error.log"
	exit 1
}

# handshake <label> <port> <name> <CN> <-quic -alpn h3 | -alpn http/1.1>
handshake() {
	local label="$1" port="$2" name="$3" cn="$4" i alpn subject
	shift 4
	alpn="${!#}"
	for ((i = 0; i < 50; i++)); do
		kill -0 "$pid" 2>/dev/null || break
		if timeout 5 openssl s_client -connect "127.0.0.1:$port" \
			-servername "$name" "$@" </dev/null >"$PREFIX/out" 2>&1 &&
			grep -qF "ALPN protocol: $alpn" "$PREFIX/out"; then
			subject=$(openssl x509 -noout -subject -nameopt RFC2253 \
				<"$PREFIX/out") || fail "$label: no certificate"
			[ "$subject" = "subject=CN=$cn" ] ||
				fail "$label: got $subject, expected CN=$cn"
			echo "PASS $label: $alpn handshake, $subject"
			return
		fi
		sleep 0.1
	done
	fail "$label: no $alpn handshake"
}

: >"$PREFIX/out"
handshake "quic-only listener" "$QUIC_PORT" a.example.com localhost -quic -alpn h3
handshake "quic-only opted-out SNI" "$QUIC_PORT" native.example.com native.example.com -quic -alpn h3
handshake "mixed listener, quic" "$MIXED_PORT" b.example.com localhost -quic -alpn h3
handshake "mixed listener, tcp" "$MIXED_PORT" b.example.com localhost -alpn http/1.1
echo "PASS quic-seed"
