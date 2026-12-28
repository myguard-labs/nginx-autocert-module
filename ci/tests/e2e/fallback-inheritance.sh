#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Native SSL inheritance, explicit ownership and bootstrap, before issuance.
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"
SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
PORT="${AC_TEST_PORT:-${AC_PORT_8443:-8443}}"
PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-fallback.XXXXXX")
pid=
stop_server() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" || true
		pid=
	fi
}
cleanup() {
	stop_server
	ac_rm_rf "${PREFIX:?}"
}
trap cleanup EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/store"
chmod 0700 "$PREFIX/store"
for name in inherited explicit; do
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
		-keyout "$PREFIX/$name.key" -out "$PREFIX/$name.pem" -days 2 \
		-subj "/CN=$name.example.com" >/dev/null 2>&1
done
inherited="ssl_certificate $PREFIX/inherited.pem; ssl_certificate_key $PREFIX/inherited.key;"
explicit="ssl_certificate $PREFIX/explicit.pem; ssl_certificate_key $PREFIX/explicit.key;"
write_config() {
	cat >"$PREFIX/nginx.conf" <<CONF
load_module $HTTP_SO;
daemon off;
master_process off;
pid $PREFIX/nginx.pid;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    access_log off;
    autocert_store_path $PREFIX/store;
    autocert_ca https://127.0.0.1:9/directory;
$1
}
CONF
}
accept() {
	"$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/nginx.conf" \
		>"$PREFIX/config.out" 2>&1 || {
		cat "$PREFIX/config.out"
		return 1
	}
}
reject() {
	local label="$1" message="$2"
	if "$SERVER_BIN" -t -p "$PREFIX" -c "$PREFIX/nginx.conf" \
		>"$PREFIX/config.out" 2>&1; then
		echo "FAIL $label: invalid config accepted"
		return 1
	fi
	if ! grep -F "$message" "$PREFIX/config.out"; then
		cat "$PREFIX/config.out"
		echo "FAIL $label: wrong rejection"
		return 1
	fi
	echo "PASS $label"
}
peer_cert() {
	local out args=(-noservername)
	[ -z "$1" ] || args=(-servername "$1")
	out=$(timeout 3 openssl s_client -connect "${2:-127.0.0.1}:$PORT" \
		"${args[@]}" </dev/null 2>/dev/null || true)
	printf '%s\n' "$out" | openssl x509 -noout -fingerprint -sha256 2>/dev/null
}
serve() {
	local label="$1" cert="$2" expected got host ready=0
	accept
	"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/nginx.conf" \
		>"$PREFIX/start.out" 2>&1 &
	pid=$!
	# Readiness is a completed TLS handshake, with a bounded deadline.
	for ((i = 0; i < 100; i++)); do
		if peer_cert "" >"$PREFIX/peer"; then
			ready=1
			break
		fi
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.05
	done
	if [ "$ready" != 1 ]; then
		cat "$PREFIX/start.out" "$PREFIX/logs/error.log"
		echo "FAIL $label: TLS listener did not become ready"
		return 1
	fi
	if [ "$cert" = bootstrap ]; then
		for host in '' unknown.example.com served.example.com; do
			expect_bootstrap "$host" 127.0.0.1
		done
	else
		expected=$(openssl x509 -in "$PREFIX/$cert.pem" -noout -fingerprint -sha256)
		for host in '' unknown.example.com served.example.com; do
			got=$(peer_cert "$host")
			if [ "$got" != "$expected" ]; then
				echo "FAIL $label: fallback fingerprint for SNI '${host:-none}'"
				echo "expected $expected; got $got"
				return 1
			fi
		done
	fi
	stop_server
	echo "PASS $label"
}
expect_bootstrap() {
	local out args=(-noservername)
	[ -z "$1" ] || args=(-servername "$1")
	out=$(timeout 3 openssl s_client -connect "$2:$PORT" \
		"${args[@]}" </dev/null 2>/dev/null || true)
	if [ "$(openssl x509 -subject -nameopt RFC2253 -noout <<<"$out")" \
		!= 'subject=CN=localhost' ]; then
		echo "FAIL expected bootstrap for ${1:-no SNI} on $2"
		return 1
	fi
}
serve_store() {
	local label="$1" expected got="" i
	accept
	"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/nginx.conf" \
		>"$PREFIX/start.out" 2>&1 &
	pid=$!
	expected=$(openssl x509 -noout -fingerprint -sha256 \
		-in "$PREFIX/store/served.example.com/fullchain.pem")
	for ((i = 0; i < 100; i++)); do
		got=$(peer_cert served.example.com || true)
		[ "$got" != "$expected" ] || break
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.05
	done
	if [ "$got" != "$expected" ]; then
		cat "$PREFIX/start.out" "$PREFIX/logs/error.log"
		echo "FAIL $label: store certificate not served; got '$got'"
		return 1
	fi
	stop_server
	echo "PASS $label"
}
# The handshake must end in the alert ssl_reject_handshake sends, with no
# certificate, both with and without SNI.
serve_reject() {
	local label="$1" out="" i host
	local -a sni
	accept
	"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/nginx.conf" \
		>"$PREFIX/start.out" 2>&1 &
	pid=$!
	for host in '' served.example.com; do
		sni=(-noservername)
		[ -z "$host" ] || sni=(-servername "$host")
		for ((i = 0; i < 100; i++)); do
			out=$(timeout 3 openssl s_client -connect "127.0.0.1:$PORT" \
				"${sni[@]}" </dev/null 2>&1 || true)
			# Retry only while the listener is not up yet.
			grep -q 'Connection refused' <<<"$out" || break
			kill -0 "$pid" 2>/dev/null || break
			sleep 0.05
		done
		if ! grep -q 'unrecognized name' <<<"$out" ||
			grep -q 'BEGIN CERTIFICATE' <<<"$out"; then
			cat "$PREFIX/start.out" "$PREFIX/logs/error.log"
			printf '%s\n' "$out"
			echo "FAIL $label: handshake for SNI '${host:-none}' was not rejected"
			return 1
		fi
	done
	stop_server
	echo "PASS $label"
}
server="listen $PORT ssl; server_name served.example.com;"
write_config "$inherited server { $server autocert on; }"
serve http-before bootstrap
write_config "server { $server autocert on; } $inherited"
serve http-after bootstrap
write_config "server { $server $explicit autocert on; }"
serve server-before bootstrap
write_config "server { $server autocert on; $explicit }"
serve server-after bootstrap
write_config "$inherited server { $server autocert on; $explicit }"
serve server-overrides-http bootstrap
write_config "server { $server autocert on; }"
serve bootstrap bootstrap
# autocert on at http scope alone seeds a cert-less ssl server.
write_config "autocert on; server { $server }"
serve global-bootstrap bootstrap
write_config "autocert on; $inherited server { $server }"
serve global-http-certificate bootstrap
write_config "autocert on; server { $server $explicit }"
serve global-server-certificate bootstrap
write_config "$inherited server { $server autocert off; }"
serve opted-out-http-certificate inherited
write_config "$inherited server { $server autocert off; $explicit }"
serve opted-out-server-certificate explicit
# Store certificate in the secure layout, served only through the SNI cert_cb.
mkdir -p "$PREFIX/store/served.example.com"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-keyout "$PREFIX/store/served.example.com/privkey.pem" \
	-out "$PREFIX/store/served.example.com/fullchain.pem" -days 2 \
	-subj "/CN=served.example.com" \
	-addext "subjectAltName=DNS:served.example.com" >/dev/null 2>&1
chmod 600 "$PREFIX/store/served.example.com/privkey.pem"
write_config "autocert on; server { $server $explicit }"
serve_store global-store
write_config "server { $server } autocert on;"
serve_store global-after-server
write_config "autocert on; server { $server autocert on; }"
serve_store both-levels
# A cert-less vhost behind a certificate-bearing default server gets its own.
write_config "autocert on;
server { listen $PORT ssl default_server; server_name other.example.com; autocert off; $explicit }
server { $server }"
serve_store global-non-default
# Catch-all names get no certificate, but an inherited enable still has to
# leave their TLS listener loadable and serving the bootstrap leaf.
write_config "autocert on; server { listen $PORT ssl; server_name _; }"
serve global-catchall-underscore bootstrap
write_config "autocert on; server { listen $PORT ssl; server_name \"\"; }"
serve global-catchall-empty bootstrap
write_config "autocert on; server { listen $PORT ssl; ssl_reject_handshake on; }"
serve_reject global-reject-handshake
# It must not seed the shared template or a plain server: a seeded one would
# build an SSL_CTX and trip over this http-level client verification.
write_config "autocert on; ssl_verify_client on;
server { listen $PORT; server_name served.example.com; }"
accept
echo 'PASS global-enable plain server'
write_config "autocert on; server { $server autocert off; }"
reject disabled-no-certificate 'no "ssl_certificate"'
write_config "ssl_certificate $PREFIX/inherited.pem; server { $server autocert on; }"
accept
echo 'PASS managed inherited missing key'
write_config "ssl_certificate $PREFIX/inherited.pem; ssl_certificate_key $PREFIX/explicit.key;
server { $server autocert on; }"
accept
echo 'PASS managed inherited key mismatch'
write_config "server { $server autocert on; ssl_certificate $PREFIX/inherited.pem;
ssl_certificate_key $PREFIX/explicit.key; }"
accept
echo 'PASS managed local key mismatch'
write_config "server { $server autocert on; ssl_certificate $PREFIX/missing.pem;
ssl_certificate_key $PREFIX/explicit.key; }"
accept
echo 'PASS managed missing local certificate'
# nginx variables below must remain literal.
# shellcheck disable=SC2016
write_config 'map $ssl_server_name $cert_path { default /missing.pem; }
ssl_certificate $cert_path; ssl_certificate_key $cert_path;
server { '"$server"' autocert on; }'
accept
echo 'PASS managed inherited variable certificate'
write_config "ssl_password_file $PREFIX/missing-passwords;
ssl_conf_command Certificate $PREFIX/missing-command.pem;
ssl_conf_command PrivateKey $PREFIX/missing-command.key;
ssl_conf_command MinProtocol TLSv1.2;
server { $server autocert on; }"
accept
echo 'PASS managed inherited password file and SSL_CONF identities'
write_config "ssl_certificate $PREFIX/inherited.pem; server { $server autocert off; }"
reject opted-out-inherited-missing-key 'no "ssl_certificate_key"'
write_config "ssl_certificate $PREFIX/inherited.pem; ssl_certificate_key $PREFIX/explicit.key;
server { $server autocert off; }"
reject opted-out-inherited-key-mismatch 'key values mismatch'
write_config "server { $server autocert off; ssl_certificate $PREFIX/missing.pem;
ssl_certificate_key $PREFIX/explicit.key; }"
reject opted-out-missing-local-certificate 'cannot load certificate'
write_config "ssl_password_file $PREFIX/missing-passwords;
server { $server autocert off; $explicit }"
reject opted-out-missing-password-file 'missing-passwords'

# The encrypted test key uses the native child's password. The readable
# parent file deliberately holds a different password.
(
	umask 077
	{ printf 'http-'; openssl rand -hex 16; } >"$PREFIX/http-passwords"
	{ printf 'native-'; openssl rand -hex 16; } >"$PREFIX/native-passwords"
	openssl pkey -in "$PREFIX/explicit.key" -aes256 \
		-passout "file:$PREFIX/native-passwords" -out "$PREFIX/encrypted.key"
)
native_password_server="server { listen $PORT ssl; server_name native.example.com;
    autocert off; ssl_certificate $PREFIX/explicit.pem;
    ssl_certificate_key $PREFIX/encrypted.key;
    ssl_password_file $PREFIX/native-passwords; }"
write_config "ssl_password_file $PREFIX/missing-parent-passwords;
server { $server autocert on; } $native_password_server"
reject mixed-local-unreadable-parent-password-file 'missing-parent-passwords'
write_config "ssl_password_file $PREFIX/http-passwords;
server { $server autocert on; } $native_password_server"
accept
echo 'PASS mixed native local password decrypts its key'

bash "$(dirname "${BASH_SOURCE[0]}")/tls-precedence-policy.sh"
