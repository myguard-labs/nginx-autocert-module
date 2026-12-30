#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# Defaults of a config that only says `autocert on`:
#   - with autocert_challenge unset, the challenge type is tls-alpn-01 when
#     every enabled name has a 443 ssl listener, else http-01 with a notice; an
#     IP address counts by the default server that answers it on port 443; an
#     enabled server on the magnolia CA preset selects http-01;
#   - with tls-alpn-01 set, a name that listens only on port 80 gets its
#     challenge certificate from the 443 listener of another enabled server;
#   - the CA is looked up through resolv.conf when no resolver is configured
#     (Angie 1.12+ does that itself, and "resolver off" is kept).
#   - a root master creates the default store directory for the worker user, and
#     only when that is safe.
#
# Needs root for ports 80 and 443 and an AUTOCERT_TEST=1 build. No container
# and no traffic beyond loopback.
#
# Inputs (env):
#   SERVER_BIN    - path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR - build dir holding objs/*.so (defaults from SERVER_BIN)
set -euo pipefail

# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$(dirname "${BASH_SOURCE[0]}")/prefix-guard.sh"

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
HTTP_SO="$NGX_BUILD_DIR/objs/ngx_http_autocert_module.so"
[ -f "$HTTP_SO" ] || { echo "missing $HTTP_SO"; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
	echo "SKIP: needs root for ports 80 and 443"
	exit 77
fi

PREFIX=$(mktemp -d "${TMPDIR:-/tmp}/ac-zero.XXXXXX")
PIDS=()
cleanup() {
	[ "${#PIDS[@]}" -eq 0 ] || kill "${PIDS[@]}" 2>/dev/null || true
	wait || true
	ac_rm_rf "${PREFIX:?}"
}
trap cleanup EXIT
mkdir -p "$PREFIX/logs" "$PREFIX/store"
chmod 0700 "$PREFIX/store"

FAILED=0
fail() {
	echo "::error::$1"
	sed 's/^/    /' "$PREFIX/out"
	FAILED=1
}

CA=https://127.0.0.1:9/directory

# write_config <http-level lines>; NO_CA=1 when these lines name the CA.
write_config() {
	cat >"$PREFIX/nginx.conf" <<CONF
load_module $HTTP_SO;
daemon off;
pid $PREFIX/nginx.pid;
error_log $PREFIX/logs/error.log notice;
events {}
http {
    access_log off;
    autocert_store_path $PREFIX/store;
    autocert_ca $CA;
$1
}
CONF
	[ -z "${NO_CA-}" ] || sed -i "\|^    autocert_ca $CA;\$|d" "$PREFIX/nginx.conf"
}

# Notices go only to the startup error log, so -e pins it and the checks read it.
config_test() {
	: >"$PREFIX/out"
	"$SERVER_BIN" -t -p "$PREFIX" -e "$PREFIX/out" -c "$PREFIX/nginx.conf" \
		>/dev/null 2>&1
}

count() { grep -cF -- "$1" "$PREFIX/out" || true; }

FALLBACK_NOTICE='using http-01 because '
FALLBACK_NONE='using http-01 because no server with autocert on has "listen 443 ssl"; set "autocert_challenge" to choose another challenge'
FALLBACK_MAGNOLIA='using http-01 because CA "magnolia" offers no tls-alpn-01; set "autocert_challenge" to choose another challenge (server in '
ONLY80_NOTICE='http-01 is in use but only servers without autocert listen on port 80'
NO80_WARNING='http-01 is in use but no server listens on port 80'
# Only tls-alpn-01 makes the module claim this zone name, so declaring it for
# another use fails the config exactly when tls-alpn-01 is in effect.
# shellcheck disable=SC2016 # nginx variable
ZONE_PROBE='limit_req_zone $binary_remote_addr zone=autocert_tls_alpn:32k rate=1r/s;'
ZONE_CLASH='"autocert_tls_alpn" is already'

# challenge <label> <http-01|tls-alpn-01> <messages> <http-level lines>
# messages: none, or fallback, magnolia, only80 and no80 joined with "+". The
# fallback notice names no server; fallback=<name> wants it to name that server
# name, and ip=<address> wants the notice about the server that answers for that
# address. routed=<name> wants the notice that port 443 gives that name to
# another server.
challenge() {
	local label="$1" want="$2" message="$3" body="$4" got=http-01
	local fallback=0 only80=0 no80=0 named='' part

	write_config "$ZONE_PROBE $body"
	if config_test; then
		:
	elif [ "$(count "$ZONE_CLASH")" -ne 0 ]; then
		got=tls-alpn-01
	else
		fail "$label: config rejected"
		return
	fi
	if [ "$got" != "$want" ]; then
		fail "$label: challenge is $got, want $want"
		return
	fi

	write_config "$body"
	config_test || {
		fail "$label: config rejected"
		return
	}
	for part in ${message//+/ }; do
		case $part in
		fallback) fallback=1 named=$FALLBACK_NONE ;;
		magnolia) fallback=1 named=$FALLBACK_MAGNOLIA ;;
		fallback=*)
			fallback=1
			named="using http-01 because server name \"${part#*=}\" has no \"listen 443 ssl\" in a server with autocert on; set \"autocert_challenge\" to choose another challenge (server in "
			;;
		routed=*)
			fallback=1
			named="using http-01 because server name \"${part#*=}\" is routed on port 443 to a server with autocert off or \"ssl_reject_handshake on\"; set \"autocert_challenge\" to choose another challenge (server in "
			;;
		ip=*)
			fallback=1
			named="using http-01 because the server that answers on port 443 for IP address \"${part#*=}\" is not known to have \"listen 443 ssl\" and autocert on without \"ssl_reject_handshake on\"; set \"autocert_challenge\" to choose another challenge (server in "
			;;
		esac
	done
	case "+$message+" in *+only80+*) only80=1 ;; esac
	case "+$message+" in *+no80+*) no80=1 ;; esac
	if [ "$(count "$FALLBACK_NOTICE")" -ne "$fallback" ] ||
		{ [ "$fallback" -eq 1 ] && [ "$(count "$named")" -ne 1 ]; } ||
		[ "$(count "$ONLY80_NOTICE")" -ne "$only80" ] ||
		[ "$(count "$NO80_WARNING")" -ne "$no80" ]; then
		fail "$label: wrong messages, want $message"
		return
	fi
	echo "PASS $label: $want, message: $message"
}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
	-days 1 -subj /CN=b.example.com -keyout "$PREFIX/own.key" \
	-out "$PREFIX/own.pem" 2>/dev/null
own="ssl_certificate $PREFIX/own.pem; ssl_certificate_key $PREFIX/own.key;"
on='server_name a.example.com; autocert on;'
off='server_name b.example.com;'
echo "== default challenge =="
redirect="server { listen 80; $off return 301 https://\$host\$request_uri; }"
on443="server { listen 443 ssl; $on }"

# Unset and every enabled name on 443 ssl: tls-alpn-01, whatever else listens.
challenge "unset, 443 only" tls-alpn-01 none "$on443"
challenge "unset, port 80 and 443 on one server" tls-alpn-01 none \
	"server { listen 80; listen 443 ssl; $on }"
challenge "unset, one name split over a port 80 and a 443 server" tls-alpn-01 none \
	"server { listen 80; $on return 301 https://\$host\$request_uri; } $on443"
challenge "unset, port 80 server listed after the 443 server" tls-alpn-01 none \
	"$on443 server { listen 80; $on }"
challenge "unset, split name, autocert on inherited from http" tls-alpn-01 none \
	"autocert on; server { listen 80; server_name a.example.com; }
	server { listen 443 ssl; server_name a.example.com; }"
challenge "unset, catch-all port 80 server" tls-alpn-01 none \
	"autocert on; server { listen 80 default_server; server_name _; }
	server { listen 443 ssl; server_name a.example.com; }"
challenge "unset, regex name split over two servers" tls-alpn-01 none \
	"autocert on; server { listen 80; server_name ~^r\\d\\.example\$; }
	server { listen 443 ssl; server_name ~^r\\d\\.example\$ a.example.com; }"
challenge "unset, port 80 redirect server without autocert" tls-alpn-01 none \
	"$redirect $on443"
challenge "unset, plain listener on another port" tls-alpn-01 none \
	"server { listen 8080; listen 443 ssl; $on }"
challenge "unset, plain unix listener" tls-alpn-01 none \
	"server { listen unix:$PREFIX/s.sock; listen 443 ssl; $on }"
challenge "unset, autocert on inherited from http" tls-alpn-01 none \
	"autocert on; server { listen 443 ssl; server_name a.example.com; }"
challenge "unset, two names, both on 443" tls-alpn-01 none \
	"$on443 server { listen 443 ssl; server_name c.example.com; autocert on; }"

# Unset and some enabled name without 443 ssl: http-01 with a notice naming it,
# plus the usual message when port 80 cannot answer either.
c80="server { listen 80; server_name c.example.com; autocert on; }"
challenge "unset, one name only on port 80" http-01 fallback=c.example.com \
	"$on443 $c80"
challenge "unset, one name only on port 80, listed first" http-01 fallback=c.example.com \
	"$c80 $on443"
challenge "unset, one name only on another TLS port" http-01 fallback=c.example.com+no80 \
	"$on443 server { listen 8443 ssl; server_name c.example.com; autocert on; }"
challenge "unset, a second name of a split server lacks 443" http-01 fallback=c.example.com \
	"server { listen 80; server_name a.example.com c.example.com; autocert on; } $on443"
challenge "unset, name's 443 server has autocert off" http-01 fallback=a.example.com \
	"server { listen 80; $on } server { listen 443 ssl; server_name a.example.com; ssl_reject_handshake on; }
	server { listen 443 ssl; server_name c.example.com; autocert on; }"
challenge "unset, port 80 only" http-01 fallback=a.example.com \
	"server { listen 80; $on }"
challenge "unset, only a catch-all server on port 80" http-01 fallback \
	"autocert on; server { listen 80; server_name _; }"
challenge "unset, port 80 and TLS on another port" http-01 fallback=a.example.com \
	"server { listen 80; listen 8443 ssl; $on }"
challenge "unset, port 80, 443 ssl belongs to a server without autocert" http-01 fallback=a.example.com \
	"server { listen 443 ssl; $off ssl_reject_handshake on; } server { listen 80; $on }"
challenge "unset, TLS on another port only" http-01 fallback=a.example.com+no80 \
	"server { listen 8443 ssl; $on }"
challenge "unset, 443 without ssl" http-01 fallback=a.example.com+no80 \
	"server { listen 443; $on }"
challenge "unset, TLS on another port, port 80 redirect server" http-01 fallback=a.example.com+only80 \
	"$redirect server { listen 8443 ssl; $on }"
if [[ $("$SERVER_BIN" -V 2>&1) == *--with-http_v3_module* ]]; then
	challenge "unset, 443 quic only" http-01 fallback=a.example.com+no80 \
		"server { listen 443 quic; $on }"
	challenge "unset, port 80 and 443 quic" http-01 fallback=a.example.com \
		"server { listen 80; listen 443 quic; $on }"
	challenge "unset, 443 quic and 443 ssl" tls-alpn-01 none \
		"server { listen 443 quic; listen 443 ssl; $on }"
else
	echo "SKIP 443 quic: built without --with-http_v3_module"
fi

# nginx gives a name that several servers list to one of them only.
shadow='server { listen 443 ssl; server_name a.example.com; ssl_reject_handshake on; }'
quiet="server { listen 443 ssl; server_name a.example.com; $own }"
challenge "unset, name shadowed by an earlier server with autocert off" http-01 \
	routed=a.example.com+no80 "$quiet $on443"
challenge "unset, name shadowed by an earlier .name" http-01 routed=a.example.com+no80 \
	"server { listen 443 ssl; server_name .a.example.com; $own } $on443"
challenge "unset, name shadowed by an earlier rejecting server" http-01 \
	routed=a.example.com+no80 "$shadow $on443"
challenge "unset, later server with autocert off does not shadow" tls-alpn-01 none \
	"$on443 $quiet"
# ".name" and the exact name: the first of the two has the bare name.
dot="server { listen 443 ssl; server_name .a.example.com; ssl_reject_handshake on; }"
challenge "unset, later rejecting .name does not shadow" tls-alpn-01 none \
	"$on443 $dot"
challenge "unset, name shadowed by an earlier rejecting .name" http-01 \
	routed=a.example.com+no80 "$dot $on443"
challenge "unset, rejecting wildcard default does not take a listed name" \
	tls-alpn-01 none \
	"server { listen 443 ssl default_server; server_name *.example.com; ssl_reject_handshake on; }
	$on443 $dot"
# An enabled ".name" stands for the name and its subdomains, as in nginx.
wide="server { listen 443 ssl; server_name .example.com; autocert on; }"
bare="server { listen 443 ssl; server_name example.com; $own }"
sub="server { listen 80; server_name a.example.com; autocert on; }"
challenge "unset, .name alone" tls-alpn-01 none "$wide"
challenge "unset, .name whose bare name a server with autocert off took" http-01 \
	routed=.example.com+no80 "$bare $wide"
challenge "unset, .name before a server with autocert off on the bare name" \
	tls-alpn-01 none "$wide $bare"
challenge "unset, .name covers its name and a subdomain on port 80" \
	tls-alpn-01 none \
	"server { listen 80; server_name example.com a.example.com; autocert on; } $wide"
challenge "unset, .name does not cover a name that only ends alike" http-01 \
	fallback=notexample.com \
	"server { listen 80; server_name notexample.com; autocert on; } $wide"
challenge "unset, subdomain of a .name listed by a server with autocert off" \
	http-01 routed=a.example.com "$sub $wide $quiet"
challenge "unset, subdomain of a .name under a longer wildcard" http-01 \
	routed=b.a.example.com \
	"server { listen 80; server_name b.a.example.com; autocert on; } $wide
	server { listen 443 ssl; server_name *.a.example.com; $own }"
challenge "unset, subdomain of a .name that nginx ignores as conflicting" \
	http-01 routed=a.example.com \
	"$sub server { listen 443 ssl default_server; server_name b.test; $own }
	server { listen 443 ssl; server_name example.com; autocert on; } $wide"
challenge "unset, default_server with autocert off does not shadow" tls-alpn-01 none \
	"$on443 server { listen 443 ssl default_server; server_name b.example.com; $own }"
challenge "unset, name shadowed on one of two 443 listeners" http-01 \
	routed=a.example.com+no80 \
	"server { listen 127.0.0.1:443 ssl; server_name a.example.com; $own }
	server { listen 127.0.0.1:443 ssl; listen 127.0.0.2:443 ssl; $on }"
challenge "unset, other 443 listener does not list the name" tls-alpn-01 none \
	"server { listen 127.0.0.1:443 ssl; server_name b.example.com; $own }
	server { listen 127.0.0.2:443 ssl; $on }"
challenge "explicit tls-alpn-01, shadowed name" tls-alpn-01 none \
	"autocert_challenge tls-alpn-01; $quiet $on443"

# "*.a.example.com" first makes nginx drop ".a.example.com" and every later
# "a.example.com": the default server then gets the name.
busy="server { listen 443 ssl; server_name *.a.example.com; $own }
	server { listen 443 ssl; server_name .a.example.com; $own }
	server { listen 443 ssl; server_name a.example.com; autocert on; }"
challenge "unset, every entry of a name conflicts, default answers" tls-alpn-01 none \
	"server { listen 443 ssl default_server; server_name b.example.com; autocert on; } $busy"
challenge "unset, every entry of a name conflicts, default does not" http-01 \
	routed=a.example.com+no80 \
	"server { listen 443 ssl default_server; server_name b.example.com; $own } $busy"
# Before the default: a leading wildcard, a trailing one, then a regex.
on_default="server { listen 443 ssl default_server; server_name b.example.com; autocert on; }"
for other in '*.example.com' 'a.example.*' '~^a[.]example'; do
	challenge "unset, every entry of a name conflicts, $other answers" http-01 \
		routed=a.example.com+no80 \
		"$on_default $busy server { listen 443 ssl; server_name $other; $own }"
done

# Many names on one address: the choice must not build a table of all of them
# for every name.  Four times the names must not cost eight times as long (a
# table per name costs about sixteen); the fastest of three runs counts.
# config_us <count> <servers for the names n1.example.com to n<count>...>
config_us() {
	local n="$1" best=0 start us
	write_config "server_names_hash_max_size 65536; server_names_hash_bucket_size 128;
	$("$2" "$n")"
	for _ in 1 2 3; do
		start=${EPOCHREALTIME/[^0-9]/}
		config_test || return 1
		us=$((${EPOCHREALTIME/[^0-9]/} - start))
		if [ "$best" -eq 0 ] || [ "$us" -lt "$best" ]; then best=$us; fi
	done
	[ "$(count "$FALLBACK_NOTICE")" -eq 0 ] || return 1
	echo "$best"
}
# names <count> <prefix>
names() { seq -f "$2n%g.example.com" 1 "$1" | tr '\n' ' '; }
listed_twice() {
	echo "server { listen 443 ssl; server_name $(names "$1" ''); autocert on; }
	server { listen 443 ssl; server_name $(names "$1" ''); ssl_reject_handshake on; }"
}
# "*.nK" first makes nginx ignore ".nK" and every later "nK".
all_conflict() {
	echo "server { listen 443 ssl default_server; server_name b.example.com; autocert on; }
	server { listen 443 ssl; server_name $(names "$1" '*.'); ssl_reject_handshake on; }
	server { listen 443 ssl; server_name $(names "$1" .); ssl_reject_handshake on; }
	server { listen 443 ssl; server_name $(names "$1" ''); autocert on; }"
}
for shape in listed_twice all_conflict; do
	if few=$(config_us 1000 "$shape") && many=$(config_us 4000 "$shape"); then
		echo "names $shape: 1000 take ${few} us, 4000 take ${many} us"
		[ "$many" -lt $((8 * few)) ] ||
			fail "4000 names $shape take ${many} us, 1000 take ${few} us"
	else
		fail "names $shape: config rejected or http-01 chosen"
	fi
done

# The CA sends the reverse name of an IP address as SNI, so the server on port
# 443 that nginx picks for that name decides (the default server unless a
# server_name matches it), not the server that has the address as name.
# Addresses that this host lacks are only used beside a wildcard listener of the
# same family: nginx then binds the wildcard alone.
v4=192.0.2.10
v6=2001:db8::10
p80='server { listen 80; server_name c.example.com; }'
# ipsrv <on|off> <server_name> <listen>...
ipsrv() {
	local autocert="$1" name="$2" l
	shift 2
	printf 'server { server_name %s; %s ' "$name" "$own"
	for l in "$@"; do printf 'listen %s; ' "$l"; done
	printf 'autocert %s; }\n' "$autocert"
}
other=b.example.com
owner=$(ipsrv on $v4 "8443 ssl default_server" "443 ssl")
challenge "unset, IP owner default on 8443 only, 443 default off" http-01 ip=$v4+only80 \
	"$p80 $owner $(ipsrv off $other "443 ssl default_server")"
challenge "unset, IP owner default on 8443 only, 443 default on" tls-alpn-01 none \
	"$owner $(ipsrv on $other "443 ssl default_server")"
challenge "unset, IP owner only on 8443, 443 default on" tls-alpn-01 none \
	"$(ipsrv on $v4 "8443 ssl") $(ipsrv on $other "443 ssl")"
challenge "unset, IP owner is the 443 default" tls-alpn-01 none \
	"$(ipsrv on $v4 "443 ssl") $(ipsrv off $other "443 ssl")"
challenge "unset, 443 default for the IP rejects handshakes" http-01 ip=$v4+no80 \
	"$owner server { listen 443 ssl default_server; server_name $other; autocert on; ssl_reject_handshake on; }"
challenge "unset, IP and no 443 listener" http-01 ip=$v4+no80 \
	"$(ipsrv on $v4 "8443 ssl")"
challenge "unset, exact address on, wildcard off" tls-alpn-01 none \
	"$(ipsrv off $other "443 ssl") $(ipsrv on $v4 "$v4:443 ssl")"
challenge "unset, exact address off, wildcard on" http-01 ip=$v4+no80 \
	"$(ipsrv on $v4 "443 ssl") $(ipsrv off $other "$v4:443 ssl")"
challenge "unset, exact address without ssl, wildcard on" http-01 ip=$v4+no80 \
	"$(ipsrv on $v4 "443 ssl") $(ipsrv on $other "$v4:443")"
challenge "unset, another exact address off, wildcard on" tls-alpn-01 none \
	"$(ipsrv off $other "192.0.2.11:443 ssl") $(ipsrv on $v4 "443 ssl")"
challenge "unset, IP on no listener, every 443 default on" tls-alpn-01 none \
	"$(ipsrv on $v4 "127.0.0.1:443 ssl") $(ipsrv on $other "127.0.0.2:443 ssl")"
challenge "unset, IP on no listener, one 443 default off" http-01 ip=$v4+no80 \
	"$(ipsrv on $v4 "127.0.0.1:443 ssl") $(ipsrv off $other "127.0.0.2:443 ssl")"
challenge "unset, DNS name, 443 default off" tls-alpn-01 none \
	"$(ipsrv on a.example.com "8443 ssl default_server" "443 ssl") $(ipsrv off $other "443 ssl default_server")"
# A server_name that matches the reverse name (10.2.0.192.in-addr.arpa) takes
# the handshake from the default server, in nginx's order of precedence.
def_on=$(ipsrv on $v4 "443 ssl default_server")
def_off="$(ipsrv off $other "443 ssl default_server") $(ipsrv on $v4 "443 ssl")"
for sn in '~.' '~arpa$' '*.in-addr.arpa' '.192.in-addr.arpa' '10.2.*' \
	.10.2.0.192.in-addr.arpa 10.2.0.192.in-addr.arpa; do
	challenge "unset, IP, server_name $sn off takes the reverse name" \
		http-01 ip=$v4+no80 "$def_on $(ipsrv off "$sn" "443 ssl")"
	challenge "unset, IP, server_name $sn on takes the reverse name" \
		tls-alpn-01 none "$def_off $(ipsrv on "$sn" "443 ssl")"
done
challenge "unset, IP, server_name matching no reverse name" tls-alpn-01 none \
	"$def_on $(ipsrv off '*.ip6.arpa 11.2.* ~^x' "443 ssl")"
challenge "unset, IP, exact reverse name beats a wildcard" tls-alpn-01 none \
	"$def_off $(ipsrv off '*.in-addr.arpa' "443 ssl")
	$(ipsrv on 10.2.0.192.in-addr.arpa "443 ssl")"
challenge "unset, IP, longer leading wildcard wins" tls-alpn-01 none \
	"$def_off $(ipsrv off '*.in-addr.arpa' "443 ssl")
	$(ipsrv on '*.192.in-addr.arpa' "443 ssl")"
challenge "unset, IP, longer leading wildcard listed first wins" tls-alpn-01 none \
	"$def_off $(ipsrv on '*.192.in-addr.arpa' "443 ssl")
	$(ipsrv off '*.in-addr.arpa' "443 ssl")"
# ".name" also takes the bare name, as a leading wildcard; "*.name" does not.
challenge "unset, IP, *.reverse name is not the reverse name" tls-alpn-01 none \
	"$def_on $(ipsrv off '*.10.2.0.192.in-addr.arpa' "443 ssl")"
challenge "unset, IP, .reverse name beats wildcards and a regex" tls-alpn-01 none \
	"$def_on $(ipsrv off '~. 10.2.* *.in-addr.arpa' "443 ssl")
	$(ipsrv on .10.2.0.192.in-addr.arpa "443 ssl")"
challenge "unset, IP, .reverse name off beats wildcards and a regex" http-01 \
	ip=$v4+no80 "$def_on $(ipsrv off .10.2.0.192.in-addr.arpa "443 ssl")
	$(ipsrv on '~. 10.2.* *.in-addr.arpa' "443 ssl")"
# The later of ".name" and the exact name is ignored as conflicting.
challenge "unset, IP, exact reverse name before .reverse name" tls-alpn-01 none \
	"$def_on $(ipsrv on 10.2.0.192.in-addr.arpa "443 ssl")
	$(ipsrv off .10.2.0.192.in-addr.arpa "443 ssl")"
challenge "unset, IP, .reverse name before the exact one" http-01 ip=$v4+no80 \
	"$def_on $(ipsrv off .10.2.0.192.in-addr.arpa "443 ssl")
	$(ipsrv on 10.2.0.192.in-addr.arpa "443 ssl")"
# Registration conflicts discard the whole .suffix, including its subtree.
# Keep both order controls and fall through to the default, a broader wildcard,
# and a regex; the ignored disabled server must never take the handshake.
conflict_exact=$(ipsrv on 192.in-addr.arpa "443 ssl")
conflict_dot=$(ipsrv off .192.in-addr.arpa "443 ssl")
conflict_base="$def_on $conflict_exact $conflict_dot"
# An enabled default could hide a missed wildcard or regex match.
conflict_broad="$def_off $conflict_exact $conflict_dot $(ipsrv on '*.in-addr.arpa' "443 ssl")"
conflict_regex="$def_off $conflict_exact $conflict_dot $(ipsrv on '~arpa$' "443 ssl")"
for spec in default broad regex; do
	case $spec in
	default) body=$conflict_base ;;
	broad) body=$conflict_broad ;;
	regex) body=$conflict_regex ;;
	esac
	challenge "IP ignored dot suffix, $spec" tls-alpn-01 none "$body"
	[ "$(count 'conflicting server name ".192.in-addr.arpa"')" -eq 1 ] ||
		fail "IP ignored dot suffix, $spec: no core conflict diagnostic"
done
challenge "IP dot suffix without conflict" http-01 ip=$v4+no80 \
	"$def_on $conflict_dot"
challenge "IP dot suffix registered first" http-01 ip=$v4+no80 \
	"$def_on $conflict_dot $conflict_exact"

# Read OpenSSL's ASN.1 listing. With a digest, require the critical extension
# to contain exactly its DER OCTET STRING. Without one, detect any such OID.
has_acme_identifier() {
	awk -v digest="${1-}" '
		/:d=[0-2][[:space:]]/ {
			extensions = /:d=2 .*cons: *cont *\[ *3 *\][[:space:]]*$/
		}
		extensions && /:d=5 .*prim: *OBJECT/ && $NF == ":1.3.6.1.5.5.7.1.31" {
			seen++
			if (digest != "" && (getline > 0) && /:d=5 .*prim: *BOOLEAN *:255$/ &&
			    (getline > 0) && /:d=5 .*prim: *OCTET STRING/ &&
			    $NF == "DUMP]:0420" toupper(digest)) {
				matched = 1
			}
		}
		END { exit (digest == "" ? !seen : seen != 1 || !matched) }
	'
}

# A disabled ALPN endpoint may reject a handshake with the TLS alert.
# Timeouts, execution failures and unrelated TLS errors are not that result.
alpn_handshake_ok() {
	local status=$1 want=$2 output=$3
	[ "$status" -eq 0 ] && return 0
	[ "$status" -eq 1 ] && [ "$want" = http-01 ] &&
		grep -Eiq 'alert no application protocol' <<<"$output"
}

# Normal master/worker handshakes prove core routing and opt-out isolation.
# Reload the first control into the repaired ordering to rebuild registration.
ip_conflict_handshake() {
	local label="$1" want="$2" body="$3" next="${4-}" pid step version reply leaf parsed rc
	local ready previous_worker='' ok=1 sni=10.2.0.192.in-addr.arpa
	local keyauth=conflict-token.0123456789abcdef0123456789abcdef0123456789ab digest
	digest=$(printf '%s' "$keyauth" | openssl dgst -sha256 -r | cut -d' ' -f1)
	for step in start reload; do
		[ "$step" = start ] || [ -n "$next" ] || break
		if [ "$step" = reload ]; then body=$next; want=tls-alpn-01; fi
		write_config "autocert_ca_trusted_certificate $PREFIX/own.pem;
		autocert_test_alpn $sni $keyauth; $body"
		sed -i '1i user root;\nworker_processes 1;' "$PREFIX/nginx.conf"
		if [ "$step" = reload ]; then
			previous_worker=$(sed -nE 's/.*start worker process ([0-9]+)$/\1/p' "$PREFIX/logs/error.log")
			if [[ ! $previous_worker =~ ^[0-9]+$ ]]; then
				cp "$PREFIX/logs/error.log" "$PREFIX/out"
				fail "$label $step: expected one previous worker"
				ok=0; break
			fi
		fi
		: >"$PREFIX/logs/error.log"
		if [ "$step" = start ]; then
			"$SERVER_BIN" -p "$PREFIX" -e "$PREFIX/out" -c "$PREFIX/nginx.conf" \
				>/dev/null 2>&1 &
			pid=$!
			PIDS+=("$pid")
		else
			kill -HUP "$pid"
		fi
		ready=0
		# The old worker can still accept connections after its replacement starts.
		for _ in $(seq 1 300); do
			if grep -qF 'start worker process ' "$PREFIX/logs/error.log" &&
				{ [ "$want" = http-01 ] ||
				grep -qF "seeded test tls-alpn-01 cert for \"$sni\"" "$PREFIX/logs/error.log"; } &&
				{ [ -z "$previous_worker" ] ||
				grep -qE "worker process $previous_worker exited with code 0$" "$PREFIX/logs/error.log"; }; then
				ready=1; break
			fi
			sleep 0.05
		done
		if [ "$ready" -ne 1 ]; then
			cp "$PREFIX/logs/error.log" "$PREFIX/out"
			fail "$label $step: worker/challenge not ready"
			ok=0; break
		fi
		for version in 1_2 1_3; do
			rc=0
			reply=$(timeout 10 openssl s_client -connect 127.0.0.1:443 \
				-servername "$sni" "-tls$version" -alpn acme-tls/1 \
				</dev/null 2>&1) || rc=$?
			if ! alpn_handshake_ok "$rc" "$want" "$reply"; then
				cp "$PREFIX/logs/error.log" "$PREFIX/out"
				fail "$label $step: ALPN handshake failed over TLS $version (exit $rc)"
				ok=0; continue
			fi
			leaf=$(openssl x509 <<<"$reply" 2>/dev/null) || leaf=
			if [ "$rc" -eq 0 ] && [ -z "$leaf" ]; then
				cp "$PREFIX/logs/error.log" "$PREFIX/out"
				fail "$label $step: successful ALPN handshake had no certificate over TLS $version"
				ok=0; continue
			fi
			parsed=
			if [ -n "$leaf" ] && ! parsed=$(openssl asn1parse <<<"$leaf" 2>/dev/null); then
				cp "$PREFIX/logs/error.log" "$PREFIX/out"
				fail "$label $step: could not inspect the certificate over TLS $version"
				ok=0; continue
			fi
			if [ "$want" = tls-alpn-01 ]; then
				if ! grep -qx 'ALPN protocol: acme-tls/1' <<<"$reply" ||
					! openssl x509 -noout -ext subjectAltName <<<"$leaf" 2>/dev/null |
						sed 's/^[[:space:]]*//' | grep -qFx -- "DNS:$sni" ||
					! has_acme_identifier "$digest" <<<"$parsed"; then
					cp "$PREFIX/logs/error.log" "$PREFIX/out"
					fail "$label $step: no challenge certificate over TLS $version"
					ok=0
				fi
			else
				if grep -qx 'ALPN protocol: acme-tls/1' <<<"$reply"; then
					fail "$label $step: disabled server negotiated the challenge ALPN"
					ok=0
				elif has_acme_identifier <<<"$parsed"; then
					fail "$label $step: disabled server served a challenge certificate"
					ok=0
				fi
				# With no common ALPN the handshake may fail before the cert.
				# An ordinary handshake must still serve this vhost's own cert.
				rc=0
				reply=$(timeout 10 openssl s_client -connect 127.0.0.1:443 \
					-servername "$sni" "-tls$version" </dev/null 2>&1) || rc=$?
				if [ "$rc" -ne 0 ]; then
					cp "$PREFIX/logs/error.log" "$PREFIX/out"
					fail "$label $step: ordinary handshake failed over TLS $version (exit $rc)"
					ok=0; continue
				fi
				leaf=$(openssl x509 <<<"$reply" 2>/dev/null) || leaf=
				if ! openssl x509 -noout -subject -nameopt compat <<<"$leaf" 2>/dev/null |
					grep -qF 'CN=b.example.com'; then
					cp "$PREFIX/logs/error.log" "$PREFIX/out"
					fail "$label $step: disabled server did not keep its own certificate"
					ok=0
				fi
			fi
		done
	done
	kill "$pid"
	wait "$pid" || true
	PIDS=()
	[ "$ok" -eq 0 ] || echo "PASS $label: TLS 1.2/1.3 routing and certificate isolation"
}
ip_conflict_handshake "IP ignored dot suffix, default" tls-alpn-01 "$conflict_base"
ip_conflict_handshake "IP ignored dot suffix, broad" tls-alpn-01 "$conflict_broad"
ip_conflict_handshake "IP ignored dot suffix, regex" tls-alpn-01 "$conflict_regex"
ip_conflict_handshake "IP dot suffix registered first" http-01 \
	"$def_on $conflict_dot $conflict_exact"
ip_conflict_handshake "IP dot suffix without conflict then reload" http-01 \
	"$def_on $conflict_dot" "$conflict_base"
bare_exact=$(ipsrv on 10.2.0.192.in-addr.arpa "443 ssl")
bare_dot=$(ipsrv off .10.2.0.192.in-addr.arpa "443 ssl")
ip_conflict_handshake "IP exact reverse name registered first" tls-alpn-01 \
	"$def_off $bare_exact $bare_dot"
ip_conflict_handshake "IP dot reverse name registered first" http-01 \
	"$def_on $bare_dot $bare_exact"
ip_conflict_handshake "IP leading wildcard beats trailing wildcard" tls-alpn-01 \
	"$def_off $(ipsrv off '10.2.*' "443 ssl") $(ipsrv on '*.in-addr.arpa' "443 ssl")"
# End IP registration conflict regressions.

challenge "unset, IP, leading wildcard beats trailing and regex" tls-alpn-01 none \
	"$def_off $(ipsrv off '~. 10.2.*' "443 ssl")
	$(ipsrv on '*.in-addr.arpa' "443 ssl")"
challenge "unset, IP, trailing wildcard beats a regex" tls-alpn-01 none \
	"$def_off $(ipsrv off '~.' "443 ssl") $(ipsrv on '10.*' "443 ssl")"
challenge "unset, IP, longer trailing wildcard wins" tls-alpn-01 none \
	"$def_off $(ipsrv off '10.*' "443 ssl") $(ipsrv on '10.2.*' "443 ssl")"
challenge "unset, IP, longer trailing wildcard listed first wins" tls-alpn-01 none \
	"$def_off $(ipsrv on '10.2.*' "443 ssl") $(ipsrv off '10.*' "443 ssl")"
challenge "unset, IP, the first matching regex wins" http-01 ip=$v4+no80 \
	"$def_on $(ipsrv off '~arpa$' "443 ssl") $(ipsrv on '~.' "443 ssl")"
challenge "explicit tls-alpn-01, IP, 443 default off" tls-alpn-01 none \
	"autocert_challenge tls-alpn-01; $owner $(ipsrv off $other "443 ssl default_server")"
if [ -e /proc/net/if_inet6 ]; then
	challenge "unset, IPv6 address, [::] default on, IPv4 default off" tls-alpn-01 none \
		"$(ipsrv off $other "443 ssl") $(ipsrv on $v6 "[::]:443 ssl")"
	challenge "unset, IPv6 address, [::] default off, IPv4 default on" http-01 ip=$v6+no80 \
		"$(ipsrv on $v6 "443 ssl") $(ipsrv off $other "[::]:443 ssl")"
	challenge "unset, exact IPv6 address on, [::] off" tls-alpn-01 none \
		"$(ipsrv off $other "[::]:443 ssl") $(ipsrv on $v6 "[$v6]:443 ssl")"
	challenge "unset, exact IPv6 address off, [::] on" http-01 ip=$v6+no80 \
		"$(ipsrv on $v6 "[::]:443 ssl") $(ipsrv off $other "[$v6]:443 ssl")"
	# The other IPv6 server is off, so only a dual-stack [::] can answer IPv4.
	six=$(ipsrv off $other "[2001:db8::11]:443 ssl")
	challenge "unset, IPv4 address on a dual-stack [::]" tls-alpn-01 none \
		"$(ipsrv on $v4 "[::]:443 ssl ipv6only=off") $six"
	challenge "unset, IPv4 address, [::] is IPv6 only" http-01 ip=$v4+no80 \
		"$(ipsrv on $v4 "[::]:443 ssl") $six"
else
	echo "SKIP IPv6 listeners: no IPv6 on this host"
fi

# Explicit values win and never get the fallback notice.
challenge "explicit http-01 with port 80" http-01 none \
	"autocert_challenge http-01; server { listen 80; listen 443 ssl; $on }"
challenge "explicit http-01, port 80 only" http-01 none \
	"autocert_challenge http-01; server { listen 80; $on }"
challenge "explicit http-01 with port 80 redirect server" http-01 only80 \
	"autocert_challenge http-01; $redirect $on443"
challenge "explicit http-01 without port 80" http-01 no80 \
	"autocert_challenge http-01; $on443"
challenge "explicit http-01, TLS on port 80" http-01 no80 \
	"autocert_challenge http-01; server { listen 80 ssl; $on }"
challenge "explicit tls-alpn-01" tls-alpn-01 none \
	"autocert_challenge tls-alpn-01; $on443"
challenge "explicit tls-alpn-01 without 443" tls-alpn-01 none \
	"autocert_challenge tls-alpn-01; server { listen 8443 ssl; $on }"

challenge "unset, autocert not enabled" http-01 none \
	"server { listen 8443 ssl; $off ssl_reject_handshake on; }"

# The magnolia preset offers no tls-alpn-01. The CA line is the final value of
# each server, set at http or server level. Config tests only, no CA traffic.
mag="server { listen 443 ssl; $on autocert_ca magnolia; }"
le="server { listen 443 ssl; $on autocert_ca letsencrypt; }"
NO_CA=1 challenge "magnolia at http, 443 only" http-01 magnolia+no80 \
	"autocert_ca magnolia; $on443"
challenge "magnolia at server, 443 only" http-01 magnolia+no80 "$mag"
challenge "one server of two on magnolia" http-01 magnolia+no80 \
	"$mag server { listen 443 ssl; server_name c.example.com; autocert on; }"
challenge "magnolia, port 80 and 443" http-01 magnolia \
	"server { listen 80; listen 443 ssl; $on autocert_ca magnolia; }"
challenge "magnolia with explicit tls-alpn-01" tls-alpn-01 none \
	"autocert_challenge tls-alpn-01; $mag"
challenge "magnolia on a server with autocert off" tls-alpn-01 none \
	"$on443 server { listen 443 ssl; $off autocert_ca magnolia; ssl_reject_handshake on; }"
NO_CA=1 challenge "server letsencrypt over http magnolia" tls-alpn-01 none \
	"autocert_ca magnolia; $le"
NO_CA=1 challenge "letsencrypt, 443 only" tls-alpn-01 none \
	"autocert_ca letsencrypt; $on443"
NO_CA=1 challenge "magnolia, IP with a qualifying 443 default" http-01 magnolia+no80 \
	"autocert_ca magnolia; $owner $(ipsrv on $other "443 ssl default_server")"

# A wildcard needs dns-01; an unset challenge must keep saying only that.
NO_CA=1 write_config "autocert_ca magnolia;
server { listen 443 ssl; $on autocert_wildcard *.example.com; }"
if config_test ||
	[ "$(count 'autocert_wildcard requires "autocert_challenge dns-01"')" -ne 1 ] ||
	[ "$(count 'http-01')" -ne 0 ]; then
	fail "magnolia wildcard with an unset challenge"
else
	echo "PASS magnolia wildcard with an unset challenge is still rejected"
fi
for port in 443 8443; do
	write_config "server { listen $port ssl; $on autocert_wildcard *.example.com; }"
	if config_test ||
		[ "$(count 'autocert_wildcard requires "autocert_challenge dns-01"')" -ne 1 ] ||
		[ "$(count 'http-01')" -ne 0 ]; then
		fail "wildcard with an unset challenge, port $port"
	else
		echo "PASS wildcard with an unset challenge is still rejected, port $port"
	fi
done

echo "== name on port 80 only, validated on another server's 443 listener =="
# autocert_test_alpn puts the challenge of a pending order in place. The CA opens
# a TLS connection to port 443 with that name and ALPN acme-tls/1.
PLAIN=plain.example.com
KEYAUTH=test-token.0123456789abcdef0123456789abcdef0123456789ab
DIGEST=$(printf '%s' "$KEYAUTH" | openssl dgst -sha256 -r | cut -d' ' -f1)
SEEDED="seeded test tls-alpn-01 cert for \"$PLAIN\""

# plain_name <label> <http-level lines>: start and check TLS 1.2 and 1.3.
plain_name() {
	local label="$1" version reply leaf pid ok=1

	# The CA is a closed loopback port; the trust file is unrelated to any CA.
	write_config "autocert_ca_trusted_certificate $PREFIX/own.pem;
	autocert_challenge tls-alpn-01;
	autocert_test_alpn $PLAIN $KEYAUTH; $2"
	# The default worker user cannot read the root-owned prefix.
	sed -i '1i user root;' "$PREFIX/nginx.conf"
	: >"$PREFIX/logs/error.log"
	"$SERVER_BIN" -p "$PREFIX" -e "$PREFIX/out" -c "$PREFIX/nginx.conf" \
		>/dev/null 2>&1 &
	pid=$!
	PIDS+=("$pid")
	for _ in $(seq 1 100); do
		grep -qF "$SEEDED" "$PREFIX/logs/error.log" && break
		sleep 0.1
	done
	for version in 1_2 1_3; do
		reply=$(timeout 10 openssl s_client -connect 127.0.0.1:443 \
			-servername "$PLAIN" "-tls$version" -alpn acme-tls/1 \
			</dev/null 2>&1) || true
		leaf=$(openssl x509 <<<"$reply" 2>/dev/null) || leaf=
		if ! grep -qx 'ALPN protocol: acme-tls/1' <<<"$reply" ||
			! openssl x509 -noout -ext subjectAltName <<<"$leaf" 2>/dev/null |
				grep -qx " *DNS:$PLAIN" ||
			! openssl asn1parse <<<"$leaf" 2>/dev/null |
				grep -qi "HEX DUMP\]:0420$DIGEST\$"; then
			cp "$PREFIX/logs/error.log" "$PREFIX/out"
			fail "$label: no challenge certificate for $PLAIN over TLS $version"
			ok=0
		fi
	done
	kill "$pid"
	wait "$pid" || true
	PIDS=()
	[ "$ok" -eq 0 ] || echo "PASS $label: challenge certificate served"
}

plain="server { listen 80; server_name $PLAIN; autocert on; }"
plain_name "enabled server alone on 443" "$on443 $plain"
plain_name "443 also has a server without autocert, not the default" \
	"$on443 server { listen 443 ssl; $off $own } $plain"

echo "== default store directory =="
WORKER=nobody
WORKER_UID=$(id -u "$WORKER")
WORKER_GID=$(id -g "$WORKER")
CREATED='autocert: created store directory '
NOT_CREATED='autocert: cannot create store directory '
NOT_GIVEN='to the worker user, removing it'
NOT_REMOVED='autocert: cannot remove store directory '
NO_STORE='autocert: cannot open/create store dir '
REFUSED='(refusing to adopt it)'
RUN=()

# The worker and the non-root master need to reach these files.
chmod 0755 "$PREFIX"
mkdir "$PREFIX/bin"
cp "$SERVER_BIN" "$PREFIX/bin/server"
cp "$HTTP_SO" "$PREFIX/bin/"
chmod -R a+rX "$PREFIX/bin"

# store_config <main lines> <http lines> [on|off]
store_config() {
	cat >"$D/nginx.conf" <<CONF
load_module $PREFIX/bin/ngx_http_autocert_module.so;
daemon off;
user $WORKER $(id -gn "$WORKER");
pid $D/logs/nginx.pid;
error_log $D/logs/error.log notice;
$1
events {}
http {
    access_log off;
    autocert_ca $CA;
    client_body_temp_path $D/logs/t1;
    proxy_temp_path $D/logs/t2;
    fastcgi_temp_path $D/logs/t3;
    uwsgi_temp_path $D/logs/t4;
    scgi_temp_path $D/logs/t5;
    $2
    server { listen 127.0.0.1:8443 ssl; server_name a.example.com;
        autocert ${3:-on}; $([ "${3:-on}" = on ] || echo "ssl_reject_handshake on;") }
}
CONF
}

# store_dir <name>: a fresh config directory in D, root-owned, mode 0755
store_dir() {
	D="$PREFIX/$1"
	mkdir -m 0755 "$D" "$D/logs"
	: >"$D/logs/error.log"
}

# wait_log <count> <message>
wait_log() {
	for _ in $(seq 100); do
		[ "$(grep -cF -- "$2" "$D/logs/error.log")" -lt "$1" ] || return 0
		sleep 0.05
	done
	return 1
}

wait_lock() {
	for _ in $(seq 100); do
		[ ! -e "$D/autocert/.driver.lock" ] || return 0
		sleep 0.05
	done
	return 1
}

store_start() {
	"${RUN[@]}" "$PREFIX/bin/server" -p "$D" -e "$D/logs/error.log" \
		-c "$D/nginx.conf" >"$D/logs/start.out" 2>&1 &
	PIDS+=("$!")
}

store_stop() {
	kill "${PIDS[-1]}" 2>/dev/null || true
	wait "${PIDS[-1]}" || true
	unset 'PIDS[-1]'
}

# "<type> <mode> <uid>" of the entry itself, or "absent"
entry() {
	stat -c '%F %a %u' "$1" 2>/dev/null || echo absent
}

# store_check <label> <entry> <created notices> [creation warnings]
store_check() {
	local got created warned
	got=$(entry "$D/autocert")
	created=$(grep -cF -- "$CREATED" "$D/logs/error.log" || true)
	warned=$(grep -cF -e "$NOT_CREATED" -e "$NOT_GIVEN" "$D/logs/error.log" || true)
	if [ "$got" != "$2" ] || [ "$created" -ne "$3" ] ||
		[ "$warned" -ne "${4:-0}" ]; then
		cat "$D/logs/start.out" "$D/logs/error.log" >"$PREFIX/out" 2>/dev/null || true
		fail "$1: store is \"$got\", $created created, $warned warned; want \"$2\", $3, ${4:-0}"
		return
	fi
	echo "PASS $1: $got"
}

# store_run <label> <wait command> <entry> <created notices> [creation warnings]
store_run() {
	local label="$1" ready="$2"
	shift 2
	store_start
	$ready || {
		cp "$D/logs/error.log" "$PREFIX/out"
		fail "$label: no result from the worker"
	}
	store_check "$label" "$@"
	store_stop
}

# shellcheck disable=SC2317,SC2329 # called through $ready
no_store() { wait_log 1 "$NO_STORE"; }
# shellcheck disable=SC2317,SC2329 # called through $ready
refused() { wait_log 1 "$REFUSED"; }
OWNED="directory 700 $WORKER_UID"

store_dir store-new
store_config "" ""
"$PREFIX/bin/server" -t -p "$D" -e "$D/logs/error.log" -c "$D/nginx.conf" \
	>"$D/logs/start.out" 2>&1 || {
	cp "$D/logs/start.out" "$PREFIX/out"
	fail "nginx -t rejected the default store config"
}
store_check "nginx -t creates nothing" absent 0
store_start
wait_lock || fail "the worker did not adopt the default store"
store_check "created for the worker user" "$OWNED" 1
inode=$(stat -c %i "$D/autocert")
kill -HUP "${PIDS[-1]}"
wait_log 2 'start worker process ' || fail "no reload"
store_check "kept on reload" "$OWNED" 1
[ "$(stat -c %i "$D/autocert")" = "$inode" ] || fail "reload replaced the store"
store_stop

store_dir store-reload
store_config "" "" off
store_start
wait_log 1 'start worker process ' || fail "no start"
store_check "autocert not enabled" absent 0
store_config "" ""
kill -HUP "${PIDS[-1]}"
wait_lock || fail "the worker did not adopt the store created on reload"
store_check "created on reload" "$OWNED" 1
store_stop

# A running master stays one when the new config says "master_process off".
store_dir store-reload-master-off
store_config "" "" off
store_start
wait_log 1 'start worker process ' || fail "no start"
store_check "autocert not enabled under a master" absent 0
store_config "master_process off;" ""
kill -HUP "${PIDS[-1]}"
wait_lock || fail "no store after a reload that sets master_process off"
store_check "created by a running master with master_process off" "$OWNED" 1
store_stop

store_dir store-foreign
store_config "" ""
mkdir -m 0755 "$D/autocert"
chown 12345 "$D/autocert"
store_run "directory of another user is untouched" refused \
	"directory 755 12345" 0

store_dir store-symlink
store_config "" ""
mkdir -m 0755 "$D/target"
ln -s target "$D/autocert"
store_run "symlink is untouched" no_store "$(entry "$D/autocert")" 0
[ "$(entry "$D/target")" = "directory 755 0" ] ||
	fail "symlink target changed to $(entry "$D/target")"

store_dir store-dangling
store_config "" ""
ln -s target "$D/autocert"
store_run "dangling symlink is untouched" no_store "$(entry "$D/autocert")" 0
[ "$(entry "$D/target")" = absent ] || fail "symlink target was created"

store_dir store-explicit
store_config "" "autocert_store_path $D/autocert;"
store_run "explicit path is left to the worker" no_store absent 0

store_dir store-explicit-relative
store_config "" "autocert_store_path autocert;"
store_run "explicit relative path is left to the worker" no_store absent 0

store_dir store-single
store_config "master_process off;" ""
store_run "master_process off keeps a root-owned store" wait_lock \
	"directory 700 0" 0

store_dir store-nonroot
store_config "" ""
chown -R "$WORKER_UID" "$D/logs"
RUN=(setpriv "--reuid=$WORKER_UID" "--regid=$WORKER_GID" --clear-groups)
store_run "master without root" no_store absent 0
RUN=()

store_dir store-group-writable
store_config "" ""
chmod 0775 "$D"
store_run "group-writable parent is left to the worker" no_store absent 0

store_dir store-world-writable
store_config "" ""
chmod 0777 "$D"
store_run "world-writable parent is left to the worker" wait_lock "$OWNED" 0

store_dir store-foreign-parent
store_config "" ""
chown 12345 "$D"
store_run "parent of another user is left to the worker" no_store absent 0

# The chown fails: the server still starts and no root-owned store stays behind.
store_dir store-no-chown
store_config "" ""
mkdir -m 0700 "$D"/logs/t{1..5} # or nginx itself fails to chown them
chown -R "$WORKER_UID" "$D/logs"
RUN=(setpriv --bounding-set=-chown)
store_run "failed chown is undone" no_store absent 0 1
RUN=()

# The removal fails as well: the directory stays and a warning says so.
cat >"$PREFIX/keep.c" <<'C'
#include <errno.h>

int
unlinkat(int dfd, const char *name, int flags)
{
    (void) dfd;
    (void) name;
    (void) flags;
    errno = EPERM;
    return -1;
}
C
"${CC:-cc}" -shared -fPIC -Wall -Werror -o "$PREFIX/bin/keep.so" "$PREFIX/keep.c"

store_dir store-no-unlink
store_config "" ""
mkdir -m 0700 "$D"/logs/t{1..5}
chown -R "$WORKER_UID" "$D/logs"
RUN=(setpriv --bounding-set=-chown env "LD_PRELOAD=$PREFIX/bin/keep.so"
	"ASAN_OPTIONS=${ASAN_OPTIONS:-}:verify_asan_link_order=0")
store_run "failed removal is reported" no_store "directory 700 0" 0 1
[ "$(grep -cF -- "$NOT_REMOVED" "$D/logs/error.log")" -eq 1 ] || {
	cp "$D/logs/error.log" "$PREFIX/out"
	fail "no warning about the store directory that could not be removed"
}
RUN=()

echo "== default resolver =="
RESOLV="$PREFIX/resolv.conf"
USING='autocert: no resolver is configured, using '
SKIPPING='autocert: skipping unusable nameserver '
NO_OPEN='cannot be opened; set "autocert_resolver"'
NO_SERVER='has no usable nameserver; set "autocert_resolver"'
NO_RESOLVER='autocert: no resolver is configured; set "autocert_resolver"'

# Angie 1.12+ defaults http{} to "resolver conf": the module never reads the
# file there.
core_resolv=0
version=$("$SERVER_BIN" -v 2>&1)
if [[ $version =~ Angie/([0-9]+)\.([0-9]+) ]] &&
	((BASH_REMATCH[1] > 1 || BASH_REMATCH[2] >= 12)); then
	core_resolv=1
fi
server="server { listen 8443 ssl; $on }"

# resolver <label> <servers used> <skipped> <warnings> <http-level lines>
# The config must load whatever resolv.conf holds.
resolver() {
	local label="$1" used="$2" skipped="$3" warnings="$4" lines=0
	write_config "autocert_test_resolv_conf $RESOLV; $5"
	config_test || {
		fail "$label: config rejected"
		return
	}
	[ "$used" -eq 0 ] || lines=1
	if [ "$(count "$USING")" -ne "$lines" ] ||
		[ "$(count "$USING$used nameserver(s) from \"$RESOLV\"")" -ne "$lines" ] ||
		[ "$(count "$SKIPPING")" -ne "$skipped" ] ||
		[ "$(($(count "$NO_OPEN") + $(count "$NO_SERVER") +
			$(count "$NO_RESOLVER")))" -ne "$warnings" ]; then
		fail "$label: want $used used, $skipped skipped, $warnings warning(s)"
		return
	fi
	echo "PASS $label: $used used, $skipped skipped, $warnings warning(s)"
}

CA=https://ca.autocert.test:9/directory
if [ "$core_resolv" -eq 1 ]; then
	# a usable file: reading it would log the "using" notice
	printf 'nameserver 192.0.2.1\n' >"$RESOLV"
	resolver "no directive: the core resolver is used" 0 0 0 "$server"
	resolver "resolver off is kept" 0 0 1 "resolver off; $server"
	resolver "resolver off with autocert_resolver" 0 0 0 \
		"resolver off; autocert_resolver 127.0.0.1; $server"
	resolver "http-level resolver set" 0 0 0 "resolver 127.0.0.1; $server"
	resolver "autocert not enabled" 0 0 0 \
		"resolver off; server { listen 8080; $off }"
	CA=https://127.0.0.1:9/directory
	resolver "IPv4 CA" 0 0 0 "resolver off; $server"
	CA='https://[::1]:9/directory'
	resolver "IPv6 CA" 0 0 0 "resolver off; $server"
	resolver "one CA of two by name" 0 0 1 "resolver off; $server server { listen 8443 ssl;
		server_name d.example.com; autocert on; autocert_ca https://ca.autocert.test/dir; }"
else
	printf 'nameserver 127.0.0.1\nnameserver ::1\n' >"$RESOLV"
	resolver "IPv4 and IPv6 servers" 2 0 0 "$server"
	printf 'nameserver 192.0.2.%s\n' 1 2 3 4 >"$RESOLV"
	resolver "at most three servers" 3 0 0 "$server"
	printf 'nameserver %s\n' fe80::1%eth0 fe80::1 bogus 192.0.2.1 >"$RESOLV"
	resolver "unusable servers are skipped" 1 3 0 "$server"
	printf 'nameserver fe80::1%%eth0\n' >"$RESOLV"
	resolver "only unusable servers" 0 1 1 "$server"
	printf 'search example.com\n' >"$RESOLV"
	resolver "no nameserver line" 0 0 1 "$server"
	: >"$RESOLV"
	resolver "empty file" 0 0 1 "$server"
	# 64 KB is read; the address cut off at that point must not be used.
	{
	printf 'nameserver 192.0.2.1\n'
	head -c $((65536 - 21 - 22)) /dev/zero | tr '\0' '#'
	printf '\nnameserver 192.0.2.123\n'
	} >"$RESOLV"
	resolver "line cut off at the read limit" 1 0 0 "$server"
	rm "$RESOLV"
	mkdir "$RESOLV"
	resolver "directory" 0 0 1 "$server"
	rmdir "$RESOLV"
	mkfifo "$RESOLV"
	resolver "FIFO does not block" 0 0 1 "$server"
	rm "$RESOLV"
	resolver "missing file" 0 0 1 "$server"
	# With the file missing, any attempt to use it would warn.
	resolver "autocert_resolver set" 0 0 0 "autocert_resolver 127.0.0.1; $server"
	resolver "http-level resolver set" 0 0 0 "resolver 127.0.0.1; $server"
	resolver "resolver only in the server" 0 0 1 \
	"server { listen 8443 ssl; $on resolver 127.0.0.1; }"
	resolver "autocert not enabled" 0 0 0 "server { listen 8080; $off }"
	CA=https://127.0.0.1:9/directory
	resolver "IPv4 CA" 0 0 0 "$server"
	CA='https://[::1]:9/directory'
	resolver "IPv6 CA" 0 0 0 "$server"
	resolver "one CA of two by name" 0 0 1 "$server server { listen 8443 ssl;
	server_name d.example.com; autocert on; autocert_ca https://ca.autocert.test/dir; }"
fi

# The server named in resolv.conf must really receive the query, and the CA
# connection must go to the address it returns. 127.0.0.77 avoids a local stub.
cat >"$PREFIX/dns.py" <<'PY'
import socket
import sys

dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns.bind(("127.0.0.77", 53))
ca = socket.create_server(("127.0.0.78", 0))
print("ready", ca.getsockname()[1], flush=True)
dns.settimeout(30)
ca.settimeout(30)
connected = False
while not connected:
    query, peer = dns.recvfrom(512)
    end = query.index(b"\0", 12) + 1
    qtype = query[end : end + 2]
    name = query[13 : end - 1].replace(b"\x08", b".").replace(b"\x04", b".")
    print("query", name.decode("latin-1"), flush=True)
    answer = b""
    if qtype == b"\0\x01":
        answer = b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x7f\0\0\x4e"
    count = bytes((0, 1 if answer else 0))
    dns.sendto(
        query[:2] + b"\x81\x80\0\x01" + count + b"\0\0\0\0"
        + query[12 : end + 4] + answer,
        peer,
    )
    ca.settimeout(2)
    try:
        ca.accept()[0].close()
        connected = True
    except TimeoutError:
        pass
print("connected", flush=True)
sys.exit(0)
PY
python3 "$PREFIX/dns.py" >"$PREFIX/dns.out" 2>&1 &
PIDS+=("$!")
for _ in $(seq 100); do
	! grep -q '^ready' "$PREFIX/dns.out" || break
	sleep 0.05
done
port=$(awk '/^ready/ { print $2 }' "$PREFIX/dns.out")
CA="https://ca.autocert.test:${port:-9}/directory"
printf 'nameserver 127.0.0.77\n' >"$RESOLV"
if [ "$core_resolv" -eq 1 ]; then
	write_config "resolver conf=$RESOLV; $server"
else
	write_config "autocert_test_resolv_conf $RESOLV; $server"
fi
# The default worker user cannot read the root-owned prefix.
sed -i '1i user root;' "$PREFIX/nginx.conf"
"$SERVER_BIN" -p "$PREFIX" -c "$PREFIX/nginx.conf" >"$PREFIX/start.out" 2>&1 &
PIDS+=("$!")
for _ in $(seq 300); do
	! grep -q '^connected' "$PREFIX/dns.out" || break
	sleep 0.1
done
if grep -qx 'query ca.autocert.test' "$PREFIX/dns.out" &&
	grep -qx connected "$PREFIX/dns.out"; then
	echo "PASS the CA is resolved through resolv.conf and connected to"
else
	cat "$PREFIX/dns.out" "$PREFIX/start.out" "$PREFIX/logs/error.log" \
		>"$PREFIX/out" 2>/dev/null || true
	fail "the CA was not reached through resolv.conf"
fi

[ "$FAILED" -eq 0 ] || exit 1
echo "PASS zero-config"
