#!/bin/bash
set -euo pipefail

# Unit test runner for nginx-autocert-module.
# Extracts and compiles all unit tests against a pre-built nginx tree.
#
# Required environment: NGX_BUILD_DIR must point to a built nginx tree
# (with objs/src/core/*.o and other object files intact).
#
# Optional: WORKSPACE overrides the repo root (defaults to this script's parent dir).
# --acme-ssl-cleanup runs only the ACME SSL cleanup checks, without a built nginx.
#
# ML-DSA-65 JWS check: when test_crypto links an OpenSSL >= 3.5 libcrypto it
# writes an ML-DSA-65 JWS, which the `openssl` CLI on PATH then verifies. That
# needs an OpenSSL 3.5+ CLI matching the ML-DSA-capable libcrypto; an older CLI
# fails the run early with an explicit message (never a skip).

# Derive workspace from script location if not set
if [ -z "${WORKSPACE:-}" ]; then
	WORKSPACE="$(cd "$(dirname "$0")/../../.." && pwd)"
fi

# Compiler + optional sanitizer instrumentation. Default (CC unset, SANITIZE
# unset) uses the historical `gcc` default: CC resolves once to that executable
# and the sanitizer flags are an empty string.
#
# SANITIZE=1 (or any non-empty value) turns on ASan+UBSan for the WHOLE suite
# (same flags ci/tests/unit/run-asan.sh already uses for its one test), so the
# same 12-binary suite this script runs by default can also run instrumented,
# rather than maintaining a second parallel script per binary.
# The flags are on every link command too, so the compiler picks its own
# runtime; naming gcc's -lasan breaks a clang build.
CC="${CC:-gcc}"
if ! SELECTED_CC="$(command -v -- "$CC")"; then
	echo "✗ selected compiler is not executable: $CC" >&2
	exit 2
fi
CC="$SELECTED_CC"
SANITIZE_CFLAGS=""
if [ -n "${SANITIZE:-}" ]; then
	SANITIZE_CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all"
fi
# EXTRA_CFLAGS: free-form additional compiler flags (e.g. -O1 -g3), applied to
# every compile/link invocation alongside SANITIZE_CFLAGS. Empty by default.
EXTRA_CFLAGS="${EXTRA_CFLAGS:-}"

# UNIT_QUICK=1 leaves out the tests that take most of the time under a sanitizer.
# CI uses it for the ASan run of a pull request, which also runs the complete suite
# without a sanitizer; CI Deep runs everything with one.
slow() {
	if [ "${UNIT_QUICK:-0}" = 1 ]; then
		echo "- left out by UNIT_QUICK: ${*: -1}"
		return 0
	fi
	"$@"
}

# This standalone unit uses real OpenSSL objects and models nginx event and
# connection operations. Slice the shipped functions to avoid a copied body or
# pulling in the rest of the ACME client. The private include and binary are
# removed on success or failure.
run_acme_ssl_cleanup() (
	local build src fn start
	build="$(mktemp -d)"
	trap 'rm -rf -- "$build"' EXIT
	# shellcheck source=ci/tests/unit/lib/slice.sh
	source "$WORKSPACE/ci/tests/unit/lib/slice.sh"
	src="$WORKSPACE/src/ngx_autocert_acme.c"
	for fn in ngx_autocert_acme_track ngx_autocert_acme_untrack \
		ngx_autocert_acme_total_handler ngx_autocert_acme_ssl_msg \
		ngx_autocert_acme_cancel_inflight \
		ngx_autocert_acme_connect_next ngx_autocert_acme_connect \
		ngx_autocert_acme_connect_handler ngx_autocert_acme_connect_failed \
		ngx_autocert_acme_ssl_init ngx_autocert_acme_finalize \
		ngx_autocert_acme_request ngx_autocert_acme_resolve_handler; do
		if ! start="$(slice_find_start "$src" "$fn")" ||
			! slice_function "$src" "$start" "$fn"; then
			echo "Could not slice $fn from $src" >&2
			exit 1
		fi
		printf '\n'
	done >"$build/extracted_functions.inc"

	# shellcheck disable=SC2086
	"$CC" -std=c11 -O2 -pedantic -Wall -Wextra -Werror $SANITIZE_CFLAGS $EXTRA_CFLAGS \
		-I"$build" -o "$build/test_acme_ssl_cleanup" \
		"$WORKSPACE/ci/tests/unit/test_acme_ssl_cleanup.c" -lssl -lcrypto
	"$build/test_acme_ssl_cleanup"
)

# Both paths are embedded in compiler arguments. Resolve them before the
# full suite changes its working directory. Report the input path on error.
if ! _abs="$(cd "$WORKSPACE" 2>/dev/null && pwd)"; then
	echo "✗ WORKSPACE is not a readable directory: ${WORKSPACE}" >&2
	exit 2
fi
WORKSPACE="$_abs"

if [ "${1:-}" = --acme-ssl-cleanup ]; then
	if [ "$#" -ne 1 ]; then
		echo "Usage: $0 --acme-ssl-cleanup" >&2
		exit 2
	fi
	run_acme_ssl_cleanup
	exit
fi

if [ -z "${NGX_BUILD_DIR:-}" ]; then
	echo "Usage: NGX_BUILD_DIR=<built nginx tree> $0"
	echo "  where <built nginx tree> is a path to a configured+built nginx source,"
	echo "  with object files at objs/src/core/*.o"
	exit 2
fi

if ! _abs="$(cd "$NGX_BUILD_DIR" 2>/dev/null && pwd)"; then
	echo "✗ NGX_BUILD_DIR is not a readable directory: ${NGX_BUILD_DIR}" >&2
	exit 2
fi
NGX_BUILD_DIR="$_abs"
unset _abs

run_acme_ssl_cleanup

# ABI guard runs before any SSL srv_conf access, using the real core types.
env WORKSPACE="$WORKSPACE" NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" \
	bash "$WORKSPACE/ci/tests/unit/test_ssl_abi.sh"
env WORKSPACE="$WORKSPACE" NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" \
	bash "$WORKSPACE/ci/tests/unit/test_ssl_seed.sh"
env NGX_BUILD_DIR="$NGX_BUILD_DIR" \
	python3 "$WORKSPACE/ci/tests/unit/test_ssl_order.py"
python3 "$WORKSPACE/ci/tests/unit/test_backoff_oracle.py"

# Build directory for binaries (use scratch under repo root)
BUILD_DIR="${WORKSPACE}/.build/unit"
mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

NGX="$NGX_BUILD_DIR"
CORE_INC="-I$NGX/src/core -I$NGX/src/event -I$NGX/src/os/unix -I$NGX/objs"
BASE_OBJS="$NGX/objs/src/core/ngx_palloc.o $NGX/objs/src/core/ngx_string.o \
      $NGX/objs/src/os/unix/ngx_time.o $NGX/objs/src/core/ngx_times.o \
      $NGX/objs/src/os/unix/ngx_alloc.o"
INET_OBJS="$BASE_OBJS $NGX/objs/src/core/ngx_inet.o"
# ngx_array.o: A3.1 drain uses ngx_array_push; its test uses ngx_array_create.
STORE_OBJS="$BASE_OBJS $NGX/objs/src/core/ngx_slab.o \
      $NGX/objs/src/core/ngx_rbtree.o $NGX/objs/src/core/ngx_crc32.o \
      $NGX/objs/src/core/ngx_shmtx.o $NGX/objs/src/core/ngx_array.o"

# INC and OBJS are flag/object lists that must word-split.
# ngx_inet.o: crypto.c now pulls ngx_autocert_str_is_ip (IP-cert arc),
# which references ngx_inet_addr / ngx_inet6_addr.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -DNGX_AUTOCERT_TEST_FAULTS $CORE_INC -o test_crypto \
	"$WORKSPACE/ci/tests/unit/test_crypto.c" \
	"$WORKSPACE/src/ngx_http_autocert_crypto.c" \
	"$WORKSPACE/src/ngx_autocert_tls_caps.c" \
	$INET_OBJS -lssl -lcrypto
rm -f mldsa65-jws.spki.der mldsa65-jws.tbs mldsa65-jws.sig mldsa65-jws.bad
./test_crypto

# test_crypto writes its ML-DSA-65 JWS (RFC 9964) only when libcrypto has
# ML-DSA (OpenSSL >= 3.5). The openssl CLI verifies it independently over
# SPKI = fixed header || the JWK pub; a flipped signature byte must fail.
if [ -f mldsa65-jws.sig ]; then
	# Probe into a variable: a `grep -q` pipe could SIGPIPE openssl under pipefail.
	cli_sigalgs="$(OPENSSL_CONF=/dev/null openssl list -signature-algorithms 2>/dev/null || true)"
	if ! grep -q 'ML-DSA-65' <<<"$cli_sigalgs"; then
		echo "✗ ML-DSA-65 JWS was written (libcrypto has ML-DSA) but the openssl CLI on PATH lacks ML-DSA-65; an OpenSSL 3.5+ CLI matching the libcrypto is required" >&2
		exit 1
	fi
	mldsa_verify() {
		OPENSSL_CONF=/dev/null openssl pkeyutl -verify -rawin -pubin \
			-keyform DER -inkey mldsa65-jws.spki.der -in mldsa65-jws.tbs \
			-sigfile "$1" >/dev/null 2>&1
	}
	mldsa_verify mldsa65-jws.sig || {
		echo "✗ openssl CLI rejects the ML-DSA-65 JWS signature" >&2
		exit 1
	}
	python3 -c 'import sys
b = bytearray(open(sys.argv[1], "rb").read())
b[len(b) // 2] ^= 1
open(sys.argv[2], "wb").write(b)' mldsa65-jws.sig mldsa65-jws.bad
	if mldsa_verify mldsa65-jws.bad; then
		echo "✗ openssl CLI accepts a flipped ML-DSA-65 JWS signature" >&2
		exit 1
	fi
	echo "✓ ML-DSA-65 JWS verified by the openssl CLI (flipped byte rejected)"
fi

# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -o test_json \
	"$WORKSPACE/ci/tests/unit/test_json.c" \
	"$WORKSPACE/src/ngx_autocert_json.c" \
	$BASE_OBJS -Wl,--wrap=ngx_pnalloc
./test_json

HTTP_INC="-I$NGX/src/core -I$NGX/src/event -I$NGX/src/event/modules \
     -I$NGX/src/event/quic -I$NGX/src/os/unix -I$NGX/objs \
     -I$NGX/src/http -I$NGX/src/http/modules -I$NGX/src/http/v2"
IPIDENT_OBJS="$NGX/objs/src/core/ngx_string.o $NGX/objs/src/core/ngx_inet.o \
      $NGX/objs/src/core/ngx_palloc.o $NGX/objs/src/os/unix/ngx_alloc.o"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $HTTP_INC -o test_ipident \
	"$WORKSPACE/ci/tests/unit/test_ipident.c" \
	$IPIDENT_OBJS -lssl -lcrypto
./test_ipident

# Validate downloaded certificates and prove fixture cleanup owns its paths.
# The private-prefix runner retains the validation assertions and adds setup faults.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
    EXTRA_CFLAGS="$EXTRA_CFLAGS" \
    bash "$WORKSPACE/ci/tests/unit/test_validate_cert.sh"

# resolv.conf parsing for the default resolver (ngx_autocert_resolvconf.h).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -o test_resolvconf \
	"$WORKSPACE/ci/tests/unit/test_resolvconf.c" \
	$IPIDENT_OBJS
./test_resolvconf

# Self-contained: the parser bodies are sliced from the shipped
# ngx_autocert_acme.c by extract_http.sh and compiled against the
# fuzz shim — no nginx objects needed (the rest of that TU is
# event/SSL/resolver machinery the parser does not touch).
bash "$WORKSPACE/ci/fuzz/extract_http.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -I"$WORKSPACE" \
	-o test_http "$WORKSPACE/ci/tests/unit/test_http.c"
./test_http

# The store source carries an (intentional) unused init-zone `data`
# param, so compile it with nginx's own -Wall (no -Wextra), and keep
# -Wextra -Werror on the test TU.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Werror $CORE_INC -c \
	"$WORKSPACE/src/ngx_autocert_challenge.c" -o challenge.o
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -c \
	"$WORKSPACE/ci/tests/unit/test_challenge.c" \
	-o test_challenge_tu.o
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -o test_challenge test_challenge_tu.o challenge.o $STORE_OBJS
./test_challenge

# autolabel A1: runtime cert-request registry. Owner/consumer is
# selected by which init callback runs; the `data` param carries the
# OLD cycle's shm header on nginx's zone-reuse (reload) path and is
# adopted, which the reload tests here exercise.
# The test includes the production TU; requests.o is for test_alpn below. The
# second build selects the claim format of a 32-bit time_t.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -c \
	"$WORKSPACE/src/ngx_autocert_requests.c" -o requests.o
for time_t_size in 8 4; do
	# shellcheck disable=SC2086
	"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -DNGX_TIME_T_SIZE=$time_t_size \
		-Wall -Wextra -Werror $CORE_INC -c \
		"$WORKSPACE/ci/tests/unit/test_requests.c" \
		-o test_requests_tu.o
	# shellcheck disable=SC2086
	"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -o test_requests test_requests_tu.o \
		$STORE_OBJS -Wl,--wrap=ngx_pnalloc
	./test_requests
done

# autolabel A3.4: pure rate-cap + wildcard-cover primitives
# (ngx_autocert_ratecap.h). Header-only; the test provides link stubs
# for the ngx_string.o refs it never calls (ngx_alloc/ngx_pnalloc/
# ngx_log_error_core/ngx_cycle), so it links against ONLY ngx_string.o
# (NOT $STORE_OBJS — ngx_palloc.o there would clash with the stubs).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_ratecap.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_ratecap
./test_ratecap

# Per-worker per-second cap on synchronous cert loads on the TLS handshake path
# (ngx_autocert_loadcap.h). Header-only static-inline touching no nginx runtime
# state; links against ONLY ngx_string.o, same idiom as test_ratecap.c above.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_loadcap.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_loadcap
./test_loadcap

# F4: pure seconds->ms clamp used for resolver_timeout (and matching the
# dns-01 hook/propagation-delay clamp style) (ngx_autocert_timeconv.h).
# Header-only static-inline touching no nginx runtime state; links against
# ONLY ngx_string.o, same idiom as test_ratecap.c above (a plain `ngx_cycle`
# stub covers the one extern ref ngx_core.h's headers pull in).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_timeconv.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_timeconv
./test_timeconv

# PQC-11a: pure ML-DSA-65 snapshot renewal-window arithmetic
# (ngx_autocert_pqdue.h). Header-only; links ONLY ngx_string.o, same idiom as
# test_timeconv.c above.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_pqdue.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_pqdue
./test_pqdue

# PQC-18a: which validation counts as post-quantum (ngx_autocert_pqpolicy.h).
# Header-only; links ONLY ngx_string.o, same idiom as test_pqdue.c above.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_pqpolicy.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_pqpolicy
./test_pqpolicy

# autocert_metrics Prometheus text writer and label escaping
# (ngx_autocert_metrics_fmt.h), checked by a strict 0.0.4 reader in the test.
# Header-only; links ONLY ngx_string.o, same idiom as test_pqdue.c above.
# Slice the sync, collect and callback forwarding functions from the module.
(
	# shellcheck source=ci/tests/unit/lib/slice.sh
	source "$WORKSPACE/ci/tests/unit/lib/slice.sh"
	src="$WORKSPACE/src/ngx_autocert_metrics.c"
	grep '^#define NGX_AUTOCERT_METRICS_ENTRIES_MAX ' "$src" || exit 1
	for fn in ngx_autocert_metrics_key_types ngx_autocert_metrics_sync_pass \
		ngx_autocert_metrics_pq_certid ngx_autocert_metrics_key_type_name \
		ngx_autocert_metrics_add_cert ngx_autocert_metrics_collect \
		ngx_autocert_hs_forward; do
		start=$(slice_find_start "$src" "$fn") &&
			slice_function "$src" "$start" "$fn" || exit 1
	done
) >"$WORKSPACE/ci/tests/unit/generated_metrics_sync.inc"
# The PQC enums, so the name lists are checked against the real values.
awk '/^typedef enum \{$/ { buf = ""; on = 1 }
	on { buf = buf $0 "\n" }
	on && /^\}/ { if (buf ~ /NGX_AUTOCERT_PQC_/) printf "%s", buf; on = 0 }' \
	"$WORKSPACE/src/ngx_http_autocert_conf.h" \
	>"$WORKSPACE/ci/tests/unit/generated_pqc_enums.inc"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_metrics.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_metrics
./test_metrics

# PQC-11c: RFC 9773 ARI CertID encoder, RFC 3339 parser, suggestedWindow
# validator and Retry-After clamp (ngx_autocert_ari.h). Header-only; needs the
# JSON TU, pool/string/time objects and ngx_parse_time.o (HTTP-date).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -o test_ari \
	"$WORKSPACE/ci/tests/unit/test_ari.c" \
	"$WORKSPACE/src/ngx_autocert_json.c" \
	$BASE_OBJS "$NGX/objs/src/core/ngx_parse_time.o"
./test_ari

# A6 runtime-marker open semantics. Pure syscall-contract test (no nginx
# objects): plants a FIFO / symlink at <store>/<seg>/.autocert-runtime and
# asserts the driver's open flags refuse them WITHOUT blocking. A FIFO
# opened O_WRONLY without O_NONBLOCK blocks in openat() until a reader
# appears, which wedged the sole ACME driver loop (and its worker) after a
# successful runtime issuance; O_NOFOLLOW does not stop it.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_marker_open.c" \
	-o test_marker_open
./test_marker_open

# Runtime store/swap/cleanup and completion-marker helpers, including
# consecutive secure/certbot renewals and failed-transaction/trust controls.
slow env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_runtime_store.sh"

# ML-DSA-65 failure history and the next renewalInfo fetch.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_pq_sched.sh"

# When the next sweep is armed: passed renewal deadlines and failure backoff.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_sched_rearm.sh"

# The ML-DSA-65 metric hooks, driven by the driver code that calls them.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_pq_hooks.sh"

# Which CA group and which name get post-quantum orders, per kind of build.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_pqc_groups.sh"

# PQ snapshot publication on real files: stages left by a crash.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_pq_publish.sh"

# When a CA is asked for an account again: doubling, Retry-After, outages.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_bootstrap_delay.sh"

# Stop or break the save of an account key at every step, then start again.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_account_key.sh"

# The same for the driver's part without renameat2(): an interrupted store
# update at start, and the move of the legacy account key.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_driver_recover.sh"

# Compare the publisher's diagnostic with the add-hook owner without spawning it.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_dns_notice.sh"

# Exercise authorization challenge selection without a server or a CA.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_order_challenges.sh"

# An order that waits for its CA: who has the key, and when it goes on.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_parked.sh"

# A CA that refuses the CSR: one P-256 step for the default key, at most three
# finalize requests, and every key freed and wiped.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_key_fallback.sh"

# Sealed records of a shared certificate store, as an untrusted store could
# hand them back, and the operator key file.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_seal.sh"

# Replies of a shared certificate store, whole, cut at every byte, malformed
# and above the limits.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_kv_reply.sh"

# The connection to a shared certificate store: login, lost and late answers,
# retry, name lookup and destruction, against a scripted server.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" KV_CLIENT_TEST_BUILD_DIR="$PWD/kv-client" \
	bash "$WORKSPACE/ci/tests/unit/test_kv_client.sh"

# The claim of a renewal in a shared certificate store, and publishing under
# it, with a store that answers as it likes.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_shared_store.sh"

# Publish and expire other hosts' authenticated HTTP and ALPN answers locally.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" ANSWERS_TEST_BUILD_DIR="$PWD/answers" \
	bash "$WORKSPACE/ci/tests/unit/test_answers.sh"

# What the driver does with the answers of that store: who may order, whose
# certificate is taken over, and how each order ends its claim.
env NGX_BUILD_DIR="$NGX_BUILD_DIR" CC="$CC" SANITIZE="${SANITIZE:-}" \
	EXTRA_CFLAGS="$EXTRA_CFLAGS" bash "$WORKSPACE/ci/tests/unit/test_shared_gate.sh"

# Store cert retrieval: ngx_autocert_open_file_path (ngx_autocert_shared.h)
# is the fd-pinned open the serve path uses to read a leaf out of the
# store at handshake. Plants real symlinks / traversal in a temp store
# and asserts the happy read plus that a symlinked leaf OR ancestor is
# refused (per-component O_NOFOLLOW), plus (W5g-gap) that win32-spelled
# paths ('\'-separated, mixed, and a '..\' leaf) resolve identically to
# their '/'-spelled form. Needs ngx_string.o for ngx_snprintf/ngx_strlchr,
# now that open_file_path routes through ngx_autocert_win32_classify_root
# (same as test_win32_split_root.c below); not $STORE_OBJS -- its
# ngx_palloc.o would clash with this file's own trivial stubs.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_store_open.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_store_open
./test_store_open

# Store-directory / serving-key ownership guard (ngx_autocert_check_owner_mode,
# ngx_autocert_shared.h): driver.c's trylock and serve.c's cache reload both
# adopt filesystem state (a store directory, a serving key) that a hostile
# co-tenant could have pre-created or substituted. open_dir_path()/open_file_
# path() pin every ancestor against a planted symlink, but say nothing about
# who owns the inode or what it is writable by -- this guard closes that gap.
# Exercises real owner-only / group-writable / world-readable dirs and files
# in a temp tree.
# The test compiles the guard a second time, sliced, over an injected owner.
(
	# shellcheck source=ci/tests/unit/lib/slice.sh
	source "$WORKSPACE/ci/tests/unit/lib/slice.sh"
	src="$WORKSPACE/src/ngx_autocert_shared.h"
	start=$(slice_find_start "$src" ngx_autocert_check_owner_mode)
	echo "static ngx_int_t"
	slice_function "$src" "$((start + 1))" ngx_autocert_check_owner_mode
) >owner_mode.inc
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	-I. "$WORKSPACE/ci/tests/unit/test_owner_mode.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_owner_mode
./test_owner_mode

# win32 root-splitting classifier (ngx_autocert_win32_classify_root, W5g):
# drive-absolute / UNC / relative root recognition, both \ and / separators,
# and the two drive-relative EINVAL rejects. Compiled unconditionally in
# ngx_autocert_shared.h (no win32-header dependency) so this runs the real
# production function on Linux -- the only platform this suite can run on.
# Needs ngx_string.o for ngx_snprintf/ngx_strlchr; not $STORE_OBJS (its
# ngx_palloc.o pulls in symbols this header-only test never defines stubs for).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_split_root.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_win32_split_root
./test_win32_split_root

# win32 command-line quoting (ngx_autocert_win32_quote_arg, W8): the
# CreateProcessW lpCommandLine builder the dns-01 operator hook spawn uses on
# win32 -- plain args, spaces, embedded quotes, trailing/interior backslashes,
# concatenation and overflow. Compiled unconditionally in ngx_autocert_shared.h
# (no win32-header dependency), same reasoning as test_win32_split_root.c
# above: this runs the real production function on Linux.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_quote_arg.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_win32_quote_arg
./test_win32_quote_arg

# dns-01 hooks share one order across add/remove invocations.  The timeout
# verdict is per-hook state, so keep the source-level control-flow invariant
# pinned: a timed-out add hook must not poison a successful remove hook.
bash "$WORKSPACE/ci/tests/unit/assert_dns_hook_timeout_reset.sh"

# win32 named-mutex singleton NAME construction
# (ngx_autocert_win32_singleton_name, W9): "Global\ngx_autocert_singleton_<hash>"
# from a (caller-canonicalized) store path -- same path -> same name, different
# paths -> different names, oversized output rejected, empty path handled.
# Compiled unconditionally in ngx_autocert_shared.h (no win32-header
# dependency), same reasoning as test_win32_quote_arg.c above: this runs the
# real production function on Linux.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_singleton_name.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_win32_singleton_name
./test_win32_singleton_name

# win32 WaitForSingleObject() result -> singleton-acquisition VERDICT mapping
# (ngx_autocert_win32_mutex_wait_verdict, W9): the decision core of the
# named-mutex gate. Pins the rule a plausible port gets backwards --
# WAIT_ABANDONED means ownership transferred to us and is a SUCCESS, not an
# error -- plus WAIT_OBJECT_0 (acquired), WAIT_TIMEOUT (-> NGX_AGAIN, same
# retry path as POSIX EAGAIN), WAIT_FAILED and an unrecognised code
# (-> NGX_ERROR, fail closed). No win32-header dependency (takes a plain
# uint32_t), so this runs the real production function on Linux.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_mutex_verdict.c" \
	-o test_win32_mutex_verdict
./test_win32_mutex_verdict

# win32 DACL-ACE-tuple -> POSIX group/other permission-bit decision core
# (ngx_autocert_win32_dacl_mode, W11): the security decision behind the
# account-key permission guard (ngx_autocert_account.c:276-283) becoming
# real on win32 instead of a tautology -- before W11 the fabricated st_mode
# was a constant S_IFREG|0600 regardless of the file's actual DACL, so a
# world-readable account key always passed the guard on win32. Given the
# caller's (is_owner, is_allow, is_tolerated, is_write) walk of a file's
# real DACL, this decides whether the group/other bits that guard checks should be set.
# No win32-header dependency (plain ngx_int_t arrays), same reasoning as
# test_win32_mutex_verdict.c above: this runs the real production function
# on Linux.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_dacl_mode.c" \
	-o test_win32_dacl_mode
./test_win32_dacl_mode

# FILE_RENAME_INFORMATION / FILE_LINK_INFORMATION variable-length-buffer
# layout arithmetic used by ngx_autocert_renameat2() and
# ngx_autocert_linkat() in src/ngx_autocert_win32.h (W18b): pins that the
# trailing FileName[] array starts at offsetof(FileNameLength)+sizeof(ULONG)
# ON THE WIRE, which is NOT the same as sizeof(the hand-laid header struct)
# once HANDLE's 8-byte alignment pads the struct's overall size. The offset
# arithmetic is factored into NGX_AUTOCERT_FILE_NAME_INFO_OFF() in
# ngx_autocert_shared.h (the SAME macro both win32.h callers use), with a
# POSIX-arm ABI-matched stand-in struct alongside it -- so this test binds to
# and asserts the PRODUCTION macro/struct rather than a hand-copied
# reimplementation. Needs ngx_string.o for the same reason
# test_win32_split_root.c does (shared.h pulls in ngx_core.h).
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	"$WORKSPACE/ci/tests/unit/test_win32_rename_info_layout.c" \
	"$NGX/objs/src/core/ngx_string.o" -o test_win32_rename_info_layout
./test_win32_rename_info_layout

# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Werror $CORE_INC -c \
	"$WORKSPACE/src/ngx_autocert_alpn.c" -o alpn.o
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC -c \
	"$WORKSPACE/ci/tests/unit/test_alpn.c" -o test_alpn_tu.o
# alpn.c now calls ngx_http_autocert_cleanse() (OPENSSL_cleanse under the
# hood) on the challenge key before it returns to the slab, so this link
# needs crypto.c + libssl/libcrypto too, same as the other stores.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Werror $CORE_INC -c \
	"$WORKSPACE/src/ngx_http_autocert_crypto.c" -o alpn_crypto.o
# crypto.c looks up the ML-DSA parameter set of a leaf key here.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Werror $CORE_INC -c \
	"$WORKSPACE/src/ngx_autocert_tls_caps.c" -o alpn_tls_caps.o
# Wrap only the ALPN test binary for allocation and owner-liveness controls.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -o test_alpn test_alpn_tu.o alpn.o requests.o alpn_crypto.o alpn_tls_caps.o \
	$STORE_OBJS "$NGX/objs/src/core/ngx_inet.o" -lssl -lcrypto \
	-Wl,--wrap=ngx_pnalloc -Wl,--wrap=ngx_shmtx_lock -Wl,--wrap=kill
./test_alpn

# ngx_inet.o: crypto.c (include-shimmed here) now pulls
# ngx_autocert_str_is_ip, which references ngx_inet_addr/ngx_inet6_addr.
# _GNU_SOURCE: the test cross-checks ngx_autocert_timegm against libc
# timegm(3). The test include-shims the crypto .c to reach the static
# ngx_autocert_timegm, so run it from the repo root (relative fixture
# path ci/tests/unit/fixture_leaf.pem).
cd "$WORKSPACE"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC -o "$BUILD_DIR/test_cert_time" \
	"$WORKSPACE/ci/tests/unit/test_cert_time.c" \
	"$WORKSPACE/src/ngx_autocert_tls_caps.c" \
	$INET_OBJS -lssl -lcrypto
slow "$BUILD_DIR/test_cert_time"

# Renewal read verdict: slice the driver's pure four-way certificate-read
# decision so missing/invalid pairs issue while transient I/O backs off.
CC_PROBE_DIR="$(mktemp -d "$BUILD_DIR/cc-probe.XXXXXX")"
cleanup_cc_probe() {
	rm -rf "$CC_PROBE_DIR"
}
trap cleanup_cc_probe EXIT
cat >"$CC_PROBE_DIR/compiler" <<'EOF'
#!/bin/sh
printf '.\n' >>"$CC_PROBE_MARKER"
exec "$REAL_CC" "$@"
EOF
chmod +x "$CC_PROBE_DIR/compiler"
env CC_PROBE_MARKER="$CC_PROBE_DIR/used" REAL_CC="$CC" \
	CC="$CC_PROBE_DIR/compiler" \
	bash "$WORKSPACE/ci/tests/unit/extract_cert_read_due.sh"
CC_PROBE_COUNT="$(wc -l <"$CC_PROBE_DIR/used")"
# Five probe invocations each run in two preprocessing modes.
[ "$CC_PROBE_COUNT" -eq 10 ] || {
	echo "extract_cert_read_due.sh used the selected compiler $CC_PROBE_COUNT times, expected 10" >&2
	exit 1
}
cleanup_cc_probe
trap - EXIT
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror $CORE_INC \
	-I"$WORKSPACE/ci/tests/unit" -o "$BUILD_DIR/test_cert_read_due" \
	"$WORKSPACE/ci/tests/unit/test_cert_read_due.c"
"$BUILD_DIR/test_cert_read_due"

# Slice ngx_autocert_account_json_safe + ngx_autocert_account_log_safe from
# the shipped account source. json_safe depends only on ngx_str_t; log_safe
# calls nginx core's ngx_escape_json (ngx_string.o) but never touches a pool
# or ngx_cycle itself — those are only pulled in because ngx_string.o is
# linked as a whole object and OTHER functions in it reference ngx_cycle /
# ngx_log_error_core / ngx_pnalloc. Same stub-link idiom as test_ratecap.c.
bash ci/tests/unit/extract_jsonsafe.sh
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -Ici/tests/unit $CORE_INC \
	-o "$BUILD_DIR/test_account_jsonsafe" \
	"$WORKSPACE/ci/tests/unit/test_account_jsonsafe.c" \
	"$NGX/objs/src/core/ngx_string.o" \
	"$NGX/objs/src/core/ngx_palloc.o" \
	"$NGX/objs/src/os/unix/ngx_alloc.o"
"$BUILD_DIR/test_account_jsonsafe"

# Slice ngx_autocert_acme_log_safe from the shipped acme source. This helper
# bounds and JSON-escapes CA-controlled bytes (URLs, response headers, problem
# documents) before they reach the error log, preventing log injection attacks.
# ngx_string.o and ngx_palloc.o are DIRECT dependencies here: the helper calls
# ngx_escape_json (ngx_string.o) and ngx_pnalloc (ngx_palloc.o). Only
# ngx_cycle/ngx_log_error_core are incidental — they come along because those
# objects link whole and OTHER functions in them reference those symbols, which
# is what the stubs in the test cover. Same stub-link idiom as test_ratecap.c.
# (The neighbouring test_account_jsonsafe block says its helper touches no
# allocator; that is true THERE — account's log_safe writes into a
# caller-supplied buffer — and false here. Do not copy that wording back.)
bash ci/tests/unit/extract_acme_logsafe.sh
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -Ici/tests/unit $CORE_INC \
	-o "$BUILD_DIR/test_acme_logsafe" \
	"$WORKSPACE/ci/tests/unit/test_acme_logsafe.c" \
	"$NGX/objs/src/core/ngx_string.o" \
	"$NGX/objs/src/core/ngx_palloc.o" \
	"$NGX/objs/src/os/unix/ngx_alloc.o"
"$BUILD_DIR/test_acme_logsafe"

# Slice the URL comparison helpers from the shipped acme, account and order
# sources. A 409 keyChange reply discards the pending account key only when its
# Location is shown to name another account; a failed comparison or a URL
# outside the RFC 3986 grammar stays unknown. An alternate certificate link
# outside that grammar takes no slot. The test wraps ngx_pnalloc to fail one
# allocation. Same stub-link idiom as test_acme_logsafe.c.
bash ci/tests/unit/extract_acme_urlcmp.sh
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -Ici/tests/unit $CORE_INC \
	-o "$BUILD_DIR/test_acme_urlcmp" \
	"$WORKSPACE/ci/tests/unit/test_acme_urlcmp.c" \
	"$NGX/objs/src/core/ngx_string.o" \
	"$NGX/objs/src/core/ngx_inet.o" \
	"$NGX/objs/src/core/ngx_palloc.o" \
	"$NGX/objs/src/os/unix/ngx_alloc.o"
"$BUILD_DIR/test_acme_urlcmp"

# Cert-cache freshness key (audit MINOR): mtime alone is whole-second
# resolution and blind to an atomic rename landing a different file with a
# coincidentally equal mtime, or two renewals inside one second. Slices the
# slot struct + sentinel + ngx_autocert_slot_fresh() from the shipped
# ngx_autocert_serve.c (too heavy to include-shim whole: SSL cert_cb + PEM
# parse + ngx_http_ssl_module.h/v2/v3) and drives it against real temp files
# via ngx_autocert_fstat, so the mtime/size/inode values are genuine kernel
# output, not hand-built fixtures.
bash "$WORKSPACE/ci/tests/unit/extract_slotfresh.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror -Ici/tests/unit -I"$WORKSPACE" \
	$CORE_INC \
	-o "$BUILD_DIR/test_slot_fresh" \
	"$WORKSPACE/ci/tests/unit/test_slot_fresh.c" -lssl -lcrypto
"$BUILD_DIR/test_slot_fresh"

# Retry-After HTTP-date shape (PQ alternates): ngx_parse_http_time ignores the
# zone and trailing text, so the order checks the exact RFC 9110 forms first.
# Slices the two pure checks and the delay taken from a Retry-After value from
# the shipped ngx_autocert_order.c.
bash "$WORKSPACE/ci/tests/unit/extract_http_date.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -Ici/tests/unit \
	$CORE_INC \
	-o "$BUILD_DIR/test_http_date" \
	"$WORKSPACE/ci/tests/unit/test_http_date.c" \
	"$NGX/objs/src/core/ngx_string.o" "$NGX/objs/src/core/ngx_parse_time.o"
"$BUILD_DIR/test_http_date"

# Standalone Content-Type grammar check against the shipped matcher.
bash "$WORKSPACE/ci/tests/unit/extract_problem_media_type.sh" \
  >"$BUILD_DIR/generated_problem_media_type.inc"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -std=c11 -O2 -Wall -Wextra -Werror \
  -I"$BUILD_DIR" -o "$BUILD_DIR/test_problem_media_type" \
  "$WORKSPACE/ci/tests/unit/test_problem_media_type.c"
"$BUILD_DIR/test_problem_media_type"

# Actual cert callback + runtime TTL/GC churn, allocation faults and SSL refs.
env NGX_BUILD_DIR="$NGX" CC="$CC" SANITIZE_CFLAGS="$SANITIZE_CFLAGS" \
    EXTRA_CFLAGS="$EXTRA_CFLAGS" \
    bash "$WORKSPACE/ci/tests/unit/test_worker_cache.sh"
if [ "${WORKER_CACHE_STRICT:-0}" = 1 ]; then
    slow env NGX_BUILD_DIR="$NGX" CC="$CC" SANITIZE_CFLAGS="$SANITIZE_CFLAGS" \
        EXTRA_CFLAGS="$EXTRA_CFLAGS -DCACHE_TEST_EXPECT_STRICT=1 -DNGX_AUTOCERT_TEST=1 -DNGX_AUTOCERT_TEST_PQC_REQUIRE=1 -DNGX_AUTOCERT_TEST_PQC_REQUIRE_STANDALONE=1" \
        bash "$WORKSPACE/ci/tests/unit/test_worker_cache.sh"
fi

# dns-01 orphan-reap table (audit MAJOR/Robustness): ngx_autocert_order_free()
# used to reap the SIGKILLed dns-01 hook child with a BLOCKING waitpid(), which
# parks the worker event loop when the child is wedged in uninterruptible
# kernel I/O (hung NFS/FUSE under the hook binary) and SIGKILL does not land.
# The pid is now handed to a module-scoped table reaped by a standalone
# WNOHANG timer. The table is static inside ngx_autocert_order.c -- the ACME
# order state machine, far too heavy to include-shim -- so extract_orphan.sh
# slices the table, add(), reap() and its timer out of the shipped source. waitpid is
# injected, so "child that never exits" is modelled exactly, and the fake
# waitpid FAILS the run if the reaper ever asks for a blocking wait. No nginx
# objects: the slice touches only ngx_str/ngx_log declarations, and this TU
# stubs ngx_log_error_core/ngx_cycle itself (same idiom as test_ratecap.c).
bash "$WORKSPACE/ci/tests/unit/extract_orphan.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror -Ici/tests/unit -I"$WORKSPACE" \
	$CORE_INC \
	-o "$BUILD_DIR/test_orphan_reap" \
	"$WORKSPACE/ci/tests/unit/test_orphan_reap.c"
"$BUILD_DIR/test_orphan_reap"

# A6 chunked runtime-marker store walk (audit MINOR/Performance):
# ngx_autocert_runtime_seed() used to readdir() the whole store top level
# synchronously on worker 0's event loop, from BOTH init_process and the
# relock handler -- a reload-time stall proportional to tenant count. The walk
# is now bounded to NGX_AUTOCERT_SEED_CHUNK entries per tick and resumes from
# the live DIR* cursor. This test plants a real store LARGER than one chunk and
# pins that the chunked walk recovers exactly the one-shot walk's host set, at
# every chunk size (no boundary is special), that skipped entry kinds
# (dotfile/marker-less/plain file/empty/oversized/symlink/FIFO) behave as
# before, and that a mid-walk abort releases the DIR* and its container fd.
# It carries its own negative control: a variant that drops the resume cursor
# must recover a DIFFERENT set, run to an OBSERVED fixed point (a full chunk
# adding no new host) rather than an imposed tick cap, and its reach is
# asserted against an independent enumeration of what one chunk actually
# covers -- not against NGX_AUTOCERT_SEED_CHUNK, so raising the constant
# cannot make the control vacuous.
# extract_seedchunk.sh slices the chunk constant, the per-entry marker read
# AND the chunk loop itself (ngx_autocert_seed_walk_chunk -- budget, readdir
# cursor advance, exhaustion check) out of the shipped driver source (the
# whole .c is the ACME driver -- order state machine, shm zones, OpenSSL,
# event loop -- far too heavy to include-shim), so the loop the test executes
# is the shipped one and a cursor bug in driver.c fails here. Not covered:
# ngx_autocert_runtime_seed_step's wrapper (see test_seed_pass below) and the
# cycle-bound per-entry decisions behind the loop's handler hook.
#
# -Wl,--wrap=readdir64: audit MINOR/Lifecycle (A6 errno diagnosability) adds a
# linker-level readdir() interposer test (test_readdir_error() in
# test_seed_chunk.c) that forces the shipped ngx_autocert_readdir() -> readdir64()
# call to fail with EIO, proving a genuine enumeration failure is reported as
# NGX_ERROR and not conflated with the NGX_DONE clean-exhaustion verdict.
# (glibc's <dirent.h> resolves the plain readdir() symbol
# ngx_autocert_readdir() calls to readdir64() under this TU's
# _FILE_OFFSET_BITS/_GNU_SOURCE combination -- confirmed with objdump against
# the built binary -- so readdir64 is the symbol that must be wrapped.) The
# wrap is disarmed by default (forwards to __real_readdir64), so every other
# readdir() call in this binary, including count_open_fds()'s own loop, is
# unaffected unless a test explicitly arms it.
bash "$WORKSPACE/ci/tests/unit/extract_seedchunk.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror -Ici/tests/unit -I"$WORKSPACE" \
	$CORE_INC \
	-o "$BUILD_DIR/test_seed_chunk" \
	"$WORKSPACE/ci/tests/unit/test_seed_chunk.c" \
	"$NGX/objs/src/core/ngx_string.o" -Wl,--wrap=readdir64
WORKSPACE="$WORKSPACE" "$BUILD_DIR/test_seed_chunk"

# The scheduling around that loop (start, per-iteration step, stop), on nginx's
# own timer and posted-event objects: other events must run between two chunks,
# and stop, restart and shutdown must leave nothing queued or open.
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror -Ici/tests/unit -I"$WORKSPACE" \
	$CORE_INC \
	-o "$BUILD_DIR/test_seed_pass" \
	"$WORKSPACE/ci/tests/unit/test_seed_pass.c" \
	"$NGX/objs/src/core/ngx_string.o" "$NGX/objs/src/core/ngx_rbtree.o" \
	"$NGX/objs/src/event/ngx_event_timer.o" \
	"$NGX/objs/src/event/ngx_event_posted.o"
"$BUILD_DIR/test_seed_pass"

# win32 store-scan enumeration: the EOF-vs-error channel
# (ngx_autocert_readdir_err, W12). The A6 walk above distinguishes a clean end
# of directory from a genuine enumeration failure. On the POSIX arm that
# channel is errno, which readdir(3) honours. On win32 it CANNOT be the
# ambient global: ngx_autocert_readdir()'s own loop skips unrepresentable and
# malformed names with `continue` AFTER WideCharToMultiByte() has set
# LastError, then re-queries and returns NULL for a perfectly clean EOF -- with
# GetLastError() still nonzero. One non-UTF8-representable directory name in
# the store would otherwise make every seed walk log a failure and stop early.
#
# .github/workflows/windows-build.yml is build-only and never runs this suite,
# so that defect has no coverage on the platform where it bites. This test
# closes that gap on the HOST: extract_win32_readdir.sh slices the production
# struct, fdopendir, readdir loop, accessor, and closedir out of
# src/ngx_autocert_win32.h and compiles them against stand-in Windows types
# with a scripted NtQueryDirectoryFile. It verifies fdopendir initializes the
# channel clean, clean EOF stays clean despite dirty ambient LastError, and
# genuine failures latch and report nonzero; it has no structural control for
# the redundant second zero write at STATUS_NO_MORE_FILES. Freestanding (no
# ngx_core.h, no nginx objects): the slice's only nginx-isms are typedefs the
# test supplies itself.
bash "$WORKSPACE/ci/tests/unit/extract_win32_readdir.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror -Ici/tests/unit \
	-o "$BUILD_DIR/test_win32_readdir_err" \
	"$WORKSPACE/ci/tests/unit/test_win32_readdir_err.c"
"$BUILD_DIR/test_win32_readdir_err"

# win32 file replacement while a reader has the live file open
# (ngx_autocert_renameat2). Same host-slice approach as the test above: the
# production function, its status tables and the wire-offset macro run against
# a small in-memory model of NtSetInformationFile.
bash "$WORKSPACE/ci/tests/unit/extract_win32_rename.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror \
	-Ici/tests/unit \
	-o "$BUILD_DIR/test_win32_rename_replace" \
	"$WORKSPACE/ci/tests/unit/test_win32_rename_replace.c"
"$BUILD_DIR/test_win32_rename_replace"

# win32 owner of the store, the keys and the snapshots: the stat shim has no
# uid, so ngx_autocert_owner_check() compares SIDs. Same host-slice approach, with
# stand-ins for the security and token calls. The extract script also refuses
# a new comparison with the placeholder uid anywhere in src/*.c.
bash "$WORKSPACE/ci/tests/unit/extract_win32_owner.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror $CORE_INC \
	-Ici/tests/unit \
	-o "$BUILD_DIR/test_win32_owner_sid" \
	"$WORKSPACE/ci/tests/unit/test_win32_owner_sid.c"
"$BUILD_DIR/test_win32_owner_sid"

# win32 lock, flush, truncate, open, link, store path and mutex shims: the
# errors they report and the access they ask for. Same host-slice approach.
bash "$WORKSPACE/ci/tests/unit/extract_win32_shim.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -Wall -Wextra -Werror \
	-Ici/tests/unit \
	-o "$BUILD_DIR/test_win32_shim" \
	"$WORKSPACE/ci/tests/unit/test_win32_shim.c"
"$BUILD_DIR/test_win32_shim"

# Config-time name/contact validation (audit MINOR): server_name/
# autocert_wildcard values land verbatim, unescaped, in the ACME newOrder
# JSON and as a filesystem path segment; autocert_contact's email is
# json_safe-checked today only at ACME-bootstrap time. Both gates now run at
# `nginx -t` (ngx_http_autocert_add_name / ngx_http_autocert_contact in
# ngx_http_autocert_module.c). ngx_autocert_dns_name_valid is header-only
# (ngx_autocert_ident.h, same file test_ipident.c already exercises this
# way); ngx_autocert_account_json_safe is sliced by the same
# extract_jsonsafe.sh test_account_jsonsafe uses above. A wildcard
# ("*.example.com") and a punycode label ("xn--...") MUST still be accepted
# -- an over-strict gate here breaks a working config, which is worse than
# the bug this closes.
(
	# shellcheck source=ci/tests/unit/lib/slice.sh
	source "$WORKSPACE/ci/tests/unit/lib/slice.sh"
	src="$WORKSPACE/src/ngx_http_autocert_module.c"
	for fn in ngx_http_autocert_scratch ngx_http_autocert_regex_match \
		ngx_http_autocert_sni_server \
		ngx_http_autocert_server_answers ngx_http_autocert_listener_answers \
		ngx_http_autocert_ip_tls443; do
		start=$(slice_find_start "$src" "$fn")
		slice_function "$src" "$start" "$fn"
	done
) >"$BUILD_DIR/generated_reverse_sni.inc"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -Wall -Wextra -Werror -Ici/tests/unit -I"$WORKSPACE" -I"$BUILD_DIR" $HTTP_INC \
	-o "$BUILD_DIR/test_name_valid" \
	"$WORKSPACE/ci/tests/unit/test_name_valid.c" $INET_OBJS -lssl -lcrypto
"$BUILD_DIR/test_name_valid"

# Off-event-loop RSA certificate-key generation (ledger MINOR):
# ngx_autocert_order_finalize() generated the leaf key inline, so an
# autocert_key_type of rsa2048/3072/4096 stalled the worker's event loop for
# the whole prime search (~70ms/~200ms/~700ms worst-of-N here, long tail). The
# RSA arm now goes to the nginx thread pool and resumes from a completion
# handler; the EC arm stays inline (P-256 ~30us -- a thread round-trip and an
# in-flight cancellation window would cost more than they save).
# The hazard under test is ownership, not keygen: an nginx thread task CANNOT
# be cancelled, while reload/shutdown frees the order and its pool underneath
# it. extract_keygen.sh slices the state machine out of the shipped order
# source and explains why (see its header comment); the TU's own header
# documents what is and is not covered.
# Needs -DNGX_THREADS=1: the slot is compiled under #if (NGX_THREADS), and the
# module's own CI builds always configure --with-threads.
# src/ngx_http_autocert_crypto.c is deliberately NOT linked: the TU defines
# ngx_http_autocert_key_generate/_key_free itself so the free can be counted
# (linking crypto.c too is a duplicate-symbol link error, not a fallback).
bash "$WORKSPACE/ci/tests/unit/extract_keygen.sh"
# shellcheck disable=SC2086
"$CC" $SANITIZE_CFLAGS $EXTRA_CFLAGS -D_GNU_SOURCE -DNGX_THREADS=1 \
	-Wall -Wextra -Werror -I"$WORKSPACE/ci/tests/unit" -I"$WORKSPACE" \
	$HTTP_INC \
	-o "$BUILD_DIR/test_keygen_offload" \
	"$WORKSPACE/ci/tests/unit/test_keygen_offload.c" \
	$INET_OBJS -lssl -lcrypto
"$BUILD_DIR/test_keygen_offload"

# Negative-control coverage for ci/tests/unit/lib/slice.sh, the shared
# brace-depth slicer every extract_*.sh above (and the two under ci/fuzz)
# now calls. Pure bash against small synthetic fixtures, no compilation --
# operates on nothing but its own generated .c snippets, never the real
# shipped sources, so it stays independent of anything else in this file.
bash "$WORKSPACE/ci/tests/unit/test_slicer_guards.sh"
