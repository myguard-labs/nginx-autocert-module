#!/usr/bin/env bash
# Focused copier tests with the configured server's allocator and timer tree.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a configured nginx tree}" && pwd)
if [[ -n ${ANSWERS_TEST_BUILD_DIR:-} ]]; then
	mkdir -p "$ANSWERS_TEST_BUILD_DIR"
	build=$(cd "$ANSWERS_TEST_BUILD_DIR" && pwd)
else
	build=$(mktemp -d "${TMPDIR:-/tmp}/autocert-answers.XXXXXX")
	trap 'rm -rf -- "$build"' EXIT
fi

flags=(-O2 -g -D_GNU_SOURCE -Wall -Wextra -Werror -ffunction-sections -fdata-sections)
san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
for path in core event event/modules event/quic os/unix http/v3; do
	flags+=("-I$ngx/src/$path")
done
flags+=("-I$ngx/objs")
objs=()
for path in core/ngx_palloc core/ngx_string os/unix/ngx_alloc \
	core/ngx_rbtree core/ngx_crc32 core/ngx_shmtx core/ngx_array core/ngx_inet \
	event/ngx_event_timer; do
	objs+=("$ngx/objs/src/$path.o")
done
# Compile the server's slab in separate sections. Leave Angie's unrelated
# API data uninstrumented so it and the persistence handlers can be dropped.
# shellcheck disable=SC2086
"${CC:-gcc}" "${flags[@]}" ${EXTRA_CFLAGS:-} -Wno-unused-parameter \
	-c "$ngx/src/core/ngx_slab.c" -o "$build/ngx_slab.o"
objs+=("$build/ngx_slab.o")
for src in "$dir/test_answers.c" \
	"$root"/src/ngx_autocert_{answers,alpn,challenge,requests}.c \
	"$root/src/ngx_http_autocert_crypto.c"; do
	obj="$build/$(basename "${src%.c}").o"
	# EXTRA_CFLAGS is a flag list.
	# shellcheck disable=SC2086
	"${CC:-gcc}" "${flags[@]}" "${san_flags[@]}" ${EXTRA_CFLAGS:-} -c "$src" -o "$obj"
	objs+=("$obj")
done
# shellcheck disable=SC2086
"${CC:-gcc}" "${flags[@]}" "${san_flags[@]}" ${EXTRA_CFLAGS:-} "${objs[@]}" -Wl,--gc-sections \
	-Wl,--wrap=ngx_create_pool -Wl,--wrap=ngx_pcalloc \
	-Wl,--wrap=ngx_http_autocert_key_generate \
	-Wl,--wrap=ngx_http_autocert_key_to_pem \
	-lssl -lcrypto -o "$build/test_answers"
"$build/test_answers" 4096
"$build/test_answers" 65536
