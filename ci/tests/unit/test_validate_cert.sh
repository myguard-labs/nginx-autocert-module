#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
# Run validation and fixture-cleanup error paths entirely under a private prefix.
set -euo pipefail

dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$dir/../../.." && pwd)
ngx=$(cd "${NGX_BUILD_DIR:?point NGX_BUILD_DIR at a built nginx tree}" && pwd)
build=$(mktemp -d "${TMPDIR:-/tmp}/acv.XXXXXX")
trap 'rm -rf -- "$build"' EXIT
unit="$build/module/ci/tests/unit"
mkdir -p "$unit/lib" "$build/paths"
ln -s "$root/src" "$build/module/src"
cp "$dir/test_validate_cert.c" "$dir/extract_validate_cert.sh" "$unit/"
cp "$dir/lib/slice.sh" "$unit/lib/"
bash "$unit/extract_validate_cert.sh"
# Observe the post-update cursor in both shipped scanners. Keep an unmodified
# extraction for independent controls restoring each pre-fix increment.
cp "$unit/generated_validate_cert.inc" "$build/scanners.inc"
instrument() {
	python3 - "$unit/generated_validate_cert.inc" "$build/scanners.inc" "$1" <<'PYBOUND'
from pathlib import Path
import sys
out, source, mutant = sys.argv[1:]
s = Path(source).read_text()
if mutant:
    name = {'order': 'ngx_autocert_order_chain_text',
            'serve': 'ngx_autocert_pq_chain_text'}[mutant]
    start = s.index(name + '(')
    old = 'p = eol < last ? eol + 1 : last'
    at = s.index(old, start)
    s = s[:at] + 'p = eol + 1' + s[at + len(old):]
old = 'for (inside = 0; p < last;'
assert s.count(old) == 2, 'both scanner loops must be instrumented'
s = s.replace(old, 'for (inside = 0; chain_cursor_in_bounds(p, last) && p < last;')
Path(out).write_text(s)
PYBOUND
}
instrument ""

# Instrument only this private source copy. No fault can target a shared path.
python3 - "$unit/test_validate_cert.c" "$build/paths" <<'PY'
import json
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
for kind in ('import', 'anchor'):
    s = s.replace(f'"/tmp/autocert-{kind}-XXXXXX"',
                  json.dumps(f'{sys.argv[2]}/autocert-{kind}-XXXXXX'))
def replace(old, new):
    global s
    assert s.count(old) == 1, old
    s = s.replace(old, new)
replace('    fd = mkstemp(path);', '''    static int calls;
    fd = (++calls == atoi(getenv("FAIL_MKSTEMP"))) ? -1 : mkstemp(path);''')
replace('    f = fdopen(fd, "w");', '''    static int opens;
    f = (++opens == atoi(getenv("FAIL_FDOPEN"))) ? NULL : fdopen(fd, "w");''')
replace('mkdtemp(store_dir)',
        '(atoi(getenv("FAIL_DIR")) ? NULL : mkdtemp(store_dir))')
replace('    if (ec == NULL || other_ec == NULL', '''    if (atoi(getenv("FAIL_IMPORT_KEY"))) {
        EVP_PKEY_free(ec);
        ec = NULL;
    }
    if (ec == NULL || other_ec == NULL''')
replace('    if (ca_key == NULL || bio == NULL', '''    if (atoi(getenv("FAIL_ANCHOR_KEY"))) {
        EVP_PKEY_free(ca_key);
        ca_key = NULL;
    }
    if (ca_key == NULL || bio == NULL''')
p.write_text(s)
PY
san_flags=()
if [[ -n ${SANITIZE:-} ]]; then
	san_flags=("-fsanitize=address,undefined" -fno-sanitize-recover=all)
fi
compile() {
	# shellcheck disable=SC2086
	"${CC:-gcc}" ${EXTRA_CFLAGS:-} "${san_flags[@]}" -Wall -Wextra -Werror \
		-I"$ngx/src/core" -I"$ngx/src/event" -I"$ngx/src/event/modules" \
		-I"$ngx/src/event/quic" -I"$ngx/src/os/unix" -I"$ngx/objs" \
		-I"$ngx/src/http" -I"$ngx/src/http/modules" -I"$ngx/src/http/v2" \
		"$unit/test_validate_cert.c" "$ngx/objs/src/core/ngx_string.o" \
		"$ngx/objs/src/core/ngx_inet.o" "$ngx/objs/src/core/ngx_palloc.o" \
		"$ngx/objs/src/os/unix/ngx_alloc.o" -lssl -lcrypto -o "$build/test_validate_cert"
}
compile
stat -c 'binary mtime=%y size=%s path=%n' "$build/test_validate_cert"
sha256sum "$build/test_validate_cert"

export FAIL_MKSTEMP=0 FAIL_FDOPEN=0 FAIL_DIR=0 FAIL_IMPORT_KEY=0 FAIL_ANCHOR_KEY=0
check() {
	local name=$1 expected=$2 rc=0
	shift 2
	mkdir "$build/paths/autocert-import-XXXXXX"
	printf 'sentinel key' >"$build/paths/autocert-import-XXXXXX/key"
	printf 'sentinel chain' >"$build/paths/autocert-import-XXXXXX/chain"
	printf 'sentinel anchor' >"$build/paths/autocert-anchor-XXXXXX"
	env "$@" "$build/test_validate_cert" >"$build/result" 2>&1 || rc=$?
	if [[ $rc != "$expected" ]] ||
		! python3 - "$build/paths" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
assert sorted(x.name for x in p.iterdir()) == [
    'autocert-anchor-XXXXXX', 'autocert-import-XXXXXX'], 'owned paths leaked'
for leaf, want in [('key', 'sentinel key'), ('chain', 'sentinel chain')]:
    assert (p / 'autocert-import-XXXXXX' / leaf).read_text() == want
assert (p / 'autocert-anchor-XXXXXX').read_text() == 'sentinel anchor'
PY
	then
		cat "$build/result"
		echo "FAIL cleanup ownership: $name (exit=$rc expected=$expected)" >&2
		return 1
	fi
	if [[ $expected == 1 ]]; then
		[[ $(grep -c '  FAIL ' "$build/result") == 1 ]]
		grep -E '^  FAIL (import setup|issuance anchor setup) ' "$build/result"
	else
		if grep -q '  FAIL ' "$build/result"; then
			return 1
		fi
		printf 'PASS validation assertions: %s\n' "$(grep -c '  PASS ' "$build/result")"
	fi
	echo "PASS cleanup ownership: $name; sentinels intact, owned paths removed"
	rm -r -- "$build/paths/autocert-import-XXXXXX"
	rm -- "$build/paths/autocert-anchor-XXXXXX"
}
check normal 0
check import-key 1 FAIL_IMPORT_KEY=1
check anchor-key 1 FAIL_ANCHOR_KEY=1
check directory-create 1 FAIL_DIR=1
for n in 1 2 3 4; do
	check "anchor-create-$n" 1 "FAIL_MKSTEMP=$n"
	check "anchor-fdopen-$n" 1 "FAIL_FDOPEN=$n"
done

# Each sibling must independently reject the old final-line cursor update.
for mutant in order serve; do
	instrument "$mutant"
	compile
	rc=0
	"$build/test_validate_cert" >"$build/control-$mutant.log" 2>&1 || rc=$?
	if [[ $rc != 2 ]] ||
		! grep -qx 'chain cursor advanced past end' "$build/control-$mutant.log"; then
		cat "$build/control-$mutant.log"
		echo "FAIL chain cursor regression control: $mutant (exit=$rc)" >&2
		exit 1
	fi
	echo "PASS chain cursor regression control: $mutant old increment rejected"
done
