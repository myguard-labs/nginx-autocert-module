#!/usr/bin/env bash
#
# Self-test for prefix-guard.sh: unsafe paths are refused and left intact,
# safe scratch roots are accepted and removed.

set -uo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=ci/tests/e2e/prefix-guard.sh
. "$here/prefix-guard.sh"

work=$(mktemp -d "${TMPDIR:-/tmp}/ac-guardtest.XXXXXX") || exit 1
trap 'command rm -rf -- "$work"' EXIT
fail=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*" >&2; fail=1; }

# Refusal checks run against a stub rm: a guard regression then records a call
# instead of deleting real trees. Real deletion is exercised only on fixtures.
RM_CALLS=0
rm() { RM_CALLS=$((RM_CALLS + 1)); }

expect_refuse() {
    local label=$1 p=$2
    if ac_prefix_ok "$p"; then bad "$label accepted by ac_prefix_ok"; return; fi
    RM_CALLS=0
    if ac_rm_rf "$p" 2>/dev/null; then bad "$label accepted by ac_rm_rf"; return; fi
    if [ "$RM_CALLS" -ne 0 ]; then bad "$label reached rm"; return; fi
    if (ac_prefix_require "$p") 2>/dev/null; then bad "$label passed ac_prefix_require"; return; fi
    ok "$label refused"
}

mkdir -p "$work/victim/keep"
touch "$work/victim/keep/file"

expect_refuse "root /" /
expect_refuse "/usr/local" /usr/local
expect_refuse "/tmp itself" /tmp
expect_refuse "empty" ""
expect_refuse "relative" "ac-relative"
expect_refuse "relative dot" "./ac-relative"
expect_refuse "dotdot escape" "/tmp/ac-x/../../usr/local"
expect_refuse "dotdot to sibling" "/tmp/ac-x/../other"
expect_refuse "wrong name under /tmp" /tmp/notours
expect_refuse "bare ac- name" /tmp/ac-

# symlink escape: an ac-* name whose target is outside the safe roots. TMPDIR is
# pinned because an inherited TMPDIR=/usr/local would make the target safe.
ln -s /usr/local "$work/ac-link-out"
TMPDIR=$work expect_refuse "symlink to /usr/local" "$work/ac-link-out"
ln -s /usr/local "$work/ac-link-parent"
TMPDIR=$work expect_refuse "path through symlinked parent" "$work/ac-link-parent/ac-sub"
[ -L "$work/ac-link-out" ] || bad "symlink was removed"

# the safe root itself is never a target, even when named ac-*
root_ac=$(mktemp -d "$work/ac-guardroot.XXXXXX") || exit 1
if TMPDIR=$root_ac ac_prefix_ok "$root_ac"; then bad "TMPDIR root accepted"; else ok "TMPDIR root refused"; fi
if TMPDIR=$root_ac ac_prefix_ok "$root_ac/ac-child"; then ok "child of TMPDIR root accepted"; else bad "child of TMPDIR root refused"; fi
mkdir "$root_ac/tmp"
if TMPDIR=$root_ac/tmp ac_prefix_ok "$root_ac"; then bad "parent of TMPDIR accepted"; else ok "parent of TMPDIR refused"; fi
# a relative TMPDIR is made absolute when the guard is sourced
out=$(cd "$root_ac" && TMPDIR=tmp bash -c '. "$1"; d=$(mktemp -d "$TMPDIR/ac-rel.XXXXXX") && ac_prefix_ok "$d" && echo ACCEPTED' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = ACCEPTED ]; then ok "relative TMPDIR fixture accepted"; else bad "relative TMPDIR fixture refused: $out"; fi
# an exported CDPATH must not leak cd output into the resolved TMPDIR
mkdir -p "$root_ac/cdpath/tmp"
out=$(cd "$root_ac" && CDPATH="$root_ac/cdpath" TMPDIR=tmp bash -c '. "$1"; printf %s "$TMPDIR"' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = "$(realpath "$root_ac/tmp")" ]; then ok "CDPATH ignored"; else bad "CDPATH corrupted TMPDIR: $out"; fi
# ".." after a symlink resolves like the filesystem does, not textually
mkdir -p "$root_ac/other/nested" "$root_ac/other/tmp"
ln -s other/nested "$root_ac/link"
out=$(cd "$root_ac" && TMPDIR=link/../tmp bash -c '. "$1"; printf %s "$TMPDIR"' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = "$(realpath "$root_ac/other/tmp")" ]; then ok "symlinked .. resolved physically"; else bad "TMPDIR resolved textually: $out"; fi
# odd but legal TMPDIR names: a directory called "-", and a trailing newline
mkdir "$root_ac/-"
# shellcheck disable=SC2016 # expanded by the child shell
out=$(cd "$root_ac" && env -u OLDPWD TMPDIR=- bash -c '. "$1"; printf %s "$TMPDIR"' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = "$(realpath "$root_ac")/-" ]; then ok "TMPDIR named - resolved"; else bad "TMPDIR named - gave: $out"; fi
nl=$work/$'nl\n'
mkdir "$nl" "$nl/ac-child"
if TMPDIR=$nl ac_prefix_ok "$nl"; then bad "newline TMPDIR root accepted"; else ok "newline TMPDIR root refused"; fi
# an absolute TMPDIR spelled with ".." must still yield removable fixtures
out=$(TMPDIR=$root_ac/other/../tmp bash -c '. "$1"; d=$(mktemp -d "$TMPDIR/ac-abs.XXXXXX") && ac_rm_rf "$d" && echo REMOVED' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = REMOVED ]; then ok "absolute TMPDIR with .. normalized"; else bad "absolute TMPDIR with ..: $out"; fi
command rm -rf -- "$root_ac"

# ac_prefix_require must exit the calling shell before any trap work
# no errexit in the child: a "return 1" regression must reach the sentinel
out=$(bash -c '. "$1"; trap "echo CLEANUP" EXIT; ac_prefix_require /usr/local; echo SENTINEL' _ "$here/prefix-guard.sh" 2>&1)
rc=$?
case "$out" in
    *SENTINEL*) bad "require returned to its caller: $out" ;;
    *refusing*) if [ "$rc" -ne 0 ]; then ok "require exits on unsafe PREFIX"; else bad "require exited 0"; fi ;;
    *) bad "require did not refuse: $out" ;;
esac
out=$(TMPDIR=/tmp bash -c '. "$1"; ac_prefix_require /tmp/ac-fine; echo CONTINUED' _ "$here/prefix-guard.sh" 2>&1)
if [ "$out" = CONTINUED ]; then ok "require passes safe PREFIX"; else bad "require refused safe PREFIX: $out"; fi

# positive (real rm from here on)
unset -f rm
t=$(mktemp -d "${TMPDIR:-/tmp}/ac-guardok.XXXXXX") || exit 1
if ! mkdir -p "$t/store/sub" || ! touch "$t/store/sub/f"; then
    bad "could not create removal fixture"
    exit 1
fi
if ac_prefix_ok "$t"; then ok "mktemp ac- root accepted"; else bad "mktemp ac- root refused"; fi
if ac_prefix_ok "$t/store"; then ok "subpath accepted"; else bad "subpath refused"; fi
if ac_rm_rf "$t/store" && [ ! -e "$t/store" ]; then ok "subpath removed"; else bad "subpath not removed"; fi
if ac_rm_rf "$t" && [ ! -e "$t" ]; then ok "root removed"; else bad "root not removed"; fi
if TMPDIR=/tmp ac_prefix_ok /tmp/ac-default-name; then ok "default /tmp/ac-NAME accepted"; else bad "default refused"; fi
if TMPDIR=/tmp ac_prefix_ok /tmp/abi-check; then ok "/tmp/abi-check accepted"; else bad "abi-check refused"; fi
if ac_rm_rf "$work/never-existed"; then ok "missing safe path is a no-op"; else bad "missing path errored"; fi

[ -e "$work/victim/keep/file" ] || bad "victim data damaged"
exit "$fail"
