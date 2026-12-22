#!/usr/bin/env bash
# e2e-reap.sh against a stub docker on PATH; the real daemon is never called.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/ac-reap-selftest.XXXXXX")"
LIVE_PID=""
ZOMBIE_PARENT=""
cleanup() {
    [ -z "$LIVE_PID" ] || kill "$LIVE_PID" 2>/dev/null || true
    [ -z "$ZOMBIE_PARENT" ] || kill "$ZOMBIE_PARENT" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT

cat > "$TMP/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_DIR/calls"
case "$*" in
    "ps -a --no-trunc --format "*)      cat "$STUB_DIR/containers" ;;
    "network ls --no-trunc --format "*) cat "$STUB_DIR/networks" ;;
    "ps -aq --filter "*)                echo own-id ;;
    "network ls -q --filter "*)         echo own-net-id ;;
esac
STUB
chmod +x "$TMP/docker"
export STUB_DIR="$TMP" PATH="$TMP:$PATH"
[ "$(command -v docker)" = "$TMP/docker" ] || { echo "stub docker not first on PATH"; exit 1; }

# shellcheck source=ci/tests/e2e/e2e-reap.sh
. "$HERE/e2e-reap.sh"
# The cases below must not depend on how this host mounts /proc.
# shellcheck disable=SC2329
e2e_proc_hidden() { return 1; }

fail() { echo "e2e-reap-selftest: $1"; cat "$TMP/calls" "$TMP/out" 2>/dev/null; exit 1; }

sleep 60 &
LIVE_PID=$!
sleep 0 &
dead_pid=$!
wait "$dead_pid"

# A real zombie: its parent never waits for it. A bash parent sometimes reaps
# the child itself. kill -0 still accepts a zombie, pid_alive must not.
python3 -c 'import os, sys, time
pid = os.fork()
if pid == 0:
    os._exit(0)
with open(sys.argv[1], "w") as f:
    f.write(str(pid))
time.sleep(60)' "$TMP/zombie" &
ZOMBIE_PARENT=$!
for _ in $(seq 1 50); do
    zombie="$(cat "$TMP/zombie" 2>/dev/null || true)"
    [ -n "$zombie" ] && grep -q '^State:.*Z' "/proc/$zombie/status" 2>/dev/null && break
    sleep 0.1
done
grep -q '^State:.*Z' "/proc/$zombie/status" || fail "could not make a zombie"
kill -0 "$zombie" || fail "kill -0 rejected the zombie"
if pid_alive "$zombie"; then fail "zombie counted as alive"; fi
pid_alive "$LIVE_PID" || fail "live process counted as dead"
pid_gone "$zombie" || fail "zombie not counted as gone"
if pid_gone "$LIVE_PID"; then fail "live process counted as gone"; fi
if (pid_state() { echo unknown; }; pid_gone "$LIVE_PID"); then
    fail "unreadable process state counted as gone"
fi

export AC_E2E_OWNER
AC_E2E_OWNER="$(e2e_owner $$)"
live="$(e2e_owner "$LIVE_PID")"
dead="$(e2e_host_id).$dead_pid.1"
reused="${live%.*}.1"
foreign="other-boot.1.$dead_pid.1"

[ "$(e2e_owner_state "$live")" = live ] || fail "live owner not live"
[ "$(e2e_owner_state "$dead")" = dead ] || fail "dead owner not dead"
[ "$(e2e_owner_state "$reused")" = dead ] || fail "reused pid not dead"
[ "$(e2e_owner_state "$foreign")" = unknown ] || fail "foreign boot not unknown"
[ "$(e2e_owner_state garbage)" = unknown ] || fail "malformed owner not unknown"
[ "$(e2e_owner_state "$(e2e_host_id).0.1")" = unknown ] || fail "pid 0 not unknown"
# shellcheck disable=SC2329
state="$(e2e_proc_hidden() { :; }; e2e_owner_state "$dead")"
[ "$state" = unknown ] || fail "missing owner under hidepid not unknown"

# A probe that fails says nothing about the owner.
# shellcheck disable=SC2329
state="$(sed() { return 1; }; e2e_owner_state "$live")"
[ "$state" = unknown ] || fail "unreadable process state not unknown: $state"
# shellcheck disable=SC2329
state="$(sed() { return 1; }; e2e_owner_state "$dead")"
[ "$state" = dead ] || fail "missing process not dead when the read fails: $state"
# shellcheck disable=SC2329
state="$(awk() { return 1; }; e2e_owner_state "$live")"
[ "$state" = unknown ] || fail "unreadable start time not unknown: $state"
# The real mounts probe, with its read failing.
# shellcheck disable=SC1091,SC2329
state="$(. "$HERE/e2e-reap.sh"; grep() { return 2; }; e2e_owner_state "$dead")"
[ "$state" = unknown ] || fail "unreadable /proc/mounts not unknown: $state"

rows() {
    printf '%s\n' "id1|ac-dns-own|$AC_E2E_OWNER" "id2|ac-dns-live|$live" \
        "id3|ac-dns-dead|$dead" "id4|ac-dns-foreign|$foreign" \
        "id5|ac-dns-bad|garbage" "id6|ac-pebble-unlabelled|" "id7|unrelated|"
}
rows > "$TMP/containers"
rows | sed 's/|ac-dns/|ac-net/' > "$TMP/networks"

: > "$TMP/calls"
e2e_reap_dead > "$TMP/out"
removed="$(grep -E '^(rm|network rm) ' "$TMP/calls")"
[ "$removed" = "rm -f id3
network rm id3" ] || fail "startup reap removed: $removed"
for n in ac-dns-live ac-dns-foreign ac-dns-bad ac-pebble-unlabelled ac-net-live; do
    grep -q "left .* $n " "$TMP/out" || fail "$n not reported"
done
if grep -q unrelated "$TMP/out"; then fail "unrelated resource reported"; fi

: > "$TMP/calls"
e2e_reap_own
removed="$(grep -E '^(rm|network rm) ' "$TMP/calls")"
[ "$removed" = "rm -f own-id
network rm own-net-id" ] || fail "own reap removed: $removed"
[ "$(grep -c -- "--filter label=myguard.e2e.owner=$AC_E2E_OWNER\$" "$TMP/calls")" -eq 2 ] \
    || fail "own reap not filtered by this run"

: > "$TMP/calls"
AC_E2E_OWNER="" e2e_reap_own
[ ! -s "$TMP/calls" ] || fail "empty owner still called docker"

echo "e2e-reap-selftest: ok"
