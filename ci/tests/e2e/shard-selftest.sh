#!/usr/bin/env bash
# Tests how run-all.sh divides the suite over shards (shard.py) and the host
# ports over runs (port-lane.py). Run by run-all.sh before the suite.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/ac-shard-selftest-XXXXXX")"
pids=()
cleanup() {
    [ "${#pids[@]}" -eq 0 ] || kill "${pids[@]}" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

die() { echo "FAIL: $*" >&2; exit 1; }
lane() { python3 "$here/port-lane.py" "$@"; }

# --- ports: claims, on a range of its own. Two self-tests on one host would
# disturb each other, so this part holds a lock (see the end of the file).
if [ "${1:-}" = ports ]; then
    start=19000 size=10 lanes=3
    claim() {   # claim <owner> <output> [first]: in the background
        lane claim --owner "$1" --first "${3:-0}" --start $start --size $size \
            --lanes $lanes > "$2" 2> "$2.err" &
        pids+=("$!"); claimer=$!
        for _ in $(seq 100); do
            [ ! -s "$2" ] && kill -0 "$claimer" 2>/dev/null || return 0
            sleep 0.1
        done
    }
    expect() { [ "$(cat "$1")" = "$2" ] || die "$3: got '$(cat "$1" "$1.err")', expected $2"; }

    sleep 300 & owner=$!; pids+=("$owner")
    claim "$owner" "$work/a"; expect "$work/a" 19000 "first claim"
    first=$claimer
    claim $$ "$work/b"; expect "$work/b" 19010 "same block, already held"
    # The third block is free but for one listener in the middle.
    python3 -c 'import socket, sys, time
s = socket.socket(); s.bind(("127.0.0.1", 19025)); s.listen()
open(sys.argv[1], "w").write("up"); time.sleep(300)' "$work/up" &
    pids+=("$!")
    for _ in $(seq 100); do [ -s "$work/up" ] && break; sleep 0.1; done
    [ -s "$work/up" ] || die "the listener did not start"
    claim $$ "$work/c" 2; expect "$work/c" "" "no free block"
    grep -q '\[19025\] in use' "$work/c.err" || die "the busy port was not seen"
    ! wait "$claimer" || die "a claim without a free block succeeded"

    kill "$owner"; wait "$first" || die "the claim ended badly after its owner"
    claim $$ "$work/d"; expect "$work/d" 19000 "block of a dead owner"

    # Two runs of three shards whose run IDs lead to the same first block.
    start=19100 lanes=12
    for i in 0 1 2 3 4 5; do claim $$ "$work/run$i" $((i % 3)); done
    [ "$(cat "$work"/run[0-5] | sort | tr '\n' ' ')" = \
        "19100 19110 19120 19130 19140 19150 " ] ||
        die "two runs of three shards share a block: $(cat "$work"/run[0-5])"

    floor="$(cut -f1 /proc/sys/net/ipv4/ip_local_port_range)"
    ! lane claim --owner $$ --first 0 --start $((floor - 5)) --size 10 --lanes 1 \
        > "$work/e" 2>&1 || die "a block in the ephemeral range was given out"

    # The lock for the real ports: one holder, and the status of the command.
    rc=0; lane exclusive --port 19030 -- sh -c 'exit 77' || rc=$?
    [ "$rc" -eq 77 ] || die "exclusive returned $rc, expected 77"
    rc=0
    lane exclusive --port 19030 -- python3 "$here/port-lane.py" \
        exclusive --port 19030 --wait 0.2 -- touch "$work/both" > "$work/f" || rc=$?
    [ "$rc" -eq 1 ] && [ ! -e "$work/both" ] || die "two holders of one lock"
    exit 0
fi

# --- division
bash "$here/run-all.sh" --list > "$work/tasks"
total="$(wc -l < "$work/tasks")"
[ "$total" -gt 50 ] || die "run-all.sh --list prints only $total tasks"
plan() { python3 "$here/shard.py" plan "$1" "${2:-$here/weights.tsv}" 2>> "$work/log"; }

divide() {   # divide <task list> <count> [weights]: every task in one shard
    local i; : > "$work/all"
    for ((i = 1; i <= $2; i++)); do
        plan "$i/$2" "${3:-}" < "$1" > "$work/one"
        [ -s "$work/one" ] || die "shard $i/$2 is empty"
        cat "$work/one" >> "$work/all"
    done
    diff <(sort "$1") <(sort "$work/all") > "$work/diff" ||
        die "$2 shards do not hold every task once: $(cat "$work/diff")"
}
for count in 1 2 3 5; do divide "$work/tasks" "$count"; done
diff "$work/tasks" <(plan 1/1 < "$work/tasks") || die "1/1 changes the order"

# A script without a weight, and a weight without a script.
{ cat "$work/tasks"; echo brand-new.sh; } > "$work/more"
{ cat "$here/weights.tsv"; printf '9\tgone.sh\n'; } > "$work/weights"
: > "$work/log"
divide "$work/more" 3 "$work/weights"
grep -q 'no weight for brand-new.sh' "$work/log" || die "missing weight not reported"
grep -q 'weight for unknown task gone.sh' "$work/log" || die "stale weight not reported"
for bad in 0/3 4/3 3 a/b; do
    ! plan "$bad" < "$work/tasks" > "$work/one" || die "shard $bad was accepted"
done

# --- records
record() {   # record <index> <count>
    printf 'shard\t%d\t%d\n' "$1" "$2"
    plan "$1/$2" < "$work/tasks" | sed 's/^/pass\t1\t/'
}
check() { python3 "$here/shard.py" check "$@" < "$work/tasks" > "$work/out" 2>&1; }
for i in 1 2 3; do record "$i" 3 > "$work/r$i"; done
check "$work"/r[123] || die "good records refused: $(cat "$work/out")"
refuse() {   # refuse <what> <expected message> <records...>
    local what="$1" want="$2"; shift 2
    ! check "$@" || die "accepted: $what"
    grep -qF -e "$want" "$work/out" || die "$what: unexpected $(cat "$work/out")"
}
task="$(tail -1 "$work/r2" | cut -f3)"
sed '$d' "$work/r2" > "$work/bad"
refuse "a missing task" "$task: ran in no shard" "$work/r1" "$work/bad" "$work/r3"
{ cat "$work/r1"; tail -1 "$work/r2"; } > "$work/bad"
refuse "a task that ran twice" "$task: ran 2 times" "$work/bad" "$work/r2" "$work/r3"
{ cat "$work/r1"; printf 'pass\t1\tstray.sh\n'; } > "$work/bad"
refuse "an unknown task" "stray.sh: unknown task" "$work/bad" "$work/r2" "$work/r3"
for verdict in fail missing; do
    sed "\$s/^pass/$verdict/" "$work/r2" > "$work/bad"
    refuse "a $verdict task" "$task: $verdict" "$work/r1" "$work/bad" "$work/r3"
done
refuse "a missing record" "shard 2/3 has 0 records" "$work/r1" "$work/r3"
refuse "a double record" "shard 1/3 has 2 records" "$work/r1" "$work"/r[123]
refuse "no records" "no shard record"
: > "$work/bad"
refuse "an empty record" "not a shard record" "$work/r1" "$work/bad" "$work/r3"

# --- the workflow: 1..N shards, and the same names in the list of expected checks
flow="$root/.github/workflows/build-test.yml"
if [ -f "$flow" ]; then
    shards="$(sed -n '/^  e2e:$/,/^  e2e-check:$/s/^        shard: \[\(.*\)\]$/\1/p' "$flow" | tr -d ,)"
    count="$(wc -w <<< "$shards")"
    [ "$count" -gt 0 ] && [ "$shards" = "$(seq -s ' ' "$count")" ] ||
        die "e2e matrix is '$shards'"
    names="$(grep -oE '\[nginx [0-9]+/[0-9]+\]' "$root/ci/tools/dependabot_automerge.py" || true)"
    [ "$names" = "$(for i in $shards; do echo "[nginx $i/$count]"; done)" ] ||
        die "dependabot_automerge.py expects other e2e shards: $names"
fi

# --- ports: every block and table that run-all.sh can hand out
(
    export AC_E2E_MAX_PORT_ONLY=1 SERVER_BIN=none NGX_BUILD_DIR=none
    set +u
    # shellcheck source=ci/tests/e2e/run-all.sh
    . "$here/run-all.sh"
    for ((block = 0; block < PORT_LANES; block++)); do
        PORT_BLOCK=$((PORT_START + block * PORT_SIZE))
        for ((slot = 0; slot < PORT_TABLES; slot++)); do
            set_ports "$slot"
            for base in "${PORT_BASES[@]}"; do
                name="AC_PORT_$base"; echo "$block ${!name}"
            done
            name="AC_PORT_$PORT_COUNTING_BASE"
        done
        # The counting range starts after the last table and is wide enough.
        [ "${!name}" -eq $((PORT_BLOCK + PORT_TABLES * PORT_TABLE_SIZE)) ] &&
            [ $((PORT_BLOCK + PORT_SIZE - 1 - ${!name})) -ge 400 ] ||
            die "no room for the counting range"
    done > "$work/ports"
    awk -v start="$PORT_START" -v size="$PORT_SIZE" -v used=$((PORT_TABLES * PORT_TABLE_SIZE)) '
        seen[$2]++ { print "port " $2 " given out twice"; bad = 1 }
        { at = $2 - start - $1 * size
          if (at < 0 || at >= used) { print "port " $2 " outside block " $1; bad = 1 } }
        END { exit bad || NR == 0 }' "$work/ports" || die "port tables overlap"
    set_ports 0
    # A script adds 1 to its DNS port: that is the next base, or a port nobody has.
    for base in "${PORT_BASES[@]}"; do
        name="AC_PORT_$base"; next="AC_PORT_$((base + 1))"
        case " ${PORT_BASES[*]} " in
            *" $((base + 1)) "*) [ "${!next}" -eq $((${!name} + 1)) ] ||
                die "$base and $((base + 1)) are not neighbours" ;;
            *) ! grep -q " $((${!name} + 1))\$" "$work/ports" ||
                die "the port after $base is in use" ;;
        esac
    done
    # Every name a script uses exists.
    while read -r name; do
        [ -n "${!name:-}" ] || die "$name is not in PORT_BASES"
    done < <(grep -ohE 'AC_PORT_[0-9]+' "$here"/*.sh "$here"/*.py | sort -u)
)
floor="$(cut -f1 /proc/sys/net/ipv4/ip_local_port_range)"
max="$(bash "$here/max-port.sh")"
[ "$max" -lt "$floor" ] ||
    die "the suite uses ports up to $max, the ephemeral range starts at $floor"

lane exclusive --port 19998 -- bash "$here/shard-selftest.sh" ports

echo "shard-selftest: OK ($total tasks)"
