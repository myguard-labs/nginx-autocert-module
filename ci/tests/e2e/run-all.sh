#!/usr/bin/env bash
#
# run-all.sh — batched Pebble e2e runner for ONE flavor.
#
# The scripts run one after another against one build. CI divides the suite over
# a few jobs ("shards"); without a shard this runs everything.
#
# Each e2e script owns its own /tmp/ac-<name> prefix with a `trap cleanup EXIT`,
# so sequential execution is safe — no shared state, no cross-test leakage.
#
# Usage: run-all.sh          run the suite
#        run-all.sh --quick  run one task of each kind (QUICK), for a pull request
#        run-all.sh --list   print the name of every task, one per line
#
# Env:
#   SERVER_BIN     path to the built nginx/angie binary (required)
#   NGX_BUILD_DIR  unpacked build dir (required; scripts read it too)
#   FLAVOR         nginx | angie (default: basename of SERVER_BIN)
#   AC_E2E_SHARD   INDEX/COUNT, run only that part of the tasks (default 1/1).
#                  shard.py divides them by the seconds in weights.tsv.
#   AC_E2E_RECORD  file that receives the verdict of each task, for
#                  `shard.py check`
#   AC_E2E_TIMINGS file that receives the seconds of each task
#   AC_E2E_JOBS    tasks at a time (default 1, at most 4)
#
# Several runs can share a host: every run takes its own block of ports (see
# PORT_START below), and names its containers after the run and the shard.
#
# Exit non-zero if ANY script fails; runs them all first and prints a summary
# table at the end.

set -uo pipefail

# Every script below creates its store directory with a plain `mkdir -p`, so
# the mode comes from the AMBIENT umask. The driver refuses a store directory
# that group/other can WRITE (that is what would let another local user plant
# certificate material under it), so on a 0002 umask — a common developer and
# CI-image default — a 0775 store is correctly refused and the suite's result
# would otherwise depend on who runs it.
#
# Pin it here, once, rather than in each of the ~40 scripts. A test that wants
# to assert the driver's behaviour on a deliberately loose directory should
# chmod that directory explicitly rather than rely on the umask.
umask 0022

LIST_ONLY=
QUICK_ONLY=
case "$#:${1:-}" in
    0:) ;;
    1:--quick) QUICK_ONLY=1 ;;
    1:--list) LIST_ONLY=1; SERVER_BIN=none; NGX_BUILD_DIR=none ;;
    *) [ -n "${AC_E2E_MAX_PORT_ONLY:-}" ] || {
           echo "usage: run-all.sh [--quick|--list]" >&2; exit 2; } ;;
esac

SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
NGX_BUILD_DIR="${NGX_BUILD_DIR:?set NGX_BUILD_DIR to the unpacked build dir}"
FLAVOR="${FLAVOR:-$(basename "$SERVER_BIN")}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The ports the scripts ask for, by the name AC_PORT_<base>. The number is only a
# name: set_ports maps all of them into the block of ports this run holds.
PORT_BASES=(
    5001 5002 5021 5998 5999
    8055 8056 8057 8080 8081 8082 8083 8084 8085 8086 8087 8088 8089
    8443 8444 8463 8466 8543
    14000 14001 14011 14013 14014 14021 14031 14037 14041 14042
    14066 14071 14072 14081 14443 14444
    15000 15001 15353 15354 15355 15356 15357 15358
    15453 15455 15456 15463 15465 15466 15473 15475 15483 15487 15489
    15493 15571 15581
    18089 18090 18185 18190 18191
    14090 15590
    14092 15592 18092
    14093 14094 18093
    14095
    14096 18094
)

# shared-store-client.sh counts up from this one, a few hundred at most, so it
# gets the rest of the block instead of a single port.
PORT_COUNTING_BASE=16000

# One run holds one block of PORT_SIZE ports, out of PORT_LANES blocks from
# PORT_START up. All of them are below 32768, where the kernel starts handing out
# ports to outgoing connections: docker cannot publish a port that such a
# connection happens to use, and then a random test fails.
#
# In a block: PORT_TABLES tables of PORT_TABLE_SIZE ports, each with room for all
# of PORT_BASES, then the counting range, then the port that marks the block as
# taken (port-lane.py). Tasks use the tables in turn, so a port that the previous
# task is still releasing does not bother the next one.
PORT_START=20000
PORT_SIZE=1000
PORT_LANES=12
PORT_TABLES=4
PORT_TABLE_SIZE=125
PORT_BLOCK=$PORT_START

# Bases that follow each other stay together, and one port stays free after each
# such group, because many scripts also use the port after their DNS port.
declare -A PORT_INDEX=()
index_ports() {
    local base previous='' next=0
    while read -r base; do
        [ -z "$previous" ] || [ "$base" -eq $((previous + 1)) ] || next=$((next + 1))
        PORT_INDEX[$base]=$next
        next=$((next + 1)); previous=$base
    done < <(printf '%s\n' "${PORT_BASES[@]}" | sort -nu)
    if [ "$next" -ge "$PORT_TABLE_SIZE" ]; then
        echo "::error::PORT_BASES needs $((next + 1)) ports, a table has $PORT_TABLE_SIZE" >&2
        return 1
    fi
}
index_ports || exit 1

set_ports() {   # set_ports <slot>
    local base table=$((PORT_BLOCK + $1 % PORT_TABLES * PORT_TABLE_SIZE))
    for base in "${PORT_BASES[@]}"; do
        export "AC_PORT_${base}=$((table + PORT_INDEX[$base]))"
    done
    export "AC_PORT_${PORT_COUNTING_BASE}=$((PORT_BLOCK + PORT_TABLES * PORT_TABLE_SIZE))"
}

# Run tag: identifies this job to distinguish it from concurrent sibling jobs
# sharing a self-hosted runner. Used in container/network names to prevent one
# job's cleanup from killing another job's live resources. Format: GITHUB_RUN_ID
# (set by GitHub Actions) or local+PID for local test runs, then the shard.
AC_E2E_SHARD="${AC_E2E_SHARD:-1/1}"
[ -z "$QUICK_ONLY" ] || AC_E2E_SHARD=1/1
if ! [[ "$AC_E2E_SHARD" =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] ||
   [ "${BASH_REMATCH[1]}" -gt "${BASH_REMATCH[2]}" ]; then
    echo "::error::AC_E2E_SHARD must be INDEX/COUNT such as 1/3, not '$AC_E2E_SHARD'" >&2
    exit 2
fi
SHARD_INDEX="${BASH_REMATCH[1]}"
SHARD_COUNT="${BASH_REMATCH[2]}"
AC_E2E_RUN_TAG="${GITHUB_RUN_ID:-local$$}-${QUICK_ONLY:+q}s${SHARD_INDEX}"
export AC_E2E_RUN_TAG

# The Pebble e2e suite, in a sensible order (cheap config/lint first, heavy
# issuance later). Each entry:
#   <script>[:sudo]
# sudo means the test binds a privileged port (:80) or needs root for the store
# and the unprivileged runner must elevate. Harmless to over-request; scripts
# that don't need it ignore it.
SCRIPTS=(
  config-rejects.sh
  zero-config.sh:sudo
  challenge-fallback.sh:sudo
  quic-seed.sh                    # http_v3 builds only; else skips
  pqc-policy.sh
  coexist-native-acme.sh:sudo     # angie-only; self-detects + skips on nginx
  acme-directory.sh
  eab-account.sh
  mock-account-key.sh
  ipv4-directory.sh
  ipv4-issue.sh
  ipv6-directory.sh
  acme-connect-af-fallback.sh
  account-migration.sh
  dns01-order.sh
  dns01-exec-hook.sh
  mock-dns-hook-timeout-reset.sh:sudo
  wildcard-issue.sh
  wildcard-shared.sh
  runtime-issue.sh
  runtime-pending-recovery.sh
  runtime-renewal-serving.sh
  runtime-scheduler.sh
  runtime-reload-path.sh
  callback-cycle.sh
  runtime-zero-static-names.sh
  runtime-ttl-gc.sh
  multi-ca-grouping.sh
  multi-ca-srv-scope.sh
  multi-ca.sh:sudo
  multi-ca-contact.sh:sudo
  single-process-reload.sh
  worker-cache-reload.sh
  reload-inflight.sh
  reload-inflight-overlap.sh
  tls-alpn-issue.sh
  rsa-issue.sh
  dual-cert-serve.sh
  dual-cert-issue.sh:sudo
  order-authz.sh:sudo
  renewal.sh:sudo
  backoff.sh:sudo
  retry-after.sh:sudo
  mock-400-repoll.sh:sudo
  mock-finalize-ready.sh:sudo
  key-type-fallback.sh
  mock-download-400-retry.sh:sudo
  mock-order-poll-retry.sh:sudo
  mock-dns-fake-peer.sh:sudo
  mock-freshness-wrong-domain.sh:sudo
  mock-origin-pin.sh:sudo
  mock-account-backoff.sh
  mock-account-lost.sh
  store-certbot.sh:sudo
  store-symlink-swap.sh:sudo
  metrics-endpoint.sh
  shared-store-client.sh          # needs redis-server
  shared-store.sh:sudo
  shared-store-challenge.sh:sudo
)

# These use the real ports 80 or 443 of the host, so only one of them can run on a
# host at a time. port-lane.py makes the others wait.
REAL_PORT_SCRIPTS=(zero-config.sh challenge-fallback.sh shared-store-challenge.sh)
REAL_PORT_LOCK=19999

# cert-validate-reject.sh exercises one rejection fixture per CERT_CASE; run all
# of them. Always sudo (root-owned store).
CERT_CASES=(key-mismatch expired future wrong-san untrusted-chain intermediate-anchor)

# One task of each kind: configuration, the three challenge types, the serve path,
# the certificate stores and a reload. Together about two minutes.
QUICK=(
  config-rejects.sh
  pqc-policy.sh
  order-authz.sh
  tls-alpn-issue.sh
  runtime-issue.sh
  dual-cert-serve.sh
  store-certbot.sh
  worker-cache-reload.sh
  single-process-reload.sh
  "cert-validate-reject.sh [wrong-san]"
)

# Every task the suite declares. The shards divide this list, before anything
# looks at the disk, so that a missing script fails in the shard that has it.
list_tasks() {
    printf '%s\n' "${SCRIPTS[@]%%:*}"
    printf 'cert-validate-reject.sh [%s]\n' "${CERT_CASES[@]}"
}
if [ -n "$LIST_ONLY" ]; then
    list_tasks
    exit 0
fi

# max-port.sh and shard-selftest.sh source this file to use the port data above.
# Hand control back before we touch docker or run a single test.
if [ -n "${AC_E2E_MAX_PORT_ONLY:-}" ]; then
    return 0
fi

# The rm -rf guard every script relies on must itself work before any script
# runs; a broken guard is a suite failure, not a skipped check.
bash "$HERE/prefix-guard-selftest.sh" >/dev/null || {
    echo "prefix-guard-selftest.sh failed; refusing to run the suite" >&2
    exit 1
}

# Likewise the static guard, the Docker cleanup's ownership rules, and the
# division over shards and ports.
for check in e2e-guard.sh e2e-reap-selftest.sh shard-selftest.sh \
    magnolia-origin-selftest.sh magnolia-handshake-selftest.sh; do
    out="$(bash "$HERE/$check" 2>&1)" || {
        printf '%s\n' "$out" >&2
        echo "$check failed; refusing to run the suite" >&2
        exit 1
    }
done

PASS=(); FAIL=(); SKIP=()
# "<verdict>\t<seconds>\t<label>" for AC_E2E_RECORD.
RESULTS=()

# Per-script wall-clock, as "<seconds>\t<label>" rows. Recorded for every script
# including failures: a script that fails slowly is exactly the one worth seeing.
# Written to $AC_E2E_TIMINGS as a TSV when that is set, so CI can keep it as an
# artifact instead of making the next reader re-derive it from a log.
DURATIONS=()

run_one() {
    local label="$1"; shift
    local slot="$1"; shift
    local safe_label="${label//[^A-Za-z0-9_.-]/-}"
    set_ports "$slot"
    AC_E2E_PREFIX="/tmp/ac-${FLAVOR}-${AC_E2E_RUN_TAG}-$(printf '%02d' "$slot")-${safe_label}"
    export AC_E2E_PREFIX
    echo "e2e ${FLAVOR}: ${label}: AC_PORT_8080=${AC_PORT_8080} AC_PORT_14000=${AC_PORT_14000} AC_PORT_15000=${AC_PORT_15000}"
    echo "e2e ${FLAVOR}: ${label}: PREFIX=${AC_E2E_PREFIX}"
    echo "::group::e2e ${FLAVOR}: ${label}"
    local rc=0 started=$SECONDS
    "$@" || rc=$?
    local elapsed=$((SECONDS - started))
    echo "::endgroup::"
    DURATIONS+=("${elapsed}	${label}")
    if [ "$rc" -eq 0 ]; then
        echo "✓ ${label} (${elapsed}s)"
        PASS+=("$label"); RESULTS+=("pass	${elapsed}	${label}")
    elif [ "$rc" -eq 77 ]; then
        # 77 = the automake convention for "this test does not apply here"
        # (a capability the build genuinely lacks), as opposed to 0 "it
        # passed" or anything else "it failed". A script that exits 0 to
        # opt out is indistinguishable from one that ran and passed, which
        # is how a suite silently stops testing what it claims to.
        echo "- ${label} skipped (${elapsed}s)"
        SKIP+=("$label (not applicable)"); RESULTS+=("skip	${elapsed}	${label}")
    else
        echo "::error::e2e ${FLAVOR}: ${label} failed (exit ${rc}, ${elapsed}s)"
        FAIL+=("$label"); RESULTS+=("fail	${elapsed}	${label}")
    fi
}

invoke() {   # invoke <use_sudo> <script-abs> [extra env KEY=VAL ...]
    local use_sudo="$1" script="$2"; shift 2
    local env_kv=("SERVER_BIN=$SERVER_BIN" "NGX_BUILD_DIR=$NGX_BUILD_DIR" \
                  "AC_E2E_RUN_TAG=$AC_E2E_RUN_TAG" \
                  "AC_E2E_OWNER=${AC_E2E_OWNER:-}" \
                  "PREFIX=$AC_E2E_PREFIX" "$@")
    local name
    while IFS='=' read -r name _; do
        case "$name" in
            AC_PORT_*) env_kv+=("$name=${!name}") ;;
        esac
    done < <(env)
    local command=(env "${env_kv[@]}" bash "$script")
    [ "$use_sudo" != sudo ] || command=(sudo "${command[@]}")
    case " ${REAL_PORT_SCRIPTS[*]} " in
        *" ${script##*/} "*)
            python3 "$HERE/port-lane.py" exclusive --port "$REAL_PORT_LOCK" \
                -- "${command[@]}" ;;
        *) "${command[@]}" ;;
    esac
}

# Self-hosted runners persist Docker state across job runs, and several jobs
# share one daemon. Label everything this run creates, clear leftovers only of
# runs that are provably dead (e2e-reap.sh), and report the rest.
# shellcheck source=ci/tests/e2e/e2e-reap.sh
. "$HERE/e2e-reap.sh"
AC_E2E_OWNER="$(e2e_owner $$)" || AC_E2E_OWNER=""
export AC_E2E_OWNER
e2e_reap_dead
trap e2e_reap_own EXIT

chmod +x "$SERVER_BIN" 2>/dev/null || true

# Build the task list first (label, sudo mode, path, extra env), so the runner
# below can be a plain pool over a flat array instead of two near-identical
# loops. Skips are decided here, before any slot is spent on them.
TASK_LABEL=(); TASK_MODE=(); TASK_PATH=(); TASK_ENV=()
MISSING=()

if [ -n "$QUICK_ONLY" ]; then
    MINE="$(printf '%s\n' "${QUICK[@]}")"
else
    MINE="$(list_tasks | python3 "$HERE/shard.py" plan "$AC_E2E_SHARD" "$HERE/weights.tsv")" || {
        echo "cannot divide the suite; refusing to run it" >&2
        exit 1
    }
fi
mine() { grep -qxF -e "$1" <<< "$MINE"; }

for entry in "${SCRIPTS[@]}"; do
    script="${entry%%:*}"
    mode="${entry#"$script"}"; mode="${mode#:}"   # "sudo" or ""
    path="$HERE/$script"
    mine "$script" || continue
    if [ ! -f "$path" ]; then
        # A script named in SCRIPTS that is not on disk is a BUG in the suite
        # (renamed, deleted, or a typo), not a condition to skip past: the
        # suite would report green while silently testing less than it
        # declares. A genuinely inapplicable test exits 77 from inside the
        # script; it never goes missing.
        echo "::error::e2e script declared in SCRIPTS but not found: $script"
        MISSING+=("$script")
        continue
    fi
    TASK_LABEL+=("$script"); TASK_MODE+=("${mode:-nosudo}")
    TASK_PATH+=("$path");    TASK_ENV+=("")
done

# cert-validate-reject: one run per fixture case.
cvr="$HERE/cert-validate-reject.sh"
for case in "${CERT_CASES[@]}"; do
    label="cert-validate-reject.sh [$case]"
    mine "$label" || continue
    if [ ! -f "$cvr" ]; then
        echo "::error::e2e script declared but not found: $label"
        MISSING+=("$label")
        continue
    fi
    TASK_LABEL+=("$label"); TASK_MODE+=("sudo")
    TASK_PATH+=("$cvr");    TASK_ENV+=("CERT_CASE=$case")
done
for label in "${MISSING[@]}"; do RESULTS+=("missing	0	$label"); done

# Tasks at a time. More than one is possible because each slot has its own table
# of ports, but CI stays at 1: several tests assert on timing, and nobody has
# measured them next to each other. Slots come from a free list, so AC_E2E_JOBS
# can be at most PORT_TABLES.
JOBS="${AC_E2E_JOBS:-1}"
case "$JOBS" in ''|*[!0-9]*|0) JOBS=1 ;; esac
[ "$JOBS" -gt "$PORT_TABLES" ] && JOBS=$PORT_TABLES
[ "$JOBS" -gt "${#TASK_LABEL[@]}" ] && JOBS="${#TASK_LABEL[@]}"

# PASS/FAIL/DURATIONS are appended by run_one. Under `&` that runs in a subshell,
# where those appends are invisible to the parent - a lost FAIL would turn a red
# suite green. Each task therefore writes its own result file and the parent
# folds them in after wait.
RESULT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ac-e2e-results-XXXXXX")"
trap 'rm -rf "$RESULT_DIR"; e2e_reap_own' EXIT

# Take a block of ports, and keep it until this shell ends. The shards of one run
# start at neighbouring blocks. A block that another run holds, or in which
# anything else listens, is passed over here, before the first test.
exec {lane_fd}< <(exec python3 "$HERE/port-lane.py" claim --owner $$ \
    --first "$(( ${GITHUB_RUN_ID:-$$} * SHARD_COUNT + SHARD_INDEX - 1 ))" \
    --start "$PORT_START" --size "$PORT_SIZE" --lanes "$PORT_LANES")
PORT_BLOCK=
read -r PORT_BLOCK <&"$lane_fd"
exec {lane_fd}<&-
if [ -z "$PORT_BLOCK" ]; then
    echo "::error::e2e ${FLAVOR}: no free block of ports; refusing to run the suite"
    exit 1
fi

echo "e2e ${FLAVOR}: shard ${AC_E2E_SHARD}, ${#TASK_LABEL[@]} tasks, AC_E2E_JOBS=${JOBS}," \
     "ports ${PORT_BLOCK}-$((PORT_BLOCK + PORT_SIZE - 1))"

if [ "$JOBS" -eq 1 ]; then
    # Sequential: no subshell, so run_one's arrays are the real ones. Kept as a
    # distinct path so the default behaviour is exactly what it always was.
    slot=0
    for i in "${!TASK_LABEL[@]}"; do
        run_one "${TASK_LABEL[$i]}" "$slot" \
            invoke "${TASK_MODE[$i]}" "${TASK_PATH[$i]}" ${TASK_ENV[$i]:+"${TASK_ENV[$i]}"}
        slot=$((slot + 1))
    done
else
    # Worker pool: at most JOBS live tasks, each pinned to a recycled slot.
    declare -A SLOT_OF_PID=()
    free_slots=(); for ((s = 0; s < JOBS; s++)); do free_slots+=("$s"); done

    reap_one() {
        local pid
        wait -n -p pid 2>/dev/null || true
        [ -n "${pid:-}" ] || return 0
        free_slots+=("${SLOT_OF_PID[$pid]}")
        unset "SLOT_OF_PID[$pid]"
    }

    for i in "${!TASK_LABEL[@]}"; do
        while [ "${#free_slots[@]}" -eq 0 ]; do reap_one; done
        slot="${free_slots[0]}"; free_slots=("${free_slots[@]:1}")
        (
            run_one "${TASK_LABEL[$i]}" "$slot" \
                invoke "${TASK_MODE[$i]}" "${TASK_PATH[$i]}" ${TASK_ENV[$i]:+"${TASK_ENV[$i]}"}
            # Subshell: report the verdict through the filesystem.
            #
            # The VERDICT is written, not the fail-count. Folding on
            # "${#FAIL[@]}" alone cannot represent a skip: a task that exits
            # 77 leaves FAIL empty and would be folded back as a PASS -- the
            # exact "opting out is indistinguishable from passing" bug the
            # 77 convention exists to prevent, reintroduced on the
            # concurrent path only.
            if   [ "${#FAIL[@]}" -gt 0 ]; then verdict=fail
            elif [ "${#SKIP[@]}" -gt 0 ]; then verdict=skip
            else                               verdict=pass
            fi
            printf '%s\t%s\t%s\n' "$verdict" "${DURATIONS[0]%%	*}" "${TASK_LABEL[$i]}" \
                > "$RESULT_DIR/$i"
        ) &
        SLOT_OF_PID[$!]="$slot"
    done
    while [ "${#SLOT_OF_PID[@]}" -gt 0 ]; do reap_one; done

    # Fold the per-task verdicts back into the parent's arrays. A task whose
    # result file is missing (killed, disk full, subshell died before the write)
    # counts as a FAILURE, never as a pass - silence must not read as success.
    PASS=(); FAIL=(); SKIP=(); DURATIONS=()
    # RESULTS holds only the missing scripts here: run_one ran in subshells.
    for i in "${!TASK_LABEL[@]}"; do
        if [ ! -s "$RESULT_DIR/$i" ]; then
            echo "::error::e2e ${FLAVOR}: ${TASK_LABEL[$i]} produced no result (worker died?)"
            FAIL+=("${TASK_LABEL[$i]} (no result)")
            RESULTS+=("fail	0	${TASK_LABEL[$i]}")
            continue
        fi
        extra=
        IFS=$'\t' read -r verdict secs label extra < "$RESULT_DIR/$i"
        # A recognised verdict is not enough: a worker killed mid-write can
        # leave a file holding just "pass" with no duration and no label,
        # which would otherwise be folded in as a passing test under a blank
        # name. Require the WHOLE record -- verdict, numeric duration, label,
        # one line and no further field -- before the verdict is trusted.
        if [ -n "$extra" ] || [ "$(wc -l < "$RESULT_DIR/$i")" -ne 1 ] ||
           [ "$(grep -c '' "$RESULT_DIR/$i")" -ne 1 ] ||
           [ -z "$secs" ] || [ -z "$label" ] || case "$secs" in
                                                    ''|*[!0-9]*) true ;;
                                                    *) false ;;
                                                esac
        then
            echo "::error::e2e ${FLAVOR}: ${TASK_LABEL[$i]} wrote an incomplete result record"
            FAIL+=("${TASK_LABEL[$i]} (incomplete result)")
            RESULTS+=("fail	0	${TASK_LABEL[$i]}")
            continue
        fi
        DURATIONS+=("${secs}	${label}")
        # Anything that is not a recognised verdict counts as a FAILURE:
        # a corrupt or truncated result file must never read as success.
        case "$verdict" in
            pass) PASS+=("$label") ;;
            skip) SKIP+=("$label (not applicable)") ;;
            fail) FAIL+=("$label") ;;
            *)    FAIL+=("$label (unreadable result)"); verdict=fail ;;
        esac
        RESULTS+=("${verdict}	${secs}	${label}")
    done
fi

echo
echo "==================== e2e summary (${FLAVOR}) ===================="
printf 'passed:  %d\n' "${#PASS[@]}"
printf 'failed:  %d\n' "${#FAIL[@]}"
printf 'skipped: %d\n' "${#SKIP[@]}"
printf 'missing: %d\n' "${#MISSING[@]}"
if [ "${#FAIL[@]}" -gt 0 ]; then
    printf '  FAIL: %s\n' "${FAIL[@]}"
fi
if [ "${#SKIP[@]}" -gt 0 ]; then
    printf '  SKIP: %s\n' "${SKIP[@]}"
fi
if [ "${#MISSING[@]}" -gt 0 ]; then
    printf '  MISSING: %s\n' "${MISSING[@]}"
fi

# Slowest-first, because the only actionable question here is "what is the long
# pole". Sequential total is the current wall-clock floor for this job; any
# sharding or concurrency work is measured against it.
if [ "${#DURATIONS[@]}" -gt 0 ]; then
    echo
    echo "---- per-script wall-clock (${FLAVOR}), slowest first ----"
    printf '%s\n' "${DURATIONS[@]}" | sort -rn | awk -F'\t' '
        { total += $1; printf "  %5ds  %s\n", $1, $2 }
        END { printf "  ------\n  %5ds  TOTAL (%d scripts, sequential)\n", total, NR }'
    if [ -n "${AC_E2E_TIMINGS:-}" ]; then
        printf '%s\n' "${DURATIONS[@]}" | sort -rn > "$AC_E2E_TIMINGS"
        echo "  timings TSV: $AC_E2E_TIMINGS"
    fi
fi
echo "================================================================"

# Written last and in one move: a run that was cut short leaves no record, and
# `shard.py check` then fails.
if [ -n "${AC_E2E_RECORD:-}" ]; then
    if ! {
        printf 'shard\t%d\t%d\n' "$SHARD_INDEX" "$SHARD_COUNT"
        [ "${#RESULTS[@]}" -eq 0 ] || printf '%s\n' "${RESULTS[@]}"
    } > "$AC_E2E_RECORD.tmp" || ! mv "$AC_E2E_RECORD.tmp" "$AC_E2E_RECORD"; then
        echo "::error::cannot write $AC_E2E_RECORD"
        exit 1
    fi
fi

# A declared-but-absent script fails the suite just like a failing one: it
# means the suite ran less than it says it runs.
[ "${#FAIL[@]}" -eq 0 ] && [ "${#MISSING[@]}" -eq 0 ]
