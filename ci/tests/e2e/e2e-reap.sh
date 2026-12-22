#!/usr/bin/env bash
# Ownership-aware cleanup of e2e containers and networks. The Docker daemon is
# shared, so only two things are ever removed: resources labelled with this run,
# and resources labelled with a run that is provably dead. Anything else is
# reported and left in place.
#
# The owner label is <boot id>.<pid namespace>.<pid>.<start time> of run-all.sh.

# shellcheck source=ci/tests/e2e/pid-alive.sh
. "$(dirname "${BASH_SOURCE[0]}")/pid-alive.sh"

E2E_LABEL=myguard.e2e.owner

# Start time of a process, in clock ticks since boot (/proc/PID/stat field 22).
e2e_start_time() {
    local stat
    stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
    stat="${stat##*) }"
    awk '{print $20}' <<< "$stat"
}

e2e_host_id() {
    local boot ns
    boot="$(cat /proc/sys/kernel/random/boot_id)" || return 1
    ns="$(readlink /proc/self/ns/pid)" || return 1
    printf '%s.%s\n' "$boot" "${ns//[!0-9]/}"
}

e2e_owner() {
    local host start
    host="$(e2e_host_id)" && start="$(e2e_start_time "$1")" || return 1
    printf '%s.%s.%s\n' "$host" "$1" "$start"
}

# With hidepid, a missing /proc/PID can be a live process, even for root (a
# container root without ptrace).
e2e_proc_hidden() {
    grep -q ' /proc proc .*hidepid=' /proc/mounts
}

# Prints live, dead or unknown. Another boot or PID namespace is unknown: the
# pid cannot be looked up from here. So is any probe that fails.
e2e_owner_state() {
    local boot ns pid start host hidden=0 state now
    IFS=. read -r boot ns pid start <<< "$1"
    host="$(e2e_host_id)" || { echo unknown; return; }
    case "$pid" in ''|0*|*[!0-9]*) echo unknown; return ;; esac
    case "$start" in ''|*[!0-9]*) echo unknown; return ;; esac
    # Only "no match" (1) shows that /proc hides nothing; 2 is a read error.
    e2e_proc_hidden || hidden=$?
    if [ "$boot.$ns" != "$host" ] || [ "$hidden" -ne 1 ]; then
        echo unknown
        return
    fi
    state="$(pid_state "$pid")"
    if [ "$state" != live ]; then
        echo "$state"
    elif now="$(e2e_start_time "$pid")" && [[ "$now" =~ ^[0-9]+$ ]]; then
        if [ "$now" = "$start" ]; then echo live; else echo dead; fi
    else
        # The process may have exited since its state was read.
        state="$(pid_state "$pid")"
        if [ "$state" = dead ]; then echo dead; else echo unknown; fi
    fi
}

# e2e_reap_kind container|network: reads "id|name|owner" rows on stdin. Removes
# by id, so a name that is taken over after the listing is not touched.
e2e_reap_kind() {
    local kind="$1" id name owner state
    local -a remove=(docker rm -f)
    [ "$kind" = container ] || remove=(docker network rm)
    while IFS='|' read -r id name owner; do
        if [ -z "$owner" ]; then
            # Unlabelled: report names that look like ours, never remove.
            case "$name" in
                ac-*|acalpn-*|acdual-*|acip4-*|acmet-*|acrsa-*)
                    echo "e2e reap: left $kind $name (no owner label)" ;;
            esac
            continue
        fi
        [ "$owner" != "${AC_E2E_OWNER:-}" ] || continue
        state="$(e2e_owner_state "$owner")"
        if [ "$state" = dead ]; then
            echo "e2e reap: removing $kind $name (its run is dead)"
            "${remove[@]}" "$id" >/dev/null 2>&1 \
                || echo "e2e reap: could not remove $kind $name"
        else
            echo "e2e reap: left $kind $name (owner $state)"
        fi
    done
}

e2e_reap_dead() {
    local fmt="{{.Label \"$E2E_LABEL\"}}"
    docker ps -a --no-trunc --format "{{.ID}}|{{.Names}}|$fmt" | e2e_reap_kind container
    docker network ls --no-trunc --format "{{.ID}}|{{.Name}}|$fmt" | e2e_reap_kind network
}

# Remove whatever this run still has; a killed script skips its own trap.
e2e_reap_own() {
    [ -n "${AC_E2E_OWNER:-}" ] || return 0
    local filter="label=$E2E_LABEL=$AC_E2E_OWNER" id
    for id in $(docker ps -aq --filter "$filter"); do
        docker rm -f "$id" >/dev/null 2>&1 || true
    done
    for id in $(docker network ls -q --filter "$filter"); do
        docker network rm "$id" >/dev/null 2>&1 || true
    done
}
