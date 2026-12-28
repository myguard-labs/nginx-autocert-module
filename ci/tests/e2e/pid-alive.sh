#!/usr/bin/env bash
# pid_state PID -- prints live, dead or unknown. `kill -0` also succeeds on a
# zombie (a crashed daemon nothing reaps), so read the state from /proc
# instead: Z and X are dead, as is a process with no /proc entry. A state that
# cannot be read is unknown.
pid_state() {
    local state
    state="$(sed -n 's/^State:[[:space:]]*\(.\).*/\1/p' "/proc/$1/status" 2>/dev/null)" || state=""
    case "$state" in
        Z|X) echo dead ;;
        ?) echo live ;;
        *) if [ -e /proc/self ] && [ ! -e "/proc/$1" ]; then echo dead; else echo unknown; fi ;;
    esac
}

# pid_alive PID -- true only for a process seen to be still running.
pid_alive() {
    [ "$(pid_state "$1")" = live ]
}

# pid_gone PID -- true only for a process known to have exited. Use it to wait
# for a stop: an unknown state is not proof of one.
pid_gone() {
    [ "$(pid_state "$1")" = dead ]
}
