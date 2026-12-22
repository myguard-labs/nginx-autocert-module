#!/usr/bin/env bash
# pid_alive PID -- true only for a process that is still running. `kill -0`
# also succeeds on a zombie (a crashed daemon nothing reaps), so read the
# state from /proc instead: Z and X are dead.
pid_alive() {
    local state
    state="$(sed -n 's/^State:[[:space:]]*\(.\).*/\1/p' "/proc/$1/status" 2>/dev/null || true)"
    [ -n "$state" ] && [ "$state" != Z ] && [ "$state" != X ]
}
