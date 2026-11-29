#!/usr/bin/env bash
# Wait for the local mock CA without inheriting the runner's proxy settings.
wait_for_mock_ca() {
    local host=$1 port=$2 ca=$3 pid=$4 mode=$5 attempt rc=0 category state
    local -a tls=()
    if [ "$mode" = insecure ]; then
        tls=(-k)
    fi
    for attempt in $(seq 1 30); do
        if curl -sf "${tls[@]}" --connect-timeout 2 --max-time 3 --noproxy '*' --resolve "${host}:${port}:127.0.0.1" \
            --cacert "$ca" "https://${host}:${port}/dir" >/dev/null 2>&1; then
            return 0
        else
            rc=$?
        fi
        if [ "$attempt" != 30 ]; then sleep 0.5; fi
    done
    case $rc in
        7) category=connection ;;
        22) category=http ;;
        28) category=timeout ;;
        35|51|58|60|77|83|90|91) category=tls ;;
        *) category=other ;;
    esac
    if kill -0 "$pid" 2>/dev/null; then state=alive; else state=dead; fi
    echo "::error::mock CA ${host}:${port} did not come up (curl exit=$rc category=$category mock_pid=$pid state=$state)" >&2
    return 1
}
