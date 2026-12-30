#!/usr/bin/env bash
#
# Print the highest host port the e2e suite can use, whichever block of ports a
# run gets. shard-selftest.sh compares it with the start of the ephemeral range
# (/proc/sys/net/ipv4/ip_local_port_range, 32768 by default): docker cannot
# publish a port that the kernel gave to an outgoing connection, and then a
# random test fails with "port is already allocated".
#
# The numbers come from run-all.sh itself, which returns early on
# AC_E2E_MAX_PORT_ONLY=1, so they cannot drift from what the suite uses.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export AC_E2E_MAX_PORT_ONLY=1
# run-all.sh insists on these two even when it is only being probed.
export SERVER_BIN="${SERVER_BIN:-/nonexistent}"
export NGX_BUILD_DIR="${NGX_BUILD_DIR:-/nonexistent}"
# shellcheck source=/dev/null
. "$HERE/run-all.sh" >/dev/null

echo $((PORT_START + PORT_LANES * PORT_SIZE - 1))
