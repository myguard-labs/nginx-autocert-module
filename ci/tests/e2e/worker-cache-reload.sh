#!/usr/bin/env bash
# First handshake/disconnect/reload and SSL references held across reload.
set -euo pipefail
exec python3 "$(dirname "${BASH_SOURCE[0]}")/worker-cache-reload.py"
