#!/usr/bin/env bash
# First handshake/disconnect/reload and SSL references held across reload.
set -euo pipefail
python3 "$(dirname "${BASH_SOURCE[0]}")/test_worker_cache_reload.py"
exec python3 "$(dirname "${BASH_SOURCE[0]}")/worker-cache-reload.py"
