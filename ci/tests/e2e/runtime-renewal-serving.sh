#!/usr/bin/env bash
# Actual shared registry + TLS checks with a deterministic local ACME peer.
set -euo pipefail
exec python3 "$(dirname "${BASH_SOURCE[0]}")/runtime-renewal-serving.py"
