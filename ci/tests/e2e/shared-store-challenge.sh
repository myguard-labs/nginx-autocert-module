#!/usr/bin/env bash
# Two-host ACME challenge sharing with private Pebble, DNS and Redis fixtures.
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ci/tests/e2e/image-pins.sh
. "$HERE/image-pins.sh"
# shellcheck source=ci/tests/e2e/e2e-reap.sh
. "$HERE/e2e-reap.sh"
export AC_E2E_OWNER="${AC_E2E_OWNER:-$(e2e_owner "$$")}"
export PEBBLE_IMAGE CHALLTESTSRV_IMAGE
export SERVER_BIN="${SERVER_BIN:?set SERVER_BIN to the built nginx/angie binary}"
export NGX_BUILD_DIR="${NGX_BUILD_DIR:-$(cd "$(dirname "$SERVER_BIN")/.." && pwd)}"
exec python3 -I -B "$HERE/shared-store-challenge.py" "$@"
