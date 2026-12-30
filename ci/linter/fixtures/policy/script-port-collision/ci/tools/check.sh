#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
set -euo pipefail
AC_TEST_PORT=18500 bash ci/tests/two.sh
AC_TEST_PORT=18501 bash ci/tests/three.sh
