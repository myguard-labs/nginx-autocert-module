#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/notify-discord.sh MESSAGE -- post MESSAGE to the builds channel.
#
# Env: DISCORD_BOT_TOKEN, DISCORD_CHANNEL_BUILDS. Without them (a fork has no
# secrets) it says so and exits 0. curl reads the token from stdin, so it is not
# in the process list.
#
# Exit: 0 sent or not configured, otherwise curl's status.
set -euo pipefail

message="${1:?usage: notify-discord.sh MESSAGE}"
if [ -z "${DISCORD_BOT_TOKEN:-}" ] || [ -z "${DISCORD_CHANNEL_BUILDS:-}" ]; then
    echo "notify-discord: no token or channel, nothing sent"
    exit 0
fi

body="$(python3 -c 'import json, sys; print(json.dumps({"content": sys.argv[1]}))' "$message")"
curl --config - -fsS --retry 3 --max-time 60 -o /dev/null \
    -H "Content-Type: application/json" -d "$body" <<EOC
url = "https://discord.com/api/v10/channels/$DISCORD_CHANNEL_BUILDS/messages"
header = "Authorization: Bot $DISCORD_BOT_TOKEN"
EOC
echo "notify-discord: sent"
