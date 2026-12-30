#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# notify-discord.sh with a curl stub: the token goes over stdin and never into the
# arguments, a quote in the message stays valid JSON, a refusal is not a success.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work:?}"' EXIT
mkdir "$work/bin"
cat >"$work/bin/curl" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$@" >"$work/args"
cat >"$work/stdin"
exit "\${CURL_RC:-0}"
STUB
chmod +x "$work/bin/curl"
export PATH="$work/bin:$PATH"
fail() { echo "FAIL: $1" >&2; exit 1; }
send() { "$root/ci/tools/notify-discord.sh" 'CI "Deep" failed' >/dev/null; }

unset DISCORD_BOT_TOKEN DISCORD_CHANNEL_BUILDS
send || fail "no secrets must not be an error"
[ ! -e "$work/args" ] || fail "nothing may be sent without a token"

export DISCORD_BOT_TOKEN=dummy-token DISCORD_CHANNEL_BUILDS=42
send || fail "a normal message"
grep -q 'Bot dummy-token' "$work/stdin" || fail "the token must reach curl"
! grep -q dummy-token "$work/args" || fail "the token must not be an argument"
grep -q '/channels/42/messages' "$work/stdin" || fail "wrong channel"
grep -qxF '{"content": "CI \"Deep\" failed"}' "$work/args" || fail "the body is not valid JSON"

! CURL_RC=22 send || fail "a refused message must not look sent"
echo "notify-discord: ok"
