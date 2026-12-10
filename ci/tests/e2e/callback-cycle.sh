#!/usr/bin/env bash
# Build the test consumer against the server artifact's headers.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ngx=${NGX_BUILD_DIR:?point at the configured nginx or Angie tree}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

incs=()
for path in src/core src/event src/event/quic src/os/unix src/http \
  src/http/modules src/http/v2 src/http/v3 objs; do
  incs+=(-I "$ngx/$path")
done
"${CC:-cc}" -Wall -Wextra -Werror -fPIC -shared "${incs[@]}" \
  "$here/callback-cycle-consumer.c" -ldl -o "$tmp/consumer.so"
python3 "$here/callback-cycle.py" "$tmp/consumer.so"
