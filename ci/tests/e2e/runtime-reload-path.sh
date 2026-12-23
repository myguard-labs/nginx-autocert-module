#!/usr/bin/env bash
# Build the test consumer, then reload with modules loaded from another path.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
src=$(cd "$here/../../../src" && pwd)
ngx=${NGX_BUILD_DIR:?point at the configured nginx or Angie tree}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT

incs=(-I "$src")
for path in src/core src/event src/event/quic src/os/unix src/http \
    src/http/modules src/http/v2 src/http/v3 objs; do
    incs+=(-I "$ngx/$path")
done
"${CC:-cc}" -Wall -Wextra -Werror -fPIC -shared "${incs[@]}" \
    "$here/runtime-scheduler-consumer.c" "$src/ngx_autocert_requests.c" \
    -o "$tmp/consumer.so"
python3 "$here/runtime-reload-path.py" "$tmp/consumer.so"
