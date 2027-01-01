#!/usr/bin/env bash
# Emit the production media-type matcher as a standalone C include.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=ci/tests/unit/lib/slice.sh
source "$DIR/lib/slice.sh"
SRC="$DIR/../../../src/ngx_autocert_account.c"

for fn in ngx_autocert_account_media_skip_ows \
  ngx_autocert_account_media_token_end \
  ngx_autocert_account_media_quoted_end \
  ngx_autocert_account_problem_media_type; do
  start="$(slice_find_start "$SRC" "$fn")"
  slice_function "$SRC" "$start" "$fn"
  printf '\n'
done
