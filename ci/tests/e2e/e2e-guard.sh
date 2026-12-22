#!/usr/bin/env bash
# Static guard for the e2e scripts, run by run-all.sh before the suite:
#   * every generated http{} config that uses autocert names its CA, so none
#     falls back to Let's Encrypt production. A config only ever passed to
#     `nginx -t` may instead say "# ca-guard: -t only" on its `http {` line.
#   * every container and network a script creates carries the owner label
#     e2e-reap.sh relies on.
# Per-server CA selection inside one http{} block is not checked.
#
# Usage: e2e-guard.sh [dir]
set -euo pipefail

check_dir() {
    local f rc=0
    for f in "$1"/*.sh "$1"/*.py; do
        [ -f "$f" ] || continue
        case "${f##*/}" in e2e-guard.sh|e2e-reap*.sh) continue ;; esac
        awk -v file="${f##*/}" '
            function done_unit() {
                if (start && uses && !named) {
                    printf "%s:%d: autocert config without autocert_ca\n", file, start
                    bad = 1
                }
                start = 0
            }
            function scan(line) {
                sub(/(^|[[:space:];{}])#.*/, "", line)
                if (line ~ /autocert/) uses = 1
                if (line ~ /autocert_(ca|staging)[[:space:]]/) named = 1
            }
            /^[[:space:]]*http[[:space:]]*\{/ {
                done_unit()
                start = NR; uses = 0; named = /ca-guard: -t only/
                scan($0)
                next
            }
            start && /^(\}\}?|[A-Z_]+|.*""".*)[[:space:]]*$/ { done_unit() }
            start { scan($0) }
            # A docker command may continue over several lines.
            {
                if (cmd == "") first = NR
                line = $0
                sub(/(^|[[:space:]])#.*/, "", line)
                cmd = cmd line
                if (sub(/\\$/, " ", cmd)) next
                if (cmd ~ /docker (run|create|network create)[[:space:]]/ \
                    && cmd !~ /--label "?myguard\.e2e\.owner=[$]AC_E2E_OWNER/)
                {
                    printf "%s:%d: docker resource without the owner label\n", file, first
                    bad = 1
                }
                cmd = ""
            }
            END { done_unit(); exit bad }
        ' "$f" || rc=1
    done
    return "$rc"
}

# The guard must reject what it is meant to reject.
tmp="$(mktemp -d "${TMPDIR:-/tmp}/ac-guard.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/ca" "$tmp/space" "$tmp/env" "$tmp/note" "$tmp/comment" "$tmp/label" "$tmp/create" "$tmp/split" "$tmp/inline"
printf 'http {\n    autocert on;\n}\nEOF\n' > "$tmp/ca/bad.sh"
printf 'http {\n    autocert on; # no autocert_ca here\n}\nEOF\n' > "$tmp/comment/bad.sh"
printf 'http { autocert on; }\nEOF\n' > "$tmp/inline/bad.sh"
printf 'docker %s -d x\n' run > "$tmp/label/bad.sh"
printf 'http\t{\n    autocert on;\n}\nEOF\n' > "$tmp/space/bad.sh"
printf 'docker %s -d --env AC_E2E_OWNER=x x\n' run > "$tmp/env/bad.sh"
# shellcheck disable=SC2016
printf 'docker %s -d x \\\n    # --label "myguard.e2e.owner=$AC_E2E_OWNER"\n' run > "$tmp/note/bad.sh"
printf 'docker %s x\n' create > "$tmp/create/bad.sh"
printf 'docker %s --rm \\\n    -d x\n' run > "$tmp/split/bad.sh"
for f in ca space env note comment label create split inline; do
    if check_dir "$tmp/$f" >/dev/null; then
        echo "e2e-guard: did not reject the $f fixture" >&2
        exit 1
    fi
done
# and accept a config that names its CA on the same line.
mkdir "$tmp/ok"
printf 'http { autocert on; autocert_ca https://127.0.0.1:1/dir; }\nEOF\n' > "$tmp/ok/good.sh"
if ! check_dir "$tmp/ok"; then
    echo "e2e-guard: rejected the ok fixture" >&2
    exit 1
fi

check_dir "${1:-$(dirname "${BASH_SOURCE[0]}")}"
echo "e2e-guard: ok"
