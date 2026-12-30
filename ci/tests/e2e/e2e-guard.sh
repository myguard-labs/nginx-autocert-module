#!/usr/bin/env bash
# Static guard for the e2e scripts, run by run-all.sh before the suite:
#   * every generated http{} config that uses autocert names its CA, so none
#     falls back to Let's Encrypt production. A config only ever passed to `nginx -t` may instead
#     say "# ca-guard: -t only" on its `http {` line.
#   * every container and network a script creates carries the owner label
#     e2e-reap.sh relies on.
# Per-server CA selection inside one http{} block is not checked.
# The end of a block is found by its shape, not by counting braces, so a
# one-line http block is refused, and so is a "}" in column 0 that is not the
# last line of the config.
#
# Usage: e2e-guard.sh [dir]
set -euo pipefail

check_dir() {
    local f rc=0
    for f in "$1"/*.sh "$1"/*.py; do
        [ -f "$f" ] || continue
        case "${f##*/}" in e2e-guard.sh|e2e-reap*.sh) continue ;; esac
        awk -v file="${f##*/}" '
            # A directive may span lines, so the block is judged as one text. A
            # CA counts in directive position only, not among the arguments.
            function done_unit() {
                if (start && !named && block ~ /autocert/ \
                    && block !~ /[;{}][[:space:]]*autocert_ca[[:space:]]/) {
                    printf "%s:%d: autocert config without autocert_ca\n", file, start
                    bad = 1
                }
                start = 0; block = ""
            }
            # The opening line must not close anything: "}" outside quotes,
            # a comment and "${name}" or "{name}" substitutions.
            function one_line(line) {
                line = hide(line, "[{}#]", "")
                if (match(line, /(^|[[:space:];{}])#/))
                    line = substr(line, 1, RSTART + RLENGTH - 2)
                gsub(/[$]?[{][A-Za-z_0-9.]+[}]/, "", line)
                if (line ~ /[}]/) {
                    printf "%s:%d: one-line http block; write it over several lines\n", file, NR
                    bad = 1
                }
            }
            function scan(line) {
                line = hide(line, "[;{}#[:space:]]", "")
                if (match(line, /(^|[[:space:];{}])#/))
                    line = substr(line, 1, RSTART + RLENGTH - 2)
                gsub("[\"\047]", "", line)   # values may be quoted
                block = block line " "
            }
            # Replaces each of the characters by "_" inside quotes and after a
            # backslash, except in quoted text that matches skip.
            function hide(text, chars, skip,   out, q) {
                while (match(text, "\\\\.|\"([^\"\\\\]|\\\\.)*\"|\047[^\047]*\047")) {
                    q = substr(text, RSTART, RLENGTH)
                    if (skip == "" || q !~ skip) gsub(chars, "_", q)
                    out = out substr(text, 1, RSTART - 1) q
                    text = substr(text, RSTART + RLENGTH)
                }
                return out text
            }
            function trim(line) {
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", line)
                return line
            }
            # After the "}" of an http block only the end of the text may come:
            # the word of the open heredoc, or """. Without a known heredoc an
            # upper case word is taken for the terminator.
            closed && !/^[[:space:]]*(#.*)?$/ {
                if (!(depth ? trim($0) == word[depth] : trim($0) ~ /^[A-Z_]+$/) \
                    && $0 !~ /^[[:space:]]*""".*[[:space:]]*$/) {
                    printf "%s:%d: unindented } inside an http block; indent inner blocks\n", file, closed
                    bad = 1
                }
                closed = 0
            }
            /^[[:space:]]*http[[:space:]]*\{/ || (head && /^[[:space:]]*\{/) {
                done_unit()
                start = /http/ ? NR : head
                named = (note $0) ~ /ca-guard: -t only/
                head = 0; note = ""
                one_line($0)
                scan($0)
                next
            }
            # The brace may follow on a later line.
            /^[[:space:]]*http[[:space:]]*(#.*)?$/ { head = NR; note = $0 }
            !/^[[:space:]]*(http[[:space:]]*)?(#.*)?$/ { head = 0; note = "" }
            start && (/^(\}\}?|[A-Z_]+|.*""".*)[[:space:]]*$/ \
                      || (depth && trim($0) == word[depth])) {
                if (/^\}/) closed = NR
                done_unit()
            }
            start { scan($0) }
            # The heredocs open in a shell script; a nested one is on top.
            file ~ /[.]sh$/ {
                for (i = depth; i && trim($0) != word[i]; i--) ;
                if (i) depth = i - 1
                else if ($0 !~ /^[[:space:]]*#/ && $0 !~ /[(][(].*<</ \
                         && match($0, /(^|[^<])<<-?[[:space:]]*[\\"\047]?[A-Za-z_][A-Za-z_0-9]*/)) {
                    w = substr($0, RSTART, RLENGTH)
                    sub(/^.*<<-?[[:space:]]*[\\"\047]?/, "", w)
                    word[++depth] = w
                }
            }
            # A docker command may continue over several lines.
            {
                if (cmd == "") first = NR
                line = $0
                if (match(hide(line, "#", ""), /(^|[[:space:]])#/))
                    line = substr(line, 1, RSTART + RLENGTH - 2)
                cmd = cmd line
                if (sub(/\\$/, " ", cmd)) next
                # Each invocation needs its own label: it ends at the next
                # ";", "&", "|" or docker creation command. Quoted text that
                # creates one counts too, since "sh -c" may run it, and so do
                # separators in quoted text that runs a command. A label inside
                # other quoted text does not count.
                rest = hide(cmd, "[;&|[:space:]]", "[$][(]|`|docker (run|create|network create)[[:space:]]")
                gsub(/[<>]&|&>/, " ", rest)   # redirections
                while (match(rest, /docker (run|create|network create)[[:space:]]/)) {
                    rest = substr(rest, RSTART + RLENGTH)
                    one = rest
                    if (match(one, /[;&|]|docker (run|create|network create)[[:space:]]/))
                        one = substr(one, 1, RSTART - 1)
                    if (one !~ /--label "?myguard\.e2e\.owner=[$]AC_E2E_OWNER/) {
                        printf "%s:%d: docker resource without the owner label\n", file, first
                        bad = 1
                    }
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
printf 'http { autocert on;\n}\nEOF\n' > "$tmp/inline/bad.sh"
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
reject() {   # reject <name> <file content>
    mkdir "$tmp/$1"
    printf '%s\n' "$2" > "$tmp/$1/bad.sh"
    if check_dir "$tmp/$1" >/dev/null; then
        echo "e2e-guard: did not reject the $1 fixture" >&2
        exit 1
    fi
}
# The two shapes the guard cannot read are refused and named, CA or not.
refused() {   # refused <name> <message> <file content>
    reject "$1" "$3"
    if ! grep -qF -- "$2" <<<"$(check_dir "$tmp/$1" || true)"; then
        echo "e2e-guard: the $1 fixture was not refused with: $2" >&2
        exit 1
    fi
}
one='one-line http block'
refused one-line "$one" $'http { autocert on; autocert_ca magnolia; }\nEOF'
refused one-line-head "$one" $'http\n{ autocert on; autocert_ca magnolia; }\nEOF'
refused one-line-python "$one" 'http {{ autocert_ca magnolia; }}'
refused unindented 'unindented }' $'http {\n    autocert_ca magnolia;\n    server {\n}\n    autocert on;\n}\nEOF'
refused unindented-python 'unindented }' $'http {{\nautocert_ca magnolia;\nserver {{\n}}\n}}\n"""'
refused other-word 'unindented }' $'cat > c <<EOF\nhttp {\n    autocert_ca magnolia;\n    server {\n}\nOTHER\n    autocert on;\n}\nEOF'
reject staging $'http {\n    autocert on;\n    autocert_staging on;\n}\nEOF'
reject brace-next-line $'http\n{\n    autocert on;\n}\nEOF'
reject brace-after-comment $'http # main\n\n    # block\n{\n    autocert on;\n}\nEOF'
reject http-argument $'http {\n    log_format x\nhttp\n;\n    autocert on;\n}\nEOF'
reject log-format-split $'http {\n    log_format x\n        autocert_ca "y";\n    autocert on;\n}\nEOF'
reject log-format $'http {\n    log_format autocert_ca "x";\n    autocert on;\n}\nEOF'
reject log-format-inline $'http { log_format autocert_ca "x";\n    autocert on;\n}\nEOF'
reject log-format-quoted-ca $'http {\n    log_format x "; autocert_ca y;";\n    autocert on;\n}\nEOF'
reject log-format-escaped $'http {\n    log_format x "a\\"b"; autocert on; # "; autocert_ca y;\n}\nEOF'
# shellcheck disable=SC2016
label='--label "myguard.e2e.owner=$AC_E2E_OWNER"'
reject semicolon "docker run -d x; docker run -d $label x"
reject and-list "docker run -d x && docker run -d $label x"
reject background "docker run -d x & echo $label"
reject quoted-label "docker run -d --env 'A= #b $label' x"
reject escaped-quote "echo don\\'t; docker run -d x # it's $label"
reject nested-background "sh -c 'docker run -d x & echo $label'"
reject second "docker run -d $label x; docker network create x"
reject later-text "docker run -d x; echo $label"
reject quoted-second "docker run -d --env 'A=a;b' x; docker run -d $label x"
reject quoted-command "docker run -d $label x; sh -c 'docker run -d x'"
# and accept configs that name a CA, and labelled docker commands.
mkdir "$tmp/ok"
printf 'http { autocert on; autocert_ca https://127.0.0.1:1/dir;\n}\nEOF\n' > "$tmp/ok/good.sh"
# shellcheck disable=SC2016
printf 'http { # } ${A}\n    autocert on;\n    autocert_ca magnolia;\n}\nEOF\n' > "$tmp/ok/preset.sh"
printf 'http {{  access_log {log};\n    autocert on;\n    autocert_ca "magnolia";\n}}\n"""\n' > "$tmp/ok/quoted.sh"
printf 'http {\n    autocert on;\n    autocert_ca\n        https://127.0.0.1:1/dir;\n}\nEOF\n' > "$tmp/ok/ca-lines.sh"
printf 'http\n{\n    autocert on;\n    autocert_ca https://127.0.0.1:1/dir;\n}\nEOF\n' > "$tmp/ok/brace.sh"
printf 'http {# main\n    autocert on;# x\n    log_format x "a #b";\n    autocert_ca https://127.0.0.1:1/dir;\n}\nEOF\n' > "$tmp/ok/comment.sh"
printf 'http { autocert on; log_format x "a #b}"; autocert_ca https://127.0.0.1:1/dir;\n}\n\n# done\nEOF\n' > "$tmp/ok/hash.sh"
printf 'http # ca-guard: -t only\n{\n    autocert on;\n}\nEOF\n' > "$tmp/ok/note.sh"
printf 'docker run -d --env "A=a;b" --env '"'c&&d|e'"' %s x\n' "$label" > "$tmp/ok/env.sh"
printf 'docker run -d --env "A=\\"b\\"" %s x\n' "$label" > "$tmp/ok/escaped.sh"
printf 'docker run -d --env "A=a #b" 2>&1 %s x\n' "$label" > "$tmp/ok/hash-env.sh"
printf 'docker run -d \\\n    %s x && docker create %s x\n' "$label" "$label" > "$tmp/ok/docker.sh"
printf 'cat > c <<NGINX_CONF_2\nhttp {\n    autocert on;\n    autocert_ca magnolia;\n}\nNGINX_CONF_2\n' > "$tmp/ok/digits.sh"
printf 'cat > c <<-"conf_b"\n\thttp {\n\tautocert on;\n\tautocert_ca magnolia;\n}\n\tconf_b\n' > "$tmp/ok/lower.sh"
if ! check_dir "$tmp/ok"; then
    echo "e2e-guard: rejected an ok fixture" >&2
    exit 1
fi

check_dir "${1:-$(dirname "${BASH_SOURCE[0]}")}"
echo "e2e-guard: ok"
