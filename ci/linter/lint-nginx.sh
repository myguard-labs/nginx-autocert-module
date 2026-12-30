#!/usr/bin/env bash
# ci/linter/lint-nginx.sh -- nginx-specific source conventions for src/*.[ch].
#
# What no generic C linter knows: an nginx module must use the nginx allocator,
# the nginx string/number helpers and the nginx source style, because it is
# compiled into a worker with a pool-based lifetime and a shared coding
# standard. flawfinder/cppcheck/semgrep all pass code that leaks a malloc()
# into a request pool or calls atoi() on attacker input.
#
# Checks (each one line per finding, "file:line: rule: text"):
#   libc-alloc   malloc/calloc/realloc/free      -> ngx_palloc/ngx_pcalloc/ngx_pfree
#   libc-str     strcpy/strcat/sprintf/strncpy   -> ngx_cpymem/ngx_snprintf
#   libc-num     atoi/atol/strtol on request data -> ngx_atoi/ngx_atoof
#   libc-io      bare printf/fprintf(stderr)     -> ngx_log_error
#   tabs         hard tab in source              -> nginx style is 4 spaces
#   width        line >80 columns                -> nginx style limit
#   trailing     trailing whitespace
#   nul          a NUL byte, which hides the file from git and rg
#   include      .c must include ngx_config.h before ngx_core.h
#   pem-cb       NULL passphrase callback in a PEM read (pem_callback.py)
#
# Suppress a single justified line with a trailing  /* NOLINT-nginx */ .
# Suppressing a whole rule is not supported on purpose: the exception belongs
# next to the code that needs it, where review can see the reason.
#
# Usage: ci/linter/lint-nginx.sh [files...]   Env: LINT_MODE=staged|all
# Extend: add a rule as one more `rule <name> <regex> <message>` call.

# shellcheck source=ci/linter/lib.sh
. "$(git rev-parse --show-toplevel)/ci/linter/lib.sh"

lint_collect '^src/.*\.[ch]$' "$@" || exit 2
[ "${#FILES[@]}" -gt 0 ] || { echo "lint-nginx: no C files to check"; exit 0; }

echo "lint-nginx: ${#FILES[@]} file(s)"
rc=0

# rule <name> <ere> <message> -- report every matching line not marked NOLINT.
rule() {
    local name="$1" re="$2" msg="$3" hits
    hits=$(grep -HnE "$re" "${FILES[@]}" 2>/dev/null | grep -v 'NOLINT-nginx' || true)
    [ -n "$hits" ] || return 0
    printf '%s\n' "$hits" | sed "s/^/  /; s|\$|    [$name: $msg]|"
    rc=1
}

rule libc-alloc '(^|[^_[:alnum:]])(malloc|calloc|realloc|free)[[:space:]]*\(' \
     'use ngx_palloc/ngx_pcalloc/ngx_pfree'
rule libc-str   '(^|[^_[:alnum:]])(strcpy|strcat|sprintf|strncpy|strncat)[[:space:]]*\(' \
     'use ngx_cpymem/ngx_snprintf'
rule libc-num   '(^|[^_[:alnum:]])(atoi|atol|strtol|strtoul)[[:space:]]*\(' \
     'use ngx_atoi/ngx_atoof'
rule libc-io    '(^|[^_[:alnum:]])(printf|fprintf|perror)[[:space:]]*\(' \
     'use ngx_log_error/ngx_conf_log_error'
rule tabs       $'\t' 'nginx style is 4 spaces, no hard tabs'
rule trailing   '[[:space:]]+$' 'trailing whitespace'
rule width      '^.{81,}$' 'nginx style limit is 80 columns'

# With a NUL byte git and rg take the file for binary, and it drops out of source
# search and review.
if LC_ALL=C grep -laP '\x00' "${FILES[@]}" | sed 's/$/:    [nul: NUL byte in a C file]/' | grep '^'; then
    rc=1
fi

# Calls span lines, so this one is token based, not a grep rule.
need python3 "apt-get install python3"
st=0
python3 "$(dirname "${BASH_SOURCE[0]}")/pem_callback.py" "${FILES[@]}" || st=$?
[ "$st" -le 1 ] || exit 2
[ "$st" -eq 0 ] || rc=1

for f in "${FILES[@]}"; do
    case "$f" in
      *.c)
        # ngx_config.h defines the feature macros every later nginx header
        # reads; including ngx_core.h first silently changes the build. Look at
        # the FIRST ngx_ include, not a fixed head -N window: these files open
        # with a long licence/design comment that would push the includes out
        # of any window and make the check vacuous.
        # Angle brackets only: a local "ngx_http_<mod>_*.h" is this module's
        # own header and carries its own ngx_config.h include -- matching it
        # here reported every well-formed file.
        first_ngx=$(grep -nE '^[[:space:]]*#[[:space:]]*include[[:space:]]*<ngx_' "$f" | head -1 || true)
        if [ -n "$first_ngx" ] && ! printf '%s' "$first_ngx" | grep -q 'ngx_config\.h'; then
            printf '  %s:    [include: ngx_config.h must be the first ngx_ include]\n' \
                   "$f:${first_ngx%%:*}"
            rc=1
        fi ;;
    esac
done

if [ "$rc" -eq 0 ]; then say "clean"; fi
exit "$rc"
