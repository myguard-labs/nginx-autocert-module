# shellcheck shell=bash
#
# Shared guard for e2e scripts that rm -rf a caller-supplied PREFIX.
# Source it; do not execute it.
#
#   ac_prefix_ok PATH   exit 0 when PATH is a safe scratch path, else 1
#   ac_prefix_require PATH  exit 1 (message on stderr) unless ac_prefix_ok
#   ac_rm_rf PATH...    refuse (exit 1, message on stderr) any unsafe PATH,
#                       otherwise rm -rf -- every PATH
#
# A path is safe only when ALL of the following hold:
#   - non-empty, absolute, and free of ".." components (before resolution);
#   - after symlink resolution (realpath -m) it lies strictly below a safe
#     root: /tmp or the resolved $TMPDIR;
#   - it is neither a safe root nor a directory containing one;
#   - its first component below that root is named ac-* or abi-* (the names
#     the e2e scripts default to and that mktemp -d ".../ac-NAME.XXXXXX"
#     creates), so the root itself and unrelated trees are never removed.
# A symlink that points out of the safe roots therefore resolves to a refused
# path.

# mktemp builds paths from TMPDIR as spelled (relative, or with ".."), which the
# guard refuses; canonicalize it once, before the sourcing script builds any path
# from it. NUL-delimited so a trailing newline in a directory name survives.
if [[ -n ${TMPDIR:-} && -d ${TMPDIR:-} ]]; then
    if IFS= read -r -d '' _ac_tmp < <(realpath -ze -- "$TMPDIR" 2>/dev/null); then
        export TMPDIR="$_ac_tmp"
    fi
    unset _ac_tmp
fi

ac_prefix_ok() {
    local p="${1-}" real root rel first r
    local -a roots=()
    [ -n "$p" ] || return 1
    case "$p" in /*) ;; *) return 1 ;; esac
    case "/$p/" in */../*) return 1 ;; esac
    # NUL-delimited: $() would strip a trailing newline from a directory name.
    IFS= read -r -d '' real < <(realpath -zm -- "$p" 2>/dev/null) || return 1
    for root in /tmp "${TMPDIR:-}"; do
        [ -n "$root" ] || continue
        IFS= read -r -d '' root < <(realpath -zm -- "$root" 2>/dev/null) || continue
        [ "$root" = / ] && continue
        roots+=("$root")
    done
    # Never remove a safe root, or a directory that contains one, even when it
    # is named ac-*.
    for r in "${roots[@]}"; do
        case "$r" in
            "$real" | "$real"/*) return 1 ;;
        esac
    done
    for root in "${roots[@]}"; do
        case "$real" in
            "$root"/*) ;;
            *) continue ;;
        esac
        rel=${real#"$root"/}
        first=${rel%%/*}
        case "$first" in
            ac-?* | abi-?*) return 0 ;;
        esac
    done
    return 1
}

# Exit the script (before any EXIT trap is installed, so no cleanup runs
# against state the script never created) when PATH is unsafe.
ac_prefix_require() {
    if ! ac_prefix_ok "${1-}"; then
        echo "refusing unsafe PREFIX: '${1-}' (must be an absolute path under /tmp or \$TMPDIR, named ac-* or abi-*, no '..')" >&2
        exit 1
    fi
}

ac_rm_rf() {
    local p
    for p in "$@"; do
        if ! ac_prefix_ok "$p"; then
            echo "refusing to rm -rf unsafe path: '${p}' (must be an absolute path under /tmp or \$TMPDIR, named ac-* or abi-*, no '..')" >&2
            return 1
        fi
    done
    rm -rf -- "$@"
}
