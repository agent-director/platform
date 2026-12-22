#!/usr/bin/env bash
# Fails when a directory holds references to private project material.
#
#   leak-scan.sh [--downstream] DIR
#
# DIR must be inside a Git work tree. The scan covers the tracked files and the
# untracked files that are not ignored, so output that is not committed yet is
# checked too. Ignored files and the .git directory are never read. For every file
# it checks the path, the target of a symlink and the contents. It matches without
# regard to case.
#
# Exit status: 0 nothing found, 1 a match was found (file and line are printed),
# 2 the scan could not run. A directory that is not in a Git work tree, or that
# lists no files, is an error and never a pass.
#
# What it looks for: a `hack/` directory, a name of the form agent-director-<word>
# that is not one of the public ones below, absolute user home paths, the words
# roadmap, a capitalised "Tier <digit>", and a maintainer's account name. The patterns are
# assembled from fragments at run time, so this file does not match itself. The
# scanner and the root .copier-answers.yml are skipped: the answers file legitimately
# records where the repository was rendered from.
#
# --downstream also reads every line of DIR/.copier-answers.yml, which must record a
# _src_path that is a gh:, git+ssh:// or relative path. A git+file:// or other local
# source is refused. Use it for repositories that are published.
set -euo pipefail

# Names of the form agent-director-<word> that exist publicly.
PUBLIC_NAMES='agent-director-contracts'

downstream=0
if [ "${1:-}" = "--downstream" ]; then
    downstream=1
    shift
fi
if [ "$#" -ne 1 ]; then
    printf 'usage: leak-scan.sh [--downstream] DIR\n' >&2
    exit 2
fi

dir="$1"
if [ ! -d "$dir" ]; then
    printf 'leak-scan: %s is not a directory\n' "$dir" >&2
    exit 2
fi
dir="$(cd "$dir" && pwd -P)"
self="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/$(basename "${BASH_SOURCE[0]}")"

if ! git -C "$dir" rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    printf 'leak-scan: %s is not inside a git work tree\n' "$dir" >&2
    exit 2
fi

# A word boundary that works in both GNU and BSD grep.
b='(^|[^[:alnum:]_])'
patterns=(
    "${b}ha""ck/"
    "agent-director-[a-z0-9_]+(-[a-z0-9_]+)*"
    "wgordon""17"
    "(^|[^[:alnum:]_.~-])/Us""ers/[^/[:space:]]+"
    "(^|[^[:alnum:]_.~-])/ho""me/[^/[:space:]]+/"
    "${b}ROAD""MAP([^[:alnum:]_]|\$)"
)
grep_args=()
for pattern in "${patterns[@]}"; do
    grep_args+=(-e "$pattern")
done
# "tier 1" in lower case is ordinary prose, so this one matches the capitalised
# forms only.
tier_pattern="${b}(Ti""er|TI""ER) ?[0-9]"

# Prints "LINE:MATCH" for each private reference in the file $1, and nothing when
# there is none. Returns 2 when the file cannot be read.
private_refs() {
    local found tier status=0
    found="$(grep -noIiE "${grep_args[@]}" -- "$1" 2> /dev/null)" || status=$?
    [ "$status" -le 1 ] || return 2
    status=0
    tier="$(grep -noIE -e "$tier_pattern" -- "$1" 2> /dev/null)" || status=$?
    [ "$status" -le 1 ] || return 2
    [ -z "$tier" ] || found="${found:+$found$'\n'}$tier"
    [ -n "$found" ] || return 0
    printf '%s\n' "$found" | grep -viE ":(${PUBLIC_NAMES})\$" || true
}

# Reports the references in the file $1, shown as $2. Returns 1 when there were any.
check() {
    local hits line status=0
    hits="$(private_refs "$1")" || status=$?
    if [ "$status" -ne 0 ]; then
        printf 'leak-scan: could not read %s\n' "$2" >&2
        exit 2
    fi
    [ -n "$hits" ] || return 0
    while IFS= read -r line; do
        printf 'leak-scan: %s:%s\n' "$2" "$line" >&2
    done <<< "$hits"
    return 1
}

matches=0
scanned=0
while IFS= read -r -d '' file; do
    [ "$file" = ".copier-answers.yml" ] && continue
    path="$dir/$file"
    # Tracked files that were deleted are listed but are not in the tree.
    [ -f "$path" ] || [ -L "$path" ] || continue
    if [ "${file##*/}" = "${self##*/}" ] \
        && [ "$(cd "$(dirname "$path")" && pwd -P)/${path##*/}" = "$self" ]; then
        continue
    fi
    scanned=$((scanned + 1))
    bad=0
    check <(printf '%s\n' "$file") "$file (path)" || bad=1
    if [ -L "$path" ]; then
        target="$(readlink "$path")" || { printf 'leak-scan: could not read the link %s\n' "$file" >&2; exit 2; }
        check <(printf '%s\n' "$target") "$file (symlink target)" || bad=1
    else
        check "$path" "$file" || bad=1
    fi
    matches=$((matches + bad))
done < <(git -C "$dir" ls-files --cached --others --exclude-standard -z)

if [ "$scanned" -eq 0 ]; then
    printf 'leak-scan: no files to scan in %s\n' "$dir" >&2
    exit 2
fi

if [ "$downstream" -eq 1 ]; then
    answers="$dir/.copier-answers.yml"
    if [ ! -f "$answers" ]; then
        printf 'leak-scan: %s has no .copier-answers.yml\n' "$dir" >&2
        exit 2
    fi
    check "$answers" ".copier-answers.yml" || matches=$((matches + 1))
    src=""
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            _src_path:*)
                src="${line#_src_path:}"
                src="${src# }"
                src="${src#[\"\']}"
                src="${src%[\"\']}"
                break
                ;;
        esac
    done < "$answers"
    case "$src" in
        "")
            printf 'leak-scan: .copier-answers.yml has no _src_path\n' >&2
            matches=$((matches + 1))
            ;;
        gh:* | git+ssh://*) ;;
        /* | "~"* | *://* | *:\\* | git+*)
            printf 'leak-scan: .copier-answers.yml _src_path must be gh:, git+ssh:// or a relative path: %s\n' "$src" >&2
            matches=$((matches + 1))
            ;;
        *) ;;
    esac
fi

if [ "$matches" -ne 0 ]; then
    printf 'leak-scan: found problems in %d file(s) or checks\n' "$matches" >&2
    exit 1
fi
printf 'leak-scan: %d file(s) scanned, no private references\n' "$scanned"
