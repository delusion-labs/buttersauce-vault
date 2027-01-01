#!/bin/sh
# Fail if a staged public tree contains internal-only artifacts.
# Usage: sync-public-allowlist.sh [TREE]
# TREE defaults to the current directory.
#
# When TREE is a git work tree, inspect the git index (the staged public
# tree). Also inspect files present on disk for the same forbidden names,
# so an untracked copy cannot ride along in a naive public sync.
# Prints every excluded path. Exit 0 only when none match.
set -u

tree=${1:-.}
if [ ! -d "$tree" ]; then
    echo "sync-public-allowlist: not a directory: $tree" >&2
    exit 2
fi
tree=$(CDPATH= cd -- "$tree" && pwd) || exit 2

excluded_file=$(mktemp)
trap 'rm -f "$excluded_file"' EXIT

is_test_issuer_key() {
    path=$1
    base=${path##*/}
    case "$base" in
        issuer-pubkey.hex|issuer-pubkey.hex.*)
            return 1
            ;;
    esac
    case "$base" in
        issuer-private|issuer-private.*|*-issuer-private|*-issuer-private.*)
            return 0
            ;;
        test-issuer|test-issuer.*|test_issuer|test_issuer.*)
            return 0
            ;;
        *test*issuer*.pem|*test*issuer*.seed|*test*issuer*.key|*test*issuer*.hex)
            return 0
            ;;
        *issuer*priv*.pem|*issuer*priv*.seed|*issuer*priv*.key|*issuer*priv*.hex)
            return 0
            ;;
    esac
    case "$path" in
        keys/*issuer*|*/keys/*issuer*)
            case "$base" in
                *.rs|*.md|*.sh|*.py|*.toml|*.txt)
                    return 1
                    ;;
                *)
                    return 0
                    ;;
            esac
            ;;
    esac
    return 1
}

is_excluded() {
    path=$1
    while [ "${path#./}" != "$path" ]; do
        path=${path#./}
    done
    base=${path##*/}

    case "$path" in
        LAUNCHPROOF_SPEC.md|*/LAUNCHPROOF_SPEC.md)
            return 0
            ;;
        SECURITY_ENHANCEMENTS_BACKLOG.md|*/SECURITY_ENHANCEMENTS_BACKLOG.md)
            return 0
            ;;
        internal|internal/*)
            return 0
            ;;
        docs/internal|docs/internal/*)
            return 0
            ;;
    esac

    case "$base" in
        *.bsvproof|*.qcow2|*.seed)
            return 0
            ;;
    esac

    if is_test_issuer_key "$path"; then
        return 0
    fi
    return 1
}

consider() {
    path=$1
    [ -n "$path" ] || return 0
    if is_excluded "$path"; then
        printf '%s\n' "$path" >> "$excluded_file"
    fi
}

# Git index: files that a commit of the current staged tree would publish.
if git -C "$tree" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    git -C "$tree" ls-files | while IFS= read -r path; do
        consider "$path"
    done
    git -C "$tree" diff --cached --name-only --diff-filter=ACMRD | while IFS= read -r path; do
        consider "$path"
    done
fi

# Working tree files: catch untracked copies a public rsync would still ship.
find "$tree" \( -name .git -prune \) -o \( -type f -o -type l \) -print | while IFS= read -r abs; do
    rel=${abs#"$tree"/}
    consider "$rel"
done

if [ -s "$excluded_file" ]; then
    sort -u "$excluded_file" -o "$excluded_file"
fi

echo "EXCLUDED:"
if [ -s "$excluded_file" ]; then
    while IFS= read -r path; do
        printf '  %s\n' "$path"
    done < "$excluded_file"
    count=$(wc -l < "$excluded_file" | tr -d ' ')
    echo "RESULT public-sync FAIL ($count excluded)"
    exit 1
fi

echo "  (none)"
echo "RESULT public-sync PASS"
exit 0
