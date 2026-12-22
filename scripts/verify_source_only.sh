#!/usr/bin/env bash
# Fails if a native library, or any file over 1 MB, is in the history of HEAD, or of the given ref.
#
# History rather than the tree: a library that was added and then removed is still downloaded by
# every clone. Merging upstream without `scripts/sync_upstream.sh` is what this catches.
set -euo pipefail
cd "$(dirname "$0")/.."

readonly REF="${1:-HEAD}"
readonly MAX_BYTES=1000000

offending="$(git rev-list --objects "$REF" |
    git cat-file --batch-check='%(objecttype) %(objectsize) %(rest)' |
    awk -v max="$MAX_BYTES" '
        $1 == "blob" {
            size = $2
            path = $0
            sub(/^blob [0-9]+ /, "", path)
            if (size > max || path ~ /\.(a|so|dylib|dll|dbg)$/) print size, path
        }')"

if [[ -n "$offending" ]]; then
    echo "Error: these do not belong in git history (bytes, path):" >&2
    sort -rn <<< "$offending" | head -20 >&2
    exit 1
fi
echo "No native library in the history of $REF."
