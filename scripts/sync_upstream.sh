#!/usr/bin/env bash
# Fetches upstream's main without its native libraries, as `upstream-filtered/main`.
#
#     scripts/sync_upstream.sh && git merge upstream-filtered/main
#
# Upstream commits its libraries, so merging it directly brings back more than 1 GB of history.
# This repository's history went through the same filter, which gives the same commit the same ID
# every time, so the merge finds its common ancestor. That only holds while the filter below stays
# exactly as it is: do not change the options, the patterns or the version.
#
# Never use GitHub's "Sync fork" button or `gh repo sync`: they take upstream unfiltered.
set -euo pipefail
cd "$(dirname "$0")/.."

readonly UPSTREAM_URL="${UPSTREAM_URL:-https://github.com/pubky/pubky-core-ffi.git}"
readonly FILTER_REPO="git-filter-repo==2.47.0"
readonly REF="refs/remotes/upstream-filtered/main"
# Checked here first, so a bad result never becomes something to merge.
readonly CANDIDATE="refs/sync-upstream/candidate"
# Upstream's main when this history was filtered. Its absence from a new result means the IDs changed.
readonly KNOWN_COMMIT="69234602feded02dc604a9c32392b3dcde908543"

command -v uvx >/dev/null || { echo "Error: uvx is needed to run git-filter-repo (https://docs.astral.sh/uv/)." >&2; exit 1; }

# Not /tmp, which is often held in memory: this takes more than 1 GB.
work="$(mktemp -d "${TMPDIR:-/var/tmp}/sync-upstream.XXXXXX")"
trap 'rm -rf "$work"; git update-ref -d "$CANDIDATE" 2>/dev/null || true' EXIT

echo "Fetching upstream (about 1 GB)..."
git init -q --bare "$work/upstream.git"
git -C "$work/upstream.git" fetch -q --no-tags "$UPSTREAM_URL" refs/heads/main:refs/heads/main
git -C "$work/upstream.git" symbolic-ref HEAD refs/heads/main

echo "Filtering..."
(cd "$work/upstream.git" && uvx "$FILTER_REPO" --force --preserve-commit-hashes --invert-paths \
    --path-glob '*.a' --path-glob '*.so' --path-glob '*.dylib' --path-glob '*.dll')

if ! git -C "$work/upstream.git" merge-base --is-ancestor "$KNOWN_COMMIT" main 2>/dev/null; then
    echo "Error: the filtered history does not contain $KNOWN_COMMIT, so merging it would duplicate" >&2
    echo "every upstream commit. Upstream rewrote its history, or the filter changed." >&2
    exit 1
fi

git fetch -q --no-tags "$work/upstream.git" "+refs/heads/main:$CANDIDATE"
./scripts/verify_source_only.sh "$CANDIDATE"
git update-ref "$REF" "$CANDIDATE"
echo "Ready: git merge upstream-filtered/main ($(git rev-list --count "HEAD..$REF") new commits)"
