#!/usr/bin/env bash
# Runs gitleaks on the commits an event adds, or on the full history of every fetched ref.
# Needs a full-depth checkout and gitleaks on PATH (install-gitleaks.sh).
#
#   pull_request:  commits in the test merge commit that are not in the base commit.
#   push:          commits in the new tip that are not in the previous tip. A new branch, or
#                  one whose previous tip is gone, is scanned against the default branch. The
#                  first push of the default branch itself scans its whole history.
#   schedule, workflow_dispatch:  every commit reachable from any fetched ref (`--all`).
#
# The range is a set of commits, not a first-parent walk, so the commits a merge brings in
# through its second parent are scanned. `--diff-merges=first-parent` also scans each merge
# commit's own diff, so a secret added while resolving a merge is found.
#
# Inputs (environment): GITHUB_EVENT_NAME, GITHUB_REF and GITHUB_SHA (set by Actions), and
# BEFORE_SHA (push), PR_BASE_SHA (pull_request), DEFAULT_BRANCH (push). Every SHA is checked
# before use, and any unexpected value fails the scan.
set -euo pipefail

ZERO_SHA="0000000000000000000000000000000000000000"
LOG_OPTS="--full-history --diff-filter=tuxdb --diff-merges=first-parent"

fail() {
  echo "::error title=Secret scan::$1"
  exit 1
}

is_commit() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]] && git cat-file -e "$1^{commit}" 2>/dev/null
}

event="${GITHUB_EVENT_NAME:?}"
head="${GITHUB_SHA:?}"

case "$event" in
  pull_request)
    base="${PR_BASE_SHA:-}"
    is_commit "$head" || fail "head commit $head is not in the checkout"
    is_commit "$base" || fail "base commit '$base' is not in the checkout"
    range=("$head" "^$base")
    ;;
  push)
    is_commit "$head" || fail "pushed commit $head is not in the checkout"
    before="${BEFORE_SHA:-}"
    default_ref="refs/heads/${DEFAULT_BRANCH:?}"
    if [ "$before" != "$ZERO_SHA" ] && is_commit "$before"; then
      range=("$head" "^$before")
    elif [ "${GITHUB_REF:?}" != "$default_ref" ]; then
      default_tip=$(git rev-parse --verify --quiet "refs/remotes/origin/${DEFAULT_BRANCH}^{commit}") \
        || fail "default branch $DEFAULT_BRANCH is not in the checkout"
      range=("$head" "^$default_tip")
    else
      range=("$head")
    fi
    ;;
  schedule | workflow_dispatch)
    range=(--all)
    ;;
  *)
    fail "unsupported event $event"
    ;;
esac

count=$(git rev-list --count "${range[@]}")
echo "::notice title=Secret scan::$event: $count commits to scan (git log ${range[*]})"
if [ "$count" -eq 0 ]; then
  echo "No commits to scan: every commit in the event is already on its base."
  exit 0
fi

gitleaks git --no-banner --redact --verbose --log-opts="$LOG_OPTS ${range[*]}" .
