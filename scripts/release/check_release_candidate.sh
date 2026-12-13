#!/usr/bin/env bash
# Only an exact, green main SHA may be tagged; automatic releases additionally require
# approval on the same-repo PR that introduced it. Dry runs never tag and can preview before CI.
set -euo pipefail

sha="$(git rev-parse HEAD)"
api="repos/$GITHUB_REPOSITORY"
skip() { echo "$*" >> "$GITHUB_STEP_SUMMARY"; exit 0; }

main_sha="$(gh api "$api/git/ref/heads/main" --jq .object.sha)"
if [[ "$main_sha" != "$sha" ]]; then
  skip "Main has moved past $sha. No release prepared."
fi

if [[ "$AUTOMATIC" == true ]]; then
  prs="$(gh api "$api/commits/$sha/pulls")"
  if ! jq -e --arg sha "$sha" --arg repo "$GITHUB_REPOSITORY" '
    any(.[]; .merge_commit_sha == $sha and .merged_at != null and .base.ref == "main"
      and .head.repo.full_name == $repo and any(.labels[]; .name == "release-approved")
      and (.head.ref | startswith("chore/release-backfill-") | not))' <<< "$prs" >/dev/null; then
    skip "No release-approved PR for $sha. No release prepared."
  fi
fi

if [[ "$DRY_RUN" != true ]]; then
  # Look up the most recent main push run for this specific SHA, not a PR or a manual run.
  ci="$(gh api "$api/actions/workflows/ci.yml/runs?event=push&branch=main&head_sha=$sha&per_page=1")"
  if ! jq -e --arg sha "$sha" '
    .workflow_runs[0] | .head_sha == $sha and .event == "push" and .head_branch == "main"
      and .status == "completed" and .conclusion == "success"' <<< "$ci" >/dev/null; then
    if [[ "$AUTOMATIC" == true ]]; then
      skip "No successful current main CI run for $sha. No release prepared."
    fi
    echo "error: wait for successful CI on main at $sha, then dispatch again" >&2
    exit 1
  fi
fi

echo 'eligible=true' >> "$GITHUB_OUTPUT"
