#!/usr/bin/env bash
# Shared fail-closed PR publisher for GitHub-hosted upstream package registries
# (Homebrew Tap, Scoop Bucket, Flathub).
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <src_rel:dst_rel> [<src_rel:dst_rel> ...]" >&2
  exit 2
fi

: "${REGISTRY_NAME:?REGISTRY_NAME is required}"
: "${TOKEN_NAME:?TOKEN_NAME is required}"
: "${TARGET_REPO:?TARGET_REPO is required}"
: "${TAG:?TAG is required}"

PACKAGING_ROOT="${PACKAGING_ROOT:-packaging}"
ZERO_SHA256="0000000000000000000000000000000000000000000000000000000000000000"

if [[ -z "${REGISTRY_TOKEN:-}" ]]; then
  echo "::error::Missing required secret ${TOKEN_NAME} for ${REGISTRY_NAME} publishing (${TARGET_REPO})." >&2
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      echo "### ${REGISTRY_NAME} publishing failed"
      echo ""
      echo "Missing required secret \`${TOKEN_NAME}\` for target repository \`${TARGET_REPO}\`."
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 1
fi

for mapping in "$@"; do
  src_rel="${mapping%%:*}"
  src_path="${PACKAGING_ROOT}/${src_rel}"
  if [[ ! -s "$src_path" ]]; then
    echo "::error::Missing backfilled manifest file: ${src_path}" >&2
    exit 1
  fi
  if grep -Fq "$ZERO_SHA256" "$src_path"; then
    echo "::error::Refusing to publish ${REGISTRY_NAME} manifest ${src_path} containing placeholder all-zero SHA-256." >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

export GH_TOKEN="$REGISTRY_TOKEN"
gh auth setup-git --hostname github.com

DEFAULT_BRANCH="$(gh api "repos/${TARGET_REPO}" --jq '.default_branch')"
if [[ -z "$DEFAULT_BRANCH" ]]; then
  echo "::error::Failed to resolve default branch for ${TARGET_REPO}" >&2
  exit 1
fi

PUSH_REPO="${FORK_REPO:-$TARGET_REPO}"
BRANCH_NAME="bump-broomie-${TAG}"
REPO_DIR="${WORK_DIR}/repo"

git clone --depth 1 --branch "$DEFAULT_BRANCH" "https://github.com/${PUSH_REPO}.git" "$REPO_DIR"
if [[ -n "${FORK_REPO:-}" && "$FORK_REPO" != "$TARGET_REPO" ]]; then
  git -C "$REPO_DIR" remote add upstream "https://github.com/${TARGET_REPO}.git"
  git -C "$REPO_DIR" fetch --depth 1 upstream "$DEFAULT_BRANCH"
  git -C "$REPO_DIR" checkout -B "$BRANCH_NAME" "upstream/${DEFAULT_BRANCH}"
else
  git -C "$REPO_DIR" checkout -B "$BRANCH_NAME"
fi

for mapping in "$@"; do
  src_rel="${mapping%%:*}"
  dst_rel="${mapping#*:}"
  dst_path="${REPO_DIR}/${dst_rel}"
  mkdir -p "$(dirname "$dst_path")"
  cp "${PACKAGING_ROOT}/${src_rel}" "$dst_path"
done

git -C "$REPO_DIR" config user.name "${GIT_AUTHOR_NAME:-Broomie Release Bot}"
git -C "$REPO_DIR" config user.email "${GIT_AUTHOR_EMAIL:-maintainers@era-oss.dev}"

if [[ -z "$(git -C "$REPO_DIR" status --porcelain)" ]]; then
  echo "${REGISTRY_NAME}: ${TARGET_REPO} is already up to date for ${TAG}."
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    echo "### ${REGISTRY_NAME}: already up to date (${TAG})" >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 0
fi

git -C "$REPO_DIR" add -A
git -C "$REPO_DIR" commit -m "chore(${REGISTRY_NAME}): update broomie to ${TAG}"
git -C "$REPO_DIR" push --force origin "HEAD:${BRANCH_NAME}"

HEAD_REF="$BRANCH_NAME"
if [[ -n "${FORK_REPO:-}" && "$FORK_REPO" != "$TARGET_REPO" ]]; then
  FORK_OWNER="${FORK_REPO%%/*}"
  HEAD_REF="${FORK_OWNER}:${BRANCH_NAME}"
fi

PR_TITLE="broomie ${TAG}"
PR_BODY="Automated release update for Broomie \`${TAG}\` with SHA-256 checksums verified from the signed GitHub Release."

EXISTING_PR="$(gh pr list --repo "$TARGET_REPO" --head "$HEAD_REF" --state open --json url --jq '.[0].url // ""')"
if [[ -n "$EXISTING_PR" ]]; then
  echo "Updated existing ${REGISTRY_NAME} PR: ${EXISTING_PR}"
  PR_URL="$EXISTING_PR"
else
  PR_URL="$(gh pr create \
    --repo "$TARGET_REPO" \
    --base "$DEFAULT_BRANCH" \
    --head "$HEAD_REF" \
    --title "$PR_TITLE" \
    --body "$PR_BODY")"
  echo "Opened ${REGISTRY_NAME} PR: ${PR_URL}"
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### ${REGISTRY_NAME} PR ready (${TAG})"
    echo ""
    echo "- Repository: \`${TARGET_REPO}\`"
    echo "- PR: ${PR_URL}"
  } >> "$GITHUB_STEP_SUMMARY"
fi
