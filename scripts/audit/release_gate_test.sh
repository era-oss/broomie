#!/usr/bin/env bash
# Exercise the release decision against synthetic API responses, without a GitHub token.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export GITHUB_REPOSITORY='test/broomie'
export GITHUB_OUTPUT="$tmp/output" GITHUB_STEP_SUMMARY="$tmp/summary"
export TEST_SHA
TEST_SHA="$(git rev-parse HEAD)"
export TEST_MAIN="$TEST_SHA" TEST_PR_APPROVAL=true TEST_EVENT=push TEST_CONCLUSION=success TEST_CI_SHA="$TEST_SHA"

gh() {
  case "$2" in
    */git/ref/heads/main) printf '%s\n' "$TEST_MAIN" ;;
    */commits/*/pulls)
      jq -n --arg sha "$TEST_SHA" --arg repo "$GITHUB_REPOSITORY" --argjson approved "$TEST_PR_APPROVAL" '
        [{merge_commit_sha: $sha, merged_at: "2026-01-01T00:00:00Z", base: {ref: "main"},
          head: {ref: "release-prep", repo: {full_name: $repo}},
          labels: (if $approved then [{name: "release-approved"}] else [] end)}]'
      ;;
    */actions/workflows/ci.yml/runs\?*)
      jq -n --arg sha "$TEST_CI_SHA" --arg event "$TEST_EVENT" --arg conclusion "$TEST_CONCLUSION" '
        {workflow_runs: [{head_sha: $sha, event: $event, head_branch: "main", status: "completed", conclusion: $conclusion}]}'
      ;;
    *) return 1 ;;
  esac
}
export -f gh

check() {
  local description="$1" expected_status="$2" expected_eligible="$3" rc=0
  : > "$GITHUB_OUTPUT"
  bash scripts/release/check_release_candidate.sh >"$tmp/log" 2>&1 || rc=$?
  local eligible=false
  grep -qx 'eligible=true' "$GITHUB_OUTPUT" && eligible=true
  if [[ "$rc" != "$expected_status" || "$eligible" != "$expected_eligible" ]]; then
    echo "error: $description: got exit=$rc eligible=$eligible" >&2
    cat "$tmp/log" "$GITHUB_STEP_SUMMARY" >&2
    return 1
  fi
}

AUTOMATIC=true DRY_RUN=false check 'green exact main push plus approval' 0 true
AUTOMATIC=true DRY_RUN=false TEST_PR_APPROVAL=false check 'missing approval' 0 false
AUTOMATIC=true DRY_RUN=false TEST_MAIN=old check 'main has advanced' 0 false
AUTOMATIC=true DRY_RUN=false TEST_CI_SHA=old check 'CI checked another SHA' 0 false
AUTOMATIC=true DRY_RUN=false TEST_EVENT=pull_request check 'CI checked a PR' 0 false
AUTOMATIC=true DRY_RUN=false TEST_CONCLUSION=failure check 'main CI failed' 0 false
AUTOMATIC=false DRY_RUN=false TEST_CONCLUSION=cancelled check 'manual release with cancelled CI' 1 false
AUTOMATIC=false DRY_RUN=true TEST_CONCLUSION=cancelled check 'manual preview with cancelled CI' 0 true

signing="$PWD/scripts/release/check_signing_credentials.sh"
env -i PATH="$PATH" bash "$signing"
if env -i PATH="$PATH" BROOMIE_SIGNING_POLICY=required bash "$signing" 2>"$tmp/log"; then
  echo 'error: required signing passed without credentials' >&2
  exit 1
fi
dummy_minisig_pub="RWQf6LRCGA9i53mlYecO4I""zT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3"
credentials=(PATH="$PATH" BROOMIE_SIGNING_POLICY=required WINDOWS_SIGN_PFX_BASE64=dummy
  WINDOWS_SIGN_PASSWORD=dummy GPG_PRIVATE_KEY=dummy MINISIGN_SECRET_KEY=dummy
  "BROOMIE_RELEASE_MINISIGN_PUBKEY=${dummy_minisig_pub}"
  MACOS_SELF_SIGNED_CERT_BASE64=dummy MACOS_SELF_SIGNED_CERT_PASSWORD=dummy
  MACOS_SELF_SIGNED_IDENTITY=dummy)
env -i "${credentials[@]}" bash "$signing"
if env -i PATH="$PATH" BROOMIE_SIGNING_POLICY=required WINDOWS_SIGN_PFX_BASE64=dummy \
  WINDOWS_SIGN_PASSWORD=dummy GPG_PRIVATE_KEY=dummy \
  "BROOMIE_RELEASE_MINISIGN_PUBKEY=${dummy_minisig_pub}" \
  MACOS_SELF_SIGNED_CERT_BASE64=dummy MACOS_SELF_SIGNED_CERT_PASSWORD=dummy \
  MACOS_SELF_SIGNED_IDENTITY=dummy bash "$signing" 2>"$tmp/log"; then
  echo 'error: required signing passed without MINISIGN_SECRET_KEY' >&2
  exit 1
fi
if env -i "${credentials[@]}" BROOMIE_RELEASE_MINISIGN_PUBKEY=invalid-key bash "$signing" 2>"$tmp/log"; then
  echo 'error: required signing accepted invalid BROOMIE_RELEASE_MINISIGN_PUBKEY' >&2
  exit 1
fi
if env -i "${credentials[@]}" MACOS_SIGNING_MODE=developer-id bash "$signing" 2>"$tmp/log"; then
  echo 'error: developer-id signing accepted only a local certificate' >&2
  exit 1
fi

echo 'Release eligibility and signing preflight cases passed.'
