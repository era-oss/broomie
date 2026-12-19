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
if env -i "${credentials[@]}" MACOS_SIGNING_MODE=developer-id \
  APPLE_CERTIFICATE_BASE64=dummy APPLE_CERTIFICATE_PASSWORD=dummy \
  APPLE_SIGNING_IDENTITY="Developer ID Application: Test" \
  bash "$signing" 2>"$tmp/log"; then
  echo 'error: developer-id signing passed without Apple notarization credentials' >&2
  exit 1
fi
env -i "${credentials[@]}" MACOS_SIGNING_MODE=developer-id \
  APPLE_CERTIFICATE_BASE64=dummy APPLE_CERTIFICATE_PASSWORD=dummy \
  APPLE_SIGNING_IDENTITY="Developer ID Application: Test" \
  APPLE_API_KEY_BASE64=dummy APPLE_API_KEY_ID=KID123 APPLE_API_ISSUER_ID=ISS123 \
  bash "$signing"
env -i PATH="$PATH" BROOMIE_SIGNING_POLICY=required \
  AZURE_TENANT_ID=t AZURE_CLIENT_ID=c AZURE_CLIENT_SECRET=s \
  AZURE_SIGNING_ENDPOINT=https://eus.codesigning.azure.net/ \
  AZURE_CODE_SIGNING_ACCOUNT_NAME=acct AZURE_CERT_PROFILE_NAME=prof \
  GPG_PRIVATE_KEY=dummy MINISIGN_SECRET_KEY=dummy \
  "BROOMIE_RELEASE_MINISIGN_PUBKEY=${dummy_minisig_pub}" \
  MACOS_SELF_SIGNED_CERT_BASE64=dummy MACOS_SELF_SIGNED_CERT_PASSWORD=dummy \
  MACOS_SELF_SIGNED_IDENTITY=dummy \
  bash "$signing"
if env -i "${credentials[@]}" WINDOWS_SIGNING_MODE=azure-trusted-signing bash "$signing" 2>"$tmp/log"; then
  echo 'error: azure-trusted-signing mode passed with only PFX credentials' >&2
  exit 1
fi

# Verify registry publishers and --require-real-checksums fail closed on missing tokens or 0000... hashes.
if python3 scripts/release/update_packaging_manifests.py --check --require-real-checksums >/dev/null 2>&1; then
  echo 'error: --require-real-checksums passed on placeholder 0000... manifests' >&2
  exit 1
fi
if env -i PATH="$PATH" REGISTRY_NAME=homebrew TOKEN_NAME=HOMEBREW_TAP_TOKEN \
  TARGET_REPO=era-oss/homebrew-tap TAG=v1.6.1 \
  bash scripts/release/publish_github_pr_registry.sh "macos/Formula/broomie.rb:Formula/broomie.rb" 2>"$tmp/log"; then
  echo 'error: publish_github_pr_registry.sh passed without REGISTRY_TOKEN' >&2
  exit 1
fi
if env -i PATH="$PATH" REGISTRY_NAME=homebrew TOKEN_NAME=HOMEBREW_TAP_TOKEN \
  REGISTRY_TOKEN=dummy TARGET_REPO=era-oss/homebrew-tap TAG=v1.6.1 \
  bash scripts/release/publish_github_pr_registry.sh "macos/Formula/broomie.rb:Formula/broomie.rb" 2>"$tmp/log"; then
  echo 'error: publish_github_pr_registry.sh passed with placeholder 0000... checksum' >&2
  exit 1
fi
if env -i PATH="$PATH" TAG=v1.6.1 bash scripts/release/publish_aur.sh 2>"$tmp/log"; then
  echo 'error: publish_aur.sh passed without AUR_SSH_PRIVATE_KEY' >&2
  exit 1
fi
if env -i PATH="$PATH" TAG=v1.6.1 AUR_SSH_PRIVATE_KEY=dummy bash scripts/release/publish_aur.sh 2>"$tmp/log"; then
  echo 'error: publish_aur.sh passed with placeholder 0000... checksum' >&2
  exit 1
fi

# Verify check_registry_targets.sh skips unconfigured registries by default on tag pushes,
# emits true only for configured secrets, and fails closed under required/manual dispatch.
reg_script="$PWD/scripts/release/check_registry_targets.sh"
: > "$GITHUB_OUTPUT"
: > "$GITHUB_STEP_SUMMARY"
env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" GITHUB_STEP_SUMMARY="$GITHUB_STEP_SUMMARY" \
  PUBLISH_REGISTRIES=true EVENT_NAME=push \
  bash "$reg_script" >"$tmp/reg.log" 2>&1
for key in homebrew winget scoop aur flathub; do
  if ! grep -qx "publish_${key}=false" "$GITHUB_OUTPUT"; then
    echo "error: expected publish_${key}=false when secret missing under default optional policy" >&2
    cat "$GITHUB_OUTPUT" "$tmp/reg.log" >&2
    exit 1
  fi
done
if ! grep -q "Skipping Homebrew Tap publishing" "$tmp/reg.log"; then
  echo "error: expected warning annotation when skipping unconfigured registry" >&2
  cat "$tmp/reg.log" >&2
  exit 1
fi

: > "$GITHUB_OUTPUT"
env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" GITHUB_STEP_SUMMARY="$GITHUB_STEP_SUMMARY" \
  PUBLISH_REGISTRIES=true EVENT_NAME=push HOMEBREW_TAP_TOKEN=dummy \
  bash "$reg_script" >"$tmp/reg.log" 2>&1
grep -qx "publish_homebrew=true" "$GITHUB_OUTPUT"
grep -qx "publish_winget=false" "$GITHUB_OUTPUT"

: > "$GITHUB_OUTPUT"
env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" GITHUB_STEP_SUMMARY="$GITHUB_STEP_SUMMARY" \
  PUBLISH_REGISTRIES=true EVENT_NAME=push VAR_REGISTRY_POLICY=required \
  bash "$reg_script" >"$tmp/reg.log" 2>&1
for key in homebrew winget scoop aur flathub; do
  grep -qx "publish_${key}=true" "$GITHUB_OUTPUT"
done

: > "$GITHUB_OUTPUT"
env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" GITHUB_STEP_SUMMARY="$GITHUB_STEP_SUMMARY" \
  PUBLISH_REGISTRIES=true EVENT_NAME=workflow_dispatch INPUT_PUBLISH_REGISTRIES=true \
  bash "$reg_script" >"$tmp/reg.log" 2>&1
for key in homebrew winget scoop aur flathub; do
  grep -qx "publish_${key}=true" "$GITHUB_OUTPUT"
done

: > "$GITHUB_OUTPUT"
env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" GITHUB_STEP_SUMMARY="$GITHUB_STEP_SUMMARY" \
  PUBLISH_REGISTRIES=false EVENT_NAME=push HOMEBREW_TAP_TOKEN=dummy \
  bash "$reg_script" >"$tmp/reg.log" 2>&1
grep -qx "publish_homebrew=false" "$GITHUB_OUTPUT"

if env -i PATH="$PATH" GITHUB_OUTPUT="$GITHUB_OUTPUT" \
  PUBLISH_REGISTRIES=true VAR_REGISTRY_POLICY=bogus \
  bash "$reg_script" 2>"$tmp/reg.log"; then
  echo 'error: check_registry_targets.sh accepted invalid BROOMIE_REGISTRY_POLICY' >&2
  exit 1
fi

# Verify bump_version.sh updates Cargo.toml and re-reads the bumped version in post-bump check_all.
bump_repo="$tmp/bump-repo"
bump_bin="$tmp/bump-bin"
mkdir -p "$bump_repo/scripts/release" "$bump_repo/scripts/audit" "$bump_repo/fuzz" \
  "$bump_repo/packaging/man" "$bump_repo/crates/broomie-gui/wix" "$bump_bin"
cp scripts/release/bump_version.sh "$bump_repo/scripts/release/bump_version.sh"
cp scripts/release/update_packaging_manifests.py "$bump_repo/scripts/release/update_packaging_manifests.py"
cp scripts/audit/lockfile_check.sh "$bump_repo/scripts/audit/lockfile_check.sh"
cp Cargo.toml Cargo.lock flake.nix snapcraft.yaml "$bump_repo/"
cp fuzz/Cargo.toml fuzz/Cargo.lock "$bump_repo/fuzz/"
cp -a packaging/. "$bump_repo/packaging/"
cp -a crates/broomie-gui/wix/. "$bump_repo/crates/broomie-gui/wix/"

cat >"$bump_bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  metadata)
    exit 0
    ;;
  run)
    ver="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')"
    printf '.TH BROOMIE 1 "" "broomie %s" "User Commands"\n' "$ver"
    exit 0
    ;;
  *)
    echo "unexpected stubbed cargo subcommand: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$bump_bin/cargo"

bump_target="9.9.9"
if ! PATH="$bump_bin:$PATH" bash "$bump_repo/scripts/release/bump_version.sh" --date 2026-01-02 "$bump_target" >"$tmp/bump.log" 2>&1; then
  echo "error: bump_version.sh failed in isolated temp tree:" >&2
  cat "$tmp/bump.log" >&2
  exit 1
fi
bumped_cargo_ver="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$bump_repo/Cargo.toml")"
if [[ "$bumped_cargo_ver" != "$bump_target" ]]; then
  echo "error: expected bumped Cargo.toml version ${bump_target}, got ${bumped_cargo_ver}" >&2
  exit 1
fi
PATH="$bump_bin:$PATH" bash "$bump_repo/scripts/release/bump_version.sh" --check >"$tmp/bump-check.log" 2>&1
PATH="$bump_bin:$PATH" bash "$bump_repo/scripts/release/bump_version.sh" --check "$bump_target" >>"$tmp/bump-check.log" 2>&1
PATH="$bump_bin:$PATH" bash "$bump_repo/scripts/release/bump_version.sh" --dry-run 9.9.10 >>"$tmp/bump-check.log" 2>&1
after_dry_run_ver="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' "$bump_repo/Cargo.toml")"
if [[ "$after_dry_run_ver" != "$bump_target" ]]; then
  echo "error: bump_version.sh --dry-run mutated Cargo.toml (${after_dry_run_ver} != ${bump_target})" >&2
  exit 1
fi

echo 'Release eligibility, signing preflight, and bump_version cases passed.'
