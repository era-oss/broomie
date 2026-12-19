#!/usr/bin/env bash
# Resolve per-registry publishing outputs from secret presence and policy without
# ever printing secret values or referencing `secrets.*` in job-level `if:`.
set -euo pipefail

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"

PUBLISH_REGISTRIES="${PUBLISH_REGISTRIES:-false}"
EVENT_NAME="${EVENT_NAME:-push}"
INPUT_PUBLISH_REGISTRIES="${INPUT_PUBLISH_REGISTRIES:-false}"
VAR_REGISTRY_POLICY="${VAR_REGISTRY_POLICY:-}"

if [[ -n "$VAR_REGISTRY_POLICY" ]]; then
  case "$VAR_REGISTRY_POLICY" in
    optional|required) registry_policy="$VAR_REGISTRY_POLICY" ;;
    *)
      echo "::error::Invalid BROOMIE_REGISTRY_POLICY='$VAR_REGISTRY_POLICY' (expected 'optional' or 'required')." >&2
      exit 1
      ;;
  esac
elif [[ "$EVENT_NAME" == "workflow_dispatch" && "$INPUT_PUBLISH_REGISTRIES" == "true" ]]; then
  # Explicit manual request to publish registries fails closed unless opted out.
  registry_policy="required"
else
  registry_policy="optional"
fi

echo "registry_policy=${registry_policy}" >> "$GITHUB_OUTPUT"

skipped_rows=""
check_registry() {
  local key="$1" label="$2" secret_name="$3" secret_val="$4"
  if [[ "$PUBLISH_REGISTRIES" != "true" ]]; then
    echo "publish_${key}=false" >> "$GITHUB_OUTPUT"
    return
  fi

  if [[ -n "$secret_val" ]]; then
    echo "publish_${key}=true" >> "$GITHUB_OUTPUT"
  elif [[ "$registry_policy" == "required" ]]; then
    # Let the job run so it fails closed with the registry-specific error message.
    echo "publish_${key}=true" >> "$GITHUB_OUTPUT"
  else
    echo "publish_${key}=false" >> "$GITHUB_OUTPUT"
    echo "::warning::Skipping ${label} publishing: secret ${secret_name} is not configured (set BROOMIE_REGISTRY_POLICY=required to fail closed)."
    skipped_rows="${skipped_rows}- **${label}**: skipped (missing secret \`${secret_name}\`)\n"
  fi
}

check_registry "homebrew" "Homebrew Tap" "HOMEBREW_TAP_TOKEN" "${HOMEBREW_TAP_TOKEN:-}"
check_registry "winget" "WinGet" "WINGET_PAT" "${WINGET_PAT:-}"
check_registry "scoop" "Scoop Bucket" "SCOOP_BUCKET_TOKEN" "${SCOOP_BUCKET_TOKEN:-}"
check_registry "aur" "AUR" "AUR_SSH_PRIVATE_KEY" "${AUR_SSH_PRIVATE_KEY:-}"
check_registry "flathub" "Flathub" "FLATHUB_TOKEN" "${FLATHUB_TOKEN:-}"

if [[ -n "$skipped_rows" && -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Package Registry Publishing (policy: \`${registry_policy}\`)"
    echo ""
    printf '%b' "$skipped_rows"
    echo ""
    echo "Configure the missing secrets or set repository variable \`BROOMIE_REGISTRY_POLICY=required\` to fail closed."
  } >> "$GITHUB_STEP_SUMMARY"
fi
