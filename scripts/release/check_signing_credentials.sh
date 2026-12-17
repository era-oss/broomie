#!/usr/bin/env bash
# Keep this aligned with the credential selection in the Windows/macOS signing scripts.
set -euo pipefail

if [[ "${BROOMIE_SIGNING_POLICY:-}" != required ]]; then
  exit 0
fi

missing=()
for var in GPG_PRIVATE_KEY MINISIGN_SECRET_KEY; do
  [[ -n "${!var:-}" ]] || missing+=("$var")
done

windows_pfx_creds() {
  [[ -n "${WINDOWS_SIGN_PFX_BASE64:-}" && -n "${WINDOWS_SIGN_PASSWORD:-}" ]]
}
windows_azure_creds() {
  [[ -n "${AZURE_TENANT_ID:-}" && -n "${AZURE_CLIENT_ID:-}" && -n "${AZURE_CLIENT_SECRET:-}" && -n "${AZURE_SIGNING_ENDPOINT:-}" && -n "${AZURE_CODE_SIGNING_ACCOUNT_NAME:-}" && -n "${AZURE_CERT_PROFILE_NAME:-}" ]]
}
case "${WINDOWS_SIGNING_MODE:-auto}" in
  auto)
    windows_azure_creds || windows_pfx_creds || missing+=("Windows signing credentials (AZURE_* or WINDOWS_SIGN_PFX_*)")
    ;;
  azure-trusted-signing)
    windows_azure_creds || missing+=("Azure Trusted Signing credentials (AZURE_TENANT_ID/CLIENT_ID/CLIENT_SECRET/SIGNING_ENDPOINT/CODE_SIGNING_ACCOUNT_NAME/CERT_PROFILE_NAME)")
    ;;
  pfx)
    windows_pfx_creds || missing+=("WINDOWS_SIGN_PFX_BASE64 WINDOWS_SIGN_PASSWORD")
    ;;
  *)
    echo 'error: WINDOWS_SIGNING_MODE must be auto, azure-trusted-signing, or pfx for releases' >&2
    exit 1
    ;;
esac

if [[ -n "${BROOMIE_RELEASE_MINISIGN_PUBKEY:-}" ]]; then
  pub_line="$(printf '%s\n' "$BROOMIE_RELEASE_MINISIGN_PUBKEY" | grep -v '^untrusted comment:' | tr -d '[:space:]' || true)"
  if [[ ! "$pub_line" =~ ^RW[A-Za-z0-9+/=]{40,}$ ]]; then
    echo 'error: BROOMIE_RELEASE_MINISIGN_PUBKEY must be a valid RW... Minisign public key' >&2
    exit 1
  fi
elif [[ -f "crates/broomie-core/src/update_sig.rs" ]] && grep -q 'RWQf6LRCGA9i53mlYecO4I' crates/broomie-core/src/update_sig.rs; then
  missing+=("BROOMIE_RELEASE_MINISIGN_PUBKEY")
fi

apple_cert() {
  [[ -n "${APPLE_CERTIFICATE_BASE64:-}" && -n "${APPLE_CERTIFICATE_PASSWORD:-}" && -n "${APPLE_SIGNING_IDENTITY:-}" ]]
}
apple_notary() {
  [[ -n "${APPLE_API_KEY_BASE64:-${APPLE_NOTARY_KEY:-}}" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]] ||
    [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]
}
local_cert() {
  [[ -n "${MACOS_SELF_SIGNED_CERT_BASE64:-}" && -n "${MACOS_SELF_SIGNED_CERT_PASSWORD:-}" && -n "${MACOS_SELF_SIGNED_IDENTITY:-}" ]]
}

case "${MACOS_SIGNING_MODE:-auto}" in
  auto)
    if apple_cert; then
      if [[ "${BROOMIE_REQUIRE_NOTARIZATION:-1}" == "1" ]] && ! apple_notary; then
        missing+=("Apple notarization credentials (APPLE_API_KEY_BASE64+KEY_ID+ISSUER_ID or APPLE_ID+APP_PASSWORD+TEAM_ID)")
      fi
    elif local_cert; then
      if [[ "${BROOMIE_REQUIRE_NOTARIZATION:-0}" == "1" ]]; then
        missing+=("Apple Developer ID + notarization credentials")
      fi
    else
      missing+=("macOS signing credentials")
    fi
    ;;
  self-signed)
    apple_cert || local_cert || missing+=("macOS self-signed credentials")
    ;;
  developer-id)
    apple_cert || missing+=("Apple Developer ID credentials (APPLE_CERTIFICATE_BASE64/PASSWORD/IDENTITY)")
    if [[ "${BROOMIE_REQUIRE_NOTARIZATION:-1}" != "0" ]]; then
      apple_notary || missing+=("Apple notarization credentials (APPLE_API_KEY_BASE64+KEY_ID+ISSUER_ID or APPLE_ID+APP_PASSWORD+TEAM_ID)")
    fi
    ;;
  *)
    echo 'error: MACOS_SIGNING_MODE must be auto, developer-id, or self-signed for releases' >&2
    exit 1
    ;;
esac

if (( ${#missing[@]} > 0 )); then
  printf 'error: BROOMIE_SIGNING_POLICY=required but credentials are missing: %s\n' "${missing[*]}" >&2
  exit 1
fi
