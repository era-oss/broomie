#!/usr/bin/env bash
# Keep this aligned with the credential selection in the Windows/macOS signing scripts.
set -euo pipefail

if [[ "${BROOMIE_SIGNING_POLICY:-}" != required ]]; then
  exit 0
fi

missing=()
for var in WINDOWS_SIGN_PFX_BASE64 WINDOWS_SIGN_PASSWORD GPG_PRIVATE_KEY; do
  [[ -n "${!var:-}" ]] || missing+=("$var")
done
apple_cert() {
  [[ -n "${APPLE_CERTIFICATE_BASE64:-}" && -n "${APPLE_CERTIFICATE_PASSWORD:-}" && -n "${APPLE_SIGNING_IDENTITY:-}" ]]
}
local_cert() {
  [[ -n "${MACOS_SELF_SIGNED_CERT_BASE64:-}" && -n "${MACOS_SELF_SIGNED_CERT_PASSWORD:-}" && -n "${MACOS_SELF_SIGNED_IDENTITY:-}" ]]
}
case "${MACOS_SIGNING_MODE:-auto}" in
  auto|self-signed) apple_cert || local_cert || missing+=("macOS signing credentials") ;;
  developer-id) apple_cert || missing+=("Apple Developer ID credentials") ;;
  *) echo 'error: MACOS_SIGNING_MODE must be auto, developer-id, or self-signed for releases' >&2; exit 1 ;;
esac

if (( ${#missing[@]} > 0 )); then
  printf 'error: BROOMIE_SIGNING_POLICY=required but credentials are missing: %s\n' "${missing[*]}" >&2
  exit 1
fi
