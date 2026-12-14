#!/usr/bin/env bash
# Keep this aligned with the credential selection in the Windows/macOS signing scripts.
set -euo pipefail

if [[ "${BROOMIE_SIGNING_POLICY:-}" != required ]]; then
  exit 0
fi

missing=()
for var in WINDOWS_SIGN_PFX_BASE64 WINDOWS_SIGN_PASSWORD GPG_PRIVATE_KEY MINISIGN_SECRET_KEY; do
  [[ -n "${!var:-}" ]] || missing+=("$var")
done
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
