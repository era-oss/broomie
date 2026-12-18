#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <target> <distrib_dir>" >&2
  exit 2
fi

TARGET="$1"
DISTRIB_DIR="$2"

if [[ ! -d "$DISTRIB_DIR" ]]; then
  echo "error: distrib directory not found: $DISTRIB_DIR" >&2
  exit 1
fi

REQUESTED_MODE="${MACOS_SIGNING_MODE:-}"
IS_TAG_RELEASE=0
if [[ "${GITHUB_REF_TYPE:-}" == "tag" || ( "${GITHUB_WORKFLOW:-}" == "Release" && "${GITHUB_EVENT_NAME:-}" != "workflow_dispatch" ) ]]; then
  IS_TAG_RELEASE=1
fi
ALLOW_SMOKE=0
if [[ "${BROOMIE_ALLOW_UNSIGNED_SMOKE:-0}" == "1" && "$IS_TAG_RELEASE" -eq 0 ]]; then
  ALLOW_SMOKE=1
fi

SIGNING_MODE=""
CERT_B64=""
CERT_PASS=""
SIGNING_IDENTITY=""
CERT_SHA1=""

if [[ "$REQUESTED_MODE" == "adhoc" ]]; then
  if [[ "$ALLOW_SMOKE" -ne 1 ]]; then
    echo "error: MACOS_SIGNING_MODE=adhoc is disallowed for release signing (set BROOMIE_ALLOW_UNSIGNED_SMOKE=1 only for non-release smoke builds)" >&2
    exit 1
  fi
  SIGNING_MODE="adhoc"
elif [[ -n "${APPLE_CERTIFICATE_BASE64:-}" && -n "${APPLE_CERTIFICATE_PASSWORD:-}" && -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  CERT_B64="$APPLE_CERTIFICATE_BASE64"
  CERT_PASS="$APPLE_CERTIFICATE_PASSWORD"
  SIGNING_IDENTITY="$APPLE_SIGNING_IDENTITY"
  if [[ "$REQUESTED_MODE" == "self-signed" ]]; then
    SIGNING_MODE="self-signed"
  elif [[ -z "$REQUESTED_MODE" || "$REQUESTED_MODE" == "auto" || "$REQUESTED_MODE" == "developer-id" ]]; then
    SIGNING_MODE="developer-id"
  else
    echo "error: unsupported MACOS_SIGNING_MODE '$REQUESTED_MODE'" >&2
    exit 2
  fi
elif [[ -n "${MACOS_SELF_SIGNED_CERT_BASE64:-}" && -n "${MACOS_SELF_SIGNED_CERT_PASSWORD:-}" && -n "${MACOS_SELF_SIGNED_IDENTITY:-}" ]]; then
  if [[ "$REQUESTED_MODE" == "developer-id" ]]; then
    echo "error: MACOS_SIGNING_MODE=developer-id requested but APPLE_CERTIFICATE_* secrets are unset" >&2
    exit 1
  fi
  SIGNING_MODE="self-signed"
  CERT_B64="$MACOS_SELF_SIGNED_CERT_BASE64"
  CERT_PASS="$MACOS_SELF_SIGNED_CERT_PASSWORD"
  SIGNING_IDENTITY="$MACOS_SELF_SIGNED_IDENTITY"
else
  if [[ "${BROOMIE_SIGNING_POLICY:-}" == "required" ]]; then
    echo "error: BROOMIE_SIGNING_POLICY=required but macOS signing secrets (APPLE_CERTIFICATE_BASE64/PASSWORD/IDENTITY or MACOS_SELF_SIGNED_*) are unset." >&2
    exit 1
  fi
  echo "warning: macOS signing secrets are unset; publishing UNSIGNED standalone archives (BROOMIE_SIGNING_POLICY is not 'required')." >&2
  exit 0
fi

if [[ "$SIGNING_MODE" == "adhoc" ]]; then
  echo "warning: BROOMIE_ALLOW_UNSIGNED_SMOKE=1 active; skipping standalone macOS .tar.xz certificate signing for smoke build." >&2
  exit 0
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/broomie-macos-standalone-sign.XXXXXX")"
KEYCHAIN_PATH="$WORK_DIR/broomie-build.keychain-db"
PREV_KEYCHAINS=()

cleanup() {
  if [[ -f "$KEYCHAIN_PATH" ]]; then
    if [[ ${#PREV_KEYCHAINS[@]} -gt 0 ]]; then
      security list-keychains -d user -s "${PREV_KEYCHAINS[@]}" >/dev/null 2>&1 || true
    fi
    security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

CERT_PATH="$WORK_DIR/signing-cert.p12"
KEYCHAIN_PASS="$(openssl rand -hex 24)"
printf '%s' "$CERT_B64" | base64 --decode > "$CERT_PATH"
chmod 600 "$CERT_PATH"

while IFS= read -r line; do
  cleaned="${line//\"/}"
  cleaned="${cleaned#"${cleaned%%[![:space:]]*}"}"
  cleaned="${cleaned%"${cleaned##*[![:space:]]}"}"
  if [[ -n "$cleaned" ]]; then
    PREV_KEYCHAINS+=("$cleaned")
  fi
done < <(security list-keychains -d user)

security create-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
security unlock-keychain -p "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
security import "$CERT_PATH" -P "$CERT_PASS" -A -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
if [[ ${#PREV_KEYCHAINS[@]} -gt 0 ]]; then
  security list-keychains -d user -s "$KEYCHAIN_PATH" "${PREV_KEYCHAINS[@]}"
else
  security list-keychains -d user -s "$KEYCHAIN_PATH"
fi

if [[ "$SIGNING_MODE" == "self-signed" ]]; then
  if [[ "$SIGNING_IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    CERT_SHA1="$(printf '%s' "$SIGNING_IDENTITY" | tr '[:upper:]' '[:lower:]')"
  else
    ident_out="$(security find-identity -p codesigning "$KEYCHAIN_PATH" 2>/dev/null || true)"
    CERT_SHA1="$(printf '%s\n' "$ident_out" | awk -v target="$SIGNING_IDENTITY" '
      $0 ~ /^[[:space:]]*[0-9]+\)[[:space:]]+[0-9A-Fa-f]{40}[[:space:]]+/ {
        sha = tolower($2)
        if (index($0, "\"" target "\"") > 0) {
          found = 1
          print sha
          exit
        }
        if (first == "") first = sha
      }
      END {
        if (!found && first != "") print first
      }
    ')"
    if [[ -z "$CERT_SHA1" ]]; then
      CERT_SHA1="$(security find-certificate -Z "$KEYCHAIN_PATH" 2>/dev/null | awk '/^SHA-1 hash:/ { print tolower($3); exit }')"
    fi
  fi
  if [[ ! "$CERT_SHA1" =~ ^[0-9a-f]{40}$ ]]; then
    echo "error: failed to resolve SHA-1 fingerprint for self-signed identity '$SIGNING_IDENTITY'" >&2
    exit 1
  fi
fi

sign_and_verify_binary() {
  local bin_path="$1"
  local identifier="$2"
  if [[ "$SIGNING_MODE" == "developer-id" ]]; then
    codesign --force --options runtime --timestamp \
      --sign "$SIGNING_IDENTITY" \
      --identifier "$identifier" \
      "$bin_path"
  else
    local dr_expr="=designated => identifier \"${identifier}\" and certificate root = H\"${CERT_SHA1}\""
    local runtime_flags=()
    if [[ "${MACOS_SELF_SIGNED_HARDENED_RUNTIME:-0}" == "1" ]]; then
      runtime_flags=(--options runtime)
    fi
    codesign --force --timestamp=none "${runtime_flags[@]}" \
      --keychain "$KEYCHAIN_PATH" \
      --sign "$CERT_SHA1" \
      --identifier "$identifier" \
      --requirements "$dr_expr" \
      "$bin_path"
  fi

  codesign --verify --strict --verbose=2 "$bin_path"
  local dr_out
  dr_out="$(codesign -d -r- "$bin_path" 2>&1)"
  echo "$dr_out"

  if ! grep -q "identifier \"${identifier}\"" <<<"$dr_out"; then
    echo "error: missing expected identifier '${identifier}' in DR for ${bin_path}" >&2
    exit 1
  fi
  if grep -q 'cdhash' <<<"$dr_out"; then
    echo "error: unexpected cdhash DR for ${bin_path}" >&2
    exit 1
  fi
  if [[ "$SIGNING_MODE" == "developer-id" ]]; then
    if ! grep -q 'anchor apple generic' <<<"$dr_out" || ! grep -q 'subject\.OU' <<<"$dr_out"; then
      echo "error: Developer ID DR missing anchor/subject.OU for ${bin_path}" >&2
      exit 1
    fi
  else
    if ! grep -q 'certificate root = H"' <<<"$dr_out"; then
      echo "error: self-signed DR missing certificate root hash for ${bin_path}" >&2
      exit 1
    fi
  fi
}

process_archive() {
  local archive="$1"
  local bin_name="$2"
  local identifier="$3"

  local base_name
  base_name="$(basename "$archive")"
  local unpack_dir="$WORK_DIR/unpack-${bin_name}"
  rm -rf "$unpack_dir"
  mkdir -p "$unpack_dir"

  tar -xf "$archive" -C "$unpack_dir"

  local bin_path
  bin_path="$(find "$unpack_dir" -type f -name "$bin_name" | head -n1)"
  if [[ -z "$bin_path" ]]; then
    echo "error: binary '$bin_name' not found inside '$archive'" >&2
    exit 1
  fi

  chmod +x "$bin_path"
  sign_and_verify_binary "$bin_path" "$identifier"

  local entries=()
  while IFS= read -r entry; do
    entries+=("$entry")
  done < <(ls -A "$unpack_dir")
  if [[ ${#entries[@]} -eq 0 ]]; then
    echo "error: unpacked archive '$archive' is empty" >&2
    exit 1
  fi

  local tmp_archive="$WORK_DIR/${base_name}.tmp"
  case "$base_name" in
    *.tar.xz)
      COPYFILE_DISABLE=1 tar -C "$unpack_dir" -cJf "$tmp_archive" "${entries[@]}"
      ;;
    *.tar.gz|*.tgz)
      COPYFILE_DISABLE=1 tar -C "$unpack_dir" -czf "$tmp_archive" "${entries[@]}"
      ;;
    *)
      echo "error: unsupported archive format '$base_name'" >&2
      exit 1
      ;;
  esac

  mv -f "$tmp_archive" "$archive"
  (
    cd "$DISTRIB_DIR"
    shasum -a 256 "$base_name" > "${base_name}.sha256"
  )
  echo "Signed standalone archive $base_name (mode=$SIGNING_MODE, id=$identifier)"
}

notarize_standalone_binaries() {
  if [[ "$SIGNING_MODE" != "developer-id" ]]; then
    return 0
  fi

  local notary_api_key_b64="${APPLE_API_KEY_BASE64:-${APPLE_NOTARY_KEY:-}}"
  local require_notary="${BROOMIE_REQUIRE_NOTARIZATION:-}"
  if [[ -z "$require_notary" ]]; then
    if [[ "${BROOMIE_SIGNING_POLICY:-}" == "required" ]]; then
      require_notary="1"
    else
      require_notary="0"
    fi
  fi

  local notary_stage="$WORK_DIR/notary-standalone"
  mkdir -p "$notary_stage"
  local bin_count=0
  for bin_name in broomie broomie-gui broomie-helper; do
    local candidate
    candidate="$(find "$WORK_DIR/unpack-${bin_name}" -type f -name "$bin_name" 2>/dev/null | head -n1 || true)"
    if [[ -n "$candidate" && -f "$candidate" ]]; then
      cp "$candidate" "$notary_stage/$bin_name"
      bin_count=$((bin_count + 1))
    fi
  done
  if [[ "$bin_count" -eq 0 ]]; then
    return 0
  fi

  local notary_zip="$WORK_DIR/broomie-standalone-${TARGET}-notary.zip"
  ditto -c -k "$notary_stage" "$notary_zip"

  if [[ -n "$notary_api_key_b64" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
    local notary_key="$WORK_DIR/AuthKey.p8"
    printf '%s' "$notary_api_key_b64" | base64 --decode > "$notary_key"
    chmod 600 "$notary_key"
    xcrun notarytool submit "$notary_zip" \
      --key "$notary_key" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER_ID" \
      --wait
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    xcrun notarytool submit "$notary_zip" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
  elif [[ "$require_notary" == "1" ]]; then
    echo "error: Developer ID notarization required for standalone binaries but Apple notarization credentials are unset" >&2
    exit 1
  else
    echo "info: Developer ID signed standalone binaries; skipping notarization because notary credentials are unset."
  fi
}

sign_matching_archives() {
  local pkg_prefix="$1"
  local bin_name="$2"
  local identifier="$3"
  local found=0
  while IFS= read -r archive; do
    found=1
    process_archive "$archive" "$bin_name" "$identifier"
  done < <(find "$DISTRIB_DIR" -maxdepth 1 -type f -name "${pkg_prefix}-*${TARGET}.tar.*" ! -name "*.sha256" | sort)

  if [[ "$found" -eq 0 ]]; then
    echo "error: expected archive matching ${pkg_prefix}-*${TARGET}.tar.* in $DISTRIB_DIR" >&2
    exit 1
  fi
}

sign_matching_archives "broomie-cli" "broomie" "dev.broomie.cli"
sign_matching_archives "broomie-gui" "broomie-gui" "dev.broomie.app"
sign_matching_archives "broomie-helper" "broomie-helper" "dev.broomie.helper"
notarize_standalone_binaries
