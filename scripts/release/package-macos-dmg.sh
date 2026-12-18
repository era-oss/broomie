#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 6 || $# -gt 7 ]]; then
  echo "Usage: $0 <tag> <target> <gui_bin> <cli_bin> <icns_path> <out_dir> [helper_bin]" >&2
  exit 2
fi

TAG="$1"
TARGET="$2"
GUI_BIN="$3"
CLI_BIN="$4"
ICNS_PATH="$5"
OUT_DIR="$6"
HELPER_BIN="${7:-${HELPER_BIN:-}}"

for required_file in "$GUI_BIN" "$CLI_BIN" "$ICNS_PATH"; do
  if [[ ! -f "$required_file" ]]; then
    echo "error: required input file not found: $required_file" >&2
    exit 1
  fi
done
if [[ -n "$HELPER_BIN" && ! -f "$HELPER_BIN" ]]; then
  echo "error: helper binary not found: $HELPER_BIN" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"

VERSION="${TAG#v}"
VERSION="${VERSION#V}"
if [[ -z "$VERSION" ]]; then
  echo "error: could not derive bundle version from tag '$TAG'" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/broomie-macos-dmg.XXXXXX")"
KEYCHAIN_PATH=""
PREV_KEYCHAINS=()

cleanup() {
  if [[ -n "$KEYCHAIN_PATH" && -f "$KEYCHAIN_PATH" ]]; then
    if [[ ${#PREV_KEYCHAINS[@]} -gt 0 ]]; then
      security list-keychains -d user -s "${PREV_KEYCHAINS[@]}" >/dev/null 2>&1 || true
    fi
    security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

APP_DIR="$WORK_DIR/Broomie.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RESOURCES_DIR="$APP_DIR/Contents/Resources"
LAUNCH_SERVICES_DIR="$APP_DIR/Contents/Library/LaunchServices"
mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

cp "$GUI_BIN" "$MACOS_DIR/broomie-gui"
cp "$CLI_BIN" "$MACOS_DIR/broomie"
chmod +x "$MACOS_DIR/broomie-gui" "$MACOS_DIR/broomie"
if [[ -n "$HELPER_BIN" ]]; then
  mkdir -p "$LAUNCH_SERVICES_DIR"
  cp "$HELPER_BIN" "$LAUNCH_SERVICES_DIR/dev.broomie.helper"
  cp "$HELPER_BIN" "$MACOS_DIR/broomie-helper"
  chmod +x "$LAUNCH_SERVICES_DIR/dev.broomie.helper" "$MACOS_DIR/broomie-helper"
fi
cp "$ICNS_PATH" "$RESOURCES_DIR/Broomie.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Broomie</string>
  <key>CFBundleExecutable</key>
  <string>broomie-gui</string>
  <key>CFBundleIconFile</key>
  <string>Broomie.icns</string>
  <key>CFBundleIdentifier</key>
  <string>dev.broomie.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Broomie</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSApplicationCategoryType</key>
  <string>public.app-category.utilities</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSDesktopFolderUsageDescription</key>
  <string>Broomie inspects Desktop files when you analyze disk space, find duplicates, or scan caches.</string>
  <key>NSDocumentsFolderUsageDescription</key>
  <string>Broomie inspects Documents files when you analyze disk space, find duplicates, or scan developer artifacts.</string>
  <key>NSDownloadsFolderUsageDescription</key>
  <string>Broomie scans Downloads for old installer packages (.dmg/.pkg), large files, and duplicates.</string>
  <key>NSRemovableVolumesUsageDescription</key>
  <string>Broomie inspects removable volumes when you run external-drive cleanup or read-only data recovery.</string>
</dict>
</plist>
EOF

plutil -lint "$APP_DIR/Contents/Info.plist"

REQUESTED_MODE="${MACOS_SIGNING_MODE:-}"
NOTARY_API_KEY_B64="${APPLE_API_KEY_BASE64:-${APPLE_NOTARY_KEY:-}}"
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
    echo "error: MACOS_SIGNING_MODE=adhoc is disallowed for release DMG packaging (set BROOMIE_ALLOW_UNSIGNED_SMOKE=1 only for non-release smoke builds)" >&2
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
  # No certificate. Releasing nothing is worse than releasing an ad-hoc bundle: arm64 macOS
  # refuses to execute a Mach-O without at least an ad-hoc signature. v1.2.0 `exit 0`'d here and
  # published a release with no `.dmg` at all.
  if [[ "${BROOMIE_SIGNING_POLICY:-}" == "required" ]]; then
    echo "error: BROOMIE_SIGNING_POLICY=required but macOS signing secrets (APPLE_CERTIFICATE_BASE64/PASSWORD/IDENTITY or MACOS_SELF_SIGNED_*) are unset." >&2
    exit 1
  fi
  echo "warning: macOS signing secrets are unset; packaging an AD-HOC signed DMG (BROOMIE_SIGNING_POLICY is not 'required'). macOS will gatekeeper-prompt on first launch." >&2
  SIGNING_MODE="adhoc"
fi

setup_ephemeral_keychain() {
  local cert_path="$WORK_DIR/signing-cert.p12"
  local keychain_pass
  KEYCHAIN_PATH="$WORK_DIR/broomie-build.keychain-db"
  keychain_pass="$(openssl rand -hex 24)"

  printf '%s' "$CERT_B64" | base64 --decode > "$cert_path"
  chmod 600 "$cert_path"

  while IFS= read -r line; do
    cleaned="${line//\"/}"
    cleaned="${cleaned#"${cleaned%%[![:space:]]*}"}"
    cleaned="${cleaned%"${cleaned##*[![:space:]]}"}"
    if [[ -n "$cleaned" ]]; then
      PREV_KEYCHAINS+=("$cleaned")
    fi
  done < <(security list-keychains -d user)

  security create-keychain -p "$keychain_pass" "$KEYCHAIN_PATH"
  security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
  security unlock-keychain -p "$keychain_pass" "$KEYCHAIN_PATH"
  security import "$cert_path" -P "$CERT_PASS" -A -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_pass" "$KEYCHAIN_PATH"
  if [[ ${#PREV_KEYCHAINS[@]} -gt 0 ]]; then
    security list-keychains -d user -s "$KEYCHAIN_PATH" "${PREV_KEYCHAINS[@]}"
  else
    security list-keychains -d user -s "$KEYCHAIN_PATH"
  fi
}

resolve_self_signed_sha1() {
  if [[ "$SIGNING_IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    CERT_SHA1="$(printf '%s' "$SIGNING_IDENTITY" | tr '[:upper:]' '[:lower:]')"
    return
  fi

  local ident_out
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

  if [[ ! "$CERT_SHA1" =~ ^[0-9a-f]{40}$ ]]; then
    echo "error: failed to resolve 40-char SHA-1 fingerprint for self-signed identity '$SIGNING_IDENTITY'" >&2
    exit 1
  fi
}

sign_target() {
  local target_path="$1"
  local identifier="$2"
  case "$SIGNING_MODE" in
    developer-id)
      codesign --force --options runtime --timestamp \
        --sign "$SIGNING_IDENTITY" \
        --identifier "$identifier" \
        "$target_path"
      ;;
    self-signed)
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
        "$target_path"
      ;;
    adhoc)
      codesign --force --sign - --identifier "$identifier" "$target_path"
      ;;
    *)
      echo "error: internal invalid signing mode '$SIGNING_MODE'" >&2
      exit 1
      ;;
  esac
}

verify_designated_requirement() {
  local target_path="$1"
  local expected_id="$2"
  local dr_out
  dr_out="$(codesign -d -r- "$target_path" 2>&1)"
  echo "$dr_out"

  if [[ "$SIGNING_MODE" == "developer-id" ]]; then
    if ! grep -q "identifier \"${expected_id}\"" <<<"$dr_out"; then
      echo "error: missing expected identifier '${expected_id}' in Designated Requirement for ${target_path}" >&2
      exit 1
    fi
    if ! grep -q 'anchor apple generic' <<<"$dr_out" || ! grep -q 'subject\.OU' <<<"$dr_out"; then
      echo "error: Developer ID Designated Requirement missing anchor/subject.OU for ${target_path}" >&2
      exit 1
    fi
    if grep -q 'cdhash' <<<"$dr_out"; then
      echo "error: Developer ID build unexpectedly produced cdhash Designated Requirement for ${target_path}" >&2
      exit 1
    fi
  elif [[ "$SIGNING_MODE" == "self-signed" ]]; then
    if ! grep -q "identifier \"${expected_id}\"" <<<"$dr_out"; then
      echo "error: missing expected identifier '${expected_id}' in Designated Requirement for ${target_path}" >&2
      exit 1
    fi
    if ! grep -q 'certificate root = H"' <<<"$dr_out"; then
      echo "error: self-signed Designated Requirement missing certificate root hash for ${target_path}" >&2
      exit 1
    fi
    if grep -q 'cdhash' <<<"$dr_out"; then
      echo "error: self-signed build unexpectedly produced cdhash Designated Requirement for ${target_path}" >&2
      exit 1
    fi
  fi
}

if [[ "$SIGNING_MODE" == "developer-id" || "$SIGNING_MODE" == "self-signed" ]]; then
  setup_ephemeral_keychain
  if [[ "$SIGNING_MODE" == "self-signed" ]]; then
    resolve_self_signed_sha1
  fi
else
  echo "warning: applying ad-hoc codesign to Broomie.app; Full Disk Access must be re-granted after each update." >&2
fi

# Strictly inside-out signing: nested binaries first with explicit stable reverse-DNS identifiers,
# then the outer .app bundle last (without deprecated --deep during signing).
if [[ -f "$LAUNCH_SERVICES_DIR/dev.broomie.helper" ]]; then
  sign_target "$LAUNCH_SERVICES_DIR/dev.broomie.helper" "dev.broomie.helper"
fi
if [[ -f "$MACOS_DIR/broomie-helper" ]]; then
  sign_target "$MACOS_DIR/broomie-helper" "dev.broomie.helper"
fi
sign_target "$MACOS_DIR/broomie" "dev.broomie.cli"
sign_target "$APP_DIR" "dev.broomie.app"

codesign --verify --deep --strict --verbose=2 "$APP_DIR"
verify_designated_requirement "$APP_DIR" "dev.broomie.app"

if [[ "$SIGNING_MODE" == "developer-id" ]]; then
  REQUIRE_NOTARIZATION="${BROOMIE_REQUIRE_NOTARIZATION:-}"
  if [[ -z "$REQUIRE_NOTARIZATION" ]]; then
    if [[ "${BROOMIE_SIGNING_POLICY:-}" == "required" ]]; then
      REQUIRE_NOTARIZATION="1"
    else
      REQUIRE_NOTARIZATION="0"
    fi
  fi
  if [[ -n "$NOTARY_API_KEY_B64" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
    NOTARY_KEY_PATH="$WORK_DIR/AuthKey.p8"
    NOTARY_ZIP="$WORK_DIR/Broomie-notary.zip"
    printf '%s' "$NOTARY_API_KEY_B64" | base64 --decode > "$NOTARY_KEY_PATH"
    chmod 600 "$NOTARY_KEY_PATH"
    ditto -c -k --keepParent "$APP_DIR" "$NOTARY_ZIP"
    xcrun notarytool submit "$NOTARY_ZIP" \
      --key "$NOTARY_KEY_PATH" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER_ID" \
      --wait
    xcrun stapler staple "$APP_DIR"
    xcrun stapler validate "$APP_DIR"
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    NOTARY_ZIP="$WORK_DIR/Broomie-notary.zip"
    ditto -c -k --keepParent "$APP_DIR" "$NOTARY_ZIP"
    xcrun notarytool submit "$NOTARY_ZIP" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
    xcrun stapler staple "$APP_DIR"
    xcrun stapler validate "$APP_DIR"
  elif [[ "$REQUIRE_NOTARIZATION" == "1" ]]; then
    echo "error: Developer ID notarization required (BROOMIE_SIGNING_POLICY=required or BROOMIE_REQUIRE_NOTARIZATION=1) but Apple notarization credentials are unset" >&2
    exit 1
  else
    echo "info: Developer ID signed Broomie.app; skipping notarization because notary credentials are unset."
  fi
fi

DMG_STAGE="$WORK_DIR/dmg-stage"
mkdir -p "$DMG_STAGE"
ditto "$APP_DIR" "$DMG_STAGE/Broomie.app"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_NAME="broomie-gui-${TAG}-${TARGET}.dmg"
DMG_PATH="$OUT_DIR/$DMG_NAME"
rm -f "$DMG_PATH" "${DMG_PATH}.sha256"

# Give hdiutil explicit volume headroom so APFS/HFS+ copy into /Volumes/Broomie never hits ENOSPC.
STAGE_MB="$(du -sm "$DMG_STAGE" | awk '{print $1}')"
DMG_SIZE_MB="$((STAGE_MB + 128))"
hdiutil create -volname "Broomie" -srcfolder "$DMG_STAGE" -size "${DMG_SIZE_MB}m" -ov -format UDZO "$DMG_PATH"

if [[ "$SIGNING_MODE" == "developer-id" ]]; then
  codesign --force --timestamp --sign "$SIGNING_IDENTITY" "$DMG_PATH"
  codesign --verify --strict --verbose=2 "$DMG_PATH"
  if [[ -n "$NOTARY_API_KEY_B64" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
    xcrun notarytool submit "$DMG_PATH" \
      --key "$WORK_DIR/AuthKey.p8" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER_ID" \
      --wait
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    xcrun notarytool submit "$DMG_PATH" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
    xcrun stapler staple "$DMG_PATH"
    xcrun stapler validate "$DMG_PATH"
  elif [[ "${REQUIRE_NOTARIZATION:-0}" == "1" ]]; then
    echo "error: Developer ID DMG notarization required but Apple notarization credentials are unset" >&2
    exit 1
  fi
elif [[ "$SIGNING_MODE" == "self-signed" ]]; then
  codesign --force --timestamp=none --keychain "$KEYCHAIN_PATH" --sign "$CERT_SHA1" "$DMG_PATH"
fi

(
  cd "$OUT_DIR"
  shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256"
)

echo "Created $DMG_PATH (signing=$SIGNING_MODE)"
