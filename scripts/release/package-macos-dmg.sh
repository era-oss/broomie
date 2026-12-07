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

SIGNING_MODE="adhoc"
NOTARY_API_KEY_B64="${APPLE_API_KEY_BASE64:-${APPLE_NOTARY_KEY:-}}"

if [[ -n "${APPLE_CERTIFICATE_BASE64:-}" && -n "${APPLE_CERTIFICATE_PASSWORD:-}" && -n "${APPLE_SIGNING_IDENTITY:-}" ]]; then
  SIGNING_MODE="developer-id"
  CERT_PATH="$WORK_DIR/signing-cert.p12"
  KEYCHAIN_PATH="$WORK_DIR/broomie-build.keychain-db"
  KEYCHAIN_PASS="$(openssl rand -hex 24)"

  printf '%s' "$APPLE_CERTIFICATE_BASE64" | base64 --decode > "$CERT_PATH"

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
  security import "$CERT_PATH" -P "$APPLE_CERTIFICATE_PASSWORD" -A -t cert -f pkcs12 -k "$KEYCHAIN_PATH"
  security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASS" "$KEYCHAIN_PATH"
  if [[ ${#PREV_KEYCHAINS[@]} -gt 0 ]]; then
    security list-keychains -d user -s "$KEYCHAIN_PATH" "${PREV_KEYCHAINS[@]}"
  else
    security list-keychains -d user -s "$KEYCHAIN_PATH"
  fi

  if [[ -f "$LAUNCH_SERVICES_DIR/dev.broomie.helper" ]]; then
    codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$LAUNCH_SERVICES_DIR/dev.broomie.helper"
  fi
  if [[ -f "$MACOS_DIR/broomie-helper" ]]; then
    codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$MACOS_DIR/broomie-helper"
  fi
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$MACOS_DIR/broomie"
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$MACOS_DIR/broomie-gui"
  codesign --force --deep --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$APP_DIR"
  codesign --verify --deep --strict --verbose=2 "$APP_DIR"

  if [[ -n "$NOTARY_API_KEY_B64" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
    NOTARY_KEY_PATH="$WORK_DIR/AuthKey.p8"
    NOTARY_ZIP="$WORK_DIR/Broomie-notary.zip"
    printf '%s' "$NOTARY_API_KEY_B64" | base64 --decode > "$NOTARY_KEY_PATH"
    ditto -c -k --keepParent "$APP_DIR" "$NOTARY_ZIP"
    xcrun notarytool submit "$NOTARY_ZIP" \
      --key "$NOTARY_KEY_PATH" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER_ID" \
      --wait
    xcrun stapler staple "$APP_DIR"
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    NOTARY_ZIP="$WORK_DIR/Broomie-notary.zip"
    ditto -c -k --keepParent "$APP_DIR" "$NOTARY_ZIP"
    xcrun notarytool submit "$NOTARY_ZIP" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
    xcrun stapler staple "$APP_DIR"
  else
    echo "info: Developer ID signed Broomie.app; skipping notarization because notary credentials are unset."
  fi
else
  echo "info: Apple signing secrets unset; applying ad-hoc codesign to Broomie.app."
  if [[ -f "$LAUNCH_SERVICES_DIR/dev.broomie.helper" ]]; then
    codesign --force --sign - "$LAUNCH_SERVICES_DIR/dev.broomie.helper"
  fi
  if [[ -f "$MACOS_DIR/broomie-helper" ]]; then
    codesign --force --sign - "$MACOS_DIR/broomie-helper"
  fi
  codesign --force --sign - "$MACOS_DIR/broomie"
  codesign --force --sign - "$MACOS_DIR/broomie-gui"
  codesign --force --deep --sign - "$APP_DIR"
  codesign --verify --deep --strict --verbose=2 "$APP_DIR"
fi

DMG_STAGE="$WORK_DIR/dmg-stage"
mkdir -p "$DMG_STAGE"
ditto "$APP_DIR" "$DMG_STAGE/Broomie.app"
ln -s /Applications "$DMG_STAGE/Applications"

DMG_NAME="broomie-gui-${TAG}-${TARGET}.dmg"
DMG_PATH="$OUT_DIR/$DMG_NAME"
rm -f "$DMG_PATH" "${DMG_PATH}.sha256"

hdiutil create -volname "Broomie" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG_PATH"

if [[ "$SIGNING_MODE" == "developer-id" ]]; then
  codesign --force --timestamp --sign "$APPLE_SIGNING_IDENTITY" "$DMG_PATH"
  if [[ -n "$NOTARY_API_KEY_B64" && -n "${APPLE_API_KEY_ID:-}" && -n "${APPLE_API_ISSUER_ID:-}" ]]; then
    xcrun notarytool submit "$DMG_PATH" \
      --key "$WORK_DIR/AuthKey.p8" \
      --key-id "$APPLE_API_KEY_ID" \
      --issuer "$APPLE_API_ISSUER_ID" \
      --wait
    xcrun stapler staple "$DMG_PATH"
  elif [[ -n "${APPLE_ID:-}" && -n "${APPLE_APP_PASSWORD:-}" && -n "${APPLE_TEAM_ID:-}" ]]; then
    xcrun notarytool submit "$DMG_PATH" \
      --apple-id "$APPLE_ID" \
      --password "$APPLE_APP_PASSWORD" \
      --team-id "$APPLE_TEAM_ID" \
      --wait
    xcrun stapler staple "$DMG_PATH"
  fi
fi

(
  cd "$OUT_DIR"
  shasum -a 256 "$DMG_NAME" > "${DMG_NAME}.sha256"
)

echo "Created $DMG_PATH (signing=$SIGNING_MODE)"
