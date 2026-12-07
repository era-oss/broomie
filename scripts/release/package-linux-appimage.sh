#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 8 || $# -gt 9 ]]; then
  echo "Usage: $0 <tag> <target> <gui_bin> <cli_bin> <desktop_file> <svg_icon> <png_icon> <out_dir> [helper_bin]" >&2
  exit 2
fi

TAG="$1"
TARGET="$2"
GUI_BIN="$3"
CLI_BIN="$4"
DESKTOP_FILE="$5"
SVG_ICON="$6"
PNG_ICON="$7"
OUT_DIR="$8"
HELPER_BIN="${9:-${HELPER_BIN:-}}"

for required_file in "$GUI_BIN" "$CLI_BIN" "$DESKTOP_FILE" "$SVG_ICON" "$PNG_ICON"; do
  if [[ ! -f "$required_file" ]]; then
    echo "error: required input file not found: $required_file" >&2
    exit 1
  fi
done
if [[ -n "$HELPER_BIN" && ! -f "$HELPER_BIN" ]]; then
  echo "error: helper binary not found: $HELPER_BIN" >&2
  exit 1
fi

case "$TARGET" in
  x86_64-*)
    ARCH="x86_64"
    ;;
  aarch64-*)
    ARCH="aarch64"
    ;;
  *)
    echo "error: unsupported Linux AppImage target: $TARGET" >&2
    exit 1
    ;;
esac

APPIMAGETOOL_BIN="${APPIMAGETOOL:-$(command -v appimagetool || true)}"
if [[ -z "$APPIMAGETOOL_BIN" ]]; then
  echo "error: appimagetool not found in PATH and APPIMAGETOOL is unset" >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
OUT_DIR_ABS="$(cd "$OUT_DIR" && pwd)"

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/broomie-appimage.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

APPDIR="$WORK_DIR/Broomie.AppDir"
mkdir -p \
  "$APPDIR/usr/bin" \
  "$APPDIR/usr/share/applications" \
  "$APPDIR/usr/share/icons/hicolor/scalable/apps" \
  "$APPDIR/usr/share/icons/hicolor/256x256/apps"

cp "$GUI_BIN" "$APPDIR/usr/bin/broomie-gui"
cp "$CLI_BIN" "$APPDIR/usr/bin/broomie"
chmod +x "$APPDIR/usr/bin/broomie-gui" "$APPDIR/usr/bin/broomie"
if [[ -n "$HELPER_BIN" ]]; then
  cp "$HELPER_BIN" "$APPDIR/usr/bin/broomie-helper"
  chmod +x "$APPDIR/usr/bin/broomie-helper"
fi

cp "$DESKTOP_FILE" "$APPDIR/broomie.desktop"
cp "$DESKTOP_FILE" "$APPDIR/usr/share/applications/broomie.desktop"
cp "$SVG_ICON" "$APPDIR/broomie.svg"
cp "$SVG_ICON" "$APPDIR/usr/share/icons/hicolor/scalable/apps/broomie.svg"
cp "$PNG_ICON" "$APPDIR/.DirIcon"
cp "$PNG_ICON" "$APPDIR/usr/share/icons/hicolor/256x256/apps/broomie.png"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env sh
set -eu
HERE="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
export PATH="${HERE}/usr/bin:${PATH}"
exec "${HERE}/usr/bin/broomie-gui" "$@"
EOF
chmod +x "$APPDIR/AppRun"

APPIMAGE_NAME="broomie-gui-${TAG}-${TARGET}.AppImage"
APPIMAGE_PATH="$OUT_DIR_ABS/$APPIMAGE_NAME"
rm -f "$APPIMAGE_PATH" "${APPIMAGE_PATH}.sha256"

ARCH="$ARCH" APPIMAGE_EXTRACT_AND_RUN=1 "$APPIMAGETOOL_BIN" "$APPDIR" "$APPIMAGE_PATH"
chmod +x "$APPIMAGE_PATH"

(
  cd "$OUT_DIR_ABS"
  sha256sum "$APPIMAGE_NAME" > "${APPIMAGE_NAME}.sha256"
)

echo "Created $APPIMAGE_PATH"
