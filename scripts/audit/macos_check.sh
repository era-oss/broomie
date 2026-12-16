#!/usr/bin/env bash
# Catch cfg(target_os = "macos") compilation, feature-matrix, and Clippy lint failures on
# Linux before hitting the slower macOS CI runner.
#
# - On macOS (`Darwin`): runs native Clippy across the workspace, headless GUI, and MCP.
# - On Linux: checks `aarch64-apple-darwin` via `rustup`. When `zig` is available (`zig cc`
#   provides Darwin C stdlib headers without an Apple SDK so `rusqlite`/`blake3`/`aws-lc-sys`
#   build scripts succeed cleanly), all 13 workspace crates, headless GUI (`--no-default-features`),
#   and default-features=false `broomie-mcp` are checked with `-D warnings`. If `zig` or the
#   `aarch64-apple-darwin` target cannot be used, checks any pure-Rust crates possible, prints
#   `SKIP:`, and exits 77 (never 0 after a SKIP).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

TARGET="aarch64-apple-darwin"

if [ "$(uname -s)" = "Darwin" ]; then
  cargo clippy --locked --workspace --all-targets -- -D warnings
  cargo clippy --locked -p broomie-gui --no-default-features --all-targets -- -D warnings
  cargo clippy --locked -p broomie-mcp --all-targets -- -D warnings
  echo "macOS native target type-checks cleanly."
  exit 0
fi

if ! command -v rustup >/dev/null 2>&1; then
  echo "SKIP: rustup not installed on this host (CI enforces ${TARGET} type-check)" >&2
  exit 77
fi

if ! grep -qx "$TARGET" < <(rustup target list --installed); then
  if ! rustup target add "$TARGET"; then
    echo "SKIP: could not install ${TARGET} target via rustup (CI enforces it)" >&2
    exit 77
  fi
fi

resolve_zig() {
  local candidate=""
  # Resolve past mise shims before build scripts execute inside Cargo registry directories.
  if command -v mise >/dev/null 2>&1; then
    candidate="$(mise which zig 2>/dev/null || true)"
    if [ -n "$candidate" ] && [ -x "$candidate" ] && "$candidate" version >/dev/null 2>&1; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  if command -v zig >/dev/null 2>&1; then
    candidate="$(command -v zig)"
    case "$candidate" in
      */mise/shims/*) ;;
      *)
        if "$candidate" version >/dev/null 2>&1; then
          printf '%s\n' "$candidate"
          return 0
        fi
        ;;
    esac
  fi
  return 1
}

if ZIG_BIN="$(resolve_zig)"; then
  WRAP_DIR="$(mktemp -d)"
  trap 'rm -rf "$WRAP_DIR"' EXIT

  cat >"$WRAP_DIR/zig-cc-darwin" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target=*) shift ;;
    -target)
      shift
      if [ "$#" -gt 0 ]; then
        shift
      fi
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
exec "${BROOMIE_ZIG_BIN}" cc -target aarch64-macos "${args[@]}"
EOF

  cat >"$WRAP_DIR/zig-cxx-darwin" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
args=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target=*) shift ;;
    -target)
      shift
      if [ "$#" -gt 0 ]; then
        shift
      fi
      ;;
    *)
      args+=("$1")
      shift
      ;;
  esac
done
exec "${BROOMIE_ZIG_BIN}" c++ -target aarch64-macos "${args[@]}"
EOF

  cat >"$WRAP_DIR/zig-ar-darwin" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "${BROOMIE_ZIG_BIN}" ar "$@"
EOF

  chmod +x "$WRAP_DIR/zig-cc-darwin" "$WRAP_DIR/zig-cxx-darwin" "$WRAP_DIR/zig-ar-darwin"
  export BROOMIE_ZIG_BIN="$ZIG_BIN"
  export CC_aarch64_apple_darwin="$WRAP_DIR/zig-cc-darwin"
  export CXX_aarch64_apple_darwin="$WRAP_DIR/zig-cxx-darwin"
  export AR_aarch64_apple_darwin="$WRAP_DIR/zig-ar-darwin"

  cargo clippy --locked --target "$TARGET" --workspace --all-targets -- -D warnings
  cargo clippy --locked --target "$TARGET" -p broomie-gui --no-default-features --all-targets -- -D warnings
  cargo clippy --locked --target "$TARGET" -p broomie-mcp --all-targets -- -D warnings
  echo "macOS target type-checks cleanly (${TARGET}: all 13 workspace crates, headless GUI, and MCP)."
  exit 0
fi

# Pure-Rust crates without C build scripts still type-check when Zig is absent.
cargo clippy --locked --target "$TARGET" -p broomie-i18n -p broomie-helper --all-targets -- -D warnings
cargo clippy --locked --target "$TARGET" -p broomie-platform --no-default-features --all-targets -- -D warnings
echo "SKIP: zig not installed on this host; run 'mise install' for full 13-crate ${TARGET} cross-typecheck (CI enforces it)" >&2
exit 77
