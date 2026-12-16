#!/usr/bin/env bash
# Catch cfg(windows) compilation and lint failures on Linux. The native Windows MSVC job still
# tests MSVC-specific behavior; on Linux MinGW supplies a compiler for native dependencies.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

TARGET="x86_64-pc-windows-gnu"
if [ "${1:-}" = "--native" ]; then
  # Install explicitly for the active (rust-toolchain.toml) toolchain, not rustup's default.
  rustup target add "$TARGET"
  cargo clippy --locked --target "$TARGET" --workspace --all-targets -- -D warnings
  cargo clippy --locked --target "$TARGET" -p broomie-gui --no-default-features --all-targets -- -D warnings
  exit 0
fi

if [ "$(uname -s)" = "Linux" ] && command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  exec bash "$0" --native
fi

IMAGE="${BROOMIE_WIN_CHECK_IMAGE:-rust:1.100.1-bookworm}"

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  echo "SKIP: no usable docker daemon on this host (CI runs the real windows-latest leg)" >&2
  exit 77
fi

# A shared CARGO_TARGET_DIR from the caller would collide with the host's build; the container's
# own cache lives inside the bind mount so repeat runs are incremental.
echo "Type-checking for ${TARGET} in ${IMAGE} (first run pulls the image)…"

set +e
docker run --rm \
  -v "$PWD":/w \
  -w /w \
  -e CARGO_TARGET_DIR=/w/target-wincheck \
  -v "${CARGO_HOME:-$HOME/.cargo}/registry:/usr/local/cargo/registry" \
  "$IMAGE" bash -c '
set -euo pipefail
export PATH=/usr/local/cargo/bin:$PATH
apt-get update -qq >/dev/null
apt-get install -y -qq gcc-mingw-w64-x86-64 >/dev/null
bash scripts/audit/windows_check.sh --native
' 2>&1 | tail -40
rc=${PIPESTATUS[0]}
set -e

# The bind mount is owned by root inside the container; hand the cache back so `rm -rf` works.
docker run --rm -v "$PWD":/w "$IMAGE" bash -c 'chown -R '"$(id -u):$(id -g)"' /w/target-wincheck 2>/dev/null || true' >/dev/null 2>&1 || true

if [ "$rc" -ne 0 ]; then
  echo "error: ${TARGET} check failed; the same code path compiles differently on Windows." >&2
  exit 1
fi

echo "Windows target type-checks cleanly (${TARGET})."