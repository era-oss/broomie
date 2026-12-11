#!/usr/bin/env bash
# Type-check the tree for Windows on a Linux host.
#
# Motivation: every Windows-only failure in this repository's history was a *type* error or a
# `-D warnings` lint in a `#[cfg(windows)]` arm, invisible to a Linux `cargo check` but fatal in
# CI's `windows-latest` leg after 45+ minutes of queueing. `x86_64-pc-windows-msvc` needs the MSVC
# toolchain for C dependencies (`aws-lc-sys`), so this gate cross-checks the GNU target instead:
# same Windows `cfg`s, same Rust type-checking, and MinGW's `cc` satisfies the C build scripts.
#
# The check runs in a container so a host without MinGW still gets it, and the result is a real
# compiler verdict rather than a heuristic — verified by re-introducing a known Windows-only
# `Ok(())`/`Vec` mismatch, which this gate reports as E0308.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

TARGET="x86_64-pc-windows-gnu"
IMAGE="${BROOMIE_WIN_CHECK_IMAGE:-rust:1.85-bookworm}"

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
rustup target add '"$TARGET"' >/dev/null 2>&1 || true
# `cargo clippy -- -D warnings` is the real CI gate; `check` alone misses lints that only fire
# on Windows (`unused variable` in a POSIX-only assertion, an `unsafe` block without a SAFETY
# comment in a `cfg(windows)` module).
cargo clippy --locked --target '"$TARGET"' --workspace --all-targets -- -D warnings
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