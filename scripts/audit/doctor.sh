#!/usr/bin/env bash
# Host environment doctor for `mise run verify` (`mise run doctor:ci`).
# Checks every tool, Rust target, and Vulkan/Xvfb/packaging dependency that `scripts/audit/verify.sh`
# exercises, and prints exact install/repair commands for anything missing.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

strict=0
for arg in "$@"; do
  case "$arg" in
    --strict) strict=1 ;;
    -h | --help)
      echo "usage: $0 [--strict]"
      echo "  --strict   exit 1 if any required host tool, target, or ICD is missing"
      exit 0
      ;;
    *)
      echo "usage: $0 [--strict]" >&2
      exit 2
      ;;
  esac
done

ci_tools_root="${BROOMIE_CI_TOOLS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/broomie-ci-tools}"
ci_tools_bin="${ci_tools_root}/bin"
if [ -d "$ci_tools_bin" ]; then
  case ":${PATH}:" in
    *":${ci_tools_bin}:"*) ;;
    *) export PATH="${ci_tools_bin}:${PATH}" ;;
  esac
fi

os_name="$(uname -s)"
missing=0
warnings=0

ok() {
  printf '  [OK]      %-26s %s\n' "$1" "$2"
}

miss() {
  printf '  [MISSING] %-26s %s\n' "$1" "$2"
  printf '            install/repair: %s\n' "$3"
  missing=$((missing + 1))
}

warn() {
  printf '  [WARN]    %-26s %s\n' "$1" "$2"
  printf '            install/repair: %s\n' "$3"
  warnings=$((warnings + 1))
}

check_cmd() {
  local label="$1" cmd="$2" install_cmd="$3"
  local resolved=""
  resolved="$(command -v "$cmd" 2>/dev/null || true)"
  if [ -n "$resolved" ]; then
    ok "$label" "$resolved"
  else
    miss "$label" "not found on PATH" "$install_cmd"
  fi
}

echo "== Broomie CI / Verify Host Doctor =="
echo "OS: ${os_name}"
if [ -d "$ci_tools_bin" ]; then
  echo "CI tools bin: ${ci_tools_bin} (prepended to PATH)"
else
  echo "CI tools bin: ${ci_tools_bin} (not present)"
fi

echo
echo "-- Mise-managed & Cargo CI tools --"
check_cmd "cargo-nextest" "cargo-nextest" "mise install cargo:cargo-nextest (or 'mise install')"
check_cmd "cargo-deny" "cargo-deny" "mise install cargo:cargo-deny (or 'mise install')"
check_cmd "cargo-audit" "cargo-audit" "mise install cargo:cargo-audit (or 'mise install')"
check_cmd "cargo-machete" "cargo-machete" "mise install cargo:cargo-machete (or 'mise install')"
check_cmd "taplo" "taplo" "mise install taplo (or 'mise install')"
check_cmd "typos" "typos" "mise install cargo:typos-cli (or 'mise install')"
check_cmd "shellcheck" "shellcheck" "mise install shellcheck (or 'mise install')"
check_cmd "actionlint" "actionlint" "mise install aqua:rhysd/actionlint (or 'mise install')"
check_cmd "dist (cargo-dist)" "dist" "mise install cargo:cargo-dist (or 'mise install')"
check_cmd "zig" "zig" "mise install zig (or 'mise install')"
check_cmd "jq" "jq" "sudo pacman -S jq  # or: sudo apt-get install -y jq"

echo
echo "-- Rust toolchain components & cross targets --"
if command -v rustup >/dev/null 2>&1; then
  installed_components="$(rustup component list --installed 2>/dev/null || true)"
  for comp in rustfmt clippy; do
    if grep -Eq "^${comp}(-|$)" <<<"$installed_components"; then
      ok "rustup:${comp}" "installed"
    else
      miss "rustup:${comp}" "component not installed" "rustup component add ${comp}"
    fi
  done

  installed_targets="$(rustup target list --installed 2>/dev/null || true)"
  for target in aarch64-apple-darwin x86_64-pc-windows-gnu; do
    if grep -qx "$target" <<<"$installed_targets"; then
      ok "target:${target}" "installed"
    else
      miss "target:${target}" "target not installed" "rustup target add ${target}"
    fi
  done
else
  miss "rustup" "not found on PATH" "Install rustup (https://rustup.rs) then run 'mise run deps'"
fi

if [ "$os_name" = "Linux" ]; then
  mingw_bin="$(command -v x86_64-w64-mingw32-gcc 2>/dev/null || true)"
  if [ -n "$mingw_bin" ]; then
    ok "mingw-w64 (Windows check)" "$mingw_bin"
  elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ok "docker (Windows check)" "usable docker daemon (MinGW fallback)"
  else
    miss "windows-check toolchain" "neither x86_64-w64-mingw32-gcc nor usable docker daemon found" \
      "sudo pacman -S mingw-w64-gcc  # or: sudo apt-get install -y gcc-mingw-w64-x86-64"
  fi
fi

echo
echo "-- Packaging, Xvfb & Vulkan GUI smoke host tools --"
if [ "$os_name" = "Linux" ]; then
  check_cmd "rpmspec" "rpmspec" \
    "sudo pacman -S rpm-tools  # or: sudo apt-get install -y rpm (or place rpmspec in ${ci_tools_bin})"
  check_cmd "desktop-file-validate" "desktop-file-validate" \
    "sudo pacman -S desktop-file-utils  # or: sudo apt-get install -y desktop-file-utils"
  check_cmd "appstreamcli" "appstreamcli" \
    "sudo pacman -S appstream  # or: sudo apt-get install -y appstream"
  if python3 -c 'import yaml' >/dev/null 2>&1; then
    ok "python3-yaml" "$(python3 -c 'import yaml; print(yaml.__file__)')"
  else
    miss "python3-yaml" "python3 'yaml' module not importable" \
      "sudo pacman -S python-yaml  # or: sudo apt-get install -y python3-yaml"
  fi
  check_cmd "xvfb-run" "xvfb-run" \
    "sudo pacman -S xorg-server-xvfb  # or: sudo apt-get install -y xvfb xauth"

  if command -v vulkaninfo >/dev/null 2>&1; then
    ok "vulkaninfo" "$(command -v vulkaninfo)"
  else
    warn "vulkaninfo" "optional diagnostic tool missing (gui_smoke.sh uses broomie-gui directly)" \
      "sudo pacman -S vulkan-tools  # or: sudo apt-get install -y vulkan-tools"
  fi

  cached_icd="${ci_tools_root}/lavapipe.json"
  system_lvp=""
  for icd in /usr/share/vulkan/icd.d/lvp_icd.*.json /etc/vulkan/icd.d/lvp_icd.*.json; do
    if [ -f "$icd" ]; then
      system_lvp="$icd"
      break
    fi
  done

  if [ -n "$system_lvp" ]; then
    ok "vulkan lavapipe ICD" "$system_lvp"
  elif [ -f "$cached_icd" ]; then
    lvp_lib="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8")).get("ICD", {}).get("library_path", ""))' "$cached_icd" 2>/dev/null || true)"
    resolved_lvp_lib=""
    if [ -n "$lvp_lib" ]; then
      case "$lvp_lib" in
        /*) resolved_lvp_lib="$lvp_lib" ;;
        *) resolved_lvp_lib="$(dirname "$cached_icd")/${lvp_lib}" ;;
      esac
    fi
    if [ -n "$resolved_lvp_lib" ] && [ -f "$resolved_lvp_lib" ]; then
      ok "vulkan lavapipe ICD" "${cached_icd} -> ${resolved_lvp_lib}"
    else
      miss "vulkan lavapipe ICD" "${cached_icd} library_path missing or broken (${lvp_lib:-unset})" \
        "sudo pacman -S vulkan-swrast  # or restore libvulkan_lvp.so under ${ci_tools_root}"
    fi
  elif command -v vulkaninfo >/dev/null 2>&1 && vulkaninfo --summary >/dev/null 2>&1; then
    ok "vulkan adapter" "hardware/system Vulkan adapter detected via vulkaninfo"
  else
    miss "vulkan lavapipe ICD" "no system or cached (${cached_icd}) software Vulkan ICD found" \
      "sudo pacman -S vulkan-swrast  # or: sudo apt-get install -y mesa-vulkan-drivers libvulkan1"
  fi
else
  echo "  (non-Linux host: Linux packaging/Xvfb/Vulkan checks skipped)"
fi

echo
echo "Summary: ${missing} missing, ${warnings} warning(s)."
if [ "$missing" -gt 0 ]; then
  echo "Run 'mise install' for mise-managed tools, or run the install/repair commands listed above."
  if [ "$strict" -eq 1 ]; then
    exit 1
  fi
fi
