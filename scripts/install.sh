#!/bin/sh
# Broomie CLI / TUI, Desktop GUI, and Opt-In Helper installer for Linux and macOS.
#
# Defaults to the latest GitHub Release from era-oss/broomie and verifies SHA-256
# checksums before installing. Supports pinning any custom release version.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --version v1.1.0
#   curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --cli --helper
#   BROOMIE_VERSION=1.1.0 curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh

set -eu

REPO="${BROOMIE_REPO:-era-oss/broomie}"
VERSION="${BROOMIE_VERSION:-latest}"
INSTALL_DIR="${BROOMIE_INSTALL_DIR:-$HOME/.local/bin}"
WANT_CLI=0
WANT_GUI=0
WANT_HELPER=0
VERIFY_CHECKSUM=1
SHOW_HELP=0

usage() {
    cat <<'EOF'
Broomie installer (Linux & macOS)

USAGE:
    install.sh [OPTIONS]

OPTIONS:
    -v, --version <VERSION>   Install a specific release version (e.g. v1.1.0 or 1.1.0).
                              Defaults to "latest" (latest GitHub Release).
    -d, --dir <PATH>          Installation directory (default: ~/.local/bin).
        --cli                 Install the CLI/TUI binary (broomie). Default when no
                              component flag is given.
        --gui                 Install the desktop GUI binary (broomie-gui).
        --helper              Install the opt-in minimal-privilege helper (broomie-helper).
        --repo <OWNER/REPO>   Override GitHub repository (default: era-oss/broomie).
        --skip-checksum       Skip SHA-256 checksum verification (not recommended).
    -h, --help                Show this help message.

ENVIRONMENT VARIABLES:
    BROOMIE_VERSION           Same as --version (default: latest).
    BROOMIE_INSTALL_DIR       Same as --dir (default: ~/.local/bin).
    BROOMIE_REPO              Same as --repo (default: era-oss/broomie).
EOF
}

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    if ! command -v "$1" >/dev/null 2>&1; then
        err "required command not found: $1"
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -v|--version)
                [ "$#" -ge 2 ] || err "missing value for $1"
                VERSION="$2"
                shift 2
                ;;
            --version=*)
                VERSION="${1#*=}"
                shift
                ;;
            -d|--dir)
                [ "$#" -ge 2 ] || err "missing value for $1"
                INSTALL_DIR="$2"
                shift 2
                ;;
            --dir=*)
                INSTALL_DIR="${1#*=}"
                shift
                ;;
            --cli)
                WANT_CLI=1
                shift
                ;;
            --gui)
                WANT_GUI=1
                shift
                ;;
            --helper)
                WANT_HELPER=1
                shift
                ;;
            --repo)
                [ "$#" -ge 2 ] || err "missing value for $1"
                REPO="$2"
                shift 2
                ;;
            --repo=*)
                REPO="${1#*=}"
                shift
                ;;
            --skip-checksum)
                VERIFY_CHECKSUM=0
                shift
                ;;
            -h|--help)
                SHOW_HELP=1
                shift
                ;;
            *)
                err "unknown argument: $1 (run with --help for usage)"
                ;;
        esac
    done

    if [ "$WANT_CLI" -eq 0 ] && [ "$WANT_GUI" -eq 0 ] && [ "$WANT_HELPER" -eq 0 ]; then
        WANT_CLI=1
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$arch" in
        x86_64|amd64)
            arch="x86_64"
            ;;
        arm64|aarch64)
            arch="aarch64"
            ;;
        *)
            err "unsupported CPU architecture: $arch (supported: x86_64, aarch64)"
            ;;
    esac

    case "$os" in
        Linux)
            printf '%s-unknown-linux-gnu\n' "$arch"
            ;;
        Darwin)
            printf '%s-apple-darwin\n' "$arch"
            ;;
        *)
            err "unsupported operating system: $os (use scripts/install.ps1 on Windows)"
            ;;
    esac
}

download_file() {
    url="$1"
    out="$2"
    if command -v curl >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -fsSL "$url" -o "$out"
    elif command -v wget >/dev/null 2>&1; then
        wget --https-only --secure-protocol=TLSv1_2 -qO "$out" "$url"
    else
        err "either curl or wget is required to download Broomie"
    fi
}

resolve_version_tag() {
    raw="$1"
    if [ -z "$raw" ] || [ "$raw" = "latest" ]; then
        printf 'latest\n'
        return
    fi
    case "$raw" in
        v*) printf '%s\n' "$raw" ;;
        *)  printf 'v%s\n' "$raw" ;;
    esac
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}'
    else
        err "cannot verify SHA-256: install sha256sum, shasum, or openssl (or pass --skip-checksum)"
    fi
}

install_component() {
    pkg="$1"
    bin="$2"
    target="$3"
    base_url="$4"
    version_label="$5"
    tmp_dir="$6"

    archive="${pkg}-${target}.tar.xz"
    archive_url="${base_url}/${archive}"
    checksum_url="${archive_url}.sha256"

    stage_dir="${tmp_dir}/${pkg}"
    mkdir -p "$stage_dir"

    say "Downloading ${bin} (${version_label}) for ${target}..."
    download_file "$archive_url" "${stage_dir}/${archive}" \
        || err "failed to download ${archive_url} (check version '${version_label}' exists on GitHub Releases)"

    if [ "$VERIFY_CHECKSUM" -eq 1 ]; then
        download_file "$checksum_url" "${stage_dir}/${archive}.sha256" \
            || err "failed to download SHA-256 checksum from ${checksum_url}"
        expected_hash="$(awk 'NR==1 {print tolower($1)}' "${stage_dir}/${archive}.sha256")"
        actual_hash="$(compute_sha256 "${stage_dir}/${archive}" | tr '[:upper:]' '[:lower:]')"
        if [ -z "$expected_hash" ] || [ "$expected_hash" != "$actual_hash" ]; then
            err "SHA-256 mismatch for ${archive}: expected '${expected_hash}', got '${actual_hash}'"
        fi
        say "Verified SHA-256 checksum (${actual_hash})."
    fi

    tar -xJf "${stage_dir}/${archive}" -C "$stage_dir" \
        || err "failed to extract ${archive} (ensure xz is installed)"

    extracted_bin=""
    if [ -f "${stage_dir}/${pkg}-${target}/${bin}" ]; then
        extracted_bin="${stage_dir}/${pkg}-${target}/${bin}"
    elif [ -f "${stage_dir}/${bin}" ]; then
        extracted_bin="${stage_dir}/${bin}"
    else
        extracted_bin="$(find "$stage_dir" -type f -name "$bin" | head -n 1 || true)"
    fi

    if [ -z "$extracted_bin" ] || [ ! -f "$extracted_bin" ]; then
        err "could not locate '${bin}' inside ${archive}"
    fi

    mkdir -p "$INSTALL_DIR"
    dest="${INSTALL_DIR}/${bin}"
    tmp_dest="${dest}.tmp.$$"
    cp "$extracted_bin" "$tmp_dest"
    chmod 0755 "$tmp_dest"
    mv -f "$tmp_dest" "$dest"

    if [ "$bin" = "broomie-helper" ]; then
        say "Installed ${bin} (${version_label}) -> ${dest}"
    else
        installed_ver="$("$dest" --version 2>/dev/null || printf '%s' "$version_label")"
        say "Installed ${installed_ver} -> ${dest}"
    fi
}

main() {
    parse_args "$@"
    if [ "$SHOW_HELP" -eq 1 ]; then
        usage
        exit 0
    fi

    need_cmd tar
    need_cmd uname
    need_cmd mktemp

    target="$(detect_target)"
    tag="$(resolve_version_tag "$VERSION")"

    if [ "$tag" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
        version_label="latest"
    else
        base_url="https://github.com/${REPO}/releases/download/${tag}"
        version_label="${tag}"
    fi

    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM

    if [ "$WANT_CLI" -eq 1 ]; then
        install_component "broomie-cli" "broomie" "$target" "$base_url" "$version_label" "$tmp_dir"
    fi
    if [ "$WANT_GUI" -eq 1 ]; then
        install_component "broomie-gui" "broomie-gui" "$target" "$base_url" "$version_label" "$tmp_dir"
    fi
    if [ "$WANT_HELPER" -eq 1 ]; then
        install_component "broomie-helper" "broomie-helper" "$target" "$base_url" "$version_label" "$tmp_dir"
    fi

    if [ "$WANT_GUI" -eq 1 ] && [ "$WANT_CLI" -eq 0 ]; then
        launch_hint="Run 'broomie-gui' to launch the Broomie Desktop GUI."
    elif [ "$WANT_HELPER" -eq 1 ] && [ "$WANT_CLI" -eq 0 ] && [ "$WANT_GUI" -eq 0 ]; then
        launch_hint="Run 'broomie helper install' (after installing broomie) or 'broomie-helper --help' to configure the opt-in helper."
    else
        launch_hint="Run 'broomie' to launch the TUI or 'broomie --help' for CLI commands."
    fi

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*)
            say "$launch_hint"
            ;;
        *)
            say ""
            say "NOTE: ${INSTALL_DIR} is not in your PATH."
            say "Add it to your shell profile (~/.bashrc, ~/.zshrc, or ~/.config/fish/config.fish):"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            say "Then: ${launch_hint}"
            ;;
    esac
}

main "$@"
