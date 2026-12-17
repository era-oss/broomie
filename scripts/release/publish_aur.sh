#!/usr/bin/env bash
# Fail-closed AUR PKGBUILD + .SRCINFO publisher.
set -euo pipefail

: "${TAG:?TAG is required}"
PACKAGING_ROOT="${PACKAGING_ROOT:-packaging}"
AUR_PACKAGE_NAME="${AUR_PACKAGE_NAME:-broomie}"
AUR_GIT_USER_NAME="${AUR_GIT_USER_NAME:-Broomie Release Bot}"
AUR_GIT_USER_EMAIL="${AUR_GIT_USER_EMAIL:-maintainers@era-oss.dev}"
ZERO_SHA256="0000000000000000000000000000000000000000000000000000000000000000"

if [[ -z "${AUR_SSH_PRIVATE_KEY:-}" ]]; then
  echo "::error::Missing required secret AUR_SSH_PRIVATE_KEY for AUR package '${AUR_PACKAGE_NAME}'." >&2
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
      echo "### AUR publishing failed"
      echo ""
      echo "Missing required secret \`AUR_SSH_PRIVATE_KEY\` for package \`${AUR_PACKAGE_NAME}\`."
    } >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 1
fi

PKGBUILD_PATH="${PACKAGING_ROOT}/linux/aur/PKGBUILD"
SRCINFO_PATH="${PACKAGING_ROOT}/linux/aur/.SRCINFO"
VERSION="${TAG#v}"
VERSION="${VERSION#V}"

for path in "$PKGBUILD_PATH" "$SRCINFO_PATH"; do
  if [[ ! -s "$path" ]]; then
    echo "::error::Missing backfilled AUR file: ${path}" >&2
    exit 1
  fi
  if grep -Fq "$ZERO_SHA256" "$path"; then
    echo "::error::Refusing to publish AUR file ${path} containing placeholder all-zero SHA-256." >&2
    exit 1
  fi
done

if ! grep -Fq "pkgver=${VERSION}" "$PKGBUILD_PATH"; then
  echo "::error::${PKGBUILD_PATH} does not match pkgver=${VERSION}" >&2
  exit 1
fi
if ! grep -Fq "pkgver = ${VERSION}" "$SRCINFO_PATH"; then
  echo "::error::${SRCINFO_PATH} does not match pkgver = ${VERSION}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

SSH_DIR="${WORK_DIR}/ssh"
mkdir -p "$SSH_DIR"
chmod 700 "$SSH_DIR"

SSH_KEY="${SSH_DIR}/aur_ed25519"
install -m 600 /dev/null "$SSH_KEY"
printf '%s\n' "$AUR_SSH_PRIVATE_KEY" > "$SSH_KEY"

KNOWN_HOSTS="${SSH_DIR}/known_hosts"
ssh-keyscan -H aur.archlinux.org > "$KNOWN_HOSTS"
chmod 600 "$KNOWN_HOSTS"

export GIT_SSH_COMMAND="ssh -i ${SSH_KEY} -o UserKnownHostsFile=${KNOWN_HOSTS} -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes"

AUR_REPO_DIR="${WORK_DIR}/aur-repo"
git clone "ssh://aur@aur.archlinux.org/${AUR_PACKAGE_NAME}.git" "$AUR_REPO_DIR"
cp "$PKGBUILD_PATH" "${AUR_REPO_DIR}/PKGBUILD"
cp "$SRCINFO_PATH" "${AUR_REPO_DIR}/.SRCINFO"

git -C "$AUR_REPO_DIR" config user.name "$AUR_GIT_USER_NAME"
git -C "$AUR_REPO_DIR" config user.email "$AUR_GIT_USER_EMAIL"

if [[ -z "$(git -C "$AUR_REPO_DIR" status --porcelain)" ]]; then
  echo "AUR package ${AUR_PACKAGE_NAME} is already up to date for ${TAG}."
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    echo "### AUR: already up to date (${AUR_PACKAGE_NAME} ${TAG})" >> "$GITHUB_STEP_SUMMARY"
  fi
  exit 0
fi

git -C "$AUR_REPO_DIR" add PKGBUILD .SRCINFO
git -C "$AUR_REPO_DIR" commit -m "chore(aur): release ${TAG}"
git -C "$AUR_REPO_DIR" push origin HEAD:master

echo "Pushed ${AUR_PACKAGE_NAME} ${TAG} to AUR."
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### AUR published (${AUR_PACKAGE_NAME} ${TAG})"
    echo ""
    echo "- Package URL: https://aur.archlinux.org/packages/${AUR_PACKAGE_NAME}"
  } >> "$GITHUB_STEP_SUMMARY"
fi
