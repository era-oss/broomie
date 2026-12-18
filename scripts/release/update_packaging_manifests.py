#!/usr/bin/env python3
"""Bump, backfill checksums, and validate Broomie packaging manifests."""

from __future__ import annotations

import argparse
import datetime as dt
import email.utils
import hashlib
import json
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

ZERO_SHA256 = "0" * 64
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
GUID_RE = re.compile(
    r"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$"
)
REPO_URL = "https://github.com/era-oss/broomie"

SCOOP_ARCH_TARGETS = (
    ("64bit", "x86_64-pc-windows-msvc"),
    ("arm64", "aarch64-pc-windows-msvc"),
)
SCOOP_PACKAGES = ("broomie-cli", "broomie-gui", "broomie-helper")


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def normalize_version(raw: str) -> tuple[str, str]:
    version = raw.strip().lstrip("vV")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version):
        raise SystemExit(f"Invalid semantic version: {raw!r}")
    return version, f"v{version}"


def read_workspace_version(root: Path) -> str:
    with (root / "Cargo.toml").open("rb") as fh:
        data = tomllib.load(fh)
    return str(data["workspace"]["package"]["version"])


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().lower()


def resolve_distrib_sha256(distrib_dir: Path, artifact_name: str) -> str | None:
    sha_file = distrib_dir / f"{artifact_name}.sha256"
    if sha_file.is_file():
        first = sha_file.read_text(encoding="utf-8").strip().split()
        if first and SHA256_RE.fullmatch(first[0]):
            return first[0].lower()

    sum_file = distrib_dir / "sha256.sum"
    if sum_file.is_file():
        for line in sum_file.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[-1].lstrip("*") == artifact_name and SHA256_RE.fullmatch(parts[0]):
                return parts[0].lower()

    artifact = distrib_dir / artifact_name
    if artifact.is_file():
        return sha256_file(artifact)
    return None


def replace_exactly(text: str, pattern: str, replacement: str, label: str, count: int = 1, flags: int = 0) -> str:
    updated, n = re.subn(pattern, replacement, text, count=count, flags=flags)
    if n == 0:
        raise SystemExit(f"Pattern not matched while updating {label}: {pattern}")
    return updated


def read_guid_file(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    raw_guid = path.read_text(encoding="utf-8").strip()
    if not raw_guid:
        return None
    if not GUID_RE.fullmatch(raw_guid):
        raise SystemExit(f"Invalid MSI ProductCode GUID in {path}: {raw_guid!r}")
    return "{" + raw_guid.strip("{}").upper() + "}"


def bump_manifests(root: Path, raw_version: str, release_date: dt.date) -> None:
    version, tag = normalize_version(raw_version)
    iso_date = release_date.isoformat()
    rfc2822_date = email.utils.format_datetime(
        dt.datetime(release_date.year, release_date.month, release_date.day, tzinfo=dt.timezone.utc)
    )
    rpm_date = release_date.strftime("%a %b %d %Y")

    # 1. systemd unit descriptions
    svc_path = root / "packaging/linux/broomie.service"
    svc = svc_path.read_text(encoding="utf-8")
    svc = replace_exactly(
        svc,
        r"(?m)^(Description=Broomie Background Telemetry & Hygiene Daemon \(v)[^)]+(\))$",
        rf"\g<1>{version}\g<2>",
        str(svc_path),
    )
    svc_path.write_text(svc, encoding="utf-8")

    helper_svc_path = root / "packaging/linux/broomie-helper.service"
    if helper_svc_path.is_file():
        hsvc = helper_svc_path.read_text(encoding="utf-8")
        hsvc = replace_exactly(
            hsvc,
            r"(?m)^(Description=Broomie Minimal-Privilege Opt-In Helper \(v)[^)]+(\))$",
            rf"\g<1>{version}\g<2>",
            str(helper_svc_path),
        )
        helper_svc_path.write_text(hsvc, encoding="utf-8")

    # 2. AppStream metainfo release entry
    meta_path = root / "packaging/linux/dev.broomie.app.metainfo.xml"
    meta = meta_path.read_text(encoding="utf-8")
    if f'<release version="{version}"' in meta:
        meta = replace_exactly(
            meta,
            rf'(<release version="{re.escape(version)}" date=")[^"]+(")',
            rf"\g<1>{iso_date}\g<2>",
            str(meta_path),
        )
    else:
        entry = (
            f'    <release version="{version}" date="{iso_date}">\n'
            "      <description>\n"
            f"        <p>Broomie {tag} release.</p>\n"
            "      </description>\n"
            "    </release>\n"
        )
        meta = replace_exactly(meta, r"(<releases>\n)", rf"\g<1>{entry}", str(meta_path))
    meta_path.write_text(meta, encoding="utf-8")

    # 3. AUR PKGBUILD + .SRCINFO
    pkgbuild_path = root / "packaging/linux/aur/PKGBUILD"
    pkgbuild = pkgbuild_path.read_text(encoding="utf-8")
    pkgbuild = replace_exactly(pkgbuild, r"(?m)^pkgver=.*$", f"pkgver={version}", str(pkgbuild_path))
    pkgbuild = replace_exactly(pkgbuild, r"(?m)^pkgrel=.*$", "pkgrel=1", str(pkgbuild_path))
    pkgbuild = replace_exactly(
        pkgbuild, r"(?m)^sha256sums=\(.*\)$", f"sha256sums=('{ZERO_SHA256}')", str(pkgbuild_path)
    )
    pkgbuild_path.write_text(pkgbuild, encoding="utf-8")

    srcinfo_path = root / "packaging/linux/aur/.SRCINFO"
    srcinfo = srcinfo_path.read_text(encoding="utf-8")
    srcinfo = replace_exactly(srcinfo, r"(?m)^\tpkgver = .*$", f"\tpkgver = {version}", str(srcinfo_path))
    srcinfo = replace_exactly(srcinfo, r"(?m)^\tpkgrel = .*$", "\tpkgrel = 1", str(srcinfo_path))
    srcinfo = replace_exactly(
        srcinfo,
        r"(?m)^\tsource = .*$",
        f"\tsource = broomie-{version}.tar.gz::{REPO_URL}/archive/refs/tags/{tag}.tar.gz",
        str(srcinfo_path),
    )
    srcinfo = replace_exactly(
        srcinfo, r"(?m)^\tsha256sums = .*$", f"\tsha256sums = {ZERO_SHA256}", str(srcinfo_path)
    )
    srcinfo_path.write_text(srcinfo, encoding="utf-8")

    # 4. Flatpak manifest
    flatpak_path = root / "packaging/linux/flatpak/dev.broomie.app.yml"
    flatpak = flatpak_path.read_text(encoding="utf-8")
    flatpak = replace_exactly(
        flatpak,
        rf"({re.escape(REPO_URL)}/archive/refs/tags/)v[^\s\"']+(\.tar\.gz\n\s+sha256:\s+)[0-9a-fA-F]+",
        rf"\g<1>{tag}\g<2>{ZERO_SHA256}",
        f"{flatpak_path} source tarball",
    )
    flatpak = replace_exactly(
        flatpak,
        rf"({re.escape(REPO_URL)}/releases/download/)v[^/]+/broomie-v.+?-vendor(\.tar\.xz\n\s+sha256:\s+)[0-9a-fA-F]+",
        rf"\g<1>{tag}/broomie-{tag}-vendor\g<2>{ZERO_SHA256}",
        f"{flatpak_path} vendor tarball",
    )
    flatpak_path.write_text(flatpak, encoding="utf-8")

    # 5. Debian changelog
    deb_changelog_path = root / "packaging/linux/deb/changelog"
    deb_changelog = deb_changelog_path.read_text(encoding="utf-8")
    if not deb_changelog.startswith(f"broomie ({version}-1)"):
        header = (
            f"broomie ({version}-1) unstable; urgency=medium\n\n"
            f"  * Release {tag}.\n\n"
            f" -- Broomie Contributors <maintainers@era-oss.dev>  {rfc2822_date}\n\n"
        )
        deb_changelog_path.write_text(header + deb_changelog, encoding="utf-8")

    # 6. RPM spec
    spec_path = root / "packaging/linux/rpm/broomie.spec"
    spec = spec_path.read_text(encoding="utf-8")
    spec = replace_exactly(spec, r"(?m)^Version:\s+.*$", f"Version:        {version}", str(spec_path))
    spec = replace_exactly(spec, r"(?m)^Release:\s+.*$", "Release:        1%{?dist}", str(spec_path))
    if f"- {version}-1" not in spec:
        spec = replace_exactly(
            spec,
            r"(?m)^(%changelog\n)",
            rf"\g<1>* {rpm_date} Broomie Contributors <maintainers@era-oss.dev> - {version}-1\n- Release {tag}\n\n",
            str(spec_path),
        )
    spec_path.write_text(spec, encoding="utf-8")

    # 6b. Snapcraft manifest
    snap_path = root / "snapcraft.yaml"
    if snap_path.is_file():
        snap = snap_path.read_text(encoding="utf-8")
        snap = replace_exactly(snap, r"(?m)^(version:\s*['\"]?)[^'\"\n]+(['\"]?)$", rf"\g<1>{version}\g<2>", str(snap_path))
        snap_path.write_text(snap, encoding="utf-8")

    # 7. macOS Formula, Cask & helper plist
    formula_path = root / "packaging/macos/Formula/broomie.rb"
    formula = formula_path.read_text(encoding="utf-8")
    formula = replace_exactly(
        formula,
        rf'(url\s+"{re.escape(REPO_URL)}/archive/refs/tags/)v[^"]+(\.tar\.gz")',
        rf"\g<1>{tag}\g<2>",
        str(formula_path),
    )
    formula = replace_exactly(formula, r'(?m)^(\s+version\s+")[^"]+(")$', rf"\g<1>{version}\g<2>", str(formula_path))
    formula = replace_exactly(
        formula, r'(?m)^(\s+sha256\s+")[0-9a-fA-F]+(")$', rf"\g<1>{ZERO_SHA256}\g<2>", str(formula_path)
    )
    formula_path.write_text(formula, encoding="utf-8")

    cask_path = root / "packaging/macos/Casks/broomie.rb"
    cask = cask_path.read_text(encoding="utf-8")
    cask = replace_exactly(cask, r'(?m)^(\s+version\s+")[^"]+(")$', rf"\g<1>{version}\g<2>", str(cask_path))
    cask = replace_exactly(
        cask,
        r'(?m)^(\s+sha256\s+arm:\s+")[0-9a-fA-F]+(",\n\s+intel:\s+")[0-9a-fA-F]+(")$',
        rf"\g<1>{ZERO_SHA256}\g<2>{ZERO_SHA256}\g<3>",
        str(cask_path),
    )
    cask_path.write_text(cask, encoding="utf-8")

    plist_path = root / "packaging/macos/dev.broomie.helper.plist"
    plist = plist_path.read_text(encoding="utf-8")
    plist = replace_exactly(plist, r"(<!-- Broomie v)[^\s]+(\s+opt-in)", rf"\g<1>{version}\g<2>", str(plist_path))
    plist_path.write_text(plist, encoding="utf-8")

    # 8. Scoop manifest (x64 + arm64; CLI + GUI + Helper)
    scoop_path = root / "packaging/windows/scoop/broomie.json"
    scoop = json.loads(scoop_path.read_text(encoding="utf-8"))
    scoop["version"] = version
    for scoop_arch, target in SCOOP_ARCH_TARGETS:
        arch_entry = scoop["architecture"].setdefault(scoop_arch, {})
        arch_entry["url"] = [
            f"{REPO_URL}/releases/download/{tag}/{pkg}-{target}.zip"
            for pkg in SCOOP_PACKAGES
        ]
        arch_entry["hash"] = [ZERO_SHA256 for _ in SCOOP_PACKAGES]
    scoop_path.write_text(json.dumps(scoop, indent=2) + "\n", encoding="utf-8")

    # 9. WinGet manifests
    wg_ver_path = root / "packaging/windows/winget/EraOss.Broomie.yaml"
    wg_ver = replace_exactly(
        wg_ver_path.read_text(encoding="utf-8"),
        r"(?m)^(PackageVersion:\s+).*$",
        rf"\g<1>{version}",
        str(wg_ver_path),
    )
    wg_ver_path.write_text(wg_ver, encoding="utf-8")

    wg_loc_path = root / "packaging/windows/winget/EraOss.Broomie.locale.en-US.yaml"
    wg_loc = wg_loc_path.read_text(encoding="utf-8")
    wg_loc = replace_exactly(wg_loc, r"(?m)^(PackageVersion:\s+).*$", rf"\g<1>{version}", str(wg_loc_path))
    wg_loc = replace_exactly(
        wg_loc,
        rf"(?m)^(ReleaseNotesUrl:\s+{re.escape(REPO_URL)}/releases/tag/)v.*$",
        rf"\g<1>{tag}",
        str(wg_loc_path),
    )
    wg_loc_path.write_text(wg_loc, encoding="utf-8")

    wg_inst_path = root / "packaging/windows/winget/EraOss.Broomie.installer.yaml"
    wg_inst = wg_inst_path.read_text(encoding="utf-8")
    wg_inst = replace_exactly(wg_inst, r"(?m)^(PackageVersion:\s+).*$", rf"\g<1>{version}", str(wg_inst_path))
    wg_inst = replace_exactly(
        wg_inst,
        rf"(?m)^(\s+InstallerUrl:\s+{re.escape(REPO_URL)}/releases/download/)v[^/]+(/broomie-gui-(?:x86_64|aarch64)-pc-windows-msvc\.msi)$",
        rf"\g<1>{tag}\g<2>",
        str(wg_inst_path),
        count=0,
    )
    wg_inst = replace_exactly(
        wg_inst,
        r'(?m)^(\s+InstallerSha256:\s+)["\']?[0-9a-fA-F]+["\']?$',
        rf"\g<1>{ZERO_SHA256}",
        str(wg_inst_path),
        count=0,
    )
    wg_inst = replace_exactly(
        wg_inst,
        r"(?m)^(\s+DisplayVersion:\s+).*$",
        rf"\g<1>{version}",
        str(wg_inst_path),
        count=0,
    )
    wg_inst = re.sub(r"(?m)^\s+ProductCode:\s+.*\n", "", wg_inst)
    wg_inst_path.write_text(wg_inst, encoding="utf-8")


def update_winget_installer_block(
    text: str,
    arch: str,
    msi_sha: str | None,
    product_code: str | None,
) -> str:
    block_re = re.compile(
        rf"(?ms)(^\s*-\s+Architecture:\s+{re.escape(arch)}\n.*?)(?=^\s*-\s+Architecture:|^ManifestType:|\Z)"
    )
    match = block_re.search(text)
    if not match:
        raise SystemExit(f"Could not find WinGet installer block for Architecture: {arch}")
    block = match.group(1)
    if msi_sha:
        block = replace_exactly(
            block,
            r'(?m)^(\s+InstallerSha256:\s+)["\']?[0-9a-fA-F]+["\']?$',
            rf"\g<1>{msi_sha.upper()}",
            f"WinGet {arch} InstallerSha256",
        )
    if product_code:
        block = re.sub(r"(?m)^\s+ProductCode:\s+.*\n", "", block)
        block = replace_exactly(
            block,
            r"(?m)^(\s+InstallerSha256:\s+[0-9a-fA-F]+)$",
            rf'\g<1>\n    ProductCode: "{product_code}"',
            f"WinGet {arch} installer ProductCode",
        )
        block = replace_exactly(
            block,
            r"(?m)^(\s+UpgradeCode:\s+.*)$",
            rf'\g<1>\n        ProductCode: "{product_code}"',
            f"WinGet {arch} AppsAndFeaturesEntries ProductCode",
        )
    return text[: match.start(1)] + block + text[match.end(1) :]


def backfill_checksums(
    root: Path,
    raw_tag: str,
    distrib_dir: Path,
    source_tarball: Path | None,
    msi_product_code_file: Path | None,
) -> list[str]:
    version, tag = normalize_version(raw_tag)
    updated: list[str] = []

    source_sha: str | None = None
    if source_tarball is not None and source_tarball.is_file():
        source_sha = sha256_file(source_tarball)

    if source_sha:
        pkgbuild_path = root / "packaging/linux/aur/PKGBUILD"
        pkgbuild = replace_exactly(
            pkgbuild_path.read_text(encoding="utf-8"),
            r"(?m)^sha256sums=\(.*\)$",
            f"sha256sums=('{source_sha}')",
            str(pkgbuild_path),
        )
        pkgbuild_path.write_text(pkgbuild, encoding="utf-8")
        updated.append(f"PKGBUILD={source_sha}")

        srcinfo_path = root / "packaging/linux/aur/.SRCINFO"
        srcinfo = replace_exactly(
            srcinfo_path.read_text(encoding="utf-8"),
            r"(?m)^\tsha256sums = .*$",
            f"\tsha256sums = {source_sha}",
            str(srcinfo_path),
        )
        srcinfo_path.write_text(srcinfo, encoding="utf-8")
        updated.append(f".SRCINFO={source_sha}")

        formula_path = root / "packaging/macos/Formula/broomie.rb"
        formula = replace_exactly(
            formula_path.read_text(encoding="utf-8"),
            r'(?m)^(\s+sha256\s+")[0-9a-fA-F]+(")$',
            rf"\g<1>{source_sha}\g<2>",
            str(formula_path),
        )
        formula_path.write_text(formula, encoding="utf-8")
        updated.append(f"Formula/broomie.rb={source_sha}")

    flatpak_path = root / "packaging/linux/flatpak/dev.broomie.app.yml"
    flatpak = flatpak_path.read_text(encoding="utf-8")
    flatpak_changed = False
    if source_sha:
        flatpak = replace_exactly(
            flatpak,
            rf"({re.escape(REPO_URL)}/archive/refs/tags/{re.escape(tag)}\.tar\.gz\n\s+sha256:\s+)[0-9a-fA-F]+",
            rf"\g<1>{source_sha}",
            f"{flatpak_path} source tarball",
        )
        flatpak_changed = True
    vendor_sha = resolve_distrib_sha256(distrib_dir, f"broomie-{tag}-vendor.tar.xz")
    if vendor_sha:
        flatpak = replace_exactly(
            flatpak,
            rf"({re.escape(REPO_URL)}/releases/download/{re.escape(tag)}/broomie-{re.escape(tag)}-vendor\.tar\.xz\n\s+sha256:\s+)[0-9a-fA-F]+",
            rf"\g<1>{vendor_sha}",
            f"{flatpak_path} vendor tarball",
        )
        flatpak_changed = True
    if flatpak_changed:
        flatpak_path.write_text(flatpak, encoding="utf-8")
        updated.append("flatpak/dev.broomie.app.yml")

    arm_dmg_sha = resolve_distrib_sha256(distrib_dir, f"broomie-gui-{tag}-aarch64-apple-darwin.dmg")
    intel_dmg_sha = resolve_distrib_sha256(distrib_dir, f"broomie-gui-{tag}-x86_64-apple-darwin.dmg")
    if arm_dmg_sha or intel_dmg_sha:
        cask_path = root / "packaging/macos/Casks/broomie.rb"
        cask = cask_path.read_text(encoding="utf-8")
        if arm_dmg_sha:
            cask = replace_exactly(
                cask, r'(?m)^(\s+sha256\s+arm:\s+")[0-9a-fA-F]+(",)$', rf"\g<1>{arm_dmg_sha}\g<2>", str(cask_path)
            )
        if intel_dmg_sha:
            cask = replace_exactly(
                cask, r'(?m)^(\s+intel:\s+")[0-9a-fA-F]+(")$', rf"\g<1>{intel_dmg_sha}\g<2>", str(cask_path)
            )
        cask_path.write_text(cask, encoding="utf-8")
        updated.append("Casks/broomie.rb")

    scoop_path = root / "packaging/windows/scoop/broomie.json"
    scoop = json.loads(scoop_path.read_text(encoding="utf-8"))
    scoop_changed = False
    for scoop_arch, target in SCOOP_ARCH_TARGETS:
        existing_hashes = scoop.get("architecture", {}).get(scoop_arch, {}).get("hash", [])
        if not isinstance(existing_hashes, list) or len(existing_hashes) != len(SCOOP_PACKAGES):
            existing_hashes = [ZERO_SHA256 for _ in SCOOP_PACKAGES]
        new_hashes = []
        arch_updated = False
        for idx, pkg in enumerate(SCOOP_PACKAGES):
            resolved = resolve_distrib_sha256(distrib_dir, f"{pkg}-{target}.zip")
            if resolved:
                new_hashes.append(resolved)
                arch_updated = True
            else:
                new_hashes.append(existing_hashes[idx])
        if arch_updated:
            scoop["version"] = version
            scoop["architecture"][scoop_arch]["hash"] = new_hashes
            scoop_changed = True
    if scoop_changed:
        scoop_path.write_text(json.dumps(scoop, indent=2) + "\n", encoding="utf-8")
        updated.append("scoop/broomie.json")

    wg_inst_path = root / "packaging/windows/winget/EraOss.Broomie.installer.yaml"
    wg_inst = wg_inst_path.read_text(encoding="utf-8")
    wg_changed = False
    for wg_arch, target, fallback_pc in (
        ("x64", "x86_64-pc-windows-msvc", msi_product_code_file),
        ("arm64", "aarch64-pc-windows-msvc", None),
    ):
        msi_sha = resolve_distrib_sha256(distrib_dir, f"broomie-gui-{target}.msi")
        pc_file = distrib_dir / f"msi-product-code-{target}.txt"
        product_code = read_guid_file(pc_file) or read_guid_file(fallback_pc)
        if msi_sha or product_code:
            wg_inst = update_winget_installer_block(wg_inst, wg_arch, msi_sha, product_code)
            wg_changed = True
    if wg_changed:
        wg_inst_path.write_text(wg_inst, encoding="utf-8")
        updated.append("EraOss.Broomie.installer.yaml")

    return updated


def check_manifests(root: Path, require_real_checksums: bool = False) -> None:
    version = read_workspace_version(root)
    tag = f"v{version}"
    errors: list[str] = []

    def require(path: Path, condition: bool, message: str) -> None:
        if not condition:
            errors.append(f"{path.relative_to(root)}: {message}")

    svc = root / "packaging/linux/broomie.service"
    svc_text = svc.read_text(encoding="utf-8")
    require(svc, f"(v{version})" in svc_text, f"missing (v{version})")
    require(svc, "ExecStart=/usr/bin/broomie daemon run --no-idle-exit" in svc_text, "must run `daemon run --no-idle-exit`")
    require(svc, "ProtectSystem=strict" not in svc_text, "user unit must not set ProtectSystem=strict")

    helper_svc = root / "packaging/linux/broomie-helper.service"
    require(helper_svc, helper_svc.is_file(), "missing static broomie-helper.service")
    if helper_svc.is_file():
        hsvc_text = helper_svc.read_text(encoding="utf-8")
        require(helper_svc, f"(v{version})" in hsvc_text, f"missing (v{version})")
        require(helper_svc, "ExecStart=/usr/bin/broomie-helper" in hsvc_text, "must launch /usr/bin/broomie-helper")
        require(helper_svc, "NoNewPrivileges=yes" in hsvc_text, "must harden NoNewPrivileges=yes")

    meta = root / "packaging/linux/dev.broomie.app.metainfo.xml"
    meta_text = meta.read_text(encoding="utf-8")
    ET.fromstring(meta_text)
    require(meta, f'<release version="{version}"' in meta_text, f"missing release {version}")
    require(meta, '<launchable type="desktop-id">dev.broomie.app.desktop</launchable>' in meta_text, "must declare dev.broomie.app.desktop launchable")

    pkgbuild = root / "packaging/linux/aur/PKGBUILD"
    pkg_text = pkgbuild.read_text(encoding="utf-8")
    require(pkgbuild, f"pkgver={version}" in pkg_text, f"missing pkgver={version}")
    require(pkgbuild, "broomie-helper" in pkg_text, "must build and install broomie-helper")
    require(pkgbuild, "dev.broomie.app.desktop" in pkg_text, "must install dev.broomie.app.desktop")

    srcinfo = root / "packaging/linux/aur/.SRCINFO"
    src_text = srcinfo.read_text(encoding="utf-8")
    require(srcinfo, f"pkgver = {version}" in src_text, f"missing pkgver = {version}")
    require(srcinfo, f"tags/{tag}.tar.gz" in src_text, f"missing source tag {tag}")

    flatpak = root / "packaging/linux/flatpak/dev.broomie.app.yml"
    fp_text = flatpak.read_text(encoding="utf-8")
    require(flatpak, f"tags/{tag}.tar.gz" in fp_text, f"missing source tag {tag}")
    require(flatpak, f"broomie-{tag}-vendor.tar.xz" in fp_text, f"missing vendor archive for {tag}")
    require(flatpak, "dev.broomie.app.desktop" in fp_text, "missing dev.broomie.app.desktop desktop-id alignment")
    require(flatpak, "completions bash" in fp_text and "completions zsh" in fp_text and "completions fish" in fp_text, "must install bash/zsh/fish completions")

    deb_ctrl = root / "packaging/linux/deb/control"
    ctrl_text = deb_ctrl.read_text(encoding="utf-8")
    require(deb_ctrl, not re.search(r"(?m)^Version:", ctrl_text), "invalid Version field in control")
    require(deb_ctrl, not re.search(r"(?m)^License:", ctrl_text), "invalid License field in control")
    deb_chg = root / "packaging/linux/deb/changelog"
    require(deb_chg, deb_chg.is_file() and f"broomie ({version}-" in deb_chg.read_text(encoding="utf-8"), f"missing changelog entry {version}")
    deb_copy = root / "packaging/linux/deb/copyright"
    require(deb_copy, deb_copy.is_file() and "GPL-3.0-only" in deb_copy.read_text(encoding="utf-8"), "missing copyright")
    for rel_deb in (
        "packaging/linux/deb/rules",
        "packaging/linux/deb/compat",
        "packaging/linux/deb/source/format",
        "packaging/linux/deb/broomie.install",
        "packaging/linux/deb/broomie-gui.install",
        "packaging/linux/deb/postinst",
    ):
        p = root / rel_deb
        require(p, p.is_file(), f"missing required debian packaging file {rel_deb}")

    spec = root / "packaging/linux/rpm/broomie.spec"
    spec_text = spec.read_text(encoding="utf-8")
    require(spec, f"Version:        {version}" in spec_text, f"missing Version: {version}")
    require(spec, "broomie-helper" in spec_text, "must package broomie-helper")
    require(spec, "dev.broomie.app.desktop" in spec_text, "must install dev.broomie.app.desktop")

    flake = root / "flake.nix"
    require(flake, flake.is_file(), "missing flake.nix")
    if flake.is_file():
        flake_text = flake.read_text(encoding="utf-8")
        require(flake, "broomie-cli" in flake_text and "broomie-gui" in flake_text and "broomie-helper" in flake_text, "flake.nix must package broomie-cli, broomie-gui, and broomie-helper")

    snap = root / "snapcraft.yaml"
    require(snap, snap.is_file(), "missing snapcraft.yaml")
    if snap.is_file():
        snap_text = snap.read_text(encoding="utf-8")
        require(snap, f"version: '{version}'" in snap_text or f'version: "{version}"' in snap_text or f"version: {version}" in snap_text, f"snapcraft.yaml missing version {version}")
        require(snap, "dev.broomie.app.desktop" in snap_text, "snapcraft.yaml missing dev.broomie.app.desktop")

    formula = root / "packaging/macos/Formula/broomie.rb"
    form_text = formula.read_text(encoding="utf-8")
    require(formula, f'version "{version}"' in form_text, f"missing version {version}")
    require(formula, f"tags/{tag}.tar.gz" in form_text, f"missing tag {tag}")
    require(formula, "broomie-helper" in form_text, "must install broomie-helper")

    cask = root / "packaging/macos/Casks/broomie.rb"
    require(cask, f'version "{version}"' in cask.read_text(encoding="utf-8"), f"missing version {version}")

    plist = root / "packaging/macos/dev.broomie.helper.plist"
    plist_text = plist.read_text(encoding="utf-8")
    ET.fromstring(plist_text)
    require(plist, "/var/run/broomie-helper/helper.sock" in plist_text, "must use /var/run/broomie-helper/helper.sock")
    require(plist, ">501<" not in plist_text, "must not hardcode UID 501")

    scoop = root / "packaging/windows/scoop/broomie.json"
    scoop_json = json.loads(scoop.read_text(encoding="utf-8"))
    require(scoop, scoop_json.get("version") == version, f"expected version {version}")
    for scoop_arch, target in SCOOP_ARCH_TARGETS:
        expected_urls = [
            f"{REPO_URL}/releases/download/{tag}/{pkg}-{target}.zip"
            for pkg in SCOOP_PACKAGES
        ]
        require(
            scoop,
            scoop_json.get("architecture", {}).get(scoop_arch, {}).get("url") == expected_urls,
            f"{scoop_arch} urls do not match cargo-dist + helper artifacts",
        )
    bins = scoop_json.get("bin", [])
    for expected_bin in ("broomie.exe", "broomie-gui.exe", "broomie-helper.exe"):
        require(scoop, expected_bin in bins, f"missing {expected_bin} in bin")

    for wg_name in ("EraOss.Broomie.yaml", "EraOss.Broomie.locale.en-US.yaml", "EraOss.Broomie.installer.yaml"):
        wg = root / "packaging/windows/winget" / wg_name
        require(wg, f"PackageVersion: {version}" in wg.read_text(encoding="utf-8"), f"missing PackageVersion {version}")

    wg_inst = root / "packaging/windows/winget/EraOss.Broomie.installer.yaml"
    wg_inst_text = wg_inst.read_text(encoding="utf-8")
    require(
        wg_inst,
        f"/download/{tag}/broomie-gui-x86_64-pc-windows-msvc.msi" in wg_inst_text,
        "x64 InstallerUrl does not match cargo-dist MSI artifact",
    )
    require(
        wg_inst,
        f"/download/{tag}/broomie-gui-aarch64-pc-windows-msvc.msi" in wg_inst_text,
        "arm64 InstallerUrl does not match cargo-dist MSI artifact",
    )
    require(
        wg_inst,
        'UpgradeCode: "{8F3E4B2A-7C19-4D8E-9A5B-1C2D3E4F5A6B}"' in wg_inst_text,
        "missing UpgradeCode under AppsAndFeaturesEntries",
    )
    require(
        wg_inst,
        'ProductCode: "{8F3E4B2A-7C19-4D8E-9A5B-1C2D3E4F5A6B}"' not in wg_inst_text,
        "UpgradeCode must never be placed in ProductCode",
    )

    wxs = root / "crates/broomie-gui/wix/main.wxs"
    wxs_text = wxs.read_text(encoding="utf-8")
    ET.fromstring(wxs_text)
    require(wxs, "Name='BroomieHelper'" in wxs_text and "ServiceInstall" in wxs_text and "ServiceControl" in wxs_text, "WiX main.wxs must register BroomieHelper service")
    require(wxs, "WixUILicenseRtf" in wxs_text and (root / "crates/broomie-gui/wix/License.rtf").is_file(), "WiX main.wxs must wire License.rtf via WixUILicenseRtf")

    if require_real_checksums:
        for rel_manifest in (
            "packaging/linux/aur/PKGBUILD",
            "packaging/linux/aur/.SRCINFO",
            "packaging/linux/flatpak/dev.broomie.app.yml",
            "packaging/macos/Formula/broomie.rb",
            "packaging/macos/Casks/broomie.rb",
            "packaging/windows/scoop/broomie.json",
            "packaging/windows/winget/EraOss.Broomie.installer.yaml",
        ):
            mpath = root / rel_manifest
            require(mpath, ZERO_SHA256 not in mpath.read_text(encoding="utf-8"), "contains placeholder all-zero SHA-256 checksum")
        require(
            wg_inst,
            wg_inst_text.count("ProductCode:") >= 4,
            "WinGet installer manifest must populate ProductCode for both x64 and arm64 MSIs",
        )

    if errors:
        raise SystemExit("Manifest validation failed:\n- " + "\n- ".join(errors))
    print(f"All packaging manifests validated cleanly for version {version}.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Update and validate Broomie packaging manifests.")
    parser.add_argument("--bump", help="Bump all packaging manifests to SEMVER (e.g. 1.0.1)")
    parser.add_argument("--date", help="Release date YYYY-MM-DD (defaults to today UTC)")
    parser.add_argument("--backfill-checksums", action="store_true", help="Populate SHA-256 checksums and MSI ProductCode")
    parser.add_argument("--tag", help="Release tag (e.g. v1.0.0) for --backfill-checksums")
    parser.add_argument("--distrib-dir", type=Path, help="Directory with release artifacts and .sha256 files")
    parser.add_argument("--source-tarball", type=Path, help="Path to downloaded GitHub tag source tarball")
    parser.add_argument("--msi-product-code-file", type=Path, help="File containing built MSI ProductCode GUID")
    parser.add_argument("--check", action="store_true", help="Validate all packaging manifests match Cargo.toml")
    parser.add_argument("--require-real-checksums", action="store_true", help="Fail if any manifest contains placeholder all-zero SHA-256 checksums or lacks MSI ProductCode")
    args = parser.parse_args()

    root = repo_root()
    if args.bump:
        rel_date = dt.date.fromisoformat(args.date) if args.date else dt.datetime.now(dt.timezone.utc).date()
        bump_manifests(root, args.bump, rel_date)
    if args.backfill_checksums:
        if not args.tag or not args.distrib_dir:
            raise SystemExit("--backfill-checksums requires --tag and --distrib-dir")
        updated = backfill_checksums(root, args.tag, args.distrib_dir, args.source_tarball, args.msi_product_code_file)
        print("Backfilled manifests:", ", ".join(updated) if updated else "(none)")
    if args.check or args.require_real_checksums or (not args.bump and not args.backfill_checksums):
        check_manifests(root, require_real_checksums=args.require_real_checksums)


if __name__ == "__main__":
    main()
