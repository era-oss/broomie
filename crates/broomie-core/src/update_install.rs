//! Self-update installer: install-target detection, release asset planning, streaming HTTPS
//! download with fail-closed SHA-256 verification, per-platform atomic installation, and a
//! relaunch helper.
//!
//! Supported install targets:
//! - **Standalone binary** (`cargo-dist` `.tar.xz` / `.zip`): verified archive extraction and
//!   atomic `<exe>.old` swap with rollback (rename-while-running on Windows).
//! - **macOS `.app` bundle** (`broomie-gui-<tag>-<triple>.dmg`): read-only `hdiutil attach`,
//!   bundle identity validation, sibling staging via `ditto`, atomic bundle swap with rollback,
//!   optional native administrator prompt when the install folder is not user-writable, and
//!   `hdiutil detach`.
//! - **Linux AppImage** (`broomie-gui-<tag>-<triple>.AppImage`): verified ELF payload swapped
//!   atomically over `$APPIMAGE` with rollback.
//! - **Windows MSI** (`broomie-<pkg>-<triple>.msi`): verified installer staged and executed by
//!   a relaunch helper (`msiexec /passive`) after Broomie exits.
//! - **Homebrew** (`.../Cellar/<formula>/...`): `brew upgrade <formula>` without a shell.
//!
//! No step ever interpolates untrusted data into a shell command line: every external program
//! is invoked with an explicit argv, and post-exit replacement/relaunch uses the pure-Rust
//! [`crate::update_handoff`] trampoline (`<staged> --apply-staged-update --manifest ...`).

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(feature = "self-update")]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broomie_platform::{OsKind, PlatformProfile, StandardPaths};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::BroomieError;
use crate::macos_signing::UpdateSigningOutcome;
#[cfg(target_os = "macos")]
use crate::macos_signing::{MacosSigningKind, UpdateSigningPlan};
#[cfg(feature = "self-update")]
use crate::update::parse_sha256_checksum;
#[cfg(target_os = "macos")]
use crate::update::run_bounded_binary_command;
use crate::update::{
    InstallPackaging, ReleaseAsset, Sha256Hasher, UpdateApplyResult, UpdateCheckResult,
    UpdatePackage, atomic_swap_file_from_path, detect_install_packaging_with,
    extract_binary_from_archive_file_to_path, is_newer_version, sha256_hex_matches, strip_v_prefix,
    validate_https_url,
};

/// Default `CFBundleIdentifier` of `Broomie.app` (see `scripts/release/package-macos-dmg.sh`).
pub const BROOMIE_BUNDLE_ID: &str = "dev.broomie.app";

/// Hard upper bound for any downloaded self-update payload (DMG / AppImage / MSI / archive).
pub const MAX_SELF_UPDATE_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

const MAX_ARCHIVE_IN_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
#[cfg(feature = "self-update")]
const CHECKSUM_DOC_MAX_BYTES: usize = 1024 * 1024;
#[cfg(feature = "self-update")]
const DOWNLOAD_MAX_TIME_SECS: u64 = 1800;
#[cfg(feature = "self-update")]
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(120);
const HOMEBREW_UPGRADE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Installation strategy used to self-update the running Broomie installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum UpdateMethod {
    /// Verified archive extraction + atomic in-place binary swap (`<exe>.old` backup).
    #[default]
    BinarySwap,
    /// macOS: mount verified `.dmg` read-only and atomically replace the `.app` bundle.
    MacAppBundle,
    /// Linux: atomically replace the running `.AppImage` with the verified new one.
    LinuxAppImage,
    /// Windows: run the verified `.msi` installer after Broomie exits.
    WindowsInstaller,
    /// Homebrew-managed install: `brew upgrade <formula>`.
    Homebrew,
    /// Externally managed install (`pacman`/AUR, `apt`/`dpkg`, `dnf`/`rpm`, `cargo`, or
    /// read-only `/usr/bin/*` system install) updated outside Broomie.
    ExternalPackageManager,
}

impl UpdateMethod {
    /// Stable i18n key suffix (`update.method.<key>`).
    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::BinarySwap => "update.method.binary_swap",
            Self::MacAppBundle => "update.method.mac_app_bundle",
            Self::LinuxAppImage => "update.method.linux_appimage",
            Self::WindowsInstaller => "update.method.windows_installer",
            Self::Homebrew => "update.method.homebrew",
            Self::ExternalPackageManager => "update.method.external_pkg_manager",
        }
    }

    /// Short English label.
    pub fn label(self) -> &'static str {
        match self {
            Self::BinarySwap => "Standalone binary (atomic in-place swap)",
            Self::MacAppBundle => "macOS app bundle (verified DMG -> atomic .app swap)",
            Self::LinuxAppImage => "Linux AppImage (atomic in-place swap)",
            Self::WindowsInstaller => "Windows installer (verified MSI)",
            Self::Homebrew => "Homebrew (brew upgrade)",
            Self::ExternalPackageManager => "Package manager / Cargo (manual upgrade)",
        }
    }
}

/// Concrete install location of the running Broomie executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateInstallTarget {
    StandaloneBinary {
        exe: PathBuf,
    },
    MacAppBundle {
        bundle: PathBuf,
        exe_name: String,
    },
    LinuxAppImage {
        appimage: PathBuf,
    },
    WindowsInstaller {
        exe: PathBuf,
    },
    Homebrew {
        formula: String,
        relaunch_exe: PathBuf,
    },
    ExternalPackageManager {
        manager: String,
        package: String,
        upgrade_command: String,
    },
}

impl UpdateInstallTarget {
    /// Returns the [`UpdateMethod`] used for this target.
    pub fn method(&self) -> UpdateMethod {
        match self {
            Self::StandaloneBinary { .. } => UpdateMethod::BinarySwap,
            Self::MacAppBundle { .. } => UpdateMethod::MacAppBundle,
            Self::LinuxAppImage { .. } => UpdateMethod::LinuxAppImage,
            Self::WindowsInstaller { .. } => UpdateMethod::WindowsInstaller,
            Self::Homebrew { .. } => UpdateMethod::Homebrew,
            Self::ExternalPackageManager { .. } => UpdateMethod::ExternalPackageManager,
        }
    }

    /// Returns `true` when Broomie can execute an in-app self-update for this install target.
    #[must_use]
    pub fn supports_in_app_update(&self) -> bool {
        !matches!(self, Self::ExternalPackageManager { .. })
    }

    /// Returns `(manager, package, upgrade_command)` for externally managed installations.
    #[must_use]
    pub fn external_manager_info(&self) -> Option<(&str, &str, &str)> {
        match self {
            Self::ExternalPackageManager {
                manager,
                package,
                upgrade_command,
            } => Some((manager.as_str(), package.as_str(), upgrade_command.as_str())),
            _ => None,
        }
    }
}

/// Detects how the executable at `exe` was installed (reads `$APPIMAGE`, `$FLATPAK_ID` /
/// `/.flatpak-info`, `$SNAP`, Homebrew Cask/Cellar, macOS App Translocation / read-only DMG,
/// Windows Scoop, and OS package managers, canonicalizing `exe` to see through symlinks).
pub fn detect_update_install_target(exe: &Path, profile: &PlatformProfile) -> UpdateInstallTarget {
    let appimage_env = std::env::var_os("APPIMAGE").map(|v| v.to_string_lossy().into_owned());
    let flatpak_id = live_flatpak_id();
    let snap_active = std::env::var_os("SNAP").is_some_and(|v| !v.is_empty());
    let canonical = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    detect_update_install_target_with_full_probe(
        &canonical,
        profile,
        appimage_env.as_deref(),
        flatpak_id.as_deref(),
        snap_active,
        live_homebrew_cask_for_bundle,
        is_live_readonly_macos_volume,
        |can| probe_linux_package_owner(exe, can),
    )
}

/// Pure, testable variant of [`detect_update_install_target`] (no subprocess package probes).
pub fn detect_update_install_target_with(
    exe: &Path,
    profile: &PlatformProfile,
    appimage_env: Option<&str>,
) -> UpdateInstallTarget {
    detect_update_install_target_with_probe(exe, profile, appimage_env, |_| None)
}

/// Testable variant of [`detect_update_install_target`] accepting an injectable Linux package probe
/// returning `(manager, package, upgrade_command)`.
pub fn detect_update_install_target_with_probe<F>(
    exe: &Path,
    profile: &PlatformProfile,
    appimage_env: Option<&str>,
    linux_pkg_probe: F,
) -> UpdateInstallTarget
where
    F: FnMut(&Path) -> Option<(String, String, String)>,
{
    detect_update_install_target_with_full_probe(
        exe,
        profile,
        appimage_env,
        None,
        false,
        |_| None,
        |_| false,
        linux_pkg_probe,
    )
}

/// Full injectable-probe variant of [`detect_update_install_target`] for deterministic cross-OS tests.
#[allow(clippy::too_many_arguments)]
pub fn detect_update_install_target_with_full_probe<C, V, F>(
    exe: &Path,
    profile: &PlatformProfile,
    appimage_env: Option<&str>,
    flatpak_id: Option<&str>,
    snap_active: bool,
    mut homebrew_cask_probe: C,
    mut readonly_volume_probe: V,
    mut linux_pkg_probe: F,
) -> UpdateInstallTarget
where
    C: FnMut(&Path) -> Option<String>,
    V: FnMut(&Path) -> bool,
    F: FnMut(&Path) -> Option<(String, String, String)>,
{
    if !matches!(profile.os, OsKind::Windows { .. })
        && let Some((formula, relaunch_exe)) = homebrew_formula_for_exe(exe)
    {
        return UpdateInstallTarget::Homebrew {
            formula,
            relaunch_exe,
        };
    }

    match &profile.os {
        OsKind::MacOs { .. } => {
            if let Some(bundle) = enclosing_app_bundle(exe) {
                let norm_bundle = bundle.to_string_lossy().replace('\\', "/");
                let norm_lower = norm_bundle.to_ascii_lowercase();
                if norm_lower.contains("/apptranslocation/") {
                    return UpdateInstallTarget::ExternalPackageManager {
                        manager: "macOS App Translocation".to_string(),
                        package: "Broomie.app".to_string(),
                        upgrade_command: "Move Broomie.app into /Applications (and run `xattr -dr com.apple.quarantine /Applications/Broomie.app` if needed) before updating."
                            .to_string(),
                    };
                }
                if norm_lower.starts_with("/volumes/") && readonly_volume_probe(&bundle) {
                    return UpdateInstallTarget::ExternalPackageManager {
                        manager: "mounted disk image".to_string(),
                        package: "Broomie.app".to_string(),
                        upgrade_command:
                            "Drag Broomie.app into /Applications before running in-app updates."
                                .to_string(),
                    };
                }
                if let Some(cask) =
                    homebrew_cask_for_bundle_path(&bundle).or_else(|| homebrew_cask_probe(&bundle))
                {
                    return UpdateInstallTarget::ExternalPackageManager {
                        manager: "Homebrew Cask".to_string(),
                        upgrade_command: format!("brew upgrade --cask {cask}"),
                        package: cask,
                    };
                }
                let exe_name = exe
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "broomie-gui".to_string());
                return UpdateInstallTarget::MacAppBundle { bundle, exe_name };
            }
        }
        OsKind::Linux(_) => {
            let norm = exe.to_string_lossy().replace('\\', "/");
            if let Some(pkg) = flatpak_package_for_exe(&norm, flatpak_id) {
                return UpdateInstallTarget::ExternalPackageManager {
                    manager: "Flatpak".to_string(),
                    upgrade_command: format!("flatpak update {pkg}"),
                    package: pkg,
                };
            }
            if snap_active || norm.starts_with("/snap/") {
                return UpdateInstallTarget::ExternalPackageManager {
                    manager: "Snap".to_string(),
                    package: "broomie".to_string(),
                    upgrade_command: "snap refresh broomie".to_string(),
                };
            }
            if norm.starts_with("/nix/store/") {
                let pkg = exe
                    .file_stem()
                    .or_else(|| exe.file_name())
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "broomie".to_string());
                return UpdateInstallTarget::ExternalPackageManager {
                    manager: "Nix".to_string(),
                    package: pkg,
                    upgrade_command:
                        "Upgrade via your Nix profile or system configuration (`nix profile upgrade`)."
                            .to_string(),
                };
            }
            if let Some(raw) = appimage_env.map(str::trim).filter(|v| !v.is_empty())
                && raw.starts_with('/')
            {
                return UpdateInstallTarget::LinuxAppImage {
                    appimage: PathBuf::from(raw),
                };
            }
        }
        OsKind::Windows { .. } => {
            if let Some((pkg, upgrade_command)) = detect_scoop_install(exe) {
                return UpdateInstallTarget::ExternalPackageManager {
                    manager: "Scoop".to_string(),
                    package: pkg,
                    upgrade_command,
                };
            }
            if detect_install_packaging_with(exe, profile, None) == InstallPackaging::PackagedBundle
            {
                return UpdateInstallTarget::WindowsInstaller {
                    exe: exe.to_path_buf(),
                };
            }
        }
    }

    if let Some((package, upgrade_command)) = detect_cargo_install(exe) {
        return UpdateInstallTarget::ExternalPackageManager {
            manager: "cargo".to_string(),
            package,
            upgrade_command,
        };
    }

    if matches!(profile.os, OsKind::Linux(_)) {
        if let Some((manager, package, upgrade_command)) = linux_pkg_probe(exe) {
            return UpdateInstallTarget::ExternalPackageManager {
                manager,
                package,
                upgrade_command,
            };
        }
        if is_linux_system_bin_path(exe) {
            let package = exe
                .file_stem()
                .or_else(|| exe.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "broomie".to_string());
            return UpdateInstallTarget::ExternalPackageManager {
                manager: "system package".to_string(),
                package,
                upgrade_command:
                    "Upgrade via your Linux distribution package manager or download from GitHub Releases."
                        .to_string(),
            };
        }
    }

    UpdateInstallTarget::StandaloneBinary {
        exe: exe.to_path_buf(),
    }
}

fn live_flatpak_id() -> Option<String> {
    if let Some(raw) = std::env::var_os("FLATPAK_ID") {
        let trimmed = raw.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if Path::new("/.flatpak-info").exists() {
        return Some(BROOMIE_BUNDLE_ID.to_string());
    }
    None
}

fn flatpak_package_for_exe(norm_exe: &str, flatpak_id: Option<&str>) -> Option<String> {
    let explicit = flatpak_id
        .map(str::trim)
        .filter(|id| !id.is_empty() && is_valid_linux_pkg_name(id));
    if explicit.is_some() || norm_exe.starts_with("/app/bin/") {
        return Some(explicit.unwrap_or(BROOMIE_BUNDLE_ID).to_string());
    }
    None
}

/// Detects Windows Scoop installations (`...\scoop\apps\broomie\...`).
pub fn detect_scoop_install(exe: &Path) -> Option<(String, String)> {
    let norm_lower = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let idx = norm_lower.find("/scoop/apps/")?;
    let rest = &norm_lower[idx + "/scoop/apps/".len()..];
    let pkg = rest.split('/').next()?.trim();
    if pkg == "broomie" || pkg == "broomie-gui" {
        Some((pkg.to_string(), format!("scoop update {pkg}")))
    } else {
        None
    }
}

fn homebrew_cask_for_bundle_path(bundle: &Path) -> Option<String> {
    let norm = bundle.to_string_lossy().replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let idx = lower.find("/caskroom/")?;
    let rest = &norm[idx + "/Caskroom/".len()..];
    let cask = rest.split('/').next()?;
    is_valid_formula_name(cask).then(|| cask.to_string())
}

fn has_visible_cask_version_dir(root: &Path) -> bool {
    root.is_dir()
        && std::fs::read_dir(root).ok().is_some_and(|mut entries| {
            entries.any(|entry| {
                entry
                    .ok()
                    .is_some_and(|e| !e.file_name().to_string_lossy().starts_with('.'))
            })
        })
}

fn live_homebrew_cask_for_bundle(bundle: &Path) -> Option<String> {
    let file_name = bundle.file_name()?.to_string_lossy();
    if !file_name.eq_ignore_ascii_case("Broomie.app") {
        return None;
    }
    let norm = bundle.to_string_lossy().replace('\\', "/");
    if !norm.starts_with("/Applications/") && !norm.contains("/Applications/Broomie.app") {
        return None;
    }
    for cask_root in [
        "/opt/homebrew/Caskroom/broomie",
        "/usr/local/Caskroom/broomie",
    ] {
        if has_visible_cask_version_dir(Path::new(cask_root)) {
            return Some("broomie".to_string());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn is_macos_mount_readonly(path: &Path) -> Option<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let probe_path = if path.exists() {
        path
    } else if let Some(parent) = path.parent() {
        parent
    } else {
        path
    };
    let Ok(cstr) = CString::new(probe_path.as_os_str().as_bytes()) else {
        return None;
    };
    let mut stat = std::mem::MaybeUninit::<nix::libc::statfs>::zeroed();
    // SAFETY: `cstr` is a NUL-terminated path and `stat` is a stack-allocated `statfs` buffer.
    let rc = unsafe { nix::libc::statfs(cstr.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `statfs` returned 0, guaranteeing `stat` was initialized.
    let stat = unsafe { stat.assume_init() };
    Some((u64::from(stat.f_flags) & (nix::libc::MNT_RDONLY as u64)) != 0)
}

#[cfg(not(target_os = "macos"))]
fn is_macos_mount_readonly(_path: &Path) -> Option<bool> {
    None
}

fn is_readonly_macos_volume_with(
    bundle: &Path,
    mount_readonly: impl FnOnce(&Path) -> Option<bool>,
    dir_writable: impl FnOnce(&Path) -> bool,
) -> bool {
    match mount_readonly(bundle) {
        Some(readonly) => readonly,
        None => bundle
            .parent()
            .is_some_and(|parent| parent.exists() && !dir_writable(parent)),
    }
}

fn is_live_readonly_macos_volume(bundle: &Path) -> bool {
    is_readonly_macos_volume_with(bundle, is_macos_mount_readonly, is_dir_writable)
}

/// Detects binaries installed via Cargo (e.g. `~/.cargo/bin/broomie` or `~/.cargo/bin/broomie-gui`),
/// returning `(crate_name, upgrade_command)`.
pub fn detect_cargo_install(exe: &Path) -> Option<(String, String)> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    if !norm.to_ascii_lowercase().contains("/.cargo/bin/") {
        return None;
    }
    let stem = exe
        .file_stem()
        .or_else(|| exe.file_name())
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let crate_name = if stem == "broomie-gui" {
        "broomie-gui"
    } else {
        "broomie-cli"
    };
    let upgrade_command =
        format!("cargo install --git https://github.com/era-oss/broomie {crate_name}");
    Some((crate_name.to_string(), upgrade_command))
}

/// Returns `true` when `exe` sits inside a root-owned Linux system bin directory (`/usr/bin`,
/// `/usr/sbin`, `/bin`, `/sbin`) that must never be swapped in place via `BinarySwap`.
pub fn is_linux_system_bin_path(exe: &Path) -> bool {
    let norm = exe.to_string_lossy().replace('\\', "/");
    norm.starts_with("/usr/bin/")
        || norm.starts_with("/usr/sbin/")
        || norm.starts_with("/bin/")
        || norm.starts_with("/sbin/")
}

fn is_valid_linux_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'@'))
}

/// Parses `<path> is owned by <pkg> <ver>` from `pacman -Qo`.
pub fn parse_pacman_qo_package(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let idx = line.find(" is owned by ")?;
    let rest = &line[idx + " is owned by ".len()..];
    let pkg = rest.split_whitespace().next()?.trim();
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_string())
}

/// Parses `<pkg>[:arch]: <path>` from `dpkg -S` / `dpkg-query -S`.
pub fn parse_dpkg_s_package(stdout: &str) -> Option<String> {
    let line = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    let (lhs, _) = line.split_once(':')?;
    let first_entry = lhs.split(',').next()?.trim();
    let pkg = first_entry.split(':').next()?.trim();
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_string())
}

/// Parses `<pkg>` from `rpm -qf --queryformat '%{NAME}\n'`.
pub fn parse_rpm_qf_package(stdout: &str) -> Option<String> {
    let pkg = stdout.lines().map(str::trim).find(|l| !l.is_empty())?;
    if pkg.contains(' ') {
        return None;
    }
    is_valid_linux_pkg_name(pkg).then(|| pkg.to_string())
}

fn probe_linux_package_owner(
    orig_exe: &Path,
    canonical_exe: &Path,
) -> Option<(String, String, String)> {
    const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
    let mut probe_paths = Vec::with_capacity(2);
    let can_str = canonical_exe.to_string_lossy().into_owned();
    probe_paths.push(can_str.clone());
    let orig_str = orig_exe.to_string_lossy().into_owned();
    if orig_str != can_str {
        probe_paths.push(orig_str);
    }

    if crate::optimizer::has_in_path("pacman") {
        for p in &probe_paths {
            if let Some((true, stdout, _)) = crate::optimizer::probe_command_output(
                "pacman",
                &["-Qo", p.as_str()],
                PROBE_TIMEOUT,
            ) && let Some(pkg) = parse_pacman_qo_package(&stdout)
            {
                let is_foreign = crate::optimizer::probe_command_output(
                    "pacman",
                    &["-Qm", pkg.as_str()],
                    PROBE_TIMEOUT,
                )
                .is_some_and(|(ok, _, _)| ok);
                if is_foreign {
                    let cmd = if crate::optimizer::has_in_path("paru") {
                        format!("paru -Syu {pkg}")
                    } else if crate::optimizer::has_in_path("yay") {
                        format!("yay -Syu {pkg}")
                    } else {
                        format!("paru -Syu {pkg}")
                    };
                    return Some(("AUR (pacman)".to_string(), pkg, cmd));
                }
                return Some((
                    "pacman".to_string(),
                    pkg.clone(),
                    format!("sudo pacman -Syu {pkg}"),
                ));
            }
        }
    }

    let dpkg_bin = if crate::optimizer::has_in_path("dpkg-query") {
        Some("dpkg-query")
    } else if crate::optimizer::has_in_path("dpkg") {
        Some("dpkg")
    } else {
        None
    };
    if let Some(bin) = dpkg_bin {
        for p in &probe_paths {
            if let Some((true, stdout, _)) =
                crate::optimizer::probe_command_output(bin, &["-S", p.as_str()], PROBE_TIMEOUT)
                && let Some(pkg) = parse_dpkg_s_package(&stdout)
            {
                return Some((
                    "apt / dpkg".to_string(),
                    pkg.clone(),
                    format!("sudo apt update && sudo apt install --only-upgrade {pkg}"),
                ));
            }
        }
    }

    if crate::optimizer::has_in_path("rpm") {
        for p in &probe_paths {
            if let Some((true, stdout, _)) = crate::optimizer::probe_command_output(
                "rpm",
                &["-qf", "--queryformat", "%{NAME}\\n", p.as_str()],
                PROBE_TIMEOUT,
            ) && let Some(pkg) = parse_rpm_qf_package(&stdout)
            {
                let cmd = if crate::optimizer::has_in_path("dnf") {
                    format!("sudo dnf upgrade {pkg}")
                } else if crate::optimizer::has_in_path("zypper") {
                    format!("sudo zypper update {pkg}")
                } else {
                    format!("sudo rpm -Uvh {pkg}")
                };
                return Some(("dnf / rpm".to_string(), pkg, cmd));
            }
        }
    }

    None
}

/// Returns the outermost `*.app` ancestor directory of `exe`, if any.
pub fn enclosing_app_bundle(exe: &Path) -> Option<PathBuf> {
    let mut acc = PathBuf::new();
    for comp in exe.components() {
        acc.push(comp.as_os_str());
        if comp
            .as_os_str()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".app")
            && acc != exe
        {
            return Some(acc);
        }
    }
    None
}

fn is_valid_formula_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+'))
}

/// Parses `<prefix>/Cellar/<formula>/<version>/bin/<exe>` into `(formula, <prefix>/opt/<formula>/bin/<exe>)`.
pub fn homebrew_formula_for_exe(exe: &Path) -> Option<(String, PathBuf)> {
    let norm = exe.to_string_lossy().replace('\\', "/");
    let idx = norm.find("/Cellar/")?;
    let prefix = &norm[..idx];
    let rest = &norm[idx + "/Cellar/".len()..];
    let formula = rest.split('/').next()?;
    if !is_valid_formula_name(formula) || prefix.is_empty() {
        return None;
    }
    let exe_name = exe.file_name()?.to_string_lossy().into_owned();
    let relaunch = PathBuf::from(prefix)
        .join("opt")
        .join(formula)
        .join("bin")
        .join(exe_name);
    Some((formula.to_string(), relaunch))
}

/// Resolved download plan for a self-update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInstallPlan {
    pub method: UpdateMethod,
    pub asset_name: String,
    pub asset_url: String,
    pub sha256_url: String,
    #[serde(default)]
    pub minisig_url: Option<String>,
    pub asset_size: Option<u64>,
}

fn is_checksum_name(lower: &str) -> bool {
    lower.ends_with(".sha256")
        || lower.ends_with(".sha256sum")
        || lower.ends_with(".sig")
        || lower.ends_with(".asc")
        || lower.ends_with(".minisig")
        || lower.ends_with(".cosign.bundle")
        || lower.ends_with(".pub")
}

fn is_manifest_name(lower: &str) -> bool {
    matches!(
        lower,
        "sha256sum.txt"
            | "sha256sums.txt"
            | "sha256sums"
            | "checksums.txt"
            | "sha256.txt"
            | "sha256.sum"
    )
}

/// Selects a desktop bundle asset (`.dmg`, `.appimage`, `.msi`) for `target_triple` with the
/// given `prefix` (e.g. `broomie-gui-`).
pub fn select_bundle_asset<'a>(
    assets: &'a [ReleaseAsset],
    prefix: &str,
    target_triple: &str,
    extension: &str,
) -> Option<&'a ReleaseAsset> {
    let ext = extension.to_ascii_lowercase();
    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.starts_with(prefix)
            && a.name.contains(target_triple)
            && lower.ends_with(&ext)
            && !is_checksum_name(&lower)
    })
}

/// Finds the checksum document URL for `asset_name`: prefers any checksum document that publishes
/// a matching `.minisig` signature (`<asset>.sha256` + `.minisig`, then manifest `sha256.sum` /
/// `SHA256SUMS` + `.minisig`), falling back to unsigned `<asset>.sha256` or unsigned manifest.
pub fn select_checksum_url(assets: &[ReleaseAsset], asset_name: &str) -> Option<String> {
    let exact_sha = format!("{asset_name}.sha256");
    let exact_sum = format!("{asset_name}.sha256sum");
    let find_matching = |require_minisig: bool| -> Option<String> {
        let sig_ok = |name: &str| {
            !require_minisig || crate::update_sig::has_matching_minisig_asset(assets, name)
        };
        assets
            .iter()
            .find(|a| (a.name == exact_sha || a.name == exact_sum) && sig_ok(&a.name))
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| is_manifest_name(&a.name.to_ascii_lowercase()) && sig_ok(&a.name))
            })
            .map(|a| a.url.clone())
    };
    find_matching(true).or_else(|| find_matching(false))
}

/// Builds the [`UpdateInstallPlan`] for `target`, picking the matching platform/arch asset and
/// its SHA-256 checksum document. Fails closed when no asset or checksum is published, or when
/// any URL is not HTTPS on the GitHub allowlist.
pub fn plan_update_install(
    info: &UpdateCheckResult,
    target: &UpdateInstallTarget,
    target_triple: &str,
    package: UpdatePackage,
) -> Result<UpdateInstallPlan, BroomieError> {
    if !info.update_available {
        return Err(BroomieError::Other(format!(
            "no update available (current={}, latest={})",
            info.current_version, info.latest_version
        )));
    }

    let method = target.method();
    if let UpdateInstallTarget::ExternalPackageManager {
        manager,
        upgrade_command,
        ..
    } = target
    {
        return Err(BroomieError::Other(format!(
            "installation is managed by {manager} and cannot be replaced in place; run `{upgrade_command}` or update from GitHub Releases"
        )));
    }
    if method == UpdateMethod::Homebrew {
        return Ok(UpdateInstallPlan {
            method,
            asset_name: String::new(),
            asset_url: String::new(),
            sha256_url: String::new(),
            minisig_url: None,
            asset_size: None,
        });
    }

    let (asset_name, asset_url, sha256_url, asset_size) = match method {
        UpdateMethod::BinarySwap => {
            let name = info
                .asset_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BroomieError::Other(format!(
                        "release v{} publishes no `{}` archive for `{target_triple}`",
                        info.latest_version,
                        package.archive_prefix()
                    ))
                })?;
            let url = info
                .asset_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    BroomieError::Other(
                        "update check result missing `asset_url`; refusing unverified update"
                            .to_string(),
                    )
                })?;
            let cached_sha = info
                .sha256_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let resolved_sha = if !info.assets.is_empty() {
                let cached_has_sig = cached_sha.is_some_and(|u| {
                    crate::update_sig::select_minisig_url(&info.assets, u, name).is_some()
                });
                if cached_has_sig {
                    cached_sha.map(ToString::to_string)
                } else if let Some(candidate) = select_checksum_url(&info.assets, name)
                    && crate::update_sig::select_minisig_url(&info.assets, &candidate, name)
                        .is_some()
                {
                    Some(candidate)
                } else {
                    cached_sha.map(ToString::to_string)
                }
            } else {
                cached_sha.map(ToString::to_string)
            };
            let sha = resolved_sha.ok_or_else(|| {
                BroomieError::Other(
                    "update check result missing `sha256_url`; refusing unverified update"
                        .to_string(),
                )
            })?;
            let size = info
                .assets
                .iter()
                .find(|a| a.name == name)
                .and_then(|a| a.size);
            (name.to_string(), url.to_string(), sha, size)
        }
        UpdateMethod::MacAppBundle
        | UpdateMethod::LinuxAppImage
        | UpdateMethod::WindowsInstaller => {
            let (prefix, ext) = match method {
                // Desktop bundles (.app / AppImage) ship both `broomie-gui` and the `broomie`
                // CLI/daemon, so they always come from the GUI bundle asset.
                UpdateMethod::MacAppBundle => ("broomie-gui-", ".dmg"),
                UpdateMethod::LinuxAppImage => ("broomie-gui-", ".appimage"),
                _ => (package.archive_prefix(), ".msi"),
            };
            if info.assets.is_empty() {
                return Err(BroomieError::Other(
                    "release asset list unavailable; run a fresh update check".to_string(),
                ));
            }
            let asset = select_bundle_asset(&info.assets, prefix, target_triple, ext)
                .or_else(|| {
                    (method == UpdateMethod::WindowsInstaller && package == UpdatePackage::Cli)
                        .then(|| {
                            select_bundle_asset(&info.assets, "broomie-gui-", target_triple, ext)
                        })
                        .flatten()
                })
                .ok_or_else(|| {
                    // A release can be missing the bundle asset (v1.2.0 shipped no `.dmg`); the
                    // user still needs a path forward, so name the release page explicitly.
                    BroomieError::Other(format!(
                        "release v{} publishes no `{prefix}*{target_triple}*{ext}` asset; download the update manually from {}",
                        info.latest_version, info.release_url
                    ))
                })?;
            let sha = select_checksum_url(&info.assets, &asset.name).ok_or_else(|| {
                BroomieError::Other(format!(
                    "release v{} publishes no SHA-256 checksum for `{}`; refusing unverified update",
                    info.latest_version, asset.name
                ))
            })?;
            (asset.name.clone(), asset.url.clone(), sha, asset.size)
        }
        UpdateMethod::Homebrew | UpdateMethod::ExternalPackageManager => unreachable_homebrew()?,
    };

    validate_https_url(&asset_url, "asset")?;
    validate_https_url(&sha256_url, "sha256")?;
    if !is_safe_asset_file_name(&asset_name) {
        return Err(BroomieError::Other(format!(
            "refusing release asset with unsafe file name `{asset_name}`"
        )));
    }

    let minisig_url = crate::update_sig::select_minisig_url(&info.assets, &sha256_url, &asset_name);
    if let Some(ref sig_u) = minisig_url {
        validate_https_url(sig_u, "minisig")?;
    }

    Ok(UpdateInstallPlan {
        method,
        asset_name,
        asset_url,
        sha256_url,
        minisig_url,
        asset_size,
    })
}

fn unreachable_homebrew() -> Result<(String, String, String, Option<u64>), BroomieError> {
    Err(BroomieError::Other(
        "homebrew installs do not download release assets".to_string(),
    ))
}

/// Returns `true` if `name` is a plain file name (no separators, traversal, or control chars).
pub fn is_safe_asset_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Stage of a running self-update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateStage {
    Checking,
    Downloading,
    Verifying,
    Installing,
    Finalizing,
    Completed,
}

impl UpdateStage {
    /// i18n key for this stage (`update.stage.<name>`).
    pub fn i18n_key(self) -> &'static str {
        match self {
            Self::Checking => "update.stage.checking",
            Self::Downloading => "update.stage.downloading",
            Self::Verifying => "update.stage.verifying",
            Self::Installing => "update.stage.installing",
            Self::Finalizing => "update.stage.finalizing",
            Self::Completed => "update.stage.completed",
        }
    }
}

/// Live self-update progress streamed as [`crate::CoreEvent::UpdateProgress`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub stage: UpdateStage,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub detail: String,
}

impl UpdateProgress {
    /// Creates a progress snapshot for `stage` with a human-readable `detail`.
    pub fn stage(stage: UpdateStage, detail: impl Into<String>) -> Self {
        Self {
            stage,
            downloaded_bytes: 0,
            total_bytes: None,
            detail: detail.into(),
        }
    }

    /// Download completion in `0.0..=1.0` when the total size is known.
    pub fn download_fraction(&self) -> Option<f32> {
        let total = self.total_bytes.filter(|t| *t > 0)?;
        Some((self.downloaded_bytes as f64 / total as f64).clamp(0.0, 1.0) as f32)
    }

    /// Overall self-update completion in `0.0..=1.0` (download dominates the bar).
    pub fn overall_fraction(&self) -> f32 {
        match self.stage {
            UpdateStage::Checking => 0.02,
            UpdateStage::Downloading => 0.05 + 0.80 * self.download_fraction().unwrap_or(0.0),
            UpdateStage::Verifying => 0.87,
            UpdateStage::Installing => 0.92,
            UpdateStage::Finalizing => 0.97,
            UpdateStage::Completed => 1.0,
        }
    }
}

/// Inputs for [`run_self_update`].
#[derive(Debug, Clone, Copy)]
pub struct SelfUpdateRequest<'a> {
    pub info: &'a UpdateCheckResult,
    pub target: &'a UpdateInstallTarget,
    pub package: UpdatePackage,
    pub target_triple: &'a str,
    /// Private directory for staging downloads (e.g. `<cache_dir>/updates`).
    pub staging_root: &'a Path,
}

/// Copies `reader` into `writer` while hashing with SHA-256, enforcing `max_bytes`, honoring
/// `cancel`, and reporting cumulative bytes through `on_bytes`. Returns `(bytes, sha256_hex)`.
pub fn copy_hashing<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    max_bytes: u64,
    cancel: &CancellationToken,
    on_bytes: &mut dyn FnMut(u64),
) -> Result<(u64, String), BroomieError> {
    let mut hasher = Sha256Hasher::new();
    let mut total: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(BroomieError::Io(err)),
        };
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(BroomieError::Other(format!(
                "update download exceeds {max_bytes} byte limit"
            )));
        }
        hasher.update(&buf[..n]);
        writer.write_all(&buf[..n])?;
        on_bytes(total);
    }
    writer.flush()?;
    Ok((total, hasher.finalize_hex()))
}

/// Verifies a streamed download: size must match `expected_size` (when published) and the
/// digest must equal `expected_sha256`. Fail-closed on any mismatch.
pub fn verify_download(
    asset_name: &str,
    actual_bytes: u64,
    actual_sha256: &str,
    expected_size: Option<u64>,
    expected_sha256: &str,
) -> Result<(), BroomieError> {
    if actual_bytes == 0 {
        return Err(BroomieError::Other(format!(
            "downloaded update `{asset_name}` is empty"
        )));
    }
    if let Some(size) = expected_size
        && size != actual_bytes
    {
        return Err(BroomieError::Other(format!(
            "size mismatch for `{asset_name}`: expected {size} bytes, got {actual_bytes}"
        )));
    }
    if !sha256_hex_matches(actual_sha256, expected_sha256) {
        return Err(BroomieError::Other(format!(
            "SHA-256 verification failed for `{asset_name}`: expected {}, got {actual_sha256}",
            expected_sha256.trim().to_ascii_lowercase()
        )));
    }
    Ok(())
}

#[cfg(feature = "self-update")]
struct HashingProgressWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256Hasher,
    total_bytes: u64,
    expected_size: Option<u64>,
    last_emit: Option<Instant>,
    on_progress: &'a mut dyn FnMut(UpdateProgress),
}

#[cfg(feature = "self-update")]
impl<W: Write> Write for HashingProgressWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.write_all(buf)?;
        self.hasher.update(buf);
        self.total_bytes = self.total_bytes.saturating_add(buf.len() as u64);
        if self
            .last_emit
            .is_none_or(|t| t.elapsed() >= PROGRESS_EMIT_INTERVAL)
        {
            self.last_emit = Some(Instant::now());
            (self.on_progress)(UpdateProgress {
                stage: UpdateStage::Downloading,
                downloaded_bytes: self.total_bytes,
                total_bytes: self.expected_size,
                detail: String::new(),
            });
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(feature = "self-update")]
fn map_update_http_err(err: broomie_platform::http::HttpClientError) -> BroomieError {
    match err {
        broomie_platform::http::HttpClientError::Cancelled => BroomieError::Cancelled,
        broomie_platform::http::HttpClientError::Io(io_err) => BroomieError::Io(io_err),
        other => BroomieError::CommandFailed {
            program: "http".to_string(),
            reason: other.to_string(),
        },
    }
}

/// Builds hardened [`broomie_platform::http::HttpRequestOptions`] for self-update hops,
/// pinning HTTPS, public-only SSRF, and explicit [`crate::update::ALLOWED_UPDATE_HOSTS`] redirects.
#[cfg(feature = "http-client")]
pub fn build_update_http_options(
    url: &str,
    max_response_bytes: u64,
    user_agent: &str,
) -> Result<broomie_platform::http::HttpRequestOptions, BroomieError> {
    validate_https_url(url, "update")?;
    let mut opts = broomie_platform::http::HttpRequestOptions::get(url);
    opts.timeout = Duration::from_secs(30);
    opts.connect_timeout = Some(Duration::from_secs(15));
    opts.max_response_bytes = max_response_bytes;
    opts.max_redirects = 5;
    opts.https_only = true;
    opts.ssrf_policy = broomie_platform::http::SsrfPolicy::public_only();
    opts.allowed_redirect_hosts = Some(
        crate::update::ALLOWED_UPDATE_HOSTS
            .iter()
            .map(|h| (*h).to_string())
            .collect(),
    );
    opts.user_agent = Some(user_agent.to_string());
    Ok(opts)
}

#[cfg(feature = "self-update")]
fn fetch_expected_sha256_with_bytes(
    sha256_url: &str,
    asset_name: &str,
) -> Result<(Vec<u8>, String), BroomieError> {
    validate_https_url(sha256_url, "sha256")?;
    let opts = build_update_http_options(
        sha256_url,
        CHECKSUM_DOC_MAX_BYTES as u64,
        "broomie-self-update",
    )?;

    let cancel = CancellationToken::new();
    let resp = broomie_platform::http::execute(&opts, &cancel).map_err(map_update_http_err)?;
    if !(200..300).contains(&resp.status) {
        return Err(BroomieError::CommandFailed {
            program: "http".to_string(),
            reason: format!("checksum fetch returned HTTP {}", resp.status),
        });
    }
    let text = String::from_utf8_lossy(&resp.body);
    let sha = parse_sha256_checksum(&text, asset_name).ok_or_else(|| {
        BroomieError::Other(format!(
            "checksum document at `{sha256_url}` has no valid SHA-256 digest for `{asset_name}`; refusing unverified update"
        ))
    })?;
    Ok((resp.body, sha))
}

#[cfg(not(feature = "self-update"))]
fn fetch_expected_sha256_with_bytes(
    _sha256_url: &str,
    _asset_name: &str,
) -> Result<(Vec<u8>, String), BroomieError> {
    Err(BroomieError::Other(
        "self-update feature is disabled in read-only build".to_string(),
    ))
}

#[cfg(feature = "self-update")]
fn fetch_minisig_document(minisig_url: &str) -> Result<String, BroomieError> {
    validate_https_url(minisig_url, "minisig")?;
    let opts = build_update_http_options(minisig_url, 64 * 1024, "broomie-self-update")?;
    let cancel = CancellationToken::new();
    let resp = broomie_platform::http::execute(&opts, &cancel).map_err(map_update_http_err)?;
    if !(200..300).contains(&resp.status) {
        return Err(BroomieError::CommandFailed {
            program: "http".to_string(),
            reason: format!("Minisign signature fetch returned HTTP {}", resp.status),
        });
    }
    String::from_utf8(resp.body).map_err(|err| {
        BroomieError::Other(format!(
            "Minisign signature document is not valid UTF-8: {err}"
        ))
    })
}

#[cfg(not(feature = "self-update"))]
fn fetch_minisig_document(_minisig_url: &str) -> Result<String, BroomieError> {
    Err(BroomieError::Other(
        "self-update feature is disabled in read-only build".to_string(),
    ))
}

/// Streams `url` into `dest` via pure-Rust HTTPS (`broomie_platform::http`), reporting progress and
/// honoring `cancel`. Returns `(bytes, sha256_hex)` of what was written.
#[cfg(feature = "self-update")]
fn stream_download(
    url: &str,
    dest: &Path,
    expected_size: Option<u64>,
    cancel: &CancellationToken,
    on_progress: &mut dyn FnMut(UpdateProgress),
) -> Result<(u64, String), BroomieError> {
    validate_https_url(url, "asset")?;
    let mut opts =
        build_update_http_options(url, MAX_SELF_UPDATE_DOWNLOAD_BYTES, "broomie-self-update")?;
    opts.timeout = Duration::from_secs(DOWNLOAD_MAX_TIME_SECS);

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)?;

    let mut writer = HashingProgressWriter {
        inner: &mut file,
        hasher: Sha256Hasher::new(),
        total_bytes: 0,
        expected_size,
        last_emit: None,
        on_progress,
    };

    let summary = broomie_platform::http::stream_to_writer(&opts, &mut writer, cancel)
        .map_err(map_update_http_err)?;
    let bytes = summary.bytes_written;
    let digest = writer.hasher.finalize_hex();
    file.sync_all()?;
    on_progress(UpdateProgress {
        stage: UpdateStage::Downloading,
        downloaded_bytes: bytes,
        total_bytes: expected_size.or(Some(bytes)),
        detail: String::new(),
    });
    Ok((bytes, digest))
}

#[cfg(not(feature = "self-update"))]
fn stream_download(
    _url: &str,
    _dest: &Path,
    _expected_size: Option<u64>,
    _cancel: &CancellationToken,
    _on_progress: &mut dyn FnMut(UpdateProgress),
) -> Result<(u64, String), BroomieError> {
    Err(BroomieError::Other(
        "self-update feature is disabled in read-only build".to_string(),
    ))
}

/// Returns `true` if `bytes` start with the ELF magic (`\x7FELF`), as AppImages do.
pub fn is_elf_payload(head: &[u8]) -> bool {
    head.starts_with(b"\x7FELF")
}

/// Returns `true` if `bytes` start with the OLE compound-document magic used by `.msi` files.
pub fn is_msi_payload(head: &[u8]) -> bool {
    head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
}

fn read_file_head(path: &Path, n: usize) -> Result<Vec<u8>, BroomieError> {
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(k) => filled += k,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(BroomieError::Io(err)),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    format!("{}-{nanos:x}", std::process::id())
}

/// Downloads, verifies (fail-closed SHA-256 + size), and installs the update described by
/// `req.info` onto `req.target`, streaming [`UpdateProgress`] to `on_progress`.
///
/// Nothing outside `req.staging_root` is modified until the payload has been verified.
pub fn run_self_update(
    req: &SelfUpdateRequest<'_>,
    on_progress: &mut dyn FnMut(UpdateProgress),
    cancel: &CancellationToken,
) -> Result<UpdateApplyResult, BroomieError> {
    run_self_update_with_pre_swap(req, on_progress, cancel, || Ok(()))
}

fn extract_update_io_details(err: &BroomieError) -> (Option<std::io::ErrorKind>, Option<i32>) {
    if let BroomieError::Io(io_err) = err {
        (Some(io_err.kind()), io_err.raw_os_error())
    } else {
        (None, None)
    }
}

/// Same as [`run_self_update`], invoking `pre_swap_hook` strictly **after** download,
/// Minisign signature + SHA-256 verification, and staging/signing succeed, immediately before
/// modifying the live installed binary or `.app` bundle.
pub fn run_self_update_with_pre_swap<F>(
    req: &SelfUpdateRequest<'_>,
    on_progress: &mut dyn FnMut(UpdateProgress),
    cancel: &CancellationToken,
    pre_swap_hook: F,
) -> Result<UpdateApplyResult, BroomieError>
where
    F: FnMut() -> Result<(), BroomieError>,
{
    run_self_update_with_options(req, on_progress, cancel, None, pre_swap_hook)
}

/// Full configurable variant of [`run_self_update_with_pre_swap`], accepting an explicit
/// `minisig_pubkey_override` for local/offline signature verification E2E tests.
pub fn run_self_update_with_options<F>(
    req: &SelfUpdateRequest<'_>,
    on_progress: &mut dyn FnMut(UpdateProgress),
    cancel: &CancellationToken,
    minisig_pubkey_override: Option<&broomie_platform::crypto_sign::MinisignPublicKey>,
    mut pre_swap_hook: F,
) -> Result<UpdateApplyResult, BroomieError>
where
    F: FnMut() -> Result<(), BroomieError>,
{
    let _app_update_span = tracing::info_span!(
        "app_update",
        target = ?req.target.method(),
        version = %req.info.latest_version,
        target_triple = req.target_triple,
    )
    .entered();

    let plan = plan_update_install(req.info, req.target, req.target_triple, req.package)?;
    let mut result = UpdateApplyResult {
        previous_version: req.info.current_version.clone(),
        new_version: req.info.latest_version.clone(),
        binary_path: PathBuf::new(),
        sha256_verified: String::new(),
        backup_path: None,
        method: plan.method,
        restart_required: true,
        relaunch_path: None,
        pending_installer: None,
        macos_signing_outcome: None,
        tcc_regrant_hint: None,
    };

    if let UpdateInstallTarget::Homebrew {
        formula,
        relaunch_exe,
    } = req.target
    {
        pre_swap_hook()?;
        on_progress(UpdateProgress::stage(
            UpdateStage::Installing,
            format!("brew upgrade {formula}"),
        ));
        if let Err(err) = run_homebrew_upgrade(formula, cancel) {
            let (io_kind, os_errno) = extract_update_io_details(&err);
            tracing::warn!(
                target_triple = req.target_triple,
                method = ?plan.method,
                ?io_kind,
                os_errno,
                error_code = "UPDATE_SWAP",
                %err,
                "homebrew update failed"
            );
            return Err(err);
        }
        result.binary_path = relaunch_exe.clone();
        result.relaunch_path = Some(relaunch_exe.clone());
        on_progress(UpdateProgress::stage(
            UpdateStage::Completed,
            "Homebrew upgrade finished",
        ));
        return Ok(result);
    }

    let minisig_url = plan.minisig_url.as_deref().ok_or_else(|| {
        BroomieError::Other(format!(
            "release v{} publishes no Minisign signature (`sha256.sum.minisig` / `SHA256SUMS.minisig`) for `{}`; refusing unverified update",
            req.info.latest_version, plan.asset_name
        ))
    })?;

    on_progress(UpdateProgress::stage(
        UpdateStage::Verifying,
        format!(
            "Fetching SHA-256 checksum and Minisign signature for {}",
            plan.asset_name
        ),
    ));
    let (checksum_doc_bytes, expected_sha) =
        match fetch_expected_sha256_with_bytes(&plan.sha256_url, &plan.asset_name) {
            Ok(res) => res,
            Err(err) => {
                let (io_kind, os_errno) = extract_update_io_details(&err);
                tracing::warn!(
                    target_triple = req.target_triple,
                    method = ?plan.method,
                    ?io_kind,
                    os_errno,
                    error_code = "UPDATE_VERIFY",
                    %err,
                    "failed fetching update SHA-256 checksum"
                );
                return Err(err);
            }
        };
    let minisig_text = match fetch_minisig_document(minisig_url) {
        Ok(sig) => sig,
        Err(err) => {
            tracing::warn!(
                target_triple = req.target_triple,
                method = ?plan.method,
                error_code = "UPDATE_SIG",
                %err,
                "failed fetching update SHA256SUMS.minisig signature"
            );
            return Err(err);
        }
    };
    crate::update_sig::verify_sha256sums_minisig(
        &checksum_doc_bytes,
        &minisig_text,
        minisig_pubkey_override,
    )?;
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    std::fs::create_dir_all(req.staging_root)?;
    let staging = tempfile::Builder::new()
        .prefix("broomie-update-")
        .tempdir_in(req.staging_root)?;
    let download_path = staging.path().join(&plan.asset_name);

    on_progress(UpdateProgress {
        stage: UpdateStage::Downloading,
        downloaded_bytes: 0,
        total_bytes: plan.asset_size,
        detail: plan.asset_name.clone(),
    });
    let (bytes, digest) = match stream_download(
        &plan.asset_url,
        &download_path,
        plan.asset_size,
        cancel,
        on_progress,
    ) {
        Ok(res) => res,
        Err(err) => {
            let (io_kind, os_errno) = extract_update_io_details(&err);
            if !matches!(err, BroomieError::Cancelled) {
                tracing::warn!(
                    target_triple = req.target_triple,
                    method = ?plan.method,
                    ?io_kind,
                    os_errno,
                    error_code = "UPDATE_VERIFY",
                    %err,
                    "update download failed"
                );
            }
            return Err(err);
        }
    };

    on_progress(UpdateProgress {
        stage: UpdateStage::Verifying,
        downloaded_bytes: bytes,
        total_bytes: Some(bytes),
        detail: format!("SHA-256 {expected_sha}"),
    });
    if let Err(err) = verify_download(
        &plan.asset_name,
        bytes,
        &digest,
        plan.asset_size,
        &expected_sha,
    ) {
        let (io_kind, os_errno) = extract_update_io_details(&err);
        tracing::warn!(
            target_triple = req.target_triple,
            method = ?plan.method,
            ?io_kind,
            os_errno,
            error_code = "UPDATE_VERIFY",
            %err,
            "update payload verification failed"
        );
        if let Err(rm_err) = std::fs::remove_file(&download_path) {
            tracing::debug!(%rm_err, "failed removing rejected update payload");
        }
        return Err(err);
    }
    result.sha256_verified = expected_sha;
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    on_progress(UpdateProgress::stage(
        UpdateStage::Installing,
        plan.method.label().to_string(),
    ));
    let install_res: Result<(), BroomieError> = (|| {
        match req.target {
            UpdateInstallTarget::StandaloneBinary { exe } => {
                if bytes > MAX_ARCHIVE_IN_MEMORY_BYTES {
                    return Err(BroomieError::Other(format!(
                        "update archive `{}` exceeds {MAX_ARCHIVE_IN_MEMORY_BYTES} byte limit",
                        plan.asset_name
                    )));
                }
                let extract_dir = staging.path().join("extracted");
                std::fs::create_dir_all(&extract_dir)?;
                let staged_bin = extract_dir.join(req.package.binary_name());
                extract_binary_from_archive_file_to_path(
                    &download_path,
                    &plan.asset_name,
                    req.package.binary_name(),
                    &staged_bin,
                )?;
                let (signing_outcome, tcc_hint) =
                    prepare_standalone_binary_file_for_swap(&staged_bin, exe)?;
                pre_swap_hook()?;
                result.backup_path = atomic_swap_file_from_path(&staged_bin, exe)?;
                result.binary_path = exe.clone();
                result.relaunch_path = Some(exe.clone());
                result.macos_signing_outcome = signing_outcome;
                result.tcc_regrant_hint = tcc_hint;
            }
            UpdateInstallTarget::LinuxAppImage { appimage } => {
                let head = read_file_head(&download_path, 4)?;
                if !is_elf_payload(&head) {
                    return Err(BroomieError::Other(format!(
                        "verified asset `{}` is not an ELF AppImage",
                        plan.asset_name
                    )));
                }
                pre_swap_hook()?;
                result.backup_path = atomic_swap_file_from_path(&download_path, appimage)?;
                result.binary_path = appimage.clone();
                result.relaunch_path = Some(appimage.clone());
            }
            UpdateInstallTarget::MacAppBundle { bundle, exe_name } => {
                let auto_stabilize = !crate::macos_signing::local_signing_disabled_by_env();
                let (backup, signing_outcome, tcc_hint) = install_macos_dmg_with_options(
                    &download_path,
                    bundle,
                    exe_name,
                    req.staging_root,
                    auto_stabilize,
                    cancel,
                    &mut pre_swap_hook,
                )?;
                result.backup_path = backup;
                result.binary_path = bundle.join("Contents").join("MacOS").join(exe_name);
                result.relaunch_path = Some(bundle.clone());
                result.macos_signing_outcome = Some(signing_outcome);
                result.tcc_regrant_hint = tcc_hint;
            }
            UpdateInstallTarget::WindowsInstaller { exe } => {
                let head = read_file_head(&download_path, 8)?;
                if !is_msi_payload(&head) {
                    return Err(BroomieError::Other(format!(
                        "verified asset `{}` is not a Windows Installer package",
                        plan.asset_name
                    )));
                }
                pre_swap_hook()?;
                let persisted = req.staging_root.join(&plan.asset_name);
                if std::fs::symlink_metadata(&persisted).is_ok() {
                    std::fs::remove_file(&persisted)?;
                }
                std::fs::rename(&download_path, &persisted)
                    .or_else(|_| std::fs::copy(&download_path, &persisted).map(|_| ()))?;
                result.binary_path = exe.clone();
                result.relaunch_path = Some(exe.clone());
                result.pending_installer = Some(persisted);
            }
            UpdateInstallTarget::Homebrew { .. }
            | UpdateInstallTarget::ExternalPackageManager { .. } => {}
        }
        Ok(())
    })();
    if let Err(err) = install_res {
        let (io_kind, os_errno) = extract_update_io_details(&err);
        if !matches!(err, BroomieError::Cancelled) {
            tracing::warn!(
                target_triple = req.target_triple,
                method = ?plan.method,
                ?io_kind,
                os_errno,
                error_code = "UPDATE_SWAP",
                %err,
                "self-update installation failed"
            );
        }
        return Err(err);
    }

    tracing::info!(
        target_triple = req.target_triple,
        method = ?plan.method,
        signing_kind = ?result.macos_signing_outcome,
        new_version = %result.new_version,
        "self-update installation finished"
    );

    on_progress(UpdateProgress::stage(
        UpdateStage::Finalizing,
        "Cleaning up staged files",
    ));
    drop(staging);
    on_progress(UpdateProgress {
        stage: UpdateStage::Completed,
        downloaded_bytes: bytes,
        total_bytes: Some(bytes),
        detail: format!("v{} -> v{}", result.previous_version, result.new_version),
    });
    Ok(result)
}

#[cfg(feature = "self-update")]
pub(crate) type PreparedStandaloneBinary = (Vec<u8>, Option<UpdateSigningOutcome>, Option<String>);
type PreparedStandaloneBinaryFile = (Option<UpdateSigningOutcome>, Option<String>);

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn local_identity_lookup_hints(
    kind: &crate::macos_signing::MacosSigningKind,
    auto_stabilize: bool,
) -> Option<(Option<&str>, Option<&str>)> {
    match kind {
        crate::macos_signing::MacosSigningKind::LocalCertificate {
            authority,
            cert_sha1,
        } => Some((cert_sha1.as_deref(), Some(authority.as_str()))),
        _ if auto_stabilize => Some((None, None)),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn prepare_standalone_binary_file_for_swap_inner(
    staged_bin: &Path,
    target_exe: &Path,
) -> Result<(PreparedStandaloneBinaryFile, bool), BroomieError> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(staged_bin, std::fs::Permissions::from_mode(0o755))?;

    let current_sig = if target_exe.exists() {
        crate::macos_signing::inspect_bundle_signature(target_exe)?
    } else {
        crate::macos_signing::MacosSignatureInfo {
            kind: crate::macos_signing::MacosSigningKind::Unsigned,
            identifier: None,
            designated_requirement: None,
            preserves_tcc_across_updates: false,
        }
    };
    let incoming_sig = crate::macos_signing::inspect_bundle_signature(staged_bin)?;

    let available_local =
        if let Some((pref_sha1, pref_cn)) = local_identity_lookup_hints(&current_sig.kind, false) {
            crate::macos_signing::find_local_signing_identity_matching(pref_sha1, pref_cn)?
        } else {
            None
        };

    let plan = crate::macos_signing::plan_update_signing_action(
        &current_sig,
        &incoming_sig,
        available_local.as_ref(),
        false,
    )?;

    match plan {
        UpdateSigningPlan::KeepIncoming {
            outcome,
            tcc_regrant_hint,
        } => {
            if !matches!(
                incoming_sig.kind,
                crate::macos_signing::MacosSigningKind::Unsigned
            ) {
                crate::macos_signing::verify_standalone_signature(staged_bin)?;
            }
            Ok(((Some(outcome), tcc_regrant_hint), false))
        }
        UpdateSigningPlan::ResignWithLocalIdentity {
            identity,
            outcome,
            tcc_regrant_hint,
        } => {
            let ident = current_sig
                .identifier
                .as_deref()
                .filter(|id| crate::macos_signing::is_valid_bundle_identifier(id))
                .unwrap_or_else(|| {
                    crate::macos_signing::infer_macos_identifier_for_binary(target_exe)
                });
            crate::macos_signing::sign_standalone_binary_locally(staged_bin, ident, &identity)?;
            Ok(((Some(outcome), tcc_regrant_hint), true))
        }
        UpdateSigningPlan::ProvisionAndResign { .. } => {
            Ok(((Some(UpdateSigningOutcome::RemainedAdHoc), None), false))
        }
    }
}

#[cfg(target_os = "macos")]
fn prepare_standalone_binary_file_for_swap(
    staged_bin: &Path,
    target_exe: &Path,
) -> Result<PreparedStandaloneBinaryFile, BroomieError> {
    let (prepared, _resigned) =
        prepare_standalone_binary_file_for_swap_inner(staged_bin, target_exe)?;
    Ok(prepared)
}

#[cfg(not(target_os = "macos"))]
fn prepare_standalone_binary_file_for_swap(
    _staged_bin: &Path,
    _target_exe: &Path,
) -> Result<PreparedStandaloneBinaryFile, BroomieError> {
    Ok((None, None))
}

#[cfg(all(feature = "self-update", target_os = "macos"))]
pub(crate) fn prepare_standalone_binary_for_swap(
    binary_bytes: Vec<u8>,
    target_exe: &Path,
    binary_name: &str,
) -> Result<PreparedStandaloneBinary, BroomieError> {
    let stage_dir = tempfile::Builder::new()
        .prefix("broomie-bin-sign-")
        .tempdir()?;
    let staged_bin = stage_dir.path().join(binary_name);
    std::fs::write(&staged_bin, &binary_bytes)?;
    let ((outcome, tcc_regrant_hint), resigned) =
        prepare_standalone_binary_file_for_swap_inner(&staged_bin, target_exe)?;
    let final_bytes = if resigned {
        drop(binary_bytes);
        std::fs::read(&staged_bin)?
    } else {
        binary_bytes
    };
    Ok((final_bytes, outcome, tcc_regrant_hint))
}

#[cfg(all(feature = "self-update", not(target_os = "macos")))]
pub(crate) fn prepare_standalone_binary_for_swap(
    binary_bytes: Vec<u8>,
    _target_exe: &Path,
    _binary_name: &str,
) -> Result<PreparedStandaloneBinary, BroomieError> {
    Ok((binary_bytes, None, None))
}

fn run_homebrew_upgrade(formula: &str, cancel: &CancellationToken) -> Result<(), BroomieError> {
    if !is_valid_formula_name(formula) {
        return Err(BroomieError::Other(format!(
            "refusing invalid Homebrew formula name `{formula}`"
        )));
    }
    let brew = [
        "/opt/homebrew/bin/brew",
        "/usr/local/bin/brew",
        "/home/linuxbrew/.linuxbrew/bin/brew",
    ]
    .into_iter()
    .find(|p| Path::new(p).is_file())
    .unwrap_or("brew");
    let args = vec![
        "upgrade".to_string(),
        "--formula".to_string(),
        formula.to_string(),
    ];
    crate::safety::run_bounded_cli_command(brew, &args, HOMEBREW_UPGRADE_TIMEOUT, None, cancel)
        .map(|_| ())
}

// ---------------------------------------------------------------------------------------------
// macOS `.app` bundle helpers (pure helpers are cross-platform so they stay unit-testable).
// ---------------------------------------------------------------------------------------------

/// Returns every string value associated with `key` in a binary or XML plist.
pub fn plist_string_values_bytes(plist_bytes: &[u8], key: &str) -> Vec<String> {
    let Ok(val) = broomie_platform::parse_plist_bytes(plist_bytes) else {
        return Vec::new();
    };
    val.find_all_strings_for_key(key)
}

/// Returns every `<string>` value that directly follows `<key>{key}</key>` in an XML plist.
pub fn plist_string_values(plist_xml: &str, key: &str) -> Vec<String> {
    plist_string_values_bytes(plist_xml.as_bytes(), key)
}

/// Parses the mount point from `hdiutil attach -plist` bytes (first valid `mount-point` entry).
pub fn parse_hdiutil_mount_point_bytes(plist_bytes: &[u8]) -> Option<PathBuf> {
    plist_string_values_bytes(plist_bytes, "mount-point")
        .into_iter()
        .map(|s| s.trim().to_string())
        .find(|s| s.starts_with('/'))
        .map(PathBuf::from)
}

/// Parses the mount point from `hdiutil attach -plist` output (first `mount-point` entry).
pub fn parse_hdiutil_mount_point(plist_xml: &str) -> Option<PathBuf> {
    parse_hdiutil_mount_point_bytes(plist_xml.as_bytes())
}

/// Extracts `CFBundleIdentifier` from an XML `Info.plist`.
pub fn parse_bundle_identifier(info_plist_xml: &str) -> Option<String> {
    plist_string_values(info_plist_xml, "CFBundleIdentifier")
        .into_iter()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
}

/// Reads `CFBundleIdentifier` from `<bundle>/Contents/Info.plist` (binary `bplist00` or XML).
pub fn read_bundle_identifier(bundle: &Path) -> Option<String> {
    let plist_path = bundle.join("Contents").join("Info.plist");
    let meta = std::fs::symlink_metadata(&plist_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let parsed = broomie_platform::parse_plist_file(&plist_path).ok()?;
    parsed
        .get_str("CFBundleIdentifier")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Locates the `*.app` bundle at the top level of `dir` (a mounted DMG), preferring
/// `preferred_name` and refusing symlinked bundles.
pub fn find_app_bundle_in_dir(
    dir: &Path,
    preferred_name: Option<&str>,
) -> Result<PathBuf, BroomieError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.to_ascii_lowercase().ends_with(".app") {
            continue;
        }
        let meta = std::fs::symlink_metadata(entry.path())?;
        if meta.file_type().is_dir() {
            candidates.push(entry.path());
        }
    }
    if let Some(pref) = preferred_name
        && let Some(hit) = candidates
            .iter()
            .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy() == pref))
    {
        return Ok(hit.clone());
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => Err(BroomieError::NotFound(format!(
            "no .app bundle found in `{}`",
            dir.display()
        ))),
        _ => Err(BroomieError::Other(format!(
            "ambiguous update image: multiple .app bundles in `{}`",
            dir.display()
        ))),
    }
}

/// Validates bundle structure: real directory (not symlink), `Contents/Info.plist`, regular
/// non-empty `Contents/MacOS/<exe_name>`, and `CFBundleIdentifier == expected_id`.
pub fn validate_app_bundle(
    bundle: &Path,
    exe_name: &str,
    expected_id: &str,
) -> Result<(), BroomieError> {
    let meta = std::fs::symlink_metadata(bundle)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(BroomieError::Other(format!(
            "`{}` is not a real .app bundle directory",
            bundle.display()
        )));
    }
    let exe = bundle.join("Contents").join("MacOS").join(exe_name);
    let exe_meta = std::fs::symlink_metadata(&exe).map_err(|_| {
        BroomieError::Other(format!(
            "bundle `{}` is missing Contents/MacOS/{exe_name}",
            bundle.display()
        ))
    })?;
    if !exe_meta.file_type().is_file() || exe_meta.len() == 0 {
        return Err(BroomieError::Other(format!(
            "bundle executable `{}` is not a non-empty regular file",
            exe.display()
        )));
    }
    let id = read_bundle_identifier(bundle).ok_or_else(|| {
        BroomieError::Other(format!(
            "bundle `{}` has no readable CFBundleIdentifier",
            bundle.display()
        ))
    })?;
    if id != expected_id {
        return Err(BroomieError::Other(format!(
            "bundle identifier mismatch: expected `{expected_id}`, found `{id}`"
        )));
    }
    Ok(())
}

/// Recursively copies the *contents* of `src` into existing directory `dst`, refusing
/// symlinks that point outside `src` (portable stand-in for `ditto` in tests).
pub fn copy_dir_contents(src: &Path, dst: &Path) -> Result<(), BroomieError> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&from)?;
        if meta.file_type().is_dir() {
            std::fs::create_dir(&to)?;
            copy_dir_contents(&from, &to)?;
        } else if meta.file_type().is_file() {
            std::fs::copy(&from, &to)?;
        } else {
            return Err(BroomieError::Other(format!(
                "refusing to copy non-regular bundle entry `{}`",
                from.display()
            )));
        }
    }
    Ok(())
}

/// Atomically replaces `current_bundle` with a copy of `new_bundle_src`:
/// stage sibling `.<Name>.app.update-*` via `copy_fn`, validate it, rename current to
/// `.<Name>.app.old-*`, rename staged into place, and roll back on any failure.
/// Returns the backup path if it could not be removed after success.
pub fn swap_app_bundle_with<C, R>(
    new_bundle_src: &Path,
    current_bundle: &Path,
    exe_name: &str,
    expected_id: &str,
    mut copy_fn: C,
    mut rename_fn: R,
) -> Result<Option<PathBuf>, BroomieError>
where
    C: FnMut(&Path, &Path) -> Result<(), BroomieError>,
    R: FnMut(&Path, &Path) -> std::io::Result<()>,
{
    validate_app_bundle(new_bundle_src, exe_name, expected_id)?;
    let cur_meta = std::fs::symlink_metadata(current_bundle)?;
    if cur_meta.file_type().is_symlink() || !cur_meta.file_type().is_dir() {
        return Err(BroomieError::Other(format!(
            "refusing to replace non-directory or symlinked bundle `{}`",
            current_bundle.display()
        )));
    }
    let parent = current_bundle
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| BroomieError::Other("current bundle has no parent directory".into()))?;
    let name = current_bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| BroomieError::Other("current bundle has no file name".into()))?;
    let suffix = unique_suffix();
    let staged = parent.join(format!(".{name}.update-{suffix}"));
    let backup = parent.join(format!(".{name}.old-{suffix}"));

    let cleanup_staged = |path: &Path| {
        if std::fs::symlink_metadata(path).is_ok()
            && let Err(err) = std::fs::remove_dir_all(path)
        {
            tracing::warn!(%err, path = %path.display(), "failed removing staged update bundle");
        }
    };

    std::fs::create_dir(&staged)?;
    if let Err(err) = copy_fn(new_bundle_src, &staged) {
        cleanup_staged(&staged);
        return Err(err);
    }
    if let Err(err) = validate_app_bundle(&staged, exe_name, expected_id) {
        cleanup_staged(&staged);
        return Err(err);
    }

    if let Err(err) = rename_fn(current_bundle, &backup) {
        cleanup_staged(&staged);
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return Err(BroomieError::Io(err));
        }
        return Err(BroomieError::Other(format!(
            "failed to move current bundle aside: {err}"
        )));
    }
    if let Err(err) = rename_fn(&staged, current_bundle) {
        if let Err(rb_err) = std::fs::rename(&backup, current_bundle) {
            tracing::error!(%rb_err, path = %current_bundle.display(), "bundle rollback failed");
        }
        cleanup_staged(&staged);
        return Err(BroomieError::Other(format!(
            "failed to install new bundle into {} (rolled back): {err}",
            current_bundle.display()
        )));
    }

    match std::fs::remove_dir_all(&backup) {
        Ok(()) => Ok(None),
        Err(err) => {
            tracing::warn!(%err, path = %backup.display(), "failed removing old bundle backup");
            Ok(Some(backup))
        }
    }
}

/// Returns `true` if a file can be created in `dir` by the current user.
pub fn is_dir_writable(dir: &Path) -> bool {
    tempfile::Builder::new()
        .prefix(".broomie-write-probe-")
        .tempfile_in(dir)
        .is_ok()
}

#[cfg(target_os = "macos")]
struct DmgMount {
    mount_point: PathBuf,
}

#[cfg(target_os = "macos")]
impl Drop for DmgMount {
    fn drop(&mut self) {
        let mp = self.mount_point.to_string_lossy().into_owned();
        for extra in [None, Some("-force")] {
            let mut args: Vec<&str> = vec!["detach", mp.as_str(), "-quiet"];
            if let Some(flag) = extra {
                args.push(flag);
            }
            match run_bounded_binary_command("hdiutil", &args, Duration::from_secs(60), 64 * 1024) {
                Ok(_) => return,
                Err(err) => tracing::warn!(%err, mount = %mp, "hdiutil detach failed"),
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_permission_denied_error(err: &BroomieError) -> bool {
    if matches!(err, BroomieError::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied)
    {
        return true;
    }
    let lower = err.to_string().to_ascii_lowercase();
    lower.contains("permission denied") || lower.contains("operation not permitted")
}

/// Executes an unprivileged bundle swap and falls back to `priv_swap` whenever `try_unprivileged`
/// fails with `PermissionDenied` (`EPERM` / `EACCES`, e.g. macOS App Management TCC).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn swap_app_bundle_with_privileged_fallback<U, P>(
    parent_writable: bool,
    try_unprivileged: U,
    priv_swap: P,
) -> Result<(Option<PathBuf>, bool), BroomieError>
where
    U: FnOnce() -> Result<Option<PathBuf>, BroomieError>,
    P: FnOnce() -> Result<(), BroomieError>,
{
    if parent_writable {
        match try_unprivileged() {
            Ok(backup) => return Ok((backup, false)),
            Err(err) if is_permission_denied_error(&err) => {
                let (io_kind, os_errno) = extract_update_io_details(&err);
                tracing::warn!(
                    ?io_kind,
                    os_errno,
                    error_code = "UPDATE_SWAP",
                    %err,
                    "unprivileged app bundle swap denied; falling back to privileged swap"
                );
            }
            Err(err) => return Err(err),
        }
    }
    priv_swap()?;
    Ok((None, true))
}

#[cfg(target_os = "macos")]
pub(crate) fn swap_staged_app_bundle(
    staged_app: &Path,
    bundle: &Path,
    exe_name: &str,
    expected_id: &str,
) -> Result<(Option<PathBuf>, bool), BroomieError> {
    let parent = bundle
        .parent()
        .ok_or_else(|| BroomieError::Other("app bundle has no parent directory".into()))?;
    let writable = is_dir_writable(parent);
    let (backup, used_priv) = swap_app_bundle_with_privileged_fallback(
        writable,
        || {
            swap_app_bundle_with(
                staged_app,
                bundle,
                exe_name,
                expected_id,
                ditto_copy,
                |a, b| std::fs::rename(a, b),
            )
        },
        || swap_app_bundle_privileged(staged_app, bundle),
    )?;
    if used_priv {
        validate_app_bundle(bundle, exe_name, expected_id)?;
    }
    Ok((backup, used_priv))
}

#[cfg(target_os = "macos")]
pub(crate) fn swap_standalone_binary_with_privileged_fallback(
    staged_bin: &Path,
    target: &Path,
) -> Result<(Option<PathBuf>, bool), BroomieError> {
    let parent = target
        .parent()
        .ok_or_else(|| BroomieError::Other("target binary has no parent directory".into()))?;
    let writable = is_dir_writable(parent);
    let (backup, used_priv) = swap_app_bundle_with_privileged_fallback(
        writable,
        || atomic_swap_file_from_path(staged_bin, target),
        || swap_standalone_binary_privileged(staged_bin, target),
    )?;
    Ok((backup, used_priv))
}

#[cfg(target_os = "macos")]
fn install_macos_dmg_with_options<F>(
    dmg: &Path,
    bundle: &Path,
    exe_name: &str,
    staging_root: &Path,
    auto_stabilize: bool,
    cancel: &CancellationToken,
    mut pre_swap_hook: F,
) -> Result<(Option<PathBuf>, UpdateSigningOutcome, Option<String>), BroomieError>
where
    F: FnMut() -> Result<(), BroomieError>,
{
    let norm_bundle_lower = bundle
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm_bundle_lower.contains("/apptranslocation/") {
        return Err(BroomieError::Other(
            "cannot self-update a translocated app; drag Broomie.app into /Applications first"
                .to_string(),
        ));
    }
    if norm_bundle_lower.starts_with("/volumes/") && is_live_readonly_macos_volume(bundle) {
        return Err(BroomieError::Other(
            "cannot self-update Broomie.app while running from a read-only disk image; drag Broomie.app into /Applications first"
                .to_string(),
        ));
    }

    let mount_root = tempfile::Builder::new().prefix("broomie-dmg-").tempdir()?;
    let dmg_str = dmg.to_string_lossy().into_owned();
    let root_str = mount_root.path().to_string_lossy().into_owned();
    let plist = run_bounded_binary_command(
        "hdiutil",
        &[
            "attach",
            "-nobrowse",
            "-readonly",
            "-noautoopen",
            "-mountrandom",
            root_str.as_str(),
            "-plist",
            dmg_str.as_str(),
        ],
        Duration::from_secs(180),
        4 * 1024 * 1024,
    )?;
    let mount_point = parse_hdiutil_mount_point_bytes(&plist)
        .ok_or_else(|| BroomieError::Other("hdiutil attach returned no mount point".into()))?;
    let mount = DmgMount { mount_point };
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let preferred = bundle.file_name().map(|n| n.to_string_lossy().into_owned());
    let new_app = find_app_bundle_in_dir(&mount.mount_point, preferred.as_deref())
        .or_else(|_| find_app_bundle_in_dir(&mount.mount_point, Some("Broomie.app")))?;
    let expected_id =
        read_bundle_identifier(bundle).unwrap_or_else(|| BROOMIE_BUNDLE_ID.to_string());
    validate_app_bundle(&new_app, exe_name, &expected_id)?;

    // Stage into a user-owned temporary directory before signing/verifying so local Keychain
    // signing runs under the user UID even if `/Applications/Broomie.app` requires root swap.
    std::fs::create_dir_all(staging_root)?;
    let staged_dir = tempfile::Builder::new()
        .prefix("broomie-app-stage-")
        .tempdir_in(staging_root)?;
    let staged_app = staged_dir.path().join("Broomie.app");
    ditto_copy(&new_app, &staged_app)?;
    drop(mount);
    validate_app_bundle(&staged_app, exe_name, &expected_id)?;

    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let current_sig = crate::macos_signing::inspect_bundle_signature(bundle)?;
    let incoming_sig = crate::macos_signing::inspect_bundle_signature(&staged_app)?;
    let available_local = if let Some((pref_sha1, pref_cn)) =
        local_identity_lookup_hints(&current_sig.kind, auto_stabilize)
    {
        crate::macos_signing::find_local_signing_identity_matching(pref_sha1, pref_cn)?
    } else {
        None
    };

    let signing_plan = crate::macos_signing::plan_update_signing_action(
        &current_sig,
        &incoming_sig,
        available_local.as_ref(),
        auto_stabilize,
    )?;

    let (signing_outcome, tcc_regrant_hint) = match signing_plan {
        UpdateSigningPlan::KeepIncoming {
            outcome,
            tcc_regrant_hint,
        } => {
            crate::macos_signing::verify_bundle_signature(&staged_app)?;
            if matches!(incoming_sig.kind, MacosSigningKind::LocalCertificate { .. }) {
                crate::macos_signing::clear_macos_quarantine(&staged_app);
            }
            (outcome, tcc_regrant_hint)
        }
        UpdateSigningPlan::ResignWithLocalIdentity {
            identity,
            outcome,
            tcc_regrant_hint,
        } => {
            crate::macos_signing::sign_app_bundle_inside_out(&staged_app, &identity)?;
            (outcome, tcc_regrant_hint)
        }
        UpdateSigningPlan::ProvisionAndResign {
            outcome,
            tcc_regrant_hint,
        } => {
            let identity = crate::macos_signing::ensure_local_signing_identity()?;
            crate::macos_signing::sign_app_bundle_inside_out(&staged_app, &identity)?;
            (outcome, tcc_regrant_hint)
        }
    };

    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    pre_swap_hook()?;
    let (backup, _used_priv) = swap_staged_app_bundle(&staged_app, bundle, exe_name, &expected_id)?;
    crate::macos_signing::clear_macos_quarantine(bundle);
    crate::macos_signing::refresh_launch_services(bundle);
    crate::macos_signing::verify_bundle_signature(bundle)?;
    #[cfg(feature = "mutating-engine")]
    if let Err(err) =
        crate::engine::tools_optimize::helper_service::helper_service_support::sync_installed_macos_helper_for_bundle(
            bundle,
        )
    {
        tracing::warn!(%err, bundle = %bundle.display(), "failed synchronizing installed macOS helper after bundle update");
    }
    Ok((backup, signing_outcome, tcc_regrant_hint))
}

#[cfg(not(target_os = "macos"))]
#[allow(clippy::too_many_arguments)]
fn install_macos_dmg_with_options<F>(
    _dmg: &Path,
    _bundle: &Path,
    _exe_name: &str,
    _staging_root: &Path,
    _auto_stabilize: bool,
    _cancel: &CancellationToken,
    _pre_swap_hook: F,
) -> Result<(Option<PathBuf>, UpdateSigningOutcome, Option<String>), BroomieError>
where
    F: FnMut() -> Result<(), BroomieError>,
{
    Err(BroomieError::Other(
        "macOS .app bundle self-update requires macOS".to_string(),
    ))
}

const STALE_UPDATE_DIR_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const STALE_RELAUNCH_SCRIPT_MAX_AGE: Duration = Duration::from_secs(3600);

fn is_older_than(meta: &std::fs::Metadata, max_age: Duration, now: SystemTime) -> bool {
    let Ok(modified) = meta.modified() else {
        return false;
    };
    now.duration_since(modified).is_ok_and(|age| age >= max_age)
}

fn parse_msi_version_from_filename(name: &str) -> Option<&str> {
    let stem = name.strip_suffix(".msi")?;
    for prefix in ["broomie-gui-", "broomie-cli-"] {
        if let Some(rest) = stem.strip_prefix(prefix) {
            let trimmed = strip_v_prefix(rest);
            let candidate = trimmed.split('-').next()?;
            if candidate.split('.').count() == 3
                && candidate
                    .split('.')
                    .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
            {
                return Some(candidate);
            }
        }
    }
    None
}

/// Best-effort startup housekeeping that prunes leftover `<exe>.old` backups, stale
/// `<cache_dir>/updates/broomie-update-*` / `.msi` installers, and orphaned
/// `broomie-relaunch-*.ps1` helper scripts from previous updates. Returns the number of
/// removed entries.
pub fn cleanup_stale_update_artifacts(paths: &StandardPaths, current_exe: Option<&Path>) -> usize {
    cleanup_stale_update_artifacts_at(
        paths,
        current_exe,
        env!("CARGO_PKG_VERSION"),
        SystemTime::now(),
    )
}

pub(crate) fn cleanup_stale_update_artifacts_at(
    paths: &StandardPaths,
    current_exe: Option<&Path>,
    current_version: &str,
    now: SystemTime,
) -> usize {
    let mut removed = 0usize;

    // 1. Remove sibling `<exe>.old` once the updated Broomie executable is running cleanly.
    if let Some(exe) = current_exe
        && let Some(exe_name) = exe.file_name().and_then(|n| n.to_str())
        && exe_name.to_ascii_lowercase().starts_with("broomie")
    {
        let mut old_name = exe.as_os_str().to_os_string();
        old_name.push(".old");
        let old_path = PathBuf::from(old_name);
        if let Ok(meta) = std::fs::symlink_metadata(&old_path)
            && meta.file_type().is_file()
            && std::fs::remove_file(&old_path).is_ok()
        {
            removed += 1;
        }

        if let Some(bundle) = enclosing_app_bundle(exe)
            && let Some(parent) = bundle.parent()
            && let Some(bundle_name) = bundle.file_name().and_then(|n| n.to_str())
        {
            let old_prefix = format!(".{bundle_name}.old-");
            let stage_prefix = format!(".{bundle_name}.update-");
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if (fname.starts_with(&old_prefix) || fname.starts_with(&stage_prefix))
                        && let Ok(meta) = entry.metadata()
                        && meta.is_dir()
                        && is_older_than(&meta, STALE_RELAUNCH_SCRIPT_MAX_AGE, now)
                        && std::fs::remove_dir_all(entry.path()).is_ok()
                    {
                        removed += 1;
                    }
                }
            }
        }
    }

    // 2. Prune stale staging directories and superseded/old .msi installers in `<cache_dir>/updates`.
    let updates_dir = paths.cache_dir.join("updates");
    if let Ok(entries) = std::fs::read_dir(&updates_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir()
                && (name.starts_with("broomie-update-")
                    || name.starts_with("broomie-app-stage-")
                    || name.starts_with("broomie-stabilize-"))
                && is_older_than(&meta, STALE_UPDATE_DIR_MAX_AGE, now)
                && std::fs::remove_dir_all(&path).is_ok()
            {
                removed += 1;
            } else if meta.file_type().is_file() && name.to_ascii_lowercase().ends_with(".msi") {
                let version_superseded = parse_msi_version_from_filename(&name)
                    .is_some_and(|ver| !is_newer_version(current_version, ver));
                if (version_superseded || is_older_than(&meta, STALE_UPDATE_DIR_MAX_AGE, now))
                    && std::fs::remove_file(&path).is_ok()
                {
                    removed += 1;
                }
            }
        }
    }

    // 3. Prune orphaned Windows relaunch PowerShell scripts in temp_dir.
    if let Ok(entries) = std::fs::read_dir(&paths.temp_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("broomie-relaunch-")
                && name.ends_with(".ps1")
                && let Ok(meta) = std::fs::symlink_metadata(entry.path())
                && meta.file_type().is_file()
                && is_older_than(&meta, STALE_RELAUNCH_SCRIPT_MAX_AGE, now)
                && std::fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
    }

    removed
}

#[cfg(target_os = "macos")]
fn ditto_copy(src: &Path, dst: &Path) -> Result<(), BroomieError> {
    let src_s = src.to_string_lossy().into_owned();
    let dst_s = dst.to_string_lossy().into_owned();
    run_bounded_binary_command(
        "/usr/bin/ditto",
        &["--", src_s.as_str(), dst_s.as_str()],
        Duration::from_secs(300),
        64 * 1024,
    )
    .map(|_| ())
}

/// Swaps the bundle with a native macOS administrator prompt. All paths are passed through
/// `osascript` argv and shell-quoted with AppleScript `quoted form of` (no interpolation).
#[cfg(target_os = "macos")]
fn swap_app_bundle_privileged(new_app: &Path, bundle: &Path) -> Result<(), BroomieError> {
    let parent = bundle
        .parent()
        .ok_or_else(|| BroomieError::Other("app bundle has no parent directory".into()))?;
    let name = bundle
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| BroomieError::Other("app bundle has no file name".into()))?;
    let suffix = unique_suffix();
    let staged = parent.join(format!(".{name}.update-{suffix}"));
    let backup = parent.join(format!(".{name}.old-{suffix}"));
    let script = [
        "on run argv",
        "set srcApp to quoted form of (item 1 of argv)",
        "set dstApp to quoted form of (item 2 of argv)",
        "set stageApp to quoted form of (item 3 of argv)",
        "set backupApp to quoted form of (item 4 of argv)",
        "do shell script \"/usr/bin/ditto \" & srcApp & \" \" & stageApp & \" || { /bin/rm -rf \" & stageApp & \"; exit 1; }; /bin/mv \" & dstApp & \" \" & backupApp & \" || { /bin/rm -rf \" & stageApp & \"; exit 1; }; if /bin/mv \" & stageApp & \" \" & dstApp & \"; then /bin/rm -rf \" & backupApp & \"; else /bin/mv \" & backupApp & \" \" & dstApp & \"; /bin/rm -rf \" & stageApp & \"; exit 1; fi\" with prompt \"Broomie needs administrator access to install the update.\" with administrator privileges",
        "end run",
    ];
    let mut args: Vec<String> = Vec::new();
    for line in script {
        args.push("-e".to_string());
        args.push(line.to_string());
    }
    args.push("--".to_string());
    for p in [new_app, bundle, staged.as_path(), backup.as_path()] {
        args.push(p.to_string_lossy().into_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_bounded_binary_command(
        "/usr/bin/osascript",
        &arg_refs,
        Duration::from_secs(600),
        64 * 1024,
    )
    .map(|_| ())
    .map_err(|err| {
        BroomieError::ElevationAuthFailed(format!(
            "administrator authorization for updating {} failed: {err}",
            bundle.display()
        ))
    })
}

#[cfg(target_os = "macos")]
fn swap_standalone_binary_privileged(staged_bin: &Path, target: &Path) -> Result<(), BroomieError> {
    let parent = target
        .parent()
        .ok_or_else(|| BroomieError::Other("target binary has no parent directory".into()))?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| BroomieError::Other("target binary has no file name".into()))?;
    let suffix = unique_suffix();
    let stage_target = parent.join(format!(".{name}.update-{suffix}"));
    let backup = parent.join(format!(".{name}.old-{suffix}"));
    let script = [
        "on run argv",
        "set srcBin to quoted form of (item 1 of argv)",
        "set dstBin to quoted form of (item 2 of argv)",
        "set stageBin to quoted form of (item 3 of argv)",
        "set backupBin to quoted form of (item 4 of argv)",
        "do shell script \"/usr/bin/install -m 0755 \" & srcBin & \" \" & stageBin & \" || { /bin/rm -f \" & stageBin & \"; exit 1; }; /bin/mv \" & dstBin & \" \" & backupBin & \" || { /bin/rm -f \" & stageBin & \"; exit 1; }; if /bin/mv \" & stageBin & \" \" & dstBin & \"; then /bin/rm -f \" & backupBin & \"; else /bin/mv \" & backupBin & \" \" & dstBin & \"; /bin/rm -f \" & stageBin & \"; exit 1; fi\" with prompt \"Broomie needs administrator access to update the binary.\" with administrator privileges",
        "end run",
    ];
    let mut args: Vec<String> = Vec::new();
    for line in script {
        args.push("-e".to_string());
        args.push(line.to_string());
    }
    args.push("--".to_string());
    for p in [staged_bin, target, stage_target.as_path(), backup.as_path()] {
        args.push(p.to_string_lossy().into_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_bounded_binary_command(
        "/usr/bin/osascript",
        &arg_refs,
        Duration::from_secs(600),
        64 * 1024,
    )
    .map(|_| ())
    .map_err(|err| {
        BroomieError::ElevationAuthFailed(format!(
            "administrator authorization for updating {} failed: {err}",
            target.display()
        ))
    })
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust Relaunch Handoff
// ---------------------------------------------------------------------------------------------

/// Builds the program + argv that relaunches Broomie after `result` (pure, testable).
/// Returns `None` when there is nothing to relaunch.
pub fn relaunch_command_argv(result: &UpdateApplyResult, is_macos: bool) -> Option<Vec<String>> {
    let target = result.relaunch_path.as_ref()?;
    let target_s = target.to_string_lossy().into_owned();
    if is_macos
        && target_s
            .trim_end_matches('/')
            .to_ascii_lowercase()
            .ends_with(".app")
    {
        Some(vec![
            "/usr/bin/open".to_string(),
            "-n".to_string(),
            target_s,
        ])
    } else {
        Some(vec![target_s])
    }
}

/// Spawns the detached pure-Rust trampoline (`<staged> --apply-staged-update --manifest ...`)
/// that waits for the current process to exit, performs any OS-specific swap/MSI step, and
/// launches the updated binary with a 3-second crash-rollback watchdog.
pub fn spawn_relaunch_after_exit(result: &UpdateApplyResult) -> Result<(), BroomieError> {
    crate::update_handoff::spawn_pure_rust_relaunch_handoff(result)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use broomie_platform::{LinuxDistro, PrivilegeLevel};

    use super::*;
    use crate::update::sha256_hex;

    fn profile_for(os: OsKind, arch: &str) -> PlatformProfile {
        PlatformProfile {
            os,
            arch: arch.to_string(),
            hostname: "test-host".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        }
    }

    fn mac() -> PlatformProfile {
        profile_for(
            OsKind::MacOs {
                version: "15.2".to_string(),
            },
            "aarch64",
        )
    }

    fn linux() -> PlatformProfile {
        profile_for(OsKind::Linux(LinuxDistro::Arch), "x86_64")
    }

    fn windows() -> PlatformProfile {
        profile_for(
            OsKind::Windows {
                build: "26100".to_string(),
            },
            "x86_64",
        )
    }

    fn asset(name: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            url: format!("https://github.com/era-oss/broomie/releases/download/v0.7.0/{name}"),
            size: Some(1234),
        }
    }

    fn v070_release() -> UpdateCheckResult {
        let names = [
            "broomie-cli-installer.sh",
            "broomie-gui-installer.sh",
            "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
            "broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-gui-x86_64-unknown-linux-gnu.tar.xz",
            "broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-gui-v0.7.0-x86_64-unknown-linux-gnu.AppImage",
            "broomie-gui-v0.7.0-x86_64-unknown-linux-gnu.AppImage.sha256",
            "broomie-gui-v0.7.0-aarch64-unknown-linux-gnu.AppImage",
            "broomie-gui-v0.7.0-aarch64-unknown-linux-gnu.AppImage.sha256",
            "broomie-gui-aarch64-apple-darwin.tar.xz",
            "broomie-gui-aarch64-apple-darwin.tar.xz.sha256",
            "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg",
            "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg.sha256",
            "broomie-gui-v0.7.0-x86_64-apple-darwin.dmg",
            "broomie-gui-v0.7.0-x86_64-apple-darwin.dmg.sha256",
            "broomie-gui-x86_64-pc-windows-msvc.msi",
            "broomie-gui-x86_64-pc-windows-msvc.msi.sha256",
            "broomie-cli-x86_64-pc-windows-msvc.msi",
            "broomie-cli-x86_64-pc-windows-msvc.msi.sha256",
            "broomie-gui-x86_64-pc-windows-msvc.zip",
            "broomie-gui-x86_64-pc-windows-msvc.zip.sha256",
            "sha256.sum",
        ];
        let assets: Vec<ReleaseAsset> = names.iter().map(|n| asset(n)).collect();
        let gui_linux = asset("broomie-gui-x86_64-unknown-linux-gnu.tar.xz");
        UpdateCheckResult {
            current_version: "0.6.0".to_string(),
            latest_version: "0.7.0".to_string(),
            update_available: true,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.7.0".to_string(),
            asset_name: Some(gui_linux.name.clone()),
            asset_url: Some(gui_linux.url.clone()),
            sha256_url: Some(format!("{}.sha256", gui_linux.url)),
            assets,
            ..UpdateCheckResult::default()
        }
    }

    #[test]
    fn detect_install_target_covers_every_platform_and_homebrew() {
        assert_eq!(
            detect_update_install_target_with(
                Path::new("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
                &mac(),
                None
            ),
            UpdateInstallTarget::MacAppBundle {
                bundle: PathBuf::from("/Applications/Broomie.app"),
                exe_name: "broomie-gui".to_string(),
            }
        );
        assert_eq!(
            detect_update_install_target_with(Path::new("/usr/local/bin/broomie"), &mac(), None),
            UpdateInstallTarget::StandaloneBinary {
                exe: PathBuf::from("/usr/local/bin/broomie")
            }
        );
        assert_eq!(
            detect_update_install_target_with(
                Path::new("/opt/homebrew/Cellar/broomie/0.6.0/bin/broomie"),
                &mac(),
                None
            ),
            UpdateInstallTarget::Homebrew {
                formula: "broomie".to_string(),
                relaunch_exe: PathBuf::from("/opt/homebrew/opt/broomie/bin/broomie"),
            }
        );
        assert_eq!(
            detect_update_install_target_with(
                Path::new("/tmp/.mount_BroomiXYZ/usr/bin/broomie-gui"),
                &linux(),
                Some("/home/u/Apps/broomie-gui.AppImage")
            ),
            UpdateInstallTarget::LinuxAppImage {
                appimage: PathBuf::from("/home/u/Apps/broomie-gui.AppImage")
            }
        );
        // Relative APPIMAGE values are ignored (fail-safe to standalone).
        assert!(matches!(
            detect_update_install_target_with(
                Path::new("/home/u/.local/bin/broomie-gui"),
                &linux(),
                Some("relative.AppImage")
            ),
            UpdateInstallTarget::StandaloneBinary { .. }
        ));
        assert_eq!(
            detect_update_install_target_with(
                Path::new("/home/u/.cargo/bin/broomie-gui"),
                &linux(),
                None
            ),
            UpdateInstallTarget::ExternalPackageManager {
                manager: "cargo".to_string(),
                package: "broomie-gui".to_string(),
                upgrade_command:
                    "cargo install --git https://github.com/era-oss/broomie broomie-gui".to_string(),
            }
        );
        // `/usr/bin/*` on Linux never falls back to BinarySwap even without an external probe hit.
        assert_eq!(
            detect_update_install_target_with(Path::new("/usr/bin/broomie-gui"), &linux(), None)
                .method(),
            UpdateMethod::ExternalPackageManager
        );
        assert_eq!(
            detect_update_install_target_with_probe(
                Path::new("/usr/bin/broomie"),
                &linux(),
                None,
                |_| Some((
                    "AUR (pacman)".to_string(),
                    "broomie-bin".to_string(),
                    "paru -Syu broomie-bin".to_string(),
                ))
            ),
            UpdateInstallTarget::ExternalPackageManager {
                manager: "AUR (pacman)".to_string(),
                package: "broomie-bin".to_string(),
                upgrade_command: "paru -Syu broomie-bin".to_string(),
            }
        );
        assert_eq!(
            detect_update_install_target_with(
                Path::new(r"C:\Program Files\broomie-gui\bin\broomie-gui.exe"),
                &windows(),
                None
            )
            .method(),
            UpdateMethod::WindowsInstaller
        );
        assert_eq!(
            detect_update_install_target_with(
                Path::new(r"C:\Users\alice\AppData\Local\Programs\broomie\broomie-gui.exe"),
                &windows(),
                None
            )
            .method(),
            UpdateMethod::BinarySwap
        );
        assert_eq!(
            detect_update_install_target_with(
                Path::new(r"C:\Users\alice\.cargo\bin\broomie-gui.exe"),
                &windows(),
                None
            )
            .method(),
            UpdateMethod::ExternalPackageManager
        );
        assert_eq!(
            parse_pacman_qo_package("/usr/bin/broomie is owned by broomie-bin 0.9.0-1\n"),
            Some("broomie-bin".to_string())
        );
        assert_eq!(
            parse_dpkg_s_package("broomie-cli:amd64: /usr/bin/broomie\n"),
            Some("broomie-cli".to_string())
        );
        assert_eq!(
            parse_rpm_qf_package("broomie-gui\n"),
            Some("broomie-gui".to_string())
        );
        assert!(
            plan_update_install(
                &v070_release(),
                &UpdateInstallTarget::ExternalPackageManager {
                    manager: "pacman".to_string(),
                    package: "broomie".to_string(),
                    upgrade_command: "sudo pacman -Syu broomie".to_string(),
                },
                "x86_64-unknown-linux-gnu",
                UpdatePackage::Gui,
            )
            .is_err()
        );
        assert_eq!(
            homebrew_formula_for_exe(Path::new("/home/linuxbrew/.linuxbrew/Cellar/-evil/1/bin/x")),
            None
        );
    }

    #[test]
    fn plan_selects_matching_asset_for_every_platform_arch_and_install_kind() {
        let info = v070_release();
        let bundle = |p: &str| UpdateInstallTarget::MacAppBundle {
            bundle: PathBuf::from(p),
            exe_name: "broomie-gui".to_string(),
        };

        let mac_arm = plan_update_install(
            &info,
            &bundle("/Applications/Broomie.app"),
            "aarch64-apple-darwin",
            UpdatePackage::Gui,
        )
        .expect("mac arm64 plan");
        assert_eq!(mac_arm.method, UpdateMethod::MacAppBundle);
        assert_eq!(
            mac_arm.asset_name,
            "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg"
        );
        assert!(
            mac_arm
                .sha256_url
                .ends_with("aarch64-apple-darwin.dmg.sha256")
        );
        assert_eq!(mac_arm.asset_size, Some(1234));

        let mac_x64 = plan_update_install(
            &info,
            &bundle("/Applications/Broomie.app"),
            "x86_64-apple-darwin",
            UpdatePackage::Gui,
        )
        .expect("mac x86_64 plan");
        assert_eq!(
            mac_x64.asset_name,
            "broomie-gui-v0.7.0-x86_64-apple-darwin.dmg"
        );

        // Bundled CLI inside Broomie.app updates the whole bundle from the GUI DMG.
        let mac_cli = plan_update_install(
            &info,
            &bundle("/Applications/Broomie.app"),
            "aarch64-apple-darwin",
            UpdatePackage::Cli,
        )
        .expect("bundled cli plan");
        assert_eq!(mac_cli.asset_name, mac_arm.asset_name);

        let appimage = plan_update_install(
            &info,
            &UpdateInstallTarget::LinuxAppImage {
                appimage: PathBuf::from("/home/u/broomie.AppImage"),
            },
            "aarch64-unknown-linux-gnu",
            UpdatePackage::Gui,
        )
        .expect("appimage plan");
        assert_eq!(
            appimage.asset_name,
            "broomie-gui-v0.7.0-aarch64-unknown-linux-gnu.AppImage"
        );
        assert!(appimage.sha256_url.ends_with(".AppImage.sha256"));

        let standalone = plan_update_install(
            &info,
            &UpdateInstallTarget::StandaloneBinary {
                exe: PathBuf::from("/home/u/.cargo/bin/broomie-gui"),
            },
            "x86_64-unknown-linux-gnu",
            UpdatePackage::Gui,
        )
        .expect("tar.xz plan");
        assert_eq!(standalone.method, UpdateMethod::BinarySwap);
        assert_eq!(
            standalone.asset_name,
            "broomie-gui-x86_64-unknown-linux-gnu.tar.xz"
        );

        let win_gui = plan_update_install(
            &info,
            &UpdateInstallTarget::WindowsInstaller {
                exe: PathBuf::from(r"C:\Program Files\broomie-gui\bin\broomie-gui.exe"),
            },
            "x86_64-pc-windows-msvc",
            UpdatePackage::Gui,
        )
        .expect("msi plan");
        assert_eq!(win_gui.asset_name, "broomie-gui-x86_64-pc-windows-msvc.msi");
        let win_cli = plan_update_install(
            &info,
            &UpdateInstallTarget::WindowsInstaller {
                exe: PathBuf::from(r"C:\Program Files\broomie-cli\bin\broomie.exe"),
            },
            "x86_64-pc-windows-msvc",
            UpdatePackage::Cli,
        )
        .expect("cli msi plan");
        assert_eq!(win_cli.asset_name, "broomie-cli-x86_64-pc-windows-msvc.msi");

        let brew = plan_update_install(
            &info,
            &UpdateInstallTarget::Homebrew {
                formula: "broomie".to_string(),
                relaunch_exe: PathBuf::from("/opt/homebrew/opt/broomie/bin/broomie"),
            },
            "aarch64-apple-darwin",
            UpdatePackage::Cli,
        )
        .expect("brew plan");
        assert_eq!(brew.method, UpdateMethod::Homebrew);
        assert!(brew.asset_url.is_empty());
    }

    #[test]
    fn plan_fails_closed_without_checksum_https_or_update() {
        let mut info = v070_release();
        // Missing .dmg.sha256 and no manifest -> refuse.
        info.assets.retain(|a| {
            !a.name.ends_with("aarch64-apple-darwin.dmg.sha256") && a.name != "sha256.sum"
        });
        let target = UpdateInstallTarget::MacAppBundle {
            bundle: PathBuf::from("/Applications/Broomie.app"),
            exe_name: "broomie-gui".to_string(),
        };
        let err = plan_update_install(&info, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
            .expect_err("missing checksum must fail closed");
        assert!(err.to_string().contains("SHA-256"));

        // Non-HTTPS / non-GitHub asset URL -> refuse.
        let mut http = v070_release();
        for a in &mut http.assets {
            if a.name.ends_with("aarch64-apple-darwin.dmg") {
                a.url = "http://github.com/era-oss/broomie/x.dmg".to_string();
            }
        }
        assert!(
            plan_update_install(&http, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
                .is_err()
        );
        let mut evil = v070_release();
        for a in &mut evil.assets {
            if a.name.ends_with("aarch64-apple-darwin.dmg") {
                a.url = "https://evil.example/x.dmg".to_string();
            }
        }
        assert!(
            plan_update_install(&evil, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
                .is_err()
        );

        let mut none = v070_release();
        none.update_available = false;
        assert!(
            plan_update_install(&none, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
                .is_err()
        );

        // Standalone without sha256_url -> refuse.
        let mut no_sha = v070_release();
        no_sha.sha256_url = None;
        assert!(
            plan_update_install(
                &no_sha,
                &UpdateInstallTarget::StandaloneBinary {
                    exe: PathBuf::from("/usr/bin/broomie-gui")
                },
                "x86_64-unknown-linux-gnu",
                UpdatePackage::Gui
            )
            .is_err()
        );

        // Legacy cached result without asset list cannot plan a bundle install.
        let mut legacy = v070_release();
        legacy.assets.clear();
        assert!(
            plan_update_install(&legacy, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
                .is_err()
        );

        assert!(!is_safe_asset_file_name("../evil.dmg"));
        assert!(!is_safe_asset_file_name("a/b.dmg"));
        assert!(is_safe_asset_file_name(
            "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg"
        ));
    }

    /// v1.2.0 shipped `broomie-gui-*aarch64-apple-darwin.tar.xz` but no `.dmg`, so in-app update
    /// failed with an unexplained asset error. The plan must keep refusing to `BinarySwap` a macOS
    /// bundle and must point the user at the release page.
    #[test]
    fn mac_bundle_plan_fails_closed_and_actionable_when_release_ships_no_dmg() {
        let mut info = v070_release();
        info.assets.retain(|a| !a.name.contains("apple-darwin.dmg"));
        assert!(
            info.assets
                .iter()
                .any(|a| a.name == "broomie-gui-aarch64-apple-darwin.tar.xz")
        );
        let target = UpdateInstallTarget::MacAppBundle {
            bundle: PathBuf::from("/Applications/Broomie.app"),
            exe_name: "broomie-gui".to_string(),
        };

        let err = plan_update_install(&info, &target, "aarch64-apple-darwin", UpdatePackage::Gui)
            .expect_err("bundle install must not fall back to the .tar.xz archive");
        let msg = err.to_string();
        assert!(msg.contains("broomie-gui-"), "unexpected message: {msg}");
        assert!(msg.contains(".dmg"), "unexpected message: {msg}");
        assert!(
            msg.contains(&info.release_url),
            "error must link the release page: {msg}"
        );
    }

    #[test]
    fn streaming_sha256_verification_accepts_valid_and_rejects_tampered_payloads() {
        let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let expected = sha256_hex(&payload);
        let cancel = CancellationToken::new();
        let mut seen = Vec::new();
        let mut out = Vec::new();
        let (n, digest) = copy_hashing(
            std::io::Cursor::new(payload.clone()),
            &mut out,
            u64::MAX,
            &cancel,
            &mut |b| seen.push(b),
        )
        .expect("copy");
        assert_eq!(n, payload.len() as u64);
        assert_eq!(digest, expected);
        assert_eq!(out, payload);
        assert_eq!(seen.last().copied(), Some(n));
        verify_download("a.dmg", n, &digest, Some(n), &expected).expect("valid passes");
        verify_download("a.dmg", n, &digest, None, &expected.to_ascii_uppercase())
            .expect("case-insensitive digest passes");

        let mut tampered = payload.clone();
        tampered[1000] ^= 0xFF;
        let mut sink = Vec::new();
        let (tn, tdigest) = copy_hashing(
            std::io::Cursor::new(tampered),
            &mut sink,
            u64::MAX,
            &cancel,
            &mut |_| {},
        )
        .expect("copy tampered");
        assert!(verify_download("a.dmg", tn, &tdigest, Some(tn), &expected).is_err());
        assert!(verify_download("a.dmg", n, &digest, Some(n + 1), &expected).is_err());
        assert!(verify_download("a.dmg", n, &digest, None, "").is_err());
        assert!(verify_download("a.dmg", n, &digest, None, "zz").is_err());
        assert!(verify_download("a.dmg", 0, &digest, None, &expected).is_err());

        // Size limit and cancellation are enforced while streaming.
        assert!(
            copy_hashing(
                std::io::Cursor::new(payload.clone()),
                &mut Vec::new(),
                1000,
                &cancel,
                &mut |_| {}
            )
            .is_err()
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            copy_hashing(
                std::io::Cursor::new(payload),
                &mut Vec::new(),
                u64::MAX,
                &cancelled,
                &mut |_| {}
            ),
            Err(BroomieError::Cancelled)
        ));
    }

    #[test]
    fn incremental_hasher_matches_one_shot_for_split_boundaries() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 256) as u8).collect();
        let expected = sha256_hex(&data);
        for split in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 999, 1000] {
            let mut h = Sha256Hasher::new();
            h.update(&data[..split]);
            h.update(&data[split..]);
            assert_eq!(h.finalize_hex(), expected, "split at {split}");
        }
    }

    #[test]
    fn hdiutil_plist_parser_extracts_mount_point_and_bundle_id() {
        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>system-entities</key><array>
<dict><key>content-hint</key><string>GUID_partition_scheme</string><key>dev-entry</key><string>/dev/disk4</string></dict>
<dict><key>content-hint</key><string>Apple_HFS</string><key>dev-entry</key><string>/dev/disk4s1</string>
<key>mount-point</key>
    <string>/private/tmp/broomie-dmg-1/dmg.AbC &amp; Co</string>
<key>volume-kind</key><string>hfs</string></dict>
</array></dict></plist>"#;
        assert_eq!(
            parse_hdiutil_mount_point(plist),
            Some(PathBuf::from("/private/tmp/broomie-dmg-1/dmg.AbC & Co"))
        );
        assert_eq!(parse_hdiutil_mount_point("<plist></plist>"), None);
        assert_eq!(
            parse_hdiutil_mount_point("<key>mount-point</key><string>relative</string>"),
            None
        );

        let info = "<dict><key>CFBundleExecutable</key><string>broomie-gui</string>\n<key>CFBundleIdentifier</key>\n  <string>dev.broomie.app</string></dict>";
        assert_eq!(
            parse_bundle_identifier(info).as_deref(),
            Some(BROOMIE_BUNDLE_ID)
        );
        assert_eq!(parse_bundle_identifier("<dict></dict>"), None);
    }

    fn make_bundle(root: &Path, name: &str, id: &str, payload: &[u8]) -> PathBuf {
        let bundle = root.join(name);
        std::fs::create_dir_all(bundle.join("Contents/MacOS")).expect("mkdir bundle");
        std::fs::write(
            bundle.join("Contents/Info.plist"),
            format!(
                "<plist><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>"
            ),
        )
        .expect("plist");
        std::fs::write(bundle.join("Contents/MacOS/broomie-gui"), payload).expect("exe");
        std::fs::write(bundle.join("Contents/MacOS/broomie"), payload).expect("cli");
        bundle
    }

    #[test]
    fn app_bundle_swap_replaces_atomically_and_rolls_back_on_failure() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let apps = tmp.path().join("Applications");
        let dmg = tmp.path().join("dmg");
        std::fs::create_dir_all(&apps).expect("apps");
        std::fs::create_dir_all(&dmg).expect("dmg");
        let current = make_bundle(&apps, "Broomie.app", BROOMIE_BUNDLE_ID, b"OLD_V060");
        let new_app = make_bundle(&dmg, "Broomie.app", BROOMIE_BUNDLE_ID, b"NEW_V070");

        assert_eq!(
            find_app_bundle_in_dir(&dmg, Some("Broomie.app")).expect("find"),
            new_app
        );

        // Rollback: second rename (staged -> current) fails -> old bundle intact, no leftovers.
        let mut calls = 0;
        let err = swap_app_bundle_with(
            &new_app,
            &current,
            "broomie-gui",
            BROOMIE_BUNDLE_ID,
            copy_dir_contents,
            |a, b| {
                calls += 1;
                if calls == 2 {
                    Err(std::io::Error::other("simulated rename failure"))
                } else {
                    std::fs::rename(a, b)
                }
            },
        )
        .expect_err("simulated failure");
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(
            std::fs::read(current.join("Contents/MacOS/broomie-gui")).expect("read"),
            b"OLD_V060"
        );
        let leftovers: Vec<_> = std::fs::read_dir(&apps)
            .expect("ls")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["Broomie.app".to_string()]);

        // Wrong bundle identifier in the image -> refused before touching current bundle.
        let evil_dir = tmp.path().join("evil");
        std::fs::create_dir_all(&evil_dir).expect("evil");
        let evil = make_bundle(&evil_dir, "Broomie.app", "com.evil.app", b"EVIL");
        assert!(
            swap_app_bundle_with(
                &evil,
                &current,
                "broomie-gui",
                BROOMIE_BUNDLE_ID,
                copy_dir_contents,
                |a, b| std::fs::rename(a, b),
            )
            .is_err()
        );

        // Success: bundle replaced (GUI + bundled CLI), backup removed.
        let backup = swap_app_bundle_with(
            &new_app,
            &current,
            "broomie-gui",
            BROOMIE_BUNDLE_ID,
            copy_dir_contents,
            |a, b| std::fs::rename(a, b),
        )
        .expect("swap ok");
        assert!(backup.is_none());
        assert_eq!(
            std::fs::read(current.join("Contents/MacOS/broomie-gui")).expect("read"),
            b"NEW_V070"
        );
        assert_eq!(
            std::fs::read(current.join("Contents/MacOS/broomie")).expect("read cli"),
            b"NEW_V070"
        );
        assert_eq!(std::fs::read_dir(&apps).expect("ls").count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn app_bundle_validation_rejects_symlinks_and_missing_executable() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let real = make_bundle(tmp.path(), "Real.app", BROOMIE_BUNDLE_ID, b"X");
        let link = tmp.path().join("Link.app");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(validate_app_bundle(&link, "broomie-gui", BROOMIE_BUNDLE_ID).is_err());
        assert!(validate_app_bundle(&real, "missing-exe", BROOMIE_BUNDLE_ID).is_err());
        assert!(validate_app_bundle(&real, "broomie-gui", BROOMIE_BUNDLE_ID).is_ok());

        // Symlinked .app entries in a mounted image are never selected.
        let img = tmp.path().join("img");
        std::fs::create_dir_all(&img).expect("img");
        std::os::unix::fs::symlink(&real, img.join("Broomie.app")).expect("symlink app");
        assert!(find_app_bundle_in_dir(&img, Some("Broomie.app")).is_err());

        // Symlinks inside a bundle are refused by the portable copier.
        let src = make_bundle(tmp.path(), "Src.app", BROOMIE_BUNDLE_ID, b"Y");
        std::os::unix::fs::symlink("/etc/passwd", src.join("Contents/evil")).expect("evil link");
        let dst = tmp.path().join("dst");
        std::fs::create_dir_all(&dst).expect("dst");
        assert!(copy_dir_contents(&src, &dst).is_err());
    }

    #[test]
    fn payload_magic_checks_and_relaunch_argv() {
        assert!(is_elf_payload(b"\x7FELF\x02\x01"));
        assert!(!is_elf_payload(b"MZ\x90\x00"));
        assert!(is_msi_payload(&[
            0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0
        ]));
        assert!(!is_msi_payload(b"PK\x03\x04"));

        let mut res = UpdateApplyResult {
            previous_version: "0.6.0".into(),
            new_version: "0.7.0".into(),
            binary_path: PathBuf::from("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
            sha256_verified: "0".repeat(64),
            backup_path: None,
            method: UpdateMethod::MacAppBundle,
            restart_required: true,
            relaunch_path: Some(PathBuf::from("/Applications/Broomie.app")),
            pending_installer: None,
            macos_signing_outcome: None,
            tcc_regrant_hint: None,
        };
        assert_eq!(
            relaunch_command_argv(&res, true),
            Some(vec![
                "/usr/bin/open".to_string(),
                "-n".to_string(),
                "/Applications/Broomie.app".to_string()
            ])
        );
        res.relaunch_path = Some(PathBuf::from("/home/u/broomie.AppImage"));
        assert_eq!(
            relaunch_command_argv(&res, false),
            Some(vec!["/home/u/broomie.AppImage".to_string()])
        );
        res.relaunch_path = None;
        assert_eq!(relaunch_command_argv(&res, true), None);
    }

    #[test]
    fn progress_fraction_is_monotonic_across_stages() {
        let mut p = UpdateProgress::stage(UpdateStage::Checking, "");
        let mut last = p.overall_fraction();
        p.stage = UpdateStage::Downloading;
        p.total_bytes = Some(100);
        for dl in [0u64, 10, 50, 100] {
            p.downloaded_bytes = dl;
            let f = p.overall_fraction();
            assert!(f >= last);
            last = f;
        }
        for stage in [
            UpdateStage::Verifying,
            UpdateStage::Installing,
            UpdateStage::Finalizing,
            UpdateStage::Completed,
        ] {
            let f = UpdateProgress::stage(stage, "").overall_fraction();
            assert!(f >= last, "{stage:?}");
            last = f;
        }
        assert!((last - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn linux_appimage_swap_from_verified_file_rolls_forward() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let target = tmp.path().join("broomie.AppImage");
        std::fs::write(&target, b"\x7FELF-OLD").expect("old");
        let staged = tmp.path().join("new.AppImage");
        std::fs::write(&staged, b"\x7FELF-NEW-0.7.0").expect("new");
        let backup = atomic_swap_file_from_path(&staged, &target)
            .expect("swap")
            .expect("backup");
        assert_eq!(std::fs::read(&target).expect("read"), b"\x7FELF-NEW-0.7.0");
        assert_eq!(std::fs::read(&backup).expect("read bak"), b"\x7FELF-OLD");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
        let empty = tmp.path().join("empty");
        std::fs::write(&empty, b"").expect("empty");
        assert!(atomic_swap_file_from_path(&empty, &target).is_err());
    }

    #[test]
    fn detect_install_target_covers_flatpak_snap_nix_cask_scoop_and_macos_dmg_mounts() {
        // 1. Flatpak (both env/marker and /app/bin/ path)
        let flatpak_env = detect_update_install_target_with_full_probe(
            Path::new("/app/bin/broomie-gui"),
            &linux(),
            None,
            Some("dev.broomie.app"),
            false,
            |_| None,
            |_| false,
            |_| None,
        );
        assert_eq!(
            flatpak_env,
            UpdateInstallTarget::ExternalPackageManager {
                manager: "Flatpak".to_string(),
                package: "dev.broomie.app".to_string(),
                upgrade_command: "flatpak update dev.broomie.app".to_string(),
            }
        );

        let flatpak_path_only =
            detect_update_install_target_with(Path::new("/app/bin/broomie-gui"), &linux(), None);
        assert_eq!(
            flatpak_path_only.method(),
            UpdateMethod::ExternalPackageManager
        );

        // 2. Snap & Nix
        let snap = detect_update_install_target_with(
            Path::new("/snap/broomie/current/bin/broomie-gui"),
            &linux(),
            None,
        );
        assert_eq!(
            snap,
            UpdateInstallTarget::ExternalPackageManager {
                manager: "Snap".to_string(),
                package: "broomie".to_string(),
                upgrade_command: "snap refresh broomie".to_string(),
            }
        );

        let nix = detect_update_install_target_with(
            Path::new("/nix/store/012345-broomie-1.0.0/bin/broomie"),
            &linux(),
            None,
        );
        assert!(matches!(
            nix,
            UpdateInstallTarget::ExternalPackageManager { ref manager, .. } if manager == "Nix"
        ));

        // 3. Windows Scoop
        let scoop = detect_update_install_target_with(
            Path::new(r"C:\Users\alice\scoop\apps\broomie\current\broomie.exe"),
            &windows(),
            None,
        );
        assert_eq!(
            scoop,
            UpdateInstallTarget::ExternalPackageManager {
                manager: "Scoop".to_string(),
                package: "broomie".to_string(),
                upgrade_command: "scoop update broomie".to_string(),
            }
        );

        // 4. Homebrew Cask (via Caskroom path and via /Applications + Caskroom probe)
        let cask_direct = detect_update_install_target_with(
            Path::new(
                "/opt/homebrew/Caskroom/broomie/1.0.0/Broomie.app/Contents/MacOS/broomie-gui",
            ),
            &mac(),
            None,
        );
        assert_eq!(
            cask_direct,
            UpdateInstallTarget::ExternalPackageManager {
                manager: "Homebrew Cask".to_string(),
                package: "broomie".to_string(),
                upgrade_command: "brew upgrade --cask broomie".to_string(),
            }
        );

        let cask_apps = detect_update_install_target_with_full_probe(
            Path::new("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
            &mac(),
            None,
            None,
            false,
            |_| Some("broomie".to_string()),
            |_| false,
            |_| None,
        );
        assert_eq!(cask_apps, cask_direct);

        // 5. macOS App Translocation
        let translocated = detect_update_install_target_with(
            Path::new(
                "/private/var/folders/xx/yy/T/AppTranslocation/ABCDEF/d/Broomie.app/Contents/MacOS/broomie-gui",
            ),
            &mac(),
            None,
        );
        assert!(matches!(
            translocated,
            UpdateInstallTarget::ExternalPackageManager { ref manager, .. }
                if manager == "macOS App Translocation"
        ));

        // 6. macOS read-only mounted DMG vs writable external SSD under /Volumes/
        let ro_dmg = detect_update_install_target_with_full_probe(
            Path::new("/Volumes/Broomie/Broomie.app/Contents/MacOS/broomie-gui"),
            &mac(),
            None,
            None,
            false,
            |_| None,
            |_| true,
            |_| None,
        );
        assert!(matches!(
            ro_dmg,
            UpdateInstallTarget::ExternalPackageManager { ref manager, .. }
                if manager == "mounted disk image"
        ));

        let writable_ssd = detect_update_install_target_with_full_probe(
            Path::new("/Volumes/FastSSD/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
            &mac(),
            None,
            None,
            false,
            |_| None,
            |_| false,
            |_| None,
        );
        assert_eq!(
            writable_ssd,
            UpdateInstallTarget::MacAppBundle {
                bundle: PathBuf::from("/Volumes/FastSSD/Applications/Broomie.app"),
                exe_name: "broomie-gui".to_string(),
            }
        );
    }

    #[test]
    fn swap_app_bundle_propagates_eperm_and_triggers_privileged_fallback() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let apps = tmp.path().join("Applications");
        let dmg = tmp.path().join("dmg");
        std::fs::create_dir_all(&apps).expect("apps");
        std::fs::create_dir_all(&dmg).expect("dmg");
        let current = make_bundle(&apps, "Broomie.app", BROOMIE_BUNDLE_ID, b"OLD");
        let new_app = make_bundle(&dmg, "Broomie.app", BROOMIE_BUNDLE_ID, b"NEW");

        let eperm_res = swap_app_bundle_with(
            &new_app,
            &current,
            "broomie-gui",
            BROOMIE_BUNDLE_ID,
            copy_dir_contents,
            |_a, _b| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        );
        let err = eperm_res.expect_err("EPERM must propagate");
        assert!(is_permission_denied_error(&err));

        // Privileged fallback triggers automatically on EPERM even when parent_writable == true.
        let mut priv_called = false;
        let (_backup, used_priv) = swap_app_bundle_with_privileged_fallback(
            true,
            || Err(err),
            || {
                priv_called = true;
                Ok(())
            },
        )
        .expect("privileged fallback succeeds");
        assert!(priv_called);
        assert!(used_priv);
    }

    #[test]
    fn cleanup_stale_update_artifacts_prunes_old_backups_staging_msi_and_ps1() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let paths = StandardPaths::for_home(tmp.path().join("home"));
        let bin_dir = tmp.path().join("bin");
        let updates_dir = paths.cache_dir.join("updates");
        std::fs::create_dir_all(&bin_dir).expect("bin_dir");
        std::fs::create_dir_all(&updates_dir).expect("updates_dir");
        std::fs::create_dir_all(&paths.temp_dir).expect("temp_dir");

        let current_exe = bin_dir.join("broomie");
        let stale_old = bin_dir.join("broomie.old");
        std::fs::write(&current_exe, b"NEW").expect("exe");
        std::fs::write(&stale_old, b"OLD").expect("old");

        // Superseded MSI matching current version -> pruned immediately even if fresh.
        let old_msi = updates_dir.join("broomie-gui-v1.0.0-x86_64-pc-windows-msvc.msi");
        std::fs::write(&old_msi, b"MSI").expect("old msi");
        // Newer pending MSI (fresh) -> kept!
        let newer_msi = updates_dir.join("broomie-gui-v9.9.9-x86_64-pc-windows-msvc.msi");
        std::fs::write(&newer_msi, b"MSI").expect("newer msi");

        // Staging dir & ps1 in the future `now` (>24h old relative to now).
        let stale_stage = updates_dir.join("broomie-update-1234");
        std::fs::create_dir_all(&stale_stage).expect("stage");
        std::fs::write(stale_stage.join("payload.bin"), b"x").expect("payload");
        let stale_ps1 = paths.temp_dir.join("broomie-relaunch-1234.ps1");
        std::fs::write(&stale_ps1, b"echo ok").expect("ps1");

        // First call with current `now`: removes `.old` and superseded `1.0.0` MSI, keeps fresh `newer_msi`, fresh stage, fresh ps1.
        let pruned_now = cleanup_stale_update_artifacts_at(
            &paths,
            Some(&current_exe),
            "1.0.0",
            SystemTime::now(),
        );
        assert_eq!(pruned_now, 2);
        assert!(!stale_old.exists());
        assert!(!old_msi.exists());
        assert!(newer_msi.exists());
        assert!(stale_stage.exists());
        assert!(stale_ps1.exists());

        // Advance `now` by 25 hours -> removes aged stage dir, aged ps1, and aged `newer_msi`.
        let future = SystemTime::now() + Duration::from_secs(25 * 3600);
        let pruned_future =
            cleanup_stale_update_artifacts_at(&paths, Some(&current_exe), "1.0.0", future);
        assert_eq!(pruned_future, 3);
        assert!(!stale_stage.exists());
        assert!(!stale_ps1.exists());
        assert!(!newer_msi.exists());
    }

    #[test]
    fn readonly_macos_volume_respects_known_writable_mount_and_cask_skips_hidden_metadata() {
        let tmp = tempfile::TempDir::new().expect("tmp");
        let vol_parent = tmp.path().join("FastSSD/Applications");
        std::fs::create_dir_all(&vol_parent).expect("mkdir vol_parent");
        let bundle = vol_parent.join("Broomie.app");

        // When mount status is explicitly writable (`Some(false)`), return `false` without falling
        // back to `!is_dir_writable(parent)` so privileged swap remains available on external drives.
        assert!(!is_readonly_macos_volume_with(
            &bundle,
            |_| Some(false),
            |_| false,
        ));
        assert!(is_readonly_macos_volume_with(
            &bundle,
            |_| Some(true),
            |_| true,
        ));
        // Only fall back to directory writability when mount status is unknown (`None`).
        assert!(is_readonly_macos_volume_with(&bundle, |_| None, |_| false,));
        assert!(!is_readonly_macos_volume_with(&bundle, |_| None, |_| true,));

        // Caskroom check must ignore hidden `.metadata` / `.DS_Store` entries and only match visible
        // installed cask version directories.
        let cask_root = tmp.path().join("Caskroom/broomie");
        std::fs::create_dir_all(cask_root.join(".metadata")).expect("mkdir .metadata");
        std::fs::write(cask_root.join(".DS_Store"), b"junk").expect("write .DS_Store");
        assert!(!has_visible_cask_version_dir(&cask_root));

        std::fs::create_dir_all(cask_root.join("1.0.0")).expect("mkdir 1.0.0");
        assert!(has_visible_cask_version_dir(&cask_root));

        // Verify local identity lookup hints extract cert_sha1 + custom authority for LocalCertificate.
        let custom_local = crate::macos_signing::MacosSigningKind::LocalCertificate {
            authority: "Custom Local Cert".to_string(),
            cert_sha1: Some("a1b2c3d4e5f60708090a0b0c0d0e0f1011121314".to_string()),
        };
        assert_eq!(
            local_identity_lookup_hints(&custom_local, false),
            Some((
                Some("a1b2c3d4e5f60708090a0b0c0d0e0f1011121314"),
                Some("Custom Local Cert"),
            ))
        );
        let adhoc = crate::macos_signing::MacosSigningKind::AdHoc { cdhash: None };
        assert_eq!(local_identity_lookup_hints(&adhoc, false), None);
        assert_eq!(
            local_identity_lookup_hints(&adhoc, true),
            Some((None, None))
        );
    }

    #[test]
    fn plan_selects_signed_sha256_sum_and_minisig_across_all_release_targets() {
        let mut info = v070_release();
        info.latest_version = "1.2.3".to_string();
        info.assets = [
            "broomie-cli-aarch64-apple-darwin.tar.xz",
            "broomie-cli-aarch64-apple-darwin.tar.xz.sha256",
            "broomie-cli-x86_64-apple-darwin.tar.xz",
            "broomie-cli-x86_64-apple-darwin.tar.xz.sha256",
            "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
            "broomie-cli-x86_64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-cli-aarch64-unknown-linux-gnu.tar.xz",
            "broomie-cli-aarch64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-cli-x86_64-pc-windows-msvc.zip",
            "broomie-cli-x86_64-pc-windows-msvc.zip.sha256",
            "broomie-cli-aarch64-pc-windows-msvc.zip",
            "broomie-cli-aarch64-pc-windows-msvc.zip.sha256",
            "broomie-gui-aarch64-apple-darwin.tar.xz",
            "broomie-gui-aarch64-apple-darwin.tar.xz.sha256",
            "broomie-gui-x86_64-apple-darwin.tar.xz",
            "broomie-gui-x86_64-apple-darwin.tar.xz.sha256",
            "broomie-gui-v1.2.3-aarch64-apple-darwin.dmg",
            "broomie-gui-v1.2.3-aarch64-apple-darwin.dmg.sha256",
            "broomie-gui-v1.2.3-x86_64-apple-darwin.dmg",
            "broomie-gui-v1.2.3-x86_64-apple-darwin.dmg.sha256",
            "broomie-gui-v1.2.3-x86_64-unknown-linux-gnu.AppImage",
            "broomie-gui-v1.2.3-x86_64-unknown-linux-gnu.AppImage.sha256",
            "broomie-gui-v1.2.3-aarch64-unknown-linux-gnu.AppImage",
            "broomie-gui-v1.2.3-aarch64-unknown-linux-gnu.AppImage.sha256",
            "broomie-gui-x86_64-unknown-linux-gnu.tar.xz",
            "broomie-gui-x86_64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-gui-aarch64-unknown-linux-gnu.tar.xz",
            "broomie-gui-aarch64-unknown-linux-gnu.tar.xz.sha256",
            "broomie-gui-x86_64-pc-windows-msvc.zip",
            "broomie-gui-x86_64-pc-windows-msvc.zip.sha256",
            "broomie-gui-aarch64-pc-windows-msvc.zip",
            "broomie-gui-aarch64-pc-windows-msvc.zip.sha256",
            "broomie-gui-x86_64-pc-windows-msvc.msi",
            "broomie-gui-x86_64-pc-windows-msvc.msi.sha256",
            "broomie-gui-aarch64-pc-windows-msvc.msi",
            "broomie-gui-aarch64-pc-windows-msvc.msi.sha256",
            "sha256.sum",
            "sha256.sum.minisig",
            "broomie-release-signing-key.minisign.pub",
        ]
        .iter()
        .map(|n| asset(n))
        .collect();

        let bundle = UpdateInstallTarget::MacAppBundle {
            bundle: PathBuf::from("/Applications/Broomie.app"),
            exe_name: "broomie-gui".to_string(),
        };
        let appimage = UpdateInstallTarget::LinuxAppImage {
            appimage: PathBuf::from("/home/u/Broomie.AppImage"),
        };
        let msi = UpdateInstallTarget::WindowsInstaller {
            exe: PathBuf::from(r"C:\Program Files\broomie-gui\bin\broomie-gui.exe"),
        };
        let standalone = UpdateInstallTarget::StandaloneBinary {
            exe: PathBuf::from("/usr/local/bin/broomie"),
        };

        let cases: Vec<(&UpdateInstallTarget, &str, UpdatePackage, &str)> = vec![
            (
                &bundle,
                "aarch64-apple-darwin",
                UpdatePackage::Gui,
                "broomie-gui-v1.2.3-aarch64-apple-darwin.dmg",
            ),
            (
                &bundle,
                "x86_64-apple-darwin",
                UpdatePackage::Gui,
                "broomie-gui-v1.2.3-x86_64-apple-darwin.dmg",
            ),
            (
                &appimage,
                "x86_64-unknown-linux-gnu",
                UpdatePackage::Gui,
                "broomie-gui-v1.2.3-x86_64-unknown-linux-gnu.AppImage",
            ),
            (
                &appimage,
                "aarch64-unknown-linux-gnu",
                UpdatePackage::Gui,
                "broomie-gui-v1.2.3-aarch64-unknown-linux-gnu.AppImage",
            ),
            (
                &msi,
                "x86_64-pc-windows-msvc",
                UpdatePackage::Gui,
                "broomie-gui-x86_64-pc-windows-msvc.msi",
            ),
            (
                &msi,
                "aarch64-pc-windows-msvc",
                UpdatePackage::Gui,
                "broomie-gui-aarch64-pc-windows-msvc.msi",
            ),
            (
                &msi,
                "aarch64-pc-windows-msvc",
                UpdatePackage::Cli,
                "broomie-gui-aarch64-pc-windows-msvc.msi",
            ),
            (
                &standalone,
                "x86_64-unknown-linux-gnu",
                UpdatePackage::Cli,
                "broomie-cli-x86_64-unknown-linux-gnu.tar.xz",
            ),
            (
                &standalone,
                "aarch64-pc-windows-msvc",
                UpdatePackage::Cli,
                "broomie-cli-aarch64-pc-windows-msvc.zip",
            ),
        ];

        for (target, triple, pkg, expected_asset) in cases {
            let mut per_case = info.clone();
            if matches!(target, UpdateInstallTarget::StandaloneBinary { .. }) {
                let archive_name = if triple.contains("windows") {
                    format!("broomie-cli-{triple}.zip")
                } else {
                    format!("broomie-cli-{triple}.tar.xz")
                };
                per_case.asset_name = Some(archive_name.clone());
                per_case.asset_url = Some(asset(&archive_name).url);
                // Even if a stale cache stored an unsigned `.sha256`, plan upgrades to `sha256.sum`.
                per_case.sha256_url = Some(asset(&format!("{archive_name}.sha256")).url);
            }
            let plan = plan_update_install(&per_case, target, triple, pkg).expect("plan");
            assert_eq!(plan.asset_name, expected_asset);
            assert!(
                plan.sha256_url.ends_with("/sha256.sum"),
                "expected sha256.sum for {expected_asset}, got {}",
                plan.sha256_url
            );
            assert!(
                plan.minisig_url
                    .as_deref()
                    .is_some_and(|u| u.ends_with("/sha256.sum.minisig")),
                "expected sha256.sum.minisig for {expected_asset}, got {:?}",
                plan.minisig_url
            );
        }

        // Without `sha256.sum.minisig` (like v1.2.2), MacAppBundle has `minisig_url = None` and
        // `run_self_update_with_options` refuses fail-closed before touching the app bundle.
        let mut unsigned = info;
        unsigned.assets.retain(|a| !a.name.ends_with(".minisig"));
        let unsigned_plan = plan_update_install(
            &unsigned,
            &bundle,
            "aarch64-apple-darwin",
            UpdatePackage::Gui,
        )
        .expect("unsigned plan");
        assert!(unsigned_plan.minisig_url.is_none());

        let tmp = tempfile::TempDir::new().expect("tmp");
        let err = run_self_update_with_options(
            &SelfUpdateRequest {
                info: &unsigned,
                target: &bundle,
                package: UpdatePackage::Gui,
                target_triple: "aarch64-apple-darwin",
                staging_root: &tmp.path().join("staging"),
            },
            &mut |_| {},
            &CancellationToken::new(),
            None,
            || panic!("pre_swap_hook must never run without minisig"),
        )
        .expect_err("unsigned DMG update must fail closed");
        assert!(err.to_string().contains("SHA256SUMS.minisig"), "{err}");
    }
}
