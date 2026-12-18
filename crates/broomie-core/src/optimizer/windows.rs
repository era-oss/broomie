use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use broomie_cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind, discover_vm_disk_images};
use broomie_cleaners::{WinSxSComponentStoreInfo, probe_winsxs_component_store};
use broomie_platform::{OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use tokio_util::sync::CancellationToken;

use crate::error::{BroomieError, SafetyError};
use crate::events::WslVhdxCompactReport;

use super::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, PROBE_TIMEOUT,
    TEN_GIB, dir_size_bounded, elevation_if_user, format_gib, format_mib, has_in_path,
    probe_command_output,
};

const WINDOWS_EXPLORER_CACHE_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;
const WINDOWS_WINSXS_MIN_RECLAIM_BYTES: u64 = 512 * 1024 * 1024;
const WINDOWS_HIBERFIL_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const WINDOWS_VSS_LARGE_ALLOCATED_BYTES: u64 = 10 * 1024 * 1024 * 1024;
const WINDOWS_DELIVERY_OPT_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
const WINDOWS_CRASH_DUMPS_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;
const WINDOWS_WER_QUEUE_THRESHOLD_BYTES: u64 = 100 * 1024 * 1024;
const WINDOWS_SHADER_CACHE_THRESHOLD_BYTES: u64 = 512 * 1024 * 1024;
const WINDOWS_UPDATE_DOWNLOAD_THRESHOLD_BYTES: u64 = 512 * 1024 * 1024;
const WINDOWS_TEMP_STORAGE_SENSE_THRESHOLD_BYTES: u64 = 1024 * 1024 * 1024;
const WINDOWS_DEFENDER_CACHE_THRESHOLD_BYTES: u64 = 256 * 1024 * 1024;

fn windows_system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn windows_program_data() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// Parses `fsutil behavior query DisableDeleteNotify` output on Windows.
/// Returns `Some(true)` if TRIM is disabled (`DisableDeleteNotify != 0`), `Some(false)` if enabled (`0`),
/// or `None` if unrecognized.
pub fn parse_windows_trim_disabled(output: &str) -> Option<bool> {
    let mut saw_any = false;
    let mut disabled = false;

    for line in output.lines() {
        if !line.to_ascii_lowercase().contains("disabledeletenotify") {
            continue;
        }
        let Some((_lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let Some(token) = rhs.split_whitespace().next() else {
            continue;
        };
        if let Ok(val) = token.parse::<u32>() {
            saw_any = true;
            if val != 0 {
                disabled = true;
            }
        }
    }

    if saw_any { Some(disabled) } else { None }
}

/// Sums the sizes of `iconcache_*.db` and `thumbcache_*.db` files in a Windows Explorer cache
/// directory, returning `(total_bytes, file_count)`.
pub fn measure_windows_explorer_caches(explorer_dir: &Path) -> (u64, usize) {
    let Ok(entries) = std::fs::read_dir(explorer_dir) else {
        return (0, 0);
    };
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        let is_explorer_cache = (lower.starts_with("iconcache_")
            || lower.starts_with("thumbcache_"))
            && lower.ends_with(".db");
        if !is_explorer_cache {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.is_file()
        {
            total_bytes = total_bytes.saturating_add(meta.len());
            file_count += 1;
        }
    }
    (total_bytes, file_count)
}

pub(super) struct WindowsTrimDisabledRule;

impl OptimizationRule for WindowsTrimDisabledRule {
    fn id(&self) -> &'static str {
        "opt.windows.trim_disabled"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("fsutil") {
            return Vec::new();
        }
        let Some((ok, stdout, _)) = probe_command_output(
            "fsutil",
            &["behavior", "query", "DisableDeleteNotify"],
            PROBE_TIMEOUT,
        ) else {
            return Vec::new();
        };
        if !ok || parse_windows_trim_disabled(&stdout) != Some(true) {
            return Vec::new();
        }

        let evidence: Vec<String> = stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .take(4)
            .map(ToString::to_string)
            .collect();

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Enable Windows Storage TRIM (DisableDeleteNotify = 0)".to_string(),
            category: OptimizationCategory::Storage,
            severity: OptimizationSeverity::Warning,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: "Windows `DisableDeleteNotify` is non-zero, meaning TRIM/UNMAP notifications are disabled.".to_string(),
                evidence,
                why_it_matters: "With TRIM disabled, Windows does not notify SSDs or thin-provisioned VM storage when files are deleted, degrading write speeds and wasting pool space.".to_string(),
                expected_outcome: "Sets `DisableDeleteNotify` to `0` so NTFS/ReFS issue TRIM commands on deletion.".to_string(),
                rollback_note: Some("Revert anytime from an elevated prompt with: fsutil behavior set DisableDeleteNotify 1".to_string()),
            },
            action: OptimizationAction::Command {
                program: "fsutil".to_string(),
                args: vec![
                    "behavior".to_string(),
                    "set".to_string(),
                    "DisableDeleteNotify".to_string(),
                    "0".to_string(),
                ],
                requires_elevation: elevation_if_user(
                    ctx.profile,
                    "fsutil",
                    &["behavior", "set", "DisableDeleteNotify", "0"],
                    "Enable Windows TRIM (DisableDeleteNotify = 0)",
                ),
            },
            reversible: true,
        }]
    }
}

pub(super) struct WindowsExplorerIconCacheRule;

impl OptimizationRule for WindowsExplorerIconCacheRule {
    fn id(&self) -> &'static str {
        "opt.windows.explorer_icon_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let explorer_dir = ctx
            .paths
            .expand_template("%LOCALAPPDATA%/Microsoft/Windows/Explorer")
            .unwrap_or_else(|| {
                ctx.paths
                    .home
                    .join("AppData/Local/Microsoft/Windows/Explorer")
            });
        let (total_bytes, file_count) = measure_windows_explorer_caches(&explorer_dir);
        if total_bytes <= WINDOWS_EXPLORER_CACHE_THRESHOLD_BYTES {
            return Vec::new();
        }

        vec![OptimizationRecommendation {
            id: self.id().to_string(),
            title: "Reset Oversized Windows Explorer Icon & Thumbnail Caches".to_string(),
            category: OptimizationCategory::System,
            severity: OptimizationSeverity::Info,
            risk: OptimizationRisk::Safe,
            summary: OptimizationSummary {
                root_cause: format!(
                    "Windows Explorer iconcache_*.db / thumbcache_*.db files exceed 200 MiB ({}).",
                    format_mib(total_bytes)
                ),
                evidence: vec![
                    format!("Directory: {}", explorer_dir.display()),
                    format!(
                        "Matched {file_count} iconcache/thumbcache DB file(s) totaling {}",
                        format_mib(total_bytes)
                    ),
                ],
                why_it_matters: "Oversized or corrupted Explorer icon/thumbnail caches waste disk space and can cause blank icons or slow File Explorer folder rendering.".to_string(),
                expected_outcome: "Clears stale `iconcache_*.db` and `thumbcache_*.db` files safely so Windows Explorer rebuilds fresh caches on demand.".to_string(),
                rollback_note: Some("Safe cache reset; Explorer regenerates icon and thumbnail databases automatically as folders are viewed.".to_string()),
            },
            action: OptimizationAction::Advisory {
                manual_steps: vec![
                    "Run Windows Disk Cleanup (`cleanmgr`) and check \"Thumbnails\", or restart `explorer.exe` after clearing caches.".to_string(),
                    "In a command prompt: `taskkill /f /im explorer.exe && del /a /q \"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\iconcache_*.db\" \"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db\" && start explorer.exe`.".to_string(),
                ],
                docs_hint: Some("Advisory-only so File Explorer is never forcefully terminated mid-session without user action.".to_string()),
            },
            reversible: true,
        }]
    }
}

/// Parses `~/.wslconfig` content and returns `true` when `sparseVhd=true` is enabled inside
/// the `[wsl2]` section (case-insensitive).
pub fn parse_wslconfig_sparse_vhd(content: &str) -> bool {
    let mut in_wsl2 = false;
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            in_wsl2 = section.eq_ignore_ascii_case("wsl2");
            continue;
        }
        if in_wsl2 && let Some((key, val)) = trimmed.split_once('=') {
            let val_clean = val.split(['#', ';']).next().unwrap_or("").trim();
            if key.trim().eq_ignore_ascii_case("sparseVhd")
                && val_clean.eq_ignore_ascii_case("true")
            {
                return true;
            }
        }
    }
    false
}

/// Builds the `opt.vm.wsl_vhdx_compact` advisory recommendation when one or more `.vhdx` files
/// meet or exceed the 10 GiB threshold.
pub fn build_wsl_vhdx_recommendation(
    vhdx_files: &[(PathBuf, u64)],
    sparse_enabled: bool,
) -> Option<OptimizationRecommendation> {
    let mut oversized: Vec<&(PathBuf, u64)> = vhdx_files
        .iter()
        .filter(|(_, size)| *size >= TEN_GIB)
        .collect();
    if oversized.is_empty() {
        return None;
    }

    oversized.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut evidence: Vec<String> = oversized
        .iter()
        .map(|(path, size)| format!("{} ({})", path.display(), format_gib(*size)))
        .collect();
    evidence.push(format!(
        ".wslconfig sparseVhd: {}",
        if sparse_enabled {
            "true (sparse VHD enabled)"
        } else {
            "false / unset (consider enabling sparseVhd=true in ~/.wslconfig)"
        }
    ));

    let mut manual_steps = vec![
        "1. Save all work inside WSL2 and Docker Desktop, then shut down WSL2: `wsl --shutdown`"
            .to_string(),
    ];
    for (path, _) in oversized.iter().take(5) {
        manual_steps.push(format!(
            "PowerShell (Admin, Hyper-V): `Optimize-VHD -Path \"{}\" -Mode Full`",
            path.display()
        ));
        manual_steps.push(format!(
            "Or diskpart (Admin): `select vdisk file=\"{}\"` -> `attach vdisk readonly` -> `compact vdisk` -> `detach vdisk`",
            path.display()
        ));
    }
    if !sparse_enabled {
        manual_steps.push(
            "Enable sparse VHD auto-reclaim (WSL 2.0+): `wsl --manage <distro> --set-sparse true` (or add `sparseVhd=true` under `[wsl2]` in `%USERPROFILE%\\.wslconfig`)"
                .to_string(),
        );
    }

    Some(OptimizationRecommendation {
        id: "opt.vm.wsl_vhdx_compact".to_string(),
        title: "Compact Oversized WSL2 / Docker .vhdx Virtual Disks".to_string(),
        category: OptimizationCategory::Virtualization,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "WSL2/Docker dynamic .vhdx virtual disks grow as files are written but do not auto-shrink when files are deleted inside Linux.".to_string(),
            evidence,
            why_it_matters: "Can trap 50–150+ GiB of reclaimed space on the Windows host drive.".to_string(),
            expected_outcome: "Compacting .vhdx reclaims zeroed/unused blocks back to Windows NTFS.".to_string(),
            rollback_note: Some(
                "IMPORTANT: Running wsl --shutdown terminates ALL active WSL2 distributions and Docker Desktop containers. Save all work first; never run inside automated timers."
                    .to_string(),
            ),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some(
                "Advisory-only so `wsl --shutdown` never terminates active WSL2 or Docker Desktop sessions without explicit user intervention."
                    .to_string(),
            ),
        },
        reversible: true,
    })
}

pub(super) struct WslVhdxCompactRule;

impl OptimizationRule for WslVhdxCompactRule {
    fn id(&self) -> &'static str {
        "opt.vm.wsl_vhdx_compact"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. } | OsKind::MacOs { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let images = discover_vm_disk_images(ctx.paths);
        build_vm_disk_compaction_recommendation(&images)
            .into_iter()
            .collect()
    }
}

/// Builds the `opt.vm.wsl_vhdx_compact` advisory recommendation from discovered [`VmDiskImage`]s,
/// gating on `physical_bytes >= 10 GiB` (comparing physical vs apparent size) and supporting
/// both Windows `.vhdx` and macOS Docker `.raw` / OrbStack / Lima virtual disks.
pub fn build_vm_disk_compaction_recommendation(
    images: &[VmDiskImage],
) -> Option<OptimizationRecommendation> {
    let mut oversized: Vec<&VmDiskImage> = images
        .iter()
        .filter(|img| img.physical_bytes >= TEN_GIB)
        .collect();
    if oversized.is_empty() {
        return None;
    }

    oversized.sort_by(|a, b| {
        b.physical_bytes
            .cmp(&a.physical_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });

    let has_windows_vhdx = oversized.iter().any(|img| {
        matches!(
            img.kind,
            VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx
        )
    });
    let has_macos_disk = oversized.iter().any(|img| {
        matches!(
            img.kind,
            VmDiskKind::DockerDesktopRaw | VmDiskKind::OrbStackDisk | VmDiskKind::LimaDisk
        )
    });

    let mut evidence: Vec<String> = oversized
        .iter()
        .map(|img| {
            format!(
                "{}: {} — physical: {}, apparent: {}",
                img.label,
                img.path.display(),
                format_gib(img.physical_bytes),
                format_gib(img.apparent_bytes)
            )
        })
        .collect();

    let sparse_state = oversized.iter().find_map(|img| img.sparse_vhd_enabled);
    if has_windows_vhdx {
        evidence.push(format!(
            ".wslconfig sparseVhd: {}",
            match sparse_state {
                Some(true) => "true (sparse VHD enabled)",
                Some(false) | None =>
                    "false / unset (consider enabling sparseVhd=true in ~/.wslconfig)",
            }
        ));
    }

    let mut manual_steps = Vec::new();
    if has_windows_vhdx {
        manual_steps.push(
            "1. Save all work inside WSL2 and Docker Desktop, then shut down WSL2: `wsl --shutdown`"
                .to_string(),
        );
        for img in oversized
            .iter()
            .filter(|i| matches!(i.kind, VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx))
            .take(5)
        {
            manual_steps.push(format!(
                "PowerShell (Admin, Hyper-V): `Optimize-VHD -Path \"{}\" -Mode Full`",
                img.path.display()
            ));
            manual_steps.push(format!(
                "Or diskpart (Admin): `select vdisk file=\"{}\"` -> `attach vdisk readonly` -> `compact vdisk` -> `detach vdisk`",
                img.path.display()
            ));
        }
        if sparse_state != Some(true) {
            manual_steps.push(
                "Enable sparse VHD auto-reclaim (WSL 2.0+): `wsl --manage <distro> --set-sparse true` (or add `sparseVhd=true` under `[wsl2]` in `%USERPROFILE%\\.wslconfig`)"
                    .to_string(),
            );
        }
    }
    if has_macos_disk {
        manual_steps.push(
            "For Docker Desktop macOS (`Docker.raw`): inspect usage with `docker system df`, prune unused data with `docker system prune`, or adjust Virtual disk limit in Docker Desktop -> Settings -> Resources."
                .to_string(),
        );
        manual_steps.push(
            "For OrbStack / Lima: stop unused instances (`orb stop` / `limactl stop <name>`) before reclaiming or pruning guest images inside the VM."
                .to_string(),
        );
    }

    let title = if has_windows_vhdx && !has_macos_disk {
        "Compact Oversized WSL2 / Docker .vhdx Virtual Disks".to_string()
    } else if has_macos_disk && !has_windows_vhdx {
        "Inspect Oversized Docker .raw / VM Virtual Disks".to_string()
    } else {
        "Compact Oversized WSL2 / Docker / VM Virtual Disks".to_string()
    };

    let rollback_note = if has_windows_vhdx {
        "IMPORTANT: Running wsl --shutdown terminates ALL active WSL2 distributions and Docker Desktop containers. Save all work first; never run inside automated timers."
    } else {
        "Advisory-only: inspect running containers and VMs before pruning or compacting virtual disk images."
    };

    Some(OptimizationRecommendation {
        id: "opt.vm.wsl_vhdx_compact".to_string(),
        title,
        category: OptimizationCategory::Virtualization,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Dynamic VM/container virtual disk images (.vhdx / Docker.raw / diffdisk) grow physically as data is written and rarely shrink automatically after guest deletions.".to_string(),
            evidence,
            why_it_matters: "Can trap 50–150+ GiB of reclaimed space on the host drive even when guest Linux reports free space.".to_string(),
            expected_outcome: "Compacting or pruning virtual disk images reclaims unused physical blocks back to the host filesystem.".to_string(),
            rollback_note: Some(rollback_note.to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some(
                "Advisory-only so active VM or Docker Desktop sessions are never terminated without explicit user action."
                    .to_string(),
            ),
        },
        reversible: true,
    })
}

/// Builds the `win.winsxs_cleanup` optimization recommendation when `DISM` reports
/// reclaimable WinSxS component store space (`cleanup_recommended` or `>= 512 MiB`).
pub fn build_winsxs_cleanup_recommendation(
    info: &WinSxSComponentStoreInfo,
    profile: &PlatformProfile,
) -> Option<OptimizationRecommendation> {
    if !info.cleanup_recommended && info.reclaimable_bytes < WINDOWS_WINSXS_MIN_RECLAIM_BYTES {
        return None;
    }

    let mut evidence = Vec::new();
    if let Some(actual) = info.actual_bytes {
        evidence.push(format!(
            "Actual Component Store size: {}",
            format_gib(actual)
        ));
    }
    if let Some(backups) = info.backups_and_disabled_features_bytes {
        evidence.push(format!(
            "Backups and disabled features: {}",
            format_mib(backups)
        ));
    }
    if let Some(cache) = info.cache_and_temp_bytes {
        evidence.push(format!("Cache and temporary data: {}", format_mib(cache)));
    }
    if let Some(pkgs) = info.reclaimable_packages {
        evidence.push(format!("Reclaimable packages: {pkgs}"));
    }
    evidence.push(format!(
        "Total reclaimable WinSxS space: {}",
        format_mib(info.reclaimable_bytes)
    ));
    if let Some(ref last) = info.last_cleanup {
        evidence.push(format!("Date of last cleanup: {last}"));
    }

    let severity = if info.cleanup_recommended || info.reclaimable_bytes >= 2 * 1024 * 1024 * 1024 {
        OptimizationSeverity::Warning
    } else {
        OptimizationSeverity::Info
    };

    let args = vec![
        "/Online".to_string(),
        "/Cleanup-Image".to_string(),
        "/StartComponentCleanup".to_string(),
    ];
    let requires_elevation = {
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        elevation_if_user(
            profile,
            "dism.exe",
            &arg_refs,
            "Run DISM StartComponentCleanup to reclaim WinSxS space",
        )
    };

    Some(OptimizationRecommendation {
        id: "win.winsxs_cleanup".to_string(),
        title: "Clean Up Superseded Windows WinSxS Components (DISM)".to_string(),
        category: OptimizationCategory::Storage,
        severity,
        risk: OptimizationRisk::Moderate,
        summary: OptimizationSummary {
            root_cause: format!(
                "Windows Component Store (WinSxS) has {} of superseded update/component backups.",
                format_mib(info.reclaimable_bytes)
            ),
            evidence,
            why_it_matters: "Accumulated superseded Windows Update payloads inflate C:\\Windows\\WinSxS over time and consume gigabytes of SSD space.".to_string(),
            expected_outcome: "Runs `DISM /Online /Cleanup-Image /StartComponentCleanup` to safely purge superseded component versions while keeping installed updates intact.".to_string(),
            rollback_note: Some("Requires elevation. Superseded Windows Update versions removed by StartComponentCleanup cannot be uninstalled later.".to_string()),
        },
        action: OptimizationAction::Command {
            program: "dism.exe".to_string(),
            args,
            requires_elevation,
        },
        reversible: false,
    })
}

pub(super) struct WindowsWinSxSCleanupRule;

impl OptimizationRule for WindowsWinSxSCleanupRule {
    fn id(&self) -> &'static str {
        "win.winsxs_cleanup"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let Some(info) = probe_winsxs_component_store(ctx.profile) else {
            return Vec::new();
        };
        build_winsxs_cleanup_recommendation(&info, ctx.profile)
            .into_iter()
            .collect()
    }
}

/// Parsed Volume Shadow Copy (`vssadmin list shadowstorage`) entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VssShadowStorageInfo {
    pub volume: String,
    pub allocated_bytes: u64,
    pub max_bytes: Option<u64>,
    pub unbounded: bool,
}

fn is_valid_thousands_grouped(raw: &str, sep: char) -> bool {
    let mut parts = raw.split(sep);
    let Some(first) = parts.next() else {
        return false;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        return false;
    }
    if first.is_empty()
        || first.len() > 3
        || first.starts_with('0')
        || !first.chars().all(|c| c.is_ascii_digit())
    {
        return false;
    }
    rest.iter()
        .all(|g| g.len() == 3 && g.chars().all(|c| c.is_ascii_digit()))
}

fn parse_vss_locale_number(num_raw: &str) -> Option<f64> {
    let s = num_raw.trim();
    if s.is_empty()
        || !s
            .chars()
            .all(|c| c.is_ascii_digit() || c == '.' || c == ',')
    {
        return None;
    }
    let normalized = match (s.rfind(','), s.rfind('.')) {
        (Some(last_comma), Some(last_dot)) => {
            if last_dot > last_comma {
                // English style: e.g. `1,024.50` -> strip thousands commas before the dot.
                let int_part = &s[..last_dot];
                let frac_part = &s[last_dot + 1..];
                if int_part.is_empty()
                    || frac_part.is_empty()
                    || int_part.contains('.')
                    || frac_part.contains(',')
                {
                    return None;
                }
                format!("{}{}", int_part.replace(',', ""), &s[last_dot..])
            } else {
                // Continental European style: e.g. `1.024,50` -> strip thousands dots, swap comma.
                let int_part = &s[..last_comma];
                let frac_part = &s[last_comma + 1..];
                if int_part.is_empty()
                    || frac_part.is_empty()
                    || int_part.contains(',')
                    || frac_part.contains('.')
                {
                    return None;
                }
                format!("{}.{}", int_part.replace('.', ""), frac_part)
            }
        }
        (Some(_), None) => {
            if is_valid_thousands_grouped(s, ',') {
                s.replace(',', "")
            } else if s.matches(',').count() == 1 {
                let (lhs, rhs) = s.split_once(',')?;
                if lhs.is_empty() || rhs.is_empty() {
                    return None;
                }
                format!("{lhs}.{rhs}")
            } else {
                return None;
            }
        }
        (None, Some(_)) => {
            if s.matches('.').count() > 1 {
                if is_valid_thousands_grouped(s, '.') {
                    s.replace('.', "")
                } else {
                    return None;
                }
            } else {
                s.to_string()
            }
        }
        (None, None) => s.to_string(),
    };
    let val = normalized.parse::<f64>().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some(val)
    } else {
        None
    }
}

fn parse_vss_size_bytes(raw: &str) -> (Option<u64>, bool) {
    let trimmed = raw.trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("UNBOUNDED")
        || upper.contains("UNBEGRENZT")
        || upper.contains("ILLIMIT")
        || upper.contains("ILIMITAD")
        || upper.contains("SIN L")
        || trimmed.contains("制限なし")
        || trimmed.contains("無制限")
    {
        return (None, true);
    }
    let mut parts = trimmed.split_whitespace();
    let Some(num_raw) = parts.next() else {
        return (None, false);
    };
    let Some(unit_raw) = parts.next() else {
        return (None, false);
    };
    let Some(val) = parse_vss_locale_number(num_raw) else {
        return (None, false);
    };
    let mult = match unit_raw.to_ascii_lowercase().as_str() {
        "b" | "bytes" | "byte" | "o" | "octets" | "octet" => 1.0,
        "kb" | "kib" | "ko" | "kio" => 1024.0,
        "mb" | "mib" | "mo" | "mio" => 1024.0 * 1024.0,
        "gb" | "gib" | "go" | "gio" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" | "to" | "tio" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return (None, false),
    };
    (Some((val * mult).round() as u64), false)
}

fn extract_drive_token(line: &str) -> Option<String> {
    for token in line.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'));
        let bytes = cleaned.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some(format!("{}:", bytes[0].to_ascii_uppercase() as char));
        }
    }
    None
}

/// Parses `vssadmin list shadowstorage` output into [`VssShadowStorageInfo`] records.
pub fn parse_vss_shadowstorage_output(output: &str) -> Vec<VssShadowStorageInfo> {
    let mut entries = Vec::new();
    let mut cur_volume: Option<String> = None;
    let mut cur_allocated: Option<u64> = None;
    let mut cur_max: Option<u64> = None;
    let mut cur_unbounded = false;
    let mut size_field_idx: u8 = 0;

    let flush = |entries: &mut Vec<VssShadowStorageInfo>,
                 vol: &mut Option<String>,
                 alloc: &mut Option<u64>,
                 max_b: &mut Option<u64>,
                 unbounded: &mut bool,
                 field_idx: &mut u8| {
        if let Some(v) = vol.take() {
            entries.push(VssShadowStorageInfo {
                volume: v,
                allocated_bytes: alloc.unwrap_or(0),
                max_bytes: *max_b,
                unbounded: *unbounded,
            });
        }
        *alloc = None;
        *max_b = None;
        *unbounded = false;
        *field_idx = 0;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let is_volume_header = lower.starts_with("for volume:")
            || ((line.contains(r"\\?\Volume{") || line.contains("Volume{"))
                && extract_drive_token(line).is_some()
                && cur_volume.as_deref() != extract_drive_token(line).as_deref()
                && !line.split_once(':').is_some_and(|(_, rhs)| {
                    let (b, u) = parse_vss_size_bytes(rhs);
                    b.is_some() || u
                }));
        if is_volume_header {
            // `vssadmin` sometimes prints "For volume: ..." followed by "Shadow Copy Storage volume: ...".
            let vol_tok = extract_drive_token(line);
            if lower.starts_with("for volume:") || cur_volume.is_none() || size_field_idx >= 3 {
                flush(
                    &mut entries,
                    &mut cur_volume,
                    &mut cur_allocated,
                    &mut cur_max,
                    &mut cur_unbounded,
                    &mut size_field_idx,
                );
                cur_volume = vol_tok;
            }
            continue;
        }
        if lower.starts_with("shadow copy storage volume:") {
            continue;
        }

        if let Some((_, rhs)) = line.split_once(':') {
            if lower.starts_with("used shadow copy storage space:") {
                size_field_idx = size_field_idx.max(1);
            } else if lower.starts_with("allocated shadow copy storage space:") {
                let (bytes, _) = parse_vss_size_bytes(rhs);
                cur_allocated = bytes;
                size_field_idx = size_field_idx.max(2);
            } else if lower.starts_with("maximum shadow copy storage space:") {
                let (bytes, unb) = parse_vss_size_bytes(rhs);
                cur_max = bytes;
                cur_unbounded = unb;
                size_field_idx = 3;
            } else if cur_volume.is_some() {
                // Locale-independent positional fallback inside each `vssadmin` block:
                // 0 = Used space, 1 = Allocated space, 2 = Maximum space.
                let (bytes, unb) = parse_vss_size_bytes(rhs);
                if bytes.is_some() || unb {
                    match size_field_idx {
                        0 => {
                            size_field_idx = 1;
                        }
                        1 => {
                            cur_allocated = bytes;
                            size_field_idx = 2;
                        }
                        2 => {
                            cur_max = bytes;
                            cur_unbounded = unb;
                            size_field_idx = 3;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    flush(
        &mut entries,
        &mut cur_volume,
        &mut cur_allocated,
        &mut cur_max,
        &mut cur_unbounded,
        &mut size_field_idx,
    );
    entries
}

/// Builds the `win.vss_shadowstorage_cap` advisory recommendation when any volume has unbounded
/// or oversized (`>= 10 GiB`) Volume Shadow Copy storage.
pub fn build_vss_shadowstorage_recommendation(
    entries: &[VssShadowStorageInfo],
) -> Option<OptimizationRecommendation> {
    let flagged: Vec<&VssShadowStorageInfo> = entries
        .iter()
        .filter(|e| {
            e.allocated_bytes >= WINDOWS_VSS_LARGE_ALLOCATED_BYTES
                || (e.unbounded && e.allocated_bytes >= 2 * 1024 * 1024 * 1024)
        })
        .collect();
    if flagged.is_empty() {
        return None;
    }

    let evidence: Vec<String> = flagged
        .iter()
        .map(|e| {
            let max_desc = if e.unbounded {
                "UNBOUNDED".to_string()
            } else {
                e.max_bytes
                    .map(format_gib)
                    .unwrap_or_else(|| "unknown".to_string())
            };
            format!(
                "Volume {}: allocated {}, max {}",
                e.volume,
                format_gib(e.allocated_bytes),
                max_desc
            )
        })
        .collect();

    let manual_steps: Vec<String> = flagged
        .iter()
        .take(4)
        .map(|e| {
            format!(
                "Elevated Command Prompt: `vssadmin resize shadowstorage /for={} /on={} /maxsize=10GB` (or `5%`)",
                e.volume, e.volume
            )
        })
        .collect();

    Some(OptimizationRecommendation {
        id: "win.vss_shadowstorage_cap".to_string(),
        title: "Cap Oversized Windows Volume Shadow Copy (VSS) Storage".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Windows Volume Shadow Copy (System Restore) storage is unbounded or exceeds 10 GiB.".to_string(),
            evidence,
            why_it_matters: "Unbounded VSS shadow storage can silently consume tens of gigabytes of SSD space for old System Restore points.".to_string(),
            expected_outcome: "Capping shadow storage via `vssadmin resize shadowstorage` bounds System Restore footprint while preserving recent restore points.".to_string(),
            rollback_note: Some("Advisory-only because resizing VSS shadow storage deletes oldest System Restore points. Re-expand anytime with `/maxsize=UNBOUNDED`.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps,
            docs_hint: Some("Advisory-only so existing System Restore points are never purged automatically.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsVssShadowStorageCapRule;

impl OptimizationRule for WindowsVssShadowStorageCapRule {
    fn id(&self) -> &'static str {
        "win.vss_shadowstorage_cap"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        if !has_in_path("vssadmin") {
            return Vec::new();
        }
        let Some((ok, stdout, _)) =
            probe_command_output("vssadmin", &["list", "shadowstorage"], PROBE_TIMEOUT)
        else {
            return Vec::new();
        };
        if !ok {
            return Vec::new();
        }
        let entries = parse_vss_shadowstorage_output(&stdout);
        build_vss_shadowstorage_recommendation(&entries)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.hibernation_disable` advisory recommendation when `hiberfil.sys` is huge
/// (`>= 4 GiB`) on desktop/non-battery systems.
pub fn build_hibernation_disable_recommendation(
    hiberfil_path: &Path,
    hiberfil_bytes: u64,
    has_battery: Option<bool>,
) -> Option<OptimizationRecommendation> {
    if hiberfil_bytes < WINDOWS_HIBERFIL_THRESHOLD_BYTES || has_battery == Some(true) {
        return None;
    }

    Some(OptimizationRecommendation {
        id: "win.hibernation_disable".to_string(),
        title: "Disable Windows Hibernation (`hiberfil.sys`) on Desktop System".to_string(),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Moderate,
        summary: OptimizationSummary {
            root_cause: format!(
                "`{}` is occupying {} on a system without an active battery.",
                hiberfil_path.display(),
                format_gib(hiberfil_bytes)
            ),
            evidence: vec![
                format!("Hibernation file: {} ({})", hiberfil_path.display(), format_gib(hiberfil_bytes)),
                format!(
                    "Battery detected: {}",
                    match has_battery {
                        Some(false) => "no (desktop / AC-powered host)",
                        None => "unknown",
                        Some(true) => "yes",
                    }
                ),
            ],
            why_it_matters: "Windows reserves ~40% of system RAM in `hiberfil.sys` even on desktops that never hibernate, locking up 4–32+ GiB of fast NVMe space.".to_string(),
            expected_outcome: "Running `powercfg /h off` from an Administrator prompt immediately removes `hiberfil.sys` and reclaims its space (or `powercfg /h /type reduced` keeps Fast Startup with a smaller file).".to_string(),
            rollback_note: Some("Disabling hibernation also disables Windows Fast Startup. Re-enable anytime with `powercfg /h on`.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Elevated Command Prompt to disable hibernation completely: `powercfg /h off`".to_string(),
                "Or keep Fast Startup with reduced footprint: `powercfg /h /type reduced`".to_string(),
            ],
            docs_hint: Some("Advisory-only so hibernation/Fast Startup state is only changed with explicit user confirmation.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsHibernationDisableRule;

impl OptimizationRule for WindowsHibernationDisableRule {
    fn id(&self) -> &'static str {
        "win.hibernation_disable"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let sys_drive = std::env::var_os("SystemDrive")
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "C:".to_string());
        let hiberfil_path = PathBuf::from(format!(
            "{}\\hiberfil.sys",
            sys_drive.trim_end_matches(['\\', '/'])
        ));
        let Ok(meta) = std::fs::symlink_metadata(&hiberfil_path) else {
            return Vec::new();
        };
        if !meta.is_file() {
            return Vec::new();
        }
        let hw = broomie_monitor::sample_hardware_health();
        let has_battery = hw.battery.map(|b| b.present);
        build_hibernation_disable_recommendation(&hiberfil_path, meta.len(), has_battery)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.delivery_optimization_cache` recommendation when Windows Update Delivery
/// Optimization cache directories exceed 256 MiB.
pub fn build_delivery_optimization_cache_recommendation(
    profile: &PlatformProfile,
    cache_dirs: &[(PathBuf, u64)],
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_DELIVERY_OPT_THRESHOLD_BYTES {
        return None;
    }

    let mut evidence: Vec<String> = cache_dirs
        .iter()
        .filter(|(_, bytes)| *bytes > 0)
        .map(|(dir, bytes)| format!("{} ({})", dir.display(), format_mib(*bytes)))
        .collect();
    evidence.push(format!(
        "Total Delivery Optimization cache footprint: {}",
        format_mib(total_bytes)
    ));

    let severity = if total_bytes >= 2 * 1024 * 1024 * 1024 {
        OptimizationSeverity::Warning
    } else {
        OptimizationSeverity::Info
    };

    let args = vec![
        "-NoProfile".to_string(),
        "-NonInteractive".to_string(),
        "-Command".to_string(),
        "Delete-DeliveryOptimizationCache -Force".to_string(),
    ];
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let requires_elevation = elevation_if_user(
        profile,
        "powershell.exe",
        &arg_refs,
        "Clear Windows Update Delivery Optimization cache",
    );

    Some(OptimizationRecommendation {
        id: "win.delivery_optimization_cache".to_string(),
        title: format!(
            "Clear Windows Delivery Optimization Cache ({})",
            format_mib(total_bytes)
        ),
        category: OptimizationCategory::Storage,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "Windows Update peer-to-peer Delivery Optimization cache holds {} of cached update payloads.",
                format_mib(total_bytes)
            ),
            evidence,
            why_it_matters: "Delivery Optimization caches large Windows Update and Store chunks for peer sharing and often retains gigabytes after updates finish.".to_string(),
            expected_outcome: "Runs Microsoft's built-in `Delete-DeliveryOptimizationCache -Force` cmdlet to safely purge cached update payloads.".to_string(),
            rollback_note: Some("Safe, reversible cache cleanup; Windows Update automatically re-downloads any needed packages on demand.".to_string()),
        },
        action: OptimizationAction::Command {
            program: "powershell.exe".to_string(),
            args,
            requires_elevation,
        },
        reversible: true,
    })
}

pub(super) struct WindowsDeliveryOptimizationCacheRule;

impl OptimizationRule for WindowsDeliveryOptimizationCacheRule {
    fn id(&self) -> &'static str {
        "win.delivery_optimization_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let sys_root = windows_system_root();
        let candidates = [
            sys_root.join(r"SoftwareDistribution\DeliveryOptimization\Cache"),
            sys_root.join(
                r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
            ),
        ];
        let mut measured = Vec::new();
        let mut total = 0u64;
        for dir in candidates {
            let bytes = dir_size_bounded(&dir, 4);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                measured.push((dir, bytes));
            }
        }
        build_delivery_optimization_cache_recommendation(ctx.profile, &measured, total)
            .into_iter()
            .collect()
    }
}

/// Measures `.dmp` crash dump files across a kernel dump file and crash dump directories,
/// returning `(total_bytes, file_count, per_source_breakdown)`.
pub fn measure_windows_crash_dumps(
    kernel_dump: &Path,
    dump_dirs: &[PathBuf],
) -> (u64, usize, Vec<(PathBuf, u64)>) {
    let mut total = 0u64;
    let mut count = 0usize;
    let mut sources = Vec::new();

    if let Ok(meta) = std::fs::symlink_metadata(kernel_dump)
        && !meta.file_type().is_symlink()
        && meta.is_file()
        && meta.len() > 0
    {
        total = total.saturating_add(meta.len());
        count += 1;
        sources.push((kernel_dump.to_path_buf(), meta.len()));
    }

    for dir in dump_dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut dir_bytes = 0u64;
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dmp = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"));
            if !is_dmp {
                continue;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && !meta.file_type().is_symlink()
                && meta.is_file()
            {
                dir_bytes = dir_bytes.saturating_add(meta.len());
                count += 1;
            }
        }
        if dir_bytes > 0 {
            total = total.saturating_add(dir_bytes);
            sources.push((dir.clone(), dir_bytes));
        }
    }

    (total, count, sources)
}

/// Builds the `win.crash_dumps_prune` advisory recommendation when Windows crash dumps exceed 256 MiB.
pub fn build_crash_dumps_prune_recommendation(
    sources: &[(PathBuf, u64)],
    total_bytes: u64,
    dump_count: usize,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_CRASH_DUMPS_THRESHOLD_BYTES || dump_count == 0 {
        return None;
    }

    let mut evidence: Vec<String> = sources
        .iter()
        .map(|(p, b)| format!("{} ({})", p.display(), format_mib(*b)))
        .collect();
    evidence.push(format!(
        "Matched {dump_count} crash dump file(s) totaling {}",
        format_mib(total_bytes)
    ));

    let severity = if total_bytes >= 2 * 1024 * 1024 * 1024 {
        OptimizationSeverity::Warning
    } else {
        OptimizationSeverity::Info
    };

    Some(OptimizationRecommendation {
        id: "win.crash_dumps_prune".to_string(),
        title: format!("Prune Stale Windows Crash Dumps ({})", format_mib(total_bytes)),
        category: OptimizationCategory::Storage,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "Windows kernel/application crash dumps (`MEMORY.DMP`, Minidump, CrashDumps) occupy {}.",
                format_mib(total_bytes)
            ),
            evidence,
            why_it_matters: "Full memory dumps and application `.dmp` files often stay on disk long after a crash, trapping gigabytes of SSD capacity.".to_string(),
            expected_outcome: "Removing old crash dump files reclaims storage without affecting installed apps or system stability.".to_string(),
            rollback_note: Some("Diagnostic artifacts only; Windows automatically generates new crash dumps if future crashes occur.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Open Windows Disk Cleanup (`cleanmgr`), click \"Clean up system files\", and select \"System error memory dump files\" and \"System error minidump files\".".to_string(),
                "Review and delete unneeded application dumps in `%LOCALAPPDATA%\\CrashDumps` once debugging is complete.".to_string(),
            ],
            docs_hint: Some("Advisory-only so active kernel or application dumps needed for troubleshooting are never deleted automatically.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsCrashDumpsPruneRule;

impl OptimizationRule for WindowsCrashDumpsPruneRule {
    fn id(&self) -> &'static str {
        "win.crash_dumps_prune"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let sys_root = windows_system_root();
        let kernel_dump = sys_root.join("MEMORY.DMP");
        let local_dumps = ctx
            .paths
            .expand_template("%LOCALAPPDATA%/CrashDumps")
            .unwrap_or_else(|| ctx.paths.home.join("AppData/Local/CrashDumps"));
        let dump_dirs = [sys_root.join("Minidump"), local_dumps];
        let (total, count, sources) = measure_windows_crash_dumps(&kernel_dump, &dump_dirs);
        build_crash_dumps_prune_recommendation(&sources, total, count)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.wer_queue_cleanup` advisory recommendation when Windows Error Reporting queues
/// and archives exceed 100 MiB.
pub fn build_wer_queue_cleanup_recommendation(
    dirs: &[(PathBuf, u64)],
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_WER_QUEUE_THRESHOLD_BYTES {
        return None;
    }

    let mut evidence: Vec<String> = dirs
        .iter()
        .filter(|(_, b)| *b > 0)
        .map(|(d, b)| format!("{} ({})", d.display(), format_mib(*b)))
        .collect();
    evidence.push(format!(
        "Total Windows Error Reporting archive/queue size: {}",
        format_mib(total_bytes)
    ));

    Some(OptimizationRecommendation {
        id: "win.wer_queue_cleanup".to_string(),
        title: format!(
            "Clean Windows Error Reporting (WER) Queue ({})",
            format_mib(total_bytes)
        ),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "Windows Error Reporting (`WER\\ReportQueue` / `ReportArchive`) stores {} of queued and archived crash reports.",
                format_mib(total_bytes)
            ),
            evidence,
            why_it_matters: "Accumulated WER report packages contain duplicate crash snapshots that grow over time without improving system diagnostics.".to_string(),
            expected_outcome: "Clears archived WER queues safely to reclaim disk space while keeping error reporting enabled.".to_string(),
            rollback_note: Some("Safe and reversible; Windows Error Reporting automatically recreates report folders when needed.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Open Windows Disk Cleanup (`cleanmgr`) or Settings -> System -> Storage -> Temporary files and check \"Windows Error Reporting files\".".to_string(),
                "Or inspect and clear stale subdirectories under `%ProgramData%\\Microsoft\\Windows\\WER\\ReportArchive` and `%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportArchive`.".to_string(),
            ],
            docs_hint: Some("Advisory-only so recent diagnostic report queues can be reviewed before clearing.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsErrorReportingQueueRule;

impl OptimizationRule for WindowsErrorReportingQueueRule {
    fn id(&self) -> &'static str {
        "win.wer_queue_cleanup"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let prog_data = windows_program_data();
        let local_wer = ctx
            .paths
            .expand_template("%LOCALAPPDATA%/Microsoft/Windows/WER")
            .unwrap_or_else(|| ctx.paths.home.join("AppData/Local/Microsoft/Windows/WER"));
        let candidates = [
            prog_data.join(r"Microsoft\Windows\WER\ReportQueue"),
            prog_data.join(r"Microsoft\Windows\WER\ReportArchive"),
            local_wer.join("ReportQueue"),
            local_wer.join("ReportArchive"),
        ];
        let mut measured = Vec::new();
        let mut total = 0u64;
        for dir in candidates {
            let bytes = dir_size_bounded(&dir, 4);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                measured.push((dir, bytes));
            }
        }
        build_wer_queue_cleanup_recommendation(&measured, total)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.shader_cache_reset` advisory recommendation when DirectX / GPU shader caches
/// exceed 512 MiB.
pub fn build_shader_cache_reset_recommendation(
    dirs: &[(PathBuf, u64)],
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_SHADER_CACHE_THRESHOLD_BYTES {
        return None;
    }

    let mut evidence: Vec<String> = dirs
        .iter()
        .filter(|(_, b)| *b > 0)
        .map(|(d, b)| format!("{} ({})", d.display(), format_mib(*b)))
        .collect();
    evidence.push(format!(
        "Total DirectX / GPU shader cache size: {}",
        format_mib(total_bytes)
    ));

    Some(OptimizationRecommendation {
        id: "win.shader_cache_reset".to_string(),
        title: format!(
            "Reset Oversized DirectX & GPU Shader Caches ({})",
            format_mib(total_bytes)
        ),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "DirectX (`D3DSCache`) and GPU vendor shader caches occupy {}.",
                format_mib(total_bytes)
            ),
            evidence,
            why_it_matters: "Orphaned compiled shaders from uninstalled games and older graphics versions waste gigabytes and can cause stale pipeline stutter.".to_string(),
            expected_outcome: "Clearing stale shader caches reclaims disk space and lets Windows/GPU drivers compile clean shaders on next launch.".to_string(),
            rollback_note: Some("Fully reversible cache reset; shaders rebuild automatically the first time each 3D app or game starts.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Close running 3D apps and games first so shader cache files are not locked.".to_string(),
                "Run Windows Disk Cleanup (`cleanmgr`) and check \"DirectX Shader Cache\", or use Settings -> System -> Storage -> Temporary files.".to_string(),
            ],
            docs_hint: Some("Advisory-only so active GPU shader files held by running 3D workloads are never cleared mid-session.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsDirectXShaderCacheRule;

impl OptimizationRule for WindowsDirectXShaderCacheRule {
    fn id(&self) -> &'static str {
        "win.shader_cache_reset"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let local_app_data = ctx
            .paths
            .expand_template("%LOCALAPPDATA%")
            .unwrap_or_else(|| ctx.paths.home.join("AppData/Local"));
        let candidates = [
            local_app_data.join("D3DSCache"),
            local_app_data.join("NVIDIA/DXCache"),
            local_app_data.join("NVIDIA/GLCache"),
            local_app_data.join("AMD/DxCache"),
            local_app_data.join("Intel/ShaderCache"),
        ];
        let mut measured = Vec::new();
        let mut total = 0u64;
        for dir in candidates {
            let bytes = dir_size_bounded(&dir, 4);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                measured.push((dir, bytes));
            }
        }
        build_shader_cache_reset_recommendation(&measured, total)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.update_download_cache` advisory recommendation when
/// `%SystemRoot%\SoftwareDistribution\Download` exceeds 512 MiB.
pub fn build_update_download_cache_recommendation(
    download_dir: &Path,
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_UPDATE_DOWNLOAD_THRESHOLD_BYTES {
        return None;
    }

    let severity = if total_bytes >= 2 * 1024 * 1024 * 1024 {
        OptimizationSeverity::Warning
    } else {
        OptimizationSeverity::Info
    };

    Some(OptimizationRecommendation {
        id: "win.update_download_cache".to_string(),
        title: format!(
            "Clean Windows Update Download Cache ({})",
            format_mib(total_bytes)
        ),
        category: OptimizationCategory::Storage,
        severity,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "`{}` retains {} of downloaded Windows Update installer payloads.",
                download_dir.display(),
                format_mib(total_bytes)
            ),
            evidence: vec![format!(
                "{} ({})",
                download_dir.display(),
                format_mib(total_bytes)
            )],
            why_it_matters: "Leftover update packages in SoftwareDistribution\\Download persist after completed or retried updates and can consume several gigabytes.".to_string(),
            expected_outcome: "Clears stale downloaded update payloads safely after pausing Windows Update services or via Windows Disk Cleanup.".to_string(),
            rollback_note: Some("Safe and reversible; Windows Update re-downloads any pending updates automatically on the next check.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Recommended: Open Windows Disk Cleanup (`cleanmgr`) -> \"Clean up system files\" -> check \"Windows Update Cleanup\".".to_string(),
                "Or from an elevated Command Prompt (when no update is installing): `net stop wuauserv && net stop bits`, clear `%SystemRoot%\\SoftwareDistribution\\Download`, then `net start bits && net start wuauserv`.".to_string(),
            ],
            docs_hint: Some("Advisory-only so an in-progress Windows Update installation is never interrupted.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsUpdateDownloadCacheRule;

impl OptimizationRule for WindowsUpdateDownloadCacheRule {
    fn id(&self) -> &'static str {
        "win.update_download_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let download_dir = windows_system_root().join(r"SoftwareDistribution\Download");
        let total = dir_size_bounded(&download_dir, 4);
        build_update_download_cache_recommendation(&download_dir, total)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.storage_sense_advisory` recommendation when Windows Temp directories exceed 1 GiB.
pub fn build_storage_sense_advisory_recommendation(
    temp_dirs: &[(PathBuf, u64)],
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_TEMP_STORAGE_SENSE_THRESHOLD_BYTES {
        return None;
    }

    let mut evidence: Vec<String> = temp_dirs
        .iter()
        .filter(|(_, b)| *b > 0)
        .map(|(d, b)| format!("{} ({})", d.display(), format_gib(*b)))
        .collect();
    evidence.push(format!(
        "Combined Windows Temp footprint: {}",
        format_gib(total_bytes)
    ));

    Some(OptimizationRecommendation {
        id: "win.storage_sense_advisory".to_string(),
        title: format!(
            "Enable Windows Storage Sense & Trim Temp Folders ({})",
            format_gib(total_bytes)
        ),
        category: OptimizationCategory::Storage,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "Windows user/system Temp directories hold {} of unpruned temporary files.",
                format_gib(total_bytes)
            ),
            evidence,
            why_it_matters: "Without automated Storage Sense cleanup, orphaned installers and build artifacts accumulate in Temp folders and slow backups and antivirus scans.".to_string(),
            expected_outcome: "Enabling Storage Sense automatically ages out old Temp and Recycle Bin items safely on a schedule.".to_string(),
            rollback_note: Some("Reversible anytime in Settings -> System -> Storage -> Storage Sense.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Open Windows Settings -> System -> Storage -> Storage Sense and enable automatic temporary file cleanup.".to_string(),
                "Configure \"Delete temporary files that my apps aren't using\" and run Broomie Cleaner to preview stale Temp items safely.".to_string(),
            ],
            docs_hint: Some("Advisory-only so Windows Storage Sense schedule and retention preferences stay under user control.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsStorageSenseAdvisoryRule;

impl OptimizationRule for WindowsStorageSenseAdvisoryRule {
    fn id(&self) -> &'static str {
        "win.storage_sense_advisory"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let user_temp = ctx
            .paths
            .expand_template("%LOCALAPPDATA%/Temp")
            .unwrap_or_else(|| ctx.paths.home.join("AppData/Local/Temp"));
        let sys_temp = windows_system_root().join("Temp");
        let mut measured = Vec::new();
        let mut total = 0u64;
        for dir in [user_temp, sys_temp] {
            let bytes = dir_size_bounded(&dir, 3);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                measured.push((dir, bytes));
            }
        }
        build_storage_sense_advisory_recommendation(&measured, total)
            .into_iter()
            .collect()
    }
}

/// Builds the `win.defender_scan_cache` advisory recommendation when Microsoft Defender scan
/// history and support diagnostic logs exceed 256 MiB.
pub fn build_defender_scan_cache_recommendation(
    dirs: &[(PathBuf, u64)],
    total_bytes: u64,
) -> Option<OptimizationRecommendation> {
    if total_bytes < WINDOWS_DEFENDER_CACHE_THRESHOLD_BYTES {
        return None;
    }

    let mut evidence: Vec<String> = dirs
        .iter()
        .filter(|(_, b)| *b > 0)
        .map(|(d, b)| format!("{} ({})", d.display(), format_mib(*b)))
        .collect();
    evidence.push(format!(
        "Total Defender scan history & support log size: {}",
        format_mib(total_bytes)
    ));

    Some(OptimizationRecommendation {
        id: "win.defender_scan_cache".to_string(),
        title: format!(
            "Prune Windows Defender Scan History & Support Logs ({})",
            format_mib(total_bytes)
        ),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: format!(
                "Microsoft Defender `Scans\\History` and `Support` diagnostic logs occupy {}.",
                format_mib(total_bytes)
            ),
            evidence,
            why_it_matters: "Frequent developer builds and scans accumulate historical Defender scan logs and diagnostic files without affecting live protection.".to_string(),
            expected_outcome: "Pruning old Defender scan history and support logs reclaims space while leaving real-time protection and quarantine untouched.".to_string(),
            rollback_note: Some("Safe and reversible; Defender creates fresh scan history entries automatically on subsequent scans and never disables protection.".to_string()),
        },
        action: OptimizationAction::Advisory {
            manual_steps: vec![
                "Open Windows Disk Cleanup (`cleanmgr`) -> \"Clean up system files\" -> select \"Microsoft Defender Antivirus\".".to_string(),
                "Do NOT disable Tamper Protection or delete `Quarantine`; only clear stale scan history logs if needed.".to_string(),
            ],
            docs_hint: Some("Advisory-only so Tamper Protection and quarantined threat records remain intact.".to_string()),
        },
        reversible: true,
    })
}

pub(super) struct WindowsDefenderScanCacheRule;

impl OptimizationRule for WindowsDefenderScanCacheRule {
    fn id(&self) -> &'static str {
        "win.defender_scan_cache"
    }

    fn is_supported(&self, profile: &PlatformProfile) -> bool {
        matches!(profile.os, OsKind::Windows { .. })
    }

    fn inspect(&self, _ctx: &OptimizeContext<'_>) -> Vec<OptimizationRecommendation> {
        let prog_data = windows_program_data();
        let candidates = [
            prog_data.join(r"Microsoft\Windows Defender\Scans\History"),
            prog_data.join(r"Microsoft\Windows Defender\Support"),
        ];
        let mut measured = Vec::new();
        let mut total = 0u64;
        for dir in candidates {
            let bytes = dir_size_bounded(&dir, 4);
            if bytes > 0 {
                total = total.saturating_add(bytes);
                measured.push((dir, bytes));
            }
        }
        build_defender_scan_cache_recommendation(&measured, total)
            .into_iter()
            .collect()
    }
}

/// Inserts or updates `sparseVhd=true` inside the `[wsl2]` section of `.wslconfig`,
/// preserving unrelated sections, keys, and comments.
#[must_use]
pub fn upsert_wslconfig_sparse_vhd(existing: Option<&str>) -> String {
    let raw = existing.unwrap_or("");
    let mut lines: Vec<String> = if raw.is_empty() {
        Vec::new()
    } else {
        raw.lines().map(ToString::to_string).collect()
    };

    let mut wsl2_header_idx: Option<usize> = None;
    let mut wsl2_end_idx: Option<usize> = None;
    let mut sparse_line_idx: Option<usize> = None;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed[1..trimmed.len() - 1].trim();
            if section.eq_ignore_ascii_case("wsl2") {
                if wsl2_header_idx.is_none() {
                    wsl2_header_idx = Some(idx);
                }
            } else if wsl2_header_idx.is_some() && wsl2_end_idx.is_none() {
                wsl2_end_idx = Some(idx);
                break;
            }
            continue;
        }
        if wsl2_header_idx.is_some()
            && wsl2_end_idx.is_none()
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && !trimmed.starts_with(';')
            && let Some((key, _)) = trimmed.split_once('=')
            && key.trim().eq_ignore_ascii_case("sparseVhd")
        {
            sparse_line_idx = Some(idx);
        }
    }

    if let Some(idx) = sparse_line_idx {
        lines[idx] = "sparseVhd=true".to_string();
    } else if wsl2_header_idx.is_some() {
        let insert_at = wsl2_end_idx.unwrap_or(lines.len());
        lines.insert(insert_at, "sparseVhd=true".to_string());
    } else {
        if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push("[wsl2]".to_string());
        lines.push("sparseVhd=true".to_string());
    }

    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Validates a `.vhdx` path before passing it to `Optimize-VHD -Path` or `diskpart`.
///
/// `Optimize-VHD` only accepts `-Path` (not `-LiteralPath`), which interprets PowerShell wildcard
/// characters `[` `]` `*` `?`. Rejecting those along with quotes, newlines, and NUL prevents
/// wildcard expansion onto unintended disk images and `diskpart` script injection.
pub fn validate_optimize_vhd_path(vhdx_path: &Path) -> Result<(), BroomieError> {
    let raw = vhdx_path.to_string_lossy();
    if raw.is_empty() || raw.contains(['[', ']', '*', '?', '"', '\n', '\r', '\0']) {
        return Err(BroomieError::Other(format!(
            "invalid or wildcard-containing .vhdx path for compaction: '{}'",
            vhdx_path.display()
        )));
    }
    Ok(())
}

/// Renders a safe `diskpart` compaction script for `vhdx_path`, rejecting quotes, newlines, or NUL bytes.
pub fn render_diskpart_compact_script(vhdx_path: &Path) -> Result<String, BroomieError> {
    let raw = vhdx_path.to_string_lossy();
    if raw.is_empty() || raw.contains(['"', '\n', '\r', '\0']) {
        return Err(BroomieError::Other(format!(
            "invalid .vhdx path for diskpart compaction: '{}'",
            vhdx_path.display()
        )));
    }
    Ok(format!(
        "select vdisk file=\"{raw}\"\nattach vdisk readonly\ncompact vdisk\ndetach vdisk\n"
    ))
}

/// Filters discovered VM disk images down to Windows `.vhdx` compaction targets matching `distros`.
#[must_use]
pub fn select_wsl_vhdx_compaction_targets(
    images: &[VmDiskImage],
    distros: &[String],
    prune_docker: bool,
) -> Vec<PathBuf> {
    let distro_filters: Vec<String> = distros
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let mut out = Vec::new();
    for img in images {
        if !matches!(
            img.kind,
            VmDiskKind::Wsl2Vhdx | VmDiskKind::DockerDesktopVhdx
        ) {
            continue;
        }
        let is_vhdx = img
            .path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("vhdx"));
        if !is_vhdx {
            continue;
        }
        if !distro_filters.is_empty() {
            let path_lower = img.path.to_string_lossy().to_ascii_lowercase();
            let label_lower = img.label.to_ascii_lowercase();
            let matches_distro = distro_filters
                .iter()
                .any(|d| label_lower.contains(d) || path_lower.contains(d));
            let include_docker = prune_docker && img.kind == VmDiskKind::DockerDesktopVhdx;
            if !matches_distro && !include_docker {
                continue;
            }
        }
        if !out.contains(&img.path) {
            out.push(img.path.clone());
        }
    }
    out
}

/// Command runner abstraction for [`execute_wsl_vhdx_compaction_with_runner`].
pub trait WslVhdxCompactRunner: Send + Sync {
    fn run_step(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(i32, String, String), BroomieError>;
}

/// OS command runner for Windows WSL2 / Docker VHDX compaction.
pub struct OsWslVhdxCompactRunner;

impl WslVhdxCompactRunner for OsWslVhdxCompactRunner {
    fn run_step(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<(i32, String, String), BroomieError> {
        let out = broomie_platform::run_command_bounded(program, args, env, timeout, 512 * 1024)
            .map_err(|e| BroomieError::CommandFailed {
                program: program.to_string(),
                reason: e.to_string(),
            })?;
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Ok((code, stdout, stderr))
    }
}

/// Runs the 1-click WSL2 / Docker `.vhdx` compaction pipeline:
/// optional `docker system prune -f` -> `wsl --shutdown` -> `Optimize-VHD -Mode Full` (with
/// `diskpart` fallback) -> `upsert_wslconfig_sparse_vhd`.
pub fn execute_wsl_vhdx_compaction_with_runner(
    paths: &StandardPaths,
    profile: &PlatformProfile,
    prune_docker: bool,
    distros: &[String],
    discovered_images: Option<&[VmDiskImage]>,
    runner: &dyn WslVhdxCompactRunner,
    cancel: &CancellationToken,
) -> Result<WslVhdxCompactReport, BroomieError> {
    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    if !matches!(profile.os, OsKind::Windows { .. }) && discovered_images.is_none() {
        return Ok(WslVhdxCompactReport {
            pruned_docker: false,
            wsl_shutdown: false,
            compacted_vhdx_paths: Vec::new(),
            bytes_reclaimed_estimate: 0,
            sparse_vhd_enabled: false,
            notes: vec!["WSL2 .vhdx compaction is only supported on Windows hosts.".to_string()],
        });
    }

    let images = match discovered_images {
        Some(imgs) => imgs.to_vec(),
        None => discover_vm_disk_images(paths),
    };
    let targets = select_wsl_vhdx_compaction_targets(&images, distros, prune_docker);
    let wslconfig_path = paths.home.join(".wslconfig");
    let existing_wslconfig = std::fs::read_to_string(&wslconfig_path).ok();

    if targets.is_empty() {
        let sparse_vhd_enabled = existing_wslconfig
            .as_deref()
            .is_some_and(parse_wslconfig_sparse_vhd);
        return Ok(WslVhdxCompactReport {
            pruned_docker: false,
            wsl_shutdown: false,
            compacted_vhdx_paths: Vec::new(),
            bytes_reclaimed_estimate: 0,
            sparse_vhd_enabled,
            notes: vec![
                "No matching WSL2 or Docker .vhdx targets found; skipped docker prune and wsl --shutdown."
                    .to_string(),
            ],
        });
    }

    for target in &targets {
        validate_optimize_vhd_path(target)?;
    }

    // Both `Optimize-VHD` and `diskpart` require Administrator privileges on Windows; fail closed
    // before pruning Docker or terminating active WSL2 distributions via `wsl --shutdown`.
    if matches!(profile.os, OsKind::Windows { .. })
        && profile.privilege != PrivilegeLevel::Administrator
    {
        return Err(BroomieError::SafetyViolation(
            SafetyError::RequiresElevation {
                path: targets[0].clone(),
                command: "Optimize-VHD / diskpart".to_string(),
            },
        ));
    }

    let mut notes = Vec::new();
    let mut pruned_docker = false;

    if prune_docker {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        match runner.run_step(
            "docker",
            &["system", "prune", "-f"],
            &[],
            Duration::from_secs(120),
        ) {
            Ok((0, _, _)) => {
                pruned_docker = true;
                notes.push(
                    "Pruned unused Docker containers, networks, and dangling images.".to_string(),
                );
            }
            Ok((code, _, stderr)) => {
                notes.push(format!(
                    "docker system prune -f exited with status {code}: {}",
                    stderr.trim()
                ));
            }
            Err(err) => {
                notes.push(format!("docker system prune skipped: {err}"));
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(BroomieError::Cancelled);
    }

    let wsl_shutdown = match runner.run_step("wsl", &["--shutdown"], &[], Duration::from_secs(30)) {
        Ok((0, _, _)) => true,
        Ok((code, stdout, stderr)) => {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else {
                stdout.trim().to_string()
            };
            return Err(BroomieError::CommandFailed {
                program: "wsl".to_string(),
                reason: format!("wsl --shutdown failed with status {code}: {detail}"),
            });
        }
        Err(err) => return Err(err),
    };

    let mut compacted_vhdx_paths = Vec::new();
    let mut bytes_reclaimed_estimate = 0u64;

    for vhdx_path in targets {
        if cancel.is_cancelled() {
            return Err(BroomieError::Cancelled);
        }
        let before_size = std::fs::symlink_metadata(&vhdx_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.is_file())
            .map_or(0, |m| m.len());
        let vhdx_str = vhdx_path.to_string_lossy().into_owned();

        let opt_res = runner.run_step(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Optimize-VHD -Path $env:BROOMIE_VHDX_PATH -Mode Full",
            ],
            &[("BROOMIE_VHDX_PATH", vhdx_str.as_str())],
            Duration::from_secs(300),
        );

        let compacted_ok = match opt_res {
            Ok((0, _, _)) => true,
            _ => {
                let script = render_diskpart_compact_script(&vhdx_path)?;
                let mut tmp = tempfile::NamedTempFile::new()?;
                tmp.write_all(script.as_bytes())?;
                tmp.as_file().sync_all()?;
                let script_path = tmp.path().to_string_lossy().into_owned();
                match runner.run_step(
                    "diskpart.exe",
                    &["/s", script_path.as_str()],
                    &[],
                    Duration::from_secs(300),
                ) {
                    Ok((0, _, _)) => {
                        notes.push(format!(
                            "Compacted {} via diskpart fallback.",
                            vhdx_path.display()
                        ));
                        true
                    }
                    Ok((code, _, stderr)) => {
                        notes.push(format!(
                            "Failed compacting {} via Optimize-VHD and diskpart (exit {code}): {}",
                            vhdx_path.display(),
                            stderr.trim()
                        ));
                        false
                    }
                    Err(err) => {
                        notes.push(format!("Failed compacting {}: {err}", vhdx_path.display()));
                        false
                    }
                }
            }
        };

        if compacted_ok {
            let after_size = std::fs::symlink_metadata(&vhdx_path)
                .ok()
                .filter(|m| !m.file_type().is_symlink() && m.is_file())
                .map_or(before_size, |m| m.len());
            bytes_reclaimed_estimate =
                bytes_reclaimed_estimate.saturating_add(before_size.saturating_sub(after_size));
            compacted_vhdx_paths.push(vhdx_path);
        }
    }

    let updated_wslconfig = upsert_wslconfig_sparse_vhd(existing_wslconfig.as_deref());
    let mut sparse_vhd_enabled = parse_wslconfig_sparse_vhd(&updated_wslconfig);
    if existing_wslconfig.as_deref() != Some(updated_wslconfig.as_str()) {
        if let Err(err) = std::fs::create_dir_all(&paths.home).and_then(|()| {
            let mut tmp = tempfile::NamedTempFile::new_in(&paths.home)?;
            tmp.write_all(updated_wslconfig.as_bytes())?;
            tmp.as_file().sync_all()?;
            tmp.persist(&wslconfig_path).map_err(|e| e.error)?;
            Ok(())
        }) {
            sparse_vhd_enabled = existing_wslconfig
                .as_deref()
                .is_some_and(parse_wslconfig_sparse_vhd);
            notes.push(format!(
                "Failed updating {}: {err}",
                wslconfig_path.display()
            ));
        } else {
            notes.push(format!(
                "Enabled sparseVhd=true in {}.",
                wslconfig_path.display()
            ));
        }
    }

    Ok(WslVhdxCompactReport {
        pruned_docker,
        wsl_shutdown,
        compacted_vhdx_paths,
        bytes_reclaimed_estimate,
        sparse_vhd_enabled,
        notes,
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn vss_shadowstorage_parser_supports_german_and_french_locales() {
        let german = "\
Für Volume: (C:)\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\\n\
Schattenkopie-Speichervolume: (C:)\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\\n\
  Verwendeter Schattenkopie-Speicherbereich: 5,50 GB\n\
  Zugewiesener Schattenkopie-Speicherbereich: 12,0 GB\n\
  Maximaler Schattenkopie-Speicherbereich: UNBEGRENZT\n";
        let de_entries = parse_vss_shadowstorage_output(german);
        assert_eq!(de_entries.len(), 1);
        assert_eq!(de_entries[0].volume, "C:");
        assert!(de_entries[0].unbounded);
        assert!(de_entries[0].allocated_bytes >= 11 * 1024 * 1024 * 1024);
        assert!(build_vss_shadowstorage_recommendation(&de_entries).is_some());

        let french = "\
Pour le volume : (D:)\\\\?\\Volume{22222222-2222-2222-2222-222222222222}\\\n\
  Espace de stockage de cliché instantané utilisé : 1,00 Go\n\
  Espace de stockage de cliché instantané alloué : 2,00 Go\n\
  Espace de stockage de cliché instantané maximum : 10,00 Go\n";
        let fr_entries = parse_vss_shadowstorage_output(french);
        assert_eq!(fr_entries.len(), 1);
        assert_eq!(fr_entries[0].volume, "D:");
        assert!(!fr_entries[0].unbounded);
        assert_eq!(fr_entries[0].max_bytes, Some(10 * 1024 * 1024 * 1024));
    }
}
