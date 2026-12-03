use std::path::{Path, PathBuf};

use broomie_cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind, discover_vm_disk_images};
use broomie_platform::{OsKind, PlatformProfile};

use super::{
    OptimizationAction, OptimizationCategory, OptimizationRecommendation, OptimizationRisk,
    OptimizationRule, OptimizationSeverity, OptimizationSummary, OptimizeContext, PROBE_TIMEOUT,
    TEN_GIB, elevation_if_user, format_gib, format_mib, has_in_path, probe_command_output,
};

const WINDOWS_EXPLORER_CACHE_THRESHOLD_BYTES: u64 = 200 * 1024 * 1024;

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
