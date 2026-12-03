use std::path::{Path, PathBuf};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus,
};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    MIN_TEMP_ENTRY_AGE, emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir,
    is_temp_entry_aged_at_least, make_item_id, measure_path, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

/// Windows-specific system cleaner (`%TEMP%`, CrashDumps, Delivery Optimization, Windows Update, Winget/Scoop/Choco).
pub struct WindowsSystemCleaner;

/// Pure candidate descriptor for Windows system cleaners (testable on Linux).
#[derive(Debug, Clone)]
pub struct WindowsCandidate {
    pub id_suffix: String,
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub risk: RiskLevel,
    pub method: CleanMethod,
    pub requires_elevation: Option<ElevationPlan>,
    pub notes: Option<String>,
}

/// Builds Windows system cleaner candidates from [`PlatformProfile`] and [`StandardPaths`].
pub fn collect_windows_candidates(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<WindowsCandidate> {
    if !matches!(profile.os, OsKind::Windows { .. }) {
        return Vec::new();
    }

    let needs_elev = profile.privilege != PrivilegeLevel::Administrator;
    let mut candidates = Vec::new();

    // %TEMP%
    if let Some(temp_root) = paths.expand_template("%TEMP%")
        && is_real_dir(&temp_root)
        && let Ok(entries) = std::fs::read_dir(&temp_root)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if !is_temp_entry_aged_at_least(&p, &meta, MIN_TEMP_ENTRY_AGE) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            // Chocolatey temp cache is emitted separately when PackageManager::Choco is present.
            if profile.has_pkg_manager(PackageManager::Choco)
                && name.eq_ignore_ascii_case("chocolatey")
            {
                continue;
            }
            candidates.push(WindowsCandidate {
                id_suffix: format!("temp:{name}"),
                label: format!("Windows Temp: {name}"),
                allowed_root: Some(temp_root.clone()),
                path: p,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                requires_elevation: None,
                notes: None,
            });
        }
    }

    // %LOCALAPPDATA%/CrashDumps
    if let Some(crash_dumps) = paths.expand_template("%LOCALAPPDATA%/CrashDumps")
        && std::fs::symlink_metadata(&crash_dumps).is_ok_and(|m| !m.file_type().is_symlink())
    {
        candidates.push(WindowsCandidate {
            id_suffix: "crashdumps".to_string(),
            label: "Windows User CrashDumps".to_string(),
            allowed_root: crash_dumps.parent().map(Path::to_path_buf),
            path: crash_dumps,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    // Delivery Optimization Cache
    let windir = std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let delivery_opt = windir
        .join("SoftwareDistribution")
        .join("DeliveryOptimization")
        .join("Cache");
    if delivery_opt.exists() {
        let ps_script = "Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'SoftwareDistribution\\DeliveryOptimization\\Cache') -Force -ErrorAction Stop | Remove-Item -Recurse -Force -ErrorAction Stop";
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", ps_script],
                "Clear Windows Delivery Optimization cache",
            )
        } else {
            None
        };
        candidates.push(WindowsCandidate {
            id_suffix: "delivery_optimization".to_string(),
            label: "Windows Delivery Optimization Cache".to_string(),
            allowed_root: None,
            path: delivery_opt,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    ps_script.to_string(),
                ],
            },
            requires_elevation: elevation,
            notes: Some(
                "Clears Delivery Optimization cache contents while preserving directory"
                    .to_string(),
            ),
        });
    }

    // Windows Update Download Cache
    let wu_download = windir.join("SoftwareDistribution").join("Download");
    if wu_download.exists() {
        let ps_script = "Stop-Service -Name wuauserv -Force -ErrorAction Stop; try { Get-ChildItem -LiteralPath (Join-Path $env:WINDIR 'SoftwareDistribution\\Download') -Force -ErrorAction Stop | Remove-Item -Recurse -Force -ErrorAction Stop } finally { Start-Service -Name wuauserv }";
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", ps_script],
                "Clear Windows Update download cache",
            )
        } else {
            None
        };
        candidates.push(WindowsCandidate {
            id_suffix: "windows_update".to_string(),
            label: "Windows Update Download Cache".to_string(),
            allowed_root: None,
            path: wu_download,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    ps_script.to_string(),
                ],
            },
            requires_elevation: elevation,
            notes: Some(
                "Stops wuauserv, clears Download contents, and restarts wuauserv".to_string(),
            ),
        });
    }

    // Winget cache
    if profile.has_pkg_manager(PackageManager::Winget)
        && let Some(winget_cache) = paths.expand_template(
            "%LOCALAPPDATA%/Packages/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe/LocalCache",
        )
        && winget_cache.exists()
    {
        candidates.push(WindowsCandidate {
            id_suffix: "winget".to_string(),
            label: "Winget Local Cache".to_string(),
            allowed_root: winget_cache.parent().map(Path::to_path_buf),
            path: winget_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    // Scoop cache
    if let Some(scoop_cache) = paths.expand_template("~/scoop/cache")
        && (profile.has_pkg_manager(PackageManager::Scoop) || scoop_cache.exists())
        && scoop_cache.exists()
    {
        candidates.push(WindowsCandidate {
            id_suffix: "scoop".to_string(),
            label: "Scoop Package Cache".to_string(),
            allowed_root: scoop_cache.parent().map(Path::to_path_buf),
            path: scoop_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    // Chocolatey cache / logs
    if profile.has_pkg_manager(PackageManager::Choco)
        && let Some(choco_temp) = paths.expand_template("%TEMP%/chocolatey")
        && choco_temp.exists()
    {
        candidates.push(WindowsCandidate {
            id_suffix: "choco".to_string(),
            label: "Chocolatey Temp Cache".to_string(),
            allowed_root: choco_temp.parent().map(Path::to_path_buf),
            path: choco_temp,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            notes: None,
        });
    }

    candidates
}

#[async_trait]
impl CleanerModule for WindowsSystemCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "system.windows".to_string(),
            name: "Windows System & Package Caches".to_string(),
            description:
                "%TEMP%, CrashDumps, Delivery Optimization, Windows Update, and Winget/Scoop/Choco caches"
                    .to_string(),
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        match &profile.os {
            OsKind::Windows { .. } => SupportStatus::Supported,
            _ => SupportStatus::Unavailable {
                reason: "Windows system cleaner only applies on Windows".to_string(),
            },
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }

        let profile = ctx.profile.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let candidates = collect_windows_candidates(&profile, &paths);
            let mut items = Vec::new();
            let mut total_files = 0u64;
            let mut total_bytes = 0u64;

            for cand in candidates {
                if cancel_bg.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                if is_excluded(&cand.path, &excludes)
                    || (matches!(cand.method, CleanMethod::FileDelete)
                        && is_protected_cleaner_target(&cand.path))
                {
                    continue;
                }

                let (size_bytes, file_count) = measure_path(&cand.path, &cancel_bg)?;
                let permission_gated =
                    cand.requires_elevation.is_some() && std::fs::read_dir(&cand.path).is_err();

                if size_bytes == 0 && file_count == 0 && !permission_gated {
                    continue;
                }

                let file_count = if file_count == 0 && permission_gated {
                    1
                } else {
                    file_count
                };

                total_files = total_files.saturating_add(file_count);
                total_bytes = total_bytes.saturating_add(size_bytes);

                let selected_by_default =
                    cand.requires_elevation.is_none() && cand.risk == RiskLevel::Safe;

                items.push(CleanItem {
                    id: make_item_id("system.windows", &cand.id_suffix),
                    cleaner_id: "system.windows".to_string(),
                    label: cand.label,
                    path: cand.path,
                    allowed_root: cand.allowed_root,
                    size_bytes,
                    file_count,
                    category: CleanerCategory::System,
                    risk: cand.risk,
                    method: cand.method,
                    selected_by_default,
                    requires_elevation: cand.requires_elevation,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: cand.notes,
                });
            }

            Ok((items, total_files, total_bytes))
        })
        .await?;

        if total_files > 0 || total_bytes > 0 {
            emit_progress(ctx, "system.windows", total_files, total_bytes);
        }

        Ok(items)
    }
}
