use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    MIN_TEMP_ENTRY_AGE, ProtectedScanContext, emit_progress, is_excluded,
    is_protected_cleaner_target, is_real_dir, is_temp_entry_aged_at_least, make_item_id,
    measure_dir_if_safe_for_clean, measure_path, run_blocking_scan,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const GPU_SHADER_STALE_AGE: Duration = Duration::from_secs(14 * 86_400);
const DISM_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Windows-specific system cleaner (`%TEMP%`, CrashDumps, GPU shader caches, Delivery
/// Optimization, Windows Update, `Windows.old`, and Winget/Scoop/Choco).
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
    pub selected_by_default: bool,
    pub requires_elevation: Option<ElevationPlan>,
    pub notes: Option<String>,
}

/// Parsed output from `DISM /Online /Cleanup-Image /AnalyzeComponentStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSxSComponentStoreInfo {
    pub explorer_reported_bytes: Option<u64>,
    pub actual_bytes: Option<u64>,
    pub shared_with_windows_bytes: Option<u64>,
    pub backups_and_disabled_features_bytes: Option<u64>,
    pub cache_and_temp_bytes: Option<u64>,
    pub reclaimable_bytes: u64,
    pub reclaimable_packages: Option<u32>,
    pub cleanup_recommended: bool,
    pub last_cleanup: Option<String>,
}

/// Parses `DISM /Online /Cleanup-Image /AnalyzeComponentStore` stdout into structured
/// [`WinSxSComponentStoreInfo`]. Returns `None` if no recognized WinSxS fields are present.
#[must_use]
pub fn parse_dism_component_store_output(output: &str) -> Option<WinSxSComponentStoreInfo> {
    let mut explorer_reported_bytes = None;
    let mut actual_bytes = None;
    let mut shared_with_windows_bytes = None;
    let mut backups_and_disabled_features_bytes = None;
    let mut cache_and_temp_bytes = None;
    let mut reclaimable_packages = None;
    let mut cleanup_recommended = false;
    let mut last_cleanup = None;
    let mut saw_any = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();

        if key.contains("windows explorer reported size of component store") {
            explorer_reported_bytes = parse_dism_byte_size(val);
            saw_any |= explorer_reported_bytes.is_some();
        } else if key.contains("actual size of component store") {
            actual_bytes = parse_dism_byte_size(val);
            saw_any |= actual_bytes.is_some();
        } else if key.contains("shared with windows") {
            shared_with_windows_bytes = parse_dism_byte_size(val);
            saw_any |= shared_with_windows_bytes.is_some();
        } else if key.contains("backups and disabled features") {
            backups_and_disabled_features_bytes = parse_dism_byte_size(val);
            saw_any |= backups_and_disabled_features_bytes.is_some();
        } else if key.contains("cache and temporary data") {
            cache_and_temp_bytes = parse_dism_byte_size(val);
            saw_any |= cache_and_temp_bytes.is_some();
        } else if key.contains("number of reclaimable packages") {
            reclaimable_packages = val.split_whitespace().next().and_then(|t| t.parse().ok());
            saw_any |= reclaimable_packages.is_some();
        } else if key.contains("component store cleanup recommended") {
            let lower_val = val.to_ascii_lowercase();
            cleanup_recommended = lower_val.starts_with("yes") || lower_val.starts_with("true");
            saw_any = true;
        } else if key.contains("date of last cleanup") && !val.is_empty() {
            last_cleanup = Some(val.to_string());
            saw_any = true;
        }
    }

    if !saw_any {
        return None;
    }

    let reclaimable_bytes = backups_and_disabled_features_bytes
        .unwrap_or(0)
        .saturating_add(cache_and_temp_bytes.unwrap_or(0));

    Some(WinSxSComponentStoreInfo {
        explorer_reported_bytes,
        actual_bytes,
        shared_with_windows_bytes,
        backups_and_disabled_features_bytes,
        cache_and_temp_bytes,
        reclaimable_bytes,
        reclaimable_packages,
        cleanup_recommended,
        last_cleanup,
    })
}

fn parse_dism_byte_size(raw: &str) -> Option<u64> {
    let mut tokens = raw.split_whitespace();
    let num_str = tokens.next()?.replace(',', ".");
    let unit = tokens.next().unwrap_or("b").to_ascii_lowercase();
    let num: f64 = num_str.parse().ok()?;
    if !num.is_finite() || num < 0.0 {
        return None;
    }
    let mult: f64 = match unit.as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" | "kib" => 1024.0,
        "mb" | "mib" => 1024.0 * 1024.0,
        "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult).round() as u64)
}

/// Runs a bounded read-only `DISM /Online /Cleanup-Image /AnalyzeComponentStore` probe on
/// Windows and parses its output. Returns `None` on non-Windows hosts or if DISM fails/times out.
#[must_use]
pub fn probe_winsxs_component_store(profile: &PlatformProfile) -> Option<WinSxSComponentStoreInfo> {
    if !matches!(profile.os, OsKind::Windows { .. }) {
        return None;
    }

    let mut child = Command::new("dism.exe")
        .args(["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + DISM_PROBE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let output = child.wait_with_output().ok()?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                return parse_dism_component_store_output(&stdout);
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Err(err) = child.kill() {
                        tracing::debug!(error = %err, "failed to kill timed-out dism process");
                    }
                    if let Err(err) = child.wait() {
                        tracing::debug!(error = %err, "failed to reap timed-out dism process");
                    }
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                if let Err(err) = child.kill() {
                    tracing::debug!(error = %err, "failed to kill dism process after wait error");
                }
                if let Err(err) = child.wait() {
                    tracing::debug!(error = %err, "failed to reap dism process after wait error");
                }
                return None;
            }
        }
    }
}

/// Normalizes a Windows drive root such as `"C:"` or `"C:\\"` into an absolute root path.
pub(crate) fn normalize_windows_drive_root(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.ends_with(':') {
        PathBuf::from(format!("{trimmed}\\"))
    } else {
        PathBuf::from(trimmed)
    }
}

fn default_windir() -> PathBuf {
    std::env::var_os("WINDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

fn default_system_drive() -> PathBuf {
    std::env::var_os("SystemDrive")
        .map(|v| normalize_windows_drive_root(&v.to_string_lossy()))
        .unwrap_or_else(|| PathBuf::from(r"C:\"))
}

/// Builds Windows system cleaner candidates from [`PlatformProfile`] and [`StandardPaths`].
pub fn collect_windows_candidates(
    profile: &PlatformProfile,
    paths: &StandardPaths,
) -> Vec<WindowsCandidate> {
    collect_windows_candidates_with_roots(
        profile,
        paths,
        &default_windir(),
        &default_system_drive(),
    )
}

/// Builds Windows system cleaner candidates with explicit `windir` and `system_drive` roots
/// (enables deterministic unit testing without mutating process-wide environment variables).
pub fn collect_windows_candidates_with_roots(
    profile: &PlatformProfile,
    paths: &StandardPaths,
    windir: &Path,
    system_drive: &Path,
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
                selected_by_default: true,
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
            selected_by_default: true,
            requires_elevation: None,
            notes: None,
        });
    }

    // GPU Shader Caches (NVIDIA, AMD, Intel, DirectX)
    let gpu_shader_specs: &[(&str, &str, &str)] = &[
        (
            "gpu_shader:nvidia_dxcache",
            "NVIDIA DXCache Shader Cache",
            "%LOCALAPPDATA%/NVIDIA/DXCache",
        ),
        (
            "gpu_shader:nvidia_glcache",
            "NVIDIA GLCache Shader Cache",
            "%LOCALAPPDATA%/NVIDIA/GLCache",
        ),
        (
            "gpu_shader:nvidia_optixcache",
            "NVIDIA OptiX Shader Cache",
            "%LOCALAPPDATA%/NVIDIA/OptixCache",
        ),
        (
            "gpu_shader:amd_dxcache",
            "AMD DxCache Shader Cache",
            "%LOCALAPPDATA%/AMD/DxCache",
        ),
        (
            "gpu_shader:amd_glcache",
            "AMD GLCache Shader Cache",
            "%LOCALAPPDATA%/AMD/GLCache",
        ),
        (
            "gpu_shader:intel_shadercache",
            "Intel Shader Cache",
            "%LOCALAPPDATA%/Intel/ShaderCache",
        ),
        (
            "gpu_shader:directx_d3dscache",
            "DirectX Shader Cache (D3DSCache)",
            "%LOCALAPPDATA%/D3DSCache",
        ),
    ];

    for &(id_suffix, label, template) in gpu_shader_specs {
        if let Some(shader_dir) = paths.expand_template(template)
            && is_real_dir(&shader_dir)
        {
            let stale = std::fs::symlink_metadata(&shader_dir)
                .is_ok_and(|m| is_temp_entry_aged_at_least(&shader_dir, &m, GPU_SHADER_STALE_AGE));
            candidates.push(WindowsCandidate {
                id_suffix: id_suffix.to_string(),
                label: label.to_string(),
                allowed_root: shader_dir.parent().map(Path::to_path_buf),
                path: shader_dir,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: stale,
                requires_elevation: None,
                notes: Some(
                    "Compiled GPU shaders regenerate automatically on launch; selected by default only when >= 14 days stale to avoid shader-compile stutter"
                        .to_string(),
                ),
            });
        }
    }

    // Delivery Optimization Cache (legacy SoftwareDistribution + modern NetworkService)
    let delivery_opt_legacy = windir
        .join("SoftwareDistribution")
        .join("DeliveryOptimization")
        .join("Cache");
    if delivery_opt_legacy.exists() {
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
            path: delivery_opt_legacy,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    ps_script.to_string(),
                ],
            },
            selected_by_default: elevation.is_none(),
            requires_elevation: elevation,
            notes: Some(
                "Clears Delivery Optimization cache contents while preserving directory"
                    .to_string(),
            ),
        });
    }

    let delivery_opt_service = windir
        .join("ServiceProfiles")
        .join("NetworkService")
        .join("AppData")
        .join("Local")
        .join("Microsoft")
        .join("Windows")
        .join("DeliveryOptimization")
        .join("Cache");
    if delivery_opt_service.exists() {
        let ps_script = "$p = Join-Path $env:WINDIR 'ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache'; Stop-Service -Name dosvc -Force -ErrorAction SilentlyContinue; try { if (Test-Path -LiteralPath $p) { Get-ChildItem -LiteralPath $p -Force -ErrorAction Stop | Remove-Item -Recurse -Force -ErrorAction Stop } } finally { Start-Service -Name dosvc -ErrorAction SilentlyContinue }";
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", ps_script],
                "Clear Windows Delivery Optimization service cache",
            )
        } else {
            None
        };
        candidates.push(WindowsCandidate {
            id_suffix: "delivery_optimization_service".to_string(),
            label: "Windows Delivery Optimization Cache (NetworkService)".to_string(),
            allowed_root: None,
            path: delivery_opt_service,
            risk: RiskLevel::Safe,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    ps_script.to_string(),
                ],
            },
            selected_by_default: elevation.is_none(),
            requires_elevation: elevation,
            notes: Some(
                "Stops dosvc, clears NetworkService Delivery Optimization cache contents, and restarts dosvc"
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
            selected_by_default: false,
            requires_elevation: elevation,
            notes: Some(
                "Stops wuauserv, clears Download contents, and restarts wuauserv".to_string(),
            ),
        });
    }

    // Windows.old Previous Windows Installation (Caution, elevation-gated, never auto-selected)
    let windows_old = system_drive.join("Windows.old");
    if is_real_dir(&windows_old) {
        let ps_script = "$root = if ($env:SystemDrive.EndsWith(':')) { $env:SystemDrive + '\\' } else { $env:SystemDrive }; $p = Join-Path $root 'Windows.old'; if (Test-Path -LiteralPath $p) { takeown /F $p /R /D Y | Out-Null; icacls $p /grant Administrators:F /T /C /Q | Out-Null; Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop }";
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", ps_script],
                "Remove previous Windows installation (Windows.old)",
            )
        } else {
            None
        };
        candidates.push(WindowsCandidate {
            id_suffix: "windows_old".to_string(),
            label: "Previous Windows Installation (Windows.old)".to_string(),
            allowed_root: None,
            path: windows_old,
            risk: RiskLevel::Caution,
            method: CleanMethod::CliCommand {
                program: "powershell".to_string(),
                args: vec![
                    "-NoProfile".to_string(),
                    "-Command".to_string(),
                    ps_script.to_string(),
                ],
            },
            selected_by_default: false,
            requires_elevation: elevation,
            notes: Some(
                "Removes the previous Windows installation backup; deleting Windows.old prevents rolling back the Windows upgrade."
                    .to_string(),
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
            selected_by_default: true,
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
            selected_by_default: true,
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
            selected_by_default: true,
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
                "%TEMP%, CrashDumps, GPU shader caches, Delivery Optimization, Windows Update, Windows.old, and Winget/Scoop/Choco caches"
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
            let protected_ctx = ProtectedScanContext::for_paths(&paths);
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

                let (size_bytes, file_count) = if matches!(cand.method, CleanMethod::FileDelete) {
                    let Some(measured) =
                        measure_dir_if_safe_for_clean(&cand.path, &protected_ctx, &cancel_bg)?
                    else {
                        continue;
                    };
                    measured
                } else {
                    measure_path(&cand.path, &cancel_bg)?
                };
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

                let selected_by_default = cand.selected_by_default
                    && cand.requires_elevation.is_none()
                    && cand.risk == RiskLevel::Safe;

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
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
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
