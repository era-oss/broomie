use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, OsKind, PackageManager, PlatformProfile, PrivilegeLevel, StandardPaths,
    SupportStatus, run_command_bounded,
};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;
use crate::fs_util::{
    MIN_TEMP_ENTRY_AGE, emit_progress, is_excluded, is_protected_cleaner_target, is_real_dir,
    is_symlink_or_reparse_point, is_temp_entry_aged_at_least, list_processes_blocking_safe,
    make_item_id, matching_process_pids, measure_dir_if_safe_for_clean, measure_path,
    run_blocking_scan, shared_protected_scan_context,
};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, RiskLevel, ScanContext,
};

const GPU_SHADER_STALE_AGE: Duration = Duration::from_secs(14 * 86_400);
const DISM_PROBE_TIMEOUT: Duration = Duration::from_secs(15);

fn build_reparse_safe_ps_clear_script(
    path_expr: &str,
    remove_self: bool,
    take_admin_acl: bool,
    service_name: Option<&str>,
    stop_error_action_stop: bool,
) -> String {
    let remove_self_ps = if remove_self { "$true" } else { "$false" };
    let take_acl_ps = if take_admin_acl { "$true" } else { "$false" };
    let clear_fn = "$rp=[System.IO.FileAttributes]::ReparsePoint;$ro=[System.IO.FileAttributes]::ReadOnly;\
$grantAcl={param([string]$ip) & icacls $ip /setowner '*S-1-5-32-544' /L /C /Q | Out-Null; & icacls $ip /grant '*S-1-5-32-544:(F)' /L /C /Q | Out-Null};\
$unlinkFile={param([string]$fp) try{$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}catch{if($takeAcl){& $grantAcl $fp;$a=[System.IO.File]::GetAttributes($fp);if(($a -band $rp) -eq 0){[System.IO.File]::SetAttributes($fp,[System.IO.FileAttributes]::Normal)};[System.IO.File]::Delete($fp)}else{throw}}};\
$unlinkDir={param([string]$dp) try{$a=[System.IO.File]::GetAttributes($dp);if(($a -band $rp) -eq 0 -and ($a -band $ro) -ne 0){[System.IO.File]::SetAttributes($dp,[System.IO.FileAttributes]::Directory)};[System.IO.Directory]::Delete($dp,$false)}catch{if($takeAcl){& $grantAcl $dp;[System.IO.Directory]::Delete($dp,$false)}else{throw}}};\
$clearTree={param([string]$target,[bool]$remSelf,[bool]$takeAcl) if(-not (Test-Path -LiteralPath $target)){return};if(([System.IO.File]::GetAttributes($target) -band $rp) -ne 0){throw \"Refusing reparse-point root: $target\"};$stk=New-Object System.Collections.Generic.Stack[string];$post=New-Object System.Collections.Generic.Stack[string];$stk.Push($target);while($stk.Count -gt 0){$cur=$stk.Pop();if(([System.IO.File]::GetAttributes($cur) -band $rp) -ne 0){continue};if($cur -ne $target -or $remSelf){$post.Push($cur)};$di=New-Object System.IO.DirectoryInfo($cur);try{$entries=$di.GetFileSystemInfos()}catch{if($takeAcl){& $grantAcl $cur;$entries=$di.GetFileSystemInfos()}else{throw}};foreach($e in $entries){if(($e.Attributes -band $rp) -ne 0){if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){& $unlinkDir $e.FullName}else{& $unlinkFile $e.FullName};continue};if(($e.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0){$stk.Push($e.FullName)}else{& $unlinkFile $e.FullName}}};while($post.Count -gt 0){& $unlinkDir $post.Pop()}};";

    match service_name {
        Some(svc) => {
            let stop_ea = if stop_error_action_stop {
                "Stop"
            } else {
                "SilentlyContinue"
            };
            format!(
                "{clear_fn} {path_expr}; Stop-Service -Name '{svc}' -Force -ErrorAction {stop_ea}; try {{ & $clearTree $p {remove_self_ps} {take_acl_ps} }} finally {{ Start-Service -Name '{svc}' -ErrorAction SilentlyContinue }}"
            )
        }
        None => format!("{clear_fn} {path_expr}; & $clearTree $p {remove_self_ps} {take_acl_ps}"),
    }
}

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
    pub guard_process_names: Vec<String>,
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
            reclaimable_packages = val
                .split_whitespace()
                .next()
                .and_then(|t| t.replace(',', "").parse().ok());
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
    let num_token = tokens.next()?;
    let normalized = normalize_locale_number(num_token);
    let unit = tokens.next().unwrap_or("b").to_ascii_lowercase();
    let num: f64 = normalized.parse().ok()?;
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

fn is_thousands_grouped(s: &str, sep: char) -> bool {
    let mut parts = s.split(sep);
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || first.len() > 3 || !first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    !rest.is_empty()
        && rest
            .iter()
            .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit()))
}

fn normalize_locale_number(raw: &str) -> String {
    let trimmed = raw.trim();
    match (trimmed.rfind('.'), trimmed.rfind(',')) {
        (Some(dot_pos), Some(comma_pos)) => {
            if dot_pos > comma_pos {
                // English thousands comma + dot decimal: `1,234.50`
                trimmed.replace(',', "")
            } else {
                // European thousands dot + comma decimal: `1.234,50`
                trimmed.replace('.', "").replace(',', ".")
            }
        }
        (None, Some(_)) => {
            if is_thousands_grouped(trimmed, ',') {
                trimmed.replace(',', "")
            } else {
                trimmed.replace(',', ".")
            }
        }
        (Some(_), None) => {
            if trimmed.matches('.').count() > 1 && is_thousands_grouped(trimmed, '.') {
                trimmed.replace('.', "")
            } else {
                trimmed.to_string()
            }
        }
        (None, None) => trimmed.to_string(),
    }
}

/// Runs a bounded read-only `DISM /English /Online /Cleanup-Image /AnalyzeComponentStore` probe
/// on Windows (Administrator only) and parses its output. Returns `None` on non-Windows hosts,
/// unprivileged sessions, or if DISM fails/times out.
#[must_use]
pub fn probe_winsxs_component_store(profile: &PlatformProfile) -> Option<WinSxSComponentStoreInfo> {
    if !matches!(profile.os, OsKind::Windows { .. })
        || profile.privilege != PrivilegeLevel::Administrator
    {
        return None;
    }

    let output = run_command_bounded(
        "dism.exe",
        &[
            "/English",
            "/Online",
            "/Cleanup-Image",
            "/AnalyzeComponentStore",
        ],
        &[],
        DISM_PROBE_TIMEOUT,
        512 * 1024,
    )
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_dism_component_store_output(&stdout)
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
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if is_symlink_or_reparse_point(&meta) {
                continue;
            }
            let p = entry.path();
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
                guard_process_names: Vec::new(),
                notes: None,
            });
        }
    }

    // %LOCALAPPDATA%/CrashDumps
    if let Some(crash_dumps) = paths.expand_template("%LOCALAPPDATA%/CrashDumps")
        && std::fs::symlink_metadata(&crash_dumps).is_ok_and(|m| !is_symlink_or_reparse_point(&m))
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
            guard_process_names: Vec::new(),
            notes: None,
        });
    }

    // Windows Error Reporting (WER): User ReportQueue / ReportArchive
    for (id_suffix, label, template) in [
        (
            "wer:user_report_queue",
            "Windows Error Reporting Queue (User)",
            "%LOCALAPPDATA%/Microsoft/Windows/WER/ReportQueue",
        ),
        (
            "wer:user_report_archive",
            "Windows Error Reporting Archive (User)",
            "%LOCALAPPDATA%/Microsoft/Windows/WER/ReportArchive",
        ),
    ] {
        if let Some(wer_dir) = paths.expand_template(template)
            && is_real_dir(&wer_dir)
        {
            candidates.push(WindowsCandidate {
                id_suffix: id_suffix.to_string(),
                label: label.to_string(),
                allowed_root: wer_dir.parent().map(Path::to_path_buf),
                path: wer_dir,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                guard_process_names: Vec::new(),
                notes: Some("Windows Error Reporting crash/diagnostic report payloads".to_string()),
            });
        }
    }

    // System-wide WER ReportQueue / ReportArchive under ProgramData
    for (id_suffix, label, sub) in [
        (
            "wer:system_report_queue",
            "Windows Error Reporting Queue (System)",
            "ReportQueue",
        ),
        (
            "wer:system_report_archive",
            "Windows Error Reporting Archive (System)",
            "ReportArchive",
        ),
    ] {
        let wer_dir = system_drive
            .join("ProgramData")
            .join("Microsoft")
            .join("Windows")
            .join("WER")
            .join(sub);
        if is_real_dir(&wer_dir) {
            let path_expr = format!(
                "$root = if ($env:ProgramData) {{ $env:ProgramData }} else {{ Join-Path $env:SystemDrive 'ProgramData' }}; $p = Join-Path $root 'Microsoft\\Windows\\WER\\{sub}'"
            );
            let ps_script =
                build_reparse_safe_ps_clear_script(&path_expr, false, false, None, false);
            let elevation = if needs_elev {
                ElevationPlan::for_command(
                    profile,
                    "powershell",
                    &["-NoProfile", "-Command", &ps_script],
                    format!("Clear system Windows Error Reporting {sub}"),
                )
            } else {
                None
            };
            candidates.push(WindowsCandidate {
                id_suffix: id_suffix.to_string(),
                label: label.to_string(),
                allowed_root: None,
                path: wer_dir,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "powershell".to_string(),
                    args: vec!["-NoProfile".to_string(), "-Command".to_string(), ps_script],
                },
                selected_by_default: elevation.is_none(),
                requires_elevation: elevation,
                guard_process_names: Vec::new(),
                notes: Some(format!(
                    "Clears system-wide WER {sub} payloads safely without following NTFS junctions"
                )),
            });
        }
    }

    // Windows Explorer thumbcache_*.db & iconcache_*.db
    if let Some(explorer_dir) = paths.expand_template("%LOCALAPPDATA%/Microsoft/Windows/Explorer")
        && is_real_dir(&explorer_dir)
        && let Ok(entries) = std::fs::read_dir(&explorer_dir)
    {
        let mut cache_files: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let p = entry.path();
                let meta = std::fs::symlink_metadata(&p).ok()?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return None;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let lower = name.to_ascii_lowercase();
                if (lower.starts_with("thumbcache_") || lower.starts_with("iconcache_"))
                    && lower.ends_with(".db")
                {
                    Some((name, p))
                } else {
                    None
                }
            })
            .collect();
        cache_files.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in cache_files {
            candidates.push(WindowsCandidate {
                id_suffix: format!("explorer_cache:{name}"),
                label: format!("Windows Explorer Cache: {name}"),
                allowed_root: Some(explorer_dir.clone()),
                path,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                guard_process_names: vec!["explorer".to_string(), "explorer.exe".to_string()],
                notes: Some(
                    "Explorer thumbnail/icon cache DB; regenerated automatically (actively locked by explorer.exe during desktop sessions)"
                        .to_string(),
                ),
            });
        }
    }

    // Windows FontCache (LocalService FontCache service directory + optional user FontCache)
    let font_cache_service = windir
        .join("ServiceProfiles")
        .join("LocalService")
        .join("AppData")
        .join("Local")
        .join("FontCache");
    if is_real_dir(&font_cache_service) {
        let ps_script = build_reparse_safe_ps_clear_script(
            "$p = Join-Path $env:WINDIR 'ServiceProfiles\\LocalService\\AppData\\Local\\FontCache'",
            false,
            false,
            Some("FontCache"),
            false,
        );
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", &ps_script],
                "Clear Windows FontCache service cache",
            )
        } else {
            None
        };
        candidates.push(WindowsCandidate {
            id_suffix: "fontcache_service".to_string(),
            label: "Windows Font Cache (FontCache Service)".to_string(),
            allowed_root: None,
            path: font_cache_service,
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
            guard_process_names: Vec::new(),
            notes: Some(
                "Stops FontCache service, clears cached font glyph/metric files without following junctions, and restarts FontCache (installed fonts are untouched)"
                    .to_string(),
            ),
        });
    }

    if let Some(user_font_cache) = paths.expand_template("%LOCALAPPDATA%/FontCache")
        && is_real_dir(&user_font_cache)
    {
        candidates.push(WindowsCandidate {
            id_suffix: "fontcache_user".to_string(),
            label: "Windows User Font Cache".to_string(),
            allowed_root: user_font_cache.parent().map(Path::to_path_buf),
            path: user_font_cache,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            guard_process_names: Vec::new(),
            notes: Some(
                "Regenerable per-user Windows font cache (installed fonts are untouched)"
                    .to_string(),
            ),
        });
    }

    // GPU Shader Caches (NVIDIA legacy + modern LocalLow, AMD, Intel, DirectX)
    let gpu_shader_specs: &[(&str, &str, &[&str])] = &[
        (
            "gpu_shader:nvidia_dxcache",
            "NVIDIA DXCache Shader Cache",
            &["%LOCALAPPDATA%/NVIDIA/DXCache"],
        ),
        (
            "gpu_shader:nvidia_glcache",
            "NVIDIA GLCache Shader Cache",
            &["%LOCALAPPDATA%/NVIDIA/GLCache"],
        ),
        (
            "gpu_shader:nvidia_optixcache",
            "NVIDIA OptiX Shader Cache",
            &["%LOCALAPPDATA%/NVIDIA/OptixCache"],
        ),
        (
            "gpu_shader:nvidia_dxcache_locallow",
            "NVIDIA DXCache Shader Cache (LocalLow)",
            &[
                "%LOCALAPPDATA%Low/NVIDIA/DXCache",
                "%USERPROFILE%/AppData/LocalLow/NVIDIA/DXCache",
            ],
        ),
        (
            "gpu_shader:nvidia_glcache_locallow",
            "NVIDIA GLCache Shader Cache (LocalLow)",
            &[
                "%LOCALAPPDATA%Low/NVIDIA/GLCache",
                "%USERPROFILE%/AppData/LocalLow/NVIDIA/GLCache",
            ],
        ),
        (
            "gpu_shader:nvidia_optixcache_locallow",
            "NVIDIA OptiX Shader Cache (LocalLow)",
            &[
                "%LOCALAPPDATA%Low/NVIDIA/OptixCache",
                "%USERPROFILE%/AppData/LocalLow/NVIDIA/OptixCache",
            ],
        ),
        (
            "gpu_shader:amd_dxcache",
            "AMD DxCache Shader Cache",
            &["%LOCALAPPDATA%/AMD/DxCache"],
        ),
        (
            "gpu_shader:amd_glcache",
            "AMD GLCache Shader Cache",
            &["%LOCALAPPDATA%/AMD/GLCache"],
        ),
        (
            "gpu_shader:intel_shadercache",
            "Intel Shader Cache",
            &["%LOCALAPPDATA%/Intel/ShaderCache"],
        ),
        (
            "gpu_shader:directx_d3dscache",
            "DirectX Shader Cache (D3DSCache)",
            &["%LOCALAPPDATA%/D3DSCache"],
        ),
    ];

    let mut seen_shader_dirs = std::collections::HashSet::new();
    for &(id_suffix, label, templates) in gpu_shader_specs {
        for &template in templates {
            if let Some(shader_dir) = paths.expand_template(template)
                && is_real_dir(&shader_dir)
                && seen_shader_dirs.insert(shader_dir.clone())
            {
                let stale = std::fs::symlink_metadata(&shader_dir).is_ok_and(|m| {
                    is_temp_entry_aged_at_least(&shader_dir, &m, GPU_SHADER_STALE_AGE)
                });
                candidates.push(WindowsCandidate {
                    id_suffix: id_suffix.to_string(),
                    label: label.to_string(),
                    allowed_root: shader_dir.parent().map(Path::to_path_buf),
                    path: shader_dir,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: stale,
                    requires_elevation: None,
                    guard_process_names: Vec::new(),
                    notes: Some(
                        "Compiled GPU shaders regenerate automatically on launch; selected by default only when >= 14 days stale to avoid shader-compile stutter"
                            .to_string(),
                    ),
                });
                break;
            }
        }
    }

    // Delivery Optimization Cache (legacy SoftwareDistribution + modern NetworkService)
    let delivery_opt_legacy = windir
        .join("SoftwareDistribution")
        .join("DeliveryOptimization")
        .join("Cache");
    if is_real_dir(&delivery_opt_legacy) {
        let ps_script = build_reparse_safe_ps_clear_script(
            "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\DeliveryOptimization\\Cache'",
            false,
            false,
            None,
            false,
        );
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", &ps_script],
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
            guard_process_names: Vec::new(),
            notes: Some(
                "Clears Delivery Optimization cache contents without following NTFS junctions"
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
    if is_real_dir(&delivery_opt_service) {
        let ps_script = build_reparse_safe_ps_clear_script(
            "$p = Join-Path $env:WINDIR 'ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache'",
            false,
            false,
            Some("dosvc"),
            false,
        );
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", &ps_script],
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
            guard_process_names: Vec::new(),
            notes: Some(
                "Stops dosvc, clears NetworkService Delivery Optimization cache contents safely, and restarts dosvc"
                    .to_string(),
            ),
        });
    }

    // Windows Update Download Cache
    let wu_download = windir.join("SoftwareDistribution").join("Download");
    if is_real_dir(&wu_download) {
        let ps_script = build_reparse_safe_ps_clear_script(
            "$p = Join-Path $env:WINDIR 'SoftwareDistribution\\Download'",
            false,
            false,
            Some("wuauserv"),
            true,
        );
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", &ps_script],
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
            guard_process_names: Vec::new(),
            notes: Some(
                "Stops wuauserv, clears Download contents without following junctions, and restarts wuauserv"
                    .to_string(),
            ),
        });
    }

    // Windows.old Previous Windows Installation (Caution, elevation-gated, never auto-selected)
    let windows_old = system_drive.join("Windows.old");
    if is_real_dir(&windows_old) {
        let ps_script = build_reparse_safe_ps_clear_script(
            "$root = if ($env:SystemDrive.EndsWith(':')) { $env:SystemDrive + '\\' } else { $env:SystemDrive }; $p = Join-Path $root 'Windows.old'",
            true,
            true,
            None,
            false,
        );
        let elevation = if needs_elev {
            ElevationPlan::for_command(
                profile,
                "powershell",
                &["-NoProfile", "-Command", &ps_script],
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
            guard_process_names: Vec::new(),
            notes: Some(
                "Removes the previous Windows installation backup safely without following junctions; deleting Windows.old prevents rolling back the Windows upgrade."
                    .to_string(),
            ),
        });
    }

    // Winget cache
    if profile.has_pkg_manager(PackageManager::Winget)
        && let Some(winget_cache) = paths.expand_template(
            "%LOCALAPPDATA%/Packages/Microsoft.DesktopAppInstaller_8wekyb3d8bbwe/LocalCache",
        )
        && is_real_dir(&winget_cache)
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
            guard_process_names: Vec::new(),
            notes: None,
        });
    }

    // Scoop cache
    if let Some(scoop_cache) = paths.expand_template("~/scoop/cache")
        && is_real_dir(&scoop_cache)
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
            guard_process_names: Vec::new(),
            notes: None,
        });
    }

    // Scoop old versions (`~/scoop/apps/<app>/<old_ver>` preserving `current` and newest)
    candidates.extend(collect_scoop_old_version_candidates(paths));

    // Windows Installer `$PatchCache$` (`%WINDIR%\Installer\$PatchCache$`)
    if let Some(patch_cand) = collect_windows_patchcache_candidate(profile, windir) {
        candidates.push(patch_cand);
    }

    // Chocolatey cache / logs (%TEMP%/chocolatey and C:\ProgramData\chocolatey\{logs,cache})
    if profile.has_pkg_manager(PackageManager::Choco) {
        if let Some(choco_temp) = paths.expand_template("%TEMP%/chocolatey")
            && is_real_dir(&choco_temp)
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
                guard_process_names: Vec::new(),
                notes: None,
            });
        }

        let choco_programdata = system_drive.join("ProgramData").join("chocolatey");
        for (sub, suffix, label, notes) in [
            (
                "logs",
                "choco_programdata_logs",
                "Chocolatey ProgramData Logs",
                "Chocolatey installation and upgrade logs under ProgramData (preserves bin/lib/tools)",
            ),
            (
                "cache",
                "choco_programdata_cache",
                "Chocolatey ProgramData Cache",
                "Chocolatey download cache under ProgramData (preserves bin/lib/tools)",
            ),
        ] {
            let dir = choco_programdata.join(sub);
            if is_real_dir(&dir) {
                candidates.push(WindowsCandidate {
                    id_suffix: suffix.to_string(),
                    label: label.to_string(),
                    allowed_root: Some(choco_programdata.clone()),
                    path: dir,
                    risk: RiskLevel::Safe,
                    method: CleanMethod::FileDelete,
                    selected_by_default: !needs_elev,
                    requires_elevation: None,
                    guard_process_names: Vec::new(),
                    notes: Some(notes.to_string()),
                });
            }
        }
    }

    candidates
}

/// Collects superseded Scoop app version directories under `~/scoop/apps/<app>/<ver>` while
/// strictly preserving the `current` link target and the newest version directory.
pub fn collect_scoop_old_version_candidates(paths: &StandardPaths) -> Vec<WindowsCandidate> {
    let Some(scoop_apps) = paths.expand_template("~/scoop/apps") else {
        return Vec::new();
    };
    if !is_real_dir(&scoop_apps) {
        return Vec::new();
    }
    let Ok(app_rd) = std::fs::read_dir(&scoop_apps) else {
        return Vec::new();
    };
    let mut app_dirs: Vec<PathBuf> = app_rd.flatten().map(|e| e.path()).collect();
    app_dirs.sort();

    let mut out = Vec::new();
    for app_dir in app_dirs {
        if !is_real_dir(&app_dir) {
            continue;
        }
        let Some(app_name) = app_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let current_target_name = std::fs::read_link(app_dir.join("current"))
            .ok()
            .and_then(|t| t.file_name().and_then(|n| n.to_str()).map(str::to_string));

        let Ok(ver_rd) = std::fs::read_dir(&app_dir) else {
            continue;
        };
        let mut versions: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
        for entry in ver_rd.flatten() {
            let p = entry.path();
            if !is_real_dir(&p) {
                continue;
            }
            let Some(vname) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
                continue;
            };
            if vname == "current" {
                continue;
            }
            let mtime = std::fs::symlink_metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
            versions.push((mtime, vname, p));
        }
        if versions.len() <= 1 {
            continue;
        }
        // Sort newest-first so index 0 is always retained even if `current` link is absent.
        versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        for (idx, (_mtime, vname, vpath)) in versions.into_iter().enumerate() {
            if idx == 0 || current_target_name.as_deref() == Some(vname.as_str()) {
                continue;
            }
            out.push(WindowsCandidate {
                id_suffix: format!("scoop_old:{app_name}:{vname}"),
                label: format!("Scoop Old Version ({app_name} {vname})"),
                allowed_root: Some(app_dir.clone()),
                path: vpath,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                guard_process_names: vec![format!("{app_name}.exe")],
                notes: Some(format!(
                    "Superseded Scoop app version '{vname}'; active 'current' and newest version are preserved"
                )),
            });
        }
    }
    out
}

/// Collects `%WINDIR%/Installer/$PatchCache$` when present on Windows (Caution risk, never auto-selected).
pub fn collect_windows_patchcache_candidate(
    profile: &PlatformProfile,
    windows_dir: &Path,
) -> Option<WindowsCandidate> {
    if !matches!(profile.os, OsKind::Windows { .. }) {
        return None;
    }
    let installer_dir = windows_dir.join("Installer");
    let patch_cache = installer_dir.join("$PatchCache$");
    if !is_real_dir(&patch_cache) {
        return None;
    }
    let needs_elev = profile.privilege != PrivilegeLevel::Administrator;
    let elevation = if needs_elev {
        let path_str = patch_cache.to_string_lossy().into_owned();
        ElevationPlan::for_command(
            profile,
            "cmd",
            &["/c", "rmdir", "/s", "/q", &path_str],
            "Clear Windows Installer $PatchCache$ baseline cache",
        )
    } else {
        None
    };
    Some(WindowsCandidate {
        id_suffix: "windows_patchcache".to_string(),
        label: "Windows Installer Baseline Cache ($PatchCache$)".to_string(),
        allowed_root: Some(installer_dir),
        path: patch_cache,
        risk: RiskLevel::Caution,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: elevation,
        guard_process_names: vec!["msiexec.exe".to_string()],
        notes: Some(
            "CAUTION: Windows Installer $PatchCache$ stores MSI patch rollback baselines; removing it may require original installation media when repairing/uninstalling older MSI apps."
                .to_string(),
        ),
    })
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

        let processes = list_processes_blocking_safe(ctx.inspector)?;
        let profile = ctx.profile.clone();
        let paths = ctx.paths.clone();
        let excludes = ctx.excludes.to_vec();
        let cancel_bg = cancel.clone();

        let (items, total_files, total_bytes) = run_blocking_scan(move || {
            let protected_ctx = shared_protected_scan_context(&paths);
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

                let active_pids = matching_process_pids(&processes, &cand.guard_process_names);
                let selected_by_default = cand.selected_by_default
                    && cand.requires_elevation.is_none()
                    && cand.risk == RiskLevel::Safe
                    && active_pids.is_empty();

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
                    active_pids,
                    activity: None,
                    guard_process_names: cand.guard_process_names,
                    guard_app_label: None,
                    notes: cand.notes,
                });
            }

            if !cancel_bg.is_cancelled()
                && let Some(winsxs_info) = probe_winsxs_component_store(&profile)
                && let Some(winsxs_item) =
                    build_winsxs_clean_item(&profile, &default_windir(), &winsxs_info, &excludes)
            {
                total_files = total_files.saturating_add(winsxs_item.file_count);
                total_bytes = total_bytes.saturating_add(winsxs_item.size_bytes);
                items.push(winsxs_item);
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

/// Converts [`WinSxSComponentStoreInfo`] probed from `DISM /AnalyzeComponentStore` into a
/// [`CleanItem`] running `dism.exe /Online /Cleanup-Image /StartComponentCleanup`.
#[must_use]
pub fn build_winsxs_clean_item(
    profile: &PlatformProfile,
    windir: &Path,
    info: &WinSxSComponentStoreInfo,
    excludes: &[String],
) -> Option<CleanItem> {
    if !matches!(profile.os, OsKind::Windows { .. }) {
        return None;
    }
    if info.reclaimable_bytes == 0 && !info.cleanup_recommended {
        return None;
    }
    let winsxs_path = windir.join("WinSxS");
    if is_excluded(&winsxs_path, excludes) {
        return None;
    }

    let args = ["/Online", "/Cleanup-Image", "/StartComponentCleanup"];
    let elevation = if profile.privilege != PrivilegeLevel::Administrator {
        ElevationPlan::for_command(
            profile,
            "dism.exe",
            &args,
            "Clean superseded Windows Component Store (WinSxS) backups",
        )
    } else {
        None
    };

    let mut notes = format!(
        "Runs DISM /StartComponentCleanup to remove superseded WinSxS component backups ({} bytes reclaimable",
        info.reclaimable_bytes
    );
    if let Some(pkgs) = info.reclaimable_packages {
        notes.push_str(&format!(", {pkgs} reclaimable package(s)"));
    }
    if let Some(last) = &info.last_cleanup {
        notes.push_str(&format!(", last cleanup: {last}"));
    }
    notes.push(')');

    Some(CleanItem {
        id: make_item_id("system.windows", "winsxs"),
        cleaner_id: "system.windows".to_string(),
        label: "Windows Component Store (WinSxS)".to_string(),
        path: winsxs_path,
        allowed_root: None,
        size_bytes: info.reclaimable_bytes,
        file_count: u64::from(info.reclaimable_packages.unwrap_or(1).max(1)),
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "dism.exe".to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
        },
        selected_by_default: false,
        requires_elevation: elevation,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(notes),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_platform::ElevationTool;
    use tempfile::TempDir;

    fn win_profile(priv_level: PrivilegeLevel) -> PlatformProfile {
        PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: priv_level,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        }
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn windows_wer_explorer_fontcache_and_winsxs_candidates() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let home = root.join("Users/Alice");
        let windir = root.join("Windows");
        let system_drive = root.join("CDrive");
        let paths = StandardPaths::for_home(home.clone());

        let write = |p: &Path, b: &[u8]| {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, b).expect("write");
        };

        write(
            &home.join("AppData/Local/CrashDumps/app.exe.dmp"),
            b"minidump",
        );
        write(
            &home.join("AppData/Local/Microsoft/Windows/WER/ReportQueue/AppCrash_1/Report.wer"),
            b"wer-q",
        );
        write(
            &home.join("AppData/Local/Microsoft/Windows/WER/ReportArchive/AppCrash_2/Report.wer"),
            b"wer-a",
        );
        write(
            &system_drive.join("ProgramData/Microsoft/Windows/WER/ReportQueue/SysCrash/Report.wer"),
            b"sys-wer-q",
        );
        write(
            &system_drive
                .join("ProgramData/Microsoft/Windows/WER/ReportArchive/SysCrash/Report.wer"),
            b"sys-wer-a",
        );
        write(
            &home.join("AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db"),
            b"thumb",
        );
        write(
            &home.join("AppData/Local/Microsoft/Windows/Explorer/iconcache_32.db"),
            b"icon",
        );
        // Unrelated file in Explorer dir must NOT be matched
        write(
            &home.join("AppData/Local/Microsoft/Windows/Explorer/UserCustom.db"),
            b"keep",
        );
        write(
            &windir.join("ServiceProfiles/LocalService/AppData/Local/FontCache/FontCache-S-1.dat"),
            b"fontcache-svc",
        );
        write(
            &home.join("AppData/Local/FontCache/FontCache.dat"),
            b"fontcache-usr",
        );
        // Installed fonts must NEVER be touched
        write(&windir.join("Fonts/segoeui.ttf"), b"font-file");

        let profile = win_profile(PrivilegeLevel::User);
        let cands = collect_windows_candidates_with_roots(&profile, &paths, &windir, &system_drive);

        for expected in [
            "crashdumps",
            "wer:user_report_queue",
            "wer:user_report_archive",
            "wer:system_report_queue",
            "wer:system_report_archive",
            "explorer_cache:thumbcache_256.db",
            "explorer_cache:iconcache_32.db",
            "fontcache_service",
            "fontcache_user",
        ] {
            assert!(
                cands.iter().any(|c| c.id_suffix == expected),
                "missing candidate {expected}"
            );
        }
        assert!(
            !cands
                .iter()
                .any(|c| c.path.to_string_lossy().contains("UserCustom.db"))
        );
        assert!(
            !cands
                .iter()
                .any(|c| c.path.to_string_lossy().contains("segoeui.ttf"))
        );

        let info = WinSxSComponentStoreInfo {
            explorer_reported_bytes: Some(10_000_000_000),
            actual_bytes: Some(9_000_000_000),
            shared_with_windows_bytes: Some(5_000_000_000),
            backups_and_disabled_features_bytes: Some(2_000_000_000),
            cache_and_temp_bytes: Some(1_000_000_000),
            reclaimable_bytes: 3_000_000_000,
            reclaimable_packages: Some(3),
            cleanup_recommended: true,
            last_cleanup: Some("2026-01-01".to_string()),
        };
        let item = build_winsxs_clean_item(&profile, &windir, &info, &[]).expect("winsxs item");
        assert_eq!(item.size_bytes, 3_000_000_000);
        assert_eq!(item.file_count, 3);
        assert!(!item.selected_by_default);
        assert!(item.requires_elevation.is_some());
        assert_eq!(
            item.method,
            CleanMethod::CliCommand {
                program: "dism.exe".to_string(),
                args: vec![
                    "/Online".to_string(),
                    "/Cleanup-Image".to_string(),
                    "/StartComponentCleanup".to_string(),
                ],
            }
        );

        let admin_item = build_winsxs_clean_item(
            &win_profile(PrivilegeLevel::Administrator),
            &windir,
            &info,
            &[],
        )
        .expect("admin winsxs");
        assert!(admin_item.requires_elevation.is_none());
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn cln01_cln23_reparse_safe_scripts_locale_dism_and_explorer_guards() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let home = root.join("Users/Alice");
        let windir = root.join("Windows");
        let system_drive = root.join("CDrive");
        let paths = StandardPaths::for_home(home.clone());

        let write = |p: &Path, b: &[u8]| {
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, b).expect("write");
        };

        write(
            &system_drive.join("ProgramData/Microsoft/Windows/WER/ReportQueue/SysCrash/Report.wer"),
            b"sys-wer-q",
        );
        write(
            &windir.join("SoftwareDistribution/DeliveryOptimization/Cache/do.dat"),
            b"do",
        );
        write(&windir.join("SoftwareDistribution/Download/wu.cab"), b"wu");
        write(&system_drive.join("Windows.old/Users/old.txt"), b"old");
        write(
            &home.join("AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db"),
            b"thumb",
        );

        let profile = win_profile(PrivilegeLevel::User);
        let cands = collect_windows_candidates_with_roots(&profile, &paths, &windir, &system_drive);

        for id in [
            "wer:system_report_queue",
            "delivery_optimization",
            "windows_update",
            "windows_old",
        ] {
            let cand = cands
                .iter()
                .find(|c| c.id_suffix == id)
                .unwrap_or_else(|| panic!("missing candidate {id}"));
            let CleanMethod::CliCommand { program, args } = &cand.method else {
                panic!("expected CliCommand for {id}, got {:?}", cand.method);
            };
            assert_eq!(program, "powershell");
            let script = args.last().expect("powershell script arg");
            assert!(
                script.contains("ReparsePoint"),
                "{id} script must skip junctions/reparse points: {script}"
            );
            assert!(
                !script.contains("Remove-Item -Recurse"),
                "{id} script must never use Remove-Item -Recurse: {script}"
            );
            assert!(
                !script.contains("/D Y") && !script.contains("Administrators:F"),
                "{id} script must not assume English locale (/D Y or Administrators:F): {script}"
            );
            if id == "windows_old" {
                assert!(
                    script.contains("*S-1-5-32-544"),
                    "windows_old must grant ACL via locale-independent SID *S-1-5-32-544"
                );
            }
        }

        let thumb = cands
            .iter()
            .find(|c| c.id_suffix == "explorer_cache:thumbcache_256.db")
            .expect("thumbcache candidate");
        assert!(!thumb.selected_by_default);
        assert!(
            thumb
                .guard_process_names
                .iter()
                .any(|p| p.eq_ignore_ascii_case("explorer.exe")),
            "thumbcache cleanup must guard against running explorer.exe"
        );

        // CLN-23: DISM parser handles English `10,234.50 MB` and European `1.234,50 MB`
        let en = "\
Windows Explorer Reported Size of Component Store : 10,234.50 MB
Actual Size of Component Store : 9,000.00 MB
Shared with Windows : 5,000.00 MB
Backups and Disabled Features : 2,500.00 MB
Cache and Temporary Data : 500.00 MB
Date of Last Cleanup : 2026-01-01
Number of Reclaimable Packages : 4
Component Store Cleanup Recommended : Yes
";
        let parsed_en = parse_dism_component_store_output(en).expect("parse English DISM");
        assert_eq!(parsed_en.reclaimable_packages, Some(4));
        assert!(
            parsed_en.explorer_reported_bytes.expect("reported") > 10_000_000_000,
            "10,234.50 MB must parse > 10 GB"
        );
        assert_eq!(parsed_en.reclaimable_bytes, 3_000 * 1024 * 1024);

        let eu = "\
Windows Explorer Reported Size of Component Store : 1.234,50 MB
Backups and Disabled Features : 1.000,00 MB
Cache and Temporary Data : 234,50 MB
";
        let parsed_eu = parse_dism_component_store_output(eu).expect("parse European DISM");
        assert!(parsed_eu.explorer_reported_bytes.expect("eu") > 1_200_000_000);
        assert!(probe_winsxs_component_store(&profile).is_none());
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn nvidia_locallow_and_programdata_chocolatey_candidates_are_discovered() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();
        let home = root.join("Users/Alice");
        let windir = root.join("Windows");
        let system_drive = root.join("CDrive");
        let paths = StandardPaths::for_home(home.clone());

        for rel in [
            "AppData/Local/NVIDIA/DXCache/legacy.bin",
            "AppData/LocalLow/NVIDIA/DXCache/modern.bin",
            "AppData/LocalLow/NVIDIA/GLCache/modern.bin",
            "AppData/LocalLow/NVIDIA/OptixCache/modern.db",
        ] {
            let p = home.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, b"shader").expect("write");
        }
        for rel in [
            "ProgramData/chocolatey/logs/chocolatey.log",
            "ProgramData/chocolatey/cache/pkg.nupkg",
            "ProgramData/chocolatey/lib/installed/pkg.nupkg",
        ] {
            let p = system_drive.join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(&p, b"choco").expect("write");
        }

        let mut profile = win_profile(PrivilegeLevel::Administrator);
        profile.package_managers.push(PackageManager::Choco);
        let cands = collect_windows_candidates_with_roots(&profile, &paths, &windir, &system_drive);
        let ids: Vec<&str> = cands.iter().map(|c| c.id_suffix.as_str()).collect();
        for expected in [
            "gpu_shader:nvidia_dxcache",
            "gpu_shader:nvidia_dxcache_locallow",
            "gpu_shader:nvidia_glcache_locallow",
            "gpu_shader:nvidia_optixcache_locallow",
            "choco_programdata_logs",
            "choco_programdata_cache",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        assert!(
            !cands
                .iter()
                .any(|c| c.path.to_string_lossy().contains("chocolatey/lib")
                    || c.path.to_string_lossy().contains(r"chocolatey\lib")),
            "installed chocolatey/lib packages must never be targeted"
        );
    }
}
