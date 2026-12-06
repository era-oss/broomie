use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{is_protected_cleaner_target, is_real_dir, make_item_id, serial_walk_dir};
use crate::traits::{
    CleanItem, CleanMethod, CleanerCategory, CleanerMeta, CleanerModule, ProjectActivityStatus,
    RiskLevel, ScanContext,
};

/// Default age threshold (in days) for incremental `cargo-sweep` pruning.
pub const DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS: u64 = 30;

/// Summary of stale incremental Cargo build artifacts detected inside `<project_root>/target`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CargoSweepCandidate {
    pub project_root: PathBuf,
    pub target_dir: PathBuf,
    pub stale_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub max_age_days: u64,
}

struct StaleSweepEntry {
    path: PathBuf,
    bytes: u64,
    file_count: u64,
    effective_mtime: SystemTime,
}

struct ScannedCargoSweep {
    project_root: PathBuf,
    target_dir: PathBuf,
    entries: Vec<StaleSweepEntry>,
    total_bytes: u64,
    max_age_days: u64,
}

fn scan_cargo_sweep_entries(
    project_root: &Path,
    max_age_days: u64,
    cancel: &CancellationToken,
) -> Result<Option<ScannedCargoSweep>, CleanerError> {
    if cancel.is_cancelled() {
        return Err(CleanerError::Cancelled);
    }
    if !std::fs::symlink_metadata(project_root.join("Cargo.toml"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file())
    {
        return Ok(None);
    }

    let target_dir = project_root.join("target");
    if !is_real_dir(&target_dir) || is_protected_cleaner_target(&target_dir) {
        return Ok(None);
    }

    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_days.saturating_mul(86_400));

    let mut entries_out = Vec::new();
    let mut total_bytes: u64 = 0;

    for profile in ["debug", "release"] {
        for bucket in ["deps", ".fingerprint", "build", "incremental"] {
            if cancel.is_cancelled() {
                return Err(CleanerError::Cancelled);
            }
            let bucket_dir = target_dir.join(profile).join(bucket);
            if !is_real_dir(&bucket_dir) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&bucket_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if cancel.is_cancelled() {
                    return Err(CleanerError::Cancelled);
                }
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if entry.file_name() == ".cargo-lock" {
                    continue;
                }
                let (bytes, file_count, effective_mtime_opt) =
                    measure_entry_stats_serial(&path, &meta, cancel)?;
                let Some(effective_mtime) = effective_mtime_opt else {
                    continue;
                };
                let is_stale = now
                    .duration_since(effective_mtime)
                    .is_ok_and(|age| age > max_age);
                if !is_stale || (bytes == 0 && file_count == 0) {
                    continue;
                }

                total_bytes = total_bytes.saturating_add(bytes);
                entries_out.push(StaleSweepEntry {
                    path,
                    bytes,
                    file_count,
                    effective_mtime,
                });
            }
        }
    }

    if entries_out.is_empty() {
        return Ok(None);
    }

    entries_out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Some(ScannedCargoSweep {
        project_root: project_root.to_path_buf(),
        target_dir,
        entries: entries_out,
        total_bytes,
        max_age_days,
    }))
}

/// Scans `<project_root>/target/{debug,release}/{deps,.fingerprint,build,incremental}` for
/// artifact files or crate-hashed directories whose modification time is strictly older than
/// `max_age_days` (default [`DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS`] = 30).
///
/// Verifies `<project_root>/Cargo.toml` exists and skips symlinks / protected targets so recent
/// incremental build outputs stay intact.
pub fn scan_cargo_sweep_candidates(
    project_root: &Path,
    max_age_days: u64,
) -> Option<CargoSweepCandidate> {
    let scanned =
        scan_cargo_sweep_entries(project_root, max_age_days, &CancellationToken::new()).ok()??;
    Some(CargoSweepCandidate {
        project_root: scanned.project_root,
        target_dir: scanned.target_dir,
        stale_paths: scanned.entries.into_iter().map(|e| e.path).collect(),
        total_bytes: scanned.total_bytes,
        max_age_days: scanned.max_age_days,
    })
}

/// Emits granular [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for stale incremental artifacts inside `<project_root>/target`,
/// aborting on `cancel` and computing size/count/mtime in a single serial traversal pass.
pub fn cargo_sweep_items_for_target_with_cancel(
    project_root: &Path,
    max_age_days: u64,
    cancel: &CancellationToken,
) -> Result<Vec<CleanItem>, CleanerError> {
    let Some(scanned) = scan_cargo_sweep_entries(project_root, max_age_days, cancel)? else {
        return Ok(Vec::new());
    };

    let project_name = scanned
        .project_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rust-project".to_string());
    let now = SystemTime::now();
    let mut items = Vec::with_capacity(scanned.entries.len());

    for entry in scanned.entries {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let idle_days = now
            .duration_since(entry.effective_mtime)
            .ok()
            .map_or(scanned.max_age_days, |d| d.as_secs() / 86_400);

        let rel = entry
            .path
            .strip_prefix(&scanned.target_dir)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| entry.path.display().to_string());

        items.push(CleanItem {
            id: make_item_id("dev.rust.sweep", &entry.path.to_string_lossy()),
            cleaner_id: "dev.rust.sweep".to_string(),
            label: format!("{project_name}: stale target/{rel}"),
            path: entry.path,
            allowed_root: Some(scanned.target_dir.clone()),
            size_bytes: entry.bytes,
            file_count: entry.file_count,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: Some(ProjectActivityStatus::Stale { idle_days }),
            guard_process_names: Vec::new(),
            guard_app_label: Some(format!("Build process in {project_name}")),
            notes: Some(format!(
                "Cargo incremental artifact older than {} days (preserves recent build outputs)",
                scanned.max_age_days
            )),
        });
    }

    Ok(items)
}

/// Emits granular [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for stale incremental artifacts inside `<project_root>/target`.
pub fn cargo_sweep_items_for_target(project_root: &Path, max_age_days: u64) -> Vec<CleanItem> {
    cargo_sweep_items_for_target_with_cancel(project_root, max_age_days, &CancellationToken::new())
        .unwrap_or_default()
}

fn measure_entry_stats_serial(
    path: &Path,
    meta: &std::fs::Metadata,
    cancel: &CancellationToken,
) -> Result<(u64, u64, Option<SystemTime>), CleanerError> {
    if meta.file_type().is_symlink() {
        return Ok((0, 0, None));
    }
    if !meta.is_dir() {
        return Ok((meta.len(), 1, meta.modified().ok()));
    }

    let mut total_bytes: u64 = 0;
    let mut file_count: u64 = 0;
    let mut latest_file_mtime: Option<SystemTime> = None;

    for entry_res in serial_walk_dir(path) {
        if cancel.is_cancelled() {
            return Err(CleanerError::Cancelled);
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                if err.is_busy() {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "jwalk busy timeout during cargo-sweep directory traversal"
                    );
                    return Err(CleanerError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        err.to_string(),
                    )));
                }
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "skipping unreadable cargo-sweep entry"
                );
                continue;
            }
        };
        let ft = entry.file_type();
        if ft.is_file() || ft.is_symlink() {
            file_count += 1;
            if let Ok(m) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(m.len());
                if ft.is_file()
                    && let Ok(mtime) = m.modified()
                {
                    latest_file_mtime = Some(match latest_file_mtime {
                        Some(prev) => prev.max(mtime),
                        None => mtime,
                    });
                }
            }
        }
    }

    Ok((
        total_bytes,
        file_count,
        latest_file_mtime.or_else(|| meta.modified().ok()),
    ))
}

/// Global Rust toolchain cache cleaner (`~/.cargo/registry/cache`, `git/db`, `sccache`).
pub struct RustDevCleaner;

#[async_trait]
impl CleanerModule for RustDevCleaner {
    fn meta(&self) -> CleanerMeta {
        CleanerMeta {
            id: "dev.rust".to_string(),
            name: "Rust & Cargo Caches".to_string(),
            description: "Cargo registry crate cache, git db checkouts, and sccache".to_string(),
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
        }
    }

    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus {
        if profile.has_toolchain(DevToolchain::Rust) || profile.has_toolchain(DevToolchain::Ccache)
        {
            SupportStatus::Supported
        } else {
            SupportStatus::Unavailable {
                reason: "Rust toolchain not detected in PATH".to_string(),
            }
        }
    }

    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError> {
        let specs = [
            DevTargetSpec {
                label: "Cargo Registry Cache (.crate archives)",
                env_overrides: &[("CARGO_HOME", "registry/cache")],
                templates: &["~/.cargo/registry/cache"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Registry Unpacked Sources",
                env_overrides: &[("CARGO_HOME", "registry/src")],
                templates: &["~/.cargo/registry/src"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Git DB",
                env_overrides: &[("CARGO_HOME", "git/db")],
                templates: &["~/.cargo/git/db"],
                risk: RiskLevel::Safe,
                notes: None,
            },
            DevTargetSpec {
                label: "Cargo Git Checkouts",
                env_overrides: &[("CARGO_HOME", "git/checkouts")],
                templates: &["~/.cargo/git/checkouts"],
                risk: RiskLevel::Safe,
                notes: Some("Unpacked Cargo git dependency checkouts (re-fetched on next build)"),
            },
            DevTargetSpec {
                label: "sccache Compiler Cache",
                env_overrides: &[("SCCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sccache",
                    "~/.cache/sccache",
                    "~/Library/Caches/Mozilla.sccache",
                    "%LOCALAPPDATA%/Mozilla/sccache",
                ],
                risk: RiskLevel::Safe,
                notes: None,
            },
        ];

        scan_dev_targets(
            "dev.rust",
            CleanerCategory::DevGlobal,
            &["cargo", "rustc", "rust-analyzer", "sccache"],
            &specs,
            ctx,
            cancel,
        )
        .await
    }
}
