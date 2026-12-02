use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use broomie_platform::{DevToolchain, PlatformProfile, SupportStatus};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::dev::{DevTargetSpec, scan_dev_targets};
use crate::error::CleanerError;
use crate::fs_util::{is_protected_cleaner_target, make_item_id, measure_path};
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
    if !project_root.join("Cargo.toml").is_file() {
        return None;
    }

    let target_dir = project_root.join("target");
    let target_meta = std::fs::symlink_metadata(&target_dir).ok()?;
    if target_meta.file_type().is_symlink() || !target_meta.is_dir() {
        return None;
    }
    if is_protected_cleaner_target(&target_dir) {
        return None;
    }

    let now = SystemTime::now();
    let max_age = Duration::from_secs(max_age_days.saturating_mul(86_400));
    let cancel = CancellationToken::new();

    let mut stale_paths = Vec::new();
    let mut total_bytes: u64 = 0;

    for profile in ["debug", "release"] {
        for bucket in ["deps", ".fingerprint", "build", "incremental"] {
            let bucket_dir = target_dir.join(profile).join(bucket);
            let Ok(bucket_meta) = std::fs::symlink_metadata(&bucket_dir) else {
                continue;
            };
            if bucket_meta.file_type().is_symlink() || !bucket_meta.is_dir() {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&bucket_dir) else {
                continue;
            };
            for entry in entries.flatten() {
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
                let Some(effective_mtime) = effective_entry_mtime(&path, &meta) else {
                    continue;
                };
                let is_stale = now
                    .duration_since(effective_mtime)
                    .is_ok_and(|age| age > max_age);
                if !is_stale {
                    continue;
                }

                let Ok((bytes, _)) = measure_path(&path, &cancel) else {
                    continue;
                };
                total_bytes = total_bytes.saturating_add(bytes);
                stale_paths.push(path);
            }
        }
    }

    if stale_paths.is_empty() {
        return None;
    }

    stale_paths.sort();
    Some(CargoSweepCandidate {
        project_root: project_root.to_path_buf(),
        target_dir,
        stale_paths,
        total_bytes,
        max_age_days,
    })
}

/// Emits granular [`CleanItem`] entries (`cleaner_id: "dev.rust.sweep"`, `RiskLevel::Moderate`,
/// `selected_by_default: false`) for stale incremental artifacts inside `<project_root>/target`.
pub fn cargo_sweep_items_for_target(project_root: &Path, max_age_days: u64) -> Vec<CleanItem> {
    let Some(candidate) = scan_cargo_sweep_candidates(project_root, max_age_days) else {
        return Vec::new();
    };

    let project_name = candidate
        .project_root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "rust-project".to_string());
    let cancel = CancellationToken::new();
    let now = SystemTime::now();
    let mut items = Vec::with_capacity(candidate.stale_paths.len());

    for path in candidate.stale_paths {
        let Ok((size_bytes, file_count)) = measure_path(&path, &cancel) else {
            continue;
        };
        if size_bytes == 0 && file_count == 0 {
            continue;
        }

        let idle_days = std::fs::symlink_metadata(&path)
            .ok()
            .and_then(|m| effective_entry_mtime(&path, &m))
            .and_then(|mtime| now.duration_since(mtime).ok())
            .map_or(candidate.max_age_days, |d| d.as_secs() / 86_400);

        let rel = path
            .strip_prefix(&candidate.target_dir)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| path.display().to_string());

        items.push(CleanItem {
            id: make_item_id("dev.rust.sweep", &path.to_string_lossy()),
            cleaner_id: "dev.rust.sweep".to_string(),
            label: format!("{project_name}: stale target/{rel}"),
            path,
            allowed_root: Some(candidate.target_dir.clone()),
            size_bytes,
            file_count,
            category: CleanerCategory::DevProject,
            risk: RiskLevel::Moderate,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: Some(ProjectActivityStatus::Stale { idle_days }),
            notes: Some(format!(
                "Cargo incremental artifact older than {} days (preserves recent build outputs)",
                candidate.max_age_days
            )),
        });
    }

    items
}

fn effective_entry_mtime(path: &Path, meta: &std::fs::Metadata) -> Option<SystemTime> {
    if !meta.is_dir() {
        return meta.modified().ok();
    }

    let mut latest_file_mtime: Option<SystemTime> = None;
    for entry in WalkDir::new(path)
        .follow_links(false)
        .skip_hidden(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file()
            && let Ok(m) = entry.metadata()
            && let Ok(mtime) = m.modified()
        {
            latest_file_mtime = Some(match latest_file_mtime {
                Some(prev) => prev.max(mtime),
                None => mtime,
            });
        }
    }

    latest_file_mtime.or_else(|| meta.modified().ok())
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
                label: "sccache Compiler Cache",
                env_overrides: &[("SCCACHE_DIR", "")],
                templates: &[
                    "$XDG_CACHE_HOME/sccache",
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
