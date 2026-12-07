use std::path::PathBuf;

use async_trait::async_trait;
use broomie_platform::{
    ElevationPlan, PlatformProfile, ProcessInspector, StandardPaths, SupportStatus,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

use crate::error::CleanerError;

/// Risk classification assigned to cleaner modules and individual clean items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    /// Regenerable caches and temporary files with negligible user impact.
    Safe,
    /// Large or infrequently rebuilt artifacts (e.g. tool caches, old project builds).
    Moderate,
    /// Potentially disruptive or irreversible actions (e.g. Docker prune, logs, snapshots).
    Caution,
}

/// High-level functional category of a cleaner module or item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CleanerCategory {
    System,
    Browser,
    App,
    DevGlobal,
    DevProject,
    Privacy,
    AiAgent,
    Remnant,
    Duplicate,
    Disk,
}

/// Execution strategy used by `SafetyGuard` to clean a [`CleanItem`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CleanMethod {
    /// Delete or move to Trash via `SafetyGuard`.
    FileDelete,
    /// Run a tool-native cleanup CLI command (e.g. `docker system prune`, `brew cleanup`).
    CliCommand { program: String, args: Vec<String> },
    /// Run SQLite `VACUUM` on the target database file.
    SqliteVacuum,
    /// Delete non-whitelisted rows from specific SQLite tables without removing the DB file.
    SqliteDomainPrune {
        tables: Vec<String>,
        whitelist_domains: Vec<String>,
    },
    /// Evict local SSD blocks for a hydrated cloud-synced file via
    /// `broomie_platform::dehydrate_cloud_file`, NEVER deleting the authoritative cloud copy.
    CloudDehydrate,
    /// Empty the OS-native Recycle Bin (e.g. Windows `SHEmptyRecycleBinW`) rather than
    /// deleting `$Recycle.Bin` entries directly.
    NativeRecycleBin,
}

/// Activity state of a detected developer project directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectActivityStatus {
    /// Idle longer than `idle_days_threshold`; selected by default.
    Stale { idle_days: u64 },
    /// Recently modified within `idle_days_threshold`; unselected by default unless requested.
    Recent { idle_days: u64 },
    /// Currently used by a running build/toolchain process; protected from auto-selection.
    Active { pids: Vec<u32> },
}

/// A concrete cleanable target emitted by a [`CleanerModule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanItem {
    pub id: String,
    pub cleaner_id: String,
    pub label: String,
    pub path: PathBuf,
    pub allowed_root: Option<PathBuf>,
    pub size_bytes: u64,
    pub file_count: u64,
    pub category: CleanerCategory,
    pub risk: RiskLevel,
    pub method: CleanMethod,
    pub selected_by_default: bool,
    pub requires_elevation: Option<ElevationPlan>,
    pub active_pids: Vec<u32>,
    pub activity: Option<ProjectActivityStatus>,
    #[serde(default)]
    pub guard_process_names: Vec<String>,
    #[serde(default)]
    pub guard_app_label: Option<String>,
    pub notes: Option<String>,
}

/// Static descriptive metadata for a [`CleanerModule`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerMeta {
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: CleanerCategory,
    pub risk: RiskLevel,
}

/// Default number of latest SDK versions / generations retained per SDK family.
pub const DEFAULT_KEEP_LATEST_SDK_COUNT: usize = 2;

/// Shared read-only context passed to every [`CleanerModule::scan`].
pub struct ScanContext<'a> {
    pub profile: &'a PlatformProfile,
    pub paths: &'a StandardPaths,
    pub inspector: &'a dyn ProcessInspector,
    pub idle_days_threshold: u64,
    pub excludes: &'a [String],
    pub whitelist_domains: &'a [String],
    pub scan_home_projects: bool,
    pub include_recent_projects: bool,
    pub progress_tx: Option<UnboundedSender<CleanerProgress>>,
}

impl ScanContext<'_> {
    /// Resolves the configured "Keep Latest N Active SDKs" retention count from
    /// `paths.broomie_config_path()` (`keep_latest_sdk_count`), defaulting to
    /// [`DEFAULT_KEEP_LATEST_SDK_COUNT`] (`2`).
    #[must_use]
    pub fn keep_latest_sdk_count(&self) -> usize {
        read_keep_latest_sdk_count_from_config(&self.paths.broomie_config_path())
            .unwrap_or(DEFAULT_KEEP_LATEST_SDK_COUNT)
    }
}

fn read_keep_latest_sdk_count_from_config(config_path: &std::path::Path) -> Option<usize> {
    let meta = std::fs::symlink_metadata(config_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let raw = std::fs::read_to_string(config_path).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    let n = val
        .get("keep_latest_sdk_count")
        .or_else(|| {
            val.get("sdk_retention")
                .and_then(|t| t.get("keep_latest_n"))
        })
        .and_then(toml::Value::as_integer)?;
    usize::try_from(n).ok()
}

/// Optional filtering applied when running [`crate::CleanerRegistry::scan_all`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanFilter {
    pub categories: Option<Vec<CleanerCategory>>,
    pub only_ids: Option<Vec<String>>,
    pub include_elevation_locked: bool,
}

/// Incremental scan progress update emitted during long-running scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanerProgress {
    pub module_id: String,
    pub scanned_files: u64,
    pub found_bytes: u64,
}

/// Abstraction implemented by all built-in and rule-driven cleaner modules.
#[async_trait]
pub trait CleanerModule: Send + Sync {
    /// Returns static metadata describing this cleaner module.
    fn meta(&self) -> CleanerMeta;

    /// Evaluates compile-time and runtime host support for this cleaner.
    fn support_status(&self, profile: &PlatformProfile) -> SupportStatus;

    /// Scans the host for cleanable items without mutating filesystem state.
    async fn scan(
        &self,
        ctx: &ScanContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<CleanItem>, CleanerError>;

    /// Returns `true` if this module is a declarative TOML rule cleaner (executed in Phase 2
    /// after specialized built-ins so specialized modules win path deduplication).
    fn is_rule_cleaner(&self) -> bool {
        false
    }

    /// Optional policy-governed root directories retained/managed by a Phase 1 module so later
    /// phases do not bypass Keep-Latest-N or age-gated retention by targeting parent/child paths.
    fn governed_roots(&self, _ctx: &ScanContext<'_>) -> Vec<PathBuf> {
        Vec::new()
    }
}
